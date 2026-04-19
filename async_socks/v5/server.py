import functools as ft
import logging
import socket as sc
from typing import Mapping, Optional

from simio import stream as stm, net
from async_socks import errors

from .protocol import Address, AuthMethod, Command, ConnectionRequest, ConnectionResponse, GreetingRequest
from .protocol import GreetingResponse, PasswordAuthRequest, PasswordAuthResponse, Status

logger = logging.getLogger(__package__)


async def start_server(
        host: str,
        port: int,
        family: sc.AddressFamily = sc.AddressFamily.AF_INET,
        users: Optional[Mapping[str, str]] = None,
        backlog: int = 64,
        reuse_address: bool = True,
        graceful_shutdown: Optional[float] = None,
) -> None:
    """
    Starts SOCKS5 server.

    :param host: address to bind to
    :param port: port to bind to
    :param family: address family
    :param users: socks5 authenticated users
    :param backlog: number of unaccepted connections that the system will allow before refusing new connections
    :param reuse_address: reuse bind address
    :param graceful_shutdown: period of time during which the server waits for handlers to complete
                              before canceling them
    """

    await net.server.start_server(
        host,
        port,
        handler=ft.partial(handle_socket, users=users),
        family=family,
        backlog=backlog,
        reuse_address=reuse_address,
        graceful_shutdown=graceful_shutdown,
    )


async def handle_socket(socket: sc.socket, users: Optional[Mapping[str, str]] = None) -> None:
    stream = stm.BufferedStream(net.TcpStream(socket))
    await handle_stream(stream, users)


async def handle_stream(stream: stm.BufferedStream, users: Optional[Mapping[str, str]] = None) -> None:
    try:
        greeting_request = await GreetingRequest.deserialize(stream)
    except stm.stream.IncompleteError:
        logger.info("connection closed unexpectedly")
        return
    except errors.ProtocolError as e:
        logger.info("request deserialization error: %s", e)
        return

    if users:
        if AuthMethod.PASSWD not in greeting_request.auth_methods:
            logger.info("client password authentication not supported")
            greeting_response = GreetingResponse.not_acceptable()
            await greeting_response.serialize(stream)
            return
        else:
            greeting_response = GreetingResponse.greet(AuthMethod.PASSWD)
            await greeting_response.serialize(stream)
            if not await _authenticate(stream, users):
                raise errors.AuthError()
    else:
        if AuthMethod.NO_AUTH not in greeting_request.auth_methods:
            logger.info("client authentication not supported")
            greeting_response = GreetingResponse.not_acceptable()
            await greeting_response.serialize(stream)
            return
        else:
            greeting_response = GreetingResponse.greet(AuthMethod.NO_AUTH)
            await greeting_response.serialize(stream)

    conn_request = await ConnectionRequest.deserialize(stream)

    if conn_request.command is Command.TCP_CONN:
        await _handle_tcp_conn(stream, conn_request.dst_address, conn_request.dst_port)
    elif conn_request.command is Command.TCP_BIND:
        await _handle_tcp_bind(stream, conn_request.dst_address, conn_request.dst_port)
    elif conn_request.command is Command.ASSOC_UDP:
        await _handle_assoc_udp(stream, conn_request.dst_address, conn_request.dst_port)
    else:
        raise AssertionError("unreachable")


async def _authenticate(stream: stm.BufferedStream, users: Mapping[str, str]) -> bool:
    request = await PasswordAuthRequest.deserialize(stream)

    if users.get(request.identifier) == request.password:
        logger.info("user %s access granted", request.identifier)
        response = PasswordAuthResponse.success()
        await response.serialize(stream)
        return True
    else:
        logger.info("user %s access denied", request.identifier)
        response = PasswordAuthResponse.reject()
        await response.serialize(stream)
        return False


async def _handle_tcp_conn(cli_stream: stm.BufferedStream, address: Address, port: int) -> None:
    logger.info("tcp connection %s:%d command received", str(address.address), port)

    async with await net.open_tcp_stream(str(address.address), port, family=sc.AddressFamily.AF_INET) as srv_stream:
        srv_address, srv_port = net.get_socket_local_address(srv_stream.socket)

        response = ConnectionResponse.with_status(
            status=Status.GRANTED,
            address=Address.with_address(srv_address),
            port=srv_port,
        )
        await response.serialize(cli_stream)

        await stm.pipe_streams_bidirectional(cli_stream, srv_stream)


async def _handle_tcp_bind(cli_stream: stm.BufferedStream, address: Address, port: int) -> None:
    return


async def _handle_assoc_udp(cli_stream: stm.BufferedStream, address: Address, port: int) -> None:
    return
