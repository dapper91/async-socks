import asyncio as aio
import functools as ft
import ipaddress as ip
import logging
import socket as sc
from typing import Iterable, Optional

from simio import stream as stm, net
from async_socks import errors

from .protocol import Command, ReplyStatus, ReplyVersion, Request, Response

logger = logging.getLogger(__package__)


async def start_server(
        host: str,
        port: int,
        family: sc.AddressFamily = sc.AddressFamily.AF_INET,
        users: Iterable[str] = (),
        backlog: int = 64,
        reuse_address: bool = True,
        graceful_shutdown: Optional[float] = None,
        bind_address: ip.IPv4Address = ip.IPv4Address('0.0.0.0'),
) -> None:
    """
    Starts SOCKS4 server.

    :param host: address to bind to
    :param port: port to bind to
    :param family: address family
    :param users: socks4 authenticated users
    :param backlog: number of unaccepted connections that the system will allow before refusing new connections
    :param reuse_address: reuse bind address
    :param graceful_shutdown: period of time during which the server waits for handlers to complete
                              before canceling them
    :param bind_address: address to bind to for TCP BIND command
    """

    await net.server.start_server(
        host,
        port,
        handler=ft.partial(handle_socket, users=frozenset(users), bind_address=bind_address),
        family=family,
        backlog=backlog,
        reuse_address=reuse_address,
        graceful_shutdown=graceful_shutdown,
    )


async def handle_socket(users: frozenset[str], socket: sc.socket, bind_address: ip.IPv4Address) -> None:
    stream = stm.BufferedStream(net.TcpStream(socket))
    await handle_stream(stream, users, bind_address)


async def handle_stream(
        stream: stm.BufferedStream,
        users: frozenset[str] = frozenset(),
        bind_address: ip.IPv4Address = ip.IPv4Address('0.0.0.0'),
) -> None:
    try:
        request = await Request.deserialize(stream)
    except stm.IncompleteError:
        logger.info("connection closed unexpectedly")
        return
    except errors.ProtocolError as e:
        logger.info("request deserialization error: %s", e)
        return

    if not _authenticate(users, request):
        response = Response(
            version=ReplyVersion.V0,
            reply=ReplyStatus.REJECTED,
            dst_port=0,
            dst_ip=ip.IPv4Address(0),
        )
        await response.serialize(stream)
        return

    if request.command is Command.TCP_CONN:
        await _handle_tcp_conn(stream, request.dst_ip, request.dst_port)
    elif request.command is Command.TCP_BIND:
        await _handle_tcp_bind(stream, bind_address)
    else:
        raise AssertionError("unreachable")


def _authenticate(users: frozenset[str], request: Request) -> bool:
    if not users:
        logger.debug("authentication not required")
        return True
    if request.user_id not in users:
        logger.info("user %s access denied", request.user_id)
        return False
    else:
        logger.info("user %s access granted", request.user_id)
        return True


async def _handle_tcp_conn(cli_stream: stm.BufferedStream, host: ip.IPv4Address, port: int) -> None:
    logger.info("tcp connect %s:%d command received", str(host), port)

    async with await net.open_tcp_stream(str(host), port, family=sc.AddressFamily.AF_INET) as srv_stream:
        response = Response(
            version=ReplyVersion.V0,
            reply=ReplyStatus.GRANTED,
            # dst_port and dst_ip must be ignored by the client
            dst_port=0,
            dst_ip=ip.IPv4Address(0),
        )
        await response.serialize(cli_stream)
        await stm.pipe_streams_bidirectional(cli_stream, srv_stream)


async def _handle_tcp_bind(cli_stream: stm.BufferedStream, bind_address: ip.IPv4Address) -> None:
    logger.info("tcp bind command received")

    loop = aio.get_running_loop()

    with sc.socket(sc.AddressFamily.AF_INET, sc.SOCK_STREAM.SOCK_STREAM) as srv_socket:
        srv_socket.setblocking(False)
        srv_socket.bind((bind_address, 0))
        srv_socket.listen(1)

        bind_ip, bind_port = srv_socket.getsockname()

        response = Response(
            version=ReplyVersion.V0,
            reply=ReplyStatus.GRANTED,
            dst_port=bind_port,
            dst_ip=ip.IPv4Address(bind_ip),
        )
        await response.serialize(cli_stream)

        cli_socket, address = await loop.sock_accept(srv_socket)
        await stm.pipe_streams_bidirectional(cli_stream, net.TcpStream(cli_socket))
