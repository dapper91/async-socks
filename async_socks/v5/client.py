import ipaddress as ip
import logging
import socket as sc
from typing import Optional, Union

from simio import stream as stm, net
from async_socks import errors

from .protocol import Address, AuthMethod, AuthStatus, ConnectionRequest, ConnectionResponse, GreetingRequest
from .protocol import GreetingResponse, PasswordAuthRequest, PasswordAuthResponse, Status

logger = logging.getLogger(__package__)


async def open_tcp_stream(
        host: str,
        port: int,
        proxy: tuple[str, int],
        proxy_address_family: sc.AddressFamily = sc.AF_INET,
        auth: Optional[tuple[str, str]] = None,
) -> stm.BufferedStream:
    """
    Creates SOCKS5 connection.

    :param host: host to connect to
    :param port: port to connect to
    :param proxy: socks proxy address
    :param proxy_address_family: proxy address family
    :param auth: user credentials
    :return: proxied tcp stream
    """

    proxy_host, proxy_port = proxy
    logger.info("connecting to socks server %s:%d ...", proxy_host, proxy_port)

    async with await net.open_tcp_stream(proxy_host, proxy_port, proxy_address_family) as tcp_stream:
        stream = stm.BufferedStream(tcp_stream)
        await _greet(stream, auth)
        await _tcp_connect(stream, host, port)

    logging.info("connected to the server %s:%d", proxy_host, proxy_port)

    return stream


async def bind(
        proxy: tuple[str, int],
        proxy_address_family: sc.AddressFamily = sc.AF_INET,
        auth: Optional[tuple[str, str]] = None,
) -> tuple[stm.BufferedStream, tuple[Union[ip.IPv4Address, ip.IPv6Address, str], int]]:
    """
    Binds a socket on SOCKS proxy server side and returns a stream connected to it.

    :param proxy: socks proxy address
    :param proxy_address_family: proxy address family
    :param auth: user credentials
    :return: socket tcp stream, host/port the proxy server socket is bound to
    """

    proxy_host, proxy_port = proxy
    logger.info("binding to socks server %s:%d ...", proxy_host, proxy_port)

    async with await net.open_tcp_stream(proxy_host, proxy_port, proxy_address_family) as tcp_stream:
        stream = stm.BufferedStream(tcp_stream)
        await _greet(stream, auth)
        bound_address, bound_port = await _tcp_bind(stream)

    logging.info("bound to server %s:%d", proxy_host, proxy_port)
    return stream, (bound_address, bound_port)


async def _greet(stream: stm.BufferedStream, auth: Optional[tuple[str, str]] = None) -> None:
    auth_methods = [AuthMethod.NO_AUTH]
    if auth:
        auth_methods.append(AuthMethod.PASSWD)

    greeting_request = GreetingRequest.greet(auth_methods=auth_methods)
    await greeting_request.serialize(stream)

    greeting_response = await GreetingResponse.deserialize(stream)
    if auth and greeting_response.auth_method is AuthMethod.PASSWD:
        if not await _authenticate(stream, auth):
            raise errors.AuthError("method not acceptable")

    elif greeting_response.auth_method is AuthMethod.NO_AUTH:
        logger.info("no authentication required")

    elif greeting_response.auth_method is AuthMethod.NOT_ACCEPTABLE:
        raise errors.AuthError("method not acceptable")

    else:
        raise errors.ProtocolError("unexpected auth method")


async def _authenticate(stream: stm.BufferedStream, auth: tuple[str, str]) -> bool:
    user, password = auth
    request = PasswordAuthRequest.with_requisites(user, password)
    await request.serialize(stream)

    response = await PasswordAuthResponse.deserialize(stream)
    if response.status is AuthStatus.SUCCESS:
        logger.info("socks server access granted")
        return True

    elif response.status is AuthStatus.REJECT:
        logger.info("socks server access denied")
        return False

    else:
        raise AssertionError("unreachable")


def _guess_address_type(address: str) -> Union[ip.IPv4Address, ip.IPv6Address, str]:
    try:
        return ip.IPv4Address(address)
    except ValueError:
        pass

    try:
        return ip.IPv6Address(address)
    except ValueError:
        pass

    return address


async def _tcp_connect(stream: stm.BufferedStream, host: str, port: int) -> None:
    address = _guess_address_type(host)
    connection_request = ConnectionRequest.connect(address=Address.with_address(address), port=port)
    await connection_request.serialize(stream)

    connection_response = await ConnectionResponse.deserialize(stream)
    if connection_response.status is not Status.GRANTED:
        raise errors.DestinationConnectionError(connection_response.status)


async def _tcp_bind(stream: stm.BufferedStream) -> tuple[Union[ip.IPv4Address, ip.IPv6Address, str], int]:
    connection_request = ConnectionRequest.bind(address=Address.with_address(ip.IPv4Address('0.0.0.0')), port=0)
    await connection_request.serialize(stream)

    connection_response = await ConnectionResponse.deserialize(stream)
    if connection_response.status is not Status.GRANTED:
        raise errors.DestinationConnectionError(connection_response.status)

    return connection_response.bound_address.address, connection_response.bound_port
