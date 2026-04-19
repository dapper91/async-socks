import ipaddress as ip
import logging
import socket as sc

from simio import stream as stm, net
from async_socks import errors

from .protocol import ReplyStatus, Request, Response

logger = logging.getLogger(__package__)


async def open_tcp_stream(
        address: ip.IPv4Address,
        port: int,
        proxy: tuple[str, int],
        user_id: str = "",
        proxy_address_family: sc.AddressFamily = sc.AF_INET,
) -> stm.BufferedStream:
    """
    Establishes a tcp connection to the remove host through SOCKS4 proxy server.

    :param address: address to connect to
    :param port: port to connect to
    :param proxy: socks proxy address
    :param user_id: user identifier
    :param proxy_address_family: proxy address family
    :return: proxied tcp stream
    """

    proxy_host, proxy_port = proxy
    logger.info("connecting to socks server %s:%d ...", proxy_host, proxy_port)

    async with await net.open_tcp_stream(proxy_host, proxy_port, proxy_address_family) as tcp_stream:
        stream = stm.BufferedStream(tcp_stream)

        request = Request.connect(host=address, port=port, user_id=user_id)
        await request.serialize(stream)

        response = await Response.deserialize(stream)
        if response.reply is not ReplyStatus.GRANTED:
            logger.info("socks server access denied")
            raise errors.AuthError()
        else:
            logger.info("socks server access granted")

    logging.info("connected to server %s:%d", proxy_host, proxy_port)
    return stream


async def bind(
        proxy: tuple[str, int],
        user_id: str = "",
        proxy_address_family: sc.AddressFamily = sc.AF_INET,
) -> tuple[stm.BufferedStream, tuple[ip.IPv4Address, int]]:
    """
    Binds a socket on SOCKS proxy server side and returns a stream connected to it.

    :param proxy: socks proxy address
    :param user_id: user identifier
    :param proxy_address_family: proxy address family
    :return: socket tcp stream, host/port the proxy server socket is bound to
    """

    proxy_host, proxy_port = proxy
    logger.info("binding to socks server %s:%d ...", proxy_host, proxy_port)

    async with await net.open_tcp_stream(proxy_host, proxy_port, proxy_address_family) as tcp_stream:
        stream = stm.BufferedStream(tcp_stream)

        request = Request.bind(host=ip.IPv4Address('0.0.0.0'), port=0, user_id=user_id)
        await request.serialize(stream)

        response = await Response.deserialize(stream)
        if response.reply is not ReplyStatus.GRANTED:
            logger.info("socks server access denied")
            raise errors.AuthError()
        else:
            logger.info("socks server access granted")

    logging.info("bound to server %s:%d", proxy_host, proxy_port)
    return stream, (response.dst_ip, response.dst_port)
