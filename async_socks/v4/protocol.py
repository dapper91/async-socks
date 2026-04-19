import dataclasses as dc
import enum
import ipaddress as ip
from typing import Literal, Self

from simio import stream as stm
from async_socks import errors
from async_socks.protocol import ProtocolVersion


class Command(enum.IntEnum):
    """
    Client command.
    """

    # establish a TCP/IP stream connection
    TCP_CONN = 0x01
    # establish a TCP/IP port binding
    TCP_BIND = 0x02


@dc.dataclass(frozen=True)
class Request:
    """
    Socks4 connection request.
    """

    # SOCKS version number, 0x04 for this version
    version: Literal[ProtocolVersion.V4]
    # Command code
    command: Command
    # Destination port number
    dst_port: int
    # Destination IPv4 address
    dst_ip: ip.IPv4Address
    # The User ID string
    user_id: str

    @classmethod
    def connect(cls, host: ip.IPv4Address, port: int, user_id: str) -> Self:
        return cls(
            version=ProtocolVersion.V4,
            command=Command.TCP_CONN,
            dst_port=port,
            dst_ip=host,
            user_id=user_id,
        )

    @classmethod
    def bind(cls, host: ip.IPv4Address, port: int, user_id: str) -> Self:
        return cls(
            version=ProtocolVersion.V4,
            command=Command.TCP_BIND,
            dst_port=port,
            dst_ip=host,
            user_id=user_id,
        )

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            version = ProtocolVersion(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected protocol version") from e

        if version is not ProtocolVersion.V4:
            raise errors.ProtocolVersionNotSupported()

        try:
            command = Command(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected command") from e

        dst_port = int.from_bytes(await reader.read_exactly(2))
        dst_ip = ip.IPv4Address(await reader.read_exactly(4))

        try:
            user_id = (await reader.read_until(b'\x00')).removesuffix(b'\x00').decode('utf8')
        except UnicodeDecodeError as e:
            raise errors.ProtocolError("user_id decode error") from e

        return cls(version, command, dst_port, dst_ip, user_id)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.version.to_bytes())
        writer.feed(self.command.to_bytes())
        writer.feed(self.dst_port.to_bytes(length=2))
        writer.feed(self.dst_ip.packed)

        writer.feed(self.user_id.encode())
        writer.feed(b'\x00')

        await writer.drain()


class ReplyVersion(enum.IntEnum):
    """
    Reply version.
    """

    V0 = 0x00


class ReplyStatus(enum.IntEnum):
    """
    Reply status.
    """

    # Request granted
    GRANTED = 0x5a
    # Request rejected or failed
    REJECTED = 0x5b
    # Request failed because client is not running identd (or not reachable from server)
    IDENTD_FAILED = 0x5c
    # Request failed because client's identd could not confirm the user ID in the request
    IDENTD_NOT_CONFIRMED = 0x5d


@dc.dataclass(frozen=True)
class Response:
    """
    Socks4 connection response.
    """

    # Reply version (a null byte)
    version: ReplyVersion
    # Reply code
    reply: ReplyStatus
    # Destination port number, meaningful if granted in BIND, should otherwise be ignored
    dst_port: int
    # Destination IPv4 address. Together with DSTPORT the ip:port the client should bind to
    dst_ip: ip.IPv4Address

    @classmethod
    def with_status(cls, status: ReplyStatus, host: ip.IPv4Address = ip.IPv4Address(0), port: int = 0) -> Self:
        return cls(
            version=ReplyVersion.V0,
            reply=status,
            dst_port=port,
            dst_ip=host,
        )

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            version = ReplyVersion(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected protocol version") from e

        if version is not ReplyVersion.V0:
            raise errors.ProtocolError("reply version not supported")

        try:
            reply = ReplyStatus(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected reply status") from e

        dst_port = int.from_bytes(await reader.read_exactly(2))
        dst_ip = ip.IPv4Address(await reader.read_exactly(4))

        return cls(version, reply, dst_port, dst_ip)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.version.to_bytes())
        writer.feed(self.reply.to_bytes())
        writer.feed(self.dst_port.to_bytes(length=2))
        writer.feed(self.dst_ip.packed)

        await writer.drain()
