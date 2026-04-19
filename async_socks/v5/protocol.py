import dataclasses as dc
import enum
import ipaddress as ip
from typing import Iterable, Literal, Self, Union

from simio import stream as stm
from async_socks import errors
from async_socks.protocol import ProtocolVersion


class AuthMethod(enum.IntEnum):
    """
    Client authentication method.
    """

    # No authentication
    NO_AUTH = 0x00
    # GSSAPI (RFC 1961)
    GSSAPI = 0x01
    # Username/password (RFC 1929)
    PASSWD = 0x02

    # methods assigned by IANA

    # Challenge–Handshake Authentication Protocol
    CH_AUTH = 0x03
    # Challenge–Response Authentication Method
    CR_AUTH = 0x05
    # Secure Sockets Layer
    SSL = 0x06
    # NDS Authentication
    NDS_AUTH = 0x07
    # Multi-Authentication Framework
    MULTI_AUTH = 0x08
    # JSON Parameter Block
    JSON_PB = 0x09

    # no acceptable methods were offered
    NOT_ACCEPTABLE = 0xff


class Command(enum.IntEnum):
    """
    Socks5 protocol command.
    """

    # establish a TCP/IP stream connection
    TCP_CONN = 0x01
    # establish a TCP/IP port binding
    TCP_BIND = 0x02
    # associate a UDP port
    ASSOC_UDP = 0x03


@dc.dataclass(frozen=True)
class GreetingRequest:
    """
    Socks5 greeting request.
    """

    # SOCKS version (0x05)
    version: Literal[ProtocolVersion.V5]
    # Number of authentication methods supported
    auth_number: int
    # Authentication methods, 1 byte per method supported
    auth_methods: tuple[AuthMethod, ...]

    def __post_init__(self) -> None:
        if len(self.auth_methods) != self.auth_number:
            raise ValueError("auth methods length incorrect")

    @classmethod
    def greet(cls, auth_methods: Iterable[AuthMethod]) -> Self:
        auth_methods = tuple(auth_methods)

        return cls(
            version=ProtocolVersion.V5,
            auth_number=len(auth_methods),
            auth_methods=auth_methods,
        )

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            version = ProtocolVersion(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected protocol version") from e

        if version is not ProtocolVersion.V5:
            raise errors.ProtocolVersionNotSupported()

        try:
            auth_number = Command(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected command") from e

        auth_methods = tuple(
            AuthMethod(byte)
            for byte in await reader.read_exactly(auth_number)
        )

        return cls(version, auth_number, auth_methods)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.version.to_bytes())
        writer.feed(self.auth_number.to_bytes())
        for method in self.auth_methods:
            writer.feed(method.to_bytes())

        await writer.drain()


@dc.dataclass(frozen=True)
class GreetingResponse:
    # SOCKS version (0x05)
    version: Literal[ProtocolVersion.V5]
    # Chosen authentication method, or 0xFF if no acceptable methods were offered
    auth_method: AuthMethod

    @classmethod
    def greet(cls, auth_method: AuthMethod) -> Self:
        return cls(
            version=ProtocolVersion.V5,
            auth_method=auth_method,
        )

    @classmethod
    def not_acceptable(cls) -> Self:
        return cls(
            version=ProtocolVersion.V5,
            auth_method=AuthMethod.NOT_ACCEPTABLE,
        )

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            version = ProtocolVersion(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected protocol version") from e

        if version is not ProtocolVersion.V5:
            raise errors.ProtocolVersionNotSupported()

        try:
            auth_method = AuthMethod(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected auth method") from e

        return cls(version, auth_method)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.version.to_bytes())
        writer.feed(self.auth_method.to_bytes())
        await writer.drain()


class PasswordAuthVersion(enum.IntEnum):
    """
    Password authentication version.
    """

    V1 = 0x01


@dc.dataclass(frozen=True)
class PasswordAuthRequest:
    """
    Password authentication request.
    """

    # 0x01 for current version of username/password authentication
    version: PasswordAuthVersion
    # Username length
    identifier_length: int
    # Username as bytestring
    identifier: str
    # Password length
    password_length: int
    # Password as bytestring
    password: str

    def __post_init__(self) -> None:
        if len(self.identifier) != self.identifier_length:
            raise ValueError("identifier length incorrect")
        if len(self.password) != self.password_length:
            raise ValueError("password length incorrect")

    @classmethod
    def with_requisites(cls, identifier: str, password: str) -> Self:
        return cls(
            version=PasswordAuthVersion.V1,
            identifier_length=len(identifier),
            identifier=identifier,
            password_length=len(password),
            password=password,
        )

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            version = PasswordAuthVersion(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected password auth version") from e

        if version is not PasswordAuthVersion.V1:
            raise errors.ProtocolError("password authentication version not supported")

        identifier_length = int.from_bytes(await reader.read_exactly(1))
        identifier_data = await reader.read_exactly(identifier_length)
        try:
            identifier = identifier_data.decode()
        except UnicodeDecodeError as e:
            raise errors.ProtocolError("identifier decode error") from e

        password_length = int.from_bytes(await reader.read_exactly(1))
        password_data = await reader.read_exactly(password_length)
        try:
            password = password_data.decode()
        except UnicodeDecodeError as e:
            raise errors.ProtocolError("password decode error") from e

        return cls(version, identifier_length, identifier, password_length, password)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.version.to_bytes())
        writer.feed(self.identifier_length.to_bytes())
        writer.feed(self.identifier.encode())
        writer.feed(self.password_length.to_bytes())
        writer.feed(self.password.encode())

        await writer.drain()


class AuthStatus(enum.IntEnum):
    """
    Client authentication status.
    """

    SUCCESS = 0x01
    REJECT = 0xff


@dc.dataclass(frozen=True)
class PasswordAuthResponse:
    """
    Password authentication response.
    """

    # 0x01 for current version of username/password authentication
    version: PasswordAuthVersion
    # 0x00 success, otherwise failure, connection must be closed
    status: AuthStatus

    @classmethod
    def success(cls) -> Self:
        return cls(
            version=PasswordAuthVersion.V1,
            status=AuthStatus.SUCCESS,
        )

    @classmethod
    def reject(cls) -> Self:
        return cls(
            version=PasswordAuthVersion.V1,
            status=AuthStatus.REJECT,
        )

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            version = PasswordAuthVersion(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected password auth version") from e

        if version is not PasswordAuthVersion.V1:
            raise errors.ProtocolError("password authentication version not supported")

        try:
            status = AuthStatus(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected auth status") from e

        return cls(version, status)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.version.to_bytes())
        writer.feed(self.status.to_bytes())

        await writer.drain()


class AddressType(enum.IntEnum):
    # IPv4 address
    IPV4 = 0x01
    # Domain name
    DOMAIN = 0x03
    # IPv6 address
    IPV6 = 0x04


@dc.dataclass(frozen=True)
class Address:
    type: AddressType
    address: Union[ip.IPv4Address, ip.IPv6Address, str]

    @classmethod
    def with_address(cls, address: Union[ip.IPv4Address, ip.IPv6Address, str]) -> Self:
        if isinstance(address, ip.IPv4Address):
            address_type = AddressType.IPV4
        elif isinstance(address, ip.IPv6Address):
            address_type = AddressType.IPV6
        elif isinstance(address, str):
            address_type = AddressType.DOMAIN
        else:
            raise AssertionError("unreachable")

        return cls(
            type=address_type,
            address=address,
        )

    def __post_init__(self) -> None:
        if self.type is AddressType.IPV4 and not isinstance(self.address, ip.IPv4Address):
            raise ValueError("unexpected address type")
        elif self.type is AddressType.IPV6 and not isinstance(self.address, ip.IPv6Address):
            raise ValueError("unexpected address type")
        elif self.type is AddressType.DOMAIN and not isinstance(self.address, str):
            raise ValueError("unexpected address type")
        elif isinstance(self.address, str) and len(self.address) > 255:
            raise ValueError("domain address too long")

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            address_type = AddressType(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected address type") from e

        address: Union[ip.IPv4Address, ip.IPv6Address, str]
        if address_type is AddressType.IPV4:
            address = ip.IPv4Address(await reader.read_exactly(4))

        elif address_type is AddressType.IPV6:
            address = ip.IPv6Address(await reader.read_exactly(16))

        elif address_type is AddressType.DOMAIN:
            address_len = int.from_bytes(await reader.read_exactly(1))
            address_data = await reader.read_exactly(address_len)
            try:
                address = address_data.decode()
            except UnicodeDecodeError as e:
                raise errors.ProtocolError("address decode error") from e

        else:
            raise AssertionError("unreachable")

        return cls(address_type, address)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.type.to_bytes())
        if isinstance(self.address, ip.IPv4Address):
            writer.feed(self.address.packed)
        elif isinstance(self.address, ip.IPv6Address):
            writer.feed(self.address.packed)
        elif isinstance(self.address, str):
            writer.feed(len(self.address).to_bytes())
            writer.feed(self.address.encode())
        else:
            raise AssertionError("unreachable")

        await writer.drain()


@dc.dataclass(frozen=True)
class ConnectionRequest:
    """
    Socks5 connection request.
    """

    # SOCKS version number, 0x05 for this version
    version: Literal[ProtocolVersion.V5]
    # Command code
    command: Command
    # reserved, must be 0x00
    reserved: int
    # Destination address
    dst_address: Address
    # Destination port number
    dst_port: int

    def __post_init__(self) -> None:
        if self.reserved != 0x00:
            raise ValueError("reserved values must be 0x00")

    @classmethod
    def connect(cls, address: Address, port: int) -> Self:
        return cls(
            version=ProtocolVersion.V5,
            command=Command.TCP_CONN,
            reserved=0x00,
            dst_address=address,
            dst_port=port,
        )

    @classmethod
    def bind(cls, address: Address, port: int) -> Self:
        return cls(
            version=ProtocolVersion.V5,
            command=Command.TCP_BIND,
            reserved=0x00,
            dst_address=address,
            dst_port=port,
        )

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            version = ProtocolVersion(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected protocol version") from e

        if version is not ProtocolVersion.V5:
            raise errors.ProtocolVersionNotSupported()

        try:
            command = Command(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected command") from e

        reserved = int.from_bytes(await reader.read_exactly(1))
        if reserved != 0x00:
            raise errors.ProtocolError("unexpected reserved value")

        dst_address = await Address.deserialize(reader)
        dst_port = int.from_bytes(await reader.read_exactly(2))

        return cls(version, command, reserved, dst_address, dst_port)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.version.to_bytes())
        writer.feed(self.command.to_bytes())
        writer.feed(self.reserved.to_bytes())
        await self.dst_address.serialize(writer)
        writer.feed(self.dst_port.to_bytes(length=2))

        await writer.drain()


class Status(enum.IntEnum):
    # request granted
    GRANTED = 0x00
    # general failure
    FAILURE = 0x01
    # connection not allowed by ruleset
    RULESET_REJECT = 0x02
    # network unreachable
    NETWORK_UNREACHABLE = 0x03
    # host unreachable
    HOST_UNREACHABLE = 0x04
    # connection refused by destination host
    CONNECTION_REFUSED = 0x05
    # TTL expired
    TTL_EXPIRED = 0x06
    # command not supported / protocol error
    PROTOCOL_ERROR = 0x07
    # address type not supported
    ADDRESS_NOT_SUPPORTED = 0x08


@dc.dataclass(frozen=True)
class ConnectionResponse:
    """
    Socks5 connection response.
    """

    # SOCKS version (0x05)
    version: Literal[ProtocolVersion.V5]
    # Status code
    status: Status
    # reserved, must be 0x00
    reserved: int
    # Server bound address
    bound_address: Address
    # Server bound port number
    bound_port: int

    def __post_init__(self) -> None:
        if self.reserved != 0x00:
            raise ValueError("reserved values must be 0x00")

    @classmethod
    def with_status(cls, status: Status, address: Address, port: int) -> Self:
        return cls(
            version=ProtocolVersion.V5,
            status=status,
            reserved=0x00,
            bound_address=address,
            bound_port=port,
        )

    @classmethod
    async def deserialize(cls, reader: stm.BufferedStreamReader) -> Self:
        try:
            version = ProtocolVersion(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected protocol version") from e

        if version is not ProtocolVersion.V5:
            raise errors.ProtocolVersionNotSupported()

        try:
            status = Status(int.from_bytes(await reader.read_exactly(1)))
        except ValueError as e:
            raise errors.ProtocolError("unexpected status") from e

        reserved = int.from_bytes(await reader.read_exactly(1))
        if reserved != 0x00:
            raise errors.ProtocolError("unexpected reserved value")

        bound_address = await Address.deserialize(reader)
        bound_port = int.from_bytes(await reader.read_exactly(2))

        return cls(version, status, reserved, bound_address, bound_port)

    async def serialize(self, writer: stm.BufferedStreamWriter) -> None:
        writer.feed(self.version.to_bytes())
        writer.feed(self.status.to_bytes())
        writer.feed(self.reserved.to_bytes())
        await self.bound_address.serialize(writer)
        writer.feed(self.bound_port.to_bytes(length=2))

        await writer.drain()
