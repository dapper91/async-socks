import ipaddress as ip

from antidpi.io import BufferedStreamReader, BufferedStreamWriter
from antidpi.socks import ProtocolVersion, v4, v5
from tests import utils


async def test_socks4_request_deserialization():
    data = bytearray([0x04, 0x01, 0x00, 0x50, 0x42, 0x66, 0x07, 0x63, 0x46, 0x72, 0x65, 0x64, 0x00])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_request = await v4.Request.deserialize(BufferedStreamReader(stream))
    expected_request = v4.Request(
        version=ProtocolVersion.V4,
        command=v4.Command.TCP_CONN,
        dst_port=80,
        dst_ip=ip.IPv4Address("66.102.7.99"),
        user_id="Fred",
    )
    assert actual_request == expected_request

    stream = utils.MemoryStream()
    await expected_request.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks4_response_deserialization():
    data = bytearray([0x00, 0x5A, 0x00, 0x50, 0x42, 0x66, 0x07, 0x63])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_response = await v4.Response.deserialize(BufferedStreamReader(stream))
    expected_response = v4.Response(
        version=v4.ReplyVersion.V0,
        reply=v4.ReplyStatus.GRANTED,
        dst_port=80,
        dst_ip=ip.IPv4Address("66.102.7.99"),
    )
    assert actual_response == expected_response

    stream = utils.MemoryStream()
    await expected_response.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_greeting_request_deserialization():
    data = bytearray([0x05, 0x02, 0x01, 0x02])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_request = await v5.GreetingRequest.deserialize(BufferedStreamReader(stream))
    expected_request = v5.GreetingRequest(
        version=ProtocolVersion.V5,
        auth_number=2,
        auth_methods=(
            v5.AuthMethod.GSSAPI,
            v5.AuthMethod.PASSWD,
        ),
    )
    assert actual_request == expected_request

    stream = utils.MemoryStream()
    await expected_request.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_greeting_response_deserialization():
    data = bytearray([0x05, 0x02])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_response = await v5.GreetingResponse.deserialize(BufferedStreamReader(stream))
    expected_response = v5.GreetingResponse(
        version=ProtocolVersion.V5,
        auth_method=v5.AuthMethod.PASSWD,
    )
    assert actual_response == expected_response

    stream = utils.MemoryStream()
    await expected_response.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_password_request_deserialization():
    data = bytearray([0x01, 0x04, 0x75, 0x73, 0x65, 0x72, 0x08, 0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_request = await v5.PasswordAuthRequest.deserialize(BufferedStreamReader(stream))
    expected_request = v5.PasswordAuthRequest.with_requisites(
        identifier="user",
        password="password",
    )
    assert actual_request == expected_request

    stream = utils.MemoryStream()
    await expected_request.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_password_response_deserialization():
    data = bytearray([0x01, 0x01])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_response = await v5.PasswordAuthResponse.deserialize(BufferedStreamReader(stream))
    expected_response = v5.PasswordAuthResponse(
        version=v5.PasswordAuthVersion.V1,
        status=v5.AuthStatus.SUCCESS,
    )
    assert actual_response == expected_response

    stream = utils.MemoryStream()
    await expected_response.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_ipv4_address_deserialization():
    data = bytearray([0x01, 0x42, 0x66, 0x07, 0x63])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_address = await v5.Address.deserialize(BufferedStreamReader(stream))
    expected_address = v5.Address(
        type=v5.AddressType.IPV4,
        address=ip.IPv4Address("66.102.7.99"),
    )
    assert actual_address == expected_address

    stream = utils.MemoryStream()
    await expected_address.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_ipv6_address_deserialization():
    data = bytearray(
        [0x04, 0x26, 0x07, 0xf8, 0xb0, 0x40, 0x06, 0x08, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0xe],
    )
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_address = await v5.Address.deserialize(BufferedStreamReader(stream))
    expected_address = v5.Address(
        type=v5.AddressType.IPV6,
        address=ip.IPv6Address("2607:f8b0:4006:80b::200e"),
    )
    assert actual_address == expected_address

    stream = utils.MemoryStream()
    await expected_address.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_domain_address_deserialization():
    data = bytearray(
        [0x03, 0x0a, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d],
    )
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_address = await v5.Address.deserialize(BufferedStreamReader(stream))
    expected_address = v5.Address(
        type=v5.AddressType.DOMAIN,
        address="google.com",
    )
    assert actual_address == expected_address

    stream = utils.MemoryStream()
    await expected_address.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_connection_request_deserialization():
    data = bytearray([0x05, 0x01, 0x00, 0x01, 0x42, 0x66, 0x07, 0x63, 0x00, 0x50])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_request = await v5.ConnectionRequest.deserialize(BufferedStreamReader(stream))
    expected_request = v5.ConnectionRequest(
        version=ProtocolVersion.V5,
        command=v5.Command.TCP_CONN,
        reserved=0x00,
        dst_address=v5.Address(
            type=v5.AddressType.IPV4,
            address=ip.IPv4Address("66.102.7.99"),
        ),
        dst_port=80,
    )
    assert actual_request == expected_request

    stream = utils.MemoryStream()
    await expected_request.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data


async def test_socks5_connection_response_deserialization():
    data = bytearray([0x05, 0x00, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0x01, 0x00, 0x50])
    stream = utils.MemoryStream()
    await stream.write_all(data)

    actual_response = await v5.ConnectionResponse.deserialize(BufferedStreamReader(stream))
    expected_response = v5.ConnectionResponse(
        version=ProtocolVersion.V5,
        status=v5.Status.GRANTED,
        reserved=0x00,
        bound_address=v5.Address(
            type=v5.AddressType.IPV4,
            address=ip.IPv4Address("192.168.0.1"),
        ),
        bound_port=80,
    )
    assert actual_response == expected_response

    stream = utils.MemoryStream()
    await expected_response.serialize(BufferedStreamWriter(stream))
    assert await stream.read(len(data)) == data
