import enum


class ProtocolVersion(enum.IntEnum):
    """
    SOCKS protocol version.
    """

    # SOCKS4 protocol
    V4 = 0x04
    # SOCKS5 protocol
    V5 = 0x05
