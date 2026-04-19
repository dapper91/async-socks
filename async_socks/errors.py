"""
SOCKS protocol errors.
"""


class BaseError(Exception):
    """
    Base package error.
    """


class ProtocolError(BaseError, ValueError):
    """
    Protocol error.
    """


class ProtocolVersionNotSupported(ProtocolError):
    """
    Protocol version not supported.
    """


class AuthError(BaseError):
    """
    Authentication error.
    """


class DestinationConnectionError(BaseError):
    """
    Socks server destination connection error.
    """
