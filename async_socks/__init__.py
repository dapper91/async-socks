"""
SOCKS protocol implementation.

See https://www.rfc-editor.org/rfc/rfc1928
"""

from . import errors, v4, v5
from .protocol import ProtocolVersion
