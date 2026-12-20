# -*- coding: utf-8 -*-
"""100% pure-Python HTTP transports (native HTTP/2 + stdlib HTTP/1.1 + optional upstream relay)."""
from .base import (
    BaseTransport,
    TransportConnectionError,
    TransportError,
    TransportProxyError,
    TransportResult,
    TransportSSLError,
    TransportTimeoutError,
    decode_or_b64_body,
    is_binary_content_type,
)
from .h2_transport import H2Transport
from .stdlib_transport import StdlibTransport
from .upstream_transport import UpstreamTransport

__all__ = [
    "BaseTransport",
    "TransportResult",
    "TransportError",
    "TransportTimeoutError",
    "TransportConnectionError",
    "TransportProxyError",
    "TransportSSLError",
    "H2Transport",
    "StdlibTransport",
    "UpstreamTransport",
    "decode_or_b64_body",
    "is_binary_content_type",
]
