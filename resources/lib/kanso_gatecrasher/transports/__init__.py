# -*- coding: utf-8 -*-
"""Pluggable HTTP transports for kanso_gatecrasher."""
from .base import (
    BaseTransport,
    TransportConnectionError,
    TransportError,
    TransportProxyError,
    TransportResult,
    TransportSSLError,
    TransportTimeoutError,
)
from .curl_cffi_transport import CurlCffiTransport, select_impersonate_profile
from .httpx_transport import HttpxTransport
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
    "CurlCffiTransport",
    "HttpxTransport",
    "StdlibTransport",
    "UpstreamTransport",
    "select_impersonate_profile",
]
