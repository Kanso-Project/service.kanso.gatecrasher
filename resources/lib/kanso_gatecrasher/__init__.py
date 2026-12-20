# -*- coding: utf-8 -*-
"""Kanso Gatecrasher Service — Cross-OS pure-Python library, /v1 proxy & Session Vault."""
from .models import CookieItem, GatecrasherRequest, GatecrasherResponse, SessionBundle, VERSION
from .router import Client, RequestRouter, RouterConfig, fetch_request
from .server import GatecrasherHTTPServer, create_server
from .vault import SessionVault

__version__ = VERSION

__all__ = [
    "__version__",
    "VERSION",
    "Client",
    "RequestRouter",
    "RouterConfig",
    "SessionVault",
    "SessionBundle",
    "CookieItem",
    "GatecrasherRequest",
    "GatecrasherResponse",
    "GatecrasherHTTPServer",
    "create_server",
    "fetch_request",
]
