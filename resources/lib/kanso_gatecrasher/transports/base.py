# -*- coding: utf-8 -*-
"""Base transport interfaces, shared errors, and cookie serialization helpers."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

from ..models import (
    CookieItem,
    DEFAULT_USER_AGENT,
    MAX_RESPONSE_BYTES,
    cookie_matches_host,
)


class TransportError(RuntimeError):
    """Base error raised by HTTP transports."""


class TransportTimeoutError(TransportError):
    """Request timed out."""


class TransportConnectionError(TransportError):
    """Network or DNS connection error."""


class TransportProxyError(TransportError):
    """Proxy connection or authentication failure."""


class TransportSSLError(TransportError):
    """TLS/SSL handshake or certificate verification failure."""


@dataclass
class TransportResult:
    url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    cookies: list[CookieItem] = field(default_factory=list)
    user_agent: str = DEFAULT_USER_AGENT
    transport_name: str = "stdlib"


def build_cookie_header(cookies: list[CookieItem], target_host: str) -> str:
    """Build a Cookie request header for cookies matching target_host."""
    pairs: list[str] = []
    seen: set[str] = set()
    for item in cookies:
        if not item.name or not cookie_matches_host(item.domain, target_host):
            continue
        if item.name in seen:
            continue
        seen.add(item.name)
        pairs.append(f"{item.name}={item.value}")
    return "; ".join(pairs)


def extract_cookie_rest_attrs(rest: Mapping[str, object] | None) -> tuple[bool, str]:
    """Extract HttpOnly and SameSite attributes case-insensitively from cookie.rest."""
    if not isinstance(rest, Mapping):
        return False, ""
    http_only = False
    same_site = ""
    for raw_key, raw_val in rest.items():
        key = str(raw_key).lower().replace("-", "_")
        if key in ("httponly", "http_only"):
            if raw_val is None or raw_val == "":
                http_only = True
            elif isinstance(raw_val, bool):
                http_only = raw_val
            else:
                http_only = str(raw_val).strip().lower() not in ("false", "0", "no")
        elif key == "samesite":
            same_site = str(raw_val or "").strip()
    return http_only, same_site


class BaseTransport:
    """Abstract base class for Gatecrasher HTTP transports."""

    name: str = "base"

    def is_available(self) -> bool:
        return False

    def fetch(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        cookies: list[CookieItem] | None = None,
        post_data: str | None = None,
        timeout_s: float = 30.0,
        proxy: str | None = None,
        browser_profile: str = "chrome",
        max_bytes: int = MAX_RESPONSE_BYTES,
    ) -> TransportResult:
        raise NotImplementedError
