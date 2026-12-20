# -*- coding: utf-8 -*-
"""Base transport interfaces, shared errors, binary/content-type helpers & cookie serialization."""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Mapping

from ..models import (
    CookieItem,
    DEFAULT_USER_AGENT,
    MAX_RESPONSE_BYTES,
    cookie_matches_host,
)

_BINARY_CONTENT_PREFIXES = (
    "application/pdf",
    "application/octet-stream",
    "application/x-bittorrent",
    "application/zip",
    "image/",
    "video/",
    "audio/",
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
    content_type: str = "text/html"


def normalize_content_type(raw_header: str | None) -> tuple[str, str | None]:
    """Split Content-Type header into (media_type, charset)."""
    raw = (raw_header or "").strip()
    if not raw:
        return "text/html", None
    parts = [p.strip() for p in raw.split(";")]
    media_type = (parts[0] or "text/html").lower()
    charset: str | None = None
    for part in parts[1:]:
        if part.lower().startswith("charset="):
            charset = part.split("=", 1)[1].strip().strip('"').strip("'")
            break
    return media_type, charset


def is_binary_content_type(media_type: str) -> bool:
    low = (media_type or "").strip().lower()
    return any(low.startswith(prefix) for prefix in _BINARY_CONTENT_PREFIXES)


def decode_or_b64_body(
    raw_bytes: bytes,
    raw_content_type: str | None,
    charset_hint: str | None = None,
) -> tuple[str, str]:
    """Return (media_type, decoded_or_base64_body) without corrupting binary/PDF payloads."""
    media_type, parsed_charset = normalize_content_type(raw_content_type)
    if is_binary_content_type(media_type):
        return media_type, base64.b64encode(raw_bytes).decode("ascii")
    encoding = parsed_charset or charset_hint or "utf-8"
    try:
        return media_type, raw_bytes.decode(encoding, errors="replace")
    except LookupError:
        return media_type, raw_bytes.decode("utf-8", errors="replace")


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
        doh_resolver=None,
    ) -> TransportResult:
        raise NotImplementedError
