# -*- coding: utf-8 -*-
"""Guarded pure-Python httpx + h2 HTTP/2 fallback transport."""
from __future__ import annotations

import ssl
import threading
from typing import Any, Callable

from ..models import (
    CookieItem,
    DEFAULT_USER_AGENT,
    MAX_RESPONSE_BYTES,
    normalize_domain,
)
from .base import (
    BaseTransport,
    TransportConnectionError,
    TransportError,
    TransportProxyError,
    TransportResult,
    TransportSSLError,
    TransportTimeoutError,
    extract_cookie_rest_attrs,
)

_PROBE_LOCK = threading.Lock()
_PROBED = False
_HTTPX: Any = None
_H2_AVAILABLE = False


def _reset_probe_cache() -> None:
    global _PROBED, _HTTPX, _H2_AVAILABLE
    with _PROBE_LOCK:
        _PROBED = False
        _HTTPX = None
        _H2_AVAILABLE = False


def _load_httpx() -> tuple[Any, bool]:
    global _PROBED, _HTTPX, _H2_AVAILABLE
    if _PROBED:
        return _HTTPX, _H2_AVAILABLE
    with _PROBE_LOCK:
        if _PROBED:
            return _HTTPX, _H2_AVAILABLE
        try:
            import httpx  # type: ignore[import-not-found]
            _HTTPX = httpx
            try:
                import h2  # noqa: F401  # type: ignore[import-not-found]
                _H2_AVAILABLE = True
            except (ImportError, OSError, RuntimeError):
                _H2_AVAILABLE = False
        except (ImportError, OSError, RuntimeError):
            _HTTPX = None
            _H2_AVAILABLE = False
        finally:
            _PROBED = True
    return _HTTPX, _H2_AVAILABLE


class HttpxTransport(BaseTransport):
    """Pure-Python HTTP/2 fallback transport using httpx + h2 when installed."""

    name = "httpx"

    def __init__(self, log_fn: Callable[[str, str], None] | None = None) -> None:
        self._log = log_fn

    def is_available(self) -> bool:
        httpx_mod, _ = _load_httpx()
        return httpx_mod is not None

    def is_http2_available(self) -> bool:
        httpx_mod, h2_ok = _load_httpx()
        return httpx_mod is not None and h2_ok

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
        httpx_mod, h2_ok = _load_httpx()
        if httpx_mod is None:
            raise TransportError("httpx transport is not available")

        req_headers = dict(headers or {})
        ua = ""
        for k, v in req_headers.items():
            if k.lower() == "user-agent":
                ua = v
                break
        if not ua:
            ua = DEFAULT_USER_AGENT
            req_headers["User-Agent"] = ua

        cookie_dict = {item.name: item.value for item in (cookies or []) if item.name}
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_ctx.load_default_certs()

        client_kwargs: dict[str, Any] = {
            "http2": h2_ok,
            "verify": ssl_ctx,
            "timeout": float(timeout_s),
            "follow_redirects": True,
            "max_redirects": 10,
        }
        if proxy:
            client_kwargs["proxy"] = proxy

        try:
            with httpx_mod.Client(**client_kwargs) as client:
                stream_kwargs: dict[str, Any] = {
                    "headers": req_headers,
                    "cookies": cookie_dict or None,
                }
                if method.upper() == "POST" and post_data is not None:
                    stream_kwargs["content"] = post_data.encode("utf-8")

                with client.stream(method.upper(), url, **stream_kwargs) as resp:
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        if not chunk:
                            continue
                        remaining = max_bytes - total
                        if remaining <= 0:
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total += remaining
                            break
                        chunks.append(chunk)
                        total += len(chunk)

                    raw_bytes = b"".join(chunks)
                    encoding = getattr(resp, "encoding", None) or "utf-8"
                    try:
                        body = raw_bytes.decode(encoding, errors="replace")
                    except LookupError:
                        body = raw_bytes.decode("utf-8", errors="replace")

                    final_url = str(getattr(resp, "url", url) or url)
                    status_code = int(getattr(resp, "status_code", 0) or 0)
                    resp_headers = {str(k): str(v) for k, v in dict(resp.headers).items()}

                    extracted: list[CookieItem] = []
                    jar = getattr(resp.cookies, "jar", None)
                    fallback_domain = normalize_domain(final_url)
                    if jar is not None:
                        for ck in jar:
                            if not getattr(ck, "name", ""):
                                continue
                            rest = getattr(ck, "_rest", None) or getattr(ck, "rest", None)
                            http_only, same_site = extract_cookie_rest_attrs(rest)
                            extracted.append(
                                CookieItem(
                                    name=ck.name,
                                    value=str(ck.value or ""),
                                    domain=str(ck.domain or fallback_domain),
                                    path=str(ck.path or "/"),
                                    expires=int(ck.expires or 0),
                                    httpOnly=http_only,
                                    secure=bool(ck.secure),
                                    sameSite=same_site,
                                )
                            )
                    else:
                        for name, value in dict(resp.cookies).items():
                            extracted.append(
                                CookieItem(name=str(name), value=str(value), domain=fallback_domain, path="/")
                            )

                    return TransportResult(
                        url=final_url,
                        status=status_code,
                        headers=resp_headers,
                        body=body,
                        cookies=extracted,
                        user_agent=ua,
                        transport_name=self.name,
                    )
        except Exception as exc:
            name = exc.__class__.__name__
            if "Timeout" in name:
                raise TransportTimeoutError(f"httpx request timed out: {exc}") from exc
            if "Proxy" in name:
                raise TransportProxyError(f"httpx proxy error: {exc}") from exc
            if "SSL" in name or isinstance(exc, ssl.SSLError):
                raise TransportSSLError(f"httpx SSL error: {exc}") from exc
            if "Connect" in name or "Network" in name:
                raise TransportConnectionError(f"httpx connection error: {exc}") from exc
            raise TransportError(f"httpx error ({name}): {exc}") from exc
