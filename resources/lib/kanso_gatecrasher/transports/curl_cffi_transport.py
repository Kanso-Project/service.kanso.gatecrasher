# -*- coding: utf-8 -*-
"""Guarded curl_cffi HTTP transport with Android ARM noexec/dlopen safety."""
from __future__ import annotations

import re
import threading
from typing import Any, Callable

from ..models import (
    CookieItem,
    DEFAULT_USER_AGENT,
    MAX_RESPONSE_BYTES,
    infer_browser_profile,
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
_CFFI_REQUESTS: Any = None
_CFFI_EXCEPTIONS: Any = None
_PROBE_ERROR: str = ""

_CHROME_VER_RE = re.compile(r"chrome/(\d+)", re.IGNORECASE)
_EDGE_VER_RE = re.compile(r"edg/(\d+)", re.IGNORECASE)
_FIREFOX_VER_RE = re.compile(r"firefox/(\d+)", re.IGNORECASE)
_SAFARI_VER_RE = re.compile(r"version/(\d+)\.(\d+)", re.IGNORECASE)
_CH_UA_VER_RE = re.compile(r'"(?:Google Chrome|Chromium|Microsoft Edge)";v="(\d+)"', re.IGNORECASE)

_FAMILY_ALIASES = frozenset({"chrome", "firefox", "safari", "edge", "chrome_android", "safari_ios"})


def _reset_probe_cache() -> None:
    """Reset module probe cache (for unit tests simulating Android ImportError/OSError)."""
    global _PROBED, _CFFI_REQUESTS, _CFFI_EXCEPTIONS, _PROBE_ERROR
    with _PROBE_LOCK:
        _PROBED = False
        _CFFI_REQUESTS = None
        _CFFI_EXCEPTIONS = None
        _PROBE_ERROR = ""


def _load_curl_cffi(log_fn: Callable[[str, str], None] | None = None) -> tuple[Any, Any]:
    """Lazily load curl_cffi.requests inside a strict guard for Android ARM safety."""
    global _PROBED, _CFFI_REQUESTS, _CFFI_EXCEPTIONS, _PROBE_ERROR
    if _PROBED:
        return _CFFI_REQUESTS, _CFFI_EXCEPTIONS
    with _PROBE_LOCK:
        if _PROBED:
            return _CFFI_REQUESTS, _CFFI_EXCEPTIONS
        try:
            from curl_cffi import requests as cffi_requests  # type: ignore[import-not-found]
            from curl_cffi.requests import exceptions as cffi_exceptions  # type: ignore[import-not-found]
            _CFFI_REQUESTS = cffi_requests
            _CFFI_EXCEPTIONS = cffi_exceptions
            _PROBE_ERROR = ""
            if log_fn:
                log_fn("curl_cffi transport loaded and available.", "info")
        except (ImportError, OSError, RuntimeError) as exc:
            _CFFI_REQUESTS = None
            _CFFI_EXCEPTIONS = None
            _PROBE_ERROR = f"{type(exc).__name__}: {exc}"
            if log_fn:
                log_fn(
                    f"curl_cffi unavailable ({type(exc).__name__}); falling back to pure-Python transport.",
                    "info",
                )
        finally:
            _PROBED = True
    return _CFFI_REQUESTS, _CFFI_EXCEPTIONS


def _get_supported_browser_types(cffi_requests: Any) -> set[str]:
    supported: set[str] = set()
    browser_type = getattr(cffi_requests, "BrowserType", None)
    if browser_type is not None:
        try:
            for member in browser_type:
                val = getattr(member, "value", str(member))
                if isinstance(val, str):
                    supported.add(val)
        except TypeError:
            pass
    return supported


def _family_alias(profile: str) -> str:
    low = (profile or "chrome").lower()
    if low.startswith("edge"):
        return "edge"
    if low.startswith("firefox"):
        return "firefox"
    if low.startswith("safari") and "ios" in low:
        return "safari_ios"
    if low.startswith("safari"):
        return "safari"
    if low.startswith("chrome") and "android" in low:
        return "chrome_android"
    return "chrome"


def select_impersonate_profile(
    user_agent: str = "",
    sec_ch_ua: str = "",
    browser_profile: str = "",
    cffi_requests: Any = None,
) -> tuple[str, str]:
    """Select (target_profile, family_fallback) dynamically aligned with curl_cffi.BrowserType."""
    family = _family_alias(browser_profile or infer_browser_profile(user_agent, sec_ch_ua))
    supported = _get_supported_browser_types(cffi_requests) if cffi_requests is not None else set()

    if not supported:
        # Without runtime BrowserType enum introspection, prefer safe family alias
        return family, family

    major: int | None = None
    if family == "edge":
        m = _EDGE_VER_RE.search(user_agent or "") or _CH_UA_VER_RE.search(sec_ch_ua or "")
        major = int(m.group(1)) if m else None
        candidates = sorted(
            (int(t[4:]), t) for t in supported if t.startswith("edge") and t[4:].isdigit()
        )
    elif family == "firefox":
        m = _FIREFOX_VER_RE.search(user_agent or "")
        major = int(m.group(1)) if m else None
        candidates = sorted(
            (int(t[7:]), t) for t in supported if t.startswith("firefox") and t[7:].isdigit()
        )
    elif family == "chrome_android":
        m = _CHROME_VER_RE.search(user_agent or "") or _CH_UA_VER_RE.search(sec_ch_ua or "")
        major = int(m.group(1)) if m else None
        candidates = sorted(
            (int(t[6:-8]), t)
            for t in supported
            if t.startswith("chrome") and t.endswith("_android") and t[6:-8].isdigit()
        )
    elif family in ("safari", "safari_ios"):
        m = _SAFARI_VER_RE.search(user_agent or "")
        if m:
            major = int(f"{m.group(1)}{m.group(2)}")
        is_ios = family == "safari_ios"
        candidates = []
        for t in supported:
            if not t.startswith("safari"):
                continue
            if is_ios and not t.endswith("_ios"):
                continue
            if not is_ios and t.endswith("_ios"):
                continue
            digits = re.sub(r"\D", "", t)
            if digits:
                candidates.append((int(digits), t))
        candidates.sort()
    else:
        m = _CHROME_VER_RE.search(user_agent or "") or _CH_UA_VER_RE.search(sec_ch_ua or "")
        major = int(m.group(1)) if m else None
        candidates = sorted(
            (int(t[6:]), t)
            for t in supported
            if t.startswith("chrome") and t[6:].isdigit()
        )

    if major is not None and candidates:
        # Exact match or nearest lower supported version
        exact = [t for ver, t in candidates if ver == major]
        if exact:
            return exact[0], family
        lower = [t for ver, t in candidates if ver <= major]
        if lower:
            return lower[-1], family
        return candidates[0][1], family

    return family, family


def _extract_cookies_from_response(resp: Any, fallback_domain: str) -> list[CookieItem]:
    items: list[CookieItem] = []
    cookies_obj = getattr(resp, "cookies", None)
    if cookies_obj is None:
        return items

    jar = getattr(cookies_obj, "jar", None)
    if jar is not None:
        for ck in jar:
            name = getattr(ck, "name", "") or ""
            if not name:
                continue
            rest = getattr(ck, "_rest", None)
            if rest is None:
                rest = getattr(ck, "rest", None)
            http_only, same_site = extract_cookie_rest_attrs(rest)
            items.append(
                CookieItem(
                    name=name,
                    value=str(getattr(ck, "value", "") or ""),
                    domain=str(getattr(ck, "domain", "") or fallback_domain),
                    path=str(getattr(ck, "path", "/") or "/"),
                    expires=int(getattr(ck, "expires", 0) or 0),
                    httpOnly=http_only,
                    secure=bool(getattr(ck, "secure", False)),
                    sameSite=same_site,
                )
            )
        return items

    # Fallback mapping iteration if custom/mocked Cookies object lacks .jar
    try:
        for name, value in dict(cookies_obj).items():
            if name:
                items.append(
                    CookieItem(name=str(name), value=str(value), domain=fallback_domain, path="/")
                )
    except Exception:
        pass
    return items


def _read_bounded_response(resp: Any, max_bytes: int) -> str:
    """Read response body using streaming chunks capped at max_bytes (C-37 safety)."""
    chunks: list[bytes] = []
    total = 0
    iter_content = getattr(resp, "iter_content", None)
    if callable(iter_content):
        for chunk in iter_content(chunk_size=65536):
            if not chunk:
                continue
            raw = chunk if isinstance(chunk, (bytes, bytearray)) else str(chunk).encode("utf-8", errors="replace")
            remaining = max_bytes - total
            if remaining <= 0:
                break
            if len(raw) > remaining:
                chunks.append(bytes(raw[:remaining]))
                total += remaining
                break
            chunks.append(bytes(raw))
            total += len(raw)
        data = b"".join(chunks)
    else:
        raw_content = getattr(resp, "content", None)
        if isinstance(raw_content, (bytes, bytearray)):
            data = bytes(raw_content[:max_bytes])
        else:
            raw_text = str(getattr(resp, "text", "") or "")
            return raw_text[:max_bytes]

    encoding = getattr(resp, "encoding", None) or "utf-8"
    try:
        return data.decode(encoding, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _is_impersonate_error(exc: Exception, cffi_exceptions: Any) -> bool:
    imp_cls = getattr(cffi_exceptions, "ImpersonateError", None) if cffi_exceptions is not None else None
    if imp_cls is not None and isinstance(exc, imp_cls):
        return True
    return exc.__class__.__name__ == "ImpersonateError"


def _map_cffi_exception(exc: Exception, cffi_exceptions: Any) -> TransportError:
    name = exc.__class__.__name__
    timeout_cls = getattr(cffi_exceptions, "Timeout", None) if cffi_exceptions else None
    proxy_cls = getattr(cffi_exceptions, "ProxyError", None) if cffi_exceptions else None
    ssl_cls = getattr(cffi_exceptions, "SSLError", None) if cffi_exceptions else None
    conn_cls = getattr(cffi_exceptions, "ConnectionError", None) if cffi_exceptions else None

    if (timeout_cls and isinstance(exc, timeout_cls)) or "Timeout" in name:
        return TransportTimeoutError(f"curl_cffi request timed out: {exc}")
    if (proxy_cls and isinstance(exc, proxy_cls)) or "Proxy" in name:
        return TransportProxyError(f"curl_cffi proxy error: {exc}")
    if (ssl_cls and isinstance(exc, ssl_cls)) or "SSL" in name or "Certificate" in name:
        return TransportSSLError(f"curl_cffi SSL error: {exc}")
    if (conn_cls and isinstance(exc, conn_cls)) or "Connection" in name or "DNS" in name:
        return TransportConnectionError(f"curl_cffi connection error: {exc}")
    return TransportError(f"curl_cffi error ({name}): {exc}")


class CurlCffiTransport(BaseTransport):
    """Primary browser-impersonating HTTP transport using curl_cffi when available."""

    name = "curl_cffi"

    def __init__(self, log_fn: Callable[[str, str], None] | None = None) -> None:
        self._log = log_fn

    def is_available(self) -> bool:
        cffi_requests, _ = _load_curl_cffi(self._log)
        return cffi_requests is not None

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
        cffi_requests, cffi_exceptions = _load_curl_cffi(self._log)
        if cffi_requests is None:
            raise TransportError("curl_cffi transport is not available")

        req_headers = dict(headers or {})
        ua = ""
        sec_ch_ua = ""
        for k, v in req_headers.items():
            low = k.lower()
            if low == "user-agent":
                ua = v
            elif low == "sec-ch-ua":
                sec_ch_ua = v

        target_profile, family_fallback = select_impersonate_profile(
            user_agent=ua,
            sec_ch_ua=sec_ch_ua,
            browser_profile=browser_profile,
            cffi_requests=cffi_requests,
        )
        # Preserve explicit replayed browser headers rather than letting curl_cffi overwrite them
        use_default_headers = not bool(ua or sec_ch_ua)

        cookie_dict: dict[str, str] = {}
        for item in cookies or []:
            if item.name:
                cookie_dict[item.name] = item.value

        def _do_request(impersonate_target: str) -> TransportResult:
            session_kwargs: dict[str, Any] = {
                "impersonate": impersonate_target,
                "default_headers": use_default_headers,
                "timeout": float(timeout_s),
                "allow_redirects": True,
                "max_redirects": 10,
            }
            if proxy:
                session_kwargs["proxy"] = proxy

            session = cffi_requests.Session(**session_kwargs)
            try:
                req_kwargs: dict[str, Any] = {
                    "method": method.upper(),
                    "url": url,
                    "headers": req_headers or None,
                    "cookies": cookie_dict or None,
                    "timeout": float(timeout_s),
                    "stream": True,
                }
                if method.upper() == "POST" and post_data is not None:
                    req_kwargs["data"] = post_data

                resp = session.request(**req_kwargs)
                try:
                    body = _read_bounded_response(resp, max_bytes=max_bytes)
                    final_url = str(getattr(resp, "url", url) or url)
                    status_code = int(getattr(resp, "status_code", 0) or 0)
                    raw_headers = getattr(resp, "headers", {}) or {}
                    resp_headers = {str(k): str(v) for k, v in dict(raw_headers).items()}
                    extracted_cookies = _extract_cookies_from_response(resp, normalize_domain(final_url))
                    eff_ua = ua or DEFAULT_USER_AGENT
                    return TransportResult(
                        url=final_url,
                        status=status_code,
                        headers=resp_headers,
                        body=body,
                        cookies=extracted_cookies,
                        user_agent=eff_ua,
                        transport_name=self.name,
                    )
                finally:
                    close_resp = getattr(resp, "close", None)
                    if callable(close_resp):
                        close_resp()
            finally:
                close_session = getattr(session, "close", None)
                if callable(close_session):
                    close_session()

        try:
            return _do_request(target_profile)
        except Exception as exc:
            if _is_impersonate_error(exc, cffi_exceptions) and target_profile != family_fallback:
                try:
                    return _do_request(family_fallback)
                except Exception as retry_exc:
                    raise _map_cffi_exception(retry_exc, cffi_exceptions) from retry_exc
            raise _map_cffi_exception(exc, cffi_exceptions) from exc
