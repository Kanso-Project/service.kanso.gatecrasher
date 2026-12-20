# -*- coding: utf-8 -*-
"""Zero-dependency Python stdlib HTTP transport (guaranteed on 32-bit Android ARM)."""
from __future__ import annotations

import gzip
from http.cookiejar import Cookie, CookieJar
import socket
import ssl
import urllib.error
import urllib.request
import zlib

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
    TransportResult,
    TransportSSLError,
    TransportTimeoutError,
    extract_cookie_rest_attrs,
)


def _create_tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_default_certs()
    if hasattr(ssl, "TLSVersion"):
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except ValueError:
            pass
    return ctx


def _read_bounded(stream, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        to_read = min(65536, max_bytes - total)
        data = stream.read(to_read)
        if not data:
            break
        chunks.append(data)
        total += len(data)
    return b"".join(chunks)


def _decompress_bounded(raw: bytes, encoding: str, max_bytes: int) -> bytes:
    enc = (encoding or "").strip().lower()
    if not raw or not enc:
        return raw
    try:
        if "gzip" in enc:
            return gzip.decompress(raw)[:max_bytes]
        if "deflate" in enc:
            try:
                return zlib.decompress(raw)[:max_bytes]
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)[:max_bytes]
    except Exception:
        return raw
    return raw


def _populate_jar(jar: CookieJar, cookies: list[CookieItem] | None, target_domain: str) -> None:
    for item in cookies or []:
        if not item.name:
            continue
        dom = item.domain or target_domain
        ck = Cookie(
            version=0,
            name=item.name,
            value=item.value,
            port=None,
            port_specified=False,
            domain=dom,
            domain_specified=bool(dom),
            domain_initial_dot=dom.startswith("."),
            path=item.path or "/",
            path_specified=True,
            secure=bool(item.secure),
            expires=item.expires if item.expires and item.expires > 0 else None,
            discard=not bool(item.expires),
            comment=None,
            comment_url=None,
            rest={"HttpOnly": None} if item.httpOnly else {},
            rfc2109=False,
        )
        jar.set_cookie(ck)


def _extract_jar(jar: CookieJar, fallback_domain: str) -> list[CookieItem]:
    out: list[CookieItem] = []
    for ck in jar:
        if not ck.name:
            continue
        rest = getattr(ck, "_rest", None) or getattr(ck, "rest", None)
        http_only, same_site = extract_cookie_rest_attrs(rest)
        out.append(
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
    return out


class StdlibTransport(BaseTransport):
    """Pure stdlib urllib.request transport guaranteed to run on every OS and ABI."""

    name = "stdlib"

    def is_available(self) -> bool:
        return True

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
        target_domain = normalize_domain(url)
        jar = CookieJar()
        _populate_jar(jar, cookies, target_domain)

        # Ordered browser-like headers
        ordered_headers: dict[str, str] = {
            "User-Agent": DEFAULT_USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
        }
        if headers:
            lower_to_key = {k.lower(): k for k in ordered_headers}
            for k, v in headers.items():
                low = k.lower()
                if low in lower_to_key:
                    del ordered_headers[lower_to_key[low]]
                ordered_headers[k] = v

        ua = DEFAULT_USER_AGENT
        for k, v in ordered_headers.items():
            if k.lower() == "user-agent":
                ua = v
                break

        data_bytes = None
        if method.upper() == "POST" and post_data is not None:
            data_bytes = post_data.encode("utf-8")

        req = urllib.request.Request(
            url=url,
            data=data_bytes,
            headers=ordered_headers,
            method=method.upper(),
        )

        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.HTTPCookieProcessor(jar),
            urllib.request.HTTPSHandler(context=_create_tls_context()),
        ]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))

        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=float(timeout_s)) as resp:
                raw_bytes = _read_bounded(resp, max_bytes)
                resp_headers = {str(k): str(v) for k, v in resp.headers.items()}
                content_enc = resp.headers.get("Content-Encoding", "")
                decompressed = _decompress_bounded(raw_bytes, content_enc, max_bytes)
                charset = resp.headers.get_content_charset() or "utf-8"
                try:
                    body = decompressed.decode(charset, errors="replace")
                except LookupError:
                    body = decompressed.decode("utf-8", errors="replace")
                final_url = str(resp.geturl() or url)
                status = int(getattr(resp, "status", 200) or 200)
                return TransportResult(
                    url=final_url,
                    status=status,
                    headers=resp_headers,
                    body=body,
                    cookies=_extract_jar(jar, normalize_domain(final_url)),
                    user_agent=ua,
                    transport_name=self.name,
                )
        except urllib.error.HTTPError as err:
            try:
                raw_bytes = _read_bounded(err, max_bytes)
                resp_headers = {str(k): str(v) for k, v in err.headers.items()} if err.headers else {}
                content_enc = err.headers.get("Content-Encoding", "") if err.headers else ""
                decompressed = _decompress_bounded(raw_bytes, content_enc, max_bytes)
                charset = err.headers.get_content_charset() if err.headers else None
                body = decompressed.decode(charset or "utf-8", errors="replace")
                final_url = str(err.geturl() or url)
                return TransportResult(
                    url=final_url,
                    status=int(err.code),
                    headers=resp_headers,
                    body=body,
                    cookies=_extract_jar(jar, normalize_domain(final_url)),
                    user_agent=ua,
                    transport_name=self.name,
                )
            finally:
                err.close()
        except socket.timeout as exc:
            raise TransportTimeoutError(f"stdlib request timed out: {exc}") from exc
        except ssl.SSLError as exc:
            raise TransportSSLError(f"stdlib SSL error: {exc}") from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, socket.timeout):
                raise TransportTimeoutError(f"stdlib request timed out: {reason}") from exc
            if isinstance(reason, ssl.SSLError):
                raise TransportSSLError(f"stdlib SSL error: {reason}") from exc
            raise TransportConnectionError(f"stdlib connection error: {reason}") from exc
        except OSError as exc:
            raise TransportError(f"stdlib I/O error: {exc}") from exc
