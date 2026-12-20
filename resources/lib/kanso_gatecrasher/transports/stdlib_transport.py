# -*- coding: utf-8 -*-
"""Zero-dependency Python stdlib HTTP/1.1 transport with browser headers, TLS cipher tuning & DoH."""
from __future__ import annotations

from http.cookiejar import Cookie, CookieJar
import socket
import ssl
import urllib.error
import urllib.request

from ..doh import create_doh_https_handler
from ..header_profiles import (
    build_navigation_headers,
    create_browser_tls_context,
    decompress_body,
)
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
    decode_or_b64_body,
    extract_cookie_rest_attrs,
)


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
    """Pure stdlib urllib.request HTTP/1.1 transport with Chrome-aligned headers, TLS & DoH."""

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
        doh_resolver=None,
    ) -> TransportResult:
        target_domain = normalize_domain(url)
        jar = CookieJar()
        _populate_jar(jar, cookies, target_domain)

        ordered_pairs = build_navigation_headers(
            browser_profile=browser_profile,
            custom_headers=headers,
            for_http2=False,
        )
        ordered_headers = dict(ordered_pairs)

        ua = DEFAULT_USER_AGENT
        for k, v in ordered_pairs:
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

        tls_ctx = create_browser_tls_context()
        if doh_resolver is not None and not proxy:
            https_handler = create_doh_https_handler(doh_resolver, tls_ctx)
        else:
            https_handler = urllib.request.HTTPSHandler(context=tls_ctx)

        handlers: list[urllib.request.BaseHandler] = [
            urllib.request.HTTPCookieProcessor(jar),
            https_handler,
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
                decompressed = decompress_body(raw_bytes, content_enc, max_bytes)
                raw_ct = resp.headers.get("Content-Type", "")
                media_type, body = decode_or_b64_body(
                    decompressed,
                    raw_ct,
                    charset_hint=resp.headers.get_content_charset(),
                )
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
                    content_type=media_type,
                )
        except urllib.error.HTTPError as err:
            try:
                raw_bytes = _read_bounded(err, max_bytes)
                resp_headers = {str(k): str(v) for k, v in err.headers.items()} if err.headers else {}
                content_enc = err.headers.get("Content-Encoding", "") if err.headers else ""
                decompressed = decompress_body(raw_bytes, content_enc, max_bytes)
                raw_ct = err.headers.get("Content-Type", "") if err.headers else ""
                charset = err.headers.get_content_charset() if err.headers else None
                media_type, body = decode_or_b64_body(decompressed, raw_ct, charset_hint=charset)
                final_url = str(err.geturl() or url)
                return TransportResult(
                    url=final_url,
                    status=int(err.code),
                    headers=resp_headers,
                    body=body,
                    cookies=_extract_jar(jar, normalize_domain(final_url)),
                    user_agent=ua,
                    transport_name=self.name,
                    content_type=media_type,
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
