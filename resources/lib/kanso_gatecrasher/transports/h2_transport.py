# -*- coding: utf-8 -*-
"""100% pure-Python HTTP/2 transport using bundled MIT h2/hpack/hyperframe over Kodi OpenSSL."""
from __future__ import annotations

from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from pathlib import Path
import socket
import ssl
import sys
import time
from urllib.parse import urljoin, urlsplit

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
    validate_http_url,
)
from .base import (
    BaseTransport,
    TransportConnectionError,
    TransportError,
    TransportResult,
    TransportSSLError,
    TransportTimeoutError,
    build_cookie_header,
    decode_or_b64_body,
)
from .stdlib_transport import StdlibTransport

_VENDOR_DIR = str(Path(__file__).resolve().parent.parent / "_vendor")
if _VENDOR_DIR not in sys.path:
    sys.path.append(_VENDOR_DIR)

from h2.config import H2Configuration  # noqa: E402
from h2.connection import H2Connection  # noqa: E402
from h2.events import (  # noqa: E402
    ConnectionTerminated,
    DataReceived,
    ResponseReceived,
    StreamEnded,
    StreamReset,
)
from h2.settings import SettingCodes  # noqa: E402

# Chrome-aligned HTTP/2 SETTINGS & connection window update (matching curl_chrome131)
CHROME_H2_SETTINGS: dict[int, int] = {
    SettingCodes.HEADER_TABLE_SIZE: 65536,
    SettingCodes.ENABLE_PUSH: 0,
    SettingCodes.INITIAL_WINDOW_SIZE: 6291456,
    SettingCodes.MAX_HEADER_LIST_SIZE: 262144,
}
CHROME_H2_WINDOW_UPDATE = 15663105

# Firefox-aligned HTTP/2 SETTINGS & connection window update
FIREFOX_H2_SETTINGS: dict[int, int] = {
    SettingCodes.HEADER_TABLE_SIZE: 65536,
    SettingCodes.ENABLE_PUSH: 0,
    SettingCodes.INITIAL_WINDOW_SIZE: 131072,
    SettingCodes.MAX_FRAME_SIZE: 16384,
}
FIREFOX_H2_WINDOW_UPDATE = 12517377

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def _parse_set_cookie_headers(set_cookie_values: list[str], fallback_domain: str) -> list[CookieItem]:
    items: list[CookieItem] = []
    now = int(time.time())
    for raw in set_cookie_values:
        sc = SimpleCookie()
        try:
            sc.load(raw)
        except Exception:
            continue
        for name, morsel in sc.items():
            if not name:
                continue
            expires = 0
            max_age_raw = morsel.get("max-age")
            if max_age_raw:
                try:
                    expires = now + int(max_age_raw)
                except ValueError:
                    expires = 0
            elif morsel.get("expires"):
                try:
                    dt = parsedate_to_datetime(morsel["expires"])
                    expires = int(dt.timestamp())
                except Exception:
                    expires = 0
            dom = str(morsel.get("domain") or "").strip() or fallback_domain
            path = str(morsel.get("path") or "/").strip() or "/"
            same_site = str(morsel.get("samesite") or "").strip()
            items.append(
                CookieItem(
                    name=name,
                    value=str(morsel.value or ""),
                    domain=dom,
                    path=path,
                    expires=expires,
                    httpOnly=bool(morsel.get("httponly")),
                    secure=bool(morsel.get("secure")),
                    sameSite=same_site,
                )
            )
    return items


class H2Transport(BaseTransport):
    """Native pure-Python HTTP/2 transport with Chrome-aligned SETTINGS & ALPN fallback."""

    name = "h2"

    def __init__(self, fallback: StdlibTransport | None = None, max_redirects: int = 10) -> None:
        self._fallback = fallback or StdlibTransport()
        self._max_redirects = max(1, int(max_redirects))

    def is_available(self) -> bool:
        return True

    def _single_h2_request(
        self,
        url: str,
        method: str,
        headers: dict[str, str] | None,
        cookies: list[CookieItem],
        post_data: str | None,
        timeout_s: float,
        browser_profile: str,
        max_bytes: int,
        doh_resolver=None,
    ) -> tuple[bool, TransportResult | None, list[CookieItem]]:
        """Execute a single HTTPS/H2 hop. Returns (used_h2, result_or_None, new_cookies)."""
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        authority = host if port == 443 else f"{host}:{port}"
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        ctx = create_browser_tls_context(alpn_protocols=["h2", "http/1.1"])
        connect_host = doh_resolver.resolve_host(host) if doh_resolver is not None else host
        connect_host = connect_host or host

        raw_sock: socket.socket | None = None
        tls_sock: ssl.SSLSocket | None = None
        try:
            raw_sock = socket.create_connection((connect_host, port), timeout=float(timeout_s))
            raw_sock.settimeout(float(timeout_s))
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            raw_sock = None  # owned by tls_sock now

            negotiated = tls_sock.selected_alpn_protocol() if hasattr(tls_sock, "selected_alpn_protocol") else None
            if negotiated != "h2":
                return False, None, []

            h2_conn = H2Connection(config=H2Configuration(client_side=True, header_encoding="utf-8"))
            h2_conn.initiate_connection()
            if (browser_profile or "").lower().startswith("firefox"):
                h2_conn.update_settings(FIREFOX_H2_SETTINGS)
                h2_conn.increment_flow_control_window(FIREFOX_H2_WINDOW_UPDATE)
            else:
                h2_conn.update_settings(CHROME_H2_SETTINGS)
                h2_conn.increment_flow_control_window(CHROME_H2_WINDOW_UPDATE)

            eff_headers = dict(headers or {})
            if method.upper() == "POST":
                lower_hdrs = {k.lower() for k in eff_headers}
                origin_val = f"https://{authority}"
                if "sec-fetch-site" not in lower_hdrs:
                    eff_headers["Sec-Fetch-Site"] = "same-origin"
                if "origin" not in lower_hdrs:
                    eff_headers["Origin"] = origin_val
                if "referer" not in lower_hdrs:
                    eff_headers["Referer"] = f"{origin_val}/"

            # Build browser-ordered pseudo-headers + navigation headers
            nav_headers = build_navigation_headers(
                browser_profile=browser_profile,
                custom_headers=eff_headers,
                for_http2=True,
            )
            eff_ua = DEFAULT_USER_AGENT
            for k, v in nav_headers:
                if k == "user-agent":
                    eff_ua = v
                    break

            req_headers: list[tuple[str, str]] = [
                (":method", method.upper()),
                (":authority", authority),
                (":scheme", "https"),
                (":path", path),
            ] + nav_headers

            cookie_hdr = build_cookie_header(cookies, normalize_domain(url))
            if cookie_hdr:
                req_headers.append(("cookie", cookie_hdr))

            body_bytes = b""
            if method.upper() == "POST" and post_data is not None:
                body_bytes = post_data.encode("utf-8")
                if not any(k == "content-length" for k, _ in req_headers):
                    req_headers.append(("content-length", str(len(body_bytes))))

            stream_id = h2_conn.get_next_available_stream_id()
            h2_conn.send_headers(stream_id, req_headers, end_stream=(len(body_bytes) == 0))
            tls_sock.sendall(h2_conn.data_to_send())

            # Send POST body respecting HTTP/2 flow control
            offset = 0
            while offset < len(body_bytes):
                window = h2_conn.local_flow_control_window(stream_id)
                chunk_len = min(window, h2_conn.max_outbound_frame_size, len(body_bytes) - offset)
                if chunk_len <= 0:
                    data = tls_sock.recv(65536)
                    if not data:
                        raise TransportConnectionError("HTTP/2 connection closed while sending request body")
                    h2_conn.receive_data(data)
                    out = h2_conn.data_to_send()
                    if out:
                        tls_sock.sendall(out)
                    continue
                chunk = body_bytes[offset : offset + chunk_len]
                offset += chunk_len
                h2_conn.send_data(stream_id, chunk, end_stream=(offset >= len(body_bytes)))
                tls_sock.sendall(h2_conn.data_to_send())

            status_code = 0
            resp_headers: dict[str, str] = {}
            set_cookie_raw: list[str] = []
            chunks: list[bytes] = []
            total_bytes = 0
            stream_done = False

            while not stream_done:
                data = tls_sock.recv(65536)
                if not data:
                    break
                events = h2_conn.receive_data(data)
                for event in events:
                    if isinstance(event, ResponseReceived) and event.stream_id == stream_id:
                        for raw_k, raw_v in event.headers:
                            k = raw_k.decode("utf-8", errors="replace") if isinstance(raw_k, bytes) else str(raw_k)
                            v = raw_v.decode("utf-8", errors="replace") if isinstance(raw_v, bytes) else str(raw_v)
                            low = k.lower()
                            if low == ":status":
                                try:
                                    status_code = int(v)
                                except ValueError:
                                    status_code = 0
                            elif low == "set-cookie":
                                set_cookie_raw.append(v)
                            elif not low.startswith(":"):
                                resp_headers[k] = v
                    elif isinstance(event, DataReceived) and event.stream_id == stream_id:
                        flow_len = event.flow_controlled_length
                        if flow_len > 0:
                            h2_conn.acknowledge_received_data(flow_len, stream_id)
                        remaining = max_bytes - total_bytes
                        if remaining > 0 and event.data:
                            piece = event.data[:remaining]
                            chunks.append(piece)
                            total_bytes += len(piece)
                        if total_bytes >= max_bytes:
                            stream_done = True
                    elif isinstance(event, (StreamEnded, StreamReset, ConnectionTerminated)):
                        stream_done = True

                pending_out = h2_conn.data_to_send()
                if pending_out:
                    tls_sock.sendall(pending_out)

            try:
                h2_conn.close_connection()
                close_bytes = h2_conn.data_to_send()
                if close_bytes:
                    tls_sock.sendall(close_bytes)
            except Exception:
                pass

            raw_body = b"".join(chunks)
            content_enc = ""
            raw_ct = ""
            for k, v in resp_headers.items():
                low = k.lower()
                if low == "content-encoding":
                    content_enc = v
                elif low == "content-type":
                    raw_ct = v

            decompressed = decompress_body(raw_body, content_enc, max_bytes)
            media_type, body_text = decode_or_b64_body(decompressed, raw_ct)
            new_cookies = _parse_set_cookie_headers(set_cookie_raw, normalize_domain(url))
            return (
                True,
                TransportResult(
                    url=url,
                    status=status_code or 200,
                    headers=resp_headers,
                    body=body_text,
                    cookies=new_cookies,
                    user_agent=eff_ua,
                    transport_name=self.name,
                    content_type=media_type,
                ),
                new_cookies,
            )
        except socket.timeout as exc:
            raise TransportTimeoutError(f"HTTP/2 request timed out: {exc}") from exc
        except ssl.SSLError as exc:
            raise TransportSSLError(f"HTTP/2 SSL error: {exc}") from exc
        except OSError as exc:
            raise TransportConnectionError(f"HTTP/2 connection error: {exc}") from exc
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass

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
        # Delegate plain http:// or explicit proxy requests to StdlibTransport
        if proxy or not url.lower().startswith("https://"):
            return self._fallback.fetch(
                url=url,
                method=method,
                headers=headers,
                cookies=cookies,
                post_data=post_data,
                timeout_s=timeout_s,
                proxy=proxy,
                browser_profile=browser_profile,
                max_bytes=max_bytes,
                doh_resolver=doh_resolver,
            )

        cur_url = url
        cur_method = method.upper()
        cur_post = post_data
        jar: dict[tuple[str, str, str], CookieItem] = {
            (c.name, c.domain.lower(), c.path or "/"): c for c in (cookies or []) if c.name
        }

        for _ in range(self._max_redirects + 1):
            if not cur_url.lower().startswith("https://"):
                return self._fallback.fetch(
                    url=cur_url,
                    method=cur_method,
                    headers=headers,
                    cookies=list(jar.values()),
                    post_data=cur_post,
                    timeout_s=timeout_s,
                    proxy=proxy,
                    browser_profile=browser_profile,
                    max_bytes=max_bytes,
                    doh_resolver=doh_resolver,
                )

            used_h2, res, new_cookies = self._single_h2_request(
                url=cur_url,
                method=cur_method,
                headers=headers,
                cookies=list(jar.values()),
                post_data=cur_post,
                timeout_s=timeout_s,
                browser_profile=browser_profile,
                max_bytes=max_bytes,
                doh_resolver=doh_resolver,
            )
            if not used_h2 or res is None:
                return self._fallback.fetch(
                    url=cur_url,
                    method=cur_method,
                    headers=headers,
                    cookies=list(jar.values()),
                    post_data=cur_post,
                    timeout_s=timeout_s,
                    proxy=proxy,
                    browser_profile=browser_profile,
                    max_bytes=max_bytes,
                    doh_resolver=doh_resolver,
                )

            for ck in new_cookies:
                jar[(ck.name, ck.domain.lower(), ck.path or "/")] = ck

            if res.status in _REDIRECT_STATUSES:
                loc = ""
                for k, v in res.headers.items():
                    if k.lower() == "location":
                        loc = v.strip()
                        break
                if loc:
                    next_url = validate_http_url(urljoin(cur_url, loc))
                    if res.status == 303 or (res.status in (301, 302) and cur_method == "POST"):
                        cur_method = "GET"
                        cur_post = None
                    cur_url = next_url
                    continue

            res.cookies = list(jar.values())
            return res

        raise TransportError(f"HTTP/2 exceeded maximum redirects ({self._max_redirects})")
