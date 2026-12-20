# -*- coding: utf-8 -*-
"""Optional upstream /v1 relay transport with loopback & hop-header loop guards."""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from ..header_profiles import create_browser_tls_context
from ..models import (
    CookieItem,
    DEFAULT_REQUEST_TIMEOUT_S,
    DEFAULT_USER_AGENT,
    MAX_RESPONSE_BYTES,
    clamp_timeout_seconds,
    validate_http_url,
)
from .base import (
    TransportConnectionError,
    TransportError,
    TransportResult,
    TransportTimeoutError,
)

HOP_HEADER = "X-Gatecrasher-Hop"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "0.0.0.0"})


def is_self_relay(upstream_url: str, local_port: int | None) -> bool:
    """Return True if upstream_url targets this same local server instance."""
    if not upstream_url or not local_port:
        return False
    try:
        parsed = urlsplit(upstream_url)
    except Exception:
        return False
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return host in _LOOPBACK_HOSTS and int(port) == int(local_port)


class UpstreamTransport:
    """Forwards /v1 requests to an optional user-configured external /v1 endpoint."""

    name = "upstream"

    def __init__(
        self,
        upstream_url: str = "",
        timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
        local_port: int | None = None,
    ) -> None:
        self.upstream_url = (upstream_url or "").strip()
        self.timeout_s = clamp_timeout_seconds(timeout_s)
        self.local_port = local_port

    def is_configured(self) -> bool:
        if not self.upstream_url:
            return False
        try:
            validate_http_url(self.upstream_url)
        except ValueError:
            return False
        return not is_self_relay(self.upstream_url, self.local_port)

    def forward(
        self,
        url: str,
        method: str = "GET",
        post_data: str | None = None,
        cookies: list[CookieItem] | None = None,
        timeout_s: float | None = None,
        proxy: str | None = None,
        incoming_hop: bool = False,
        wait_in_seconds: float = 0.0,
    ) -> TransportResult:
        if incoming_hop:
            raise TransportError("Upstream relay aborted: hop header detected (self-relay loop guard)")
        if not self.upstream_url:
            raise TransportError("Upstream URL is not configured")
        target = validate_http_url(self.upstream_url)
        if is_self_relay(target, self.local_port):
            raise TransportError("Upstream relay aborted: upstream URL points to local loopback port")

        eff_timeout = clamp_timeout_seconds(timeout_s, default_s=self.timeout_s)
        payload: dict[str, object] = {
            "cmd": "request.post" if method.upper() == "POST" else "request.get",
            "url": url,
            "maxTimeout": int(eff_timeout * 1000),
            "returnOnlyCookies": False,
        }
        if method.upper() == "POST" and post_data is not None:
            payload["postData"] = post_data
        if cookies:
            payload["cookies"] = [c.to_dict() for c in cookies if c.name]
        if proxy:
            payload["proxy"] = {"url": proxy}
        if wait_in_seconds > 0:
            payload["waitInSeconds"] = min(15, int(wait_in_seconds))

        body_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            target,
            data=body_bytes,
            headers={
                "Content-Type": "application/json",
                HOP_HEADER: "1",
            },
            method="POST",
        )
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=create_browser_tls_context()),
            urllib.request.ProxyHandler({}),
        )
        try:
            with opener.open(req, timeout=eff_timeout + 5.0) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
        except socket.timeout as exc:
            raise TransportTimeoutError(f"Upstream relay timed out: {exc}") from exc
        except urllib.error.URLError as exc:
            raise TransportConnectionError(f"Upstream relay unreachable: {exc.reason}") from exc
        except OSError as exc:
            raise TransportError(f"Upstream relay I/O error: {exc}") from exc

        try:
            parsed = json.loads(raw)
        except Exception as exc:
            raise TransportError(f"Upstream returned invalid JSON: {exc}") from exc

        if not isinstance(parsed, dict) or parsed.get("status") != "ok":
            msg = parsed.get("message") if isinstance(parsed, dict) else "unexpected payload"
            raise TransportError(f"Upstream error: {msg}")

        soln = parsed.get("solution")
        if not isinstance(soln, dict):
            raise TransportError("Upstream response missing 'solution' object")

        raw_cookies = soln.get("cookies") if isinstance(soln.get("cookies"), list) else []
        out_cookies = [CookieItem.from_dict(c) for c in raw_cookies if isinstance(c, dict) and c.get("name")]
        raw_headers = soln.get("headers") if isinstance(soln.get("headers"), dict) else {}
        out_headers = {str(k): str(v) for k, v in raw_headers.items()}
        return TransportResult(
            url=str(soln.get("url") or url),
            status=int(soln.get("status") or 200),
            headers=out_headers,
            body=str(soln.get("response") or ""),
            cookies=out_cookies,
            user_agent=str(soln.get("userAgent") or DEFAULT_USER_AGENT),
            transport_name=self.name,
            content_type=str(soln.get("contentType") or "text/html"),
        )
