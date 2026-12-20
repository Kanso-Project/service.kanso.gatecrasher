# -*- coding: utf-8 -*-
"""100% pure-Python stdlib DNS-over-HTTPS (DoH) JSON resolver with SNI-preserving HTTPS handler."""
from __future__ import annotations

from collections import OrderedDict
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.request
from urllib.parse import quote

from .header_profiles import create_browser_tls_context
from .models import validate_http_url


def _is_ip_or_local(hostname: str) -> bool:
    low = (hostname or "").strip().lower()
    if not low or low == "localhost":
        return True
    try:
        ipaddress.ip_address(low)
        return True
    except ValueError:
        return False


class DoHResolver:
    """Thread-safe pure-Python stdlib DoH JSON resolver with bounded TTL cache."""

    def __init__(self, doh_url: str, timeout_s: float = 5.0, max_entries: int = 256) -> None:
        cleaned = validate_http_url(doh_url)
        if not cleaned.lower().startswith("https://"):
            raise ValueError("DoH URL must use https://")
        self.doh_url = cleaned
        self.timeout_s = max(1.0, float(timeout_s))
        self._max_entries = max(16, int(max_entries))
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, tuple[str, float]] = OrderedDict()

    def _get_cached(self, host: str) -> str | None:
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(host)
            if entry is None:
                return None
            ip, expires_at = entry
            if expires_at <= now:
                self._cache.pop(host, None)
                return None
            self._cache.move_to_end(host)
            return ip

    def _put_cached(self, host: str, ip: str, ttl_s: int) -> None:
        clamped_ttl = max(60, min(3600, int(ttl_s or 300)))
        expires_at = time.monotonic() + clamped_ttl
        with self._lock:
            self._cache[host] = (ip, expires_at)
            self._cache.move_to_end(host)
            while len(self._cache) > self._max_entries:
                self._cache.popitem(last=False)

    def _query_record(self, hostname: str, rr_type: str) -> tuple[str, int] | None:
        sep = "&" if "?" in self.doh_url else "?"
        url = f"{self.doh_url}{sep}name={quote(hostname, safe='')}&type={rr_type}"
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/dns-json"},
            method="GET",
        )
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=create_browser_tls_context()),
            urllib.request.ProxyHandler({}),
        )
        try:
            with opener.open(req, timeout=self.timeout_s) as resp:
                data = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
        except Exception:
            return None

        if not isinstance(data, dict) or int(data.get("Status", -1)) != 0:
            return None
        answers = data.get("Answer")
        if not isinstance(answers, list):
            return None
        want_code = 1 if rr_type == "A" else 28
        for ans in answers:
            if not isinstance(ans, dict) or int(ans.get("type", 0)) != want_code:
                continue
            cand = str(ans.get("data") or "").strip()
            try:
                ipaddress.ip_address(cand)
            except ValueError:
                continue
            ttl = int(ans.get("TTL", 300) or 300)
            return cand, ttl
        return None

    def resolve_host(self, hostname: str) -> str | None:
        """Resolve hostname via DoH (A then AAAA), returning None on failure for system DNS fallback."""
        host = (hostname or "").strip().lower().rstrip(".")
        if _is_ip_or_local(host):
            return host or None

        cached = self._get_cached(host)
        if cached:
            return cached

        res = self._query_record(host, "A") or self._query_record(host, "AAAA")
        if res is None:
            return None
        ip, ttl = res
        self._put_cached(host, ip, ttl)
        return ip


def create_doh_https_handler(
    doh_resolver: DoHResolver,
    tls_context: ssl.SSLContext,
) -> urllib.request.HTTPSHandler:
    """Build a urllib HTTPSHandler connecting via DoH IP while preserving TLS SNI."""

    class _DoHHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            resolved_ip = doh_resolver.resolve_host(self.host) or self.host
            raw_sock = socket.create_connection(
                (resolved_ip, self.port),
                timeout=self.timeout,
                source_address=self.source_address,
            )
            try:
                if self._tunnel_host:
                    self.sock = raw_sock
                    self._tunnel()
                self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
            except Exception:
                raw_sock.close()
                raise

    class _DoHHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(_DoHHTTPSConnection, req, context=tls_context)

    return _DoHHTTPSHandler(context=tls_context)
