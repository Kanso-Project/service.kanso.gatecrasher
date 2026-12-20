# -*- coding: utf-8 -*-
"""Tests for pure-Python H2Transport, StdlibTransport, DoHResolver, and UpstreamTransport."""
from __future__ import annotations

import base64
import gzip
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import pytest

from kanso_gatecrasher.doh import DoHResolver
from kanso_gatecrasher.models import CookieItem
from kanso_gatecrasher.transports.base import TransportError, decode_or_b64_body, is_binary_content_type
from kanso_gatecrasher.transports.h2_transport import (
    CHROME_H2_SETTINGS,
    CHROME_H2_WINDOW_UPDATE,
    H2Transport,
    _parse_set_cookie_headers,
)
from kanso_gatecrasher.transports.stdlib_transport import StdlibTransport
from kanso_gatecrasher.transports.upstream_transport import UpstreamTransport, is_self_relay


def _start_local_http_server():
    captured: list[dict] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):  # noqa: N802
            captured.append({
                "path": self.path,
                "headers": list(self.headers.items()),
            })
            if self.path == "/gzip":
                payload = gzip.compress(b"<html>gzipped hello</html>")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Set-Cookie", "cf_clearance=tok_h2_123456; Path=/; HttpOnly; Secure")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            if self.path == "/pdf":
                pdf_bytes = b"%PDF-1.7\x00\xff\xfeBINARY"
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Length", str(len(pdf_bytes)))
                self.end_headers()
                self.wfile.write(pdf_bytes)
                return

            body = b"<html>plain ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, t, captured


def test_h2_chrome_settings_and_set_cookie_parser():
    assert CHROME_H2_WINDOW_UPDATE == 15663105
    assert len(CHROME_H2_SETTINGS) == 4
    assert 65536 in CHROME_H2_SETTINGS.values()
    assert 6291456 in CHROME_H2_SETTINGS.values()

    cookies = _parse_set_cookie_headers(
        [
            "cf_clearance=abc=123; Domain=.example.com; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=None",
            "pref=dark; Path=/anime",
        ],
        fallback_domain="example.com",
    )
    assert len(cookies) == 2
    cf = cookies[0]
    assert cf.name == "cf_clearance"
    assert cf.value == "abc=123"
    assert cf.httpOnly is True
    assert cf.secure is True
    assert cf.sameSite == "None"
    assert cf.expires > 0
    assert cookies[1].domain == "example.com"
    assert cookies[1].path == "/anime"


def test_h2_transport_falls_back_cleanly_for_http_and_stdlib_handles_gzip_and_binary():
    srv, t, captured = _start_local_http_server()
    port = srv.server_address[1]
    try:
        h2 = H2Transport()
        assert h2.is_available() is True

        # Plain http:// automatically delegates to StdlibTransport with browser-ordered headers
        res_gz = h2.fetch(f"http://127.0.0.1:{port}/gzip", browser_profile="chrome")
        assert res_gz.status == 200
        assert res_gz.body == "<html>gzipped hello</html>"
        assert res_gz.content_type == "text/html"
        assert any(c.name == "cf_clearance" and c.httpOnly for c in res_gz.cookies)

        sent_names = [k.lower() for k, _ in captured[-1]["headers"]]
        assert "user-agent" in sent_names
        assert "accept" in sent_names
        assert "sec-fetch-dest" in sent_names

        # Binary PDF returned as base64 without UTF-8 corruption
        res_pdf = StdlibTransport().fetch(f"http://127.0.0.1:{port}/pdf")
        assert res_pdf.status == 200
        assert res_pdf.content_type == "application/pdf"
        assert is_binary_content_type(res_pdf.content_type) is True
        assert base64.b64decode(res_pdf.body) == b"%PDF-1.7\x00\xff\xfeBINARY"
    finally:
        srv.shutdown()
        t.join(timeout=3.0)
        srv.server_close()


def test_decode_or_b64_body_handles_text_and_binary():
    ctype, txt = decode_or_b64_body(b"hello world", "text/plain; charset=utf-8")
    assert ctype == "text/plain"
    assert txt == "hello world"

    btype, b64 = decode_or_b64_body(b"\x89PNG\r\n", "image/png")
    assert btype == "image/png"
    assert base64.b64decode(b64) == b"\x89PNG\r\n"


def test_doh_resolver_validation_cache_and_fallback(monkeypatch):
    with pytest.raises(ValueError, match="https://"):
        DoHResolver("http://192.0.2.53/dns-query")

    resolver = DoHResolver("https://dns.example/dns-query")
    # Localhost and IP literals bypass remote DoH query
    assert resolver.resolve_host("127.0.0.1") == "127.0.0.1"
    assert resolver.resolve_host("localhost") == "localhost"

    calls: list[tuple[str, str]] = []

    def _fake_query(hostname: str, rr_type: str):
        calls.append((hostname, rr_type))
        if hostname == "anime.example" and rr_type == "A":
            return "192.0.2.42", 120
        return None

    monkeypatch.setattr(resolver, "_query_record", _fake_query)

    # First resolution hits DoH, second hits bounded TTL cache
    assert resolver.resolve_host("anime.example") == "192.0.2.42"
    assert resolver.resolve_host("anime.example") == "192.0.2.42"
    assert calls == [("anime.example", "A")]

    # Unknown host fails gracefully to None (caller falls back to system DNS)
    assert resolver.resolve_host("missing.example") is None


def test_upstream_self_relay_hop_guards_and_wait_in_seconds():
    assert is_self_relay("http://127.0.0.1:8191/v1", 8191) is True
    assert is_self_relay("http://localhost:8191/v1", 8191) is True
    assert is_self_relay("http://192.0.2.10:8191/v1", 8191) is False

    up_self = UpstreamTransport("http://127.0.0.1:8191/v1", local_port=8191)
    assert up_self.is_configured() is False
    with pytest.raises(TransportError, match="loopback"):
        up_self.forward("https://example.com/")

    up_remote = UpstreamTransport("http://192.0.2.10:8191/v1", local_port=8191)
    assert up_remote.is_configured() is True
    with pytest.raises(TransportError, match="hop header"):
        up_remote.forward("https://example.com/", incoming_hop=True, wait_in_seconds=5)

    # Exercise live loopback upstream relay with waitInSeconds forwarding
    received_payloads: list[dict] = []

    class _MockUpstream(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received_payloads.append(body)
            resp_data = json.dumps({
                "status": "ok",
                "solution": {
                    "url": body["url"],
                    "status": 200,
                    "headers": {"Content-Type": "text/html"},
                    "response": "<html>from upstream</html>",
                    "cookies": [CookieItem(name="cf_clearance", value="up_tok", domain="example.com").to_dict()],
                    "userAgent": "UpstreamUA",
                    "contentType": "text/html",
                },
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp_data)))
            self.end_headers()
            self.wfile.write(resp_data)

    srv = HTTPServer(("127.0.0.1", 0), _MockUpstream)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        up = UpstreamTransport(f"http://127.0.0.1:{srv.server_address[1]}/v1", local_port=8191)
        res = up.forward("https://example.com/test", wait_in_seconds=4)
        assert res.status == 200
        assert res.body == "<html>from upstream</html>"
        assert res.content_type == "text/html"
        assert received_payloads[0]["waitInSeconds"] == 4
    finally:
        srv.shutdown()
        t.join(timeout=3.0)
        srv.server_close()
