# -*- coding: utf-8 -*-
"""Tests for Web UI CSP/assets, auth/rate-limiting, CORS, cURL/token import, diagnostics & QR PNG."""
from __future__ import annotations

import http.client
import json
import threading
import pytest

from kanso_gatecrasher.qr_local import detect_lan_ip, render_qr_png_bytes, write_qr_png
from kanso_gatecrasher.router import RequestRouter, RouterConfig
from kanso_gatecrasher.server import create_server
from kanso_gatecrasher.sessions import SessionManager
from kanso_gatecrasher.transports.base import BaseTransport, TransportResult
from kanso_gatecrasher.vault import SessionVault


class _DiagTransport(BaseTransport):
    name = "stdlib"

    def __init__(self, status: int = 200, body: str = "<html>ok</html>") -> None:
        self.status = status
        self.body = body

    def is_available(self) -> bool:
        return True

    def fetch(self, url, **kwargs):
        return TransportResult(url=url, status=self.status, headers={}, body=self.body, cookies=[], transport_name=self.name)


@pytest.fixture()
def lan_server(tmp_path):
    vault = SessionVault(data_dir=tmp_path)
    sessions = SessionManager(vault)
    tr = _DiagTransport(status=200)
    router = RequestRouter(
        vault=vault,
        session_manager=sessions,
        config=RouterConfig(prefer_curl_cffi=False, enable_cdp_browser=False),
        curl_transport=type("NoCffi", (BaseTransport,), {"name": "curl_cffi", "is_available": lambda self: False})(),
        httpx_transport=type("NoHttpx", (BaseTransport,), {"name": "httpx", "is_available": lambda self: False})(),
        stdlib_transport=tr,
    )
    srv = create_server(host="0.0.0.0", port=0, lan_pin="", vault=vault, router=router)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        yield srv, tr
    finally:
        srv.shutdown()
        t.join(timeout=3.0)
        srv.close_all()
        vault.close()


def _req(port: int, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        hdrs = dict(headers or {})
        if body is not None and "Content-Length" not in hdrs:
            hdrs["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def test_webui_serves_strict_csp_and_separate_assets(lan_server):
    srv, _ = lan_server
    port = srv.server_address[1]

    st, hdrs, html = _req(port, "GET", "/ui")
    assert st == 200
    assert hdrs.get("Content-Security-Policy") == "default-src 'self'"
    assert b"/ui/app.js" in html
    assert b"/ui/style.css" in html
    assert b"<script>" not in html  # zero inline scripts

    st_js, _, js = _req(port, "GET", "/ui/app.js")
    assert st_js == 200
    assert b"history.replaceState" in js

    st_css, _, css = _req(port, "GET", "/ui/style.css")
    assert st_css == 200
    assert b"background" in css


def test_pair_never_exposes_token_and_auth_rate_limits(lan_server):
    srv, _ = lan_server
    port = srv.server_address[1]
    token = srv.pairing_token
    assert token

    st, _, raw = _req(port, "GET", "/api/v1/pair")
    assert st == 200
    pair = json.loads(raw)
    assert pair["auth_required"] is True
    assert token not in raw.decode("utf-8")

    # Unauthenticated import rejected with 401
    payload = json.dumps({"url": "https://example.com/", "cf_clearance": "secret_cf_123"}).encode()
    st_unauth, _, _ = _req(port, "POST", "/api/v1/tokens/import", body=payload)
    assert st_unauth == 401

    # Valid pairing token succeeds
    st_ok, _, raw_ok = _req(
        port,
        "POST",
        "/api/v1/tokens/import",
        body=payload,
        headers={"X-Gatecrasher-Token": token},
    )
    assert st_ok == 200
    assert json.loads(raw_ok)["domain"] == "example.com"

    # GET /api/v1/domains redacts raw cf_clearance
    st_dom, _, raw_dom = _req(port, "GET", "/api/v1/domains")
    assert st_dom == 200
    assert b"secret_cf_123" not in raw_dom

    # Trigger per-IP failure rate limit (1 prior failure + 9 more = 10 failures -> 11th returns 429)
    for _ in range(9):
        st_bad, _, _ = _req(port, "POST", "/api/v1/tokens/import", body=payload, headers={"X-Gatecrasher-Token": "wrong"})
        assert st_bad == 401
    st_rl, _, _ = _req(port, "POST", "/api/v1/tokens/import", body=payload, headers={"X-Gatecrasher-Token": token})
    assert st_rl == 429


def test_extension_cors_preflight_and_domain_diagnostics(lan_server):
    srv, tr = lan_server
    port = srv.server_address[1]
    token = srv.pairing_token

    # MV3 extension OPTIONS preflight allowed for chrome-extension:// and moz-extension://
    st_opt, hdrs_opt, _ = _req(
        port,
        "OPTIONS",
        "/api/v1/tokens/import",
        headers={"Origin": "moz-extension://1234-5678"},
    )
    assert st_opt == 204
    assert hdrs_opt.get("Access-Control-Allow-Origin") == "moz-extension://1234-5678"

    # Arbitrary web Origin rejected
    st_evil, _, _ = _req(
        port,
        "POST",
        "/api/v1/tokens/import",
        body=b"{}",
        headers={"Origin": "https://evil.example", "X-Gatecrasher-Token": token},
    )
    assert st_evil == 403

    # Import session then test connection: 403 without curl_cffi yields TLS Profile Mismatch
    import_body = json.dumps({"url": "https://protected.example/", "cf_clearance": "tok_9999999999"}).encode()
    st_imp, _, _ = _req(port, "POST", "/api/v1/tokens/import", body=import_body, headers={"X-Gatecrasher-Token": token})
    assert st_imp == 200

    tr.status = 403
    tr.body = "Forbidden"
    st_test, _, raw_test = _req(
        port,
        "POST",
        "/api/v1/domains/test",
        body=json.dumps({"url": "https://protected.example/"}).encode(),
        headers={"X-Gatecrasher-Token": token},
    )
    assert st_test == 200
    assert "TLS Profile Mismatch" in json.loads(raw_test)["verdict"]


def test_local_qr_png_generation_stale_pruning_and_udp_probe(tmp_path):
    png = render_qr_png_bytes("http://192.0.2.10:8191/ui?token=abc123", scale=8, quiet_zone=4)
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert b"IHDR" in png and b"IDAT" in png and b"IEND" in png

    p1 = write_qr_png("http://192.0.2.10:8191/ui?token=first", tmp_path)
    assert p1.is_file()
    p2 = write_qr_png("http://192.0.2.10:8191/ui?token=second", tmp_path, prune_stale=True)
    assert p2.is_file()
    assert not p1.exists()  # stale QR pruned

    ip = detect_lan_ip()
    assert isinstance(ip, str) and len(ip.split(".")) == 4
