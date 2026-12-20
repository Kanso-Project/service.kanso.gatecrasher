# -*- coding: utf-8 -*-
"""Tests for Web UI CSP/assets, auth/rate-limiting, CORS, Netscape/Vault APIs, diagnostics & QR PNG."""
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
        config=RouterConfig(enable_http2=False),
        h2_transport=tr,
        stdlib_transport=tr,
    )
    srv = create_server(host="0.0.0.0", port=0, lan_pin="123456", vault=vault, router=router)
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
    assert b"<script>" not in html
    assert b"3. Netscape cookies.txt Import" in html
    assert b"4. Vault Backup" in html
    assert b'id="vault-json-input"' in html
    assert b"5. Service Settings" in html
    assert b'id="cfg-request-timeout"' in html
    assert b'min="15" max="60"' in html

    st_js, _, js = _req(port, "GET", "/ui/app.js")
    assert st_js == 200
    assert b"history.replaceState" in js
    assert b"HTTP/2 Active" in js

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

    payload = json.dumps({"url": "https://example.com/", "cf_clearance": "secret_cf_123"}).encode()
    st_unauth, _, _ = _req(port, "POST", "/api/v1/tokens/import", body=payload)
    assert st_unauth == 401

    st_ok, _, raw_ok = _req(
        port,
        "POST",
        "/api/v1/tokens/import",
        body=payload,
        headers={"X-Gatecrasher-Token": token},
    )
    assert st_ok == 200
    assert json.loads(raw_ok)["domain"] == "example.com"

    st_dom, _, raw_dom = _req(port, "GET", "/api/v1/domains")
    assert st_dom == 200
    assert b"secret_cf_123" not in raw_dom

    for _ in range(9):
        st_bad, _, _ = _req(port, "POST", "/api/v1/tokens/import", body=payload, headers={"X-Gatecrasher-Token": "wrong"})
        assert st_bad == 401
    st_rl, _, _ = _req(port, "POST", "/api/v1/tokens/import", body=payload, headers={"X-Gatecrasher-Token": token})
    assert st_rl == 429


def test_netscape_import_and_authenticated_vault_export_import(lan_server):
    srv, _ = lan_server
    port = srv.server_address[1]
    token = srv.pairing_token

    # Unauthenticated export MUST be rejected (contains raw secrets)
    st_unauth, _, _ = _req(port, "GET", "/api/v1/vault/export")
    assert st_unauth == 401

    # Import Netscape cookies.txt
    netscape_txt = "#HttpOnly_.stream.example\tTRUE\t/\tTRUE\t1893456000\tcf_clearance\tnetscape_tok_777\n"
    st_ns, _, raw_ns = _req(
        port,
        "POST",
        "/api/v1/tokens/import-netscape",
        body=json.dumps({"cookiesTxt": netscape_txt}).encode(),
        headers={"X-Gatecrasher-Token": token},
    )
    assert st_ns == 200
    ns_data = json.loads(raw_ns)
    assert ns_data["imported_count"] == 1
    assert ns_data["domains"] == ["stream.example"]

    # Export vault with valid token
    st_exp, _, raw_exp = _req(
        port,
        "GET",
        "/api/v1/vault/export",
        headers={"X-Gatecrasher-Token": token},
    )
    assert st_exp == 200
    exported = json.loads(raw_exp)
    assert exported["schema_version"] == 2
    assert any(d["domain"] == "stream.example" and d["cf_clearance"] == "netscape_tok_777" for d in exported["domains"])

    # Clear and restore via POST /api/v1/vault/import
    srv.vault.clear_all()
    assert srv.vault.count_domain_sessions() == 0
    st_imp, _, raw_imp = _req(
        port,
        "POST",
        "/api/v1/vault/import",
        body=json.dumps(exported).encode(),
        headers={"X-Gatecrasher-Token": token},
    )
    assert st_imp == 200
    assert json.loads(raw_imp)["imported_count"] == 1
    assert srv.vault.get_domain_session("stream.example").cf_clearance == "netscape_tok_777"


def test_lan_without_pin_allows_unauthenticated_extension_sync(tmp_path):
    vault = SessionVault(data_dir=tmp_path)
    sessions = SessionManager(vault)
    tr = _DiagTransport(status=200)
    router = RequestRouter(
        vault=vault,
        session_manager=sessions,
        config=RouterConfig(enable_http2=False),
        h2_transport=tr,
        stdlib_transport=tr,
    )
    srv = create_server(host="0.0.0.0", port=0, lan_pin="", vault=vault, router=router)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        st_pair, _, raw_pair = _req(port, "GET", "/api/v1/pair")
        assert st_pair == 200
        assert json.loads(raw_pair)["auth_required"] is False

        # No PIN / no token header needed when lan_pin is blank
        # Always surfaces animepahe.pw and wcostream.tv as Unconfigured before sync
        st_dom0, _, raw_dom0 = _req(port, "GET", "/api/v1/domains")
        assert st_dom0 == 200
        doms0 = {d["domain"]: d for d in json.loads(raw_dom0)["domains"]}
        assert doms0["animepahe.pw"]["configured"] is False
        assert doms0["animepahe.pw"]["verify_url"] == "https://animepahe.pw/"
        assert doms0["wcostream.tv"]["configured"] is False
        assert doms0["wcostream.tv"]["verify_url"] == "https://www.wcostream.tv/"

        st_imp, _, raw_imp = _req(
            port,
            "POST",
            "/api/v1/tokens/import",
            headers={"Origin": "moz-extension://test-no-pin", "Content-Type": "application/json"},
            body=json.dumps({"url": "https://animepahe.pw/", "cf_clearance": "cf_nopin_123"}).encode(),
        )
        assert st_imp == 200
        assert json.loads(raw_imp)["domain"] == "animepahe.pw"

        st_dom1, _, raw_dom1 = _req(port, "GET", "/api/v1/domains")
        doms1 = {d["domain"]: d for d in json.loads(raw_dom1)["domains"]}
        assert doms1["animepahe.pw"]["configured"] is True
        assert doms1["animepahe.pw"]["has_cf_clearance"] is True
        assert doms1["wcostream.tv"]["configured"] is False
    finally:
        srv.shutdown()
        t.join(timeout=3.0)
        srv.close_all()
        vault.close()


def test_extension_cors_preflight_pna_health_and_domain_diagnostics(lan_server):
    srv, tr = lan_server
    port = srv.server_address[1]
    token = srv.pairing_token

    # MV3 extension OPTIONS preflight: clean 204 (no Content-Length) + PNA header
    st_opt, hdrs_opt, raw_opt = _req(
        port,
        "OPTIONS",
        "/api/v1/tokens/import",
        headers={
            "Origin": "moz-extension://1234-5678",
            "Access-Control-Request-Private-Network": "true",
        },
    )
    assert st_opt == 204
    assert raw_opt == b""
    assert "Content-Length" not in hdrs_opt
    assert hdrs_opt.get("Access-Control-Allow-Origin") == "moz-extension://1234-5678"
    assert hdrs_opt.get("Access-Control-Allow-Private-Network") == "true"
    assert hdrs_opt.get("Access-Control-Max-Age") == "600"

    # GET /health returns CORS headers for extension origins (used by extension "Test Service")
    st_hlth, hdrs_hlth, _ = _req(
        port,
        "GET",
        "/health",
        headers={"Origin": "chrome-extension://abcd-efgh"},
    )
    assert st_hlth == 200
    assert hdrs_hlth.get("Access-Control-Allow-Origin") == "chrome-extension://abcd-efgh"

    # Arbitrary web Origin rejected
    st_evil, _, _ = _req(
        port,
        "POST",
        "/api/v1/tokens/import",
        body=b"{}",
        headers={"Origin": "https://evil.example", "X-Gatecrasher-Token": token},
    )
    assert st_evil == 403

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
    assert "Session/TLS Mismatch" in json.loads(raw_test)["verdict"]


def test_extension_sync_and_v1_replay_for_animepahe_and_wcostream(tmp_path):
    captured: list[dict] = []

    class _CaptureTransport(BaseTransport):
        name = "h2"

        def is_available(self) -> bool:
            return True

        def fetch(
            self,
            url,
            method="GET",
            headers=None,
            cookies=None,
            post_data=None,
            timeout_s=30.0,
            proxy=None,
            browser_profile="chrome",
            max_bytes=4194304,
            doh_resolver=None,
        ):
            captured.append({
                "url": url,
                "method": method,
                "headers": dict(headers or {}),
                "cookies": {c.name: c.value for c in (cookies or [])},
                "post_data": post_data,
                "browser_profile": browser_profile,
            })
            return TransportResult(
                url=url,
                status=200,
                headers={"Content-Type": "text/html"},
                body="<html>unlocked</html>",
                cookies=[],
                user_agent=(headers or {}).get("User-Agent", ""),
                transport_name="h2",
            )

    vault = SessionVault(data_dir=tmp_path)
    sessions = SessionManager(vault)
    tr = _CaptureTransport()
    router = RequestRouter(
        vault=vault,
        session_manager=sessions,
        config=RouterConfig(enable_http2=True),
        h2_transport=tr,
        stdlib_transport=tr,
    )
    srv = create_server(host="0.0.0.0", port=0, lan_pin="123456", vault=vault, router=router)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        token = srv.pairing_token
        ext_hdrs = {
            "Origin": "moz-extension://test-sync-id",
            "X-Gatecrasher-Token": token,
            "Content-Type": "application/json",
        }

        # 1. Extension syncs animepahe.pw from Firefox
        st1, _, raw1 = _req(
            port,
            "POST",
            "/api/v1/tokens/import",
            headers=ext_hdrs,
            body=json.dumps({
                "url": "https://animepahe.pw/",
                "cookies": [
                    {"name": "cf_clearance", "value": "ap_cf_tok_123456", "domain": ".animepahe.pw", "httpOnly": True, "secure": True},
                    {"name": "__ddg2_", "value": "ddg_val", "domain": ".animepahe.pw"},
                ],
                "userAgent": "Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0",
                "browserFamily": "firefox",
                "acceptLanguage": "en-US,en;q=0.9",
                "source": "extension",
            }).encode(),
        )
        assert st1 == 200
        assert json.loads(raw1)["domain"] == "animepahe.pw"
        assert json.loads(raw1)["has_cf_clearance"] is True

        # Replay animepahe.pw/api via /v1
        st_ap, _, raw_ap = _req(
            port,
            "POST",
            "/v1",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"cmd": "request.get", "url": "https://animepahe.pw/api?m=search&q=Frieren"}).encode(),
        )
        assert st_ap == 200
        assert json.loads(raw_ap)["tier"] == 0
        assert captured[-1]["browser_profile"] == "firefox"
        assert captured[-1]["cookies"]["cf_clearance"] == "ap_cf_tok_123456"
        assert captured[-1]["cookies"]["__ddg2_"] == "ddg_val"

        # 2. Extension syncs www.wcostream.tv from Chrome
        st2, _, raw2 = _req(
            port,
            "POST",
            "/api/v1/tokens/import",
            headers=ext_hdrs,
            body=json.dumps({
                "url": "https://www.wcostream.tv/",
                "cookies": [
                    {"name": "cf_clearance", "value": "wco_cf_tok_987654", "domain": ".wcostream.tv", "httpOnly": True, "secure": True},
                ],
                "userAgent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
                "browserFamily": "chrome",
                "secChUa": '"Google Chrome";v="131", "Chromium";v="131"',
                "secChUaPlatform": '"Windows"',
                "secChUaMobile": "?0",
                "source": "extension",
            }).encode(),
        )
        assert st2 == 200
        assert json.loads(raw2)["domain"] == "wcostream.tv"

        # Replay POST www.wcostream.tv/search via /v1
        st_wco, _, raw_wco = _req(
            port,
            "POST",
            "/v1",
            headers={"Content-Type": "application/json"},
            body=json.dumps({
                "cmd": "request.post",
                "url": "https://www.wcostream.tv/search",
                "postData": "catara=Frieren&konuara=series",
            }).encode(),
        )
        assert st_wco == 200
        assert json.loads(raw_wco)["tier"] == 0
        assert captured[-1]["method"] == "POST"
        assert captured[-1]["post_data"] == "catara=Frieren&konuara=series"
        assert captured[-1]["cookies"]["cf_clearance"] == "wco_cf_tok_987654"
        assert captured[-1]["headers"].get("Sec-CH-UA-Platform") == '"Windows"'
    finally:
        srv.shutdown()
        t.join(timeout=3.0)
        srv.close_all()
        vault.close()


def test_local_qr_png_generation_stale_pruning_and_udp_probe(tmp_path):
    png = render_qr_png_bytes("http://192.0.2.10:8191/ui?token=abc123", scale=8, quiet_zone=4)
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert b"IHDR" in png and b"IDAT" in png and b"IEND" in png

    p1 = write_qr_png("http://192.0.2.10:8191/ui?token=first", tmp_path)
    assert p1.is_file()
    p2 = write_qr_png("http://192.0.2.10:8191/ui?token=second", tmp_path, prune_stale=True)
    assert p2.is_file()
    assert not p1.exists()

    ip = detect_lan_ip()
    assert isinstance(ip, str) and len(ip.split(".")) == 4


def test_webui_settings_api_timeout_bounds_and_callback(tmp_path):
    saved_updates: list[dict] = []
    vault = SessionVault(data_dir=tmp_path)
    sessions = SessionManager(vault)
    tr = _DiagTransport(status=200)
    router = RequestRouter(
        vault=vault,
        session_manager=sessions,
        config=RouterConfig(enable_http2=False, request_timeout_s=30.0, upstream_timeout_s=30.0),
        h2_transport=tr,
        stdlib_transport=tr,
    )
    srv = create_server(
        host="0.0.0.0",
        port=0,
        lan_pin="123456",
        vault=vault,
        router=router,
        settings_save_callback=lambda upd: saved_updates.append(dict(upd)),
    )
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        token = srv.pairing_token

        st_get, _, raw_get = _req(port, "GET", "/api/v1/settings")
        assert st_get == 200
        data_get = json.loads(raw_get)
        assert data_get["settings"]["request_timeout"] == 30
        assert data_get["settings"]["upstream_timeout"] == 30
        assert data_get["bounds"]["min_timeout"] == 15
        assert data_get["bounds"]["max_timeout"] == 60

        # Unauthenticated POST rejected when LAN PIN is set
        st_unauth, _, _ = _req(
            port,
            "POST",
            "/api/v1/settings",
            body=json.dumps({"request_timeout": 45}).encode(),
        )
        assert st_unauth == 401

        # Out-of-range timeouts rejected (< 15 or > 60)
        for bad_val in (0, 14, 61, 120):
            st_bad, _, _ = _req(
                port,
                "POST",
                "/api/v1/settings",
                body=json.dumps({"request_timeout": bad_val}).encode(),
                headers={"X-Gatecrasher-Token": token},
            )
            assert st_bad == 400

            st_bad_up, _, _ = _req(
                port,
                "POST",
                "/api/v1/settings",
                body=json.dumps({"upstream_timeout": bad_val}).encode(),
                headers={"X-Gatecrasher-Token": token},
            )
            assert st_bad_up == 400

        # Valid boundaries (15 and 60) accepted and persisted via callback
        st_ok, _, raw_ok = _req(
            port,
            "POST",
            "/api/v1/settings",
            body=json.dumps({
                "request_timeout": 60,
                "upstream_timeout": 15,
                "default_ttl_hours": 48,
                "keepalive_interval_minutes": 30,
                "enable_http2": True,
            }).encode(),
            headers={"X-Gatecrasher-Token": token},
        )
        assert st_ok == 200
        res_ok = json.loads(raw_ok)
        assert res_ok["settings"]["request_timeout"] == 60
        assert res_ok["settings"]["upstream_timeout"] == 15
        assert router.config.request_timeout_s == 60.0
        assert router.config.upstream_timeout_s == 15.0
        assert router.config.default_ttl_hours == 48
        assert saved_updates and saved_updates[-1]["request_timeout"] == 60
        assert saved_updates[-1]["upstream_timeout"] == 15
    finally:
        srv.shutdown()
        t.join(timeout=3.0)
        srv.close_all()
        vault.close()


def test_server_swallows_broken_pipe_on_abrupt_client_disconnect(lan_server):
    import socket

    srv, _ = lan_server
    port = srv.server_address[1]

    # Connect, send a valid GET /api/v1/domains, then immediately abort socket with RST/close
    sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
    try:
        sock.sendall(f"GET /api/v1/domains HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"))
    finally:
        sock.close()

    # Subsequent request still succeeds cleanly
    st, _, raw = _req(port, "GET", "/health")
    assert st == 200
    assert json.loads(raw)["status"] == "ok"
