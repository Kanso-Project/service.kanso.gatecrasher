# -*- coding: utf-8 -*-
"""Tests for FlareSolverr-compatible POST /v1 and GET /health protocol & server guards."""
from __future__ import annotations

import http.client
import json
import threading
import pytest

from kanso_gatecrasher.models import CookieItem, MAX_INBOUND_BODY_BYTES, VERSION
from kanso_gatecrasher.router import RequestRouter, RouterConfig
from kanso_gatecrasher.server import create_server
from kanso_gatecrasher.sessions import SessionManager
from kanso_gatecrasher.transports.base import BaseTransport, TransportResult
from kanso_gatecrasher.vault import SessionVault


class _MockTransport(BaseTransport):
    name = "mock"

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.next_result: TransportResult | None = None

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
        self.calls.append({
            "url": url,
            "method": method,
            "headers": dict(headers or {}),
            "cookies": list(cookies or []),
            "post_data": post_data,
            "timeout_s": timeout_s,
            "proxy": proxy,
            "browser_profile": browser_profile,
        })
        if self.next_result is not None:
            return self.next_result
        return TransportResult(
            url=url,
            status=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body="<html>ok</html>",
            cookies=[CookieItem(name="cf_clearance", value="tok_secret_123456", domain="example.com", httpOnly=True, secure=True)],
            user_agent="MockBrowser/1.0",
            transport_name="mock",
            content_type="text/html",
        )


@pytest.fixture()
def live_server(tmp_path):
    vault = SessionVault(data_dir=tmp_path)
    sessions = SessionManager(vault)
    mock_tr = _MockTransport()
    logs: list[tuple[str, str]] = []
    router = RequestRouter(
        vault=vault,
        session_manager=sessions,
        config=RouterConfig(enable_http2=True),
        h2_transport=mock_tr,
        stdlib_transport=mock_tr,
        log_fn=lambda msg, level="info": logs.append((level, msg)),
    )
    srv = create_server(
        host="127.0.0.1",
        port=0,
        vault=vault,
        router=router,
        log_fn=lambda msg, level="info": logs.append((level, msg)),
    )
    srv._test_logs = logs
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        yield srv, mock_tr
    finally:
        srv.shutdown()
        t.join(timeout=3.0)
        srv.close_all()
        vault.close()


def _http_req(port: int, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        req_headers = dict(headers or {})
        if body is not None and "Content-Length" not in req_headers:
            req_headers["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, dict(resp.getheaders()), raw
    finally:
        conn.close()


def test_health_endpoint_capabilities(live_server):
    srv, _ = live_server
    port = srv.server_address[1]
    status, headers, raw = _http_req(port, "GET", "/health")
    assert status == 200
    data = json.loads(raw)
    assert data["status"] == "ok"
    assert data["version"] == VERSION == "2.1.7"
    assert data["request_timeout_s"] == 30
    assert data["http2_available"] is True
    assert "doh_configured" in data
    assert "cached_domains_count" in data
    assert "curl_cffi_available" not in data
    assert "local_browser_detected" not in data
    assert headers.get("Cache-Control") == "no-store"
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"


def test_v1_request_get_post_smart_timeout_and_content_type(live_server):
    srv, mock_tr = live_server
    port = srv.server_address[1]

    # request.get with maxTimeout in ms (15000 -> 15.0s) & dict proxy
    payload = json.dumps({
        "cmd": "request.get",
        "url": "https://example.com/page",
        "maxTimeout": 15000,
        "returnOnlyCookies": False,
        "proxy": {"url": "http://192.0.2.50:8080", "username": "u", "password": "secret"},
        "cookies": [{"name": "pref", "value": "dark", "domain": "example.com"}],
    }).encode("utf-8")
    status, _, raw = _http_req(port, "POST", "/v1", body=payload, headers={"Content-Type": "application/json"})
    assert status == 200
    data = json.loads(raw)
    assert data["status"] == "ok"
    assert data["solution"]["response"] == "<html>ok</html>"
    assert data["solution"]["contentType"] == "text/html"
    assert data["solution"]["userAgent"] == "MockBrowser/1.0"
    assert any(c["name"] == "cf_clearance" for c in data["solution"]["cookies"])
    assert mock_tr.calls[-1]["timeout_s"] == 15.0
    assert mock_tr.calls[-1]["proxy"] == "http://u:secret@192.0.2.50:8080"

    # request.post with maxTimeout in seconds (30 -> 30.0s) & returnOnlyCookies=True
    post_payload = json.dumps({
        "cmd": "request.post",
        "url": "https://example.com/submit",
        "postData": "a=1&b=2",
        "maxTimeout": 30,
        "returnOnlyCookies": True,
    }).encode("utf-8")
    status2, _, raw2 = _http_req(port, "POST", "/v1", body=post_payload, headers={"Content-Type": "application/json"})
    assert status2 == 200
    data2 = json.loads(raw2)
    assert data2["solution"]["response"] == ""
    assert mock_tr.calls[-1]["timeout_s"] == 30.0
    assert mock_tr.calls[-1]["method"] == "POST"
    assert mock_tr.calls[-1]["post_data"] == "a=1&b=2"
    assert mock_tr.calls[-1]["headers"].get("Content-Type") == "application/x-www-form-urlencoded"


def test_v1_sessions_lifecycle_and_cookie_persistence(live_server):
    srv, mock_tr = live_server
    port = srv.server_address[1]

    st, _, raw = _http_req(port, "POST", "/v1", body=json.dumps({"cmd": "sessions.create", "session": "s1"}).encode())
    assert st == 200
    assert json.loads(raw)["session"] == "s1"

    st, _, raw = _http_req(port, "POST", "/v1", body=json.dumps({"cmd": "sessions.list"}).encode())
    assert st == 200
    assert "s1" in json.loads(raw)["sessions"]

    mock_tr.next_result = TransportResult(
        url="https://session-site.example/step1",
        status=200,
        body="step1",
        cookies=[CookieItem(name="sid_cookie", value="abc123", domain="session-site.example")],
        user_agent="MockUA",
    )
    st, _, _ = _http_req(
        port,
        "POST",
        "/v1",
        body=json.dumps({"cmd": "request.get", "url": "https://session-site.example/step1", "session": "s1"}).encode(),
    )
    assert st == 200

    srv.vault.invalidate_domain_session("session-site.example")
    mock_tr.next_result = TransportResult(url="https://session-site.example/step2", status=200, body="step2", cookies=[])
    st, _, _ = _http_req(
        port,
        "POST",
        "/v1",
        body=json.dumps({"cmd": "request.get", "url": "https://session-site.example/step2", "session": "s1"}).encode(),
    )
    assert st == 200
    sent_names = {c.name for c in mock_tr.calls[-1]["cookies"]}
    assert "sid_cookie" in sent_names

    st, _, _ = _http_req(port, "POST", "/v1", body=json.dumps({"cmd": "sessions.destroy", "session": "s1"}).encode())
    assert st == 200
    st, _, raw = _http_req(port, "POST", "/v1", body=json.dumps({"cmd": "sessions.list"}).encode())
    assert "s1" not in json.loads(raw)["sessions"]


def test_v1_rejects_bad_url_schemes_oversized_body_and_csrf_origin(live_server):
    srv, _ = live_server
    port = srv.server_address[1]

    st, _, raw = _http_req(port, "POST", "/v1", body=json.dumps({"cmd": "request.get", "url": "file:///etc/passwd"}).encode())
    assert st == 400
    assert json.loads(raw)["status"] == "error"

    st, _, _ = _http_req(
        port,
        "POST",
        "/v1",
        body=json.dumps({"cmd": "sessions.list"}).encode(),
        headers={"Origin": "https://evil.example"},
    )
    assert st == 403

    st, _, _ = _http_req(
        port,
        "POST",
        "/v1",
        body=b"",
        headers={"Content-Length": str(MAX_INBOUND_BODY_BYTES + 10)},
    )
    assert st == 413


def test_v1_logs_secret_free_telemetry_and_warns_on_post_root(live_server):
    srv, _ = live_server
    port = srv.server_address[1]
    srv._test_logs.clear()

    payload = json.dumps({
        "cmd": "request.get",
        "url": "https://animepahe.pw/api?m=search&secret_q=topsecret",
        "cookies": [{"name": "cf_clearance", "value": "raw_secret_cf_999999", "domain": "animepahe.pw"}],
    }).encode("utf-8")
    st, _, _ = _http_req(port, "POST", "/v1", body=payload, headers={"Content-Type": "application/json"})
    assert st == 200
    assert any(
        lvl == "info" and "/v1 request.get animepahe.pw -> status=200" in msg
        for lvl, msg in srv._test_logs
    )
    # Never log raw cookies or query string secrets
    assert all("raw_secret_cf_999999" not in msg and "topsecret" not in msg for _, msg in srv._test_logs)

    st_root, _, _ = _http_req(port, "POST", "/", body=b"{}", headers={"Content-Type": "application/json"})
    assert st_root == 404
    assert any(lvl == "warning" and "POST / rejected" in msg for lvl, msg in srv._test_logs)
