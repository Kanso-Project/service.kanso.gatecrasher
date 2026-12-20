# -*- coding: utf-8 -*-
"""Tests for curl_cffi, httpx, stdlib, and upstream transports + Android noexec fallback."""
from __future__ import annotations

from enum import Enum
from http.cookiejar import Cookie, CookieJar
import sys
import types
import pytest

from kanso_gatecrasher.models import CookieItem, GatecrasherRequest
from kanso_gatecrasher.router import RequestRouter, RouterConfig
from kanso_gatecrasher.sessions import SessionManager
from kanso_gatecrasher.transports import curl_cffi_transport as cffi_mod
from kanso_gatecrasher.transports import httpx_transport as httpx_mod
from kanso_gatecrasher.transports.base import TransportError
from kanso_gatecrasher.transports.upstream_transport import UpstreamTransport, is_self_relay
from kanso_gatecrasher.vault import SessionVault


class _FakeBrowserType(str, Enum):
    chrome124 = "chrome124"
    chrome131 = "chrome131"
    chrome131_android = "chrome131_android"
    firefox135 = "firefox135"
    safari180 = "safari180"
    edge101 = "edge101"


def test_android_noexec_oserror_fallback_to_pure_python(monkeypatch, tmp_path):
    cffi_mod._reset_probe_cache()
    httpx_mod._reset_probe_cache()

    real_import = __import__

    def _failing_import(name, *args, **kwargs):
        if name == "curl_cffi" or name.startswith("curl_cffi."):
            raise OSError("dlopen failed: library mounted noexec on Android ARM")
        if name == "httpx":
            raise ImportError("httpx not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", _failing_import)

    vault = SessionVault(data_dir=tmp_path)
    try:
        router = RequestRouter(vault=vault, session_manager=SessionManager(vault))
        caps = router.get_capabilities()
        assert caps["curl_cffi_available"] is False
        assert caps["active_transport"] == "stdlib"
    finally:
        vault.close()
        cffi_mod._reset_probe_cache()
        httpx_mod._reset_probe_cache()


def test_curl_cffi_profile_selection_impersonate_fallback_streaming_and_rest_attrs(monkeypatch):
    cffi_mod._reset_probe_cache()

    class _FakeImpersonateError(Exception):
        pass

    _FakeImpersonateError.__name__ = "ImpersonateError"

    sessions_closed = []
    impersonate_attempts = []

    class _FakeResponse:
        def __init__(self, url: str) -> None:
            self.url = url
            self.status_code = 200
            self.headers = {"Content-Type": "text/html"}
            self.encoding = "utf-8"
            jar = CookieJar()
            ck = Cookie(
                version=0,
                name="cf_clearance",
                value="val_abc",
                port=None,
                port_specified=False,
                domain="example.com",
                domain_specified=True,
                domain_initial_dot=False,
                path="/",
                path_specified=True,
                secure=True,
                expires=1999999999,
                discard=False,
                comment=None,
                comment_url=None,
                rest={"HttpOnly": "True", "SameSite": "Lax"},
                rfc2109=False,
            )
            jar.set_cookie(ck)
            self.cookies = types.SimpleNamespace(jar=jar)

        def iter_content(self, chunk_size=65536):
            yield b"A" * 50
            yield b"B" * 50
            yield b"C" * 50

        def close(self):
            pass

    class _FakeSession:
        def __init__(self, **kwargs):
            self.impersonate = kwargs.get("impersonate")
            impersonate_attempts.append(self.impersonate)

        def request(self, **kwargs):
            if self.impersonate == "chrome131":
                raise _FakeImpersonateError("unsupported target in older build")
            return _FakeResponse(kwargs["url"])

        def close(self):
            sessions_closed.append(self.impersonate)

    fake_cffi_req = types.SimpleNamespace(BrowserType=_FakeBrowserType, Session=_FakeSession)
    fake_cffi_exc = types.SimpleNamespace(ImpersonateError=_FakeImpersonateError)
    monkeypatch.setattr(cffi_mod, "_load_curl_cffi", lambda log_fn=None: (fake_cffi_req, fake_cffi_exc))

    target, family = cffi_mod.select_impersonate_profile(
        user_agent="Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36",
        cffi_requests=fake_cffi_req,
    )
    assert target == "chrome131"
    assert family == "chrome"

    transport = cffi_mod.CurlCffiTransport()
    res = transport.fetch(
        url="https://example.com/test",
        headers={"User-Agent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"},
        max_bytes=80,
    )
    # First tried chrome131 -> ImpersonateError -> retried with family alias "chrome"
    assert impersonate_attempts == ["chrome131", "chrome"]
    assert sessions_closed == ["chrome131", "chrome"]
    # Streaming cap enforced at 80 bytes
    assert len(res.body) == 80
    assert res.body.startswith("A" * 50 + "B" * 30)
    # Case-insensitive HttpOnly / SameSite extraction
    assert len(res.cookies) == 1
    assert res.cookies[0].httpOnly is True
    assert res.cookies[0].sameSite == "Lax"
    cffi_mod._reset_probe_cache()


def test_httpx_transport_streaming_cap_and_client_close(monkeypatch):
    httpx_mod._reset_probe_cache()
    closed = []

    class _FakeStreamResp:
        url = "https://example.com/h2"
        status_code = 200
        headers = {"Content-Type": "text/plain"}
        encoding = "utf-8"
        cookies = {"sid": "xyz"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def iter_bytes(self, chunk_size=65536):
            yield b"0123456789"
            yield b"abcdefghij"

    class _FakeHttpxClient:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            closed.append(True)

        def stream(self, method, url, **kwargs):
            return _FakeStreamResp()

    fake_httpx = types.SimpleNamespace(Client=_FakeHttpxClient)
    monkeypatch.setattr(httpx_mod, "_load_httpx", lambda: (fake_httpx, True))

    tr = httpx_mod.HttpxTransport()
    assert tr.is_available() is True
    assert tr.is_http2_available() is True
    res = tr.fetch("https://example.com/h2", max_bytes=12)
    assert res.body == "0123456789ab"
    assert closed == [True]
    httpx_mod._reset_probe_cache()


def test_upstream_self_relay_and_hop_guards():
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
        up_remote.forward("https://example.com/", incoming_hop=True)
