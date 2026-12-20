# -*- coding: utf-8 -*-
"""Tests for SessionVault SQLite WAL, domain normalization, interstitial eviction & log redaction."""
from __future__ import annotations

import os
import stat

from kanso_gatecrasher.interstitial import (
    STATE_HARD_BLOCK,
    STATE_INTERSTITIAL,
    STATE_OK,
    STATE_RATE_LIMITED,
    classify_response,
)
from kanso_gatecrasher.models import (
    CookieItem,
    GatecrasherRequest,
    SessionBundle,
    cookie_matches_host,
    normalize_domain,
    parent_domain_candidates,
    redact_headers,
    redact_secret,
)
from kanso_gatecrasher.router import RequestRouter, RouterConfig
from kanso_gatecrasher.sessions import SessionManager
from kanso_gatecrasher.transports.base import BaseTransport, TransportResult
from kanso_gatecrasher.vault import SessionVault


def test_domain_normalization_and_multipart_tld_safety():
    assert normalize_domain("https://www.Anitaku.com.ro:443/path") == "anitaku.com.ro"
    assert parent_domain_candidates("sub.anitaku.com.ro") == ["sub.anitaku.com.ro", "anitaku.com.ro"]
    assert parent_domain_candidates("anitaku.com.ro") == ["anitaku.com.ro"]
    assert parent_domain_candidates("shop.example.co.uk") == ["shop.example.co.uk", "example.co.uk"]
    assert cookie_matches_host(".com.ro", "anitaku.com.ro") is False
    assert cookie_matches_host(".co.uk", "example.co.uk") is False
    assert cookie_matches_host(".anitaku.com.ro", "sub.anitaku.com.ro") is True


def test_vault_wal_permissions_persistence_and_sql_delete_clear(tmp_path):
    with SessionVault(data_dir=tmp_path) as vault:
        if os.name == "posix":
            mode = stat.S_IMODE(os.stat(vault.db_path).st_mode)
            assert mode == 0o600

        bundle = SessionBundle(
            domain="www.example.com",
            cf_clearance="super_secret_clearance_value_999",
            cookies=[
                CookieItem(name="cf_clearance", value="super_secret_clearance_value_999", domain="example.com", httpOnly=True, secure=True),
                CookieItem(name="sid", value="sibling_val", domain="example.com"),
            ],
            user_agent="Mozilla/5.0 Chrome/131.0.0.0",
            sec_ch_ua='"Chromium";v="131"',
            sec_ch_ua_platform='"Android"',
            sec_ch_ua_mobile="?1",
            source="webui_curl",
            last_status=200,
        )
        vault.upsert_domain_session(bundle)

        fetched = vault.get_domain_session("https://sub.example.com/page")
        assert fetched is not None
        assert fetched.domain == "example.com"
        assert fetched.cf_clearance == "super_secret_clearance_value_999"
        assert fetched.sec_ch_ua_platform == '"Android"'
        assert fetched.sec_ch_ua_mobile == "?1"

        public_list = vault.list_domain_sessions(redact=True)
        assert len(public_list) == 1
        assert "super_secret_clearance_value_999" not in str(public_list[0])
        assert public_list[0]["has_cf_clearance"] is True

        vault.clear_all()
        assert vault.db_path.is_file()
        assert vault.count_domain_sessions() == 0


def test_interstitial_classification_expanded_markers():
    assert classify_response(200, {}, "<html>Hello</html>") == STATE_OK
    assert classify_response(403, {"cf-mitigated": "challenge"}, "") == STATE_INTERSTITIAL
    assert classify_response(503, {}, "<title>Just a moment...</title><div id='cf-browser-verification'>") == STATE_INTERSTITIAL
    assert classify_response(403, {}, "<div id='turnstile-wrapper'><input name='cf-turnstile-response'></div>") == STATE_INTERSTITIAL
    assert classify_response(503, {}, "<div id='cf-challenge-running'></div>") == STATE_INTERSTITIAL
    assert classify_response(403, {}, "<div class='cf-error-title'>Access Denied</div>") == STATE_HARD_BLOCK
    assert classify_response(403, {}, "<h1>Sorry, you have been blocked</h1> Error 1020") == STATE_HARD_BLOCK
    assert classify_response(429, {}, "Too many requests") == STATE_RATE_LIMITED


def test_vault_replay_sends_client_hints_evicts_on_interstitial_and_redacts_logs(tmp_path):
    logs: list[str] = []
    seen_headers: list[dict] = []

    class _ChallengeThenOkTransport(BaseTransport):
        name = "test_tr"

        def __init__(self) -> None:
            self.call_count = 0

        def is_available(self) -> bool:
            return True

        def fetch(self, url, **kwargs):
            self.call_count += 1
            seen_headers.append(dict(kwargs.get("headers") or {}))
            if self.call_count == 1:
                return TransportResult(
                    url=url,
                    status=403,
                    headers={"cf-mitigated": "challenge"},
                    body="Just a moment...",
                    cookies=[],
                )
            return TransportResult(
                url=url,
                status=200,
                headers={},
                body="<html>fresh</html>",
                cookies=[CookieItem(name="cf_clearance", value="fresh_token_1234567890", domain="example.com")],
            )

    with SessionVault(data_dir=tmp_path) as vault:
        vault.upsert_domain_session(
            SessionBundle(
                domain="example.com",
                cf_clearance="expired_secret_token_987654321",
                user_agent="Mozilla/5.0 Chrome/131.0.0.0",
                sec_ch_ua='"Chromium";v="131"',
                sec_ch_ua_platform='"Android"',
                sec_ch_ua_mobile="?1",
            )
        )
        tr = _ChallengeThenOkTransport()
        router = RequestRouter(
            vault=vault,
            session_manager=SessionManager(vault),
            config=RouterConfig(enable_http2=True),
            h2_transport=tr,
            stdlib_transport=tr,
            log_fn=lambda m, lvl="info": logs.append(m),
        )
        res = router.resolve(GatecrasherRequest(url="https://example.com/watch"))
        assert res.status == 200
        assert res.tier == 1
        assert tr.call_count == 2
        # First call (Tier 0 replay) included persisted Client Hints
        assert seen_headers[0].get("Sec-CH-UA-Platform") == '"Android"'
        assert seen_headers[0].get("Sec-CH-UA-Mobile") == "?1"
        assert all("expired_secret_token_987654321" not in line for line in logs)
        updated = vault.get_domain_session("example.com")
        assert updated is not None
        assert updated.cf_clearance == "fresh_token_1234567890"


def test_keepalive_slides_ttl_refreshes_cookies_and_ignores_transient_network_errors(tmp_path):
    from kanso_gatecrasher.transports.base import TransportConnectionError

    called_urls: list[str] = []

    class _KeepAliveTransport(BaseTransport):
        name = "h2"

        def is_available(self) -> bool:
            return True

        def fetch(self, url, **kwargs):
            called_urls.append(url)
            if "wcostream.tv" in url:
                raise TransportConnectionError("temporary wifi sleep")
            return TransportResult(
                url=url,
                status=200,
                headers={"Content-Type": "text/html"},
                body="<html>ok</html>",
                cookies=[CookieItem(name="animepahe_session", value="refreshed_sid", domain="animepahe.pw")],
            )

    with SessionVault(data_dir=tmp_path) as vault:
        vault.upsert_domain_session(
            SessionBundle(
                domain="animepahe.pw",
                cf_clearance="ap_tok_1234567890",
                cookies=[CookieItem(name="cf_clearance", value="ap_tok_1234567890", domain="animepahe.pw")],
                expires_at=int(__import__("time").time()) + 300,
            )
        )
        vault.upsert_domain_session(
            SessionBundle(
                domain="wcostream.tv",
                cf_clearance="wco_tok_1234567890",
                cookies=[CookieItem(name="cf_clearance", value="wco_tok_1234567890", domain="wcostream.tv")],
            )
        )
        tr = _KeepAliveTransport()
        router = RequestRouter(
            vault=vault,
            session_manager=SessionManager(vault),
            config=RouterConfig(default_ttl_hours=24, keepalive_interval_minutes=60),
            h2_transport=tr,
            stdlib_transport=tr,
        )
        out = router.keepalive_cached_sessions()
        assert out["animepahe.pw"] == "200 ok"
        assert out["wcostream.tv"] == "network_error"
        assert "https://www.wcostream.tv/" in called_urls
        # animepahe.pw TTL slid forward (~24h) and refreshed sibling cookie merged
        ap = vault.get_domain_session("animepahe.pw")
        assert ap is not None
        assert ap.expires_at > int(__import__("time").time()) + 80000
        assert any(c.name == "animepahe_session" and c.value == "refreshed_sid" for c in ap.cookies)
        # wcostream.tv was NOT evicted on transient network error
        assert vault.get_domain_session("wcostream.tv") is not None


def test_transient_503_preserves_vault_session_until_consecutive_failure(tmp_path):
    logs: list[str] = []

    class _Burst503Transport(BaseTransport):
        name = "h2"

        def __init__(self) -> None:
            self.seq = [
                # Call 1 (Tier 0): transient 503 without cf-mitigated -> preserved (strike 1/2)
                TransportResult(url="https://www.wcostream.tv/search", status=503, headers={}, body="Just a moment...", cookies=[]),
                # Call 2 (Tier 1 fallback for req 1): 503
                TransportResult(url="https://www.wcostream.tv/search", status=503, headers={}, body="Just a moment...", cookies=[]),
                # Call 3 (Tier 0 for req 2): 200 OK -> resets strike counter!
                TransportResult(url="https://www.wcostream.tv/search", status=200, headers={}, body="<html>ok</html>", cookies=[]),
                # Call 4 (Tier 0 for req 3): another single 503 -> still preserved (strike 1/2 again)
                TransportResult(url="https://www.wcostream.tv/search", status=503, headers={}, body="Just a moment...", cookies=[]),
                # Call 5 (Tier 1 fallback for req 3): 503
                TransportResult(url="https://www.wcostream.tv/search", status=503, headers={}, body="Just a moment...", cookies=[]),
                # Call 6 (Tier 0 for req 4): 2nd consecutive 503 -> evicts!
                TransportResult(url="https://www.wcostream.tv/search", status=503, headers={}, body="Just a moment...", cookies=[]),
                # Call 7 (Tier 1 fallback for req 4): 503
                TransportResult(url="https://www.wcostream.tv/search", status=503, headers={}, body="Just a moment...", cookies=[]),
            ]

        def is_available(self) -> bool:
            return True

        def fetch(self, url, **kwargs):
            return self.seq.pop(0)

    with SessionVault(data_dir=tmp_path) as vault:
        vault.upsert_domain_session(
            SessionBundle(
                domain="wcostream.tv",
                cf_clearance="wco_valid_secret_token_12345",
                cookies=[CookieItem(name="cf_clearance", value="wco_valid_secret_token_12345", domain="wcostream.tv")],
            )
        )
        tr = _Burst503Transport()
        router = RequestRouter(
            vault=vault,
            session_manager=SessionManager(vault),
            config=RouterConfig(enable_http2=True),
            h2_transport=tr,
            stdlib_transport=tr,
            log_fn=lambda m, lvl="info": logs.append(m),
        )

        # Req 1: single 503 -> preserved
        r1 = router.resolve(GatecrasherRequest(url="https://www.wcostream.tv/search", method="POST", post_data="catara=test"))
        assert r1.status == 503
        assert vault.get_domain_session("wcostream.tv") is not None

        # Req 2: 200 OK -> resets strike counter
        r2 = router.resolve(GatecrasherRequest(url="https://www.wcostream.tv/search", method="POST", post_data="catara=test"))
        assert r2.status == 200
        assert r2.tier == 0
        assert vault.get_domain_session("wcostream.tv") is not None

        # Req 3: single 503 after reset -> still preserved
        r3 = router.resolve(GatecrasherRequest(url="https://www.wcostream.tv/search", method="POST", post_data="catara=test"))
        assert r3.status == 503
        assert vault.get_domain_session("wcostream.tv") is not None

        # Req 4: 2nd consecutive 503 -> evicted
        r4 = router.resolve(GatecrasherRequest(url="https://www.wcostream.tv/search", method="POST", post_data="catara=test"))
        assert r4.status == 503
        assert vault.get_domain_session("wcostream.tv") is None
        assert all("wco_valid_secret_token_12345" not in line for line in logs)


def test_secret_redaction_helpers():
    assert "my_raw_secret" not in redact_secret("my_raw_secret_token_value")
    hdrs = redact_headers({"Cookie": "cf_clearance=topsecret", "User-Agent": "Chrome/131"})
    assert "topsecret" not in hdrs["Cookie"]
    assert hdrs["User-Agent"] == "Chrome/131"
