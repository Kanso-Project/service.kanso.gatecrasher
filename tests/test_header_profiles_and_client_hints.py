# -*- coding: utf-8 -*-
"""Tests for browser header profiles, Client Hints, Netscape cookies.txt, and SQLite v2.0->v2.1 migration."""
from __future__ import annotations

import sqlite3
import ssl

from kanso_gatecrasher.curl_parser import parse_curl_command, parse_netscape_cookies
from kanso_gatecrasher.header_profiles import (
    build_navigation_headers,
    create_browser_tls_context,
    supported_accept_encoding,
)
from kanso_gatecrasher.models import SessionBundle, clamp_timeout_seconds
from kanso_gatecrasher.vault import SessionVault


def test_navigation_header_profiles_and_ordering():
    chrome_hdrs = build_navigation_headers("chrome")
    chrome_keys = [k for k, _ in chrome_hdrs]
    assert chrome_keys[0] == "sec-ch-ua"
    assert "sec-ch-ua-mobile" in chrome_keys
    assert "sec-ch-ua-platform" in chrome_keys
    assert "Sec-Fetch-Dest" in chrome_keys
    assert "Priority" in chrome_keys

    android_hdrs = dict(build_navigation_headers("chrome_android"))
    assert android_hdrs["sec-ch-ua-mobile"] == "?1"
    assert android_hdrs["sec-ch-ua-platform"] == '"Android"'

    ff_keys = [k.lower() for k, _ in build_navigation_headers("firefox")]
    assert "sec-ch-ua" not in ff_keys
    assert ff_keys[0] == "user-agent"

    safari_keys = [k.lower() for k, _ in build_navigation_headers("safari")]
    assert "sec-ch-ua" not in safari_keys
    assert "sec-fetch-site" in safari_keys

    # User overrides replace template values cleanly without duplicating keys
    overridden = build_navigation_headers(
        "chrome",
        custom_headers={"User-Agent": "CustomUA/1.0", "sec-ch-ua-platform": '"Linux"'},
    )
    overridden_lower = [k.lower() for k, _ in overridden]
    assert overridden_lower.count("user-agent") == 1
    assert overridden_lower.count("sec-ch-ua-platform") == 1
    assert dict((k.lower(), v) for k, v in overridden)["sec-ch-ua-platform"] == '"Linux"'

    ae = supported_accept_encoding()
    assert "gzip" in ae and "deflate" in ae


def test_browser_tls_context_creation():
    ctx = create_browser_tls_context(alpn_protocols=["h2", "http/1.1"])
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_curl_parser_extracts_extra_client_hints():
    cmd = (
        "curl 'https://anime.example/watch' "
        "-H 'User-Agent: Mozilla/5.0 (Linux; Android 14) Chrome/131.0.0.0 Mobile Safari/537.36' "
        "-H 'sec-ch-ua: \"Chromium\";v=\"131\"' "
        "-H 'sec-ch-ua-platform: \"Android\"' "
        "-H 'sec-ch-ua-mobile: ?1' "
        "-H 'Cookie: cf_clearance=tok_android_123456; sid=xyz'"
    )
    parsed = parse_curl_command(cmd)
    assert parsed.domain == "anime.example"
    assert parsed.browser_profile == "chrome_android"
    assert parsed.sec_ch_ua == '"Chromium";v="131"'
    assert parsed.sec_ch_ua_platform == '"Android"'
    assert parsed.sec_ch_ua_mobile == "?1"
    assert parsed.cf_clearance == "tok_android_123456"


def test_netscape_cookies_txt_parser():
    raw = """# Netscape HTTP Cookie File
# Comment line
#HttpOnly_.anime.example\tTRUE\t/\tTRUE\t1893456000\tcf_clearance\tval=with=equals
.anime.example\tTRUE\t/watch\tFALSE\t0\tpref\tdark
malformed line ignored
"""
    items = parse_netscape_cookies(raw)
    assert len(items) == 2
    assert items[0].name == "cf_clearance"
    assert items[0].value == "val=with=equals"
    assert items[0].httpOnly is True
    assert items[0].secure is True
    assert items[0].expires == 1893456000
    assert items[1].name == "pref"
    assert items[1].path == "/watch"
    assert items[1].httpOnly is False


def test_smart_max_timeout_seconds_and_milliseconds():
    assert clamp_timeout_seconds(30) == 30.0
    assert clamp_timeout_seconds(45.5) == 45.5
    assert clamp_timeout_seconds(15000) == 15.0
    assert clamp_timeout_seconds(60000) == 60.0
    assert clamp_timeout_seconds(999999) == 60.0
    assert clamp_timeout_seconds(120) == 60.0
    assert clamp_timeout_seconds(0.2) == 15.0
    assert clamp_timeout_seconds(5000) == 15.0
    assert clamp_timeout_seconds(None, default_s=25.0) == 25.0
    assert clamp_timeout_seconds(None, default_s=5.0) == 15.0
    assert clamp_timeout_seconds(None, default_s=90.0) == 60.0


def test_vault_idempotent_v20_to_v21_migration_and_export_import(tmp_path):
    db_path = tmp_path / "session_vault.db"
    # Create a legacy v2.0.0 domain_sessions table lacking sec_ch_ua_platform/sec_ch_ua_mobile
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE domain_sessions (
            domain TEXT PRIMARY KEY,
            cf_clearance TEXT NOT NULL DEFAULT '',
            cookies_json TEXT NOT NULL DEFAULT '[]',
            user_agent TEXT NOT NULL DEFAULT '',
            sec_ch_ua TEXT NOT NULL DEFAULT '',
            accept_language TEXT NOT NULL DEFAULT '',
            browser_profile TEXT NOT NULL DEFAULT 'chrome',
            source TEXT NOT NULL DEFAULT 'curl_cffi',
            egress_ip TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            last_verified_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            last_status INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        INSERT INTO domain_sessions (
            domain, cf_clearance, cookies_json, user_agent, sec_ch_ua,
            accept_language, browser_profile, source, egress_ip,
            created_at, last_verified_at, expires_at, last_status
        ) VALUES ('legacy.example', 'old_tok', '[]', 'OldUA', '', '', 'chrome', 'webui_curl', '', 1, 1, 0, 200)
        """
    )
    conn.commit()
    conn.close()

    # Opening SessionVault migrates schema idempotently and preserves legacy row
    with SessionVault(db_path=db_path) as vault:
        legacy = vault.get_domain_session("legacy.example")
        assert legacy is not None
        assert legacy.cf_clearance == "old_tok"
        assert legacy.sec_ch_ua_platform == ""

        vault.upsert_domain_session(
            SessionBundle(
                domain="modern.example",
                cf_clearance="new_tok_999",
                sec_ch_ua='"Chromium";v="131"',
                sec_ch_ua_platform='"Android"',
                sec_ch_ua_mobile="?1",
                browser_profile="chrome_android",
                source="webui_curl",
            )
        )
        exported = vault.export_vault_dict()
        assert exported["schema_version"] == 2
        assert len(exported["domains"]) == 2

    # Import exported backup into a fresh vault on another device
    with SessionVault(data_dir=tmp_path / "device2") as vault2:
        summary = vault2.import_vault_dict(exported)
        assert summary["imported_count"] == 2
        restored = vault2.get_domain_session("modern.example")
        assert restored is not None
        assert restored.sec_ch_ua_platform == '"Android"'
        assert restored.sec_ch_ua_mobile == "?1"
