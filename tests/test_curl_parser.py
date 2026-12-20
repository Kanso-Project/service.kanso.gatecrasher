# -*- coding: utf-8 -*-
"""Tests for Bash & Windows CMD 'Copy as cURL' parser edge cases."""
from __future__ import annotations

import pytest

from kanso_gatecrasher.curl_parser import parse_curl_command


def test_parse_bash_curl_merges_cookie_header_and_b_flag_and_preserves_equals():
    snippet = r"""
    curl 'https://www.example.co.uk/anime/list' \
      -H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36' \
      -H $'sec-ch-ua: "Chromium";v="131", "Google Chrome";v="131"' \
      -H 'accept-language: en-US,en;q=0.9' \
      -H 'cookie: cf_clearance=abc==def=123; theme=dark' \
      -b 'session_jwt=eyJhbGciOi==; other=1' \
      --compressed
    """
    parsed = parse_curl_command(snippet)
    assert parsed.url == "https://www.example.co.uk/anime/list"
    assert parsed.domain == "example.co.uk"
    assert parsed.cf_clearance == "abc==def=123"
    cookie_map = {c.name: c.value for c in parsed.cookies}
    assert cookie_map["cf_clearance"] == "abc==def=123"
    assert cookie_map["theme"] == "dark"
    assert cookie_map["session_jwt"] == "eyJhbGciOi=="
    assert cookie_map["other"] == "1"
    assert parsed.browser_profile == "chrome"
    assert "Chromium" in parsed.sec_ch_ua
    assert parsed.accept_language == "en-US,en;q=0.9"


def test_parse_windows_cmd_curl_with_caret_escapes():
    snippet = (
        'curl ^"https://anitaku.com.ro/watch^" ^\r\n'
        '  -H ^"user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/101.0.1210.53^" ^\r\n'
        '  -H ^"sec-ch-ua: ^\\^"Microsoft Edge^\\^";v=^\\^"101^\\^"^" ^\r\n'
        '  -H ^"Cookie: cf_clearance=win_tok=99; sid=42^"'
    )
    parsed = parse_curl_command(snippet)
    assert parsed.domain == "anitaku.com.ro"
    assert parsed.cf_clearance == "win_tok=99"
    assert parsed.browser_profile == "edge"
    cookie_map = {c.name: c.value for c in parsed.cookies}
    assert cookie_map["sid"] == "42"


def test_parse_curl_rejects_empty_or_non_http_scheme():
    with pytest.raises(ValueError):
        parse_curl_command("")
    with pytest.raises(ValueError):
        parse_curl_command("curl 'file:///etc/passwd' -H 'Cookie: a=1'")
