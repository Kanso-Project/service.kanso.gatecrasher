# -*- coding: utf-8 -*-
"""Browser-authentic navigation header templates, Client Hints, OpenSSL cipher tuning & stdlib decompression."""
from __future__ import annotations

import gzip
import ssl
from typing import Mapping
import zlib

try:
    from compression import zstd as _stdlib_zstd  # type: ignore[import-not-found]
except ImportError:
    _stdlib_zstd = None

# Chrome-aligned OpenSSL TLS cipher suite priority (excludes legacy SHA1/DHE/ARIA/RC4/3DES)
CHROME_ALIGNED_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305:"
    "!aNULL:!eNULL:!MD5:!DSS:!RC4:!3DES:!SHA1:!DHE:!ARIA"
)

_HOP_BY_HOP_H2 = frozenset({
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
})

_DEFAULT_UAS: dict[str, str] = {
    "chrome": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "chrome_android": (
        "Mozilla/5.0 (Linux; Android 13; Pixel 7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.6778.135 Mobile Safari/537.36"
    ),
    "edge": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
    ),
    "firefox": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) "
        "Gecko/20100101 Firefox/135.0"
    ),
    "safari": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/18.0 Safari/605.1.15"
    ),
    "safari_ios": (
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) "
        "Version/18.0 Mobile/15E148 Safari/604.1"
    ),
}

_CHROME_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,"
    "image/avif,image/webp,image/apng,*/*;q=0.8,"
    "application/signed-exchange;v=b3;q=0.7"
)
_GENERIC_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"


def has_stdlib_zstd() -> bool:
    """Return True if Python 3.14+ stdlib compression.zstd is available."""
    return _stdlib_zstd is not None


def supported_accept_encoding() -> str:
    """Advertise only encodings decodable natively via Python stdlib."""
    if _stdlib_zstd is not None:
        return "gzip, deflate, zstd"
    return "gzip, deflate"


def decompress_body(raw: bytes, encoding: str, max_bytes: int) -> bytes:
    """Decompress gzip, deflate, or stdlib zstd content bounded to max_bytes."""
    enc = (encoding or "").strip().lower()
    if not raw or not enc:
        return raw[:max_bytes]
    try:
        if "gzip" in enc:
            return gzip.decompress(raw)[:max_bytes]
        if "deflate" in enc:
            try:
                return zlib.decompress(raw)[:max_bytes]
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)[:max_bytes]
        if "zstd" in enc and _stdlib_zstd is not None:
            return _stdlib_zstd.decompress(raw)[:max_bytes]
    except Exception:
        return raw[:max_bytes]
    return raw[:max_bytes]


def create_browser_tls_context(alpn_protocols: list[str] | None = None) -> ssl.SSLContext:
    """Create a hardened TLS 1.2+ SSLContext with Chrome-aligned OpenSSL cipher priority."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_default_certs()
    if hasattr(ssl, "TLSVersion"):
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except ValueError:
            pass
    try:
        ctx.set_ciphers(CHROME_ALIGNED_CIPHERS)
    except ssl.SSLError:
        # Older/custom OpenSSL builds may not accept all cipher exclusions; fall back safely
        pass
    if alpn_protocols and hasattr(ctx, "set_alpn_protocols"):
        try:
            ctx.set_alpn_protocols(alpn_protocols)
        except (ssl.SSLError, NotImplementedError, ValueError):
            pass
    return ctx


def build_navigation_headers(
    browser_profile: str = "chrome",
    custom_headers: Mapping[str, str] | None = None,
    *,
    user_agent: str = "",
    sec_ch_ua: str = "",
    sec_ch_ua_mobile: str = "",
    sec_ch_ua_platform: str = "",
    accept_language: str = "",
    for_http2: bool = False,
) -> list[tuple[str, str]]:
    """Build exact browser-ordered navigation headers matching curl-impersonate profiles."""
    prof = (browser_profile or "chrome").strip().lower()
    if prof not in _DEFAULT_UAS:
        if prof.startswith("edge"):
            prof = "edge"
        elif prof.startswith("firefox"):
            prof = "firefox"
        elif "safari" in prof and "ios" in prof:
            prof = "safari_ios"
        elif prof.startswith("safari"):
            prof = "safari"
        elif "android" in prof:
            prof = "chrome_android"
        else:
            prof = "chrome"

    eff_ua = user_agent or _DEFAULT_UAS[prof]
    eff_lang = accept_language or "en-US,en;q=0.9"
    eff_enc = supported_accept_encoding()

    if prof == "firefox":
        base: list[tuple[str, str]] = [
            ("User-Agent", eff_ua),
            ("Accept", _GENERIC_ACCEPT),
            ("Accept-Language", eff_lang),
            ("Accept-Encoding", eff_enc),
            ("Upgrade-Insecure-Requests", "1"),
            ("Sec-Fetch-Dest", "document"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Site", "none"),
            ("Sec-Fetch-User", "?1"),
            ("Priority", "u=0, i"),
        ]
    elif prof in ("safari", "safari_ios"):
        base = [
            ("Upgrade-Insecure-Requests", "1"),
            ("User-Agent", eff_ua),
            ("Accept", _GENERIC_ACCEPT),
            ("Sec-Fetch-Site", "none"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-Dest", "document"),
            ("Accept-Language", eff_lang),
            ("Priority", "u=0, i"),
            ("Accept-Encoding", eff_enc),
        ]
    else:
        default_ch_ua = (
            '"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"'
            if prof == "edge"
            else '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"'
        )
        default_mobile = "?1" if prof == "chrome_android" else "?0"
        default_platform = '"Android"' if prof == "chrome_android" else '"Windows"'
        base = [
            ("sec-ch-ua", sec_ch_ua or default_ch_ua),
            ("sec-ch-ua-mobile", sec_ch_ua_mobile or default_mobile),
            ("sec-ch-ua-platform", sec_ch_ua_platform or default_platform),
            ("Upgrade-Insecure-Requests", "1"),
            ("User-Agent", eff_ua),
            ("Accept", _CHROME_ACCEPT),
            ("Sec-Fetch-Site", "none"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Sec-Fetch-User", "?1"),
            ("Sec-Fetch-Dest", "document"),
            ("Accept-Encoding", eff_enc),
            ("Accept-Language", eff_lang),
            ("Priority", "u=0, i"),
        ]

    # Merge explicit caller headers while preserving exact browser header positions
    if custom_headers:
        index_by_lower = {k.lower(): idx for idx, (k, _) in enumerate(base)}
        for raw_k, raw_v in custom_headers.items():
            if raw_k is None or raw_v is None:
                continue
            k_str = str(raw_k).strip()
            v_str = str(raw_v)
            low = k_str.lower()
            if not k_str or low == "cookie":
                continue
            if low in index_by_lower:
                idx = index_by_lower[low]
                base[idx] = (base[idx][0], v_str)
            else:
                index_by_lower[low] = len(base)
                base.append((k_str, v_str))

    if for_http2:
        return [(k.lower(), v) for k, v in base if k.lower() not in _HOP_BY_HOP_H2]
    return base
