# -*- coding: utf-8 -*-
"""Core data models, domain normalization, URL/proxy validation, and redaction."""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Mapping
from urllib.parse import quote, urlsplit

VERSION = "2.1.6"

# Request timeout bounds (seconds)
MIN_REQUEST_TIMEOUT_S = 15.0
MAX_REQUEST_TIMEOUT_S = 60.0
DEFAULT_REQUEST_TIMEOUT_S = 30.0

# C-37 32-bit Android ARM memory safety bounds
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_INBOUND_BODY_BYTES = 1 * 1024 * 1024  # 1 MiB

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

# Known Cloudflare-protected Kanso scraper domains always surfaced in Web UI diagnostics
KNOWN_PROTECTED_DOMAINS: tuple[dict[str, str], ...] = (
    {"domain": "animepahe.pw", "verify_url": "https://animepahe.pw/"},
    {"domain": "wcostream.tv", "verify_url": "https://www.wcostream.tv/"},
)

# Common multi-part public suffixes to prevent naive parts[-2:] domain collisions
MULTI_PART_TLDS = frozenset({
    "ac.uk", "co.uk", "gov.uk", "me.uk", "net.uk", "org.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.ro", "org.ro", "tm.ro", "nt.ro",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "ne.kr",
    "com.br", "net.br", "org.br",
    "com.mx", "org.mx",
    "com.tr", "org.tr", "gen.tr",
    "co.nz", "net.nz", "org.nz",
    "co.za", "org.za",
    "co.in", "net.in", "org.in", "firm.in",
    "com.sg", "com.hk", "com.tw", "com.cn", "net.cn", "org.cn",
    "com.ar", "com.ua", "com.pl", "com.my", "com.ph", "com.vn",
    "co.id", "co.th", "com.es", "com.it", "com.de", "com.fr",
    "com.co", "com.pe", "com.ve", "com.eg", "com.sa", "com.ng",
})

_SENSITIVE_HEADER_NAMES = frozenset({
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-gatecrasher-token",
    "x-gatecrasher-pin",
})

_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks4", "socks4a", "socks5", "socks5h"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def redact_secret(value: str | None) -> str:
    """Redact sensitive values so raw tokens/cookies never appear in logs."""
    if not value:
        return "<empty>"
    text = str(value)
    length = len(text)
    if length >= 12:
        return f"<redacted len={length} prefix={text[:3]}...>"
    return f"<redacted len={length}>"


def redact_headers(headers: Mapping[str, Any] | None) -> dict[str, str]:
    """Return a copy of headers with auth/cookie values safely redacted."""
    if not headers:
        return {}
    out: dict[str, str] = {}
    for key, value in headers.items():
        k_str = str(key)
        if k_str.lower() in _SENSITIVE_HEADER_NAMES:
            out[k_str] = redact_secret(str(value))
        else:
            out[k_str] = str(value)
    return out


def validate_http_url(url: str) -> str:
    """Validate that a target URL strictly uses http:// or https:// with a host."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    cleaned = url.strip()
    if not cleaned or _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("URL is empty or contains control characters")
    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {scheme or '<missing>'}")
    if not parsed.hostname:
        raise ValueError("URL is missing a hostname")
    return cleaned


def _is_ip_literal(host: str) -> bool:
    if ":" in host:
        return True
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return True
    return False


def normalize_domain(url_or_host: str) -> str:
    """Normalize a URL or hostname to lowercase host without port or leading www."""
    if not isinstance(url_or_host, str):
        return ""
    raw = url_or_host.strip()
    if not raw:
        return ""
    if "://" in raw:
        host = (urlsplit(raw).hostname or "").strip().lower()
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip().lower()
        if host.startswith("[") and "]" in host:
            host = host[1:host.index("]")]
        elif ":" in host and host.count(":") == 1:
            host = host.split(":", 1)[0]
    host = host.strip(".")
    if host.startswith("www.") and len(host) > 4:
        host = host[4:]
    return host


def is_public_suffix(domain: str) -> bool:
    """Return True if domain is a bare TLD or known multi-part public suffix."""
    clean = domain.strip().lower().lstrip(".")
    if not clean or "." not in clean:
        return True
    return clean in MULTI_PART_TLDS


def parent_domain_candidates(url_or_host: str) -> list[str]:
    """Return ordered domain lookup candidates (exact host, then registrable parent)."""
    host = normalize_domain(url_or_host)
    if not host:
        return []
    if _is_ip_literal(host) or "." not in host:
        return [host]

    candidates = [host]
    parts = host.split(".")
    if len(parts) >= 3:
        last_two = ".".join(parts[-2:])
        if last_two in MULTI_PART_TLDS:
            if len(parts) >= 4:
                parent = ".".join(parts[-3:])
                if parent not in candidates:
                    candidates.append(parent)
        else:
            parent = last_two
            if parent not in candidates and not is_public_suffix(parent):
                candidates.append(parent)
    return candidates


def cookie_matches_host(cookie_domain: str, target_host: str) -> bool:
    """Check whether a cookie domain safely applies to target_host."""
    t_host = normalize_domain(target_host)
    if not t_host:
        return False
    c_raw = (cookie_domain or "").strip().lower()
    if not c_raw:
        return True
    c_host = c_raw.lstrip(".")
    if not c_host or is_public_suffix(c_host):
        return False
    if c_host.startswith("www.") and len(c_host) > 4:
        c_host_no_www = c_host[4:]
    else:
        c_host_no_www = c_host
    if t_host == c_host or t_host == c_host_no_www:
        return True
    return t_host.endswith("." + c_host) or t_host.endswith("." + c_host_no_www)


def normalize_proxy(proxy: Any) -> tuple[str | None, str]:
    """Normalize dict or string proxy input into (proxy_url, redacted_display)."""
    if proxy is None or proxy == "":
        return None, ""
    username = ""
    password = ""
    if isinstance(proxy, dict):
        raw_url = str(proxy.get("url") or "").strip()
        username = str(proxy.get("username") or "").strip()
        password = str(proxy.get("password") or "").strip()
    elif isinstance(proxy, str):
        raw_url = proxy.strip()
    else:
        raise ValueError("Proxy must be a string or dict")

    if not raw_url:
        return None, ""
    if _CONTROL_CHAR_RE.search(raw_url):
        raise ValueError("Proxy URL contains control characters")

    parsed = urlsplit(raw_url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_PROXY_SCHEMES:
        raise ValueError(f"Unsupported proxy scheme: {scheme or '<missing>'}")
    if not parsed.hostname:
        raise ValueError("Proxy URL is missing a hostname")

    port_part = f":{parsed.port}" if parsed.port else ""
    host_part = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    redacted = f"{scheme}://{host_part}{port_part}"

    eff_user = username or (parsed.username or "")
    eff_pass = password or (parsed.password or "")
    if eff_user or eff_pass:
        auth = f"{quote(eff_user, safe='')}:{quote(eff_pass, safe='')}@"
        resolved = f"{scheme}://{auth}{host_part}{port_part}"
        redacted = f"{scheme}://<redacted>@{host_part}{port_part}"
    else:
        resolved = f"{scheme}://{host_part}{port_part}"
    return resolved, redacted


def clamp_timeout_seconds(
    max_timeout_raw: Any,
    default_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    min_s: float = MIN_REQUEST_TIMEOUT_S,
    max_s: float = MAX_REQUEST_TIMEOUT_S,
) -> float:
    """Auto-normalize FlareSolverr maxTimeout (<1000 = seconds, >=1000 = ms) into clamped float seconds."""
    clamped_default = float(max(min_s, min(max_s, float(default_s))))
    if max_timeout_raw is None or max_timeout_raw == "":
        return clamped_default
    try:
        val = float(max_timeout_raw)
    except (TypeError, ValueError):
        return clamped_default
    if val <= 0:
        return clamped_default
    sec = val if val < 1000.0 else (val / 1000.0)
    return float(max(min_s, min(max_s, sec)))


def infer_browser_profile(user_agent: str = "", sec_ch_ua: str = "") -> str:
    """Infer coarse browser family profile from User-Agent and Sec-CH-UA."""
    ua = (user_agent or "").lower()
    ch = (sec_ch_ua or "").lower()
    if "edg/" in ua or "microsoft edge" in ch:
        return "edge"
    if "firefox/" in ua:
        return "firefox"
    if ("iphone" in ua or "ipad" in ua) and "safari/" in ua and "crios/" not in ua:
        return "safari_ios"
    if "safari/" in ua and "chrome/" not in ua and "chromium/" not in ua and "edg/" not in ua:
        return "safari"
    if "android" in ua and "chrome/" in ua:
        return "chrome_android"
    return "chrome"


@dataclass
class CookieItem:
    name: str
    value: str
    domain: str = ""
    path: str = "/"
    expires: int = 0
    httpOnly: bool = False
    secure: bool = False
    sameSite: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value,
            "domain": self.domain,
            "path": self.path or "/",
            "expires": int(self.expires or 0),
            "httpOnly": bool(self.httpOnly),
            "secure": bool(self.secure),
            "sameSite": self.sameSite or "",
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CookieItem":
        raw_exp = data.get("expires", data.get("expiry", 0))
        try:
            expires = int(float(raw_exp)) if raw_exp else 0
        except (TypeError, ValueError):
            expires = 0
        return cls(
            name=str(data.get("name") or ""),
            value=str(data.get("value") or ""),
            domain=str(data.get("domain") or ""),
            path=str(data.get("path") or "/"),
            expires=expires,
            httpOnly=bool(data.get("httpOnly", data.get("http_only", False))),
            secure=bool(data.get("secure", False)),
            sameSite=str(data.get("sameSite", data.get("samesite", "")) or ""),
        )


@dataclass
class SessionBundle:
    domain: str
    cf_clearance: str = ""
    cookies: list[CookieItem] = field(default_factory=list)
    user_agent: str = ""
    sec_ch_ua: str = ""
    sec_ch_ua_platform: str = ""
    sec_ch_ua_mobile: str = ""
    accept_language: str = ""
    browser_profile: str = "chrome"
    source: str = "h2"
    egress_ip: str = ""
    created_at: int = 0
    last_verified_at: int = 0
    expires_at: int = 0
    last_status: int = 0

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize metadata safely for Web UI / diagnostics without raw secrets."""
        return {
            "domain": self.domain,
            "has_cf_clearance": bool(self.cf_clearance),
            "cf_clearance_redacted": redact_secret(self.cf_clearance) if self.cf_clearance else "",
            "cookie_count": len(self.cookies),
            "cookie_names": [c.name for c in self.cookies if c.name],
            "user_agent": self.user_agent,
            "sec_ch_ua_platform": self.sec_ch_ua_platform,
            "sec_ch_ua_mobile": self.sec_ch_ua_mobile,
            "browser_profile": self.browser_profile,
            "source": self.source,
            "created_at": self.created_at,
            "last_verified_at": self.last_verified_at,
            "expires_at": self.expires_at,
            "last_status": self.last_status,
        }


@dataclass
class GatecrasherRequest:
    url: str
    method: str = "GET"
    post_data: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[CookieItem] = field(default_factory=list)
    session: str | None = None
    session_ttl_minutes: int | None = None
    return_only_cookies: bool = False
    timeout_s: float = 30.0
    wait_in_seconds: float = 0.0
    proxy: str | None = None
    proxy_redacted: str = ""
    kanso_mode: str = "auto"
    allow_tier2: bool = True
    allow_tier3: bool = True


@dataclass
class GatecrasherResponse:
    url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    response: str = ""
    cookies: list[CookieItem] = field(default_factory=list)
    user_agent: str = DEFAULT_USER_AGENT
    transport: str = "stdlib"
    tier: int = 1
    interstitial_state: str = "ok"
    diagnostic: str = ""
    ticket_id: str = ""
    ticket_url: str = ""
    content_type: str = "text/html"
