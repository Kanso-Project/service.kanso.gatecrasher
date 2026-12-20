# -*- coding: utf-8 -*-
"""Pure-Python Bash/CMD 'Copy as cURL' and Netscape cookies.txt parsers."""
from __future__ import annotations

from dataclasses import dataclass, field
import re
import shlex

from .models import CookieItem, infer_browser_profile, normalize_domain, validate_http_url


@dataclass
class ParsedCurl:
    url: str
    domain: str
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[CookieItem] = field(default_factory=list)
    cf_clearance: str = ""
    user_agent: str = ""
    sec_ch_ua: str = ""
    sec_ch_ua_platform: str = ""
    sec_ch_ua_mobile: str = ""
    accept_language: str = ""
    browser_profile: str = "chrome"


_ANSI_C_STRING_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'")


def _unescape_ansi_c(match: re.Match[str]) -> str:
    inner = match.group(1)
    # Decode common bash $'...' escape sequences safely
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            mapping = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"'}
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < n:
                hex_part = inner[i + 2 : i + 4]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    i += 4
                    continue
        out.append(ch)
        i += 1
    decoded = "".join(out)
    return "'" + decoded.replace("'", "'\"'\"'") + "'"


def _looks_like_windows_cmd(text: str) -> bool:
    if "^\n" in text or "^\r\n" in text:
        return True
    if '^"' in text or "^^" in text:
        return True
    if re.search(r'curl(?:\.exe)?\s+\^"', text, re.IGNORECASE):
        return True
    return False


def _tokenize_windows_cmd(text: str) -> list[str]:
    # Join CMD caret line continuations (^ followed by optional spaces + newline)
    cleaned = re.sub(r"\^[ \t]*\r?\n[ \t]*", " ", text.strip())
    tokens: list[str] = []
    buf: list[str] = []
    in_quote = False
    i = 0
    n = len(cleaned)

    while i < n:
        ch = cleaned[i]
        if ch == "^":
            if i + 1 < n:
                nxt = cleaned[i + 1]
                # Chrome "Copy as cURL (cmd)" uses ^" for quote and ^\^" for escaped inner quote
                if nxt == '"' and not in_quote:
                    in_quote = True
                    i += 2
                    continue
                if nxt == '"' and in_quote:
                    # Check if this ends the token or is followed by whitespace/end
                    if i + 2 >= n or cleaned[i + 2].isspace():
                        in_quote = False
                        i += 2
                        continue
                    buf.append('"')
                    i += 2
                    continue
                if nxt == "\\" and i + 3 < n and cleaned[i + 2] == "^" and cleaned[i + 3] == '"':
                    buf.append('"')
                    i += 4
                    continue
                buf.append(nxt)
                i += 2
                continue
            i += 1
            continue

        if ch == '"':
            if in_quote and i + 1 < n and cleaned[i + 1] == '"':
                buf.append('"')
                i += 2
                continue
            in_quote = not in_quote
            i += 1
            continue

        if ch.isspace() and not in_quote:
            if buf:
                tokens.append("".join(buf))
                buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    if buf:
        tokens.append("".join(buf))
    return tokens


def _tokenize_bash(text: str) -> list[str]:
    # Join backslash line continuations
    cleaned = re.sub(r"\\\r?\n", " ", text.strip())
    # Convert bash $'...' ANSI-C quoted strings into standard single-quoted strings
    cleaned = _ANSI_C_STRING_RE.sub(_unescape_ansi_c, cleaned)
    return shlex.split(cleaned, posix=True)


def _parse_cookie_string(cookie_str: str, domain: str) -> list[CookieItem]:
    items: list[CookieItem] = []
    for part in cookie_str.split(";"):
        segment = part.strip()
        if not segment or "=" not in segment:
            continue
        name, value = segment.split("=", 1)
        name = name.strip()
        value = value.strip()
        if not name:
            continue
        items.append(
            CookieItem(
                name=name,
                value=value,
                domain=domain,
                path="/",
                httpOnly=(name == "cf_clearance"),
                secure=True,
            )
        )
    return items


def parse_curl_command(raw_text: str) -> ParsedCurl:
    """Parse a Bash or Windows CMD 'Copy as cURL' snippet into structured session data."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("cURL command is empty")

    if _looks_like_windows_cmd(raw_text):
        tokens = _tokenize_windows_cmd(raw_text)
    else:
        try:
            tokens = _tokenize_bash(raw_text)
        except ValueError as exc:
            raise ValueError(f"Malformed cURL quoting: {exc}") from exc

    if not tokens:
        raise ValueError("No tokens found in cURL command")

    idx = 0
    first = tokens[0].lower()
    if first in ("curl", "curl.exe"):
        idx = 1

    url = ""
    method = "GET"
    headers: dict[str, str] = {}
    cookie_sources: list[str] = []
    user_agent = ""

    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in ("-H", "--header") and idx + 1 < n:
            hdr_raw = tokens[idx + 1]
            idx += 2
            if ":" in hdr_raw:
                h_name, h_val = hdr_raw.split(":", 1)
                h_name = h_name.strip()
                h_val = h_val.strip()
                low = h_name.lower()
                if low == "cookie":
                    cookie_sources.append(h_val)
                elif low == "user-agent":
                    user_agent = h_val
                    headers["User-Agent"] = h_val
                elif h_name:
                    headers[h_name] = h_val
            continue

        if tok in ("-b", "--cookie") and idx + 1 < n:
            cookie_sources.append(tokens[idx + 1])
            idx += 2
            continue

        if tok.startswith("--cookie="):
            cookie_sources.append(tok.split("=", 1)[1])
            idx += 1
            continue

        if tok in ("-A", "--user-agent") and idx + 1 < n:
            user_agent = tokens[idx + 1].strip()
            headers["User-Agent"] = user_agent
            idx += 2
            continue

        if tok in ("-X", "--request") and idx + 1 < n:
            method = tokens[idx + 1].strip().upper() or "GET"
            idx += 2
            continue

        if tok == "--url" and idx + 1 < n:
            url = tokens[idx + 1].strip()
            idx += 2
            continue

        if tok in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode") and idx + 1 < n:
            if method == "GET":
                method = "POST"
            idx += 2
            continue

        # Skip value-bearing flags we don't need
        if tok in ("-x", "--proxy", "-u", "--user", "-e", "--referer", "--max-time", "-m", "-o", "--output"):
            if tok in ("-e", "--referer") and idx + 1 < n:
                headers["Referer"] = tokens[idx + 1].strip()
            idx += 2
            continue

        if tok.startswith("-"):
            idx += 1
            continue

        if not url and (tok.startswith("http://") or tok.startswith("https://")):
            url = tok.strip()
        idx += 1

    url = validate_http_url(url)
    domain = normalize_domain(url)

    # Merge cookies from both -b/--cookie and case-insensitive -H 'cookie: ...'
    merged_cookies: dict[str, CookieItem] = {}
    for source_str in cookie_sources:
        for item in _parse_cookie_string(source_str, domain):
            merged_cookies[item.name] = item

    cookies = list(merged_cookies.values())
    cf_clearance = merged_cookies["cf_clearance"].value if "cf_clearance" in merged_cookies else ""

    sec_ch_ua = ""
    sec_ch_ua_platform = ""
    sec_ch_ua_mobile = ""
    accept_language = ""
    for k, v in headers.items():
        low = k.lower()
        if low == "sec-ch-ua":
            sec_ch_ua = v
        elif low == "sec-ch-ua-platform":
            sec_ch_ua_platform = v
        elif low == "sec-ch-ua-mobile":
            sec_ch_ua_mobile = v
        elif low == "accept-language":
            accept_language = v
        elif low == "user-agent" and not user_agent:
            user_agent = v

    browser_profile = infer_browser_profile(user_agent, sec_ch_ua)

    return ParsedCurl(
        url=url,
        domain=domain,
        method=method,
        headers=headers,
        cookies=cookies,
        cf_clearance=cf_clearance,
        user_agent=user_agent,
        sec_ch_ua=sec_ch_ua,
        sec_ch_ua_platform=sec_ch_ua_platform,
        sec_ch_ua_mobile=sec_ch_ua_mobile,
        accept_language=accept_language,
        browser_profile=browser_profile,
    )


def parse_netscape_cookies(raw_text: str, default_domain: str = "") -> list[CookieItem]:
    """Parse standard 7-column Netscape cookies.txt text (including #HttpOnly_ lines)."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        return []
    fallback_dom = normalize_domain(default_domain) if default_domain else ""
    items: list[CookieItem] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        http_only = False
        if line.startswith("#HttpOnly_"):
            http_only = True
            line = line[len("#HttpOnly_") :]
        elif line.startswith("#"):
            continue

        parts = line.split("\t")
        if len(parts) < 7:
            continue
        dom_raw, _flag, path_raw, secure_raw, expires_raw, name_raw = parts[:6]
        value_raw = "\t".join(parts[6:])
        name = name_raw.strip()
        if not name:
            continue
        domain = dom_raw.strip() or fallback_dom
        path = path_raw.strip() or "/"
        secure = secure_raw.strip().lower() in ("true", "1", "yes")
        try:
            expires = int(float(expires_raw.strip())) if expires_raw.strip() else 0
        except ValueError:
            expires = 0
        items.append(
            CookieItem(
                name=name,
                value=value_raw.strip(),
                domain=domain,
                path=path,
                expires=expires,
                httpOnly=http_only or (name == "cf_clearance"),
                secure=secure,
            )
        )
    return items
