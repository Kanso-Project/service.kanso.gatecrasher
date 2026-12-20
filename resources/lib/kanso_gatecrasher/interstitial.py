# -*- coding: utf-8 -*-
"""Response-based interstitial verification and session-expiration detection."""
from __future__ import annotations

from typing import Mapping

STATE_OK = "ok"
STATE_INTERSTITIAL = "interstitial_verification"
STATE_HARD_BLOCK = "hard_block"
STATE_RATE_LIMITED = "rate_limited"

_HARD_BLOCK_MARKERS = (
    "error 1020",
    "error 1006",
    "error 1007",
    "error 1008",
    "sorry, you have been blocked",
    "you have been blocked",
    "access denied |",
    "cf-error-title",
    "cf-error-details",
)

_INTERSTITIAL_MARKERS = (
    "cf-browser-verification",
    "challenge-platform",
    "/cdn-cgi/challenge-platform",
    "just a moment...",
    "_cf_chl_opt",
    "checking your browser before accessing",
    "ddos-guard",
    "check.ddos-guard.net",
    "attention required! | cloudflare",
    "enable javascript and cookies to continue",
    "challenges.cloudflare.com/turnstile",
    "cf-challenge-running",
    "cf-please-wait",
    "challenge-spinner",
    "trk_jschal_js",
    "turnstile-wrapper",
    "cf-turnstile-response",
    "attack-box",
    "ray_id",
    "lds-ring",
    "js_info",
)


def _get_header_ci(headers: Mapping[str, str] | None, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v or "")
    return ""


def classify_response(
    status_code: int,
    headers: Mapping[str, str] | None = None,
    body: str = "",
) -> str:
    """Classify an HTTP response for session expiration or anti-bot interstitials."""
    cf_mitigated = _get_header_ci(headers, "cf-mitigated").lower()
    if "challenge" in cf_mitigated:
        return STATE_INTERSTITIAL

    # Inspect only a bounded prefix of the HTML body for C-37 safety
    snippet = (body[:65536] if isinstance(body, str) else "").lower()

    if status_code in (403, 503):
        if any(marker in snippet for marker in _HARD_BLOCK_MARKERS):
            return STATE_HARD_BLOCK
        if any(marker in snippet for marker in _INTERSTITIAL_MARKERS):
            return STATE_INTERSTITIAL
        server = _get_header_ci(headers, "server").lower()
        if "cloudflare" in server and ("ray id" in snippet or "cf-ray" in _get_header_ci(headers, "cf-ray").lower()):
            if "captcha" in snippet or "verify you are human" in snippet or "security check" in snippet:
                return STATE_INTERSTITIAL
        if "ddos-guard" in server and status_code == 403:
            return STATE_INTERSTITIAL

    if status_code == 429:
        if any(marker in snippet for marker in _INTERSTITIAL_MARKERS):
            return STATE_INTERSTITIAL
        return STATE_RATE_LIMITED

    return STATE_OK


def is_challenge_or_expired(
    status_code: int,
    headers: Mapping[str, str] | None = None,
    body: str = "",
) -> bool:
    """Return True if the response indicates a challenge interstitial or expired session."""
    return classify_response(status_code, headers, body) == STATE_INTERSTITIAL
