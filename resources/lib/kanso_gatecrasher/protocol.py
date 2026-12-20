# -*- coding: utf-8 -*-
"""FlareSolverr-compatible /v1 JSON protocol dispatcher and /health builder."""
from __future__ import annotations

import time
from typing import Any, Callable

from .models import (
    CookieItem,
    DEFAULT_REQUEST_TIMEOUT_S,
    GatecrasherRequest,
    VERSION,
    clamp_timeout_seconds,
    normalize_domain,
    normalize_proxy,
    validate_http_url,
)
from .sessions import SessionManager


def _now_ms() -> int:
    return int(time.time() * 1000)


def _error_payload(message: str, start_ms: int, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "status": "error",
        "message": message,
        "startTimestamp": start_ms,
        "endTimestamp": _now_ms(),
        "version": VERSION,
    }
    if extra:
        body.update(extra)
    return body


def _ok_payload(start_ms: int, extra: dict[str, Any]) -> dict[str, Any]:
    body: dict[str, Any] = {
        "status": "ok",
        "message": "",
        "startTimestamp": start_ms,
        "endTimestamp": _now_ms(),
        "version": VERSION,
    }
    body.update(extra)
    return body


class ProtocolHandler:
    """Dispatches POST /v1 commands and builds GET /health responses."""

    def __init__(
        self,
        router: Any,
        session_manager: SessionManager,
        log_fn: Callable[[str, str], None] | None = None,
    ) -> None:
        self._router = router
        self._sessions = session_manager
        self._log = log_fn or (lambda msg, level="info": None)

    def handle_health(self) -> dict[str, Any]:
        caps = self._router.get_capabilities()
        return {
            "status": "ok",
            "message": "Gatecrasher is ready!",
            "version": VERSION,
            **caps,
        }

    def handle_v1(self, payload: Any, incoming_hop: bool = False) -> tuple[int, dict[str, Any]]:
        start_ms = _now_ms()
        if not isinstance(payload, dict):
            return 400, _error_payload("Request body must be a JSON object", start_ms)

        cmd = str(payload.get("cmd") or "").strip().lower()
        if not cmd:
            return 400, _error_payload("Missing required 'cmd' field", start_ms)

        if cmd == "sessions.create":
            sid = self._sessions.create(
                session_id=payload.get("session"),
                ttl_minutes=payload.get("session_ttl_minutes"),
            )
            return 200, _ok_payload(start_ms, {"session": sid, "message": "Session created successfully."})

        if cmd == "sessions.list":
            return 200, _ok_payload(start_ms, {"sessions": self._sessions.list_sessions()})

        if cmd == "sessions.destroy":
            sid = str(payload.get("session") or "").strip()
            if not sid:
                return 400, _error_payload("Missing required 'session' field", start_ms)
            self._sessions.destroy(sid)
            return 200, _ok_payload(start_ms, {"message": "The session has been removed."})

        if cmd in ("request.get", "request.post"):
            return self._handle_request_cmd(cmd, payload, start_ms, incoming_hop=incoming_hop)

        return 400, _error_payload(f"Unsupported command: {cmd}", start_ms)

    def _handle_request_cmd(
        self,
        cmd: str,
        payload: dict[str, Any],
        start_ms: int,
        incoming_hop: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        raw_url = payload.get("url")
        try:
            url = validate_http_url(raw_url)
        except ValueError as exc:
            return 400, _error_payload(f"Invalid URL: {exc}", start_ms)

        try:
            proxy_url, proxy_redacted = normalize_proxy(payload.get("proxy"))
        except ValueError as exc:
            return 400, _error_payload(f"Invalid proxy: {exc}", start_ms)

        default_timeout_s = getattr(
            getattr(self._router, "config", None),
            "request_timeout_s",
            DEFAULT_REQUEST_TIMEOUT_S,
        )
        timeout_s = clamp_timeout_seconds(payload.get("maxTimeout"), default_s=default_timeout_s)
        return_only_cookies = bool(payload.get("returnOnlyCookies", False))
        raw_wait = payload.get("waitInSeconds", 0)
        try:
            wait_in_seconds = max(0.0, min(15.0, float(raw_wait or 0)))
        except (TypeError, ValueError):
            wait_in_seconds = 0.0

        raw_headers = payload.get("headers")
        headers: dict[str, str] = {}
        if isinstance(raw_headers, dict):
            for k, v in raw_headers.items():
                if k is not None and v is not None:
                    headers[str(k)] = str(v)

        method = "POST" if cmd == "request.post" else "GET"
        post_data: str | None = None
        if method == "POST":
            raw_post = payload.get("postData")
            post_data = "" if raw_post is None else str(raw_post)
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/x-www-form-urlencoded"

        cookies: list[CookieItem] = []
        raw_cookies = payload.get("cookies")
        if isinstance(raw_cookies, list):
            for item in raw_cookies:
                if isinstance(item, dict) and item.get("name"):
                    cookies.append(CookieItem.from_dict(item))

        session_id = str(payload.get("session") or "").strip() or None
        ttl_raw = payload.get("session_ttl_minutes")
        try:
            session_ttl = int(ttl_raw) if ttl_raw is not None else None
        except (TypeError, ValueError):
            session_ttl = None

        kanso_mode = str(payload.get("kansoMode") or "auto").strip().lower()

        req = GatecrasherRequest(
            url=url,
            method=method,
            post_data=post_data,
            headers=headers,
            cookies=cookies,
            session=session_id,
            session_ttl_minutes=session_ttl,
            return_only_cookies=return_only_cookies,
            timeout_s=timeout_s,
            wait_in_seconds=wait_in_seconds,
            proxy=proxy_url,
            proxy_redacted=proxy_redacted,
            kanso_mode=kanso_mode,
        )

        try:
            res = self._router.resolve(req, incoming_hop=incoming_hop)
        except Exception as exc:
            self._log(f"/v1 {cmd} {normalize_domain(url)} -> error: {exc}", "warning")
            return 500, _error_payload(f"Error solving request: {exc}", start_ms)

        self._log(
            f"/v1 {cmd} {normalize_domain(url)} -> status={res.status} "
            f"tier={res.tier} transport={res.transport} state={res.interstitial_state}",
            "info",
        )

        if res.ticket_id and res.interstitial_state != "ok":
            return 502, _error_payload(
                res.diagnostic or "Interactive human verification required",
                start_ms,
                extra={
                    "errorCode": "verification_required",
                    "ticketId": res.ticket_id,
                    "ticketUrl": res.ticket_url,
                    "solution": {
                        "url": res.url,
                        "status": res.status,
                        "headers": res.headers,
                        "response": "" if return_only_cookies else res.response,
                        "cookies": [c.to_dict() for c in res.cookies],
                        "userAgent": res.user_agent,
                        "contentType": res.content_type,
                    },
                },
            )

        solution = {
            "url": res.url,
            "status": res.status,
            "headers": res.headers,
            "response": "" if return_only_cookies else res.response,
            "cookies": [c.to_dict() for c in res.cookies],
            "userAgent": res.user_agent,
            "contentType": res.content_type,
        }
        return 200, _ok_payload(
            start_ms,
            {
                "solution": solution,
                "transport": res.transport,
                "tier": res.tier,
            },
        )
