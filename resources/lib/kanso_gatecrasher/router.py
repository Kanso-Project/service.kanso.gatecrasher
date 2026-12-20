# -*- coding: utf-8 -*-
"""Pure-Python 4-tier request resolution router and in-process Python Client API."""
from __future__ import annotations

from dataclasses import dataclass
import threading
import time
from typing import Any, Callable

from .doh import DoHResolver
from .interstitial import STATE_HARD_BLOCK, STATE_INTERSTITIAL, STATE_OK, classify_response
from .models import (
    CookieItem,
    DEFAULT_REQUEST_TIMEOUT_S,
    DEFAULT_USER_AGENT,
    GatecrasherRequest,
    GatecrasherResponse,
    KNOWN_PROTECTED_DOMAINS,
    SessionBundle,
    clamp_timeout_seconds,
    infer_browser_profile,
    normalize_domain,
    normalize_proxy,
    redact_secret,
    validate_http_url,
)
from .sessions import SessionManager
from .transports.base import BaseTransport, TransportError, TransportResult
from .transports.h2_transport import H2Transport
from .transports.stdlib_transport import StdlibTransport
from .transports.upstream_transport import UpstreamTransport
from .vault import SessionVault


@dataclass
class RouterConfig:
    enable_http2: bool = True
    doh_url: str = ""
    request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S
    upstream_enable: bool = False
    upstream_url: str = ""
    upstream_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S
    default_ttl_hours: int = 24
    keepalive_interval_minutes: int = 60
    interactive_qr_prompt: bool = False
    egress_ip_check: bool = False
    local_port: int = 8191

    def __post_init__(self) -> None:
        self.request_timeout_s = clamp_timeout_seconds(self.request_timeout_s)
        self.upstream_timeout_s = clamp_timeout_seconds(self.upstream_timeout_s)


def _merge_cookies(*groups: list[CookieItem]) -> list[CookieItem]:
    merged: dict[tuple[str, str, str], CookieItem] = {}
    for group in groups:
        for item in group:
            if not item.name:
                continue
            key = (item.name, item.domain.lower(), item.path or "/")
            merged[key] = item
    return list(merged.values())


def _find_cf_clearance(cookies: list[CookieItem]) -> str:
    for item in cookies:
        if item.name == "cf_clearance" and item.value:
            return item.value
    return ""


class RequestRouter:
    """Executes the 100% pure-Python tiered transport and session resolution pipeline."""

    def __init__(
        self,
        vault: SessionVault,
        session_manager: SessionManager,
        config: RouterConfig | None = None,
        h2_transport: BaseTransport | None = None,
        stdlib_transport: BaseTransport | None = None,
        doh_resolver: DoHResolver | None = None,
        log_fn: Callable[[str, str], None] | None = None,
        qr_prompt_callback: Callable[[str, str], None] | None = None,
        webui_base_url_fn: Callable[[], str] | None = None,
        egress_ip_fn: Callable[[], str] | None = None,
    ) -> None:
        self.vault = vault
        self.sessions = session_manager
        self._lock = threading.RLock()
        self.config = config or RouterConfig()
        self._log = log_fn or (lambda msg, level="info": None)
        self._stdlib = stdlib_transport or StdlibTransport()
        self._h2 = h2_transport or H2Transport(fallback=self._stdlib if isinstance(self._stdlib, StdlibTransport) else None)
        self._doh_override = doh_resolver
        self._doh_cached_url = ""
        self._doh_cached: DoHResolver | None = None
        self._qr_prompt_callback = qr_prompt_callback
        self._webui_base_url_fn = webui_base_url_fn
        self._egress_ip_fn = egress_ip_fn
        self._cached_egress_ip: str = ""
        self._cached_egress_ts: float = 0.0
        self._transient_503_strikes: dict[str, int] = {}

    def update_config(self, **kwargs: Any) -> None:
        """Hot-reload router settings in-place without restarting sockets or Kodi."""
        with self._lock:
            for key, value in kwargs.items():
                if hasattr(self.config, key):
                    if key in ("request_timeout_s", "upstream_timeout_s"):
                        value = clamp_timeout_seconds(value)
                    setattr(self.config, key, value)

    def _get_doh_resolver(self) -> DoHResolver | None:
        if self._doh_override is not None:
            return self._doh_override
        with self._lock:
            url = (self.config.doh_url or "").strip()
            if not url:
                self._doh_cached_url = ""
                self._doh_cached = None
                return None
            if url == self._doh_cached_url and self._doh_cached is not None:
                return self._doh_cached
            try:
                resolver = DoHResolver(url)
            except ValueError as exc:
                self._log(f"Ignoring invalid DoH URL: {exc}", "warning")
                self._doh_cached_url = url
                self._doh_cached = None
                return None
            self._doh_cached_url = url
            self._doh_cached = resolver
            return resolver

    def _get_egress_ip(self) -> str:
        if not self.config.egress_ip_check:
            return ""
        now = time.time()
        if self._cached_egress_ip and (now - self._cached_egress_ts) < 300:
            return self._cached_egress_ip
        if self._egress_ip_fn is not None:
            try:
                ip = str(self._egress_ip_fn() or "").strip()
                if ip:
                    self._cached_egress_ip = ip
                    self._cached_egress_ts = now
                    return ip
            except Exception:
                return ""
        return ""

    def _pick_http_transport(self) -> BaseTransport:
        with self._lock:
            enable_h2 = self.config.enable_http2
        if enable_h2 and self._h2.is_available():
            return self._h2
        return self._stdlib

    def _get_upstream(self) -> UpstreamTransport | None:
        with self._lock:
            if not self.config.upstream_enable or not self.config.upstream_url:
                return None
            return UpstreamTransport(
                upstream_url=self.config.upstream_url,
                timeout_s=self.config.upstream_timeout_s,
                local_port=self.config.local_port,
            )

    def get_capabilities(self) -> dict[str, Any]:
        with self._lock:
            enable_h2 = self.config.enable_http2
            req_timeout = int(round(self.config.request_timeout_s))
        upstream = self._get_upstream()
        return {
            "http2_available": bool(enable_h2 and self._h2.is_available()),
            "doh_configured": self._get_doh_resolver() is not None,
            "upstream_configured": bool(upstream and upstream.is_configured()),
            "cached_domains_count": self.vault.count_domain_sessions(),
            "active_transport": self._pick_http_transport().name,
            "request_timeout_s": req_timeout,
        }

    def _persist_success(
        self,
        domain: str,
        result: TransportResult,
        source: str,
        sec_ch_ua: str = "",
        sec_ch_ua_platform: str = "",
        sec_ch_ua_mobile: str = "",
        accept_language: str = "",
        browser_profile: str = "",
        session_id: str | None = None,
        session_ttl_minutes: int | None = None,
    ) -> None:
        if session_id:
            self.sessions.save_cookies(session_id, result.cookies, ttl_minutes=session_ttl_minutes)

        cf_val = _find_cf_clearance(result.cookies)
        if not cf_val and not result.cookies:
            return
        with self._lock:
            ttl_s = max(60, int(self.config.default_ttl_hours) * 3600)
        profile = browser_profile or infer_browser_profile(result.user_agent, sec_ch_ua)
        bundle = SessionBundle(
            domain=domain,
            cf_clearance=cf_val,
            cookies=result.cookies,
            user_agent=result.user_agent or DEFAULT_USER_AGENT,
            sec_ch_ua=sec_ch_ua,
            sec_ch_ua_platform=sec_ch_ua_platform,
            sec_ch_ua_mobile=sec_ch_ua_mobile,
            accept_language=accept_language,
            browser_profile=profile,
            source=source,
            egress_ip=self._get_egress_ip(),
            last_status=result.status,
        )
        self.vault.upsert_domain_session(bundle, default_ttl_seconds=ttl_s)
        self.vault.resolve_tickets_for_domain(domain)
        with self._lock:
            self._transient_503_strikes.pop(domain, None)

    def resolve(self, req: GatecrasherRequest, incoming_hop: bool = False) -> GatecrasherResponse:
        domain = normalize_domain(req.url)
        named_cookies = self.sessions.get_cookies(req.session) if req.session else []
        transport = self._pick_http_transport()
        doh = self._get_doh_resolver()

        # ── Tier 0: Session Vault Replay ─────────────────────────────
        vault_bundle = self.vault.get_domain_session(domain)
        if vault_bundle is not None:
            replay_headers = dict(req.headers)
            lower_keys = {k.lower() for k in replay_headers}
            if vault_bundle.user_agent and "user-agent" not in lower_keys:
                replay_headers["User-Agent"] = vault_bundle.user_agent
            if vault_bundle.sec_ch_ua and "sec-ch-ua" not in lower_keys:
                replay_headers["Sec-CH-UA"] = vault_bundle.sec_ch_ua
            if vault_bundle.sec_ch_ua_platform and "sec-ch-ua-platform" not in lower_keys:
                replay_headers["Sec-CH-UA-Platform"] = vault_bundle.sec_ch_ua_platform
            if vault_bundle.sec_ch_ua_mobile and "sec-ch-ua-mobile" not in lower_keys:
                replay_headers["Sec-CH-UA-Mobile"] = vault_bundle.sec_ch_ua_mobile
            if vault_bundle.accept_language and "accept-language" not in lower_keys:
                replay_headers["Accept-Language"] = vault_bundle.accept_language

            merged_cookies = _merge_cookies(vault_bundle.cookies, named_cookies, req.cookies)
            result = transport.fetch(
                url=req.url,
                method=req.method,
                headers=replay_headers,
                cookies=merged_cookies,
                post_data=req.post_data,
                timeout_s=req.timeout_s,
                proxy=req.proxy,
                browser_profile=vault_bundle.browser_profile,
                doh_resolver=doh,
            )
            state = classify_response(result.status, result.headers, result.body)
            if state == STATE_OK:
                with self._lock:
                    self._transient_503_strikes.pop(domain, None)
                combined_out = _merge_cookies(merged_cookies, result.cookies)
                result.cookies = combined_out
                self._persist_success(
                    domain,
                    result,
                    source=vault_bundle.source,
                    sec_ch_ua=vault_bundle.sec_ch_ua,
                    sec_ch_ua_platform=vault_bundle.sec_ch_ua_platform,
                    sec_ch_ua_mobile=vault_bundle.sec_ch_ua_mobile,
                    accept_language=vault_bundle.accept_language,
                    browser_profile=vault_bundle.browser_profile,
                    session_id=req.session,
                    session_ttl_minutes=req.session_ttl_minutes,
                )
                return GatecrasherResponse(
                    url=result.url,
                    status=result.status,
                    headers=result.headers,
                    response=result.body,
                    cookies=combined_out,
                    user_agent=result.user_agent,
                    transport=result.transport_name,
                    tier=0,
                    interstitial_state=STATE_OK,
                    content_type=result.content_type,
                )

            if state == STATE_INTERSTITIAL:
                cf_mitigated = ""
                for hk, hv in (result.headers or {}).items():
                    if str(hk).lower() == "cf-mitigated":
                        cf_mitigated = str(hv or "").lower()
                        break
                if result.status == 503 and "challenge" not in cf_mitigated:
                    with self._lock:
                        strikes = self._transient_503_strikes.get(domain, 0) + 1
                        if strikes < 2:
                            self._transient_503_strikes[domain] = strikes
                        else:
                            self._transient_503_strikes.pop(domain, None)
                    if strikes < 2:
                        self._log(
                            f"Transient 503 for {domain} (strike {strikes}/2, "
                            f"cf={redact_secret(vault_bundle.cf_clearance)}); preserving cached vault session.",
                            "info",
                        )
                    else:
                        self._log(
                            f"Vault session expired for {domain} (status={result.status}, strikes={strikes}, "
                            f"cf={redact_secret(vault_bundle.cf_clearance)}); evicting immediately.",
                            "info",
                        )
                        self.vault.invalidate_domain_session(domain)
                else:
                    with self._lock:
                        self._transient_503_strikes.pop(domain, None)
                    self._log(
                        f"Vault session expired for {domain} (status={result.status}, "
                        f"cf={redact_secret(vault_bundle.cf_clearance)}); evicting immediately.",
                        "info",
                    )
                    self.vault.invalidate_domain_session(domain)
            else:
                if req.session:
                    self.sessions.save_cookies(req.session, result.cookies, ttl_minutes=req.session_ttl_minutes)
                return GatecrasherResponse(
                    url=result.url,
                    status=result.status,
                    headers=result.headers,
                    response=result.body,
                    cookies=result.cookies,
                    user_agent=result.user_agent,
                    transport=result.transport_name,
                    tier=0,
                    interstitial_state=state,
                    content_type=result.content_type,
                )

        # ── Tier 1: Direct Native Pure-Python HTTP/2 (or HTTP/1.1) Fetch ──
        direct_cookies = _merge_cookies(named_cookies, req.cookies)
        result = transport.fetch(
            url=req.url,
            method=req.method,
            headers=req.headers,
            cookies=direct_cookies,
            post_data=req.post_data,
            timeout_s=req.timeout_s,
            proxy=req.proxy,
            doh_resolver=doh,
        )
        state = classify_response(result.status, result.headers, result.body)
        if state == STATE_OK:
            combined_out = _merge_cookies(direct_cookies, result.cookies)
            result.cookies = combined_out
            if result.status < 400:
                self._persist_success(
                    domain,
                    result,
                    source=result.transport_name,
                    session_id=req.session,
                    session_ttl_minutes=req.session_ttl_minutes,
                )
            elif req.session:
                self.sessions.save_cookies(req.session, combined_out, ttl_minutes=req.session_ttl_minutes)
            return GatecrasherResponse(
                url=result.url,
                status=result.status,
                headers=result.headers,
                response=result.body,
                cookies=combined_out,
                user_agent=result.user_agent,
                transport=result.transport_name,
                tier=1,
                interstitial_state=STATE_OK,
                content_type=result.content_type,
            )

        if state == STATE_HARD_BLOCK or req.kanso_mode == "direct_only":
            if req.session:
                self.sessions.save_cookies(req.session, result.cookies, ttl_minutes=req.session_ttl_minutes)
            return GatecrasherResponse(
                url=result.url,
                status=result.status,
                headers=result.headers,
                response=result.body,
                cookies=result.cookies,
                user_agent=result.user_agent,
                transport=result.transport_name,
                tier=1,
                interstitial_state=state,
                content_type=result.content_type,
            )

        # ── Tier 2: Optional Upstream /v1 Relay ──────────────────────
        if req.allow_tier2:
            upstream = self._get_upstream()
            if upstream is not None and upstream.is_configured() and not incoming_hop:
                try:
                    up_res = upstream.forward(
                        url=req.url,
                        method=req.method,
                        post_data=req.post_data,
                        cookies=direct_cookies,
                        timeout_s=req.timeout_s,
                        proxy=req.proxy,
                        incoming_hop=incoming_hop,
                        wait_in_seconds=req.wait_in_seconds,
                    )
                    up_state = classify_response(up_res.status, up_res.headers, up_res.body)
                    if up_state == STATE_OK:
                        self._persist_success(
                            domain,
                            up_res,
                            source="upstream",
                            session_id=req.session,
                            session_ttl_minutes=req.session_ttl_minutes,
                        )
                        return GatecrasherResponse(
                            url=up_res.url,
                            status=up_res.status,
                            headers=up_res.headers,
                            response=up_res.body,
                            cookies=up_res.cookies,
                            user_agent=up_res.user_agent,
                            transport="upstream",
                            tier=2,
                            interstitial_state=STATE_OK,
                            content_type=up_res.content_type,
                        )
                except TransportError as exc:
                    self._log(f"Upstream relay failed for {domain}: {exc}", "warning")

        # ── Tier 3: User-Assisted Browser Session Sync (Web UI + QR) ─
        ticket_id = ""
        ticket_url = ""
        if req.allow_tier3 and state == STATE_INTERSTITIAL:
            ticket = self.vault.create_ticket(domain=domain, target_url=req.url)
            ticket_id = ticket["ticket_id"]
            if self._webui_base_url_fn is not None:
                base_url = self._webui_base_url_fn().rstrip("/")
                sep = "&" if "?" in base_url else "?"
                ticket_url = f"{base_url}{sep}ticket={ticket_id}"
            with self._lock:
                prompt_qr = self.config.interactive_qr_prompt
            if prompt_qr and self._qr_prompt_callback is not None and ticket_url:
                try:
                    self._qr_prompt_callback(ticket_url, domain)
                except Exception:
                    pass

        return GatecrasherResponse(
            url=result.url,
            status=result.status,
            headers=result.headers,
            response=result.body,
            cookies=result.cookies,
            user_agent=result.user_agent,
            transport=result.transport_name,
            tier=3 if ticket_id else 1,
            interstitial_state=state,
            diagnostic="Verification Required",
            ticket_id=ticket_id,
            ticket_url=ticket_url,
            content_type=result.content_type,
        )

    def keepalive_cached_sessions(self, timeout_s: float | None = None) -> dict[str, str]:
        """Send a lightweight Tier 0 GET to cached cf_clearance domains to slide TTL & refresh sibling cookies."""
        eff_timeout = clamp_timeout_seconds(timeout_s, default_s=self.config.request_timeout_s)
        verify_map = {item["domain"]: item["verify_url"] for item in KNOWN_PROTECTED_DOMAINS}
        results: dict[str, str] = {}
        for entry in self.vault.list_domain_sessions(redact=True):
            if entry.get("expired") or not entry.get("has_cf_clearance"):
                continue
            domain = str(entry.get("domain") or "").strip()
            if not domain:
                continue
            target_url = verify_map.get(domain, f"https://{domain}/")
            req = GatecrasherRequest(
                url=target_url,
                method="GET",
                timeout_s=eff_timeout,
                allow_tier2=False,
                allow_tier3=False,
                kanso_mode="direct_only",
            )
            try:
                res = self.resolve(req)
                if res.status < 400 and res.interstitial_state == STATE_OK:
                    results[domain] = f"{res.status} ok"
                else:
                    results[domain] = f"{res.status} {res.interstitial_state}"
            except TransportError as exc:
                self._log(f"Keep-alive skipped for {domain} (network error): {exc}", "debug")
                results[domain] = "network_error"
        return results

    def test_domain_connection(self, url: str, timeout_s: float | None = None) -> dict[str, Any]:
        """Run a live fetch using the exact transport Kodi uses and return actionable diagnostics."""
        clean_url = validate_http_url(url)
        domain = normalize_domain(clean_url)
        vault_bundle = self.vault.get_domain_session(domain)
        transport = self._pick_http_transport()
        eff_timeout = clamp_timeout_seconds(timeout_s, default_s=self.config.request_timeout_s)

        req = GatecrasherRequest(
            url=clean_url,
            method="GET",
            timeout_s=eff_timeout,
            allow_tier2=False,
            allow_tier3=False,
            kanso_mode="direct_only",
        )
        try:
            res = self.resolve(req)
        except TransportError as exc:
            return {
                "ok": False,
                "domain": domain,
                "status": 0,
                "transport": transport.name,
                "verdict": f"Connection Error: {exc}",
            }

        if res.status < 400 and res.interstitial_state == STATE_OK:
            verdict = f"{res.status} OK"
            ok = True
        elif res.status == 403 and vault_bundle is not None:
            current_ip = self._get_egress_ip()
            if current_ip and vault_bundle.egress_ip and current_ip != vault_bundle.egress_ip:
                verdict = "403 — Network/IP Mismatch"
            elif res.interstitial_state == STATE_INTERSTITIAL:
                verdict = "Verification Required"
            elif vault_bundle.cf_clearance:
                verdict = "403 — Session/TLS Mismatch (refresh browser session via Web UI)"
            else:
                verdict = "403 — Access Denied"
            ok = False
        elif res.interstitial_state == STATE_INTERSTITIAL:
            verdict = "Verification Required"
            ok = False
        else:
            verdict = f"HTTP {res.status}"
            ok = False

        return {
            "ok": ok,
            "domain": domain,
            "status": res.status,
            "transport": res.transport,
            "tier": res.tier,
            "interstitial_state": res.interstitial_state,
            "verdict": verdict,
        }


class Client:
    """In-process Python client for Kanso add-ons (zero HTTP overhead)."""

    def __init__(
        self,
        data_dir: str | None = None,
        config: RouterConfig | None = None,
        vault: SessionVault | None = None,
        log_fn: Callable[[str, str], None] | None = None,
    ) -> None:
        self._owns_vault = vault is None
        self.vault = vault or SessionVault(data_dir=data_dir)
        self.sessions = SessionManager(self.vault)
        self.router = RequestRouter(
            vault=self.vault,
            session_manager=self.sessions,
            config=config,
            log_fn=log_fn,
        )

    def fetch(
        self,
        url: str,
        method: str = "GET",
        post_data: str | None = None,
        headers: dict[str, str] | None = None,
        cookies: list[dict[str, Any]] | list[CookieItem] | None = None,
        session: str | None = None,
        timeout_s: float | None = None,
        proxy: Any = None,
        return_only_cookies: bool = False,
    ) -> GatecrasherResponse:
        clean_url = validate_http_url(url)
        proxy_url, proxy_redacted = normalize_proxy(proxy)
        parsed_cookies: list[CookieItem] = []
        for c in cookies or []:
            if isinstance(c, CookieItem):
                parsed_cookies.append(c)
            elif isinstance(c, dict) and c.get("name"):
                parsed_cookies.append(CookieItem.from_dict(c))
        req = GatecrasherRequest(
            url=clean_url,
            method=method.upper(),
            post_data=post_data,
            headers=dict(headers or {}),
            cookies=parsed_cookies,
            session=session,
            return_only_cookies=return_only_cookies,
            timeout_s=clamp_timeout_seconds(timeout_s, default_s=self.router.config.request_timeout_s),
            proxy=proxy_url,
            proxy_redacted=proxy_redacted,
        )
        return self.router.resolve(req)

    def close(self) -> None:
        if self._owns_vault:
            self.vault.close()

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def fetch_request(
    url: str,
    method: str = "GET",
    post_data: str | None = None,
    headers: dict[str, str] | None = None,
    cookies: list[dict[str, Any]] | list[CookieItem] | None = None,
    session: str | None = None,
    timeout_s: float | None = None,
    proxy: Any = None,
    data_dir: str | None = None,
    return_only_cookies: bool = False,
) -> GatecrasherResponse:
    """One-shot in-process fetch helper for Kanso companion add-ons."""
    with Client(data_dir=data_dir) as client:
        return client.fetch(
            url=url,
            method=method,
            post_data=post_data,
            headers=headers,
            cookies=cookies,
            session=session,
            timeout_s=timeout_s,
            proxy=proxy,
            return_only_cookies=return_only_cookies,
        )
