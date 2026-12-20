# -*- coding: utf-8 -*-
"""Hardened ThreadingHTTPServer hosting /v1, /health, /ui, and /api/v1/*."""
from __future__ import annotations

import errno
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from .models import MAX_INBOUND_BODY_BYTES, MAX_REQUEST_TIMEOUT_S
from .protocol import ProtocolHandler
from .qr_local import detect_lan_ip
from .router import RequestRouter, RouterConfig
from .sessions import SessionManager
from .transports.upstream_transport import HOP_HEADER
from .vault import SessionVault
from .webui import SECURITY_HEADERS, WebUIAuth, WebUIHandler


class GatecrasherHTTPServer(ThreadingHTTPServer):
    """Abort-safe, bounded-concurrency HTTP server for Gatecrasher."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 16

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        protocol: ProtocolHandler,
        webui: WebUIHandler,
        router: RequestRouter,
        vault: SessionVault,
        auth: WebUIAuth,
        max_concurrent: int = 3,
        socket_timeout_s: float = 30.0,
        log_fn: Callable[[str, str], None] | None = None,
        owns_vault: bool = True,
    ) -> None:
        self.protocol = protocol
        self.webui = webui
        self.router = router
        self.vault = vault
        self.auth = auth
        self.semaphore = threading.BoundedSemaphore(max(1, int(max_concurrent)))
        self.socket_timeout_s = float(socket_timeout_s)
        self.log_fn = log_fn or (lambda msg, level="info": None)
        self._owns_vault = owns_vault
        super().__init__(server_address, handler_class)

    @property
    def pairing_token(self) -> str:
        return self.auth.pairing_token

    def get_webui_url(self, include_token: bool = True) -> str:
        host = self.auth.bind_host
        port = self.server_address[1]
        display_host = detect_lan_ip() if host == "0.0.0.0" else host
        base = f"http://{display_host}:{port}/ui"
        if include_token and self.auth.auth_required and self.auth.pairing_token:
            return f"{base}?token={self.auth.pairing_token}"
        return base

    def close_all(self) -> None:
        try:
            self.server_close()
        finally:
            if self._owns_vault:
                self.vault.close()


_CLIENT_DISCONNECT_ERRNOS = frozenset({
    errno.EPIPE,
    errno.ECONNRESET,
    errno.ECONNABORTED,
    errno.ETIMEDOUT,
})


def _is_client_disconnect(exc: BaseException) -> bool:
    if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError)):
        return True
    if isinstance(exc, OSError) and exc.errno in _CLIENT_DISCONNECT_ERRNOS:
        return True
    return False


class _GatecrasherRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        srv: GatecrasherHTTPServer = self.server  # type: ignore[assignment]
        req_timeout = float(getattr(getattr(srv.router, "config", None), "request_timeout_s", 30.0) or 30.0)
        eff_socket_timeout = min(MAX_REQUEST_TIMEOUT_S + 5.0, max(srv.socket_timeout_s, req_timeout + 5.0))
        self.connection.settimeout(eff_socket_timeout)

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except OSError as exc:
            if _is_client_disconnect(exc):
                self.close_connection = True
                return
            raise

    def finish(self) -> None:
        try:
            super().finish()
        except OSError as exc:
            if _is_client_disconnect(exc):
                return
            raise

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Never write raw URLs/headers to stderr by default
        return

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        try:
            self.send_response(status)
            if status != 204:
                if content_type:
                    self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            if extra_headers:
                for k, v in extra_headers.items():
                    if v:
                        self.send_header(k, v)
            self.end_headers()
            if status != 204 and body:
                self.wfile.write(body)
        except OSError as exc:
            if _is_client_disconnect(exc):
                self.close_connection = True
                return
            raise

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw, extra_headers=extra_headers)

    def _read_json_body(self) -> tuple[bool, int, Any]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return False, 400, {"status": "error", "message": "Missing Content-Length header"}
        try:
            length = int(raw_len)
        except ValueError:
            return False, 400, {"status": "error", "message": "Invalid Content-Length header"}
        if length < 0:
            return False, 400, {"status": "error", "message": "Negative Content-Length header"}
        if length > MAX_INBOUND_BODY_BYTES:
            return False, 413, {"status": "error", "message": "Request body exceeds 1 MiB limit"}
        data = self.rfile.read(length) if length > 0 else b""
        if not data:
            return True, 200, {}
        try:
            return True, 200, json.loads(data.decode("utf-8"))
        except Exception:
            return False, 400, {"status": "error", "message": "Invalid JSON body"}

    def _cors_headers(self, allow_origin: str) -> dict[str, str]:
        if not allow_origin:
            return {}
        hdrs = {
            "Access-Control-Allow-Origin": allow_origin,
            "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, X-Gatecrasher-Token, X-Gatecrasher-Pin, Authorization",
            "Access-Control-Max-Age": "600",
            "Vary": "Origin, Access-Control-Request-Private-Network",
        }
        if (self.headers.get("Access-Control-Request-Private-Network") or "").strip().lower() == "true":
            hdrs["Access-Control-Allow-Private-Network"] = "true"
        return hdrs

    def do_OPTIONS(self) -> None:  # noqa: N802
        srv: GatecrasherHTTPServer = self.server  # type: ignore[assignment]
        parsed = urlsplit(self.path)
        if not (parsed.path.startswith("/api/v1/") or parsed.path in ("/", "/health")):
            self._send_json(403, {"status": "error", "message": "CORS preflight not allowed on this route"})
            return
        ok, allow_origin, err = srv.auth.validate_host_and_origin(
            self.headers.get("Host", ""),
            self.headers.get("Origin", ""),
            allow_extension_origin=True,
        )
        if not ok:
            self._send_json(403, {"status": "error", "message": err})
            return
        self._send_bytes(204, "", b"", extra_headers=self._cors_headers(allow_origin))

    def do_GET(self) -> None:  # noqa: N802
        srv: GatecrasherHTTPServer = self.server  # type: ignore[assignment]
        parsed = urlsplit(self.path)
        path = parsed.path

        if path in ("/", "/health"):
            origin = self.headers.get("Origin", "")
            cors: dict[str, str] = {}
            if origin:
                ok, allow_origin, _ = srv.auth.validate_host_and_origin(
                    self.headers.get("Host", ""),
                    origin,
                    allow_extension_origin=True,
                )
                if ok and allow_origin:
                    cors = self._cors_headers(allow_origin)
            self._send_json(200, srv.protocol.handle_health(), extra_headers=cors)
            return
        if path == "/ui":
            status, ctype, body = srv.webui.get_ui_html()
            self._send_bytes(status, ctype, body)
            return
        if path == "/ui/style.css":
            status, ctype, body = srv.webui.get_ui_css()
            self._send_bytes(status, ctype, body)
            return
        if path == "/ui/app.js":
            status, ctype, body = srv.webui.get_ui_js()
            self._send_bytes(status, ctype, body)
            return

        if path.startswith("/api/v1/"):
            ok, allow_origin, err = srv.auth.validate_host_and_origin(
                self.headers.get("Host", ""),
                self.headers.get("Origin", ""),
                allow_extension_origin=True,
            )
            if not ok:
                srv.log_fn(f"{self.command} {path} rejected (403): {err}", "warning")
                self._send_json(403, {"status": "error", "message": err})
                return
            cors = self._cors_headers(allow_origin)
            if path == "/api/v1/status":
                st, data = srv.webui.handle_get_status()
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/pair":
                st, data = srv.webui.handle_get_pair()
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/domains":
                st, data = srv.webui.handle_get_domains()
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/settings":
                st, data = srv.webui.handle_get_settings()
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/vault/export":
                qs = parse_qs(parsed.query)
                q_token = (qs.get("token") or [""])[0]
                client_ip = self.client_address[0] if self.client_address else "unknown"
                auth_ok, auth_status, auth_err = srv.auth.check_auth(client_ip, self.headers, query_token=q_token)
                if not auth_ok:
                    self._send_json(auth_status, {"status": "error", "message": auth_err}, extra_headers=cors)
                    return
                st, data = srv.webui.handle_export_vault()
                self._send_json(st, data, extra_headers=cors)
                return

        self._send_json(404, {"status": "error", "message": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        srv: GatecrasherHTTPServer = self.server  # type: ignore[assignment]
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        q_token = (qs.get("token") or [""])[0]
        client_ip = self.client_address[0] if self.client_address else "unknown"

        if path == "/v1":
            # Enforce Host + browser Origin CSRF check on POST /v1 (non-browser callers omit Origin)
            ok, _, err = srv.auth.validate_host_and_origin(
                self.headers.get("Host", ""),
                self.headers.get("Origin", ""),
                allow_extension_origin=False,
            )
            if not ok:
                srv.log_fn(f"{self.command} {path} rejected (403): {err}", "warning")
                self._send_json(403, {"status": "error", "message": err})
                return

            body_ok, err_status, payload = self._read_json_body()
            if not body_ok:
                self._send_json(err_status, payload)
                return

            acquired = srv.semaphore.acquire(timeout=5.0)
            if not acquired:
                self._send_json(503, {"status": "error", "message": "Server busy (concurrency limit reached)"})
                return
            try:
                incoming_hop = self.headers.get(HOP_HEADER, "").strip() == "1"
                status, response_data = srv.protocol.handle_v1(payload, incoming_hop=incoming_hop)
                self._send_json(status, response_data)
            finally:
                srv.semaphore.release()
            return

        if path.startswith("/api/v1/"):
            ok, allow_origin, err = srv.auth.validate_host_and_origin(
                self.headers.get("Host", ""),
                self.headers.get("Origin", ""),
                allow_extension_origin=True,
            )
            if not ok:
                srv.log_fn(f"{self.command} {path} rejected (403): {err}", "warning")
                self._send_json(403, {"status": "error", "message": err})
                return
            cors = self._cors_headers(allow_origin)

            auth_ok, auth_status, auth_err = srv.auth.check_auth(client_ip, self.headers, query_token=q_token)
            if not auth_ok:
                self._send_json(auth_status, {"status": "error", "message": auth_err}, extra_headers=cors)
                return

            body_ok, err_status, payload = self._read_json_body()
            if not body_ok:
                self._send_json(err_status, payload, extra_headers=cors)
                return

            if path == "/api/v1/tokens/import-curl":
                st, data = srv.webui.handle_import_curl(payload)
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/tokens/import":
                st, data = srv.webui.handle_import_tokens(payload)
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/tokens/import-netscape":
                st, data = srv.webui.handle_import_netscape(payload)
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/vault/import":
                st, data = srv.webui.handle_import_vault(payload)
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/settings":
                st, data = srv.webui.handle_update_settings(payload)
                self._send_json(st, data, extra_headers=cors)
                return
            if path == "/api/v1/domains/test":
                acquired = srv.semaphore.acquire(timeout=5.0)
                if not acquired:
                    self._send_json(503, {"status": "error", "message": "Server busy"}, extra_headers=cors)
                    return
                try:
                    st, data = srv.webui.handle_test_domain(payload)
                    srv.log_fn(
                        f"/api/v1/domains/test {data.get('domain', '?')} -> "
                        f"{data.get('verdict', '?')} ({data.get('transport', '?')})",
                        "info",
                    )
                    self._send_json(st, data, extra_headers=cors)
                finally:
                    srv.semaphore.release()
                return

        if path == "/":
            srv.log_fn("POST / rejected (404) — callers must use /v1 (e.g. http://127.0.0.1:8191/v1)", "warning")
        self._send_json(404, {"status": "error", "message": "Not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        srv: GatecrasherHTTPServer = self.server  # type: ignore[assignment]
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        q_token = (qs.get("token") or [""])[0]
        client_ip = self.client_address[0] if self.client_address else "unknown"

        if path.startswith("/api/v1/domains/"):
            ok, allow_origin, err = srv.auth.validate_host_and_origin(
                self.headers.get("Host", ""),
                self.headers.get("Origin", ""),
                allow_extension_origin=True,
            )
            if not ok:
                srv.log_fn(f"{self.command} {path} rejected (403): {err}", "warning")
                self._send_json(403, {"status": "error", "message": err})
                return
            cors = self._cors_headers(allow_origin)

            auth_ok, auth_status, auth_err = srv.auth.check_auth(client_ip, self.headers, query_token=q_token)
            if not auth_ok:
                self._send_json(auth_status, {"status": "error", "message": auth_err}, extra_headers=cors)
                return

            raw_dom = path[len("/api/v1/domains/") :]
            st, data = srv.webui.handle_delete_domain(raw_dom)
            self._send_json(st, data, extra_headers=cors)
            return

        self._send_json(404, {"status": "error", "message": "Not found"})


def create_server(
    host: str = "127.0.0.1",
    port: int = 8191,
    data_dir: str | Path | None = None,
    lan_pin: str = "",
    pairing_token: str | None = None,
    max_concurrent: int = 3,
    router_config: RouterConfig | None = None,
    vault: SessionVault | None = None,
    router: RequestRouter | None = None,
    log_fn: Callable[[str, str], None] | None = None,
    qr_prompt_callback: Callable[[str, str], None] | None = None,
    settings_save_callback: Callable[[dict[str, Any]], None] | None = None,
) -> GatecrasherHTTPServer:
    """Create and bind a configured GatecrasherHTTPServer instance."""
    owns_vault = vault is None
    eff_vault = vault or SessionVault(data_dir=data_dir)
    sessions = SessionManager(eff_vault)
    cfg = router_config or RouterConfig(local_port=int(port))
    cfg.local_port = int(port)

    auth = WebUIAuth(
        bind_host=host,
        port=int(port),
        lan_pin=lan_pin,
        pairing_token=pairing_token,
    )

    server_holder: list[GatecrasherHTTPServer] = []

    def _webui_url_fn() -> str:
        if server_holder:
            return server_holder[0].get_webui_url(include_token=True)
        return f"http://{host}:{port}/ui"

    eff_router = router or RequestRouter(
        vault=eff_vault,
        session_manager=sessions,
        config=cfg,
        log_fn=log_fn,
        qr_prompt_callback=qr_prompt_callback,
        webui_base_url_fn=_webui_url_fn,
    )
    if router is not None:
        eff_router._webui_base_url_fn = _webui_url_fn

    protocol = ProtocolHandler(eff_router, sessions, log_fn=log_fn)
    webui = WebUIHandler(eff_router, eff_vault, auth, settings_save_callback=settings_save_callback)

    srv = GatecrasherHTTPServer(
        (host, int(port)),
        _GatecrasherRequestHandler,
        protocol=protocol,
        webui=webui,
        router=eff_router,
        vault=eff_vault,
        auth=auth,
        max_concurrent=max_concurrent,
        log_fn=log_fn,
        owns_vault=owns_vault,
    )
    # Sync actual bound port (critical when port=0 in tests)
    actual_port = srv.server_address[1]
    auth.port = actual_port
    eff_router.update_config(local_port=actual_port)
    server_holder.append(srv)
    return srv
