# -*- coding: utf-8 -*-
"""Kodi 21 (Omega) & Kodi 22 (Piers) background daemon implementation for service.kanso.gatecrasher."""
from __future__ import annotations

import os
import threading
import time

import xbmc
import xbmcaddon
import xbmcgui
import xbmcvfs

from .router import RouterConfig
from .server import GatecrasherHTTPServer, create_server
from .vault import clear_runtime_state, write_runtime_state

_ADDON_ID = "service.kanso.gatecrasher"


def _kodi_log(message: str, level: str = "info") -> None:
    level_map = {
        "debug": xbmc.LOGDEBUG,
        "info": xbmc.LOGINFO,
        "warning": xbmc.LOGWARNING,
        "error": xbmc.LOGERROR,
    }
    xbmc.log(f"[{_ADDON_ID}] {message}", level_map.get(level, xbmc.LOGINFO))


def _get_bool(addon, setting_id: str, default: bool) -> bool:
    try:
        if hasattr(addon, "getSettingBool"):
            return bool(addon.getSettingBool(setting_id))
    except Exception:
        pass
    try:
        val = str(addon.getSetting(setting_id) or "").strip().lower()
        if val in ("true", "1", "yes"):
            return True
        if val in ("false", "0", "no"):
            return False
    except Exception:
        pass
    return default


def _get_int(addon, setting_id: str, default: int, minimum: int = 1, maximum: int = 65535) -> int:
    val = None
    try:
        if hasattr(addon, "getSettingInt"):
            val = int(addon.getSettingInt(setting_id))
    except Exception:
        val = None
    if val is None:
        try:
            raw = str(addon.getSetting(setting_id) or "").strip()
            val = int(raw) if raw else default
        except Exception:
            val = default
    if val < minimum or val > maximum:
        return default
    return val


def _get_str(addon, setting_id: str, default: str) -> str:
    try:
        if hasattr(addon, "getSettingString"):
            val = addon.getSettingString(setting_id)
            if val is not None:
                return str(val).strip()
    except Exception:
        pass
    try:
        val = addon.getSetting(setting_id)
        if val is not None:
            return str(val).strip()
    except Exception:
        pass
    return default


def get_settings() -> dict:
    """Read fresh add-on settings safely across Kodi 21 (Omega) and Kodi 22 (Piers)."""
    addon = xbmcaddon.Addon(_ADDON_ID)
    autostart = _get_bool(addon, "autostart", True)
    bind_host = _get_str(addon, "bind_host", "127.0.0.1")
    if bind_host not in ("127.0.0.1", "0.0.0.0"):
        bind_host = "127.0.0.1"
    port = _get_int(addon, "port", 8191, minimum=1024, maximum=65535)
    lan_pin = _get_str(addon, "lan_pin", "")
    max_concurrent = _get_int(addon, "max_concurrent", 3, minimum=1, maximum=16)
    request_timeout = _get_int(addon, "request_timeout", 30, minimum=15, maximum=60)

    enable_http2 = _get_bool(addon, "enable_http2", True)
    doh_url = _get_str(addon, "doh_url", "")
    upstream_enable = _get_bool(addon, "upstream_enable", False)
    upstream_url = _get_str(addon, "upstream_url", "")
    upstream_timeout = _get_int(addon, "upstream_timeout", 30, minimum=15, maximum=60)

    default_ttl_hours = _get_int(addon, "default_ttl_hours", 24, minimum=1, maximum=720)
    keepalive_interval_minutes = _get_int(addon, "keepalive_interval_minutes", 60, minimum=0, maximum=360)
    interactive_qr_prompt = _get_bool(addon, "interactive_qr_prompt", False)
    egress_ip_check = _get_bool(addon, "egress_ip_check", False)

    data_dir = ""
    try:
        profile = addon.getAddonInfo("profile")
        if profile:
            data_dir = xbmcvfs.translatePath(profile) or ""
            if data_dir:
                os.makedirs(data_dir, exist_ok=True)
    except Exception:
        data_dir = ""

    return {
        "autostart": autostart,
        "bind_host": bind_host,
        "port": port,
        "lan_pin": lan_pin,
        "max_concurrent": max_concurrent,
        "request_timeout_s": float(request_timeout),
        "enable_http2": enable_http2,
        "doh_url": doh_url,
        "upstream_enable": upstream_enable,
        "upstream_url": upstream_url,
        "upstream_timeout_s": float(upstream_timeout),
        "default_ttl_hours": default_ttl_hours,
        "keepalive_interval_minutes": keepalive_interval_minutes,
        "interactive_qr_prompt": interactive_qr_prompt,
        "egress_ip_check": egress_ip_check,
        "data_dir": data_dir,
    }


def _socket_tuple(cfg: dict) -> tuple:
    return (
        bool(cfg["autostart"]),
        str(cfg["bind_host"]),
        int(cfg["port"]),
        str(cfg["lan_pin"]),
        int(cfg["max_concurrent"]),
    )


def _mirror_window_state(bind_host: str, port: int, running: bool) -> None:
    """Mirror strictly non-secret bind/running state to Kodi Window(10000)."""
    try:
        win = xbmcgui.Window(10000)
        win.setProperty("kanso.gatecrasher.bind_host", str(bind_host))
        win.setProperty("kanso.gatecrasher.port", str(int(port)))
        win.setProperty("kanso.gatecrasher.running", "true" if running else "false")
    except Exception:
        pass


def _clear_window_state() -> None:
    try:
        win = xbmcgui.Window(10000)
        for prop in (
            "kanso.gatecrasher.bind_host",
            "kanso.gatecrasher.port",
            "kanso.gatecrasher.running",
        ):
            win.clearProperty(prop)
    except Exception:
        pass


def save_kodi_settings(updates: dict) -> None:
    """Persist changed Web UI setting updates back to Kodi add-on settings safely."""
    try:
        addon = xbmcaddon.Addon(_ADDON_ID)
    except Exception:
        return
    mapping = {
        "request_timeout": ("int", "request_timeout", 30, 15, 60),
        "upstream_timeout": ("int", "upstream_timeout", 30, 15, 60),
        "default_ttl_hours": ("int", "default_ttl_hours", 24, 1, 720),
        "keepalive_interval_minutes": ("int", "keepalive_interval_minutes", 60, 0, 360),
        "enable_http2": ("bool", "enable_http2", True, 0, 0),
        "doh_url": ("str", "doh_url", "", 0, 0),
        "upstream_enable": ("bool", "upstream_enable", False, 0, 0),
        "upstream_url": ("str", "upstream_url", "", 0, 0),
        "interactive_qr_prompt": ("bool", "interactive_qr_prompt", False, 0, 0),
        "egress_ip_check": ("bool", "egress_ip_check", False, 0, 0),
    }
    for key, value in (updates or {}).items():
        spec = mapping.get(key)
        if not spec:
            continue
        kind, setting_id, default_val, min_v, max_v = spec
        try:
            if kind == "int":
                new_val = int(value)
                cur_val = _get_int(addon, setting_id, int(default_val), minimum=min_v, maximum=max_v)
                if cur_val == new_val:
                    continue
                if hasattr(addon, "setSettingInt"):
                    addon.setSettingInt(setting_id, new_val)
                else:
                    addon.setSetting(setting_id, str(new_val))
            elif kind == "bool":
                new_val = bool(value)
                cur_val = _get_bool(addon, setting_id, bool(default_val))
                if cur_val == new_val:
                    continue
                if hasattr(addon, "setSettingBool"):
                    addon.setSettingBool(setting_id, new_val)
                else:
                    addon.setSetting(setting_id, "true" if new_val else "false")
            else:
                new_val = str(value or "").strip()
                cur_val = _get_str(addon, setting_id, str(default_val))
                if cur_val == new_val:
                    continue
                if hasattr(addon, "setSettingString"):
                    addon.setSettingString(setting_id, new_val)
                else:
                    addon.setSetting(setting_id, new_val)
        except Exception:
            pass


class GatecrasherServiceController:
    """Manages server lifecycle, hot-reloads, and 0600 runtime_state.json handoff."""

    def __init__(
        self,
        settings_loader=get_settings,
        settings_saver=save_kodi_settings,
        log_fn=_kodi_log,
    ) -> None:
        self._load_settings = settings_loader
        self._save_settings = settings_saver
        self._log = log_fn
        self._lock = threading.RLock()
        self._server: GatecrasherHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._active_socket_cfg: tuple | None = None
        self._active_data_dir: str = ""
        self._last_keepalive: float = time.monotonic()
        self._keepalive_running: bool = False
        self._ignore_settings_until: float = 0.0

    def _persist_webui_settings(self, updates: dict) -> None:
        """Persist Web UI updates while suppressing self-triggered onSettingsChanged races."""
        with self._lock:
            self._ignore_settings_until = time.monotonic() + 2.0
            try:
                self._save_settings(updates)
            finally:
                self._ignore_settings_until = time.monotonic() + 1.5

    def handle_settings_changed(self) -> None:
        """Handle Kodi onSettingsChanged() while ignoring our own Web UI writes."""
        with self._lock:
            if time.monotonic() < self._ignore_settings_until:
                return
        self.apply_settings()

    def _build_router_config(self, cfg: dict) -> RouterConfig:
        return RouterConfig(
            enable_http2=cfg["enable_http2"],
            doh_url=cfg["doh_url"],
            request_timeout_s=cfg.get("request_timeout_s", 30.0),
            upstream_enable=cfg["upstream_enable"],
            upstream_url=cfg["upstream_url"],
            upstream_timeout_s=cfg["upstream_timeout_s"],
            default_ttl_hours=cfg["default_ttl_hours"],
            keepalive_interval_minutes=cfg.get("keepalive_interval_minutes", 60),
            interactive_qr_prompt=cfg["interactive_qr_prompt"],
            egress_ip_check=cfg["egress_ip_check"],
            local_port=cfg["port"],
        )

    def apply_settings(self) -> None:
        """Start, stop, restart, or hot-reload router config based on current settings."""
        with self._lock:
            cfg = self._load_settings()
            new_socket_cfg = _socket_tuple(cfg)
            data_dir = cfg.get("data_dir") or self._active_data_dir

            if not cfg["autostart"]:
                if self._server is not None:
                    self._log("HTTP service disabled in settings; stopping server.", "info")
                    self.stop()
                else:
                    _mirror_window_state(cfg["bind_host"], cfg["port"], False)
                self._active_socket_cfg = new_socket_cfg
                return

            if self._server is not None and new_socket_cfg == self._active_socket_cfg:
                self._server.router.update_config(
                    enable_http2=cfg["enable_http2"],
                    doh_url=cfg["doh_url"],
                    request_timeout_s=cfg.get("request_timeout_s", 30.0),
                    upstream_enable=cfg["upstream_enable"],
                    upstream_url=cfg["upstream_url"],
                    upstream_timeout_s=cfg["upstream_timeout_s"],
                    default_ttl_hours=cfg["default_ttl_hours"],
                    keepalive_interval_minutes=cfg.get("keepalive_interval_minutes", 60),
                    interactive_qr_prompt=cfg["interactive_qr_prompt"],
                    egress_ip_check=cfg["egress_ip_check"],
                )
                self._log("Hot-reloaded Gatecrasher router configuration in-place.", "info")
                return

            if self._server is not None:
                self.stop()

            try:
                router_cfg = self._build_router_config(cfg)
                srv = create_server(
                    host=cfg["bind_host"],
                    port=cfg["port"],
                    data_dir=data_dir or None,
                    lan_pin=cfg["lan_pin"],
                    max_concurrent=cfg["max_concurrent"],
                    router_config=router_cfg,
                    log_fn=self._log,
                    settings_save_callback=self._persist_webui_settings,
                )
            except OSError as exc:
                self._log(
                    f"Failed to bind Gatecrasher HTTP server on {cfg['bind_host']}:{cfg['port']}: {exc}",
                    "error",
                )
                _mirror_window_state(cfg["bind_host"], cfg["port"], False)
                self._active_socket_cfg = None
                return

            actual_port = srv.server_address[1]
            thread = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="kanso-gatecrasher-http",
                daemon=True,
            )
            thread.start()

            self._server = srv
            self._thread = thread
            self._active_socket_cfg = new_socket_cfg
            self._active_data_dir = data_dir

            if data_dir:
                write_runtime_state(
                    data_dir,
                    {
                        "bind_host": cfg["bind_host"],
                        "port": actual_port,
                        "pairing_token": srv.pairing_token,
                        "pid": os.getpid(),
                        "running": True,
                    },
                )
            _mirror_window_state(cfg["bind_host"], actual_port, True)
            caps = srv.router.get_capabilities()
            self._log(
                f"Gatecrasher HTTP service started on {cfg['bind_host']}:{actual_port} "
                f"(transport={caps['active_transport']}, http2={caps['http2_available']}, "
                f"doh={caps['doh_configured']})",
                "info",
            )

    def maybe_run_keepalive(self) -> None:
        """Periodically ping cached cf_clearance sessions in a non-blocking daemon thread."""
        with self._lock:
            srv = self._server
            if srv is None or self._keepalive_running:
                return
            interval_min = int(getattr(srv.router.config, "keepalive_interval_minutes", 0) or 0)
            if interval_min <= 0:
                return
            now = time.monotonic()
            if (now - self._last_keepalive) < (interval_min * 60.0):
                return
            self._last_keepalive = now
            self._keepalive_running = True

        def _worker() -> None:
            try:
                srv.router.keepalive_cached_sessions()
            except Exception:
                pass
            finally:
                with self._lock:
                    self._keepalive_running = False

        threading.Thread(target=_worker, name="kanso-gatecrasher-keepalive", daemon=True).start()

    def stop(self) -> None:
        with self._lock:
            srv = self._server
            thread = self._thread
            data_dir = self._active_data_dir
            self._server = None
            self._thread = None
            self._active_socket_cfg = None

        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            if thread is not None and thread.is_alive():
                thread.join(timeout=3.0)
            try:
                srv.close_all()
            except Exception:
                pass

        if data_dir:
            clear_runtime_state(data_dir)
        _clear_window_state()


class GatecrasherMonitor(xbmc.Monitor):
    """Kodi Monitor listening for live settings changes and abort signals."""

    def __init__(self, controller: GatecrasherServiceController) -> None:
        super().__init__()
        self._controller = controller

    def onSettingsChanged(self) -> None:  # noqa: N802
        self._controller.handle_settings_changed()


def run_service() -> None:
    controller = GatecrasherServiceController()
    monitor = GatecrasherMonitor(controller)
    controller.apply_settings()

    try:
        while not monitor.abortRequested():
            controller.maybe_run_keepalive()
            if monitor.waitForAbort(1.0):
                break
    finally:
        controller.stop()
        _kodi_log("Gatecrasher service stopped cleanly.", "info")
