# -*- coding: utf-8 -*-
"""Kodi 21 (Omega) & Kodi 22 (Piers) background daemon for service.kanso.gatecrasher."""
from __future__ import annotations

import os
import sys
import threading

import xbmc
import xbmcaddon
import xbmcgui
import xbmcvfs

_ADDON_ID = "service.kanso.gatecrasher"
_LIB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from kanso_gatecrasher.router import RouterConfig  # noqa: E402
from kanso_gatecrasher.server import GatecrasherHTTPServer, create_server  # noqa: E402
from kanso_gatecrasher.vault import (  # noqa: E402
    clear_runtime_state,
    write_runtime_state,
)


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

    prefer_curl_cffi = _get_bool(addon, "prefer_curl_cffi", True)
    enable_cdp_browser = _get_bool(addon, "enable_cdp_browser", True)
    browser_path = _get_str(addon, "browser_path", "")
    upstream_enable = _get_bool(addon, "upstream_enable", False)
    upstream_url = _get_str(addon, "upstream_url", "")
    upstream_timeout = _get_int(addon, "upstream_timeout", 30, minimum=5, maximum=120)

    default_ttl_hours = _get_int(addon, "default_ttl_hours", 24, minimum=1, maximum=168)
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
        "prefer_curl_cffi": prefer_curl_cffi,
        "enable_cdp_browser": enable_cdp_browser,
        "browser_path": browser_path,
        "upstream_enable": upstream_enable,
        "upstream_url": upstream_url,
        "upstream_timeout_s": float(upstream_timeout),
        "default_ttl_hours": default_ttl_hours,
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


class GatecrasherServiceController:
    """Manages server lifecycle, hot-reloads, and 0600 runtime_state.json handoff."""

    def __init__(self, settings_loader=get_settings, log_fn=_kodi_log) -> None:
        self._load_settings = settings_loader
        self._log = log_fn
        self._lock = threading.RLock()
        self._server: GatecrasherHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._active_socket_cfg: tuple | None = None
        self._active_data_dir: str = ""

    def _build_router_config(self, cfg: dict) -> RouterConfig:
        return RouterConfig(
            prefer_curl_cffi=cfg["prefer_curl_cffi"],
            enable_cdp_browser=cfg["enable_cdp_browser"],
            browser_path=cfg["browser_path"],
            upstream_enable=cfg["upstream_enable"],
            upstream_url=cfg["upstream_url"],
            upstream_timeout_s=cfg["upstream_timeout_s"],
            default_ttl_hours=cfg["default_ttl_hours"],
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
                # Socket settings unchanged: hot-reload RequestRouter config in-place
                self._server.router.update_config(
                    prefer_curl_cffi=cfg["prefer_curl_cffi"],
                    enable_cdp_browser=cfg["enable_cdp_browser"],
                    browser_path=cfg["browser_path"],
                    upstream_enable=cfg["upstream_enable"],
                    upstream_url=cfg["upstream_url"],
                    upstream_timeout_s=cfg["upstream_timeout_s"],
                    default_ttl_hours=cfg["default_ttl_hours"],
                    interactive_qr_prompt=cfg["interactive_qr_prompt"],
                    egress_ip_check=cfg["egress_ip_check"],
                )
                self._log("Hot-reloaded Gatecrasher router configuration in-place.", "info")
                return

            # Socket settings changed or server not running: restart cleanly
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
                f"(transport={caps['active_transport']}, cdp={caps['local_browser_detected']})",
                "info",
            )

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
        self._controller.apply_settings()


def run_service() -> None:
    controller = GatecrasherServiceController()
    monitor = GatecrasherMonitor(controller)
    controller.apply_settings()

    try:
        while not monitor.abortRequested():
            if monitor.waitForAbort(1.0):
                break
    finally:
        controller.stop()
        _kodi_log("Gatecrasher service stopped cleanly.", "info")


if __name__ == "__main__":
    run_service()
