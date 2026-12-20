# -*- coding: utf-8 -*-
"""Tests for Kodi service.py hot-reload, EADDRINUSE resilience, runtime_state.json handoff & default.py QR."""
from __future__ import annotations

import os
import socket
import stat
import xbmcgui

import service as gc_service
import default as gc_default
from kanso_gatecrasher.models import SessionBundle
from kanso_gatecrasher.vault import SessionVault, read_runtime_state


def test_service_cross_invoker_handoff_in_place_reload_and_shutdown(tmp_path):
    cfg = {
        "autostart": True,
        "bind_host": "127.0.0.1",
        "port": 0,
        "lan_pin": "",
        "max_concurrent": 3,
        "request_timeout_s": 30.0,
        "enable_http2": True,
        "doh_url": "",
        "upstream_enable": False,
        "upstream_url": "",
        "upstream_timeout_s": 30.0,
        "default_ttl_hours": 24,
        "interactive_qr_prompt": False,
        "egress_ip_check": False,
        "data_dir": str(tmp_path),
    }

    controller = gc_service.GatecrasherServiceController(settings_loader=lambda: dict(cfg))
    try:
        controller.apply_settings()
        assert controller._server is not None
        first_server = controller._server

        state_path = tmp_path / "runtime_state.json"
        assert state_path.is_file()
        if os.name == "posix":
            assert stat.S_IMODE(os.stat(state_path).st_mode) == 0o600

        state = read_runtime_state(tmp_path)
        assert state is not None
        assert state["pairing_token"] == first_server.pairing_token
        assert state["running"] is True

        win = xbmcgui.Window(10000)
        assert win.getProperty("kanso.gatecrasher.running") == "true"
        assert win.getProperty("kanso.gatecrasher.bind_host") == "127.0.0.1"
        assert first_server.pairing_token not in str(win._store)

        loaded = gc_default.load_live_runtime_state(str(tmp_path))
        assert loaded["pairing_token"] == first_server.pairing_token
        health = gc_default.query_local_health(int(loaded["port"]))
        assert health is not None and health["status"] == "ok"
        assert health["http2_available"] is True

        # Non-socket setting change hot-reloads RequestRouter in-place WITHOUT recreating server
        cfg["request_timeout_s"] = 45.0
        cfg["default_ttl_hours"] = 48
        cfg["enable_http2"] = False
        cfg["doh_url"] = "https://cloudflare-dns.com/dns-query"
        cfg["upstream_enable"] = True
        cfg["upstream_url"] = "http://192.0.2.10:8191/v1"
        controller.apply_settings()
        assert controller._server is first_server
        assert controller._server.router.config.request_timeout_s == 45.0
        assert controller._server.router.config.default_ttl_hours == 48
        assert controller._server.router.config.enable_http2 is False
        assert controller._server.router.config.doh_url == "https://cloudflare-dns.com/dns-query"
        assert controller._server.router.config.upstream_enable is True
    finally:
        controller.stop()

    assert not (tmp_path / "runtime_state.json").exists()
    assert xbmcgui.Window(10000).getProperty("kanso.gatecrasher.running") == ""


def test_service_handles_eaddrinuse_without_crashing(tmp_path):
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy_port = blocker.getsockname()[1]

    cfg = {
        "autostart": True,
        "bind_host": "127.0.0.1",
        "port": busy_port,
        "lan_pin": "",
        "max_concurrent": 2,
        "enable_http2": True,
        "doh_url": "",
        "upstream_enable": False,
        "upstream_url": "",
        "upstream_timeout_s": 30.0,
        "default_ttl_hours": 24,
        "interactive_qr_prompt": False,
        "egress_ip_check": False,
        "data_dir": str(tmp_path),
    }

    controller = gc_service.GatecrasherServiceController(settings_loader=lambda: dict(cfg))
    try:
        controller.apply_settings()
        assert controller._server is None
        assert xbmcgui.Window(10000).getProperty("kanso.gatecrasher.running") == "false"
    finally:
        controller.stop()
        blocker.close()


def test_default_qr_dialog_action_handling_and_vault_clear(tmp_path):
    data_dir = tmp_path / "data"
    temp_dir = tmp_path / "temp"
    data_dir.mkdir()
    temp_dir.mkdir()

    with SessionVault(data_dir=data_dir) as vault:
        vault.upsert_domain_session(SessionBundle(domain="example.com", cf_clearance="abc123456789"))
        assert vault.count_domain_sessions() == 1

    gc_default.clear_session_vault(str(data_dir))
    with SessionVault(data_dir=data_dir) as vault:
        assert vault.count_domain_sessions() == 0

    png_path = gc_default.show_qr_dialog(str(data_dir), temp_dir=str(temp_dir))
    assert os.path.isfile(png_path)
    assert os.path.basename(png_path).startswith("gatecrasher_qr_")

    dlg = gc_default.QRCodeDialog(png_path, "Title", "Subtitle")
    assert len(dlg.controls) == 3
    dlg.onAction(92)
    assert dlg.closed is True


def test_webui_settings_save_suppresses_self_triggered_reload_race(tmp_path, monkeypatch):
    writes: list[tuple[str, object]] = []
    store = {
        "request_timeout": "30",
        "upstream_timeout": "30",
        "default_ttl_hours": "24",
        "keepalive_interval_minutes": "60",
        "enable_http2": "true",
        "doh_url": "",
        "upstream_enable": "false",
        "upstream_url": "",
        "interactive_qr_prompt": "false",
        "egress_ip_check": "false",
    }

    class _FakeAddon:
        def __init__(self, _id=None):
            pass

        def getSetting(self, k):
            return store.get(k, "")

        def setSetting(self, k, v):
            writes.append((k, v))
            store[k] = str(v)

    monkeypatch.setattr("kanso_gatecrasher.kodi_service.xbmcaddon.Addon", _FakeAddon)

    # Only request_timeout changed -> only 1 write instead of 10
    from kanso_gatecrasher.kodi_service import save_kodi_settings

    save_kodi_settings({
        "request_timeout": 15,
        "upstream_timeout": 30,
        "default_ttl_hours": 24,
        "keepalive_interval_minutes": 60,
        "enable_http2": True,
        "doh_url": "",
        "upstream_enable": False,
        "upstream_url": "",
        "interactive_qr_prompt": False,
        "egress_ip_check": False,
    })
    assert writes == [("request_timeout", "15")]

    # Re-entrant onSettingsChanged() during Web UI persist must be ignored (no reload/bounce)
    load_calls = [0]
    cfg = {
        "autostart": True,
        "bind_host": "127.0.0.1",
        "port": 0,
        "lan_pin": "",
        "max_concurrent": 3,
        "request_timeout_s": 30.0,
        "enable_http2": True,
        "doh_url": "",
        "upstream_enable": False,
        "upstream_url": "",
        "upstream_timeout_s": 30.0,
        "default_ttl_hours": 24,
        "interactive_qr_prompt": False,
        "egress_ip_check": False,
        "data_dir": str(tmp_path),
    }

    def _loader():
        load_calls[0] += 1
        return dict(cfg)

    controller = gc_service.GatecrasherServiceController(
        settings_loader=_loader,
        settings_saver=lambda upd: controller.handle_settings_changed(),
    )
    try:
        controller.apply_settings()
        assert load_calls[0] == 1
        first_server = controller._server

        controller._persist_webui_settings({"request_timeout": 15})
        controller.handle_settings_changed()
        # Neither the re-entrant callback nor the immediate post-write monitor event reloaded settings
        assert load_calls[0] == 1
        assert controller._server is first_server
    finally:
        controller.stop()
