# -*- coding: utf-8 -*-
"""Kodi Program menu & local QR Code dialog for service.kanso.gatecrasher."""
from __future__ import annotations

import json
import os
import sys
import urllib.request

import xbmcaddon
import xbmcgui
import xbmcvfs

_ADDON_ID = "service.kanso.gatecrasher"
_LIB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from kanso_gatecrasher.qr_local import detect_lan_ip, write_qr_png  # noqa: E402
from kanso_gatecrasher.router import Client  # noqa: E402
from kanso_gatecrasher.vault import SessionVault, read_runtime_state  # noqa: E402

# Android TV / Kodi Back, Escape, Previous Menu, Select, and Stop action IDs
_CLOSE_ACTION_IDS = frozenset({7, 9, 10, 92, 216})


def _get_data_dir(addon) -> str:
    try:
        profile = addon.getAddonInfo("profile")
        if profile:
            path = xbmcvfs.translatePath(profile) or ""
            if path:
                os.makedirs(path, exist_ok=True)
                return path
    except Exception:
        pass
    return ""


def _get_temp_dir() -> str:
    try:
        path = xbmcvfs.translatePath("special://temp/") or ""
        if path:
            os.makedirs(path, exist_ok=True)
            return path
    except Exception:
        pass
    import tempfile
    return tempfile.gettempdir()


def load_live_runtime_state(data_dir: str) -> dict:
    """Read pairing_token & bind info from 0600 runtime_state.json with Window(10000) fallback."""
    state = read_runtime_state(data_dir) if data_dir else None
    if isinstance(state, dict):
        return state

    bind_host = "127.0.0.1"
    port = 8191
    running = False
    try:
        win = xbmcgui.Window(10000)
        bh = win.getProperty("kanso.gatecrasher.bind_host")
        pt = win.getProperty("kanso.gatecrasher.port")
        rn = win.getProperty("kanso.gatecrasher.running")
        if bh:
            bind_host = bh
        if pt and pt.isdigit():
            port = int(pt)
        running = rn.lower() == "true"
    except Exception:
        pass
    return {
        "bind_host": bind_host,
        "port": port,
        "pairing_token": "",
        "running": running,
    }


def build_qr_url(runtime_state: dict) -> tuple[str, str]:
    """Return (full_qr_url_with_token, display_url_without_token)."""
    bind_host = str(runtime_state.get("bind_host") or "127.0.0.1")
    port = int(runtime_state.get("port") or 8191)
    token = str(runtime_state.get("pairing_token") or "")
    display_host = detect_lan_ip() if bind_host == "0.0.0.0" else bind_host
    base = f"http://{display_host}:{port}/ui"
    full = f"{base}?token={token}" if token else base
    return full, base


def query_local_health(port: int, timeout_s: float = 2.0) -> dict | None:
    """Query the local Gatecrasher /health endpoint without using system proxies."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{int(port)}/health", timeout=float(timeout_s)) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
            return data if isinstance(data, dict) else None
    except Exception:
        return None


class QRCodeDialog(xbmcgui.WindowDialog):
    """Lightweight Kodi WindowDialog displaying a local PNG QR code with Android TV Back support."""

    def __init__(self, image_path: str, title: str, subtitle: str) -> None:
        super().__init__()
        self._image_path = image_path
        self._title = title
        self._subtitle = subtitle
        self._controls: list = []
        self._build_controls()

    def _build_controls(self) -> None:
        lbl_title = xbmcgui.ControlLabel(240, 60, 800, 45, self._title, alignment=2)
        img_qr = xbmcgui.ControlImage(440, 130, 400, 400, self._image_path)
        lbl_sub = xbmcgui.ControlLabel(190, 555, 900, 60, self._subtitle, alignment=2)
        for ctrl in (lbl_title, img_qr, lbl_sub):
            self.addControl(ctrl)
            self._controls.append(ctrl)

    def onAction(self, action) -> None:  # noqa: N802
        try:
            action_id = int(action.getId()) if hasattr(action, "getId") else int(action)
        except Exception:
            action_id = 0
        if action_id in _CLOSE_ACTION_IDS:
            self.close()


def show_qr_dialog(data_dir: str, temp_dir: str | None = None) -> str:
    """Generate a hashed QR PNG in special://temp/ and display it in QRCodeDialog."""
    state = load_live_runtime_state(data_dir)
    full_url, display_url = build_qr_url(state)
    out_dir = temp_dir or _get_temp_dir()
    png_path = write_qr_png(full_url, out_dir, scale=8, prune_stale=True)

    dlg = QRCodeDialog(
        image_path=str(png_path),
        title="Kanso Gatecrasher Web UI",
        subtitle=f"Scan QR or open: {display_url}  (Press Back / Select to close)",
    )
    try:
        dlg.doModal()
    finally:
        dlg.close()
        del dlg
    return str(png_path)


def show_status_dialog(data_dir: str) -> None:
    state = load_live_runtime_state(data_dir)
    port = int(state.get("port") or 8191)
    health = query_local_health(port)
    dlg = xbmcgui.Dialog()
    if not health:
        dlg.ok(
            "Kanso Gatecrasher Service",
            f"HTTP service is not reachable on port {port}.\n"
            "Enable 'Enable Local HTTP Service' in Add-on Settings or use in-process mode.",
        )
        return

    lines = [
        f"Status: ONLINE ({state.get('bind_host', '127.0.0.1')}:{port})",
        f"Active Transport: {health.get('active_transport', 'stdlib')}",
        f"curl_cffi Available: {health.get('curl_cffi_available', False)}",
        f"HTTP/2 Available: {health.get('http2_available', False)}",
        f"Local Browser (CDP): {health.get('local_browser_detected', False)}",
        f"Upstream Relay: {health.get('upstream_configured', False)}",
        f"Cached Domains: {health.get('cached_domains_count', 0)}",
    ]
    dlg.ok("Kanso Gatecrasher Status", "\n".join(lines))


def prompt_test_domain(data_dir: str) -> None:
    dlg = xbmcgui.Dialog()
    url = dlg.input("Enter URL to test (e.g. https://example.com/)")
    if not url or not str(url).strip():
        return
    with Client(data_dir=data_dir or None) as client:
        try:
            res = client.router.test_domain_connection(str(url).strip())
            dlg.ok(
                "Gatecrasher Connection Test",
                f"Domain: {res.get('domain')}\n"
                f"Transport: {res.get('transport')}\n"
                f"Verdict: {res.get('verdict')}",
            )
        except Exception as exc:
            dlg.ok("Gatecrasher Connection Test", f"Invalid URL or error: {exc}")


def clear_session_vault(data_dir: str) -> None:
    """Clear all records via SQL DELETE (safe while WAL DB is open by service.py)."""
    with SessionVault(data_dir=data_dir or None) as vault:
        vault.clear_all()
    xbmcgui.Dialog().notification(
        "Kanso Gatecrasher",
        "Session Vault cleared.",
        xbmcgui.NOTIFICATION_INFO,
        3000,
    )


def run_menu() -> None:
    addon = xbmcaddon.Addon(_ADDON_ID)
    data_dir = _get_data_dir(addon)
    options = [
        addon.getLocalizedString(30070) or "Service Status & Capabilities",
        addon.getLocalizedString(30071) or "Show Web UI QR Code",
        addon.getLocalizedString(30072) or "Test Domain Connection",
        addon.getLocalizedString(30073) or "Clear Session Vault",
    ]
    choice = xbmcgui.Dialog().select("Kanso Gatecrasher Service", options)
    if choice == 0:
        show_status_dialog(data_dir)
    elif choice == 1:
        show_qr_dialog(data_dir)
    elif choice == 2:
        prompt_test_domain(data_dir)
    elif choice == 3:
        clear_session_vault(data_dir)


if __name__ == "__main__":
    run_menu()
