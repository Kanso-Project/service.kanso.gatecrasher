# -*- coding: utf-8 -*-
"""Offline test fixtures, non-loopback socket guard, and Kodi 21/22 mocks."""
from __future__ import annotations

import os
from pathlib import Path
import socket
import sys
import types
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
LIB_DIR = REPO_ROOT / "resources" / "lib"

for p in (str(REPO_ROOT), str(LIB_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)


class _FakeMonitor:
    def __init__(self) -> None:
        self._aborted = False

    def abortRequested(self) -> bool:  # noqa: N802
        return self._aborted

    def waitForAbort(self, timeout: float = 0.0) -> bool:  # noqa: N802
        return self._aborted


class _FakeWindow:
    _store: dict[int, dict[str, str]] = {}

    def __init__(self, win_id: int = 10000) -> None:
        self._id = int(win_id)
        self._store.setdefault(self._id, {})

    def setProperty(self, key: str, value: str) -> None:  # noqa: N802
        self._store[self._id][str(key)] = str(value)

    def getProperty(self, key: str) -> str:  # noqa: N802
        return self._store[self._id].get(str(key), "")

    def clearProperty(self, key: str) -> None:  # noqa: N802
        self._store[self._id].pop(str(key), None)


class _FakeWindowDialog:
    def __init__(self) -> None:
        self.controls: list = []
        self.closed = False
        self.modal_shown = False

    def addControl(self, control) -> None:  # noqa: N802
        self.controls.append(control)

    def doModal(self) -> None:  # noqa: N802
        self.modal_shown = True

    def close(self) -> None:
        self.closed = True


class _FakeControlLabel:
    def __init__(self, x, y, w, h, label, alignment=0) -> None:
        self.rect = (x, y, w, h)
        self.label = label
        self.alignment = alignment


class _FakeControlImage:
    def __init__(self, x, y, w, h, filename) -> None:
        self.rect = (x, y, w, h)
        self.filename = filename


class _FakeDialog:
    last_ok: tuple[str, str] | None = None
    last_notification: tuple | None = None
    select_result: int = -1
    input_result: str = ""

    def ok(self, heading: str, message: str) -> bool:
        _FakeDialog.last_ok = (heading, message)
        return True

    def select(self, heading: str, items: list[str]) -> int:
        return _FakeDialog.select_result

    def input(self, heading: str) -> str:
        return _FakeDialog.input_result

    def notification(self, heading: str, message: str, icon=None, time_ms: int = 3000) -> None:
        _FakeDialog.last_notification = (heading, message, icon, time_ms)


class _FakeAddon:
    settings_data: dict[str, str] = {}
    profile_dir: str = ""

    def __init__(self, addon_id: str = "service.kanso.gatecrasher") -> None:
        self._id = addon_id

    def getSetting(self, key: str) -> str:  # noqa: N802
        return str(_FakeAddon.settings_data.get(key, ""))

    def getSettingString(self, key: str) -> str:  # noqa: N802
        return str(_FakeAddon.settings_data.get(key, ""))

    def getSettingBool(self, key: str) -> bool:  # noqa: N802
        if key not in _FakeAddon.settings_data:
            raise KeyError(key)
        return str(_FakeAddon.settings_data[key]).lower() in ("true", "1", "yes")

    def getSettingInt(self, key: str) -> int:  # noqa: N802
        if key not in _FakeAddon.settings_data:
            raise KeyError(key)
        return int(_FakeAddon.settings_data[key])

    def getAddonInfo(self, key: str) -> str:  # noqa: N802
        if key == "profile":
            return _FakeAddon.profile_dir
        if key == "version":
            return "2.0.0"
        if key == "path":
            return str(REPO_ROOT)
        return ""

    def getLocalizedString(self, str_id: int) -> str:  # noqa: N802
        return ""


def _install_kodi_mocks() -> None:
    if "xbmc" not in sys.modules:
        xbmc_mod = types.ModuleType("xbmc")
        xbmc_mod.LOGDEBUG = 0
        xbmc_mod.LOGINFO = 1
        xbmc_mod.LOGWARNING = 2
        xbmc_mod.LOGERROR = 3
        xbmc_mod.Monitor = _FakeMonitor
        xbmc_mod._logs = []
        xbmc_mod.log = lambda msg, level=1: xbmc_mod._logs.append((level, str(msg)))
        sys.modules["xbmc"] = xbmc_mod

    if "xbmcaddon" not in sys.modules:
        addon_mod = types.ModuleType("xbmcaddon")
        addon_mod.Addon = _FakeAddon
        sys.modules["xbmcaddon"] = addon_mod

    if "xbmcgui" not in sys.modules:
        gui_mod = types.ModuleType("xbmcgui")
        gui_mod.NOTIFICATION_INFO = "info"
        gui_mod.Window = _FakeWindow
        gui_mod.WindowDialog = _FakeWindowDialog
        gui_mod.ControlLabel = _FakeControlLabel
        gui_mod.ControlImage = _FakeControlImage
        gui_mod.Dialog = _FakeDialog
        sys.modules["xbmcgui"] = gui_mod

    if "xbmcvfs" not in sys.modules:
        vfs_mod = types.ModuleType("xbmcvfs")
        vfs_mod.translatePath = lambda p: p
        sys.modules["xbmcvfs"] = vfs_mod


_install_kodi_mocks()


@pytest.fixture(autouse=True)
def _offline_socket_guard(monkeypatch):
    """Block outbound non-loopback TCP connections during unit tests."""
    real_connect = socket.socket.connect

    def _guarded_connect(self, address):
        # Allow UDP socket probes (SOCK_DGRAM does not transmit on connect)
        if self.type == socket.SOCK_DGRAM:
            return real_connect(self, address)
        host = address[0] if isinstance(address, tuple) and address else ""
        if host in ("127.0.0.1", "localhost", "::1"):
            return real_connect(self, address)
        raise RuntimeError(f"Offline test guard blocked outbound TCP connection to {address!r}")

    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)
    _FakeWindow._store.clear()
    _FakeAddon.settings_data = {}
    _FakeDialog.last_ok = None
    _FakeDialog.last_notification = None
    sys.modules["xbmc"]._logs.clear()
    yield
