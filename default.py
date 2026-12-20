# -*- coding: utf-8 -*-
"""Kodi xbmc.python.script entrypoint for service.kanso.gatecrasher."""
import os
import sys

_LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "lib")
if _LIB not in sys.path:
    sys.path.insert(0, _LIB)

from kanso_gatecrasher.kodi_ui import QRCodeDialog, build_qr_url, clear_session_vault, load_live_runtime_state, query_local_health, run_menu, show_qr_dialog, show_status_dialog  # noqa: E402,F401

if __name__ == "__main__":
    run_menu()
