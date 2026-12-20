# -*- coding: utf-8 -*-
"""Kodi xbmc.service entrypoint for service.kanso.gatecrasher."""
import os
import sys

_LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources", "lib")
if _LIB not in sys.path:
    sys.path.insert(0, _LIB)

from kanso_gatecrasher.kodi_service import GatecrasherMonitor, GatecrasherServiceController, get_settings, run_service  # noqa: E402,F401

if __name__ == "__main__":
    run_service()
