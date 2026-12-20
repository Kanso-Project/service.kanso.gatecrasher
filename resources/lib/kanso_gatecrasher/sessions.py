# -*- coding: utf-8 -*-
"""Named session manager backed by SessionVault with TTL eviction & C-37 caps."""
from __future__ import annotations

import threading
import uuid

from .models import CookieItem
from .vault import SessionVault


class SessionManager:
    """Manage FlareSolverr-compatible named sessions with SQLite persistence."""

    def __init__(self, vault: SessionVault, max_sessions: int = 16) -> None:
        self._vault = vault
        self._max_sessions = max(1, int(max_sessions))
        self._lock = threading.RLock()

    def create(self, session_id: str | None = None, ttl_minutes: int | None = None) -> str:
        sid = (session_id or "").strip() or uuid.uuid4().hex
        ttl_seconds = max(0, int(ttl_minutes) * 60) if ttl_minutes else 0
        with self._lock:
            existing = self._vault.list_named_sessions()
            if sid not in existing and len(existing) >= self._max_sessions:
                # Evict oldest sessions to stay within C-37 memory/row bounds
                to_evict = existing[: len(existing) - self._max_sessions + 1]
                for old_sid in to_evict:
                    self._vault.delete_named_session(old_sid)
            current = self._vault.get_named_session(sid)
            cookies = current[0] if current else []
            self._vault.upsert_named_session(sid, cookies, ttl_seconds=ttl_seconds)
        return sid

    def list_sessions(self) -> list[str]:
        with self._lock:
            return self._vault.list_named_sessions()

    def destroy(self, session_id: str) -> bool:
        sid = (session_id or "").strip()
        if not sid:
            return False
        with self._lock:
            return self._vault.delete_named_session(sid)

    def get_cookies(self, session_id: str) -> list[CookieItem]:
        sid = (session_id or "").strip()
        if not sid:
            return []
        with self._lock:
            res = self._vault.get_named_session(sid)
            return list(res[0]) if res else []

    def save_cookies(
        self,
        session_id: str,
        new_cookies: list[CookieItem],
        ttl_minutes: int | None = None,
    ) -> None:
        sid = (session_id or "").strip()
        if not sid:
            return
        ttl_seconds = max(0, int(ttl_minutes) * 60) if ttl_minutes else 0
        with self._lock:
            res = self._vault.get_named_session(sid)
            merged: dict[tuple[str, str, str], CookieItem] = {}
            if res:
                for item in res[0]:
                    merged[(item.name, item.domain.lower(), item.path or "/")] = item
                if ttl_seconds == 0:
                    ttl_seconds = res[1]
            for item in new_cookies:
                if item.name:
                    merged[(item.name, item.domain.lower(), item.path or "/")] = item
            self._vault.upsert_named_session(sid, list(merged.values()), ttl_seconds=ttl_seconds)
