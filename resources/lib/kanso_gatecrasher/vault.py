# -*- coding: utf-8 -*-
"""Thread-safe WAL-mode SQLite Session Vault & 0600 runtime state persistence."""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
from typing import Any, Mapping

from .models import CookieItem, SessionBundle, normalize_domain, parent_domain_candidates

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS domain_sessions (
    domain TEXT PRIMARY KEY,
    cf_clearance TEXT NOT NULL DEFAULT '',
    cookies_json TEXT NOT NULL DEFAULT '[]',
    user_agent TEXT NOT NULL DEFAULT '',
    sec_ch_ua TEXT NOT NULL DEFAULT '',
    sec_ch_ua_platform TEXT NOT NULL DEFAULT '',
    sec_ch_ua_mobile TEXT NOT NULL DEFAULT '',
    accept_language TEXT NOT NULL DEFAULT '',
    browser_profile TEXT NOT NULL DEFAULT 'chrome',
    source TEXT NOT NULL DEFAULT 'h2',
    egress_ip TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_verified_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_status INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS named_sessions (
    session_id TEXT PRIMARY KEY,
    cookies_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    ttl_seconds INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pending_tickets (
    ticket_id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    target_url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
"""


def _chmod_0600(path: Path) -> None:
    if os.name == "posix" and path.exists():
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def write_runtime_state(data_dir: str | Path, state: dict[str, Any]) -> Path:
    """Atomically write 0600 runtime_state.json for cross-invoker Kodi handoff."""
    base = Path(data_dir)
    base.mkdir(parents=True, exist_ok=True)
    target = base / "runtime_state.json"
    payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(prefix=".runtime_state_", suffix=".tmp", dir=str(base))
    tmp_path = Path(tmp_name)
    try:
        if os.name == "posix":
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
        os.replace(tmp_path, target)
        _chmod_0600(target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def read_runtime_state(data_dir: str | Path) -> dict[str, Any] | None:
    """Read runtime_state.json safely; return None if missing or corrupt."""
    target = Path(data_dir) / "runtime_state.json"
    if not target.is_file():
        return None
    try:
        raw = target.read_text(encoding="utf-8")
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def clear_runtime_state(data_dir: str | Path) -> None:
    """Delete runtime_state.json on service shutdown."""
    target = Path(data_dir) / "runtime_state.json"
    try:
        target.unlink(missing_ok=True)
    except OSError:
        pass


class SessionVault:
    """Thread-safe WAL-mode SQLite vault for domain sessions, named sessions, and tickets."""

    def __init__(self, data_dir: str | Path | None = None, db_path: str | Path | None = None) -> None:
        if db_path is not None:
            self.db_path = Path(db_path)
            self.data_dir = self.db_path.parent
        else:
            if data_dir is None:
                data_dir = Path(tempfile.gettempdir()) / "kanso_gatecrasher"
            self.data_dir = Path(data_dir)
            self.db_path = self.data_dir / "session_vault.db"

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(_SCHEMA_SQL)
            existing_cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(domain_sessions)").fetchall()
            }
            if "sec_ch_ua_platform" not in existing_cols:
                self._conn.execute(
                    "ALTER TABLE domain_sessions ADD COLUMN sec_ch_ua_platform TEXT NOT NULL DEFAULT ''"
                )
            if "sec_ch_ua_mobile" not in existing_cols:
                self._conn.execute(
                    "ALTER TABLE domain_sessions ADD COLUMN sec_ch_ua_mobile TEXT NOT NULL DEFAULT ''"
                )
            self._conn.commit()
            _chmod_0600(self.db_path)
            _chmod_0600(Path(f"{self.db_path}-wal"))
            _chmod_0600(Path(f"{self.db_path}-shm"))

    def _ensure_open(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("SessionVault connection is closed")
        return self._conn

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    self._conn.close()
                except Exception:
                    pass

    def __enter__(self) -> "SessionVault":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # ── Domain Sessions ──────────────────────────────────────────────

    def _row_to_bundle(self, row: sqlite3.Row) -> SessionBundle:
        raw_cookies = []
        try:
            loaded = json.loads(row["cookies_json"] or "[]")
            if isinstance(loaded, list):
                raw_cookies = [CookieItem.from_dict(c) for c in loaded if isinstance(c, dict) and c.get("name")]
        except Exception:
            raw_cookies = []
        keys = set(row.keys())
        return SessionBundle(
            domain=row["domain"],
            cf_clearance=row["cf_clearance"] or "",
            cookies=raw_cookies,
            user_agent=row["user_agent"] or "",
            sec_ch_ua=row["sec_ch_ua"] or "",
            sec_ch_ua_platform=(row["sec_ch_ua_platform"] or "") if "sec_ch_ua_platform" in keys else "",
            sec_ch_ua_mobile=(row["sec_ch_ua_mobile"] or "") if "sec_ch_ua_mobile" in keys else "",
            accept_language=row["accept_language"] or "",
            browser_profile=row["browser_profile"] or "chrome",
            source=row["source"] or "h2",
            egress_ip=row["egress_ip"] or "",
            created_at=int(row["created_at"] or 0),
            last_verified_at=int(row["last_verified_at"] or 0),
            expires_at=int(row["expires_at"] or 0),
            last_status=int(row["last_status"] or 0),
        )

    def get_domain_session(self, url_or_host: str, include_expired: bool = False) -> SessionBundle | None:
        candidates = parent_domain_candidates(url_or_host)
        if not candidates:
            return None
        now = int(time.time())
        with self._lock:
            conn = self._ensure_open()
            for candidate in candidates:
                row = conn.execute(
                    "SELECT * FROM domain_sessions WHERE domain = ?",
                    (candidate,),
                ).fetchone()
                if row is None:
                    continue
                bundle = self._row_to_bundle(row)
                if not include_expired and bundle.expires_at > 0 and bundle.expires_at <= now:
                    continue
                return bundle
        return None

    def upsert_domain_session(self, bundle: SessionBundle, default_ttl_seconds: int = 86400) -> SessionBundle:
        domain = normalize_domain(bundle.domain)
        if not domain:
            raise ValueError("Cannot store SessionBundle with empty domain")
        now = int(time.time())
        created_at = int(bundle.created_at or now)
        last_verified_at = int(bundle.last_verified_at or now)
        expires_at = int(bundle.expires_at or (now + max(60, int(default_ttl_seconds))))

        cf_val = bundle.cf_clearance
        if not cf_val:
            for c in bundle.cookies:
                if c.name == "cf_clearance" and c.value:
                    cf_val = c.value
                    break
        elif not any(c.name == "cf_clearance" for c in bundle.cookies):
            bundle.cookies = list(bundle.cookies) + [
                CookieItem(name="cf_clearance", value=cf_val, domain=domain, path="/", httpOnly=True, secure=True)
            ]

        cookies_json = json.dumps([c.to_dict() for c in bundle.cookies], separators=(",", ":"))
        with self._lock:
            conn = self._ensure_open()
            conn.execute(
                """
                INSERT INTO domain_sessions (
                    domain, cf_clearance, cookies_json, user_agent, sec_ch_ua,
                    sec_ch_ua_platform, sec_ch_ua_mobile,
                    accept_language, browser_profile, source, egress_ip,
                    created_at, last_verified_at, expires_at, last_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    cf_clearance=excluded.cf_clearance,
                    cookies_json=excluded.cookies_json,
                    user_agent=excluded.user_agent,
                    sec_ch_ua=excluded.sec_ch_ua,
                    sec_ch_ua_platform=excluded.sec_ch_ua_platform,
                    sec_ch_ua_mobile=excluded.sec_ch_ua_mobile,
                    accept_language=excluded.accept_language,
                    browser_profile=excluded.browser_profile,
                    source=excluded.source,
                    egress_ip=excluded.egress_ip,
                    last_verified_at=excluded.last_verified_at,
                    expires_at=excluded.expires_at,
                    last_status=excluded.last_status
                """,
                (
                    domain,
                    cf_val,
                    cookies_json,
                    bundle.user_agent or "",
                    bundle.sec_ch_ua or "",
                    bundle.sec_ch_ua_platform or "",
                    bundle.sec_ch_ua_mobile or "",
                    bundle.accept_language or "",
                    bundle.browser_profile or "chrome",
                    bundle.source or "h2",
                    bundle.egress_ip or "",
                    created_at,
                    last_verified_at,
                    expires_at,
                    int(bundle.last_status or 0),
                ),
            )
            conn.commit()
        bundle.domain = domain
        bundle.cf_clearance = cf_val
        bundle.created_at = created_at
        bundle.last_verified_at = last_verified_at
        bundle.expires_at = expires_at
        return bundle

    def invalidate_domain_session(self, url_or_host: str) -> bool:
        candidates = parent_domain_candidates(url_or_host)
        if not candidates:
            return False
        with self._lock:
            conn = self._ensure_open()
            deleted = 0
            for candidate in candidates:
                cur = conn.execute("DELETE FROM domain_sessions WHERE domain = ?", (candidate,))
                deleted += cur.rowcount
            conn.commit()
            return deleted > 0

    def list_domain_sessions(self, redact: bool = True) -> list[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            conn = self._ensure_open()
            rows = conn.execute(
                "SELECT * FROM domain_sessions ORDER BY last_verified_at DESC"
            ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                bundle = self._row_to_bundle(row)
                expired = bundle.expires_at > 0 and bundle.expires_at <= now
                if redact:
                    item = bundle.to_public_dict()
                else:
                    item = bundle.to_public_dict()
                    item["cf_clearance"] = bundle.cf_clearance
                    item["cookies"] = [c.to_dict() for c in bundle.cookies]
                item["expired"] = expired
                out.append(item)
            return out

    def count_domain_sessions(self) -> int:
        now = int(time.time())
        with self._lock:
            conn = self._ensure_open()
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM domain_sessions WHERE expires_at = 0 OR expires_at > ?",
                (now,),
            ).fetchone()
            return int(row["cnt"] if row else 0)

    # ── Named Sessions ───────────────────────────────────────────────

    def upsert_named_session(
        self,
        session_id: str,
        cookies: list[CookieItem],
        ttl_seconds: int = 0,
    ) -> None:
        now = int(time.time())
        cookies_json = json.dumps([c.to_dict() for c in cookies], separators=(",", ":"))
        with self._lock:
            conn = self._ensure_open()
            conn.execute(
                """
                INSERT INTO named_sessions (session_id, cookies_json, created_at, last_used_at, ttl_seconds)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    cookies_json=excluded.cookies_json,
                    last_used_at=excluded.last_used_at,
                    ttl_seconds=CASE WHEN excluded.ttl_seconds > 0 THEN excluded.ttl_seconds ELSE named_sessions.ttl_seconds END
                """,
                (session_id, cookies_json, now, now, int(ttl_seconds or 0)),
            )
            conn.commit()

    def get_named_session(self, session_id: str) -> tuple[list[CookieItem], int] | None:
        now = int(time.time())
        with self._lock:
            conn = self._ensure_open()
            row = conn.execute(
                "SELECT * FROM named_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                return None
            ttl = int(row["ttl_seconds"] or 0)
            last_used = int(row["last_used_at"] or 0)
            if ttl > 0 and (last_used + ttl) <= now:
                conn.execute("DELETE FROM named_sessions WHERE session_id = ?", (session_id,))
                conn.commit()
                return None
            try:
                loaded = json.loads(row["cookies_json"] or "[]")
                cookies = [CookieItem.from_dict(c) for c in loaded if isinstance(c, dict) and c.get("name")]
            except Exception:
                cookies = []
            conn.execute(
                "UPDATE named_sessions SET last_used_at = ? WHERE session_id = ?",
                (now, session_id),
            )
            conn.commit()
            return cookies, ttl

    def list_named_sessions(self) -> list[str]:
        now = int(time.time())
        with self._lock:
            conn = self._ensure_open()
            conn.execute(
                "DELETE FROM named_sessions WHERE ttl_seconds > 0 AND (last_used_at + ttl_seconds) <= ?",
                (now,),
            )
            conn.commit()
            rows = conn.execute(
                "SELECT session_id FROM named_sessions ORDER BY created_at ASC"
            ).fetchall()
            return [str(r["session_id"]) for r in rows]

    def delete_named_session(self, session_id: str) -> bool:
        with self._lock:
            conn = self._ensure_open()
            cur = conn.execute("DELETE FROM named_sessions WHERE session_id = ?", (session_id,))
            conn.commit()
            return cur.rowcount > 0

    # ── Pending Tickets (Tier 3) ─────────────────────────────────────

    def create_ticket(self, domain: str, target_url: str, ttl_seconds: int = 600) -> dict[str, Any]:
        norm = normalize_domain(domain or target_url)
        now = int(time.time())
        expires_at = now + max(60, int(ttl_seconds))
        ticket_id = secrets.token_urlsafe(12)
        with self._lock:
            conn = self._ensure_open()
            conn.execute(
                """
                INSERT INTO pending_tickets (ticket_id, domain, target_url, status, created_at, expires_at)
                VALUES (?, ?, ?, 'pending', ?, ?)
                """,
                (ticket_id, norm, target_url, now, expires_at),
            )
            conn.commit()
        return {
            "ticket_id": ticket_id,
            "domain": norm,
            "target_url": target_url,
            "status": "pending",
            "created_at": now,
            "expires_at": expires_at,
        }

    def list_pending_tickets(self) -> list[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            conn = self._ensure_open()
            conn.execute("DELETE FROM pending_tickets WHERE expires_at <= ?", (now,))
            conn.commit()
            rows = conn.execute(
                "SELECT * FROM pending_tickets WHERE status = 'pending' ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def resolve_tickets_for_domain(self, url_or_host: str) -> int:
        candidates = parent_domain_candidates(url_or_host)
        if not candidates:
            return 0
        with self._lock:
            conn = self._ensure_open()
            updated = 0
            for candidate in candidates:
                cur = conn.execute(
                    "UPDATE pending_tickets SET status = 'resolved' WHERE domain = ? AND status = 'pending'",
                    (candidate,),
                )
                updated += cur.rowcount
            conn.commit()
            return updated

    # ── Maintenance ──────────────────────────────────────────────────

    def prune_expired(self) -> int:
        now = int(time.time())
        with self._lock:
            conn = self._ensure_open()
            total = 0
            total += conn.execute(
                "DELETE FROM domain_sessions WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            ).rowcount
            total += conn.execute(
                "DELETE FROM named_sessions WHERE ttl_seconds > 0 AND (last_used_at + ttl_seconds) <= ?",
                (now,),
            ).rowcount
            total += conn.execute(
                "DELETE FROM pending_tickets WHERE expires_at <= ?",
                (now,),
            ).rowcount
            conn.commit()
            return total

    def clear_all(self) -> None:
        """Clear all vault records via SQL DELETE (safe while WAL DB is open)."""
        with self._lock:
            conn = self._ensure_open()
            conn.execute("DELETE FROM domain_sessions")
            conn.execute("DELETE FROM named_sessions")
            conn.execute("DELETE FROM pending_tickets")
            conn.commit()

    def export_vault_dict(self) -> dict[str, Any]:
        """Export full domain sessions for authenticated backup/migration between Kodi boxes."""
        with self._lock:
            conn = self._ensure_open()
            rows = conn.execute(
                "SELECT * FROM domain_sessions ORDER BY domain ASC"
            ).fetchall()
            sessions: list[dict[str, Any]] = []
            for row in rows:
                b = self._row_to_bundle(row)
                sessions.append({
                    "domain": b.domain,
                    "cf_clearance": b.cf_clearance,
                    "cookies": [c.to_dict() for c in b.cookies],
                    "user_agent": b.user_agent,
                    "sec_ch_ua": b.sec_ch_ua,
                    "sec_ch_ua_platform": b.sec_ch_ua_platform,
                    "sec_ch_ua_mobile": b.sec_ch_ua_mobile,
                    "accept_language": b.accept_language,
                    "browser_profile": b.browser_profile,
                    "source": b.source,
                    "egress_ip": b.egress_ip,
                    "created_at": b.created_at,
                    "last_verified_at": b.last_verified_at,
                    "expires_at": b.expires_at,
                    "last_status": b.last_status,
                })
        return {
            "schema_version": 2,
            "exported_at": int(time.time()),
            "domains": sessions,
        }

    def import_vault_dict(
        self,
        data: Mapping[str, Any],
        default_ttl_seconds: int = 86400,
    ) -> dict[str, Any]:
        """Restore domain sessions from an exported vault backup dict."""
        if not isinstance(data, Mapping):
            raise ValueError("Vault backup payload must be a JSON object")
        raw_domains = data.get("domains")
        if not isinstance(raw_domains, list):
            raise ValueError("Vault backup payload is missing 'domains' list")

        imported_domains: list[str] = []
        for entry in raw_domains:
            if not isinstance(entry, Mapping):
                continue
            domain = normalize_domain(str(entry.get("domain") or ""))
            if not domain:
                continue
            raw_cookies = entry.get("cookies")
            cookies: list[CookieItem] = []
            if isinstance(raw_cookies, list):
                for c in raw_cookies:
                    if isinstance(c, Mapping) and c.get("name"):
                        ck = CookieItem.from_dict(c)
                        if not ck.domain:
                            ck.domain = domain
                        cookies.append(ck)
            cf_val = str(entry.get("cf_clearance") or "").strip()
            if not cookies and not cf_val:
                continue
            bundle = SessionBundle(
                domain=domain,
                cf_clearance=cf_val,
                cookies=cookies,
                user_agent=str(entry.get("user_agent") or ""),
                sec_ch_ua=str(entry.get("sec_ch_ua") or ""),
                sec_ch_ua_platform=str(entry.get("sec_ch_ua_platform") or ""),
                sec_ch_ua_mobile=str(entry.get("sec_ch_ua_mobile") or ""),
                accept_language=str(entry.get("accept_language") or ""),
                browser_profile=str(entry.get("browser_profile") or "chrome"),
                source=str(entry.get("source") or "vault_import"),
                egress_ip=str(entry.get("egress_ip") or ""),
                created_at=int(entry.get("created_at") or 0),
                last_verified_at=int(entry.get("last_verified_at") or 0),
                expires_at=int(entry.get("expires_at") or 0),
                last_status=int(entry.get("last_status") or 200),
            )
            self.upsert_domain_session(bundle, default_ttl_seconds=default_ttl_seconds)
            self.resolve_tickets_for_domain(domain)
            imported_domains.append(domain)

        return {
            "imported_count": len(imported_domains),
            "domains": imported_domains,
        }
