# -*- coding: utf-8 -*-
"""Pure-Python Chrome DevTools Protocol (CDP) browser helper (zero WebDriver/Selenium)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable
import urllib.request
from urllib.parse import urlsplit

from .interstitial import STATE_OK, classify_response
from .models import (
    CookieItem,
    DEFAULT_USER_AGENT,
    MAX_RESPONSE_BYTES,
    MAX_WS_MESSAGE_BYTES,
    cookie_matches_host,
    normalize_domain,
    validate_http_url,
)
from .transports.base import TransportError, TransportResult

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def is_android() -> bool:
    """Detect Android runtime where desktop Chromium subprocesses are unavailable."""
    if sys.platform == "android":
        return True
    if os.environ.get("ANDROID_ROOT") or os.environ.get("ANDROID_DATA"):
        return True
    if "android" in platform.platform().lower():
        return True
    return False


def has_desktop_display() -> bool:
    """Detect whether a desktop GUI display is available for headed Interactive mode."""
    if is_android():
        return False
    if os.name == "nt" or sys.platform == "darwin":
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def find_browser(custom_path: str = "") -> str | None:
    """Discover a locally installed Chromium-based browser across Windows, macOS, and Linux."""
    if custom_path:
        p = Path(custom_path).expanduser()
        if p.is_file() and os.access(str(p), os.X_OK):
            return str(p)
        return None

    if is_android():
        return None

    system = platform.system().lower()

    if system == "windows":
        candidates: list[Path] = []
        for env_var in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(env_var)
            if not base:
                continue
            b = Path(base)
            candidates.extend([
                b / "Google" / "Chrome" / "Application" / "chrome.exe",
                b / "Chromium" / "Application" / "chrome.exe",
                b / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe",
                b / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            ])
        for cand in candidates:
            if cand.is_file():
                return str(cand)
        # Registry lookup fallback on Windows
        try:
            import winreg  # type: ignore[import-not-found]
            for subkey in (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\brave.exe",
            ):
                for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                    try:
                        with winreg.OpenKey(root, subkey) as key:
                            val, _ = winreg.QueryValueEx(key, "")
                            if val and Path(val).is_file():
                                return str(val)
                    except OSError:
                        continue
        except ImportError:
            pass
        return None

    if system == "darwin":
        mac_candidates = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
        for cand in mac_candidates:
            if Path(cand).is_file() and os.access(cand, os.X_OK):
                return cand
        return None

    # Linux / BSD PATH and Flatpak exports
    for cmd in (
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "brave-browser",
        "microsoft-edge",
    ):
        found = shutil.which(cmd)
        if found:
            return found

    flatpak_candidates = [
        "/var/lib/flatpak/exports/bin/com.google.Chrome",
        "/var/lib/flatpak/exports/bin/org.chromium.Chromium",
        "/var/lib/flatpak/exports/bin/com.brave.Browser",
        "/var/lib/flatpak/exports/bin/com.microsoft.Edge",
    ]
    for cand in flatpak_candidates:
        if Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    return None


class SimpleWebSocket:
    """Minimal pure-Python RFC 6455 WebSocket client for local CDP communication."""

    def __init__(self, ws_url: str, timeout_s: float = 10.0, max_message_bytes: int = MAX_WS_MESSAGE_BYTES) -> None:
        self.ws_url = ws_url
        self.timeout_s = float(timeout_s)
        self.max_message_bytes = int(max_message_bytes)
        self._sock: socket.socket | None = None
        self._buf = bytearray()

    def connect(self) -> None:
        parsed = urlsplit(self.ws_url)
        if parsed.scheme.lower() != "ws":
            raise TransportError(f"Unsupported CDP WebSocket scheme: {parsed.scheme}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")

        sock = socket.create_connection((host, port), timeout=self.timeout_s)
        sock.settimeout(self.timeout_s)
        self._sock = sock

        # Deliberately omit Origin header so Chromium accepts local CDP without --remote-allow-origins=*
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        ).encode("ascii")
        sock.sendall(req)

        header_data = bytearray()
        while b"\r\n\r\n" not in header_data:
            chunk = sock.recv(4096)
            if not chunk:
                self.close()
                raise TransportError("CDP WebSocket closed during handshake")
            header_data.extend(chunk)
            if len(header_data) > 65536:
                self.close()
                raise TransportError("CDP WebSocket handshake header too large")

        sep_idx = header_data.index(b"\r\n\r\n")
        raw_hdr = bytes(header_data[:sep_idx]).decode("latin-1", errors="replace")
        leftover = bytes(header_data[sep_idx + 4 :])
        if leftover:
            self._buf.extend(leftover)

        lines = raw_hdr.split("\r\n")
        if not lines or "101" not in lines[0]:
            self.close()
            raise TransportError(f"CDP WebSocket handshake rejected: {lines[0] if lines else 'empty'}")

        hdr_map: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdr_map[k.strip().lower()] = v.strip()

        if hdr_map.get("sec-websocket-accept") != expected_accept:
            self.close()
            raise TransportError("CDP WebSocket invalid Sec-WebSocket-Accept digest")

    def _recv_exact(self, n: int) -> bytes:
        assert self._sock is not None
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise TransportError("CDP WebSocket closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        assert self._sock is not None
        header = bytearray()
        header.append(0x80 | (opcode & 0x0F))
        length = len(payload)
        mask_bit = 0x80
        if length < 126:
            header.append(mask_bit | length)
        elif length < 65536:
            header.append(mask_bit | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(mask_bit | 127)
            header.extend(struct.pack("!Q", length))

        mask_key = os.urandom(4)
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self) -> str:
        fragments: list[bytes] = []
        total_len = 0
        while True:
            hdr = self._recv_exact(2)
            fin = bool(hdr[0] & 0x80)
            opcode = hdr[0] & 0x0F
            masked = bool(hdr[1] & 0x80)
            length = hdr[1] & 0x7F

            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]

            if length > self.max_message_bytes or (total_len + length) > self.max_message_bytes:
                self.close()
                raise TransportError(f"CDP WebSocket message exceeded cap ({self.max_message_bytes} bytes)")

            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length) if length > 0 else b""
            if masked and payload:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))

            if opcode == 0x9:  # PING -> PONG
                self._send_frame(0xA, payload[:125])
                continue
            if opcode == 0xA:  # PONG
                continue
            if opcode == 0x8:  # CLOSE
                self.close()
                raise TransportError("CDP WebSocket closed by peer")

            if opcode in (0x0, 0x1, 0x2):
                fragments.append(payload)
                total_len += len(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8", errors="replace")

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self) -> "SimpleWebSocket":
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def _poll_devtools_active_port(
    user_data_dir: Path,
    timeout_s: float = 10.0,
    abort_event: threading.Event | None = None,
) -> tuple[int, str]:
    """Poll <user-data-dir>/DevToolsActivePort for the dynamic debugging port."""
    port_file = user_data_dir / "DevToolsActivePort"
    deadline = time.monotonic() + max(1.0, float(timeout_s))
    while time.monotonic() < deadline:
        if abort_event is not None and abort_event.is_set():
            raise TransportError("CDP launch aborted")
        if port_file.is_file():
            try:
                lines = [ln.strip() for ln in port_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
                if lines and lines[0].isdigit():
                    ws_path = lines[1] if len(lines) > 1 else "/devtools/browser"
                    return int(lines[0]), ws_path
            except OSError:
                pass
        time.sleep(0.1)
    raise TransportError("Timed out waiting for Chromium DevToolsActivePort")


def _resolve_page_ws_url(port: int, timeout_s: float = 5.0) -> str:
    """Resolve a page-level CDP WebSocket target via /json/list (or /json/new)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    list_url = f"http://127.0.0.1:{port}/json/list"
    deadline = time.monotonic() + max(1.0, float(timeout_s))

    while time.monotonic() < deadline:
        try:
            with opener.open(list_url, timeout=2.0) as resp:
                targets = json.loads(resp.read(262144).decode("utf-8", errors="replace"))
            if isinstance(targets, list):
                for item in targets:
                    if (
                        isinstance(item, dict)
                        and item.get("type") == "page"
                        and item.get("webSocketDebuggerUrl")
                    ):
                        return str(item["webSocketDebuggerUrl"])
        except Exception:
            pass
        time.sleep(0.1)

    # Fallback: create a new blank page target
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/json/new?about:blank", method="PUT")
        with opener.open(req, timeout=2.0) as resp:
            created = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
            if isinstance(created, dict) and created.get("webSocketDebuggerUrl"):
                return str(created["webSocketDebuggerUrl"])
    except Exception:
        pass
    raise TransportError("Could not resolve page-level CDP WebSocket target")


class CDPBrowserHelper:
    """Launches a local Chromium browser via pure-Python CDP to capture verified sessions."""

    def __init__(self, log_fn: Callable[[str, str], None] | None = None) -> None:
        self._log = log_fn or (lambda msg, level="info": None)

    def find_browser(self, custom_path: str = "") -> str | None:
        return find_browser(custom_path=custom_path)

    def _cdp_call(self, ws: SimpleWebSocket, msg_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = {"id": msg_id, "method": method}
        if params:
            payload["params"] = params
        ws.send_text(json.dumps(payload))
        deadline = time.monotonic() + ws.timeout_s
        while time.monotonic() < deadline:
            raw = ws.recv_text()
            data = json.loads(raw)
            if isinstance(data, dict) and data.get("id") == msg_id:
                if "error" in data:
                    raise TransportError(f"CDP {method} error: {data['error']}")
                return data.get("result") or {}
        raise TransportError(f"Timed out waiting for CDP response to {method}")

    def capture_session(
        self,
        url: str,
        timeout_s: float = 30.0,
        interactive: bool = False,
        custom_path: str = "",
        abort_event: threading.Event | None = None,
    ) -> TransportResult:
        clean_url = validate_http_url(url)
        target_host = normalize_domain(clean_url)
        browser_bin = find_browser(custom_path=custom_path)
        if not browser_bin:
            raise TransportError("No local Chromium-based browser detected")

        # Guard against launching headed Interactive mode on headless Linux
        use_interactive = bool(interactive and has_desktop_display())
        if interactive and not use_interactive:
            self._log("No desktop DISPLAY/WAYLAND_DISPLAY detected; using background CDP mode.", "info")

        user_data_dir = Path(tempfile.mkdtemp(prefix="gatecrasher_cdp_"))
        cmd = [
            browser_bin,
            "--remote-debugging-port=0",
            f"--user-data-dir={user_data_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-default-apps",
            "--disable-sync",
            "--disable-background-networking",
        ]
        if not use_interactive:
            cmd.append("--headless=new")
        cmd.append("about:blank")

        popen_kwargs: dict[str, Any] = {
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if os.name == "nt" and not use_interactive:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)
            port, _ = _poll_devtools_active_port(
                user_data_dir,
                timeout_s=min(10.0, float(timeout_s)),
                abort_event=abort_event,
            )
            page_ws_url = _resolve_page_ws_url(port, timeout_s=min(8.0, float(timeout_s)))

            with SimpleWebSocket(page_ws_url, timeout_s=max(5.0, float(timeout_s))) as ws:
                next_id = 1
                self._cdp_call(ws, next_id, "Page.enable")
                next_id += 1
                self._cdp_call(ws, next_id, "Network.enable")
                next_id += 1
                self._cdp_call(ws, next_id, "Page.navigate", {"url": clean_url})
                next_id += 1

                deadline = time.monotonic() + max(5.0, float(timeout_s))
                html = ""
                ua = DEFAULT_USER_AGENT
                sec_ch_ua = ""
                final_url = clean_url
                filtered_cookies: list[CookieItem] = []

                while time.monotonic() < deadline:
                    if abort_event is not None and abort_event.is_set():
                        raise TransportError("CDP session capture aborted")

                    eval_res = self._cdp_call(
                        ws,
                        next_id,
                        "Runtime.evaluate",
                        {
                            "expression": (
                                "JSON.stringify({"
                                "ready: document.readyState,"
                                "url: location.href,"
                                "ua: navigator.userAgent,"
                                "html: document.documentElement ? document.documentElement.outerHTML : ''"
                                "})"
                            ),
                            "returnByValue": True,
                        },
                    )
                    next_id += 1
                    val_str = ((eval_res.get("result") or {}).get("value")) or ""
                    if val_str:
                        try:
                            snap = json.loads(val_str)
                        except Exception:
                            snap = {}
                        html = str(snap.get("html") or "")[:MAX_RESPONSE_BYTES]
                        ua = str(snap.get("ua") or DEFAULT_USER_AGENT)
                        final_url = str(snap.get("url") or clean_url)
                        ready = str(snap.get("ready") or "")
                    else:
                        ready = ""

                    cookies_res = self._cdp_call(ws, next_id, "Network.getAllCookies")
                    next_id += 1
                    raw_cookies = cookies_res.get("cookies") if isinstance(cookies_res, dict) else []
                    filtered_cookies = []
                    for item in raw_cookies or []:
                        if not isinstance(item, dict) or not item.get("name"):
                            continue
                        dom = str(item.get("domain") or "")
                        if not cookie_matches_host(dom, target_host):
                            continue
                        filtered_cookies.append(
                            CookieItem(
                                name=str(item["name"]),
                                value=str(item.get("value") or ""),
                                domain=dom or target_host,
                                path=str(item.get("path") or "/"),
                                expires=int(float(item.get("expires") or 0)) if float(item.get("expires") or 0) > 0 else 0,
                                httpOnly=bool(item.get("httpOnly", False)),
                                secure=bool(item.get("secure", False)),
                                sameSite=str(item.get("sameSite") or ""),
                            )
                        )

                    has_clearance = any(c.name == "cf_clearance" and c.value for c in filtered_cookies)
                    page_state = classify_response(200, {}, html)
                    if ready == "complete" and html and page_state == STATE_OK:
                        if has_clearance or not use_interactive:
                            break
                    time.sleep(0.5)

                headers = {}
                if sec_ch_ua:
                    headers["X-Captured-Sec-CH-UA"] = sec_ch_ua
                return TransportResult(
                    url=final_url,
                    status=200,
                    headers=headers,
                    body=html,
                    cookies=filtered_cookies,
                    user_agent=ua,
                    transport_name="cdp",
                )
        finally:
            if proc is not None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
            shutil.rmtree(user_data_dir, ignore_errors=True)
