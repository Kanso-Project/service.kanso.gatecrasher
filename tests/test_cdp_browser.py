# -*- coding: utf-8 -*-
"""Tests for pure-Python CDP WebSocket framing, DevToolsActivePort, headless guard & cleanup."""
from __future__ import annotations

import base64
import hashlib
import json
import socket
import struct
import threading
import pytest

from kanso_gatecrasher import cdp_browser
from kanso_gatecrasher.transports.base import TransportError

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_server_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        return bytes([b0, n]) + payload
    if n < 65536:
        return bytes([b0, 126]) + struct.pack("!H", n) + payload
    return bytes([b0, 127]) + struct.pack("!Q", n) + payload


def _read_masked_client_frame(conn: socket.socket) -> tuple[int, bytes]:
    def _exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError()
            buf.extend(chunk)
        return bytes(buf)

    hdr = _exact(2)
    opcode = hdr[0] & 0x0F
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _exact(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _exact(8))[0]
    mask = _exact(4)
    data = _exact(length)
    unmasked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, unmasked


def test_simple_websocket_omits_origin_handles_ping_fragmentation_and_16bit_length():
    received_handshake: list[str] = []
    received_pongs: list[bytes] = []

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    port = srv_sock.getsockname()[1]

    large_msg = "X" * 300  # forces 16-bit extended payload length (126)

    def _serve():
        conn, _ = srv_sock.accept()
        with conn:
            raw_hdr = conn.recv(4096).decode("latin-1")
            received_handshake.append(raw_hdr)
            key = ""
            for line in raw_hdr.split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
            conn.sendall(
                f"HTTP/1.1 101 Switching Protocols\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode("latin-1")
            )
            # Receive client hello
            op, msg = _read_masked_client_frame(conn)
            assert op == 0x1 and msg == b'{"id":1}'
            # Send server PING, expect masked PONG
            conn.sendall(_ws_server_frame(0x9, b"hb"))
            pong_op, pong_payload = _read_masked_client_frame(conn)
            assert pong_op == 0xA
            received_pongs.append(pong_payload)
            # Send fragmented response (FIN=0 then FIN=1 continuation with 16-bit length)
            conn.sendall(_ws_server_frame(0x1, b"part1:", fin=False))
            conn.sendall(_ws_server_frame(0x0, large_msg.encode(), fin=True))

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        with cdp_browser.SimpleWebSocket(f"ws://127.0.0.1:{port}/devtools/page/1", timeout_s=5.0) as ws:
            ws.send_text('{"id":1}')
            reply = ws.recv_text()
            assert reply == "part1:" + large_msg
    finally:
        t.join(timeout=3.0)
        srv_sock.close()

    assert received_handshake
    assert "origin:" not in received_handshake[0].lower()
    assert received_pongs == [b"hb"]


def test_simple_websocket_enforces_message_size_cap():
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    port = srv_sock.getsockname()[1]

    def _serve():
        conn, _ = srv_sock.accept()
        with conn:
            raw_hdr = conn.recv(4096).decode("latin-1")
            key = [ln.split(":", 1)[1].strip() for ln in raw_hdr.split("\r\n") if ln.lower().startswith("sec-websocket-key:")][0]
            accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
            conn.sendall(
                f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
            )
            conn.sendall(_ws_server_frame(0x1, b"Z" * 512, fin=True))

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        with cdp_browser.SimpleWebSocket(f"ws://127.0.0.1:{port}/devtools/page/1", timeout_s=5.0, max_message_bytes=128) as ws:
            with pytest.raises(TransportError, match="exceeded cap"):
                ws.recv_text()
    finally:
        t.join(timeout=3.0)
        srv_sock.close()


def test_poll_devtools_active_port_and_linux_headless_guard(tmp_path, monkeypatch):
    (tmp_path / "DevToolsActivePort").write_text("45678\n/devtools/browser/abc\n", encoding="utf-8")
    port, path = cdp_browser._poll_devtools_active_port(tmp_path, timeout_s=1.0)
    assert port == 45678
    assert path == "/devtools/browser/abc"

    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr(cdp_browser, "is_android", lambda: False)
    if cdp_browser.os.name != "nt" and cdp_browser.sys.platform != "darwin":
        assert cdp_browser.has_desktop_display() is False


def test_cdp_capture_session_filters_cookies_and_cleans_up_process(monkeypatch):
    terminated = []

    class _FakeProc:
        def terminate(self):
            terminated.append("terminate")

        def wait(self, timeout=None):
            return 0

        def kill(self):
            terminated.append("kill")

    class _FakeWS:
        def __init__(self, ws_url, timeout_s=10.0):
            self.ws_url = ws_url
            self.timeout_s = timeout_s
            self._queue: list[str] = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def send_text(self, text: str):
            req = json.loads(text)
            mid = req["id"]
            method = req["method"]
            if method == "Runtime.evaluate":
                snap = json.dumps({
                    "ready": "complete",
                    "url": "https://target.example/watch",
                    "ua": "Mozilla/5.0 Chrome/131.0.0.0",
                    "html": "<html><body>Loaded</body></html>",
                })
                self._queue.append(json.dumps({"id": mid, "result": {"result": {"value": snap}}}))
            elif method == "Network.getAllCookies":
                self._queue.append(json.dumps({
                    "id": mid,
                    "result": {
                        "cookies": [
                            {"name": "cf_clearance", "value": "cdp_tok_123", "domain": ".target.example", "httpOnly": True, "secure": True},
                            {"name": "unrelated", "value": "leak", "domain": ".other-site.example"},
                        ]
                    },
                }))
            else:
                self._queue.append(json.dumps({"id": mid, "result": {}}))

        def recv_text(self) -> str:
            return self._queue.pop(0)

    monkeypatch.setattr(cdp_browser, "find_browser", lambda custom_path="": "/usr/bin/chromium")
    monkeypatch.setattr(cdp_browser.subprocess, "Popen", lambda cmd, **kw: _FakeProc())
    monkeypatch.setattr(cdp_browser, "_poll_devtools_active_port", lambda d, timeout_s=10.0, abort_event=None: (9222, "/devtools/browser"))
    monkeypatch.setattr(cdp_browser, "_resolve_page_ws_url", lambda port, timeout_s=5.0: "ws://127.0.0.1:9222/devtools/page/42")
    monkeypatch.setattr(cdp_browser, "SimpleWebSocket", _FakeWS)

    helper = cdp_browser.CDPBrowserHelper()
    res = helper.capture_session("https://target.example/watch", timeout_s=5.0, interactive=False)
    assert res.status == 200
    assert "Loaded" in res.body
    # Only target.example cookies kept; unrelated domain excluded
    names = [c.name for c in res.cookies]
    assert names == ["cf_clearance"]
    assert terminated == ["terminate"]
