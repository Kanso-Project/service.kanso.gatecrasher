# -*- coding: utf-8 -*-
"""Standalone CLI entrypoint for running kanso_gatecrasher outside Kodi.

Example:
    PYTHONPATH=resources/lib python3 -m kanso_gatecrasher --host 0.0.0.0 --port 8191 --data-dir ./data
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import signal
import sys

from .models import DEFAULT_REQUEST_TIMEOUT_S, VERSION, clamp_timeout_seconds
from .router import RouterConfig
from .server import create_server
from .vault import clear_runtime_state, write_runtime_state


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kanso_gatecrasher",
        description="Run Kanso Gatecrasher Service standalone (100% pure Python, no external software required).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1; use 0.0.0.0 for LAN)")
    parser.add_argument("--port", type=int, default=8191, help="TCP port (default: 8191)")
    parser.add_argument("--data-dir", default="./data", help="Directory for session_vault.db and runtime_state.json")
    parser.add_argument("--pin", default="", help="Optional LAN PIN protecting mutating Web UI routes")
    parser.add_argument("--max-concurrent", type=int, default=4, help="Max concurrent /v1 requests (default: 4)")
    parser.add_argument("--upstream-url", default="", help="Optional upstream /v1 relay URL")
    parser.add_argument(
        "--request-timeout",
        type=int,
        default=int(DEFAULT_REQUEST_TIMEOUT_S),
        help="Default request timeout in seconds (15-60, default: 30)",
    )
    parser.add_argument(
        "--upstream-timeout",
        type=int,
        default=int(DEFAULT_REQUEST_TIMEOUT_S),
        help="Upstream /v1 relay timeout in seconds (15-60, default: 30)",
    )
    parser.add_argument("--doh-url", default="", help="Optional DNS-over-HTTPS JSON endpoint (https://...)")
    parser.add_argument("--no-http2", action="store_true", help="Disable native pure-Python HTTP/2 transport")
    parser.add_argument("--version", action="version", version=f"kanso_gatecrasher {VERSION}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    data_dir = Path(args.data_dir).expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True)

    def _log(msg: str, level: str = "info") -> None:
        sys.stderr.write(f"[kanso_gatecrasher:{level}] {msg}\n")
        sys.stderr.flush()

    cfg = RouterConfig(
        enable_http2=not args.no_http2,
        doh_url=args.doh_url,
        request_timeout_s=clamp_timeout_seconds(args.request_timeout),
        upstream_enable=bool(args.upstream_url),
        upstream_url=args.upstream_url,
        upstream_timeout_s=clamp_timeout_seconds(args.upstream_timeout),
        local_port=args.port,
    )
    server = create_server(
        host=args.host,
        port=args.port,
        data_dir=data_dir,
        lan_pin=args.pin,
        max_concurrent=args.max_concurrent,
        router_config=cfg,
        log_fn=_log,
    )

    write_runtime_state(
        data_dir,
        {
            "bind_host": args.host,
            "port": server.server_address[1],
            "pairing_token": server.pairing_token,
            "pid": os.getpid(),
            "running": True,
        },
    )

    def _handle_signal(signum: int, _frame: object) -> None:
        _log(f"Received signal {signum}, shutting down...", "info")
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, _handle_signal)
    caps = server.router.get_capabilities()
    _log(
        f"Listening on http://{args.host}:{server.server_address[1]} "
        f"(transport={caps['active_transport']}, http2={caps['http2_available']}, doh={caps['doh_configured']})",
        "info",
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        clear_runtime_state(data_dir)
        server.close_all()
        _log("Server stopped.", "info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
