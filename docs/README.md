# `service.kanso.gatecrasher` Documentation

- **Add-on ID:** `service.kanso.gatecrasher` (`v2.0.0`, MIT license, 100% pure Python)
- **Extensions:** `xbmc.service` (`service.py`), `xbmc.python.script` (`default.py`), `xbmc.python.module` (`resources/lib/kanso_gatecrasher/`)
- **Primary Target:** Android ARM (`armeabi-v7a`, `arm64-v8a`) + full Windows, Linux, and macOS support

## Architecture Summary

| Module | Responsibility |
|---|---|
| `kanso_gatecrasher/models.py` | Dataclasses, `validate_http_url()`, multi-part-TLD-safe `normalize_domain()`, `normalize_proxy()`, `redact_secret()`. |
| `kanso_gatecrasher/interstitial.py` | Response-based session expiration & interstitial verification classifier (`cf-mitigated`, `403`/`503`/`429` markers). |
| `kanso_gatecrasher/vault.py` | WAL-mode SQLite `SessionVault` (`0600` on POSIX, `busy_timeout=5000`, `synchronous=NORMAL`) & `0600` `runtime_state.json`. |
| `kanso_gatecrasher/sessions.py` | Named `sessions.*` persistence with TTL eviction and C-37 bounds. |
| `kanso_gatecrasher/curl_parser.py` | Bash & Windows CMD "Copy as cURL" parser merging `-b`/`--cookie` and `-H 'cookie: ...'` with `split("=", 1)`. |
| `kanso_gatecrasher/protocol.py` | Backwards-compatible `POST /v1` and `GET /health` JSON dispatcher. |
| `kanso_gatecrasher/transports/` | Guarded `curl_cffi` (dynamic `BrowserType` + `ImpersonateError` fallback), `httpx`/`h2`, stdlib `urllib`, and loop-guarded upstream `/v1` relay. |
| `kanso_gatecrasher/router.py` | 4-tier resolution pipeline (Vault Replay → Direct HTTP → CDP / Upstream → Tier 3 Web UI Ticket/QR) + `Client` / `fetch_request()`. |
| `kanso_gatecrasher/cdp_browser.py` | Pure-Python OS Chromium discovery, `DevToolsActivePort` + `/json/list` page-level WS, RFC 6455 WS client, Linux headless guard, guaranteed teardown. |
| `kanso_gatecrasher/qr_local.py` | Pure-Python ISO/IEC 18004 Byte-mode QR PNG encoder (Versions 1–10) with hashed filenames, stale pruning, and non-transmitting UDP LAN IP probe. |
| `kanso_gatecrasher/webui.py` & `server.py` | Strict `default-src 'self'` Web UI (`/ui`, `/ui/app.js`, `/ui/style.css`), `hmac.compare_digest()` PIN/token auth, per-IP rate limiting, `Host`/`Origin` CSRF guard, MV3 extension CORS preflight. |

See [README.md](../README.md) and [AGENTS.md](../AGENTS.md).
