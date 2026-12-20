# `service.kanso.gatecrasher` Documentation

- **Add-on ID:** `service.kanso.gatecrasher` (`v2.1.1`, MIT license, 100% pure Python, zero external software)
- **Extensions:** `xbmc.service` (`service.py`), `xbmc.python.script` (`default.py`), `xbmc.python.module` (`resources/lib/kanso_gatecrasher/`)
- **Primary Target:** Android ARM (`armeabi-v7a`, `arm64-v8a`) with zero external browsers or native binaries + full Windows, Linux, and macOS support

## Architecture Summary

| Module | Responsibility |
|---|---|
| `kanso_gatecrasher/models.py` | Dataclasses, `validate_http_url()`, multi-part-TLD-safe `normalize_domain()`, smart s/ms `clamp_timeout_seconds()`, `normalize_proxy()`, `redact_secret()`. |
| `kanso_gatecrasher/header_profiles.py` | Browser-ordered navigation header templates (`chrome`, `chrome_android`, `edge`, `firefox`, `safari`, `safari_ios`), Chrome-aligned OpenSSL cipher tuning, gzip/deflate/zstd decompression. |
| `kanso_gatecrasher/doh.py` | Pure-Python stdlib DNS-over-HTTPS (`application/dns-json`) resolver with bounded TTL cache and TLS SNI preservation. |
| `kanso_gatecrasher/interstitial.py` | Response-based session expiration & interstitial verification classifier (`cf-mitigated`, Cloudflare/Turnstile/DDoS-Guard markers). |
| `kanso_gatecrasher/vault.py` | WAL-mode SQLite `SessionVault` (`0600` on POSIX, idempotent schema migrations, JSON export/import) & `0600` `runtime_state.json`. |
| `kanso_gatecrasher/sessions.py` | Named `sessions.*` persistence with TTL eviction and C-37 bounds. |
| `kanso_gatecrasher/curl_parser.py` | Bash & Windows CMD "Copy as cURL" parser (capturing full Client Hints) + Netscape `cookies.txt` (`#HttpOnly_`) parser. |
| `kanso_gatecrasher/protocol.py` | Backwards-compatible `POST /v1` (with `waitInSeconds`, `contentType`) and `GET /health` JSON dispatcher. |
| `kanso_gatecrasher/transports/` | Native pure-Python `H2Transport` (bundled MIT `_vendor/{h2,hpack,hyperframe}`), `StdlibTransport` (HTTP/1.1 fallback), and loop-guarded `UpstreamTransport`. |
| `kanso_gatecrasher/router.py` | 4-tier resolution pipeline (Vault Replay → Direct Pure-Python HTTP/2 → Optional Upstream Relay → Tier 3 Web UI Ticket/QR) + `Client` / `fetch_request()`. |
| `kanso_gatecrasher/qr_local.py` | Pure-Python ISO/IEC 18004 Byte-mode QR PNG encoder (Versions 1–10) with hashed filenames, stale pruning, and non-transmitting UDP LAN IP probe. |
| `kanso_gatecrasher/webui.py` & `server.py` | Strict `default-src 'self'` Web UI (`/ui`, `/ui/app.js`, `/ui/style.css`), `hmac.compare_digest()` PIN/token auth, per-IP rate limiting, `Host`/`Origin` CSRF guard, MV3 extension CORS preflight, Netscape & Vault backup endpoints. |
| `kanso_gatecrasher/kodi_service.py` & `kodi_ui.py` | Kodi `xbmc.service` daemon & Program menu/QR dialog behind thin `<= 15`-line root `service.py` / `default.py` entrypoints. |

See [README.md](../README.md) and [AGENTS.md](../AGENTS.md).
