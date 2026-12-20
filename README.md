# Kanso Gatecrasher Service (`service.kanso.gatecrasher`)

**Cross-OS 100% pure-Python HTTP proxy, guarded `curl_cffi` transport, WAL SQLite Session Vault, pure-Python desktop CDP browser helper, and guided Web UI with local QR code import for Kodi 21 (Omega) & Kodi 22 (Piers) and standalone Python.**

`service.kanso.gatecrasher` runs across **Android ARM (`armeabi-v7a`, `arm64-v8a`), Windows, Linux, and macOS** without bundling native binaries or Selenium/WebDriver.

## Three-Mode Architecture

1. **In-Process Python Library (`xbmc.python.module` — `kanso_gatecrasher`):**
   Import directly from `plugin.video.kanso`, `service.scraper.kanso`, or `service.kanso.megacloud` with zero HTTP overhead (`from kanso_gatecrasher import fetch_request, Client, SessionVault`).
2. **Kodi Local HTTP Webservice (`xbmc.service`):**
   Defaults to `autostart = true` on `127.0.0.1:8191` for out-of-the-box compatibility with existing `/v1` callers (`0.0.0.0` LAN binding is strictly opt-in). Supports live start/stop and in-place router hot-reload on settings change without restarting Kodi.
3. **Standalone Bare-Python CLI (Linux / Windows / macOS / Pi / NAS / Docker / Termux):**
   ```bash
   PYTHONPATH=resources/lib python3 -m kanso_gatecrasher --host 0.0.0.0 --port 8191 --data-dir ./data
   ```
   Android TV Kodi boxes can delegate native TLS impersonation or desktop browser sessions to any LAN host running the exact same codebase (`http://<lan-host>:8191/v1` or `http://192.0.2.10:8191/v1`).

## Tiered Transport & Session Pipeline

- **Transport Priority:**
  1. `curl_cffi` (loaded dynamically inside a guarded `try ... except (ImportError, OSError, RuntimeError)` block — safe under Android ARM `noexec`/`dlopen` restrictions, with dynamic `BrowserType` inspection and `ImpersonateError` family-alias fallback).
  2. `httpx` + `h2` (pure-Python HTTP/2 fallback when present).
  3. Python stdlib `urllib.request` / `http.client` (`ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)`, guaranteed everywhere).
- **4-Tier Request Resolution:**
  - **Tier 0 — Session Vault Replay:** Replays cached `cf_clearance`, sibling cookies, `User-Agent`, and `Sec-CH-UA` from `session_vault.db` (WAL SQLite, `0600` on POSIX), immediately evicting expired entries on interstitial detection.
  - **Tier 1 — Direct HTTP Fetch:** Direct fetch via the best available transport.
  - **Tier 2 — Desktop CDP Helper or Upstream `/v1` Relay:** Pure-Python RFC 6455 WebSocket CDP helper (Windows/Linux/macOS, zero WebDriver) or external upstream `/v1` relay with loop protection (`X-Gatecrasher-Hop: 1`).
  - **Tier 3 — Guided Web UI & Local QR Sync:** Generates a local pure-Python PNG QR code (`special://temp/`) pointing to `GET /ui` so Android TV users can paste **Copy as cURL** (Bash or Windows CMD), fill the manual form, or push cookies in one click via the companion Manifest V3 extension in `extras/browser-extension/`.

## Wire-Compatible `/v1` & Management APIs

- `POST /v1`: `request.get`, `request.post`, `sessions.create`, `sessions.list`, `sessions.destroy`
- `GET /health`: Active runtime capabilities (`curl_cffi_available`, `http2_available`, `local_browser_detected`, `upstream_configured`, `cached_domains_count`, `active_transport`, `version`)
- `GET /ui`, `GET /ui/app.js`, `GET /ui/style.css`: Strict `Content-Security-Policy: default-src 'self'` Web UI
- `GET /api/v1/status`, `GET /api/v1/pair`, `GET /api/v1/domains`
- `POST /api/v1/tokens/import-curl`, `POST /api/v1/tokens/import`, `POST /api/v1/domains/test`, `DELETE /api/v1/domains/<domain>`

## Documentation & License

See [AGENTS.md](AGENTS.md), [docs/README.md](docs/README.md), and [`Kanso-Project/development.kanso`](https://github.com/Kanso-Project/development.kanso). Licensed under the **MIT License** (see [LICENSE.txt](LICENSE.txt)).
