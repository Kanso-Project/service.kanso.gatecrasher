# Kanso Gatecrasher Service (`service.kanso.gatecrasher`)

**100% self-contained pure-Python HTTP/2 proxy, DNS-over-HTTPS (DoH) resolver, WAL SQLite Session Vault, and guided Web UI with local PNG QR code import for Kodi 21 (Omega) & Kodi 22 (Piers) and standalone Python.**

`service.kanso.gatecrasher` runs natively across **Android ARM (`armeabi-v7a`, `arm64-v8a`), Windows, Linux, and macOS** with **zero additional installed software, zero external browsers, zero Docker, and zero native `.so`/`.dll`/`.pyd` binaries**.

## Three-Mode Architecture

1. **In-Process Python Library (`xbmc.python.module` — `kanso_gatecrasher`):**
   Import directly from `plugin.video.kanso`, `service.scraper.kanso`, or `service.kanso.megacloud` with zero HTTP overhead (`from kanso_gatecrasher import fetch_request, Client, SessionVault`).
2. **Kodi Local HTTP Webservice (`xbmc.service`):**
   Defaults to `autostart = true` on `127.0.0.1:8191` for out-of-the-box compatibility with existing `/v1` callers (`0.0.0.0` LAN binding is strictly opt-in). Supports live start/stop and in-place router hot-reload on settings change without restarting Kodi.
3. **Standalone Bare-Python CLI (Linux / Windows / macOS / Pi / NAS / Termux):**
   ```bash
   PYTHONPATH=resources/lib python3 -m kanso_gatecrasher --host 0.0.0.0 --port 8191 --data-dir ./data
   ```
   Optional LAN hosting allows Android TV Kodi boxes to share a Session Vault or delegate requests to any LAN machine running the exact same pure-Python codebase (`http://<lan-host>:8191/v1` or `http://192.0.2.10:8191/v1`).

## Self-Contained Transport & Session Pipeline

- **Native Pure-Python Transports (Zero External Packages):**
  1. **Native Pure-Python HTTP/2 (`H2Transport`):** Uses bundled pure-Python MIT `h2`/`hpack`/`hyperframe` over Kodi's built-in OpenSSL (`ALPN: h2`), Chrome-aligned `SETTINGS` (`65536/0/6291456/262144`) + `WINDOW_UPDATE` (`15663105`), Chrome-aligned TLS cipher suite ordering, and full browser-ordered navigation headers (`chrome`, `chrome_android`, `edge`, `firefox`, `safari`, `safari_ios`). Automatically falls back to HTTP/1.1 when a server negotiates `http/1.1`, uses plain `http://`, or routes through an HTTP proxy.
  2. **Pure-Python HTTP/1.1 (`StdlibTransport`):** Stdlib `urllib.request` / `http.client` with the same Chrome-aligned OpenSSL ciphers, ordered browser navigation headers, dynamic `Accept-Encoding` (including Python 3.14+ stdlib `compression.zstd`), and binary-safe base64 decoding.
  3. **Pure-Python DNS-over-HTTPS (`DoHResolver`):** Optional stdlib `application/dns-json` resolver with bounded TTL cache and TLS SNI preservation to bypass ISP DNS blocks.
- **4-Tier Request Resolution:**
  - **Tier 0 — Session Vault Replay:** Replays cached `cf_clearance`, sibling cookies, `User-Agent`, `Sec-CH-UA`, `Sec-CH-UA-Platform`, `Sec-CH-UA-Mobile`, and `Accept-Language` from `session_vault.db` (WAL SQLite, `0600` on POSIX), immediately evicting expired entries on interstitial detection.
  - **Tier 1 — Direct Pure-Python HTTP/2 (or HTTP/1.1) Fetch:** Direct fetch using browser-ordered headers and Chrome-aligned framing.
  - **Tier 2 — Optional Upstream `/v1` Relay:** Optional forwarding to a user-configured `/v1` server with loopback and hop-header loop protection (`X-Gatecrasher-Hop: 1`).
  - **Tier 3 — Guided Web UI & Local QR Sync:** Generates a local pure-Python PNG QR code (`special://temp/`) pointing to `GET /ui` so Android TV users can paste **Copy as cURL** (Bash or Windows CMD), paste Netscape `cookies.txt` (`#HttpOnly_` supported), fill the manual form, restore a Vault JSON backup, or push cookies in one click via the companion Manifest V3 extension in `extras/browser-extension/`.

## Wire-Compatible `/v1` & Management APIs

- `POST /v1`: `request.get`, `request.post`, `sessions.create`, `sessions.list`, `sessions.destroy` (with smart seconds/milliseconds `maxTimeout` normalization, `waitInSeconds`, and `contentType`)
- `GET /health`: Active runtime capabilities (`http2_available`, `doh_configured`, `upstream_configured`, `cached_domains_count`, `active_transport`, `request_timeout_s`, `version`)
- `GET /ui`, `GET /ui/app.js`, `GET /ui/style.css`: Strict `Content-Security-Policy: default-src 'self'` Web UI (cURL import, manual form, Netscape `cookies.txt`, dedicated Vault Backup section, live Service Settings panel, and Domain Diagnostics)
- `GET /api/v1/status`, `GET /api/v1/pair`, `GET /api/v1/domains`, `GET /api/v1/settings`
- Authenticated routes: `POST /api/v1/tokens/import-curl`, `POST /api/v1/tokens/import`, `POST /api/v1/tokens/import-netscape`, `GET /api/v1/vault/export`, `POST /api/v1/vault/import`, `POST /api/v1/settings`, `POST /api/v1/domains/test`, `DELETE /api/v1/domains/<domain>`

## Package Structure

```text
service.kanso.gatecrasher/
├── addon.xml                              # Kodi 21/22 manifest (v2.1.6, MIT, xbmc.service + script + module)
├── service.py                             # Thin Kodi xbmc.service wrapper -> kanso_gatecrasher.kodi_service
├── default.py                             # Thin Kodi xbmc.python.script wrapper -> kanso_gatecrasher.kodi_ui
├── resources/
│   ├── settings.xml                       # Kodi <settings version="1"> (autostart, bind, HTTP/2, DoH, upstream, TTL)
│   ├── language/resource.language.en_gb/
│   │   └── strings.po                     # Localized #30000-#30073 labels & help strings
│   └── lib/kanso_gatecrasher/
│       ├── _vendor/                       # Bundled pure-Python MIT h2, hpack, hyperframe (0 native binaries)
│       ├── transports/                    # H2Transport, StdlibTransport, UpstreamTransport, binary/base64 helpers
│       ├── header_profiles.py             # Browser-ordered navigation headers, OpenSSL cipher tuning, gzip/deflate/zstd
│       ├── doh.py                         # Pure-Python stdlib DNS-over-HTTPS JSON resolver + SNI-preserving handler
│       ├── models.py / interstitial.py    # Dataclasses, multi-part TLD domain normalization, smart maxTimeout, markers
│       ├── vault.py / sessions.py         # WAL SQLite SessionVault (0600, idempotent migrations, backup/restore)
│       ├── curl_parser.py                 # Bash/CMD Copy as cURL (with Client Hints) & Netscape cookies.txt parser
│       ├── protocol.py / router.py        # /v1 & /health dispatcher, 4-tier resolver, Client & fetch_request()
│       ├── webui.py / server.py / qr_local.py  # Hardened /ui & /api/v1/* server + local pure-Python PNG QR encoder
│       ├── kodi_service.py / kodi_ui.py   # Kodi hot-reload daemon, 0600 runtime_state.json handoff & QR WindowDialog
│       └── __main__.py                    # Standalone CLI entrypoint (python3 -m kanso_gatecrasher)
├── extras/browser-extension/              # Optional Manifest V3 Chrome/Edge/Firefox (desktop + Android) sync helper
└── tests/                                 # Offline pytest suite (zero non-loopback network calls)
```

## Documentation & License

See [AGENTS.md](AGENTS.md), [docs/README.md](docs/README.md), and [`Kanso-Project/development.kanso`](https://github.com/Kanso-Project/development.kanso). Licensed under the **MIT License** (see [LICENSE.txt](LICENSE.txt)).
