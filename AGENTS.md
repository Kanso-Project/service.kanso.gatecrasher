# `service.kanso.gatecrasher` Agent Rules (`AGENTS.md`)

> **Master Rules:** Follow `development.kanso/AGENTS.md` ([GitHub](https://github.com/Kanso-Project/development.kanso/blob/main/AGENTS.md)). Place optional machine-local notes in gitignored `AGENTS.local.md`.

## 1. Standalone Verification & Test Commands

```bash
ruff check --select E9,F63,F7,F82,F811,F405,F541 .
python3 -m compileall -q service.py default.py resources/lib/kanso_gatecrasher
python3 -W default -W error::ResourceWarning:kanso_gatecrasher -m pytest tests
PYTHONPATH=resources/lib python3 -m kanso_gatecrasher --help
```

## 2. Purpose & Extension Points (`addon.xml`)

- **Add-on ID:** `service.kanso.gatecrasher` (*Kanso Gatecrasher Service*, **MIT** license).
- **Extensions (ordered per Kodi `CAddonInfo::MainType()`):**
  1. `xbmc.service` (`service.py`): Live hot-reloading `ThreadingHTTPServer` (`autostart = true` on `127.0.0.1:8191` default; `0.0.0.0` LAN opt-in).
  2. `xbmc.python.script` (`default.py`, `<provides>executable</provides>`): Program menu (Status, Local PNG QR Code dialog, Test Domain, Clear Vault).
  3. `xbmc.python.module` (`resources/lib/`): Pure-Python `kanso_gatecrasher` library (`Client`, `fetch_request`, `SessionVault`, `create_server`).

## 3. Dependency (`C-27`) & Transport Contracts

- **`<requires>`:** Strictly `xbmc.python` (`3.0.1`).
- **Don't** add `<import addon="plugin.video.kanso"/>`, ship compiled `.so`/`.pyd`/`.dll` binaries in `resources/lib/`, or fail boot when `curl_cffi` raises `ImportError`/`OSError`/`RuntimeError` on Android ARM (`noexec`/`dlopen`).
- **Do** keep `resources/lib/kanso_gatecrasher/` 100% pure Python with guarded dynamic imports for `curl_cffi` and `httpx`/`h2`, streaming C-37 body caps, deterministic session closure, and zero-dependency stdlib fallback.

## 4. Security, Secret Hygiene & Cross-Invoker State

- **Don't** log raw `cf_clearance`, `Cookie:` headers, proxy passwords, LAN PINs, or pairing tokens; **don't** write `pairing_token` to `Window(10000)` or expose/mint tokens on `GET /api/v1/pair`; **don't** unlink an open WAL `session_vault.db` file.
- **Do** persist `pairing_token` exclusively in `0600` `runtime_state.json` (cleared on shutdown), mirror only non-secret `bind_host`/`port`/`running` to `Window(10000)`, validate `Host`/`Origin` on `POST /v1` and `/api/v1/*`, use `hmac.compare_digest()` with per-IP failure rate limiting, serve `/ui/app.js` and `/ui/style.css` separately under `Content-Security-Policy: default-src 'self'`, and clear the vault via SQL `DELETE`.

## 5. CDP, QR & File Hygiene Invariants

- **Don't** block on Chromium `stderr`, send `Page.navigate` to the browser-level WS, emit `Origin` in the CDP WS handshake, launch headed Interactive mode on headless Linux without `DISPLAY`/`WAYLAND_DISPLAY`, or call external QR APIs.
- **Do** read `<user-data-dir>/DevToolsActivePort` and resolve a page-level WS target via `/json/list`, render hashed `gatecrasher_qr_<hash8>.png` locally via stdlib `zlib` + `struct`, dispose `QRCodeDialog` in `try ... finally: dlg.close(); del dlg`, and keep `LICENSE.txt`, `changelog.txt`, and `news.txt` at `0644` with UNIX LF and `<= 32`-char dividers.
- **Git Signing:** Pass `--no-gpg-sign` on `git commit` and `--no-sign` on `git tag` in automated environments without GPG access.

See [README.md](README.md) and [docs/README.md](docs/README.md).
