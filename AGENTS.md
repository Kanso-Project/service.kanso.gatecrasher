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
  1. `xbmc.service` (`service.py`, thin `<= 15`-line wrapper → `kanso_gatecrasher.kodi_service`): Live hot-reloading `ThreadingHTTPServer` (`autostart = true` on `127.0.0.1:8191` default; `0.0.0.0` LAN opt-in).
  2. `xbmc.python.script` (`default.py`, thin `<= 15`-line wrapper → `kanso_gatecrasher.kodi_ui`, `<provides>executable</provides>`): Program menu (Status, Local PNG QR Code dialog, Test Domain, Clear Vault).
  3. `xbmc.python.module` (`resources/lib/`): 100% pure-Python `kanso_gatecrasher` library (`Client`, `fetch_request`, `SessionVault`, `create_server`).

## 3. Dependency (`C-27`) & Pure-Python Android ARM Invariants

- **`<requires>`:** Strictly `xbmc.python` (`3.0.1`).
- **Don't** add `<import addon="plugin.video.kanso"/>`, ship compiled `.so`/`.pyd`/`.dll` binaries in `resources/lib/`, or introduce dependencies on external browsers, Docker, or native C/Rust packages (`curl_cffi`, `niquests`, Selenium, Playwright).
- **Do** keep `resources/lib/kanso_gatecrasher/` 100% pure Python (stdlib + vendored pure-Python MIT `_vendor/{h2,hpack,hyperframe}`) with Chrome-aligned HTTP/2 framing, ordered browser headers, stdlib DoH, streaming C-37 body caps (`4 MiB`), deterministic connection closure, and automatic HTTP/1.1 fallback.

## 4. Security, Secret Hygiene & Cross-Invoker State

- **Don't** log raw `cf_clearance`, `Cookie:` headers, proxy passwords, LAN PINs, or pairing tokens; **don't** write `pairing_token` to `Window(10000)` or expose/mint tokens on `GET /api/v1/pair`; **don't** expose `/api/v1/vault/export` without authentication; **don't** unlink an open WAL `session_vault.db` file.
- **Do** persist `pairing_token` exclusively in `0600` `runtime_state.json` (cleared on shutdown), mirror only non-secret `bind_host`/`port`/`running` to `Window(10000)`, validate `Host`/`Origin` on `POST /v1` and `/api/v1/*`, use `hmac.compare_digest()` with per-IP failure rate limiting, serve `/ui/app.js` and `/ui/style.css` separately under `Content-Security-Policy: default-src 'self'`, and clear the vault via SQL `DELETE`.

## 5. QR, Entrypoint & File Hygiene Invariants

- **Don't** call external QR APIs or exceed 15 lines in root `service.py` / `default.py`.
- **Do** render hashed `gatecrasher_qr_<hash8>.png` locally via stdlib `zlib` + `struct`, dispose `QRCodeDialog` in `try ... finally: dlg.close(); del dlg`, and keep `LICENSE.txt`, `changelog.txt`, and `news.txt` at `0644` with UNIX LF and `<= 32`-char dividers.
- **Git Signing:** Pass `--no-gpg-sign` on `git commit` and `--no-sign` on `git tag` in automated environments without GPG access.

See [README.md](README.md) and [docs/README.md](docs/README.md).
