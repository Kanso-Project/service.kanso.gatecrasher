# `service.kanso.gatecrasher` Agent Rules (`AGENTS.md`)

> [!WARNING]
> **Experimental / Linux-Only PoC — Not Recommended for Android TV Production.**
> `service.kanso.gatecrasher` spawns headless Chromium + Selenium WebDriver and is published on the `omega/` channel only. For Android TV / low-RAM Kodi hardware, run Gatecrasher / FlareSolverr externally on a Linux/Docker LAN host (`http://<lan-host>:8191/v1`, e.g., `http://192.0.2.10:8191/v1`) instead.

> **Master Rules:** Follow [`../development.kanso/AGENTS.md`](../development.kanso/AGENTS.md) ([GitHub](https://github.com/Kanso-Project/development.kanso/blob/main/AGENTS.md)). Place optional machine-local notes in gitignored `AGENTS.local.md`.

## 1. Standalone Verification & Test Commands

```bash
ruff check --select E9,F63,F7,F82,F811,F405,F541 service.py
python3 -m compileall -q -x 'py2_raise\.py' .
```

## 2. Purpose & Extension Points (`addon.xml`)

- **Add-on ID:** `service.kanso.gatecrasher` (*Kanso Gatecrasher Service*, `v1.0.0`, `omega/` channel only, **MIT** license).
- **Extension:** `xbmc.service` (`service.py`) launching a local Waitress/Gatecrasher HTTP proxy (`:8191`) on desktop Linux / Flatpak Kodi.

## 3. Dependency (`C-27`) & IPC Contracts

- **`<requires>`:** Strictly `xbmc.python` (`3.0.1`).
- **Don't** add `<import addon="plugin.video.kanso"/>` or promote this add-on to Android TV / `piers/` production channels without solving Chromium binary/RAM constraints.
- **Do** expose the standard Gatecrasher HTTP API (`POST /v1` on `127.0.0.1:8191` or configured host/port) and pass `'returnOnlyCookies': False` from consumers.

## 4. Key Entrypoints & Vendored Packages

- `service.py`: Kodi `xbmc.service` wrapper managing Chrome-for-Testing auto-provisioning, userdata path isolation, and Selenium WebDriver teardown.
- `resources/lib/`: Vendored Gatecrasher/Selenium/Waitress/Requests dependencies (pass `-x 'py2_raise\.py'` to `compileall`).

## 5. Repository Invariants (Don't / Do)

- **Experimental Notice Parity:** **Don't** market this add-on as Android TV production-ready. **Do** keep the *Experimental / Linux-Only PoC — Not Recommended for Android TV Production* notice consistent across `README.md`, `addon.xml`, `AGENTS.md`, and `docs/README.md`.
- **License & File Hygiene:** **Don't** overwrite the **MIT** license (`LICENSE.txt` / `addon.xml`) with GPL or commit executable (`0755`) bits on license/changelog files. **Do** keep `LICENSE.txt`, `changelog.txt`, and vendored `LICENSE` files at `0644` with LF line endings.
- **Git Signing:** Pass `--no-gpg-sign` on `git commit` and `--no-sign` on `git tag` in automated environments without GPG access.

See [README.md](README.md) and [docs/README.md](docs/README.md).
