# -*- coding: utf-8 -*-
"""Hardened Web UI (/ui, /ui/app.js, /ui/style.css) and /api/v1/* management handlers."""
from __future__ import annotations

from collections import deque
import hmac
import secrets
import threading
import time
from typing import Any, Callable, Mapping
from urllib.parse import unquote, urlsplit

from .curl_parser import parse_curl_command, parse_netscape_cookies
from .models import (
    CookieItem,
    KNOWN_PROTECTED_DOMAINS,
    MAX_REQUEST_TIMEOUT_S,
    MIN_REQUEST_TIMEOUT_S,
    SessionBundle,
    infer_browser_profile,
    normalize_domain,
    validate_http_url,
)
from .router import RequestRouter
from .vault import SessionVault

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'",
}

_UI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kanso Gatecrasher Service</title>
<link rel="stylesheet" href="/ui/style.css">
<script src="/ui/app.js" defer></script>
</head>
<body>
<main class="wrap">
  <header class="hdr">
    <h1>Kanso Gatecrasher Service</h1>
    <div id="status-badges" class="badges"></div>
  </header>

  <section id="auth-card" class="card hidden">
    <h2>LAN Authentication</h2>
    <p class="hint">Enter your configured LAN PIN or pairing token to import or manage sessions.</p>
    <div class="row">
      <input id="pin-input" type="password" placeholder="LAN PIN or pairing token" autocomplete="off">
      <button id="save-pin-btn" type="button">Unlock</button>
    </div>
  </section>

  <section class="card">
    <h2>1. One-Paste &ldquo;Copy as cURL&rdquo; Importer (Recommended)</h2>
    <ol class="steps">
      <li>Open the target site in your phone or desktop browser on the same Wi-Fi and complete verification.</li>
      <li>Open DevTools &rarr; Network &rarr; right-click the page request &rarr; <strong>Copy as cURL</strong> (Bash or Windows CMD).</li>
      <li>Paste below and click <strong>Import cURL Session</strong>.</li>
    </ol>
    <textarea id="curl-input" rows="5" placeholder="curl 'https://example.com/' -H 'User-Agent: ...' -H 'Cookie: cf_clearance=...'"></textarea>
    <div class="row">
      <button id="import-curl-btn" type="button">Import cURL Session</button>
      <span id="curl-msg" class="msg"></span>
    </div>
  </section>

  <section class="card">
    <h2>2. Guided Manual Cookie &amp; Header Import</h2>
    <div class="grid">
      <label>Target URL or Domain
        <input id="manual-url" type="text" placeholder="https://example.com/">
      </label>
      <label>cf_clearance Value
        <input id="manual-cf" type="password" placeholder="Paste cf_clearance cookie value" autocomplete="off">
      </label>
      <label>Extra Cookies (optional, name=value; ...)
        <input id="manual-extra" type="text" placeholder="session_id=abc; theme=dark">
      </label>
      <label>User-Agent (auto-filled from this browser)
        <input id="manual-ua" type="text">
      </label>
      <label>Browser Profile
        <select id="manual-profile">
          <option value="">Auto-detect from User-Agent</option>
          <option value="chrome">Chrome (Desktop)</option>
          <option value="chrome_android">Chrome (Android)</option>
          <option value="edge">Microsoft Edge</option>
          <option value="firefox">Firefox</option>
          <option value="safari">Safari (macOS)</option>
          <option value="safari_ios">Safari (iOS)</option>
        </select>
      </label>
      <label>Sec-CH-UA-Platform (optional)
        <input id="manual-platform" type="text" placeholder='&quot;Android&quot; or &quot;Windows&quot;'>
      </label>
    </div>
    <div class="row">
      <button id="import-manual-btn" type="button">Save Manual Session</button>
      <span id="manual-msg" class="msg"></span>
    </div>
  </section>

  <section class="card">
    <h2>3. Netscape cookies.txt Import</h2>
    <p class="hint">Paste Netscape <code>cookies.txt</code> lines (including <code>#HttpOnly_</code>) to import sessions directly.</p>
    <textarea id="netscape-input" rows="4" placeholder="#HttpOnly_.example.com&#9;TRUE&#9;/&#9;TRUE&#9;1893456000&#9;cf_clearance&#9;..."></textarea>
    <div class="row">
      <button id="import-netscape-btn" type="button">Import cookies.txt</button>
      <span id="netscape-msg" class="msg"></span>
    </div>
  </section>

  <section class="card">
    <h2>4. Vault Backup</h2>
    <p class="hint">Export your Session Vault as JSON or paste a saved Vault JSON backup to restore across Kodi devices.</p>
    <textarea id="vault-json-input" rows="4" placeholder="{&quot;version&quot;:1,&quot;domains&quot;:[...]}"></textarea>
    <div class="row">
      <button id="export-vault-btn" type="button" class="secondary">Export Vault JSON</button>
      <button id="import-vault-btn" type="button" class="secondary">Restore Vault JSON</button>
      <span id="vault-msg" class="msg"></span>
    </div>
  </section>

  <section class="card">
    <h2>5. Service Settings</h2>
    <p class="hint">Adjust live timeouts (15&ndash;60 seconds), Session Vault TTL, keep-alive, and transport options. Changes apply immediately and sync to Kodi add-on settings.</p>
    <div class="grid">
      <label>Request Timeout (seconds, 15&ndash;60)
        <input id="cfg-request-timeout" type="number" min="15" max="60" step="1" value="30">
      </label>
      <label>Upstream Timeout (seconds, 15&ndash;60)
        <input id="cfg-upstream-timeout" type="number" min="15" max="60" step="1" value="30">
      </label>
      <label>Default Session TTL (hours, 1&ndash;720)
        <input id="cfg-default-ttl" type="number" min="1" max="720" step="1" value="24">
      </label>
      <label>Keep-Alive Interval (minutes, 0 = Off)
        <input id="cfg-keepalive-interval" type="number" min="0" max="360" step="15" value="60">
      </label>
      <label>DNS-over-HTTPS Endpoint (optional)
        <input id="cfg-doh-url" type="text" placeholder="https://cloudflare-dns.com/dns-query">
      </label>
      <label>Upstream /v1 Endpoint URL (optional)
        <input id="cfg-upstream-url" type="text" placeholder="http://192.0.2.10:8191/v1">
      </label>
    </div>
    <div class="checks">
      <label class="chk"><input id="cfg-enable-http2" type="checkbox" checked> Enable Native HTTP/2</label>
      <label class="chk"><input id="cfg-upstream-enable" type="checkbox"> Enable Upstream /v1 Relay</label>
      <label class="chk"><input id="cfg-egress-ip" type="checkbox"> Network Egress IP Diagnostics</label>
      <label class="chk"><input id="cfg-qr-prompt" type="checkbox"> Prompt QR Code on Verification</label>
    </div>
    <div class="row">
      <button id="save-settings-btn" type="button">Save Settings</button>
      <span id="settings-msg" class="msg"></span>
    </div>
  </section>

  <section class="card">
    <h2>Cached Domains &amp; Live Connection Diagnostics</h2>
    <div class="row">
      <input id="test-url-input" type="text" placeholder="https://example.com/ to verify live connection">
      <button id="test-url-btn" type="button">Verify Connection</button>
      <button id="refresh-btn" type="button" class="secondary">Refresh</button>
    </div>
    <div id="test-result" class="msg"></div>
    <div id="tickets-box" class="tickets"></div>
    <table class="tbl">
      <thead>
        <tr>
          <th>Domain</th>
          <th>Profile / Source</th>
          <th>Status</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody id="domains-tbody"></tbody>
    </table>
  </section>
</main>
</body>
</html>
"""

_UI_CSS = """* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0f131a; color: #e6edf3; }
.wrap { max-width: 880px; margin: 0 auto; padding: 20px; }
.hdr { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; }
.hdr h1 { margin: 0; font-size: 1.45rem; }
.badges { display: flex; flex-wrap: wrap; gap: 8px; }
.badge { padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; background: #1f2937; border: 1px solid #30363d; }
.badge.ok { background: #122d1f; border-color: #238636; color: #7ee787; }
.badge.warn { background: #33240d; border-color: #9e6a03; color: #f2cc60; }
.card { background: #161b22; border: 1px solid #30363d; border-radius: 10px; padding: 16px; margin-bottom: 16px; }
.card h2 { margin: 0 0 10px; font-size: 1.05rem; }
.hint, .steps { color: #9ca3af; font-size: 0.9rem; margin: 0 0 10px; }
.steps { padding-left: 20px; }
textarea, input[type=text], input[type=password], input[type=number], select {
  width: 100%; background: #0d1117; color: #e6edf3; border: 1px solid #30363d;
  border-radius: 6px; padding: 8px 10px; font-size: 0.9rem;
}
.checks { display: flex; flex-wrap: wrap; gap: 14px; margin: 10px 0 4px; }
label.chk { flex-direction: row; align-items: center; gap: 6px; cursor: pointer; }
label.chk input[type=checkbox] { width: auto; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; margin-bottom: 10px; }
label { display: flex; flex-direction: column; gap: 4px; font-size: 0.85rem; color: #c9d1d9; }
.row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-top: 8px; }
.row input[type=text], .row input[type=password] { flex: 1; min-width: 240px; width: auto; }
button { background: #238636; color: #fff; border: 0; border-radius: 6px; padding: 8px 14px; cursor: pointer; font-weight: 600; }
button.secondary { background: #30363d; }
button.danger { background: #da3633; padding: 5px 10px; font-size: 0.8rem; }
.msg { font-size: 0.88rem; color: #79c0ff; margin-top: 6px; }
.msg.err { color: #ff7b72; }
.tbl { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.88rem; }
.tbl th, .tbl td { text-align: left; padding: 8px; border-bottom: 1px solid #21262d; }
.hidden { display: none; }
.tickets { margin-top: 8px; font-size: 0.85rem; color: #f2cc60; }
"""

_UI_JS = """(function () {
  "use strict";
  const TOKEN_KEY = "gatecrasher_token";
  const PIN_KEY = "gatecrasher_pin";

  function bootstrapTokenFromUrl() {
    const params = new URLSearchParams(window.location.search);
    const token = params.get("token");
    if (token) {
      sessionStorage.setItem(TOKEN_KEY, token);
      params.delete("token");
      const qs = params.toString();
      const cleanUrl = window.location.pathname + (qs ? "?" + qs : "");
      window.history.replaceState({}, document.title, cleanUrl);
    }
    const ticket = params.get("ticket");
    if (ticket) {
      sessionStorage.setItem("gatecrasher_ticket", ticket);
    }
  }

  function authHeaders() {
    const h = { "Content-Type": "application/json" };
    const tok = sessionStorage.getItem(TOKEN_KEY);
    const pin = sessionStorage.getItem(PIN_KEY);
    if (tok) h["X-Gatecrasher-Token"] = tok;
    if (pin) h["X-Gatecrasher-Pin"] = pin;
    return h;
  }

  function setMsg(elId, text, isErr) {
    const el = document.getElementById(elId);
    if (!el) return;
    el.textContent = text || "";
    el.className = isErr ? "msg err" : "msg";
  }

  async function apiFetch(path, opts) {
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.message || ("HTTP " + res.status));
    }
    return data;
  }

  async function refreshAll() {
    try {
      const [status, pair, domData, cfgData] = await Promise.all([
        apiFetch("/api/v1/status"),
        apiFetch("/api/v1/pair"),
        apiFetch("/api/v1/domains"),
        apiFetch("/api/v1/settings")
      ]);
      const badges = document.getElementById("status-badges");
      badges.textContent = "";
      const addBadge = (label, cls) => {
        const span = document.createElement("span");
        span.className = "badge " + (cls || "");
        span.textContent = label;
        badges.appendChild(span);
      };
      addBadge(status.http2_available ? "HTTP/2 Active" : "Transport: " + status.active_transport,
        status.http2_available ? "ok" : "warn");
      if (status.request_timeout_s) addBadge("Timeout: " + status.request_timeout_s + "s", "");
      addBadge("Cached: " + status.cached_domains_count, status.cached_domains_count > 0 ? "ok" : "");
      if (status.doh_configured) addBadge("DoH Active", "ok");
      if (status.upstream_configured) addBadge("Upstream Relay", "ok");

      if (cfgData && cfgData.settings) {
        const s = cfgData.settings;
        const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
        const setChk = (id, v) => { const el = document.getElementById(id); if (el) el.checked = Boolean(v); };
        setVal("cfg-request-timeout", s.request_timeout ?? 30);
        setVal("cfg-upstream-timeout", s.upstream_timeout ?? 30);
        setVal("cfg-default-ttl", s.default_ttl_hours ?? 24);
        setVal("cfg-keepalive-interval", s.keepalive_interval_minutes ?? 60);
        setVal("cfg-doh-url", s.doh_url || "");
        setVal("cfg-upstream-url", s.upstream_url || "");
        setChk("cfg-enable-http2", s.enable_http2 !== false);
        setChk("cfg-upstream-enable", Boolean(s.upstream_enable));
        setChk("cfg-egress-ip", Boolean(s.egress_ip_check));
        setChk("cfg-qr-prompt", Boolean(s.interactive_qr_prompt));
      }

      const authCard = document.getElementById("auth-card");
      if (pair.auth_required && !sessionStorage.getItem(TOKEN_KEY) && !sessionStorage.getItem(PIN_KEY)) {
        authCard.classList.remove("hidden");
      } else {
        authCard.classList.add("hidden");
      }

      const ticketsBox = document.getElementById("tickets-box");
      ticketsBox.textContent = "";
      if (Array.isArray(domData.pending_tickets) && domData.pending_tickets.length > 0) {
        ticketsBox.textContent = "Pending verification tickets: " +
          domData.pending_tickets.map((t) => t.domain).join(", ");
      }

      function formatRemainingTtl(expiresAt) {
        if (!expiresAt) return "";
        const rem = Math.floor(expiresAt - (Date.now() / 1000));
        if (rem <= 0) return "expired";
        const hrs = Math.floor(rem / 3600);
        const mins = Math.floor((rem % 3600) / 60);
        return hrs > 0 ? (hrs + "h " + mins + "m left") : (mins + "m left");
      }

      const tbody = document.getElementById("domains-tbody");
      tbody.textContent = "";
      for (const item of (domData.domains || [])) {
        const tr = document.createElement("tr");
        const tdDom = document.createElement("td");
        tdDom.textContent = item.domain;
        const tdProf = document.createElement("td");
        const isConfigured = item.configured !== false;
        const targetUrl = item.verify_url || ("https://" + item.domain + "/");
        tdProf.textContent = isConfigured
          ? ((item.browser_profile || "chrome") + " / " + (item.source || ""))
          : "\u2014";
        const tdStat = document.createElement("td");
        if (!isConfigured) {
          tdStat.textContent = "Unconfigured";
        } else {
          const baseStat = item.expired ? "Expired" : (item.has_cf_clearance ? "Session Cached" : "Cookies Cached");
          const cnt = Number(item.cookie_count || 0);
          const ttlTxt = item.expired ? "" : formatRemainingTtl(item.expires_at);
          tdStat.textContent = baseStat + " (" + cnt + " cookie" + (cnt === 1 ? "" : "s") + (ttlTxt ? ", " + ttlTxt : "") + ")";
        }
        const tdAct = document.createElement("td");

        if (!isConfigured) {
          const linkOpen = document.createElement("a");
          linkOpen.href = targetUrl;
          linkOpen.target = "_blank";
          linkOpen.rel = "noopener noreferrer";
          const btnOpen = document.createElement("button");
          btnOpen.type = "button";
          btnOpen.textContent = "Open";
          linkOpen.appendChild(btnOpen);
          tdAct.appendChild(linkOpen);
          tdAct.appendChild(document.createTextNode(" "));
        }

        const btnTest = document.createElement("button");
        btnTest.type = "button";
        btnTest.className = "secondary";
        btnTest.textContent = "Verify";
        btnTest.addEventListener("click", () => runTest(targetUrl));
        tdAct.appendChild(btnTest);

        if (isConfigured) {
          const btnDel = document.createElement("button");
          btnDel.type = "button";
          btnDel.className = "danger";
          btnDel.textContent = "Delete";
          btnDel.addEventListener("click", async () => {
            try {
              await apiFetch("/api/v1/domains/" + encodeURIComponent(item.domain), {
                method: "DELETE",
                headers: authHeaders()
              });
              refreshAll();
            } catch (e) {
              setMsg("test-result", e.message, true);
            }
          });
          tdAct.appendChild(document.createTextNode(" "));
          tdAct.appendChild(btnDel);
        }

        tr.appendChild(tdDom);
        tr.appendChild(tdProf);
        tr.appendChild(tdStat);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      }
    } catch (e) {
      setMsg("test-result", "Status load error: " + e.message, true);
    }
  }

  async function runTest(url) {
    setMsg("test-result", "Testing " + url + "...", false);
    try {
      const res = await apiFetch("/api/v1/domains/test", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ url })
      });
      setMsg("test-result", res.domain + ": " + res.verdict + " (" + res.transport + ")", !res.ok);
      refreshAll();
    } catch (e) {
      setMsg("test-result", e.message, true);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    bootstrapTokenFromUrl();
    const uaInput = document.getElementById("manual-ua");
    if (uaInput && !uaInput.value) {
      uaInput.value = navigator.userAgent || "";
    }
    const platInput = document.getElementById("manual-platform");
    if (platInput && !platInput.value && navigator.userAgentData && navigator.userAgentData.platform) {
      platInput.value = '"' + navigator.userAgentData.platform + '"';
    }

    document.getElementById("save-pin-btn").addEventListener("click", () => {
      const val = (document.getElementById("pin-input").value || "").trim();
      if (val) {
        sessionStorage.setItem(PIN_KEY, val);
        sessionStorage.setItem(TOKEN_KEY, val);
        document.getElementById("pin-input").value = "";
        refreshAll();
      }
    });

    document.getElementById("import-curl-btn").addEventListener("click", async () => {
      const curl = document.getElementById("curl-input").value;
      setMsg("curl-msg", "Importing...", false);
      try {
        const res = await apiFetch("/api/v1/tokens/import-curl", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ curl })
        });
        setMsg("curl-msg", "Imported " + res.domain + " (" + res.cookie_count + " cookies).", false);
        document.getElementById("curl-input").value = "";
        refreshAll();
      } catch (e) {
        setMsg("curl-msg", e.message, true);
      }
    });

    document.getElementById("import-manual-btn").addEventListener("click", async () => {
      const url = document.getElementById("manual-url").value.trim();
      const cf = document.getElementById("manual-cf").value.trim();
      const extra = document.getElementById("manual-extra").value.trim();
      const ua = document.getElementById("manual-ua").value.trim();
      const browserFamily = document.getElementById("manual-profile").value.trim();
      const secChUaPlatform = document.getElementById("manual-platform").value.trim();
      const cookies = [];
      if (cf) cookies.push({ name: "cf_clearance", value: cf, httpOnly: true, secure: true });
      if (extra) {
        for (const part of extra.split(";")) {
          const idx = part.indexOf("=");
          if (idx > 0) {
            cookies.push({ name: part.slice(0, idx).trim(), value: part.slice(idx + 1).trim() });
          }
        }
      }
      setMsg("manual-msg", "Saving...", false);
      try {
        const res = await apiFetch("/api/v1/tokens/import", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({
            url,
            cookies,
            userAgent: ua,
            browserFamily,
            secChUaPlatform,
            source: "webui_manual"
          })
        });
        setMsg("manual-msg", "Saved " + res.domain + ".", false);
        document.getElementById("manual-cf").value = "";
        refreshAll();
      } catch (e) {
        setMsg("manual-msg", e.message, true);
      }
    });

    document.getElementById("import-netscape-btn").addEventListener("click", async () => {
      const text = document.getElementById("netscape-input").value;
      const ua = document.getElementById("manual-ua").value.trim();
      setMsg("netscape-msg", "Importing cookies.txt...", false);
      try {
        const res = await apiFetch("/api/v1/tokens/import-netscape", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ cookiesTxt: text, userAgent: ua })
        });
        setMsg("netscape-msg", "Imported " + res.cookie_count + " cookies across " + res.imported_count + " domain(s).", false);
        document.getElementById("netscape-input").value = "";
        refreshAll();
      } catch (e) {
        setMsg("netscape-msg", e.message, true);
      }
    });

    document.getElementById("export-vault-btn").addEventListener("click", async () => {
      setMsg("vault-msg", "Exporting vault...", false);
      try {
        const data = await apiFetch("/api/v1/vault/export", {
          method: "GET",
          headers: authHeaders()
        });
        document.getElementById("vault-json-input").value = JSON.stringify(data, null, 2);
        setMsg("vault-msg", "Exported " + (data.domains || []).length + " domain(s) into box above.", false);
      } catch (e) {
        setMsg("vault-msg", e.message, true);
      }
    });

    document.getElementById("import-vault-btn").addEventListener("click", async () => {
      const raw = document.getElementById("vault-json-input").value.trim();
      setMsg("vault-msg", "Restoring vault...", false);
      try {
        const parsed = JSON.parse(raw);
        const res = await apiFetch("/api/v1/vault/import", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(parsed)
        });
        setMsg("vault-msg", "Restored " + res.imported_count + " domain(s).", false);
        refreshAll();
      } catch (e) {
        setMsg("vault-msg", e.message, true);
      }
    });

    document.getElementById("save-settings-btn").addEventListener("click", async () => {
      const reqTimeout = Number(document.getElementById("cfg-request-timeout").value);
      const upTimeout = Number(document.getElementById("cfg-upstream-timeout").value);
      if (!Number.isFinite(reqTimeout) || reqTimeout < 15 || reqTimeout > 60) {
        setMsg("settings-msg", "Request Timeout must be between 15 and 60 seconds.", true);
        return;
      }
      if (!Number.isFinite(upTimeout) || upTimeout < 15 || upTimeout > 60) {
        setMsg("settings-msg", "Upstream Timeout must be between 15 and 60 seconds.", true);
        return;
      }
      setMsg("settings-msg", "Saving settings...", false);
      try {
        const payload = {
          request_timeout: Math.round(reqTimeout),
          upstream_timeout: Math.round(upTimeout),
          default_ttl_hours: Math.round(Number(document.getElementById("cfg-default-ttl").value)),
          keepalive_interval_minutes: Math.round(Number(document.getElementById("cfg-keepalive-interval").value)),
          enable_http2: document.getElementById("cfg-enable-http2").checked,
          doh_url: document.getElementById("cfg-doh-url").value.trim(),
          upstream_enable: document.getElementById("cfg-upstream-enable").checked,
          upstream_url: document.getElementById("cfg-upstream-url").value.trim(),
          egress_ip_check: document.getElementById("cfg-egress-ip").checked,
          interactive_qr_prompt: document.getElementById("cfg-qr-prompt").checked
        };
        const res = await apiFetch("/api/v1/settings", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(payload)
        });
        setMsg("settings-msg", "Settings saved (timeout: " + res.settings.request_timeout + "s).", false);
        refreshAll();
      } catch (e) {
        setMsg("settings-msg", e.message, true);
      }
    });

    document.getElementById("test-url-btn").addEventListener("click", () => {
      const url = document.getElementById("test-url-input").value.trim();
      if (url) runTest(url);
    });
    document.getElementById("refresh-btn").addEventListener("click", refreshAll);

    refreshAll();
  });
})();
"""


class WebUIAuth:
    """PIN / per-session pairing token validator with HMAC compare & per-IP rate limiting."""

    def __init__(
        self,
        bind_host: str = "127.0.0.1",
        port: int = 8191,
        lan_pin: str = "",
        pairing_token: str | None = None,
        max_failures_per_min: int = 10,
    ) -> None:
        self.bind_host = bind_host
        self.port = int(port)
        self.lan_pin = (lan_pin or "").strip()
        self.pairing_token = pairing_token or secrets.token_urlsafe(24)
        self.max_failures_per_min = max(1, int(max_failures_per_min))
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    @property
    def lan_enabled(self) -> bool:
        return self.bind_host == "0.0.0.0"

    @property
    def auth_required(self) -> bool:
        return bool(self.lan_pin)

    def _is_rate_limited(self, client_ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            dq = self._failures.get(client_ip)
            if not dq:
                return False
            while dq and (now - dq[0]) > 60.0:
                dq.popleft()
            return len(dq) >= self.max_failures_per_min

    def _record_failure(self, client_ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            dq = self._failures.setdefault(client_ip, deque())
            while dq and (now - dq[0]) > 60.0:
                dq.popleft()
            dq.append(now)

    def check_auth(
        self,
        client_ip: str,
        headers: Mapping[str, str],
        query_token: str = "",
    ) -> tuple[bool, int, str]:
        if not self.auth_required:
            return True, 200, ""
        if self._is_rate_limited(client_ip):
            return False, 429, "Too many authentication failures; try again in 60 seconds."

        supplied_tokens: list[str] = []
        for h_name in ("x-gatecrasher-token", "x-gatecrasher-pin", "authorization"):
            for k, v in headers.items():
                if k.lower() == h_name and v:
                    val = v.strip()
                    if h_name == "authorization" and val.lower().startswith("bearer "):
                        val = val[7:].strip()
                    if val:
                        supplied_tokens.append(val)
        if query_token:
            supplied_tokens.append(query_token.strip())

        for cand in supplied_tokens:
            if self.pairing_token and hmac.compare_digest(cand, self.pairing_token):
                return True, 200, ""
            if self.lan_pin and hmac.compare_digest(cand, self.lan_pin):
                return True, 200, ""

        self._record_failure(client_ip)
        return False, 401, "Authentication required (valid LAN PIN or pairing token)."

    def is_extension_origin(self, origin: str) -> bool:
        low = (origin or "").strip().lower()
        return (
            low.startswith("chrome-extension://")
            or low.startswith("moz-extension://")
            or low.startswith("safari-web-extension://")
        )

    def validate_host_and_origin(
        self,
        host_header: str,
        origin_header: str,
        allow_extension_origin: bool = False,
    ) -> tuple[bool, str, str]:
        """Validate Host and Origin headers against DNS rebinding and CSRF.

        Returns (ok, cors_allow_origin, error_message).
        """
        raw_host = (host_header or "").strip()
        if not raw_host:
            return False, "", "Missing Host header"

        parsed_host = urlsplit(f"http://{raw_host}")
        h_name = (parsed_host.hostname or "").lower()
        h_port = parsed_host.port or 80
        if not h_name:
            return False, "", "Invalid Host header"

        if not self.lan_enabled:
            if h_name not in ("127.0.0.1", "localhost", "::1"):
                return False, "", "Host header rejected on loopback-only server"
        if h_port != self.port:
            return False, "", "Host header port mismatch"

        origin = (origin_header or "").strip()
        if not origin:
            return True, "", ""

        if allow_extension_origin and self.is_extension_origin(origin):
            return True, origin, ""

        parsed_origin = urlsplit(origin)
        o_scheme = (parsed_origin.scheme or "").lower()
        o_host = (parsed_origin.hostname or "").lower()
        o_port = parsed_origin.port or (443 if o_scheme == "https" else 80)

        if o_scheme in ("http", "https") and o_host == h_name and o_port == h_port:
            return True, origin, ""

        return False, "", "Cross-origin request rejected"


class WebUIHandler:
    """Serves /ui static assets and /api/v1/* management JSON endpoints."""

    def __init__(
        self,
        router: RequestRouter,
        vault: SessionVault,
        auth: WebUIAuth,
        settings_save_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.router = router
        self.vault = vault
        self.auth = auth
        self._settings_save_callback = settings_save_callback

    def get_ui_html(self) -> tuple[int, str, bytes]:
        return 200, "text/html; charset=utf-8", _UI_HTML.encode("utf-8")

    def get_ui_css(self) -> tuple[int, str, bytes]:
        return 200, "text/css; charset=utf-8", _UI_CSS.encode("utf-8")

    def get_ui_js(self) -> tuple[int, str, bytes]:
        return 200, "application/javascript; charset=utf-8", _UI_JS.encode("utf-8")

    def handle_get_status(self) -> tuple[int, dict[str, Any]]:
        caps = self.router.get_capabilities()
        return 200, {"status": "ok", **caps}

    def _current_settings_dict(self) -> dict[str, Any]:
        cfg = self.router.config
        return {
            "request_timeout": int(round(cfg.request_timeout_s)),
            "upstream_timeout": int(round(cfg.upstream_timeout_s)),
            "default_ttl_hours": int(cfg.default_ttl_hours),
            "keepalive_interval_minutes": int(cfg.keepalive_interval_minutes),
            "enable_http2": bool(cfg.enable_http2),
            "doh_url": str(cfg.doh_url or ""),
            "upstream_enable": bool(cfg.upstream_enable),
            "upstream_url": str(cfg.upstream_url or ""),
            "egress_ip_check": bool(cfg.egress_ip_check),
            "interactive_qr_prompt": bool(cfg.interactive_qr_prompt),
        }

    def handle_get_settings(self) -> tuple[int, dict[str, Any]]:
        return 200, {
            "status": "ok",
            "settings": self._current_settings_dict(),
            "bounds": {
                "min_timeout": int(MIN_REQUEST_TIMEOUT_S),
                "max_timeout": int(MAX_REQUEST_TIMEOUT_S),
                "min_ttl_hours": 1,
                "max_ttl_hours": 720,
                "min_keepalive_minutes": 0,
                "max_keepalive_minutes": 360,
            },
        }

    def handle_update_settings(self, payload: Any) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"status": "error", "message": "Payload must be a JSON object"}

        min_t = int(MIN_REQUEST_TIMEOUT_S)
        max_t = int(MAX_REQUEST_TIMEOUT_S)
        router_updates: dict[str, Any] = {}
        persisted_updates: dict[str, Any] = {}

        if "request_timeout" in payload or "request_timeout_s" in payload:
            raw_t = payload.get("request_timeout", payload.get("request_timeout_s"))
            try:
                val = int(round(float(raw_t)))
            except (TypeError, ValueError):
                return 400, {"status": "error", "message": f"request_timeout must be an integer between {min_t} and {max_t}"}
            if val < min_t or val > max_t:
                return 400, {"status": "error", "message": f"request_timeout must be between {min_t} and {max_t} seconds"}
            router_updates["request_timeout_s"] = float(val)
            persisted_updates["request_timeout"] = val

        if "upstream_timeout" in payload or "upstream_timeout_s" in payload:
            raw_ut = payload.get("upstream_timeout", payload.get("upstream_timeout_s"))
            try:
                val = int(round(float(raw_ut)))
            except (TypeError, ValueError):
                return 400, {"status": "error", "message": f"upstream_timeout must be an integer between {min_t} and {max_t}"}
            if val < min_t or val > max_t:
                return 400, {"status": "error", "message": f"upstream_timeout must be between {min_t} and {max_t} seconds"}
            router_updates["upstream_timeout_s"] = float(val)
            persisted_updates["upstream_timeout"] = val

        if "default_ttl_hours" in payload:
            try:
                val = int(round(float(payload["default_ttl_hours"])))
            except (TypeError, ValueError):
                return 400, {"status": "error", "message": "default_ttl_hours must be an integer between 1 and 720"}
            if val < 1 or val > 720:
                return 400, {"status": "error", "message": "default_ttl_hours must be between 1 and 720"}
            router_updates["default_ttl_hours"] = val
            persisted_updates["default_ttl_hours"] = val

        if "keepalive_interval_minutes" in payload:
            try:
                val = int(round(float(payload["keepalive_interval_minutes"])))
            except (TypeError, ValueError):
                return 400, {"status": "error", "message": "keepalive_interval_minutes must be an integer between 0 and 360"}
            if val < 0 or val > 360:
                return 400, {"status": "error", "message": "keepalive_interval_minutes must be between 0 and 360"}
            router_updates["keepalive_interval_minutes"] = val
            persisted_updates["keepalive_interval_minutes"] = val

        for bool_key in ("enable_http2", "upstream_enable", "egress_ip_check", "interactive_qr_prompt"):
            if bool_key in payload:
                bval = bool(payload[bool_key])
                router_updates[bool_key] = bval
                persisted_updates[bool_key] = bval

        for url_key in ("doh_url", "upstream_url"):
            if url_key in payload:
                raw_u = str(payload[url_key] or "").strip()
                if raw_u:
                    try:
                        raw_u = validate_http_url(raw_u)
                    except ValueError as exc:
                        return 400, {"status": "error", "message": f"Invalid {url_key}: {exc}"}
                router_updates[url_key] = raw_u
                persisted_updates[url_key] = raw_u

        if router_updates:
            self.router.update_config(**router_updates)
        if persisted_updates and self._settings_save_callback is not None:
            try:
                self._settings_save_callback(persisted_updates)
            except Exception:
                pass

        return 200, {
            "status": "ok",
            "settings": self._current_settings_dict(),
        }

    def handle_get_pair(self) -> tuple[int, dict[str, Any]]:
        """Status-only pairing check; never exposes or mints active PINs/tokens."""
        return 200, {
            "status": "ok",
            "lan_enabled": self.auth.lan_enabled,
            "auth_required": self.auth.auth_required,
            "pin_configured": bool(self.auth.lan_pin),
            "pairing_token_active": bool(self.auth.pairing_token),
        }

    def handle_get_domains(self) -> tuple[int, dict[str, Any]]:
        cached = self.vault.list_domain_sessions(redact=True)
        by_domain: dict[str, dict[str, Any]] = {}
        for item in cached:
            entry = dict(item)
            entry["configured"] = True
            entry.setdefault("verify_url", f"https://{entry['domain']}/")
            by_domain[entry["domain"]] = entry

        ordered: list[dict[str, Any]] = []
        seen: set[str] = set()
        for known in KNOWN_PROTECTED_DOMAINS:
            dom = known["domain"]
            seen.add(dom)
            if dom in by_domain:
                row = by_domain[dom]
                row["verify_url"] = known["verify_url"]
                row["known_protected"] = True
                ordered.append(row)
            else:
                ordered.append({
                    "domain": dom,
                    "verify_url": known["verify_url"],
                    "known_protected": True,
                    "configured": False,
                    "has_cf_clearance": False,
                    "cf_clearance_redacted": "",
                    "cookie_count": 0,
                    "cookie_names": [],
                    "user_agent": "",
                    "sec_ch_ua_platform": "",
                    "sec_ch_ua_mobile": "",
                    "browser_profile": "",
                    "source": "",
                    "created_at": 0,
                    "last_verified_at": 0,
                    "expires_at": 0,
                    "last_status": 0,
                    "expired": False,
                })

        for dom, row in by_domain.items():
            if dom not in seen:
                row["known_protected"] = False
                ordered.append(row)

        return 200, {
            "status": "ok",
            "domains": ordered,
            "pending_tickets": self.vault.list_pending_tickets(),
        }

    def handle_import_curl(self, payload: Any) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"status": "error", "message": "Payload must be a JSON object"}
        raw_curl = str(payload.get("curl") or "").strip()
        try:
            parsed = parse_curl_command(raw_curl)
        except ValueError as exc:
            return 400, {"status": "error", "message": str(exc)}

        if not parsed.cookies:
            return 400, {"status": "error", "message": "No cookies found in cURL command"}

        ttl_s = max(60, int(self.router.config.default_ttl_hours) * 3600)
        bundle = SessionBundle(
            domain=parsed.domain,
            cf_clearance=parsed.cf_clearance,
            cookies=parsed.cookies,
            user_agent=parsed.user_agent,
            sec_ch_ua=parsed.sec_ch_ua,
            sec_ch_ua_platform=parsed.sec_ch_ua_platform,
            sec_ch_ua_mobile=parsed.sec_ch_ua_mobile,
            accept_language=parsed.accept_language,
            browser_profile=parsed.browser_profile,
            source="webui_curl",
            last_status=200,
        )
        self.vault.upsert_domain_session(bundle, default_ttl_seconds=ttl_s)
        self.vault.resolve_tickets_for_domain(parsed.domain)
        return 200, {
            "status": "ok",
            "domain": parsed.domain,
            "cookie_count": len(parsed.cookies),
            "has_cf_clearance": bool(parsed.cf_clearance),
            "browser_profile": parsed.browser_profile,
        }

    def handle_import_tokens(self, payload: Any) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"status": "error", "message": "Payload must be a JSON object"}

        raw_url = str(payload.get("url") or payload.get("domain") or "").strip()
        if not raw_url:
            return 400, {"status": "error", "message": "Missing url or domain"}
        if "://" in raw_url:
            try:
                validate_http_url(raw_url)
            except ValueError as exc:
                return 400, {"status": "error", "message": str(exc)}
        domain = normalize_domain(raw_url)
        if not domain:
            return 400, {"status": "error", "message": "Invalid domain"}

        raw_cookies = payload.get("cookies")
        cookies: list[CookieItem] = []
        if isinstance(raw_cookies, list):
            for item in raw_cookies:
                if isinstance(item, dict) and item.get("name"):
                    ck = CookieItem.from_dict(item)
                    if not ck.domain:
                        ck.domain = domain
                    cookies.append(ck)

        cf_val = str(payload.get("cf_clearance") or "").strip()
        if cf_val and not any(c.name == "cf_clearance" for c in cookies):
            cookies.append(CookieItem(name="cf_clearance", value=cf_val, domain=domain, httpOnly=True, secure=True))
        if not cf_val:
            for c in cookies:
                if c.name == "cf_clearance" and c.value:
                    cf_val = c.value
                    break

        if not cookies:
            return 400, {"status": "error", "message": "At least one cookie (e.g. cf_clearance) is required"}

        ua = str(payload.get("userAgent") or payload.get("user_agent") or "").strip()
        sec_ch_ua = str(payload.get("secChUa") or payload.get("sec_ch_ua") or "").strip()
        sec_ch_ua_platform = str(payload.get("secChUaPlatform") or payload.get("sec_ch_ua_platform") or "").strip()
        sec_ch_ua_mobile = str(payload.get("secChUaMobile") or payload.get("sec_ch_ua_mobile") or "").strip()
        accept_lang = str(payload.get("acceptLanguage") or payload.get("accept_language") or "").strip()
        family = str(payload.get("browserFamily") or payload.get("browser_profile") or "").strip().lower()
        profile = family or infer_browser_profile(ua, sec_ch_ua)
        source = str(payload.get("source") or "extension").strip() or "extension"
        if source not in ("webui_manual", "webui_curl", "webui_netscape", "extension"):
            source = "extension"

        ttl_s = max(60, int(self.router.config.default_ttl_hours) * 3600)
        bundle = SessionBundle(
            domain=domain,
            cf_clearance=cf_val,
            cookies=cookies,
            user_agent=ua,
            sec_ch_ua=sec_ch_ua,
            sec_ch_ua_platform=sec_ch_ua_platform,
            sec_ch_ua_mobile=sec_ch_ua_mobile,
            accept_language=accept_lang,
            browser_profile=profile,
            source=source,
            last_status=200,
        )
        self.vault.upsert_domain_session(bundle, default_ttl_seconds=ttl_s)
        self.vault.resolve_tickets_for_domain(domain)
        return 200, {
            "status": "ok",
            "domain": domain,
            "cookie_count": len(cookies),
            "has_cf_clearance": bool(cf_val),
            "browser_profile": profile,
        }

    def handle_import_netscape(self, payload: Any) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"status": "error", "message": "Payload must be a JSON object"}
        raw_txt = str(payload.get("cookiesTxt") or payload.get("cookies_txt") or "").strip()
        default_domain = str(payload.get("domain") or payload.get("url") or "").strip()
        parsed_cookies = parse_netscape_cookies(raw_txt, default_domain=default_domain)
        if not parsed_cookies:
            return 400, {"status": "error", "message": "No valid cookies found in Netscape cookies.txt"}

        ua = str(payload.get("userAgent") or payload.get("user_agent") or "").strip()
        family = str(payload.get("browserFamily") or payload.get("browser_profile") or "").strip().lower()
        profile = family or infer_browser_profile(ua, "")
        ttl_s = max(60, int(self.router.config.default_ttl_hours) * 3600)

        grouped: dict[str, list[CookieItem]] = {}
        for ck in parsed_cookies:
            dom = normalize_domain(ck.domain or default_domain)
            if not dom:
                continue
            grouped.setdefault(dom, []).append(ck)

        if not grouped:
            return 400, {"status": "error", "message": "Could not determine target domain for cookies"}

        domains_out: list[str] = []
        total_cookies = 0
        for dom, items in grouped.items():
            cf_val = ""
            for c in items:
                if c.name == "cf_clearance" and c.value:
                    cf_val = c.value
                    break
            bundle = SessionBundle(
                domain=dom,
                cf_clearance=cf_val,
                cookies=items,
                user_agent=ua,
                browser_profile=profile,
                source="webui_netscape",
                last_status=200,
            )
            self.vault.upsert_domain_session(bundle, default_ttl_seconds=ttl_s)
            self.vault.resolve_tickets_for_domain(dom)
            domains_out.append(dom)
            total_cookies += len(items)

        return 200, {
            "status": "ok",
            "imported_count": len(domains_out),
            "cookie_count": total_cookies,
            "domains": domains_out,
        }

    def handle_export_vault(self) -> tuple[int, dict[str, Any]]:
        data = self.vault.export_vault_dict()
        return 200, {"status": "ok", **data}

    def handle_import_vault(self, payload: Any) -> tuple[int, dict[str, Any]]:
        ttl_s = max(60, int(self.router.config.default_ttl_hours) * 3600)
        try:
            res = self.vault.import_vault_dict(payload, default_ttl_seconds=ttl_s)
        except ValueError as exc:
            return 400, {"status": "error", "message": str(exc)}
        return 200, {"status": "ok", **res}

    def handle_test_domain(self, payload: Any) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"status": "error", "message": "Payload must be a JSON object"}
        raw_url = str(payload.get("url") or "").strip()
        try:
            clean_url = validate_http_url(raw_url)
        except ValueError as exc:
            return 400, {"status": "error", "message": f"Invalid URL: {exc}"}
        result = self.router.test_domain_connection(clean_url)
        return 200, result

    def handle_delete_domain(self, raw_domain: str) -> tuple[int, dict[str, Any]]:
        domain = normalize_domain(unquote(raw_domain or ""))
        if not domain:
            return 400, {"status": "error", "message": "Invalid domain"}
        deleted = self.vault.invalidate_domain_session(domain)
        return 200, {"status": "ok", "domain": domain, "deleted": deleted}
