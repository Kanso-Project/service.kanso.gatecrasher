(function () {
  "use strict";
  const ext = typeof browser !== "undefined" ? browser : chrome;

  function setStatus(text, isErr) {
    const el = document.getElementById("status");
    el.textContent = text;
    el.className = isErr ? "err" : "";
  }

  function storageGet(keys) {
    return new Promise((resolve) => {
      try {
        const res = ext.storage.local.get(keys, (items) => resolve(items || {}));
        if (res && typeof res.then === "function") res.then(resolve).catch(() => resolve({}));
      } catch (_) {
        resolve({});
      }
    });
  }

  function storageSet(obj) {
    return new Promise((resolve) => {
      try {
        const res = ext.storage.local.set(obj, () => resolve());
        if (res && typeof res.then === "function") res.then(resolve).catch(() => resolve());
      } catch (_) {
        resolve();
      }
    });
  }

  function queryActiveTab() {
    return new Promise((resolve) => {
      try {
        const res = ext.tabs.query({ active: true, currentWindow: true }, (tabs) => resolve(tabs || []));
        if (res && typeof res.then === "function") res.then(resolve).catch(() => resolve([]));
      } catch (_) {
        resolve([]);
      }
    });
  }

  function getCookiesQuery(details) {
    return new Promise((resolve) => {
      try {
        if (typeof browser !== "undefined" && browser.cookies && browser.cookies.getAll) {
          browser.cookies.getAll(details)
            .then((cookies) => resolve(cookies || []))
            .catch(() => resolve([]));
        } else {
          const res = ext.cookies.getAll(details, (cookies) => resolve(cookies || []));
          if (res && typeof res.then === "function") res.then((c) => resolve(c || [])).catch(() => resolve([]));
        }
      } catch (_) {
        resolve([]);
      }
    });
  }

  function isIpOrLocal(hostname) {
    const h = (hostname || "").toLowerCase();
    if (!h || h === "localhost" || h.includes(":")) return true;
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
  }

  function parentDomain(hostname) {
    const clean = (hostname || "").toLowerCase().replace(/^www\./, "");
    const parts = clean.split(".");
    if (parts.length <= 2) return clean;
    // Preserve common 2-part public suffixes like .com.ro / .co.uk
    const lastTwo = parts.slice(-2).join(".");
    const multiPart = new Set(["co.uk", "org.uk", "ac.uk", "com.au", "com.ro", "co.jp", "com.br", "co.nz"]);
    if (multiPart.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return lastTwo;
  }

  function toMatchPattern(rawUrl, wildcardParent) {
    // WebExtension match patterns MUST NOT include a port number.
    // For domains, *.<parent> matches both apex (.wcostream.tv) and subdomains (www.wcostream.tv).
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    const host = parsed.hostname;
    if (wildcardParent && !isIpOrLocal(host)) {
      return parsed.protocol + "//*." + parentDomain(host) + "/*";
    }
    return parsed.protocol + "//" + host + "/*";
  }

  function requestHostPermissionsSync(origins) {
    // Must be called synchronously inside a user-gesture click handler (before any await) for Firefox!
    if (!ext.permissions || typeof ext.permissions.request !== "function") {
      return Promise.resolve({ granted: true, error: "" });
    }
    const clean = Array.from(new Set(origins.filter(Boolean)));
    if (clean.length === 0) {
      return Promise.resolve({ granted: true, error: "" });
    }
    return new Promise((resolve) => {
      let settled = false;
      const done = (granted, error) => {
        if (settled) return;
        settled = true;
        resolve({ granted: Boolean(granted), error: error || "" });
      };
      try {
        if (typeof browser !== "undefined" && browser.permissions && browser.permissions.request) {
          browser.permissions.request({ origins: clean })
            .then((granted) => done(granted, ""))
            .catch((err) => done(false, (err && err.message) ? err.message : String(err)));
        } else {
          const maybePromise = ext.permissions.request({ origins: clean }, (granted) => {
            const lastErr = ext.runtime && ext.runtime.lastError ? ext.runtime.lastError.message : "";
            done(Boolean(granted) && !lastErr, lastErr);
          });
          if (maybePromise && typeof maybePromise.then === "function") {
            maybePromise
              .then((granted) => done(granted, ""))
              .catch((err) => done(false, (err && err.message) ? err.message : String(err)));
          }
        }
      } catch (err) {
        done(false, (err && err.message) ? err.message : String(err));
      }
    });
  }

  function normalizeEndpointAndToken(rawEndpoint, rawToken) {
    let ep = (rawEndpoint || "").trim();
    let tok = (rawToken || "").trim();
    if (!ep) {
      throw new Error("Enter your Gatecrasher base URL (e.g. http://127.0.0.1:8191).");
    }
    if (!/^https?:\/\//i.test(ep)) {
      ep = "http://" + ep;
    }
    let parsed;
    try {
      parsed = new URL(ep);
    } catch (_) {
      throw new Error("Invalid Gatecrasher URL: " + rawEndpoint);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("Gatecrasher URL must use http:// or https://");
    }
    // If user pasted the full QR /ui?token=... URL, auto-extract token cleanly
    const urlToken = parsed.searchParams.get("token");
    if (urlToken && !tok) {
      tok = urlToken.trim();
    }
    return { endpoint: parsed.origin, token: tok };
  }

  async function collectTabCookies(tab) {
    const parsedTab = new URL(tab.url);
    const storeOpt = tab.cookieStoreId ? { storeId: tab.cookieStoreId } : {};
    const parent = parentDomain(parsedTab.hostname);
    const isFirefox = typeof browser !== "undefined";

    // Query standard, parent-domain, partitioned (dFPI/CHIPS), and firstPartyDomain stores
    const queries = [
      Object.assign({ url: tab.url }, storeOpt),
      Object.assign({ url: tab.url, partitionKey: {} }, storeOpt),
    ];
    if (parent && !isIpOrLocal(parsedTab.hostname)) {
      queries.push(Object.assign({ domain: parent }, storeOpt));
      queries.push(Object.assign({ domain: parent, partitionKey: {} }, storeOpt));
      queries.push(Object.assign({ domain: "." + parent, partitionKey: {} }, storeOpt));
    }
    if (isFirefox) {
      queries.push(Object.assign({ url: tab.url, firstPartyDomain: null }, storeOpt));
      queries.push(Object.assign({ url: tab.url, firstPartyDomain: null, partitionKey: {} }, storeOpt));
      if (parent && !isIpOrLocal(parsedTab.hostname)) {
        queries.push(Object.assign({ domain: parent, firstPartyDomain: null }, storeOpt));
        queries.push(Object.assign({ domain: parent, firstPartyDomain: null, partitionKey: {} }, storeOpt));
      }
    }

    const batches = await Promise.all(queries.map((q) => getCookiesQuery(q)));
    const seen = new Map();
    for (const batch of batches) {
      for (const c of (batch || [])) {
        if (!c || !c.name) continue;
        const key = c.name + "|" + (c.domain || "").toLowerCase() + "|" + (c.path || "/");
        seen.set(key, {
          name: c.name,
          value: c.value,
          domain: c.domain || parsedTab.hostname,
          path: c.path || "/",
          expires: c.expirationDate ? Math.floor(c.expirationDate) : 0,
          httpOnly: Boolean(c.httpOnly),
          secure: Boolean(c.secure),
          sameSite: c.sameSite || ""
        });
      }
    }
    return Array.from(seen.values());
  }

  function detectFamily() {
    const ua = (navigator.userAgent || "").toLowerCase();
    if (ua.includes("edg/")) return "edge";
    if (ua.includes("firefox/")) return "firefox";
    if ((ua.includes("iphone") || ua.includes("ipad")) && ua.includes("safari/") && !ua.includes("crios/")) return "safari_ios";
    if (ua.includes("safari/") && !ua.includes("chrome/") && !ua.includes("chromium/")) return "safari";
    if (ua.includes("android") && ua.includes("chrome/")) return "chrome_android";
    return "chrome";
  }

  function buildSecChUa() {
    const uaData = navigator.userAgentData;
    if (!uaData || !Array.isArray(uaData.brands) || uaData.brands.length === 0) return "";
    return uaData.brands
      .filter((b) => b && b.brand && b.version)
      .map((b) => '"' + b.brand + '";v="' + b.version + '"')
      .join(", ");
  }

  function formatNetworkError(endpoint, err) {
    const msg = (err && err.message) ? err.message : String(err || "Unknown error");
    return (
      "Network error reaching " + endpoint + ": " + msg + "\n" +
      "Check: (1) Reload extension after manifest CSP update, " +
      "(2) Allow host permissions in Firefox Add-ons -> Permissions, " +
      "(3) Disable HTTPS-Only Mode for this local IP."
    );
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const [saved, initialTabs] = await Promise.all([
      storageGet(["gc_endpoint", "gc_token"]),
      queryActiveTab()
    ]);
    let cachedTab = (initialTabs && initialTabs[0]) || null;

    if (saved.gc_endpoint) document.getElementById("endpoint").value = saved.gc_endpoint;
    if (saved.gc_token) document.getElementById("token").value = saved.gc_token;

    document.getElementById("test-btn").addEventListener("click", async () => {
      let cfg;
      try {
        cfg = normalizeEndpointAndToken(
          document.getElementById("endpoint").value,
          document.getElementById("token").value
        );
      } catch (e) {
        setStatus(e.message, true);
        return;
      }

      // Request host permission synchronously (before any await) with port-free match pattern
      const permPromise = requestHostPermissionsSync([toMatchPattern(cfg.endpoint)]);

      document.getElementById("endpoint").value = cfg.endpoint;
      document.getElementById("token").value = cfg.token;

      const perm = await permPromise;
      await storageSet({ gc_endpoint: cfg.endpoint, gc_token: cfg.token });
      if (!perm.granted && perm.error) {
        setStatus("Permission notice: " + perm.error + "\nContinuing connectivity test...", false);
      }

      // Query /api/v1/status first (has CORS on both v2.1.0 and v2.1.1), fallback to /health
      setStatus("Testing " + cfg.endpoint + "/api/v1/status ...", false);
      try {
        let resp = await fetch(cfg.endpoint + "/api/v1/status", {
          method: "GET",
          mode: "cors",
          credentials: "omit"
        });
        if (resp.status === 404) {
          resp = await fetch(cfg.endpoint + "/health", {
            method: "GET",
            mode: "cors",
            credentials: "omit"
          });
        }
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setStatus("Service returned HTTP " + resp.status + ": " + (data.message || ""), true);
          return;
        }
        setStatus(
          "Connected to Gatecrasher (" +
          (data.active_transport || "h2") +
          ", http2=" + Boolean(data.http2_available) +
          ", cached=" + (data.cached_domains_count || 0) + ")",
          false
        );
      } catch (err) {
        setStatus(formatNetworkError(cfg.endpoint, err), true);
      }
    });

    document.getElementById("sync-btn").addEventListener("click", async () => {
      let cfg;
      try {
        cfg = normalizeEndpointAndToken(
          document.getElementById("endpoint").value,
          document.getElementById("token").value
        );
      } catch (e) {
        setStatus(e.message, true);
        return;
      }

      // Build port-free match patterns synchronously BEFORE any await (Firefox user-gesture rule)
      // Use wildcard parent (*.) for the site so apex cookies like .wcostream.tv cf_clearance are readable!
      const patterns = [toMatchPattern(cfg.endpoint, false)];
      if (cachedTab && cachedTab.url && /^https?:\/\//i.test(cachedTab.url)) {
        patterns.push(toMatchPattern(cachedTab.url, true));
      }
      const permPromise = requestHostPermissionsSync(patterns);

      document.getElementById("endpoint").value = cfg.endpoint;
      document.getElementById("token").value = cfg.token;

      const [perm, tabs] = await Promise.all([
        permPromise,
        queryActiveTab(),
        storageSet({ gc_endpoint: cfg.endpoint, gc_token: cfg.token })
      ]);

      const tab = (tabs && tabs[0]) || cachedTab;
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        setStatus("Active tab must be an http:// or https:// page.", true);
        return;
      }

      if (!perm.granted && !perm.error) {
        setStatus(
          "Host permission denied.\nEnable site permissions in Firefox Add-ons -> Kanso Gatecrasher Session Sync -> Permissions.",
          true
        );
        return;
      }

      const tabOrigin = new URL(tab.url).origin;
      setStatus("Reading cookies for " + tabOrigin + "...", false);
      const cookies = await collectTabCookies(tab);
      if (cookies.length === 0) {
        setStatus(
          "No cookies found for " + tabOrigin + ".\n" +
          "Open the site, complete verification, and allow host permissions in Firefox Add-ons -> Permissions.",
          true
        );
        return;
      }

      const headers = { "Content-Type": "application/json" };
      if (cfg.token) {
        headers["X-Gatecrasher-Token"] = cfg.token;
        headers["X-Gatecrasher-Pin"] = cfg.token;
      }

      const uaData = navigator.userAgentData || {};
      const secChUa = buildSecChUa();
      const secChUaPlatform = uaData.platform ? '"' + uaData.platform + '"' : "";
      const secChUaMobile = typeof uaData.mobile === "boolean" ? (uaData.mobile ? "?1" : "?0") : "";
      const acceptLanguage = (Array.isArray(navigator.languages) && navigator.languages.length > 0)
        ? navigator.languages.join(",")
        : (navigator.language || "");

      setStatus("Syncing " + cookies.length + " cookies to " + cfg.endpoint + "...", false);
      try {
        const resp = await fetch(cfg.endpoint + "/api/v1/tokens/import", {
          method: "POST",
          mode: "cors",
          credentials: "omit",
          headers,
          body: JSON.stringify({
            url: tab.url,
            cookies,
            userAgent: navigator.userAgent || "",
            browserFamily: detectFamily(),
            secChUa,
            secChUaPlatform,
            secChUaMobile,
            acceptLanguage,
            source: "extension"
          })
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setStatus("Error (" + resp.status + "): " + (data.message || "Sync rejected"), true);
          return;
        }
        const cfNote = data.has_cf_clearance
          ? "cf_clearance captured"
          : "no cf_clearance cookie found (complete site check first if blocked)";
        setStatus(
          "Synced " + data.domain + " (" + data.cookie_count + " cookies, " + cfNote + ").",
          false
        );
      } catch (err) {
        setStatus(formatNetworkError(cfg.endpoint, err), true);
      }
    });
  });
})();
