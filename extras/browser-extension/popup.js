(function () {
  "use strict";
  const ext = typeof browser !== "undefined" ? browser : chrome;

  function setStatus(text) {
    document.getElementById("status").textContent = text;
  }

  function storageGet(keys) {
    return new Promise((resolve) => {
      const res = ext.storage.local.get(keys, (items) => resolve(items || {}));
      if (res && typeof res.then === "function") res.then(resolve);
    });
  }

  function storageSet(obj) {
    return new Promise((resolve) => {
      const res = ext.storage.local.set(obj, () => resolve());
      if (res && typeof res.then === "function") res.then(resolve);
    });
  }

  function queryActiveTab() {
    return new Promise((resolve) => {
      const res = ext.tabs.query({ active: true, currentWindow: true }, (tabs) => resolve(tabs || []));
      if (res && typeof res.then === "function") res.then(resolve);
    });
  }

  function getCookies(url) {
    return new Promise((resolve) => {
      const res = ext.cookies.getAll({ url }, (cookies) => resolve(cookies || []));
      if (res && typeof res.then === "function") res.then(resolve);
    });
  }

  function detectFamily() {
    const ua = (navigator.userAgent || "").toLowerCase();
    if (ua.includes("edg/")) return "edge";
    if (ua.includes("firefox/")) return "firefox";
    if (ua.includes("android") && ua.includes("chrome/")) return "chrome_android";
    return "chrome";
  }

  document.addEventListener("DOMContentLoaded", async () => {
    const saved = await storageGet(["gc_endpoint", "gc_token"]);
    if (saved.gc_endpoint) document.getElementById("endpoint").value = saved.gc_endpoint;
    if (saved.gc_token) document.getElementById("token").value = saved.gc_token;

    document.getElementById("sync-btn").addEventListener("click", async () => {
      const endpoint = document.getElementById("endpoint").value.trim().replace(/\/+$/, "");
      const token = document.getElementById("token").value.trim();
      if (!endpoint) {
        setStatus("Enter your Gatecrasher base URL.");
        return;
      }
      await storageSet({ gc_endpoint: endpoint, gc_token: token });

      const tabs = await queryActiveTab();
      const tab = tabs[0];
      if (!tab || !tab.url || !/^https?:\/\//i.test(tab.url)) {
        setStatus("Active tab must be an http/https page.");
        return;
      }

      setStatus("Reading cookies...");
      const rawCookies = await getCookies(tab.url);
      const cookies = rawCookies.map((c) => ({
        name: c.name,
        value: c.value,
        domain: c.domain,
        path: c.path || "/",
        expires: c.expirationDate ? Math.floor(c.expirationDate) : 0,
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        sameSite: c.sameSite || ""
      }));

      const headers = { "Content-Type": "application/json" };
      if (token) {
        headers["X-Gatecrasher-Token"] = token;
        headers["X-Gatecrasher-Pin"] = token;
      }

      try {
        const uaData = navigator.userAgentData || {};
        const secChUaPlatform = uaData.platform ? '"' + uaData.platform + '"' : "";
        const secChUaMobile = typeof uaData.mobile === "boolean" ? (uaData.mobile ? "?1" : "?0") : "";
        const resp = await fetch(endpoint + "/api/v1/tokens/import", {
          method: "POST",
          headers,
          body: JSON.stringify({
            url: tab.url,
            cookies,
            userAgent: navigator.userAgent || "",
            browserFamily: detectFamily(),
            secChUaPlatform,
            secChUaMobile,
            source: "extension"
          })
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          setStatus("Error: " + (data.message || resp.status));
          return;
        }
        setStatus("Synced " + data.domain + " (" + data.cookie_count + " cookies).");
      } catch (err) {
        setStatus("Network error: " + err.message);
      }
    });
  });
})();
