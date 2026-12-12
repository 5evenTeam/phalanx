/* Phalanx cookie notice — one essential preference, no third-party storage. */
(function () {
  "use strict";

  const KEY = "phalanx_consent_v1";
  const COOKIE = "phalanx_consent";
  const MAX_AGE = 60 * 60 * 24 * 180;

  const script = document.currentScript;
  const base = script
    ? new URL("../", script.src)
    : new URL("./", window.location.href);
  const privacyUrl = new URL("privacy.html", base).toString();
  const cookiePath = base.pathname || "/";

  function readCookie() {
    try {
      const prefix = COOKIE + "=";
      const parts = document.cookie ? document.cookie.split("; ") : [];
      for (const part of parts) {
        if (part.indexOf(prefix) === 0) {
          return decodeURIComponent(part.slice(prefix.length));
        }
      }
    } catch {
      /* file:// and hardened contexts may block document.cookie */
    }
    return null;
  }

  function writeCookie(value) {
    try {
      const secure = window.location.protocol === "https:" ? "; Secure" : "";
      document.cookie =
        COOKIE +
        "=" +
        encodeURIComponent(value) +
        "; Max-Age=" +
        MAX_AGE +
        "; Path=" +
        cookiePath +
        "; SameSite=Lax" +
        secure;
    } catch {
      /* localStorage remains the fallback */
    }
  }

  function readStored() {
    try {
      const raw = window.localStorage.getItem(KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && (parsed.choice === "all" || parsed.choice === "essential")) {
          return parsed.choice;
        }
      }
    } catch {
      /* ignore */
    }
    const cookie = readCookie();
    return cookie === "all" || cookie === "essential" ? cookie : null;
  }

  function store(choice) {
    const record = { choice: choice, ts: new Date().toISOString() };
    try {
      window.localStorage.setItem(KEY, JSON.stringify(record));
    } catch {
      /* cookie is the fallback */
    }
    writeCookie(choice);
    window.dispatchEvent(
      new CustomEvent("phalanx:consent", { detail: record })
    );
  }

  function clear() {
    try {
      window.localStorage.removeItem(KEY);
    } catch {
      /* ignore */
    }
    try {
      document.cookie =
        COOKIE + "=; Max-Age=0; Path=" + cookiePath + "; SameSite=Lax";
    } catch {
      /* ignore */
    }
  }

  let banner = null;

  function removeBanner() {
    if (!banner) return;
    banner.remove();
    banner = null;
  }

  function showBanner() {
    if (banner) return;
    banner = document.createElement("aside");
    banner.className = "cookie-banner";
    banner.setAttribute("role", "region");
    banner.setAttribute("aria-label", "Cookie notice");
    banner.innerHTML =
      '<h2>Cookies, without the tracking.</h2>' +
      '<p>This site stores one essential first-party choice so the notice ' +
      'does not reappear. There are no analytics, advertising, or ' +
      'third-party trackers. <a href="' +
      privacyUrl +
      '">Read the cookie policy</a>.</p>' +
      '<div class="cookie-actions">' +
      '<button class="btn btn-primary" type="button" data-consent="all">Accept</button>' +
      '<button class="btn btn-ghost" type="button" data-consent="essential">Essential only</button>' +
      "</div>" +
      '<p class="cookie-fine">Both choices store only the notice preference. ' +
      "You can reopen this control from the footer.</p>";

    banner.addEventListener("click", function (event) {
      const button = event.target.closest("[data-consent]");
      if (!button) return;
      store(button.getAttribute("data-consent"));
      removeBanner();
    });

    document.body.appendChild(banner);
    const first = banner.querySelector("button");
    if (first) first.focus({ preventScroll: true });
  }

  function init() {
    if (!readStored()) {
      showBanner();
    }

    document.querySelectorAll("[data-cookie-settings]").forEach(function (node) {
      node.addEventListener("click", function (event) {
        event.preventDefault();
        clear();
        removeBanner();
        showBanner();
      });
    });
  }

  window.PhalanxConsent = {
    get: readStored,
    reset: function () {
      clear();
      removeBanner();
      showBanner();
    },
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
