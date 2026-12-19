// Shared session timer, client idle lock, Esc-twice panic key, discreet blur, and multi-tab sync.

import { idbGet, idbSet } from "./crypto.js";

const channel = "BroadcastChannel" in window ? new BroadcastChannel("duet-session") : null;
let inflightCsrfRefresh = null;

export function syncCsrfToken(token) {
  const next = String(token || "").trim();
  if (!next) return "";
  const shell = document.querySelector(".shell");
  if (shell && shell.dataset.csrf !== next) {
    shell.dataset.csrf = next;
    if (channel) channel.postMessage({ type: "csrf", csrf: next });
  }
  return next;
}

export function syncCsrfFromResponse(resp) {
  const rot = resp?.headers?.get?.("X-Rotated-CSRF");
  if (rot) syncCsrfToken(rot);
}

export async function refreshSessionCsrf() {
  if (!inflightCsrfRefresh) {
    inflightCsrfRefresh = (async () => {
      try {
        const r = await fetch("/v1/auth/session", { cache: "no-store" });
        if (r.status === 404) {
          window.location.replace("/signin?state=expired");
          return "";
        }
        if (!r.ok) return "";
        const body = await r.json().catch(() => ({}));
        if (body.locked) {
          window.location.replace("/lock");
          return "";
        }
        const rot = r.headers.get("X-Rotated-CSRF");
        return syncCsrfToken(rot || body.csrf_token || "");
      } catch (_e) {
        return "";
      } finally {
        inflightCsrfRefresh = null;
      }
    })();
  }
  return inflightCsrfRefresh;
}

export async function csrfFetch(url, options = {}) {
  const shell = document.querySelector(".shell");
  const buildHeaders = (csrf) => ({
    ...(options.headers || {}),
    "X-CSRF-Token": csrf,
  });
  let resp = await fetch(url, {
    ...options,
    headers: buildHeaders(shell?.dataset?.csrf || ""),
  });
  syncCsrfFromResponse(resp);
  if (resp.status === 403 && !options._csrfRetried && !options.keepalive) {
    const err = await resp.clone().json().catch(() => ({}));
    if (
      err &&
      !err.step_up_required &&
      !err.locked &&
      String(err.error || "").toLowerCase().includes("csrf")
    ) {
      const fresh = await refreshSessionCsrf();
      if (fresh) {
        resp = await fetch(url, {
          ...options,
          _csrfRetried: true,
          headers: buildHeaders(fresh),
        });
        syncCsrfFromResponse(resp);
      }
    }
  }
  return resp;
}

export async function loadPrefs() {
  const saved = (await idbGet("prefs", "settings")) || {};
  return {
    discreetHide: saved.discreetHide ?? true,
    discreetBlur: saved.discreetBlur ?? true,
    neutralTitle: saved.neutralTitle ?? false,
    hideNames: saved.hideNames ?? false,
    selfAlias: saved.selfAlias ?? "",
    partnerAlias: saved.partnerAlias ?? "",
    quietNotif: saved.quietNotif ?? false,
    notifSound: saved.notifSound ?? true,
    autoPreviewImages: saved.autoPreviewImages ?? true,
    darkTheme: saved.darkTheme ?? false,
    idleMinutes: saved.idleMinutes ?? 5,
  };
}

export function resolveDisplayName(isSelf, realName, prefs) {
  if (prefs && prefs.hideNames) {
    return isSelf ? "You" : "Contact";
  }
  const custom = isSelf
    ? String(prefs?.selfAlias || "").trim()
    : String(prefs?.partnerAlias || "").trim();
  return custom || realName || (isSelf ? "You" : "Contact");
}

function avatarChar(name, prefs) {
  if (prefs && prefs.hideNames) return "•";
  const clean = String(name || "").trim();
  return clean ? clean.slice(0, 1).toUpperCase() : "?";
}

export async function savePrefs(partial) {
  const current = await loadPrefs();
  const next = { ...current, ...partial };
  await idbSet("prefs", "settings", next);
  applyPrefs(next);
  if (channel) channel.postMessage({ type: "prefs" });
  return next;
}

export function applyPrefs(prefs) {
  document.documentElement.setAttribute("data-theme", prefs.darkTheme ? "dark" : "light");
  document.title = prefs.neutralTitle ? "Untitled" : "Duet";
  const thread = document.querySelector(".chat-frame");
  if (thread) {
    thread.classList.toggle("veil--off", !prefs.discreetHide);
  }

  const shellEl = document.querySelector(".shell");
  const realSelf = shellEl?.dataset?.displayName || "";
  if (realSelf) {
    const selfLabel = resolveDisplayName(true, realSelf, prefs);
    const selfChar = avatarChar(selfLabel, prefs);
    const shellName = document.getElementById("shell-profile-name");
    const shellAv = document.getElementById("shell-avatar");
    if (shellName) shellName.textContent = selfLabel;
    if (shellAv) shellAv.textContent = selfChar;
    const setName = document.getElementById("settings-profile-name");
    const setAv = document.getElementById("settings-profile-avatar");
    if (setName) setName.textContent = selfLabel;
    if (setAv) setAv.textContent = selfChar;
  }

  const partnerNameEl = document.getElementById("chat-partner-name");
  const partnerAvEl = document.getElementById("chat-partner-avatar");
  if (partnerNameEl) {
    const realPartner = partnerNameEl.dataset.realName || "";
    if (realPartner) {
      const pLabel = resolveDisplayName(false, realPartner, prefs);
      partnerNameEl.textContent = pLabel;
      if (partnerAvEl) partnerAvEl.textContent = avatarChar(pLabel, prefs);
    }
  }
}

function clearVisibleMessages() {
  for (const el of document.querySelectorAll(".bubble .veil")) {
    el.classList.remove("is-revealed");
  }
}

function readShellCsrf() {
  const shell = document.querySelector(".shell");
  return shell?.dataset.csrf || document.getElementById("sidebar-logout-btn")?.dataset.csrf || "";
}

async function postServerLock() {
  try {
    let csrf = readShellCsrf();
    if (!csrf) {
      const s = await fetch("/v1/auth/session", { cache: "no-store" });
      if (s.ok) {
        const d = await s.json().catch(() => ({}));
        csrf = d.csrf_token || "";
      }
    }
    if (!csrf) return;
    await Promise.race([
      fetch("/v1/auth/lock", {
        method: "POST",
        keepalive: true,
        headers: { "X-CSRF-Token": csrf },
      }).catch(() => null),
      new Promise((resolve) => setTimeout(resolve, 250)),
    ]);
  } catch (_e) {
    // Ignore offline lock POST errors; client still navigates immediately.
  }
}

async function triggerLock() {
  clearVisibleMessages();
  document.body.classList.add("window-blurred");
  if (channel) channel.postMessage({ type: "lock" });
  await postServerLock();
  window.location.replace("/lock");
}

async function triggerPanic() {
  clearVisibleMessages();
  document.body.classList.add("window-blurred");
  if (channel) channel.postMessage({ type: "panic" });
  await postServerLock();
  window.location.replace("/panic");
}

async function initSessionUI() {
  if (window.__duetSessionUiInit) return;
  window.__duetSessionUiInit = true;
  const prefs = await loadPrefs();
  applyPrefs(prefs);

  if (channel) {
    channel.onmessage = async (ev) => {
      if (ev.data?.type === "lock") window.location.replace("/lock");
      if (ev.data?.type === "panic") window.location.replace("/panic");
      if (ev.data?.type === "logout") window.location.replace("/signin");
      if (ev.data?.type === "prefs") applyPrefs(await loadPrefs());
      if (ev.data?.type === "csrf" && ev.data.csrf) {
        const shell = document.querySelector(".shell");
        if (shell) shell.dataset.csrf = ev.data.csrf;
      }
    };
  }

  // Esc twice within 1.2s triggers Panic screen (S09) on laptop/desktop.
  let lastEsc = 0;
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      const now = Date.now();
      if (now - lastEsc < 1200) {
        ev.preventDefault();
        triggerPanic();
      }
      lastEsc = now;
    }
  });

  // Mobile (Option A): double-tap header or empty thread background -> close keyboard & open Panic screen.
  const isMobileTouch = () => window.matchMedia("(max-width: 900px), (pointer: coarse)").matches;
  let tapDownX = 0;
  let tapDownY = 0;
  let lastTapAt = 0;
  let lastTapX = 0;
  let lastTapY = 0;
  document.addEventListener(
    "pointerdown",
    (ev) => {
      tapDownX = ev.clientX || 0;
      tapDownY = ev.clientY || 0;
    },
    { passive: true },
  );
  document.addEventListener(
    "pointerup",
    (ev) => {
      if (!isMobileTouch()) return;
      if (ev.pointerType && ev.pointerType !== "touch" && window.innerWidth > 900) return;
      if (ev.button !== undefined && ev.button !== 0) return;
      const upX = ev.clientX || 0;
      const upY = ev.clientY || 0;
      // Ignore drags/scrolls.
      if (Math.abs(upX - tapDownX) > 14 || Math.abs(upY - tapDownY) > 14) {
        lastTapAt = 0;
        return;
      }
      const target = ev.target;
      if (!target || typeof target.closest !== "function") return;
      if (target.closest("button, a, input, textarea, select, label, [role='button'], .msg, .composer, .calloverlay, .modal, .sheet, .pinbar")) {
        lastTapAt = 0;
        return;
      }
      if (!target.closest(".chatbar, .mobile-sessionbar, .topbar, .thread")) {
        lastTapAt = 0;
        return;
      }
      const now = Date.now();
      if (lastTapAt && now - lastTapAt <= 420 && Math.abs(upX - lastTapX) <= 32 && Math.abs(upY - lastTapY) <= 32) {
        lastTapAt = 0;
        if (document.activeElement && typeof document.activeElement.blur === "function") {
          document.activeElement.blur();
        }
        triggerPanic();
        return;
      }
      lastTapAt = now;
      lastTapX = upX;
      lastTapY = upY;
    },
    { passive: true },
  );

  // Blur thread immediately when window loses focus if discreetBlur is on.
  window.addEventListener("blur", async () => {
    const p = await loadPrefs();
    if (p.discreetBlur) {
      document.body.classList.add("window-blurred");
      clearVisibleMessages();
    }
  });
  window.addEventListener("focus", () => {
    document.body.classList.remove("window-blurred");
    refreshSessionTimer();
  });

  const handleLock = () => triggerLock();
  const lockBtn = document.getElementById("lock-now-btn");
  if (lockBtn) lockBtn.addEventListener("click", handleLock);
  const mobileLock = document.getElementById("mobile-lock-btn");
  if (mobileLock) mobileLock.addEventListener("click", handleLock);
  for (const el of document.querySelectorAll(".js-lock-btn")) {
    el.addEventListener("click", handleLock);
  }

  const handleLogout = async () => {
    const shell = document.querySelector(".shell");
    const csrf = shell?.dataset.csrf || document.getElementById("sidebar-logout-btn")?.dataset.csrf || "";
    await fetch("/v1/auth/logout", { method: "POST", headers: { "X-CSRF-Token": csrf } });
    if (channel) channel.postMessage({ type: "logout" });
    window.location.assign("/signin");
  };
  const logoutBtn = document.getElementById("sidebar-logout-btn");
  if (logoutBtn) logoutBtn.addEventListener("click", handleLogout);
  for (const el of document.querySelectorAll(".js-logout-btn")) {
    el.addEventListener("click", handleLogout);
  }

  // Client idle lock timer.
  let idleHandle = null;
  const resetIdle = async () => {
    if (idleHandle) clearTimeout(idleHandle);
    const p = await loadPrefs();
    idleHandle = setTimeout(triggerLock, Number(p.idleMinutes || 5) * 60 * 1000);
  };
  for (const evt of ["pointerdown", "keydown", "scroll"]) {
    document.addEventListener(evt, resetIdle, { passive: true });
  }
  resetIdle();

  // Server session countdown polling (on load, focus, and every 60s).
  let idleDeadlineMs = null;
  async function refreshSessionTimer() {
    try {
      const r = await fetch("/v1/auth/session", { cache: "no-store" });
      if (r.status === 404) {
        window.location.replace("/signin?state=expired");
        return;
      }
      if (!r.ok) return;
      const body = await r.json();
      if (body.locked) {
        clearVisibleMessages();
        document.body.classList.add("window-blurred");
        window.location.replace("/lock");
        return;
      }
      idleDeadlineMs = new Date(body.idle_expires_at).getTime();
      const rotCsrf = r.headers.get("X-Rotated-CSRF");
      syncCsrfToken(rotCsrf || body.csrf_token || "");
    } catch (_e) {
      // Offline handled by chat UI banner.
    }
  }

  function updateCountdownDisplay() {
    if (!idleDeadlineMs) return;
    const rem = Math.max(0, Math.floor((idleDeadlineMs - Date.now()) / 1000));
    const mins = String(Math.floor(rem / 60)).padStart(2, "0");
    const secs = String(rem % 60).padStart(2, "0");
    const text = `${mins}:${secs}`;
    const el = document.getElementById("session-timer-text");
    if (el) el.textContent = text;
    for (const node of document.querySelectorAll(".js-session-timer")) {
      node.textContent = text;
    }
    const box = document.getElementById("session-timer");
    if (box) box.classList.toggle("timer--warn", rem <= 120);
    for (const b of document.querySelectorAll(".js-timer-box")) {
      b.classList.toggle("timer--warn", rem <= 120);
    }
    if (rem === 0) window.location.assign("/signin?state=expired");
  }

  window.addEventListener("pagehide", () => {
    clearVisibleMessages();
    document.body.classList.add("window-blurred");
  });
  window.addEventListener("pageshow", async (ev) => {
    const navEntry = performance.getEntriesByType?.("navigation")?.[0];
    const isHistoryNav = Boolean(ev.persisted || navEntry?.type === "back_forward");
    if (isHistoryNav) {
      clearVisibleMessages();
      document.body.classList.add("window-blurred");
      await refreshSessionTimer();
      document.body.classList.remove("window-blurred");
    } else {
      refreshSessionTimer();
    }
  });
  window.addEventListener("duet:session-activity", () => {
    refreshSessionTimer();
  });

  await refreshSessionTimer();
  updateCountdownDisplay();
  setInterval(updateCountdownDisplay, 1000);
  setInterval(refreshSessionTimer, 60000);
}

initSessionUI();
