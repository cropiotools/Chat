// Shared session timer, client idle lock, Esc-twice panic key, discreet blur, and multi-tab sync.

import { idbGet, idbSet } from "./crypto.js";

const channel = "BroadcastChannel" in window ? new BroadcastChannel("duet-session") : null;

export async function loadPrefs() {
  const saved = (await idbGet("prefs", "settings")) || {};
  return {
    discreetHide: saved.discreetHide ?? true,
    discreetBlur: saved.discreetBlur ?? true,
    neutralTitle: saved.neutralTitle ?? false,
    quietNotif: saved.quietNotif ?? false,
    notifSound: saved.notifSound ?? true,
    autoPreviewImages: saved.autoPreviewImages ?? true,
    darkTheme: saved.darkTheme ?? false,
    idleMinutes: saved.idleMinutes ?? 5,
  };
}

export async function savePrefs(partial) {
  const current = await loadPrefs();
  const next = { ...current, ...partial };
  await idbSet("prefs", "settings", next);
  applyPrefs(next);
  return next;
}

export function applyPrefs(prefs) {
  document.documentElement.setAttribute("data-theme", prefs.darkTheme ? "dark" : "light");
  document.title = prefs.neutralTitle ? "Untitled" : "Duet";
  const thread = document.querySelector(".chat-frame");
  if (thread) {
    thread.classList.toggle("veil--off", !prefs.discreetHide);
  }
}

function clearVisibleMessages() {
  for (const el of document.querySelectorAll(".bubble .veil")) {
    el.classList.remove("is-revealed");
  }
}

function triggerLock() {
  clearVisibleMessages();
  if (channel) channel.postMessage({ type: "lock" });
  window.location.assign("/lock");
}

function triggerPanic() {
  clearVisibleMessages();
  if (channel) channel.postMessage({ type: "panic" });
  window.location.assign("/panic");
}

async function initSessionUI() {
  const prefs = await loadPrefs();
  applyPrefs(prefs);

  if (channel) {
    channel.onmessage = (ev) => {
      if (ev.data?.type === "lock") window.location.assign("/lock");
      if (ev.data?.type === "panic") window.location.assign("/panic");
      if (ev.data?.type === "logout") window.location.assign("/signin");
    };
  }

  // Esc twice within 1.2s triggers Panic screen (S09).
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
      const r = await fetch("/v1/auth/session");
      if (r.status === 404) {
        window.location.assign("/signin?state=expired");
        return;
      }
      if (!r.ok) return;
      const body = await r.json();
      idleDeadlineMs = new Date(body.idle_expires_at).getTime();
      const shell = document.querySelector(".shell");
      if (shell && body.csrf_token) shell.dataset.csrf = body.csrf_token;
      const rotCsrf = r.headers.get("X-Rotated-CSRF");
      if (shell && rotCsrf) shell.dataset.csrf = rotCsrf;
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

  window.addEventListener("pageshow", (ev) => {
    if (ev.persisted) refreshSessionTimer();
  });

  await refreshSessionTimer();
  updateCountdownDisplay();
  setInterval(updateCountdownDisplay, 1000);
  setInterval(refreshSessionTimer, 60000);
}

initSessionUI();
