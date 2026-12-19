// Settings page (S15): discreet mode, theme, idle lock timeout, and disappearing messages.

import { loadPrefs, savePrefs } from "./session_ui.js?v=20261214e";

const hideToggle = document.getElementById("set-hide");
const blurToggle = document.getElementById("set-blur");
const titleToggle = document.getElementById("set-title");
const hideNamesToggle = document.getElementById("set-hidenames");
const lastSeenToggle = document.getElementById("set-last-seen");
const logsBox = document.getElementById("last-seen-logs-box");
const logsFilter = document.getElementById("last-seen-filter");
const logsRefreshBtn = document.getElementById("last-seen-refresh-btn");
const logsStatusEl = document.getElementById("last-seen-logs-status");
const logsListEl = document.getElementById("last-seen-logs-list");
const notifToggle = document.getElementById("set-notif");
const notifSoundToggle = document.getElementById("set-notifsound");
const autopreviewToggle = document.getElementById("set-autopreview");
const darkToggle = document.getElementById("set-dark");
const lockSelect = document.getElementById("set-lock");
const disappearSelect = document.getElementById("set-disappear");
const statusSlot = document.getElementById("settings-status");
const selfAliasInput = document.getElementById("set-self-alias");
const partnerAliasInput = document.getElementById("set-partner-alias");
const saveAliasesBtn = document.getElementById("save-aliases-btn");
const resetAliasesBtn = document.getElementById("reset-aliases-btn");
const aliasesStatus = document.getElementById("aliases-status");
const enableNotifBtn = document.getElementById("enable-browser-notif");
const notifPermStatus = document.getElementById("notif-perm-status");
const shell = document.querySelector(".shell");

function updateNotifBtnState() {
  if (!enableNotifBtn || !notifPermStatus) return;
  if (!("Notification" in window)) {
    enableNotifBtn.disabled = true;
    enableNotifBtn.textContent = "Unsupported";
    notifPermStatus.textContent = "This browser does not support OS notifications.";
    return;
  }
  const perm = Notification.permission;
  if (perm === "granted") {
    enableNotifBtn.disabled = true;
    enableNotifBtn.textContent = "Enabled";
    notifPermStatus.textContent = "Content-free alerts are enabled on this device.";
  } else if (perm === "denied") {
    enableNotifBtn.disabled = true;
    enableNotifBtn.textContent = "Blocked";
    notifPermStatus.textContent = "Blocked in browser settings. Allow notifications for this site.";
  } else {
    enableNotifBtn.disabled = false;
    enableNotifBtn.textContent = "Enable alerts";
  }
}

async function initSettings() {
  const prefs = await loadPrefs();
  if (hideToggle) hideToggle.checked = prefs.discreetHide;
  if (blurToggle) blurToggle.checked = prefs.discreetBlur;
  if (titleToggle) titleToggle.checked = prefs.neutralTitle;
  if (hideNamesToggle) hideNamesToggle.checked = prefs.hideNames;
  if (selfAliasInput) selfAliasInput.value = prefs.selfAlias || "";
  if (partnerAliasInput) partnerAliasInput.value = prefs.partnerAlias || "";
  if (notifToggle) notifToggle.checked = prefs.quietNotif;
  if (notifSoundToggle) notifSoundToggle.checked = prefs.notifSound;
  if (autopreviewToggle) autopreviewToggle.checked = prefs.autoPreviewImages;
  if (darkToggle) darkToggle.checked = prefs.darkTheme;
  if (lockSelect) lockSelect.value = String(prefs.idleMinutes || 5);
  updateNotifBtnState();
}

hideToggle?.addEventListener("change", () => savePrefs({ discreetHide: hideToggle.checked }));
blurToggle?.addEventListener("change", () => savePrefs({ discreetBlur: blurToggle.checked }));
titleToggle?.addEventListener("change", () => savePrefs({ neutralTitle: titleToggle.checked }));
hideNamesToggle?.addEventListener("change", () => savePrefs({ hideNames: hideNamesToggle.checked }));
lastSeenToggle?.addEventListener("change", async () => {
  const csrf = shell ? shell.dataset.csrf || "" : "";
  const nextVal = Boolean(lastSeenToggle.checked);
  try {
    const r = await fetch("/v1/account/last-seen", {
      method: "POST",
      headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      body: JSON.stringify({ show_last_seen: nextVal }),
    });
    if (!r.ok) {
      lastSeenToggle.checked = !nextVal;
      if (statusSlot) statusSlot.textContent = "Could not update last seen visibility.";
    } else if (statusSlot) {
      statusSlot.textContent = nextVal
        ? "Last seen sharing enabled."
        : "Last seen sharing disabled.";
    }
    if (logsBox?.open) {
      await loadLastSeenLogs();
    }
  } catch (_e) {
    lastSeenToggle.checked = !nextVal;
    if (statusSlot) statusSlot.textContent = "Could not update last seen visibility.";
  }
});

function fmtLogTime(isoStr) {
  try {
    return new Date(isoStr).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  } catch (_e) {
    return "";
  }
}

function fmtDurationBrief(startIso, endIso) {
  const s = new Date(startIso).getTime();
  const e = new Date(endIso).getTime();
  if (!Number.isFinite(s) || !Number.isFinite(e) || e < s) return "";
  const mins = Math.floor((e - s) / 60000);
  if (mins < 1) return "< 1m";
  if (mins < 60) return `${mins}m`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return m ? `${h}h ${m}m` : `${h}h`;
}

async function loadLastSeenLogs() {
  if (!logsListEl || !logsStatusEl) return;
  const mode = logsFilter?.value || "today";
  const tzOffset = new Date().getTimezoneOffset();
  if (!logsListEl.children.length) {
    logsStatusEl.textContent = "Loading last seen logs...";
  }
  try {
    const r = await fetch(`/v1/account/last-seen/logs?mode=${encodeURIComponent(mode)}&tz_offset=${tzOffset}`, {
      cache: "no-store",
    });
    if (!r.ok) {
      logsStatusEl.textContent = "Could not load last seen logs.";
      logsListEl.textContent = "";
      return;
    }
    const data = await r.json();
    logsListEl.textContent = "";
    if (!data.enabled) {
      logsStatusEl.textContent = "Turn on Share last seen above to view partner activity logs.";
      return;
    }
    const who = data.partner_name || "Partner";
    const rows = Array.isArray(data.logs) ? data.logs : [];
    const liveHint = data.partner_online ? "Online now" : "Offline";
    logsStatusEl.textContent = `${who} · ${liveHint} · Auto-deletes after 24 hours`;
    if (rows.length === 0) {
      const emptyLi = document.createElement("li");
      emptyLi.className = "logslist__empty";
      emptyLi.textContent = mode === "today"
        ? "No last seen entries recorded today yet."
        : "No last seen entries recorded in the last 24 hours.";
      logsListEl.appendChild(emptyLi);
      return;
    }
    for (const item of rows) {
      const li = document.createElement("li");
      li.className = `logslist__row${item.active ? " is-active" : ""}`;
      const dot = document.createElement("span");
      dot.className = "logslist__dot";
      dot.setAttribute("aria-hidden", "true");
      const textWrap = document.createElement("div");
      textWrap.className = "logslist__text";
      const mainLine = document.createElement("span");
      mainLine.className = "logslist__main";
      const subLine = document.createElement("span");
      subLine.className = "logslist__sub";
      const onTime = fmtLogTime(item.online_at);
      if (item.active || !item.offline_at) {
        mainLine.textContent = "Online now";
        subLine.textContent = `Came online at ${onTime}`;
      } else {
        const offTime = fmtLogTime(item.offline_at);
        const dur = fmtDurationBrief(item.online_at, item.offline_at);
        mainLine.textContent = `Last seen ${offTime}`;
        subLine.textContent = `Online ${onTime} – ${offTime}${dur ? ` (${dur})` : ""}`;
      }
      textWrap.append(mainLine, subLine);
      li.append(dot, textWrap);
      logsListEl.appendChild(li);
    }
  } catch (_e) {
    logsStatusEl.textContent = "Could not load last seen logs.";
  }
}

logsBox?.addEventListener("toggle", () => {
  if (logsBox.open) loadLastSeenLogs();
});
logsFilter?.addEventListener("change", () => {
  if (logsBox?.open) loadLastSeenLogs();
});
logsRefreshBtn?.addEventListener("click", () => loadLastSeenLogs());
saveAliasesBtn?.addEventListener("click", async () => {
  const selfAlias = (selfAliasInput?.value || "").trim().slice(0, 32);
  const partnerAlias = (partnerAliasInput?.value || "").trim().slice(0, 32);
  await savePrefs({ selfAlias, partnerAlias });
  if (aliasesStatus) aliasesStatus.textContent = "Display names saved for this device.";
});
resetAliasesBtn?.addEventListener("click", async () => {
  if (selfAliasInput) selfAliasInput.value = "";
  if (partnerAliasInput) partnerAliasInput.value = "";
  await savePrefs({ selfAlias: "", partnerAlias: "" });
  if (aliasesStatus) aliasesStatus.textContent = "Display names reset to default.";
});
notifToggle?.addEventListener("change", () => savePrefs({ quietNotif: notifToggle.checked }));
notifSoundToggle?.addEventListener("change", () => savePrefs({ notifSound: notifSoundToggle.checked }));
autopreviewToggle?.addEventListener("change", () => savePrefs({ autoPreviewImages: autopreviewToggle.checked }));
darkToggle?.addEventListener("change", () => savePrefs({ darkTheme: darkToggle.checked }));
enableNotifBtn?.addEventListener("click", async () => {
  if (!("Notification" in window)) return;
  try {
    if ("serviceWorker" in navigator) {
      await navigator.serviceWorker.register("/sw.js").catch(() => null);
    }
    await Notification.requestPermission();
  } catch (_e) {
    // Ignore permission prompt error.
  }
  updateNotifBtnState();
});
lockSelect?.addEventListener("change", () => savePrefs({ idleMinutes: Number(lockSelect.value) }));

disappearSelect?.addEventListener("change", async () => {
  const csrf = shell ? shell.dataset.csrf || "" : "";
  const convId = disappearSelect.dataset.conversationId;
  const r = await fetch(`/v1/conversations/${convId}/disappearing`, {
    method: "POST",
    headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
    body: JSON.stringify({ disappear_after_seconds: Number(disappearSelect.value) }),
  });
  if (statusSlot) {
    statusSlot.textContent = r.ok
      ? "Disappearing message setting updated."
      : "Could not update disappearing message setting.";
  }
});

initSettings();
