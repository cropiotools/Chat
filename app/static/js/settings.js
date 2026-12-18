// Settings page (S15): discreet mode, theme, idle lock timeout, and disappearing messages.

import { loadPrefs, savePrefs } from "./session_ui.js?v=20261214e";

const hideToggle = document.getElementById("set-hide");
const blurToggle = document.getElementById("set-blur");
const titleToggle = document.getElementById("set-title");
const hideNamesToggle = document.getElementById("set-hidenames");
const lastSeenToggle = document.getElementById("set-last-seen");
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
  } catch (_e) {
    lastSeenToggle.checked = !nextVal;
    if (statusSlot) statusSlot.textContent = "Could not update last seen visibility.";
  }
});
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
