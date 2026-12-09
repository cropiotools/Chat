// Settings page (S15): discreet mode, theme, idle lock timeout, and disappearing messages.

import { loadPrefs, savePrefs } from "./session_ui.js";

const hideToggle = document.getElementById("set-hide");
const blurToggle = document.getElementById("set-blur");
const titleToggle = document.getElementById("set-title");
const notifToggle = document.getElementById("set-notif");
const autopreviewToggle = document.getElementById("set-autopreview");
const darkToggle = document.getElementById("set-dark");
const lockSelect = document.getElementById("set-lock");
const disappearSelect = document.getElementById("set-disappear");
const statusSlot = document.getElementById("settings-status");
const shell = document.querySelector(".shell");

async function initSettings() {
  const prefs = await loadPrefs();
  if (hideToggle) hideToggle.checked = prefs.discreetHide;
  if (blurToggle) blurToggle.checked = prefs.discreetBlur;
  if (titleToggle) titleToggle.checked = prefs.neutralTitle;
  if (notifToggle) notifToggle.checked = prefs.quietNotif;
  if (autopreviewToggle) autopreviewToggle.checked = prefs.autoPreviewImages;
  if (darkToggle) darkToggle.checked = prefs.darkTheme;
  if (lockSelect) lockSelect.value = String(prefs.idleMinutes || 5);
}

hideToggle?.addEventListener("change", () => savePrefs({ discreetHide: hideToggle.checked }));
blurToggle?.addEventListener("change", () => savePrefs({ discreetBlur: blurToggle.checked }));
titleToggle?.addEventListener("change", () => savePrefs({ neutralTitle: titleToggle.checked }));
notifToggle?.addEventListener("change", () => savePrefs({ quietNotif: notifToggle.checked }));
autopreviewToggle?.addEventListener("change", () => savePrefs({ autoPreviewImages: autopreviewToggle.checked }));
darkToggle?.addEventListener("change", () => savePrefs({ darkTheme: darkToggle.checked }));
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
