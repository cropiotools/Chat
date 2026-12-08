// Verify fingerprint page (S07): computes 40-digit safety number from both identity keys.

import { computeSafetyNumberBlocks, idbSet, syncOwnKeysAndDeviceList } from "./crypto.js";

const grid = document.getElementById("verify-grid");
const btn = document.getElementById("verify-match-btn");
const statusSlot = document.getElementById("verify-status");
const shell = document.querySelector(".shell");

let computedHash = null;
let partnerId = null;

async function initVerify() {
  if (!grid || !shell) return;
  const csrf = shell.dataset.csrf || "";
  const selfId = shell.dataset.accountId;
  const selfDevId = shell.dataset.deviceId;
  partnerId = grid.dataset.partnerId || "";
  if (!partnerId) {
    grid.textContent = "Waiting for partner to join and trust a device.";
    if (btn) btn.disabled = true;
    return;
  }

  const ownKeys = await syncOwnKeysAndDeviceList(csrf, selfId, selfDevId);
  const r = await fetch(`/v1/accounts/${partnerId}/devices`);
  if (!r.ok) return;
  const data = await r.json();
  const partnerDev = (data.devices || []).find((d) => d.state === "trusted");
  if (!partnerDev) {
    grid.textContent = "Partner has no trusted device yet.";
    if (btn) btn.disabled = true;
    return;
  }

  const { blocks, fingerprintHash } = await computeSafetyNumberBlocks(
    ownKeys.identityPub,
    partnerDev.public_identity_key
  );
  computedHash = fingerprintHash;
  grid.textContent = "";
  for (const blk of blocks) {
    const li = document.createElement("li");
    const code = document.createElement("code");
    code.textContent = blk;
    li.appendChild(code);
    grid.appendChild(li);
  }
}

if (btn) {
  btn.addEventListener("click", async () => {
    if (!computedHash || !partnerId) return;
    await idbSet("e2ee", `verified:${partnerId}`, computedHash);
    if (statusSlot) {
      statusSlot.textContent = "Fingerprint marked as verified on this device.";
    }
    setTimeout(() => window.location.assign("/chat"), 500);
  });
}

initVerify();
