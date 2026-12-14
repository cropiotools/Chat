// Lock screen (S08): passkey or passphrase unlock without leaking names or chat content.

import { deriveVaultSecrets, fromB64u } from "./crypto.js";

const btn = document.getElementById("unlock-btn");
const ppForm = document.getElementById("unlock-passphrase-form");
const ppInput = document.getElementById("unlock-passphrase");
const ppBtn = document.getElementById("unlock-passphrase-btn");
const errSlot = document.getElementById("lock-error");

function b64uToBuf(b64u) {
  return fromB64u(b64u).buffer;
}

function bufToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function getSessionInfo() {
  const sResp = await fetch("/v1/auth/session", { cache: "no-store" });
  if (sResp.status === 404) {
    window.location.replace("/signin?state=expired");
    return null;
  }
  return sResp.json();
}

async function getSessionCsrf() {
  const sData = await getSessionInfo();
  return sData ? sData.csrf_token : null;
}

async function enforceServerLock() {
  try {
    const sData = await getSessionInfo();
    if (!sData || !sData.csrf_token || sData.locked) return;
    await fetch("/v1/auth/lock", {
      method: "POST",
      keepalive: true,
      headers: { "X-CSRF-Token": sData.csrf_token },
    });
  } catch (_e) {
    // Ignore transient errors while offline.
  }
}

enforceServerLock();
window.addEventListener("pageshow", () => {
  enforceServerLock();
});

if (btn) {
  btn.addEventListener("click", async () => {
    if (errSlot) errSlot.textContent = "";
    try {
      const csrf = await getSessionCsrf();
      if (!csrf) return;
      const optResp = await fetch("/v1/auth/step-up/options", {
        method: "POST",
        headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      });
      const optBody = await optResp.json();
      const pk = optBody.options;
      pk.challenge = b64uToBuf(pk.challenge);
      if (pk.allowCredentials) {
        pk.allowCredentials = pk.allowCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) }));
      }
      const cred = await navigator.credentials.get({ publicKey: pk });
      const verResp = await fetch("/v1/auth/step-up", {
        method: "POST",
        headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge_id: optBody.challenge_id,
          credential: {
            id: cred.id,
            rawId: bufToB64u(cred.rawId),
            type: cred.type,
            response: {
              authenticatorData: bufToB64u(cred.response.authenticatorData),
              clientDataJSON: bufToB64u(cred.response.clientDataJSON),
              signature: bufToB64u(cred.response.signature),
              userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
            },
          },
        }),
      });
      if (verResp.ok) {
        window.location.replace("/chat");
      } else if (errSlot) {
        errSlot.textContent = "Unlock failed.";
      }
    } catch (_e) {
      if (errSlot) errSlot.textContent = "Passkey unlock was cancelled.";
    }
  });
}

if (ppForm && ppInput) {
  ppForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (errSlot) errSlot.textContent = "";
    const pass = ppInput.value;
    if (!pass) {
      if (errSlot) errSlot.textContent = "Enter your master passphrase.";
      return;
    }
    if (ppBtn) ppBtn.disabled = true;
    try {
      const csrf = await getSessionCsrf();
      if (!csrf) return;
      const pResp = await fetch("/v1/auth/unlock/params", {
        method: "POST",
        headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      });
      const pData = await pResp.json().catch(() => ({}));
      if (!pResp.ok || !pData.has_vault || !pData.kdf_salt) {
        if (errSlot) errSlot.textContent = "Passphrase unlock is not set up on this account.";
        return;
      }
      const { authProofB64 } = await deriveVaultSecrets(pass, fromB64u(pData.kdf_salt));
      const vResp = await fetch("/v1/auth/unlock/passphrase", {
        method: "POST",
        headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
        body: JSON.stringify({ auth_proof: authProofB64 }),
      });
      if (vResp.ok) {
        ppInput.value = "";
        window.location.replace("/chat");
        return;
      }
      const errData = await vResp.json().catch(() => ({}));
      if (errSlot) errSlot.textContent = errData.error || "Passphrase did not match.";
    } catch (_e) {
      if (errSlot) errSlot.textContent = "Could not verify passphrase.";
    } finally {
      if (ppBtn) ppBtn.disabled = false;
    }
  });
}
