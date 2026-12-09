// Phase 3 Devices & Pairing ES module (S10, S11) with automatic WebAuthn step-up.

function showMsg(slot, text, isError = true) {
  if (!slot) return;
  slot.textContent = "";
  if (!text) return;
  const p = document.createElement("p");
  p.className = isError ? "note note--danger" : "note";
  p.textContent = text;
  slot.appendChild(p);
}

function b64uToBuf(b64u) {
  const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
  const bin = atob(b64u.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

function bufToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function getCsrf() {
  const shell = document.querySelector(".shell");
  if (shell) return shell.dataset.csrf || "";
  const card = document.querySelector("[data-csrf]");
  return card ? card.dataset.csrf || "" : "";
}

async function performStepUp() {
  const csrf = getCsrf();
  const optResp = await fetch("/v1/auth/step-up/options", {
    method: "POST",
    headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
  });
  const optBody = await optResp.json().catch(() => ({}));
  if (!optResp.ok) throw new Error(optBody.error || "Could not verify passkey.");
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
  if (!verResp.ok) throw new Error("Passkey verification failed.");
}

async function postWithStepUp(url, payload) {
  const send = async () => {
    const r = await fetch(url, {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    const body = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, body };
  };
  let res = await send();
  if (res.status === 403 && res.body?.step_up_required) {
    await performStepUp();
    res = await send();
  }
  return res;
}

// S10: Approve by 6-digit code + revoke device
const pairApproveForm = document.getElementById("pair-approve-form");
if (pairApproveForm) {
  pairApproveForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const slot = document.getElementById("devices-feedback");
    const code = document.getElementById("pair-code-input").value.trim();
    showMsg(slot, "");
    try {
      const res = await postWithStepUp("/v1/devices/pairing/approve", { code });
      if (!res.ok) return showMsg(slot, res.body.error || "Could not approve device.");
      window.location.reload();
    } catch (err) {
      showMsg(slot, err?.message || "Passkey verification cancelled.");
    }
  });
}

document.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-revoke-device]");
  if (!btn) return;
  const slot = document.getElementById("devices-feedback");
  showMsg(slot, "");
  try {
    const res = await postWithStepUp(`/v1/devices/${btn.dataset.revokeDevice}/revoke`);
    if (!res.ok) return showMsg(slot, res.body.error || "Could not revoke device.");
    window.location.reload();
  } catch (err) {
    showMsg(slot, err?.message || "Passkey verification cancelled.");
  }
});

// S10: Create 5-min setup link for another device & save local passkey on this device
const passkeyLinkBtn = document.getElementById("passkey-link-btn");
const passkeyLinkBox = document.getElementById("passkey-link-box");
const passkeyLinkUrl = document.getElementById("passkey-link-url");
const copyPasskeyLinkBtn = document.getElementById("copy-passkey-link-btn");
const addLocalPasskeyBtn = document.getElementById("add-local-passkey-btn");

passkeyLinkBtn?.addEventListener("click", async () => {
  const slot = document.getElementById("devices-feedback");
  showMsg(slot, "");
  try {
    const res = await postWithStepUp("/v1/devices/passkey-link");
    if (!res.ok) return showMsg(slot, res.body.error || "Could not create setup link.");
    if (passkeyLinkUrl) passkeyLinkUrl.textContent = res.body.enroll_url || "";
    passkeyLinkBox?.classList.remove("is-hidden");
  } catch (err) {
    showMsg(slot, err?.message || "Passkey verification cancelled.");
  }
});

copyPasskeyLinkBtn?.addEventListener("click", async () => {
  const slot = document.getElementById("devices-feedback");
  const urlText = passkeyLinkUrl?.textContent || "";
  if (!urlText) return;
  try {
    await navigator.clipboard.writeText(urlText);
    showMsg(slot, "Setup link copied (valid for 5 minutes).", false);
  } catch (_err) {
    showMsg(slot, "Select and copy the link above.", false);
  }
});

addLocalPasskeyBtn?.addEventListener("click", async () => {
  const slot = document.getElementById("devices-feedback");
  showMsg(slot, "");
  if (!window.PublicKeyCredential) {
    return showMsg(slot, "Passkeys are not supported in this browser.");
  }
  try {
    const optResp = await fetch("/v1/auth/passkeys/options", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    if (!optResp.ok) return showMsg(slot, "Could not start passkey setup.");
    const optBody = await optResp.json();
    const pk = optBody.options;
    pk.challenge = b64uToBuf(pk.challenge);
    pk.user.id = b64uToBuf(pk.user.id);
    if (pk.excludeCredentials) {
      pk.excludeCredentials = pk.excludeCredentials.map((c) => ({ ...c, id: b64uToBuf(c.id) }));
    }
    const cred = await navigator.credentials.create({ publicKey: pk });
    const regResp = await fetch("/v1/auth/passkeys", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        challenge_id: optBody.challenge_id,
        credential: {
          id: cred.id,
          rawId: bufToB64u(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: bufToB64u(cred.response.clientDataJSON),
            attestationObject: bufToB64u(cred.response.attestationObject),
          },
        },
      }),
    });
    const regBody = await regResp.json().catch(() => ({}));
    if (!regResp.ok) return showMsg(slot, regBody.error || "Could not save passkey.");
    showMsg(slot, "Local passkey saved for this device.", false);
  } catch (err) {
    showMsg(slot, err?.message || "Passkey setup cancelled.");
  }
});

// S11: New device pairing code + polling
const codeDisplay = document.getElementById("pair-code-display");
if (codeDisplay) {
  const countdownEl = document.getElementById("pair-countdown");
  const errSlot = document.getElementById("pair-add-error");
  let remSecs = 120;

  async function requestCode() {
    const r = await fetch("/v1/devices/pairing", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
    });
    const body = await r.json().catch(() => ({}));
    if (body.already_trusted) {
      window.location.assign("/chat");
      return;
    }
    if (!r.ok) {
      showMsg(errSlot, body.error || "Could not generate pairing code.");
      return;
    }
    const raw = body.code || "";
    codeDisplay.textContent = raw.length === 6 ? `${raw.slice(0, 3)} ${raw.slice(3)}` : raw;
    remSecs = body.expires_in_seconds || 120;
  }

  requestCode();
  document.getElementById("pair-refresh-btn")?.addEventListener("click", requestCode);
  document.getElementById("pair-signout-btn")?.addEventListener("click", async () => {
    await fetch("/v1/auth/logout", { method: "POST", headers: { "X-CSRF-Token": getCsrf() } });
    window.location.assign("/signin");
  });

  setInterval(async () => {
    remSecs = Math.max(0, remSecs - 1);
    const m = Math.floor(remSecs / 60);
    const s = String(remSecs % 60).padStart(2, "0");
    if (countdownEl) countdownEl.textContent = `Time remaining: ${m}:${s}`;
    if (remSecs % 2 === 0) {
      const sResp = await fetch("/v1/auth/session");
      if (sResp.ok) {
        const sData = await sResp.json();
        if (sData.device?.state === "trusted") window.location.assign("/chat");
      }
    }
  }, 1000);
}
