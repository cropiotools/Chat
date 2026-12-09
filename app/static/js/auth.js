// Phase 1A Auth ES module: Passkey enrollment, Sign in, Join, Setup, Sign out.
// Renders all messages with textContent only; stores keys in IndexedDB (never web storage).

import {
  decryptAccountVault,
  deriveVaultSecrets,
  ensureE2EEKeys,
  fromB64u,
  idbGet,
  idbSet,
} from "./crypto.js";

function showMessage(slot, text, isError = true) {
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

async function getOrCreateDeviceKeyRecord() {
  const e2ee = await ensureE2EEKeys();
  const existing = await idbGet("device", "current");
  if (existing && existing.privateKey && existing.publicKeyB64) {
    if (existing.identityPubB64 !== e2ee.identityPub) {
      existing.identityPubB64 = e2ee.identityPub;
      existing.deviceId = null;
      existing.accountName = null;
      await idbSet("device", "current", existing);
    }
    return existing;
  }

  let pair;
  let alg;
  try {
    pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    alg = "Ed25519";
  } catch (_err) {
    pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign", "verify"]
    );
    alg = "ECDSA";
  }

  const rawPub = await crypto.subtle.exportKey("raw", pair.publicKey);
  const record = {
    alg,
    privateKey: pair.privateKey,
    publicKeyB64: bufToB64u(rawPub),
    identityPubB64: e2ee.identityPub,
    deviceId: null,
  };
  await idbSet("device", "current", record);
  return record;
}

async function signChallengeWithDeviceKey(record, challengeBuf) {
  const params =
    record.alg === "Ed25519"
      ? { name: "Ed25519" }
      : { name: "ECDSA", hash: "SHA-256" };
  const sig = await crypto.subtle.sign(params, record.privateKey, challengeBuf);
  return bufToB64u(sig);
}

async function performPasskeyLogin(displayName, { forceNewDevice = false } = {}) {
  if (window.location.hostname === "127.0.0.1") {
    throw new Error("Open http://localhost:5000 instead of 127.0.0.1 for passkeys.");
  }
  if (!window.PublicKeyCredential) {
    throw new Error("Passkeys are not supported in this browser.");
  }

  const devRec = await getOrCreateDeviceKeyRecord();
  const normName = (displayName || "").trim().toLowerCase();
  if (forceNewDevice && devRec.deviceId) {
    devRec.deviceId = null;
    devRec.accountName = null;
    await idbSet("device", "current", devRec);
  }
  if (devRec.deviceId && devRec.accountName && normName && devRec.accountName !== normName) {
    throw new Error(
      `This browser already holds keys for "${devRec.accountName}". Open a separate browser profile or Incognito window for "${displayName}".`
    );
  }

  const optResp = await fetch("/v1/auth/login/options", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ display_name: displayName }),
  });
  const optBody = await optResp.json().catch(() => ({}));
  if (!optResp.ok) {
    const fallback =
      optResp.status === 429
        ? "Too many attempts. Try again in 5 minutes."
        : "Sign-in request failed. Please try again.";
    throw new Error(optBody.error || fallback);
  }

  const pk = optBody.options;
  const challengeBuf = b64uToBuf(pk.challenge);
  pk.challenge = challengeBuf;
  if (pk.allowCredentials) {
    pk.allowCredentials = pk.allowCredentials.map((c) => ({
      ...c,
      id: b64uToBuf(c.id),
    }));
  }

  const cred = await navigator.credentials.get({ publicKey: pk });
  const deviceSigB64 = await signChallengeWithDeviceKey(devRec, challengeBuf);

  const payload = {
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
    device_signature: deviceSigB64,
  };

  if (devRec.deviceId) {
    payload.device_id = devRec.deviceId;
  } else {
    payload.public_identity_key = devRec.identityPubB64;
    payload.public_device_key = devRec.publicKeyB64;
  }

  const loginResp = await fetch("/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const loginBody = await loginResp.json().catch(() => ({}));
  if (!loginResp.ok) {
    if (loginResp.status === 401 && payload.device_id) {
      devRec.deviceId = null;
      devRec.accountName = null;
      await idbSet("device", "current", devRec);
      throw new Error("Saved device binding was reset or revoked. Click Sign in with passkey again to re-verify this browser.");
    }
    throw new Error(loginBody.error || "We could not sign you in.");
  }

  if (loginBody.device_id && (devRec.deviceId !== loginBody.device_id || (normName && devRec.accountName !== normName))) {
    devRec.deviceId = loginBody.device_id;
    if (normName) devRec.accountName = normName;
    await idbSet("device", "current", devRec);
  }
  return loginBody;
}

const joinForm = document.getElementById("join-form");
if (joinForm) {
  joinForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errSlot = document.getElementById("join-error");
    const btn = document.getElementById("join-btn");
    const name = document.getElementById("join-name").value.trim();
    const token = document.getElementById("join-token").value.trim();
    showMessage(errSlot, "");
    btn.disabled = true;
    try {
      const resp = await fetch("/v1/invitations/redeem", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ display_name: name, invite_token: token }),
      });
      const body = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        showMessage(errSlot, body.error || "Could not complete request.");
        return;
      }
      window.location.assign(body.redirect || "/waiting");
    } finally {
      btn.disabled = false;
    }
  });
}

const enrollForm = document.getElementById("enroll-form");
if (enrollForm) {
  enrollForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errSlot = document.getElementById("enroll-error");
    const btn = document.getElementById("enroll-btn");
    const name = document.getElementById("enroll-name").value.trim();
    const token = document.getElementById("enroll-token").value.trim();
    showMessage(errSlot, "");
    if (window.location.hostname === "127.0.0.1") {
      showMessage(errSlot, "Open http://localhost:5000 instead of 127.0.0.1 for passkeys.");
      return;
    }
    if (!window.PublicKeyCredential) {
      showMessage(errSlot, "Passkeys are not supported in this browser.");
      return;
    }
    btn.disabled = true;
    try {
      const optResp = await fetch("/v1/auth/passkeys/options", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enrollment_token: token }),
      });
      if (!optResp.ok) {
        showMessage(errSlot, "Token is invalid, expired, or account is not approved yet.");
        return;
      }
      const optBody = await optResp.json();
      const pk = optBody.options;
      pk.challenge = b64uToBuf(pk.challenge);
      pk.user.id = b64uToBuf(pk.user.id);
      if (pk.excludeCredentials) {
        pk.excludeCredentials = pk.excludeCredentials.map((c) => ({
          ...c,
          id: b64uToBuf(c.id),
        }));
      }
      const cred = await navigator.credentials.create({ publicKey: pk });
      const regResp = await fetch("/v1/auth/passkeys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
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
      if (!regResp.ok) {
        showMessage(errSlot, regBody.error || "Could not save passkey.");
        return;
      }
      try {
        const loginBody = await performPasskeyLogin(regBody.display_name || name, {
          forceNewDevice: true,
        });
        window.location.assign(loginBody.redirect || "/setup");
      } catch (_loginErr) {
        // Mobile browsers often drop focus/user activation right after credentials.create().
        window.location.assign("/signin?state=enrolled");
      }
    } catch (err) {
      showMessage(errSlot, err && err.message ? err.message : "Passkey enrollment failed.");
    } finally {
      btn.disabled = false;
    }
  });
}

const signinForm = document.getElementById("signin-form");
if (signinForm) {
  signinForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errSlot = document.getElementById("signin-error");
    const btn = document.getElementById("signin-btn");
    const name = document.getElementById("signin-name").value.trim();
    showMessage(errSlot, "");
    btn.disabled = true;
    try {
      const loginBody = await performPasskeyLogin(name);
      window.location.assign(loginBody.redirect || "/chat");
    } catch (err) {
      if (err && err.name === "NotAllowedError") {
        showMessage(
          errSlot,
          "Passkey prompt was cancelled or no passkey is enrolled in this browser yet."
        );
      } else {
        showMessage(
          errSlot,
          err && err.message ? err.message : "Passkey sign-in was cancelled or could not be verified."
        );
      }
    } finally {
      btn.disabled = false;
    }
  });
}

const togglePassphraseBtn = document.getElementById("toggle-passphrase-btn");
const backToPasskeyBtn = document.getElementById("back-to-passkey-btn");
const passphraseForm = document.getElementById("passphrase-form");
if (togglePassphraseBtn && passphraseForm && signinForm) {
  togglePassphraseBtn.addEventListener("click", () => {
    const typedName = document.getElementById("signin-name")?.value.trim() || "";
    const ppName = document.getElementById("passphrase-name");
    if (ppName && typedName && !ppName.value) ppName.value = typedName;
    signinForm.classList.add("is-hidden");
    passphraseForm.classList.remove("is-hidden");
    (typedName ? document.getElementById("passphrase-secret") : ppName)?.focus();
  });
  backToPasskeyBtn?.addEventListener("click", () => {
    passphraseForm.classList.add("is-hidden");
    signinForm.classList.remove("is-hidden");
  });
  passphraseForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const errSlot = document.getElementById("passphrase-error");
    const btn = document.getElementById("passphrase-btn");
    const name = document.getElementById("passphrase-name").value.trim();
    const passphrase = document.getElementById("passphrase-secret").value;
    showMessage(errSlot, "");
    if (!name || passphrase.length < 12) {
      showMessage(errSlot, "Enter your name and master passphrase (at least 12 characters).");
      return;
    }
    btn.disabled = true;
    try {
      const devRec = await getOrCreateDeviceKeyRecord();
      const normName = name.toLowerCase();
      if (devRec.deviceId && devRec.accountName && devRec.accountName !== normName) {
        devRec.deviceId = null;
        devRec.accountName = null;
        await idbSet("device", "current", devRec);
      }
      const pResp = await fetch("/v1/auth/passphrase/params", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ display_name: name }),
      });
      const pBody = await pResp.json().catch(() => ({}));
      if (!pResp.ok) {
        throw new Error(
          pResp.status === 429
            ? "Too many attempts. Try again in 5 minutes."
            : pBody.error || "Sign-in failed."
        );
      }
      const { authProofB64, vaultKey } = await deriveVaultSecrets(
        passphrase,
        fromB64u(pBody.kdf_salt)
      );
      const challengeBuf = b64uToBuf(pBody.challenge);
      const deviceSigB64 = await signChallengeWithDeviceKey(devRec, challengeBuf);
      const payload = {
        challenge_id: pBody.challenge_id,
        auth_proof: authProofB64,
        device_signature: deviceSigB64,
      };
      if (devRec.deviceId) {
        payload.device_id = devRec.deviceId;
      } else {
        payload.public_identity_key = devRec.identityPubB64;
        payload.public_device_key = devRec.publicKeyB64;
      }
      const lResp = await fetch("/v1/auth/passphrase", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const lBody = await lResp.json().catch(() => ({}));
      if (!lResp.ok) {
        if (lResp.status === 401 && payload.device_id) {
          devRec.deviceId = null;
          devRec.accountName = null;
          await idbSet("device", "current", devRec);
          throw new Error("Saved device link was reset. Click Unlock vault & sign in again.");
        }
        throw new Error(lBody.error || "We could not sign you in.");
      }
      const unwrapped = await decryptAccountVault(vaultKey, lBody.encrypted_vault);
      devRec.deviceId = lBody.device_id;
      devRec.accountName = normName;
      devRec.identityPubB64 = unwrapped.identityPub;
      await idbSet("device", "current", devRec);
      await idbSet("prefs", "vault_id_pub", unwrapped.identityPub);
      window.location.assign(lBody.redirect || "/chat");
    } catch (err) {
      showMessage(errSlot, err && err.message ? err.message : "Could not unlock vault.");
    } finally {
      btn.disabled = false;
    }
  });
}

const setupBtn = document.getElementById("complete-setup-btn");
if (setupBtn) {
  setupBtn.addEventListener("click", async () => {
    const csrf = setupBtn.dataset.csrf || "";
    const slot = document.getElementById("setup-status");
    const resp = await fetch("/v1/devices/first", {
      method: "POST",
      headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
    });
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      showMessage(slot, body.error || "Setup failed.");
      return;
    }
    window.location.assign(body.redirect || "/chat");
  });
}

const logoutBtn =
  document.getElementById("logout-btn") || document.getElementById("sidebar-logout-btn");
if (logoutBtn) {
  logoutBtn.addEventListener("click", async () => {
    const csrf = logoutBtn.dataset.csrf || "";
    const resp = await fetch("/v1/auth/logout", {
      method: "POST",
      headers: { "X-CSRF-Token": csrf },
    });
    const body = await resp.json().catch(() => ({}));
    window.location.assign(body.redirect || "/signin");
  });
}
