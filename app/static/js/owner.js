// Owner panel ES module (S12, S13, S14) with automatic WebAuthn step-up.
// Renders feedback via textContent only; keeps CSRF token in DOM data attribute only.

function getCsrf() {
  const shell = document.querySelector(".shell");
  return shell ? shell.dataset.csrf || "" : "";
}

function showFeedback(text, isError = true) {
  const slot = document.getElementById("owner-feedback");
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

async function performStepUp() {
  if (!window.PublicKeyCredential) {
    throw new Error("Passkeys are not supported in this browser.");
  }
  const csrf = getCsrf();
  const optResp = await fetch("/v1/auth/step-up/options", {
    method: "POST",
    headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
  });
  const optBody = await optResp.json().catch(() => ({}));
  if (!optResp.ok) {
    throw new Error(optBody.error || "Could not start passkey verification.");
  }
  const pk = optBody.options;
  pk.challenge = b64uToBuf(pk.challenge);
  if (pk.allowCredentials) {
    pk.allowCredentials = pk.allowCredentials.map((c) => ({
      ...c,
      id: b64uToBuf(c.id),
    }));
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
  const verBody = await verResp.json().catch(() => ({}));
  if (!verResp.ok) {
    throw new Error(verBody.error || "Passkey verification failed.");
  }
}

async function postAction(url) {
  const send = async () => {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
    });
    const body = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, body };
  };
  let res = await send();
  if (res.status === 403 && res.body && res.body.step_up_required) {
    await performStepUp();
    res = await send();
  }
  return res;
}

document.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-owner-action]");
  if (!btn) return;
  const action = btn.dataset.ownerAction;
  showFeedback("");
  try {
    if (action === "approve" && btn.dataset.accountId) {
      const res = await postAction(`/v1/accounts/${btn.dataset.accountId}/approve`);
      if (!res.ok) return showFeedback(res.body.error || "Could not approve account.");
      window.location.reload();
    } else if (action === "remove" && btn.dataset.accountId) {
      const res = await postAction(`/v1/accounts/${btn.dataset.accountId}/remove`);
      if (!res.ok) return showFeedback(res.body.error || "Could not remove partner.");
      window.location.reload();
    } else if (action === "revoke-invite" && btn.dataset.inviteId) {
      const res = await postAction(`/v1/invitations/${btn.dataset.inviteId}/revoke`);
      if (!res.ok) return showFeedback(res.body.error || "Could not revoke invite.");
      window.location.reload();
    } else if (action === "revoke-session" && btn.dataset.sessionRef) {
      const res = await postAction(`/v1/sessions/${btn.dataset.sessionRef}/revoke`);
      if (!res.ok) return showFeedback(res.body.error || "Could not end session.");
      window.location.reload();
    }
  } catch (err) {
    showFeedback(err && err.message ? err.message : "Passkey confirmation cancelled.");
  }
});

const createInviteBtn = document.getElementById("create-invite-btn");
if (createInviteBtn) {
  createInviteBtn.addEventListener("click", async () => {
    showFeedback("");
    try {
      const res = await postAction("/v1/invitations");
      if (!res.ok) {
        showFeedback(res.body.error || "Could not create invite.");
        return;
      }
      const box = document.getElementById("new-invite-box");
      const tok = document.getElementById("new-invite-token");
      if (tok && box) {
        tok.textContent = res.body.invite_token || "";
        box.classList.remove("is-hidden");
      }
    } catch (err) {
      showFeedback(err && err.message ? err.message : "Passkey confirmation cancelled.");
    }
  });
}

const sidebarLogout = document.getElementById("sidebar-logout-btn");
if (sidebarLogout) {
  sidebarLogout.addEventListener("click", async () => {
    await fetch("/v1/auth/logout", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf() },
    });
    window.location.assign("/signin");
  });
}
