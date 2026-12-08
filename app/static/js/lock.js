// Lock screen (S08): passkey unlock without leaking names or chat content.

const btn = document.getElementById("unlock-btn");
const errSlot = document.getElementById("lock-error");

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

if (btn) {
  btn.addEventListener("click", async () => {
    if (errSlot) errSlot.textContent = "";
    try {
      const sResp = await fetch("/v1/auth/session");
      if (sResp.status === 404) {
        window.location.assign("/signin");
        return;
      }
      const sData = await sResp.json();
      const optResp = await fetch("/v1/auth/step-up/options", {
        method: "POST",
        headers: { "X-CSRF-Token": sData.csrf_token, "Content-Type": "application/json" },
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
        headers: { "X-CSRF-Token": sData.csrf_token, "Content-Type": "application/json" },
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
        window.location.assign("/chat");
      } else if (errSlot) {
        errSlot.textContent = "Unlock failed.";
      }
    } catch (_e) {
      if (errSlot) errSlot.textContent = "Passkey unlock was cancelled.";
    }
  });
}
