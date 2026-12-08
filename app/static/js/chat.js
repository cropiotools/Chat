// Phase 2 E2EE Chat module (S06): key sync, signed device-list check, fan-out encrypt/decrypt, discreet veil.
// All user text is rendered via textContent only.

import {
  computeSafetyNumberBlocks,
  decryptAttachmentFrames,
  decryptEnvelope,
  encryptAttachmentChunk,
  encryptEnvelopeForDevice,
  idbGet,
  loadEncryptedHistory,
  randomFileKey,
  saveEncryptedHistoryItem,
  syncOwnKeysAndDeviceList,
  toB64u,
  verifyDeviceListSignature,
} from "./crypto.js";
import { loadPrefs } from "./session_ui.js";

const shell = document.querySelector(".shell");
const threadEl = document.getElementById("chat-thread");
const emptyEl = document.getElementById("chat-empty");
const formEl = document.getElementById("chat-composer");
const inputEl = document.getElementById("chat-input");
const verifyBadge = document.getElementById("verify-badge");
const bannerSlot = document.getElementById("chat-banner");

let convState = null;
let lastCursor = 0;
const seenIds = new Set();

function getCsrf() {
  return shell ? shell.dataset.csrf || "" : "";
}

function showBanner(text, kind = "warn") {
  if (!bannerSlot) return;
  bannerSlot.textContent = "";
  if (!text) return;
  const p = document.createElement("p");
  p.className = `banner banner--${kind}`;
  p.setAttribute("role", kind === "warn" ? "alert" : "status");
  const body = document.createElement("span");
  body.className = "banner__body";
  const title = document.createElement("span");
  title.className = "banner__title";
  title.textContent = text;
  body.appendChild(title);
  p.appendChild(body);
  bannerSlot.appendChild(p);
}

function formatTime(isoStr) {
  try {
    return new Date(isoStr).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch (_e) {
    return "";
  }
}

function renderMessage(item) {
  if (!threadEl || seenIds.has(item.idempotency_key)) return;
  seenIds.add(item.idempotency_key);
  if (emptyEl) emptyEl.classList.add("is-hidden");

  const isMe = item.sender_account_id === convState.self.id;
  const msg = document.createElement("div");
  msg.className = `msg ${isMe ? "msg--me" : "msg--them"}`;

  const sender = document.createElement("p");
  sender.className = "msg__sender";
  sender.textContent = item.sender_display_name;

  const bubble = document.createElement("div");
  bubble.className = "bubble";

  if (item.attachment) {
    bubble.classList.add("bubble--file");
    const info = document.createElement("span");
    info.className = "fileinfo";
    const fname = document.createElement("span");
    fname.className = "filename";
    fname.textContent = item.attachment.name || "Encrypted file";
    const fsize = document.createElement("span");
    fsize.className = "filesize";
    fsize.textContent = `${Math.max(1, Math.round((item.attachment.size || 0) / 1024))} KB`;
    const dl = document.createElement("button");
    dl.type = "button";
    dl.className = "btn btn--outline fs-12";
    dl.textContent = "Download";
    dl.dataset.attachmentId = item.attachment.id;
    dl.dataset.attachmentKey = item.attachment.key;
    dl.dataset.attachmentName = item.attachment.name || "file";
    dl.dataset.attachmentChunks = String(item.attachment.chunks || 1);
    info.append(fname, fsize, dl);
    bubble.appendChild(info);
  } else {
    const veil = document.createElement("span");
    veil.className = "veil";
    veil.tabIndex = 0;
    veil.textContent = item.text || "";
    let hideTimer = null;
    const reveal = () => {
      veil.classList.add("is-revealed");
      if (hideTimer) clearTimeout(hideTimer);
      hideTimer = setTimeout(() => veil.classList.remove("is-revealed"), 8000);
    };
    veil.addEventListener("click", reveal);
    veil.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        reveal();
      }
    });
    bubble.appendChild(veil);
  }

  const meta = document.createElement("p");
  meta.className = "msg__meta";
  meta.textContent = `${formatTime(item.sent_at || item.server_received_at)} · ${
    isMe ? "Sent" : "Delivered"
  }`;

  msg.append(sender, bubble, meta);
  threadEl.appendChild(msg);
  threadEl.scrollTop = threadEl.scrollHeight;
}

async function checkPartnerTrust() {
  if (!convState || !convState.partner || !verifyBadge) return;
  const r = await fetch(`/v1/accounts/${convState.partner.id}/devices`);
  if (!r.ok) return;
  const data = await r.json();
  const dlCheck = await verifyDeviceListSignature(data.device_list);
  const partnerTrusted = (data.devices || []).filter((d) => d.state === "trusted");
  if (partnerTrusted.length === 0) return;

  const ownKeys = await syncOwnKeysAndDeviceList(
    getCsrf(),
    convState.self.id,
    convState.self.device_id
  );
  const safety = await computeSafetyNumberBlocks(
    ownKeys.identityPub,
    partnerTrusted[0].public_identity_key
  );
  const savedFp = await idbGet("e2ee", `verified:${convState.partner.id}`);

  if (savedFp && savedFp === safety.fingerprintHash && dlCheck.ok) {
    verifyBadge.className = "badge badge--ok";
    verifyBadge.textContent = "Verified";
  } else if (savedFp && savedFp !== safety.fingerprintHash) {
    verifyBadge.className = "badge badge--warn";
    verifyBadge.textContent = "Key changed";
    showBanner(
      `${convState.partner.display_name} added or changed a device. Verify fingerprints again.`,
      "warn"
    );
  } else {
    verifyBadge.className = "badge badge--warn";
    verifyBadge.textContent = "Not verified";
  }
}

async function fetchNewMessages() {
  if (!convState) return;
  try {
    const r = await fetch(`/v1/messages?cursor=${lastCursor}`);
    if (r.status === 404) {
      window.location.assign("/states/expired");
      return;
    }
    if (!r.ok) return;
    const data = await r.json();
    for (const env of data.messages || []) {
      lastCursor = Math.max(lastCursor, env.server_seq);
      try {
        const plain = await decryptEnvelope({
          wireB64: env.ciphertext,
          conversationId: env.conversation_id,
          senderDeviceId: env.sender_device_id,
          recipientDeviceId: env.recipient_device_id,
          idempotencyKey: env.idempotency_key,
        });
        const item = {
          server_seq: env.server_seq,
          server_received_at: env.server_received_at,
          expires_at: env.expires_at,
          idempotency_key: env.idempotency_key,
          sender_account_id: env.sender_account_id,
          sender_display_name: env.sender_display_name,
          text: plain.text,
          sent_at: plain.sent_at,
          attachment: plain.attachment || null,
        };
        await saveEncryptedHistoryItem(item);
        renderMessage(item);
      } catch (_decErr) {
        // Ignore envelope not decryptable with current key.
      }
    }
  } catch (_netErr) {
    showBanner("You are offline. Waiting to reconnect.", "muted");
  }
}

export async function sendEncryptedPayload(payloadObj) {
  const curResp = await fetch("/v1/conversations/current");
  if (!curResp.ok) throw new Error("Could not load conversation.");
  convState = await curResp.json();

  const idempotencyKey = crypto.randomUUID();
  const envelopes = [];
  for (const dev of convState.trusted_devices || []) {
    const ct = await encryptEnvelopeForDevice({
      recipientDeviceId: dev.device_id,
      recipientIdentityPubB64: dev.public_identity_key,
      conversationId: convState.conversation_id,
      senderDeviceId: convState.self.device_id,
      idempotencyKey,
      payloadObj,
    });
    envelopes.push({ recipient_device_id: dev.device_id, ciphertext: ct });
  }
  const resp = await fetch("/v1/messages", {
    method: "POST",
    headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
    body: JSON.stringify({
      conversation_id: convState.conversation_id,
      idempotency_key: idempotencyKey,
      protocol_version: 1,
      envelopes,
    }),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    throw new Error(err.error || "Could not send message.");
  }
  await fetchNewMessages();
}

async function initChat() {
  if (!threadEl) return;
  const prefs = await loadPrefs();
  document.querySelector(".chat-frame")?.classList.toggle("veil--off", !prefs.discreetHide);

  const curResp = await fetch("/v1/conversations/current");
  if (!curResp.ok) return;
  convState = await curResp.json();

  await syncOwnKeysAndDeviceList(
    getCsrf(),
    convState.self.id,
    convState.self.device_id
  );
  await checkPartnerTrust();

  const cached = await loadEncryptedHistory();
  for (const item of cached) {
    lastCursor = Math.max(lastCursor, item.server_seq || 0);
    renderMessage(item);
  }
  await fetchNewMessages();
  setInterval(fetchNewMessages, 4000);
}

if (formEl && inputEl) {
  inputEl.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      formEl.requestSubmit();
    }
  });

  formEl.addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = inputEl.value.trim();
    if (!text) return;
    inputEl.disabled = true;
    try {
      await sendEncryptedPayload({
        v: 1,
        type: "text",
        text,
        sent_at: new Date().toISOString(),
      });
      inputEl.value = "";
    } catch (err) {
      showBanner(err && err.message ? err.message : "Could not send message.", "warn");
    } finally {
      inputEl.disabled = false;
      inputEl.focus();
    }
  });
}

// Phase 4: Encrypted chunked attachment upload + download + G4 error states.
const attachBtn = document.getElementById("attach-btn");
const attachInput = document.getElementById("attach-input");
const attachError = document.getElementById("attach-error");
const MAX_ATT_BYTES = 104857600;
const CHUNK_SIZE = 1024 * 1024;

function showAttachError(fileName, msg) {
  if (!attachError) return;
  attachError.textContent = "";
  const box = document.createElement("div");
  box.className = "note note--danger";
  const txt = document.createElement("span");
  txt.textContent = `${fileName}: ${msg}`;
  const rm = document.createElement("button");
  rm.type = "button";
  rm.className = "btn btn--quiet fs-12";
  rm.textContent = "Remove";
  rm.addEventListener("click", () => {
    attachError.textContent = "";
    if (attachInput) attachInput.value = "";
  });
  box.append(txt, rm);
  attachError.appendChild(box);
}

attachBtn?.addEventListener("click", () => attachInput?.click());

attachInput?.addEventListener("change", async () => {
  const file = attachInput.files?.[0];
  if (!file || !convState) return;
  if (attachError) attachError.textContent = "";
  if (file.size <= 0 || file.size > MAX_ATT_BYTES) {
    showAttachError(file.name, "This file is over 100 MB.");
    return;
  }
  try {
    const fileKey = randomFileKey();
    const numChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
    // Each frame adds 4 (len) + 24 (nonce) + 16 (Poly1305 tag) = 44 bytes.
    const expectedCipherBytes = file.size + numChunks * 44;
    if (expectedCipherBytes > MAX_ATT_BYTES) {
      showAttachError(file.name, "This file is over 100 MB.");
      return;
    }
    const manifestB64 = toB64u(
      new TextEncoder().encode(JSON.stringify({ v: 1, chunks: numChunks }))
    );
    const initResp = await fetch("/v1/attachments/init", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        conversation_id: convState.conversation_id,
        encrypted_manifest: manifestB64,
        expected_ciphertext_bytes: expectedCipherBytes,
      }),
    });
    const initBody = await initResp.json().catch(() => ({}));
    if (!initResp.ok) {
      showAttachError(file.name, initBody.error || "Upload failed.");
      return;
    }

    for (let idx = 0; idx < numChunks; idx += 1) {
      const slice = new Uint8Array(
        await file.slice(idx * CHUNK_SIZE, (idx + 1) * CHUNK_SIZE).arrayBuffer()
      );
      const frame = await encryptAttachmentChunk(
        fileKey,
        initBody.attachment_id,
        idx,
        idx === numChunks - 1,
        slice
      );
      const upResp = await fetch(`/v1/attachments/${initBody.attachment_id}/chunk`, {
        method: "PUT",
        headers: { "X-CSRF-Token": getCsrf(), "X-Chunk-Index": String(idx) },
        body: frame,
      });
      if (!upResp.ok) {
        showAttachError(file.name, "Upload failed.");
        return;
      }
    }

    const compResp = await fetch("/v1/attachments/complete", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({ upload_token: initBody.upload_token }),
    });
    if (!compResp.ok) {
      showAttachError(file.name, "Upload failed.");
      return;
    }

    await sendEncryptedPayload({
      v: 1,
      type: "attachment",
      text: "",
      sent_at: new Date().toISOString(),
      attachment: {
        id: initBody.attachment_id,
        key: toB64u(fileKey),
        name: file.name,
        size: file.size,
        chunks: numChunks,
      },
    });
    attachInput.value = "";
  } catch (_err) {
    showAttachError(file.name, "Upload failed.");
  }
});

document.addEventListener("click", async (e) => {
  const dlBtn = e.target.closest("[data-attachment-id]");
  if (!dlBtn) return;
  const attId = dlBtn.dataset.attachmentId;
  const attKey = dlBtn.dataset.attachmentKey;
  const attName = dlBtn.dataset.attachmentName || "file";
  const chunks = Number(dlBtn.dataset.attachmentChunks || "1");
  try {
    const resp = await fetch(`/v1/attachments/${attId}`);
    if (!resp.ok) throw new Error("Download failed.");
    const cipherBytes = new Uint8Array(await resp.arrayBuffer());
    const plainBytes = await decryptAttachmentFrames(attKey, attId, chunks, cipherBytes);
    const url = URL.createObjectURL(new Blob([plainBytes]));
    const a = document.createElement("a");
    a.href = url;
    a.download = attName;
    a.click();
    URL.revokeObjectURL(url);
  } catch (_err) {
    showAttachError(attName, "Failed verification.");
  }
});

initChat();
