// Phase 2 E2EE Chat module (S06): key sync, signed device-list check, fan-out encrypt/decrypt, discreet veil.
// All user text is rendered via textContent only.

import {
  computeSafetyNumberBlocks,
  decryptAttachmentFrames,
  decryptEnvelope,
  decryptWithLocalKey,
  encryptAttachmentChunk,
  encryptEnvelopeForDevice,
  encryptWithLocalKey,
  ensureE2EEKeys,
  idbDeleteHistoryItem,
  idbGet,
  idbSet,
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
let pollCount = 0;
let vaultSyncTimer = null;
let canSyncVaultBackup = false;
const seenIds = new Set();
const itemMap = new Map();
let deletedKeys = new Set();

function cursorStorageKey() {
  return convState ? `cursor:${convState.self.device_id}:${convState.conversation_id}` : "";
}

function updateEmptyState() {
  if (!emptyEl || !threadEl) return;
  const hasMsgs = threadEl.querySelector(".msg") !== null;
  emptyEl.classList.toggle("is-hidden", hasMsgs);
}

async function markKeyDeleted(key) {
  if (!key) return;
  deletedKeys.add(key);
  const trimmed = Array.from(deletedKeys).slice(-500);
  deletedKeys = new Set(trimmed);
  await idbSet("prefs", "deleted_keys", trimmed);
}

async function removeMessageLocally(targetKey, existingItem = null) {
  if (!targetKey) return;
  const existing = existingItem || itemMap.get(targetKey) || { idempotency_key: targetKey };
  await idbDeleteHistoryItem(existing);
  await markKeyDeleted(targetKey);
  seenIds.delete(targetKey);
  itemMap.delete(targetKey);
  if (threadEl) {
    for (const node of Array.from(threadEl.children)) {
      if (node.dataset && node.dataset.msgKey === targetKey) {
        node.remove();
      }
    }
  }
  updateEmptyState();
  scheduleVaultBackupSync();
}

async function deleteMessage(item) {
  if (!item || !item.idempotency_key || !convState) return;
  const targetKey = item.idempotency_key;
  const isMe = item.sender_account_id === convState.self.id;
  await removeMessageLocally(targetKey, item);
  if (!isMe) return;
  try {
    await fetch("/v1/messages/delete", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        conversation_id: convState.conversation_id,
        idempotency_key: targetKey,
      }),
    });
    await sendEncryptedPayload({
      v: 1,
      type: "delete",
      target_key: targetKey,
    });
  } catch (_err) {
    // Local deletion already succeeded; network sync can be retried later.
  }
}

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
  if (!threadEl || !item.idempotency_key) return;
  if (seenIds.has(item.idempotency_key) || deletedKeys.has(item.idempotency_key)) return;
  seenIds.add(item.idempotency_key);
  itemMap.set(item.idempotency_key, item);

  const isMe = item.sender_account_id === convState.self.id;
  const msg = document.createElement("div");
  msg.className = `msg ${isMe ? "msg--me" : "msg--them"}`;
  msg.dataset.msgKey = item.idempotency_key;
  msg.dataset.ts = String(new Date(item.sent_at || item.server_received_at || 0).getTime() || 0);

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
  const metaText = document.createElement("span");
  metaText.textContent = `${formatTime(item.sent_at || item.server_received_at)} · ${
    isMe ? "Sent" : "Delivered"
  }`;
  const delBtn = document.createElement("button");
  delBtn.type = "button";
  delBtn.className = "msg__del";
  delBtn.setAttribute("aria-label", "Delete message");
  delBtn.title = isMe ? "Delete for everyone" : "Delete on this device";
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const useEl = document.createElementNS("http://www.w3.org/2000/svg", "use");
  useEl.setAttribute("href", "#i-trash");
  svg.appendChild(useEl);
  delBtn.appendChild(svg);
  delBtn.addEventListener("click", () => deleteMessage(item));
  meta.append(metaText, delBtn);

  msg.append(sender, bubble, meta);
  // Insert in timestamp order so synced history interleaves cleanly.
  const myTs = Number(msg.dataset.ts || 0);
  const afterNode = Array.from(threadEl.querySelectorAll(".msg")).find(
    (el) => Number(el.dataset.ts || 0) > myTs
  );
  if (afterNode) {
    threadEl.insertBefore(msg, afterNode);
  } else {
    threadEl.appendChild(msg);
  }
  updateEmptyState();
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

async function restoreFromVaultBackup() {
  if (!convState || !canSyncVaultBackup) return;
  try {
    const r = await fetch("/v1/backups?kind=vault");
    if (!r.ok) return;
    const data = await r.json().catch(() => ({}));
    if (!data.backup || !data.backup.encrypted_blob) return;
    const payload = await decryptWithLocalKey(data.backup.encrypted_blob);
    for (const hist of payload.items || []) {
      if (!hist || !hist.idempotency_key || deletedKeys.has(hist.idempotency_key)) continue;
      if (hist.conversation_id && hist.conversation_id !== convState.conversation_id) continue;
      hist.conversation_id = convState.conversation_id;
      await saveEncryptedHistoryItem(hist);
      renderMessage(hist);
    }
  } catch (_err) {
    // Different localKey or no vault backup yet; safe to ignore.
  }
}

function scheduleVaultBackupSync() {
  if (!canSyncVaultBackup || !convState) return;
  if (vaultSyncTimer) clearTimeout(vaultSyncTimer);
  vaultSyncTimer = setTimeout(async () => {
    try {
      const items = (await loadEncryptedHistory(convState.conversation_id)).filter(
        (it) => it && it.idempotency_key && !deletedKeys.has(it.idempotency_key)
      );
      if (items.length === 0) return;
      const { encryptedBlobB64, ciphertextDigestB64 } = await encryptWithLocalKey(items);
      await fetch("/v1/backups", {
        method: "POST",
        headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
        body: JSON.stringify({
          kind: "vault",
          encrypted_blob: encryptedBlobB64,
          ciphertext_digest: ciphertextDigestB64,
        }),
      });
    } catch (_err) {
      // Non-fatal; will retry on next message event.
    }
  }, 2500);
}

async function syncHistoryToOwnDevices(refreshConv = false) {
  if (!convState) return;
  try {
    if (refreshConv) {
      const curResp = await fetch("/v1/conversations/current");
      if (curResp.ok) convState = await curResp.json();
    }
    const ownOther = (convState.trusted_devices || []).filter(
      (d) => d.account_id === convState.self.id && d.device_id !== convState.self.device_id
    );
    if (ownOther.length === 0) return;

    const syncedKey = `synced_devs:${convState.self.device_id}:${convState.conversation_id}`;
    const syncedMap = (await idbGet("prefs", syncedKey)) || {};
    const unsynced = ownOther.filter((d) => !syncedMap[d.device_id]);
    if (unsynced.length === 0) return;

    const items = (await loadEncryptedHistory(convState.conversation_id)).filter(
      (it) => it && it.idempotency_key && !deletedKeys.has(it.idempotency_key)
    );
    for (const targetDev of unsynced) {
      let okAll = true;
      for (let i = 0; i < items.length; i += 25) {
        const batch = items.slice(i, i + 25);
        const batchKey = crypto.randomUUID();
        const ct = await encryptEnvelopeForDevice({
          recipientDeviceId: targetDev.device_id,
          recipientIdentityPubB64: targetDev.public_identity_key,
          conversationId: convState.conversation_id,
          senderDeviceId: convState.self.device_id,
          idempotencyKey: batchKey,
          payloadObj: { v: 1, type: "history_sync", items: batch },
        });
        const resp = await fetch("/v1/messages", {
          method: "POST",
          headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
          body: JSON.stringify({
            conversation_id: convState.conversation_id,
            idempotency_key: batchKey,
            protocol_version: 1,
            envelopes: [{ recipient_device_id: targetDev.device_id, ciphertext: ct }],
          }),
        });
        if (!resp.ok) {
          okAll = false;
          break;
        }
      }
      if (okAll) {
        syncedMap[targetDev.device_id] = Date.now();
        await idbSet("prefs", syncedKey, syncedMap);
      }
    }
  } catch (_err) {
    // Non-fatal: sync will retry on next poll.
  }
}

async function fetchNewMessages() {
  if (!convState) return;
  try {
    const prevCursor = lastCursor;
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
        if (plain.type === "history_sync") {
          // Only accept history sync from another trusted device of my own account.
          if (env.sender_account_id === convState.self.id) {
            for (const hist of plain.items || []) {
              if (!hist || !hist.idempotency_key || deletedKeys.has(hist.idempotency_key)) continue;
              hist.conversation_id = convState.conversation_id;
              await saveEncryptedHistoryItem(hist);
              renderMessage(hist);
            }
          }
          continue;
        }
        if (plain.type === "delete") {
          const targetKey = plain.target_key;
          const existing = itemMap.get(targetKey);
          if (!existing || existing.sender_account_id === env.sender_account_id) {
            await removeMessageLocally(targetKey, existing);
          }
          continue;
        }
        if (deletedKeys.has(env.idempotency_key)) continue;
        const item = {
          conversation_id: env.conversation_id,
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
        scheduleVaultBackupSync();
      } catch (_decErr) {
        // Ignore envelope not decryptable with current key.
      }
    }
    if (lastCursor > prevCursor && cursorStorageKey()) {
      await idbSet("prefs", cursorStorageKey(), lastCursor);
    }
    if (pollCount > 0 && pollCount % 3 === 0) {
      await syncHistoryToOwnDevices(true);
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

  const savedDeleted = (await idbGet("prefs", "deleted_keys")) || [];
  deletedKeys = new Set(Array.isArray(savedDeleted) ? savedDeleted : []);
  lastCursor = Number(await idbGet("prefs", cursorStorageKey())) || 0;

  const ownKeys = await ensureE2EEKeys();
  const vaultPub = await idbGet("prefs", "vault_id_pub");
  canSyncVaultBackup = Boolean(vaultPub && vaultPub === ownKeys.identityPub);

  const cached = await loadEncryptedHistory(convState.conversation_id);
  for (const item of cached) {
    renderMessage(item);
  }
  await restoreFromVaultBackup();
  await fetchNewMessages();
  await syncHistoryToOwnDevices(false);
  setInterval(() => {
    pollCount += 1;
    fetchNewMessages();
  }, 4000);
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
