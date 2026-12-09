// Phase 4: Recovery & Backup (S16), Standalone Restore (S16b), Export & Delete (S17).

import {
  decryptBackupPayload,
  encryptAccountVault,
  encryptBackupPayload,
  encryptWithLocalKey,
  generateRecoveryPhrase,
  idbClearHistory,
  idbSet,
  loadEncryptedHistory,
  saveEncryptedHistoryItem,
} from "./crypto.js";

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
  return shell ? shell.dataset.csrf || "" : "";
}

async function performStepUp() {
  const csrf = getCsrf();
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
  if (!verResp.ok) throw new Error("Passkey verification failed.");
}

async function fetchWithStepUp(url, method = "POST", payload = null) {
  const run = async () => {
    const opts = {
      method,
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
    };
    if (payload !== null) opts.body = JSON.stringify(payload);
    const r = await fetch(url, opts);
    const body = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, body };
  };
  let res = await run();
  if (res.status === 403 && res.body?.step_up_required) {
    await performStepUp();
    res = await run();
  }
  return res;
}

// Cloud Key Vault & Office Passphrase (requires Passkey step-up)
const vaultForm = document.getElementById("vault-passphrase-form");
const vaultStatus = document.getElementById("vault-status");
const vaultBadge = document.getElementById("vault-badge");
const vaultSaveBtn = document.getElementById("vault-save-btn");

function setVaultBanner(text, isError = false) {
  if (!vaultStatus) return;
  vaultStatus.textContent = "";
  if (!text) return;
  const p = document.createElement("p");
  p.className = isError ? "note note--danger" : "note note--accent";
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const useEl = document.createElementNS("http://www.w3.org/2000/svg", "use");
  useEl.setAttribute("href", isError ? "#i-alert" : "#i-check");
  svg.appendChild(useEl);
  const span = document.createElement("span");
  span.textContent = text;
  p.append(svg, span);
  vaultStatus.appendChild(p);
}

vaultForm?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const p1 = document.getElementById("vault-passphrase")?.value || "";
  const p2 = document.getElementById("vault-passphrase-confirm")?.value || "";
  setVaultBanner("");
  if (p1.length < 12) {
    setVaultBanner("Passphrase must be at least 12 characters.", true);
    return;
  }
  if (p1 !== p2) {
    setVaultBanner("Passphrases do not match.", true);
    return;
  }
  if (vaultSaveBtn) vaultSaveBtn.disabled = true;
  try {
    const vaultReq = await encryptAccountVault(p1);
    const vRes = await fetchWithStepUp("/v1/vault", "POST", {
      kdf_salt: vaultReq.kdf_salt,
      auth_proof: vaultReq.auth_proof,
      encrypted_vault: vaultReq.encrypted_vault,
    });
    if (!vRes.ok) {
      setVaultBanner(vRes.body.error || "Could not save Vault.", true);
      return;
    }
    await idbSet("prefs", "vault_id_pub", vaultReq.identityPub);
    const items = await loadEncryptedHistory();
    const { encryptedBlobB64, ciphertextDigestB64 } = await encryptWithLocalKey(items);
    const bResp = await fetch("/v1/backups", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        kind: "vault",
        encrypted_blob: encryptedBlobB64,
        ciphertext_digest: ciphertextDigestB64,
      }),
    });
    if (vaultBadge) {
      vaultBadge.className = "badge badge--ok";
      vaultBadge.textContent = "Saved";
    }
    if (vaultSaveBtn) vaultSaveBtn.textContent = "Update Vault & Passphrase";
    setVaultBanner(
      bResp.ok
        ? "Saved! Your Cloud Key Vault & encrypted chat history are backed up in PostgreSQL."
        : "Vault saved (chat history backup will sync automatically)."
    );
    vaultForm.reset();
  } catch (err) {
    setVaultBanner(err?.message || "Passkey verification cancelled.", true);
  } finally {
    if (vaultSaveBtn) vaultSaveBtn.disabled = false;
  }
});

// S16: Generate recovery phrase & upload encrypted backup
const createKeyBtn = document.getElementById("create-recovery-btn");
const phraseGrid = document.getElementById("recovery-word-grid");
const phraseWrap = document.getElementById("recovery-phrase-box");
const backupStatus = document.getElementById("backup-status");
const downloadEncBtn = document.getElementById("download-enc-backup-btn");
const restoreCloudBtn = document.getElementById("restore-cloud-btn");
const restoreWordsInput = document.getElementById("restore-words-input");

let currentWords = null;

createKeyBtn?.addEventListener("click", async () => {
  currentWords = await generateRecoveryPhrase();
  if (phraseGrid && phraseWrap) {
    phraseGrid.textContent = "";
    currentWords.forEach((word, i) => {
      const li = document.createElement("li");
      const n = document.createElement("span");
      n.className = "n";
      n.textContent = String(i + 1);
      const w = document.createElement("span");
      w.textContent = word;
      li.append(n, w);
      phraseGrid.appendChild(li);
    });
    phraseWrap.classList.remove("is-hidden");
  }
  const items = await loadEncryptedHistory();
  const { encryptedBlobB64, ciphertextDigestB64 } = await encryptBackupPayload(currentWords, items);
  const r = await fetch("/v1/backups", {
    method: "POST",
    headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
    body: JSON.stringify({
      encrypted_blob: encryptedBlobB64,
      ciphertext_digest: ciphertextDigestB64,
    }),
  });
  if (backupStatus) {
    backupStatus.textContent = r.ok
      ? "Encrypted backup saved. Write down your 24 words on paper."
      : "Could not save encrypted backup.";
  }
});

downloadEncBtn?.addEventListener("click", async () => {
  const r = await fetch("/v1/backups");
  const data = await r.json().catch(() => ({}));
  if (!data.backup) {
    if (backupStatus) backupStatus.textContent = "No cloud backup saved yet.";
    return;
  }
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(data.backup)], { type: "application/json" })
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = `encrypted-backup-v${data.backup.version}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

restoreCloudBtn?.addEventListener("click", async () => {
  if (!restoreWordsInput) return;
  const words = restoreWordsInput.value.trim().split(/\s+/);
  if (words.length !== 24) {
    if (backupStatus) backupStatus.textContent = "Enter all 24 recovery words in order.";
    return;
  }
  try {
    const r = await fetch("/v1/backups");
    const data = await r.json().catch(() => ({}));
    if (!data.backup) {
      if (backupStatus) backupStatus.textContent = "No backup available to restore.";
      return;
    }
    const payload = await decryptBackupPayload(words, data.backup.encrypted_blob);
    for (const item of payload.items || []) {
      await saveEncryptedHistoryItem(item);
    }
    if (backupStatus) {
      backupStatus.textContent = `Restored ${(payload.items || []).length} messages locally.`;
    }
  } catch (_err) {
    if (backupStatus) backupStatus.textContent = "Recovery key did not decrypt the backup.";
  }
});

// S16b: Standalone restore (signed out) from encrypted backup JSON file + 24 word inputs
const standaloneForm = document.getElementById("standalone-restore-form");
if (standaloneForm) {
  const wordInputs = document.querySelectorAll("[data-word-index]");
  const fileInput = document.getElementById("restore-file-input");
  const outSlot = document.getElementById("standalone-restore-status");
  const previewList = document.getElementById("standalone-restore-preview");

  // Allow pasting all 24 space-separated recovery words into box #1.
  const sortedInputs = Array.from(wordInputs).sort(
    (a, b) => Number(a.dataset.wordIndex) - Number(b.dataset.wordIndex)
  );
  sortedInputs.forEach((inp) => {
    inp.addEventListener("paste", (ev) => {
      const text = ev.clipboardData?.getData("text") || "";
      const parts = text.trim().split(/\s+/);
      if (parts.length > 1) {
        ev.preventDefault();
        parts.slice(0, sortedInputs.length).forEach((word, idx) => {
          sortedInputs[idx].value = word.toLowerCase();
        });
      }
    });
  });

  standaloneForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (outSlot) outSlot.textContent = "";
    const words = Array.from(wordInputs)
      .sort((a, b) => Number(a.dataset.wordIndex) - Number(b.dataset.wordIndex))
      .map((el) => el.value.trim().toLowerCase());
    if (words.some((w) => !w)) {
      if (outSlot) outSlot.textContent = "Enter all 24 recovery words in order.";
      return;
    }
    const file = fileInput?.files?.[0];
    if (!file) {
      if (outSlot) outSlot.textContent = "Choose your encrypted backup JSON file.";
      return;
    }
    try {
      const parsed = JSON.parse(await file.text());
      const payload = await decryptBackupPayload(words, parsed.encrypted_blob);
      for (const item of payload.items || []) {
        await saveEncryptedHistoryItem(item);
      }
      if (outSlot) {
        outSlot.textContent = `Decrypted ${(payload.items || []).length} messages on this device.`;
      }
      if (previewList) {
        previewList.textContent = "";
        for (const item of (payload.items || []).slice(-10)) {
          const li = document.createElement("li");
          li.className = "list__row";
          li.textContent = `${item.sender_display_name || "Member"}: ${item.text || "[Attachment]"}`;
          previewList.appendChild(li);
        }
      }
    } catch (_err) {
      if (outSlot) outSlot.textContent = "Recovery key or backup file could not be verified.";
    }
  });
}

// S17: Export & Delete account
const exportBtn = document.getElementById("export-data-btn");
const deleteBtn = document.getElementById("delete-account-btn");
const acctStatus = document.getElementById("account-lifecycle-status");

exportBtn?.addEventListener("click", async () => {
  try {
    const res = await fetchWithStepUp("/v1/export", "POST");
    if (!res.ok) {
      if (acctStatus) acctStatus.textContent = res.body.error || "Export failed.";
      return;
    }
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(res.body, null, 2)], { type: "application/json" })
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = "account-export.json";
    a.click();
    URL.revokeObjectURL(url);
    if (acctStatus) acctStatus.textContent = "Metadata export downloaded.";
  } catch (err) {
    if (acctStatus) acctStatus.textContent = err?.message || "Passkey confirmation cancelled.";
  }
});

deleteBtn?.addEventListener("click", async () => {
  const accId = deleteBtn.dataset.accountId;
  try {
    const res = await fetchWithStepUp(`/v1/accounts/${accId}`, "DELETE");
    if (!res.ok) {
      if (acctStatus) acctStatus.textContent = res.body.error || "Delete failed.";
      return;
    }
    await idbClearHistory();
    window.location.assign(res.body.redirect || "/signin");
  } catch (err) {
    if (acctStatus) acctStatus.textContent = err?.message || "Passkey confirmation cancelled.";
  }
});
