// Browser E2EE cryptography using vendored libsodium-wrappers@0.8.4 (ISC).
// Keys and encrypted local history live in IndexedDB only (never web storage).

import sodium from "../vendor/sodium/libsodium-wrappers.mjs";

const DB_NAME = "duet-keys";
const DB_VER = 2;
let cachedDbPromise = null;
let cachedIdentityState = null;

function openDb() {
  if (cachedDbPromise) return cachedDbPromise;
  cachedDbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VER);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains("device")) db.createObjectStore("device");
      if (!db.objectStoreNames.contains("e2ee")) db.createObjectStore("e2ee");
      if (!db.objectStoreNames.contains("prefs")) db.createObjectStore("prefs");
      if (!db.objectStoreNames.contains("history")) db.createObjectStore("history");
    };
    req.onsuccess = () => {
      const db = req.result;
      db.onclose = () => { cachedDbPromise = null; };
      db.onversionchange = () => { db.close(); cachedDbPromise = null; };
      resolve(db);
    };
    req.onerror = () => {
      cachedDbPromise = null;
      reject(req.error);
    };
  });
  return cachedDbPromise;
}

export async function idbGet(store, key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, "readonly");
    const req = tx.objectStore(store).get(key);
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => reject(req.error);
  });
}

export async function idbSet(store, key, val) {
  if (store === "e2ee" && key === "identity") {
    cachedIdentityState = val;
  }
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, "readwrite");
    tx.objectStore(store).put(val, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function idbDeleteHistoryItem(item) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("history", "readwrite");
    const store = tx.objectStore("history");
    if (item && item.idempotency_key) store.delete(String(item.idempotency_key));
    if (item && item.server_seq !== undefined && item.server_seq !== null) {
      store.delete(String(item.server_seq));
    }
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function idbClearHistory() {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction("history", "readwrite");
    tx.objectStore("history").clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export function toB64u(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64u(str) {
  const pad = "=".repeat((4 - (str.length % 4)) % 4);
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export async function ensureE2EEKeys() {
  await sodium.ready;
  if (cachedIdentityState && cachedIdentityState.identityPub && cachedIdentityState.identityPriv) {
    return cachedIdentityState;
  }
  let state = await idbGet("e2ee", "identity");
  let valid = false;
  if (state && state.identityPub && state.identityPriv) {
    try {
      sodium.crypto_sign_ed25519_pk_to_curve25519(fromB64u(state.identityPub));
      valid = true;
    } catch (_e) {
      valid = false;
    }
  }
  if (!valid) {
    const idPair = sodium.crypto_sign_keypair();
    const spkPair = sodium.crypto_box_keypair();
    const spkSig = sodium.crypto_sign_detached(spkPair.publicKey, idPair.privateKey);
    const otpks = [];
    for (let i = 0; i < 8; i += 1) {
      const kp = sodium.crypto_box_keypair();
      otpks.push({
        pub: toB64u(kp.publicKey),
        priv: toB64u(kp.privateKey),
      });
    }
    const localKey = state && state.localKey ? state.localKey : toB64u(sodium.randombytes_buf(32));
    state = {
      identityPub: toB64u(idPair.publicKey),
      identityPriv: toB64u(idPair.privateKey),
      spkPub: toB64u(spkPair.publicKey),
      spkPriv: toB64u(spkPair.privateKey),
      spkSig: toB64u(spkSig),
      otpks,
      localKey,
      uploaded: false,
    };
    await idbSet("e2ee", "identity", state);
  }
  cachedIdentityState = state;
  return state;
}

export async function syncOwnKeysAndDeviceList(csrf, selfAccountId, selfDeviceId) {
  await sodium.ready;
  const state = await ensureE2EEKeys();

  const devResp = await fetch(`/v1/accounts/${selfAccountId}/devices`);
  if (!devResp.ok) return state;
  let devData = await devResp.json();
  const selfServerDev = (devData.devices || []).find((d) => d.id === selfDeviceId);
  const serverKeyMismatch = Boolean(
    selfServerDev && selfServerDev.public_identity_key !== state.identityPub
  );

  if (!state.uploaded || serverKeyMismatch) {
    const r = await fetch(`/v1/devices/${selfDeviceId}/prekeys`, {
      method: "POST",
      headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      body: JSON.stringify({
        identity_key: state.identityPub,
        signed_prekey: { public_key: state.spkPub, signature: state.spkSig },
        one_time_prekeys: state.otpks.map((k) => k.pub),
      }),
    });
    if (r.ok) {
      state.uploaded = true;
      await idbSet("e2ee", "identity", state);
      const refreshDev = await fetch(`/v1/accounts/${selfAccountId}/devices`);
      if (refreshDev.ok) devData = await refreshDev.json();
    }
  }

  // Ensure a signed device list exists on the server for our account.
  const trustedIds = devData.devices
    .filter((d) => d.state === "trusted")
    .map((d) => ({ id: d.id, pk: d.public_identity_key }));

  let needPublish = !devData.device_list;
  if (devData.device_list) {
    try {
      const listObj = JSON.parse(
        new TextDecoder().decode(fromB64u(devData.device_list.signed_list))
      );
      const currentPairs = trustedIds
        .map((d) => `${d.id}:${d.pk}`)
        .sort()
        .join(",");
      const listedPairs = (listObj.devices || [])
        .map((d) => `${d.id}:${d.pk}`)
        .sort()
        .join(",");
      if (currentPairs !== listedPairs) needPublish = true;
    } catch (_e) {
      needPublish = true;
    }
  }

  if (needPublish && trustedIds.length > 0) {
    const nextVer = devData.device_list ? devData.device_list.version + 1 : 1;
    const payloadBytes = new TextEncoder().encode(
      JSON.stringify({ account_id: selfAccountId, version: nextVer, devices: trustedIds })
    );
    const sig = sodium.crypto_sign_detached(payloadBytes, fromB64u(state.identityPriv));
    await fetch("/v1/accounts/device-list", {
      method: "POST",
      headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      body: JSON.stringify({
        version: nextVer,
        signed_list: toB64u(payloadBytes),
        signature: toB64u(sig),
      }),
    });
  }
  return state;
}

function padPlaintext(bytes) {
  const block = 256;
  const total = Math.ceil((bytes.length + 2) / block) * block;
  const out = new Uint8Array(total);
  out[0] = (bytes.length >> 8) & 0xff;
  out[1] = bytes.length & 0xff;
  out.set(bytes, 2);
  return out;
}

function unpadPlaintext(padded) {
  if (padded.length < 2) throw new Error("Corrupt padded message");
  const len = (padded[0] << 8) | padded[1];
  if (len + 2 > padded.length) throw new Error("Corrupt padded length");
  return padded.slice(2, 2 + len);
}

function deriveEnvelopeKey(sharedSecret, conversationId, senderDeviceId, recipientDeviceId, idempotencyKey) {
  const info = new TextEncoder().encode(
    `duet-v1|${conversationId}|${senderDeviceId}|${recipientDeviceId}|${idempotencyKey}`
  );
  return sodium.crypto_generichash(32, info, sharedSecret);
}

export async function encryptEnvelopeForDevice({
  recipientDeviceId,
  recipientIdentityPubB64,
  conversationId,
  senderDeviceId,
  idempotencyKey,
  payloadObj,
}) {
  await sodium.ready;
  const eph = sodium.crypto_box_keypair();
  const recipientIdPk = fromB64u(recipientIdentityPubB64);
  const recipientX25519 = sodium.crypto_sign_ed25519_pk_to_curve25519(recipientIdPk);
  const shared = sodium.crypto_scalarmult(eph.privateKey, recipientX25519);
  const key = deriveEnvelopeKey(
    shared,
    conversationId,
    senderDeviceId,
    recipientDeviceId,
    idempotencyKey
  );
  const nonce = sodium.randombytes_buf(
    sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  );
  const aad = new TextEncoder().encode(
    `${conversationId}|${senderDeviceId}|${recipientDeviceId}|${idempotencyKey}`
  );
  const plainPadded = padPlaintext(new TextEncoder().encode(JSON.stringify(payloadObj)));
  const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plainPadded,
    aad,
    null,
    nonce,
    key
  );

  // Wire format: [32-byte ephPub][24-byte nonce][ciphertext+tag]
  const wire = new Uint8Array(32 + nonce.length + ct.length);
  wire.set(eph.publicKey, 0);
  wire.set(nonce, 32);
  wire.set(ct, 32 + nonce.length);
  return toB64u(wire);
}

export async function decryptEnvelope({
  wireB64,
  conversationId,
  senderDeviceId,
  recipientDeviceId,
  idempotencyKey,
}) {
  await sodium.ready;
  const state = await ensureE2EEKeys();
  const wire = fromB64u(wireB64);
  const nonceLen = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  if (wire.length < 32 + nonceLen + 16) throw new Error("Ciphertext too short");

  const ephPub = wire.slice(0, 32);
  const nonce = wire.slice(32, 32 + nonceLen);
  const ct = wire.slice(32 + nonceLen);

  const idSk = fromB64u(state.identityPriv);
  const myX25519Sk = sodium.crypto_sign_ed25519_sk_to_curve25519(idSk);
  const shared = sodium.crypto_scalarmult(myX25519Sk, ephPub);
  const key = deriveEnvelopeKey(
    shared,
    conversationId,
    senderDeviceId,
    recipientDeviceId,
    idempotencyKey
  );
  const aad = new TextEncoder().encode(
    `${conversationId}|${senderDeviceId}|${recipientDeviceId}|${idempotencyKey}`
  );
  const padded = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
    null,
    ct,
    aad,
    nonce,
    key
  );
  const plain = unpadPlaintext(padded);
  return JSON.parse(new TextDecoder().decode(plain));
}

export async function computeSafetyNumberBlocks(myIdPubB64, partnerIdPubB64) {
  await sodium.ready;
  const a = fromB64u(myIdPubB64);
  const b = fromB64u(partnerIdPubB64);
  // Sort deterministically so both people see the exact same 8x5 digits.
  let first = a;
  let second = b;
  for (let i = 0; i < Math.min(a.length, b.length); i += 1) {
    if (a[i] !== b[i]) {
      if (a[i] > b[i]) {
        first = b;
        second = a;
      }
      break;
    }
  }
  const combined = new Uint8Array(first.length + second.length);
  combined.set(first, 0);
  combined.set(second, first.length);
  const digest = sodium.crypto_generichash(32, combined);
  const blocks = [];
  for (let i = 0; i < 8; i += 1) {
    const off = i * 4;
    const val =
      ((digest[off] << 24) |
        (digest[off + 1] << 16) |
        (digest[off + 2] << 8) |
        digest[off + 3]) >>>
      0;
    blocks.push(String(val % 100000).padStart(5, "0"));
  }
  return { blocks, fingerprintHash: toB64u(digest) };
}

export async function verifyDeviceListSignature(deviceListObj) {
  await sodium.ready;
  if (!deviceListObj) return { ok: false, devices: [] };
  const rawList = fromB64u(deviceListObj.signed_list);
  const sig = fromB64u(deviceListObj.signature);
  const parsed = JSON.parse(new TextDecoder().decode(rawList));
  const signer = (parsed.devices || []).find((d) => d.pk);
  if (!signer) return { ok: false, devices: [] };
  const valid = sodium.crypto_sign_verify_detached(sig, rawList, fromB64u(signer.pk));
  return { ok: valid, version: parsed.version, devices: parsed.devices || [] };
}

export async function saveEncryptedHistoryItem(item) {
  await sodium.ready;
  const state = await ensureE2EEKeys();
  const key = fromB64u(state.localKey);
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const plain = new TextEncoder().encode(JSON.stringify(item));
  const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, null, null, nonce, key);
  const storeKey = String(item.idempotency_key || item.server_seq);
  await idbSet("history", storeKey, {
    nonce: toB64u(nonce),
    ct: toB64u(ct),
  });
}

export async function loadEncryptedHistory(conversationId = null) {
  await sodium.ready;
  const state = await ensureE2EEKeys();
  const key = fromB64u(state.localKey);
  const db = await openDb();
  const rows = await new Promise((resolve, reject) => {
    const tx = db.transaction("history", "readonly");
    const req = tx.objectStore("history").getAll();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
  const byKey = new Map();
  for (const r of rows) {
    try {
      const plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
        null,
        fromB64u(r.ct),
        null,
        fromB64u(r.nonce),
        key
      );
      const item = JSON.parse(new TextDecoder().decode(plain));
      if (conversationId && item.conversation_id && item.conversation_id !== conversationId) {
        continue;
      }
      if (!item.expires_at || new Date(item.expires_at).getTime() > Date.now()) {
        const k = item.idempotency_key || String(item.server_seq);
        if (!byKey.has(k)) byKey.set(k, item);
      }
    } catch (_e) {
      // Skip unreadable entry.
    }
  }
  return Array.from(byKey.values()).sort((a, b) => {
    const ta = new Date(a.sent_at || a.server_received_at || 0).getTime();
    const tb = new Date(b.sent_at || b.server_received_at || 0).getTime();
    return ta !== tb ? ta - tb : (a.server_seq || 0) - (b.server_seq || 0);
  });
}

const RECOVERY_WORDS = [
  "acorn","amber","anchor","apple","apron","arch","arrow","ash","atlas","autumn",
  "badge","baker","bamboo","banner","barn","basin","beacon","bean","bear","bell",
  "berry","birch","blade","blanket","blaze","bloom","board","boat","bolt","bone",
  "book","boot","border","bough","bowl","box","branch","brass","bread","breeze",
  "brick","bridge","brook","broom","brush","bucket","bud","buffalo","bugle","bulb",
  "bundle","bunk","burrow","butter","button","cabin","cable","cactus","cage","cake",
  "calm","camel","camp","canal","candle","canopy","canyon","cape","carbon","card",
  "cargo","carpet","cart","carve","case","castle","cedar","cellar","chain","chair",
  "chalk","champ","charm","chart","chase","cheek","cheese","cherry","chest","chime",
  "chin","chip","chord","cider","cinder","circle","cistern","city","claim","clamp",
  "clay","clear","cliff","climb","cloak","clock","cloth","cloud","clover","coach",
  "coal","coast","coat","cobble","cocoa","coffee","coil","coin","collar","comb",
  "comet","compass","cone","copper","coral","cord","cork","corn","corner","cotton",
  "couch","cough","count","court","cover","craft","crane","crate","creek","crest",
  "cricket","crisp","crop","cross","crow","crown","crumb","crust","crystal","cube",
  "cup","curb","curl","current","curtain","curve","cushion","cycle","daisy","dance",
  "dart","dawn","day","deck","deer","delta","den","desk","dew","dial",
  "diamond","diary","dice","dime","dinner","dish","dock","dome","door","dot",
  "dove","down","draft","dragon","drain","drama","draw","dream","dress","drift",
  "drill","drink","drip","drive","drop","drum","duck","dune","dusk","dust",
  "eagle","ear","earth","ease","east","echo","edge","eel","egg","elbow",
  "elder","elm","ember","emerald","engine","entry","epoch","equal","errand","essay",
  "evening","event","ever","exact","exam","exit","eye","fable","face","fact",
  "fade","falcon","fall","fame","fan","farm","fast","fawn","feast","feather",
  "feed","fern","ferry","field","fig","file","film","filter","finch","find",
];

export async function generateRecoveryPhrase() {
  await sodium.ready;
  const entropy = sodium.randombytes_buf(24);
  const words = [];
  for (let i = 0; i < 24; i += 1) {
    words.push(RECOVERY_WORDS[entropy[i] % RECOVERY_WORDS.length]);
  }
  return words;
}

export function deriveBackupKeyFromWords(words) {
  const norm = words.map((w) => w.trim().toLowerCase()).join(" ");
  return sodium.crypto_generichash(32, new TextEncoder().encode(`duet-backup-v1|${norm}`));
}

export async function encryptBackupPayload(words, historyItems) {
  await sodium.ready;
  const key = deriveBackupKeyFromWords(words);
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const plain = new TextEncoder().encode(JSON.stringify({ v: 1, items: historyItems }));
  const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, null, null, nonce, key);
  const blob = new Uint8Array(nonce.length + ct.length);
  blob.set(nonce, 0);
  blob.set(ct, nonce.length);
  const digestBuf = await crypto.subtle.digest("SHA-256", blob);
  return {
    encryptedBlobB64: toB64u(blob),
    ciphertextDigestB64: toB64u(new Uint8Array(digestBuf)),
  };
}

export async function decryptBackupPayload(words, encryptedBlobB64) {
  await sodium.ready;
  const key = deriveBackupKeyFromWords(words);
  const blob = fromB64u(encryptedBlobB64);
  const nonceLen = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  if (blob.length < nonceLen + 16) throw new Error("Invalid backup data.");
  const nonce = blob.slice(0, nonceLen);
  const ct = blob.slice(nonceLen);
  const plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, null, nonce, key);
  return JSON.parse(new TextDecoder().decode(plain));
}

export async function encryptAttachmentChunk(fileKeyBytes, attId, chunkIndex, isFinal, plainChunk) {
  await sodium.ready;
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const aad = new TextEncoder().encode(`${attId}|${chunkIndex}|${isFinal ? 1 : 0}`);
  const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plainChunk,
    aad,
    null,
    nonce,
    fileKeyBytes
  );
  // Frame: [4-byte uint32 length][24-byte nonce][ct]
  const frame = new Uint8Array(4 + nonce.length + ct.length);
  const frameLen = nonce.length + ct.length;
  new DataView(frame.buffer).setUint32(0, frameLen, false);
  frame.set(nonce, 4);
  frame.set(ct, 4 + nonce.length);
  return frame;
}

export async function decryptAttachmentFrames(fileKeyB64, attId, expectedChunks, allBytes) {
  await sodium.ready;
  const key = fromB64u(fileKeyB64);
  const nonceLen = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  const view = new DataView(allBytes.buffer, allBytes.byteOffset, allBytes.byteLength);
  let offset = 0;
  let chunkIndex = 0;
  const plainParts = [];
  while (offset < allBytes.length) {
    if (offset + 4 > allBytes.length) throw new Error("Truncated attachment frame.");
    const frameLen = view.getUint32(offset, false);
    offset += 4;
    if (offset + frameLen > allBytes.length || frameLen < nonceLen + 16) {
      throw new Error("Corrupt attachment frame.");
    }
    const nonce = allBytes.slice(offset, offset + nonceLen);
    const ct = allBytes.slice(offset + nonceLen, offset + frameLen);
    offset += frameLen;
    const isFinal = offset === allBytes.length;
    const aad = new TextEncoder().encode(`${attId}|${chunkIndex}|${isFinal ? 1 : 0}`);
    const pt = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, aad, nonce, key);
    plainParts.push(pt);
    chunkIndex += 1;
  }
  if (chunkIndex !== expectedChunks) throw new Error("Attachment chunk count mismatch.");
  const totalLen = plainParts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const p of plainParts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

export function randomFileKey() {
  return crypto.getRandomValues(new Uint8Array(32));
}

async function encryptJsonWithKey(keyBytes, payloadObj) {
  await sodium.ready;
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  const plain = new TextEncoder().encode(JSON.stringify(payloadObj));
  const ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, null, null, nonce, keyBytes);
  const blob = new Uint8Array(nonce.length + ct.length);
  blob.set(nonce, 0);
  blob.set(ct, nonce.length);
  const digestBuf = await crypto.subtle.digest("SHA-256", blob);
  return {
    encryptedBlobB64: toB64u(blob),
    ciphertextDigestB64: toB64u(new Uint8Array(digestBuf)),
  };
}

async function decryptJsonWithKey(keyBytes, encryptedBlobB64) {
  await sodium.ready;
  const blob = fromB64u(encryptedBlobB64);
  const nonceLen = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  if (blob.length < nonceLen + 16) throw new Error("Invalid encrypted payload.");
  const nonce = blob.slice(0, nonceLen);
  const ct = blob.slice(nonceLen);
  const plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, null, nonce, keyBytes);
  return JSON.parse(new TextDecoder().decode(plain));
}

export async function deriveVaultSecrets(passphrase, kdfSaltBytes) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const masterBits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: kdfSaltBytes, iterations: 310000, hash: "SHA-256" },
    baseKey,
    256
  );
  const hkdfKey = await crypto.subtle.importKey("raw", masterBits, "HKDF", false, ["deriveBits"]);
  const authBits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: kdfSaltBytes, info: enc.encode("duet-auth-v1") },
    hkdfKey,
    256
  );
  const vaultBits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: kdfSaltBytes, info: enc.encode("duet-vault-v1") },
    hkdfKey,
    256
  );
  return {
    authProofB64: toB64u(new Uint8Array(authBits)),
    vaultKey: new Uint8Array(vaultBits),
  };
}

export async function encryptAccountVault(passphrase) {
  await sodium.ready;
  const state = await ensureE2EEKeys();
  const kdfSalt = sodium.randombytes_buf(16);
  const { authProofB64, vaultKey } = await deriveVaultSecrets(passphrase, kdfSalt);
  const { encryptedBlobB64 } = await encryptJsonWithKey(vaultKey, {
    v: 1,
    identityPub: state.identityPub,
    identityPriv: state.identityPriv,
    spkPub: state.spkPub,
    spkPriv: state.spkPriv,
    spkSig: state.spkSig,
    otpks: state.otpks,
    localKey: state.localKey,
  });
  return {
    kdf_salt: toB64u(kdfSalt),
    auth_proof: authProofB64,
    encrypted_vault: encryptedBlobB64,
    identityPub: state.identityPub,
  };
}

export async function decryptAccountVault(vaultKeyBytes, encryptedVaultB64) {
  await sodium.ready;
  const parsed = await decryptJsonWithKey(vaultKeyBytes, encryptedVaultB64);
  if (!parsed || !parsed.identityPub || !parsed.identityPriv || !parsed.localKey) {
    throw new Error("Invalid vault payload.");
  }
  sodium.crypto_sign_ed25519_pk_to_curve25519(fromB64u(parsed.identityPub));
  const nextState = {
    identityPub: parsed.identityPub,
    identityPriv: parsed.identityPriv,
    spkPub: parsed.spkPub,
    spkPriv: parsed.spkPriv,
    spkSig: parsed.spkSig,
    otpks: parsed.otpks || [],
    localKey: parsed.localKey,
    uploaded: false,
  };
  await idbSet("e2ee", "identity", nextState);
  return nextState;
}

export async function encryptWithLocalKey(historyItems) {
  const state = await ensureE2EEKeys();
  return encryptJsonWithKey(fromB64u(state.localKey), { v: 1, items: historyItems });
}

export async function decryptWithLocalKey(encryptedBlobB64) {
  const state = await ensureE2EEKeys();
  return decryptJsonWithKey(fromB64u(state.localKey), encryptedBlobB64);
}

export async function signCallData(text) {
  await sodium.ready;
  const state = await ensureE2EEKeys();
  const sig = sodium.crypto_sign_detached(
    new TextEncoder().encode(String(text || "")),
    fromB64u(state.identityPriv)
  );
  return toB64u(sig);
}

export async function verifyPeerCallSignature(pubIdentityKeyB64, text, sigB64) {
  await sodium.ready;
  try {
    return sodium.crypto_sign_verify_detached(
      fromB64u(sigB64),
      new TextEncoder().encode(String(text || "")),
      fromB64u(pubIdentityKeyB64)
    );
  } catch (_e) {
    return false;
  }
}

export async function computeCallSasCode(fpA, fpB) {
  await sodium.ready;
  const pair = [String(fpA || ""), String(fpB || "")].sort().join("|");
  const digest = sodium.crypto_generichash(8, new TextEncoder().encode(`duet-call-sas-v1|${pair}`));
  const val = ((digest[0] << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]) >>> 0;
  return String(val % 10000).padStart(4, "0");
}

