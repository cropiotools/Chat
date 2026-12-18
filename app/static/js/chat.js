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
  idbClearHistory,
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
import { loadPrefs, resolveDisplayName } from "./session_ui.js?v=20261214e";

const shell = document.querySelector(".shell");
const threadEl = document.getElementById("chat-thread");
const emptyEl = document.getElementById("chat-empty");
const formEl = document.getElementById("chat-composer");
const inputEl = document.getElementById("chat-input");
const sendBtnEl = document.getElementById("chat-send-btn");
const replyChip = document.getElementById("reply-chip");
const replyLabel = document.getElementById("reply-label");
const replySnippet = document.getElementById("reply-snippet");
const replyCancelBtn = document.getElementById("reply-cancel");
const chatMoreBtn = document.getElementById("chat-more-btn");
const chatMoreMenu = document.getElementById("chat-more-menu");
const verifyBadge = document.getElementById("verify-badge");
const bannerSlot = document.getElementById("chat-banner");
const notifPrompt = document.getElementById("notif-prompt");
const enableNotifBtn = document.getElementById("enable-notif-btn");
const dismissNotifBtn = document.getElementById("dismiss-notif-btn");
const typingEl = document.getElementById("typing-indicator");
const typingTextEl = document.getElementById("typing-text");
const selectToggleBtn = document.getElementById("select-toggle-btn");
const selectBar = document.getElementById("select-bar");
const selectCountEl = document.getElementById("select-count");
const selectHintEl = document.getElementById("select-hint");
const selectDeleteMeBtn = document.getElementById("select-delete-me");
const selectDeleteAllBtn = document.getElementById("select-delete-all");
const selectCancelBtn = document.getElementById("select-cancel");
const lightboxEl = document.getElementById("img-lightbox");
const lightboxImg = document.getElementById("lightbox-img");
const lightboxVideo = document.getElementById("lightbox-video");
const lightboxPdf = document.getElementById("lightbox-pdf");
const lightboxText = document.getElementById("lightbox-text");
const lightboxName = document.getElementById("lightbox-name");
const lightboxDlBtn = document.getElementById("lightbox-download");
const lightboxCloseBtn = document.getElementById("lightbox-close");
const clearChatBtn = document.getElementById("clear-chat-btn");
const clearModal = document.getElementById("clear-modal");
const clearCloseBtn = document.getElementById("clear-close-btn");
const clear2dBtn = document.getElementById("clear-2d-btn");
const clear1dBtn = document.getElementById("clear-1d-btn");
const clearAllBtn = document.getElementById("clear-all-btn");
const attachChip = document.getElementById("attach-chip");
const attachNameEl = document.getElementById("attach-name");
const attachSizeEl = document.getElementById("attach-size");
const attachRemoveBtn = document.getElementById("attach-remove");
const attachProgFill = document.getElementById("attach-prog-fill");
const presenceEl = document.getElementById("chat-presence");
const presenceTextEl = document.getElementById("chat-presence-text");
const pinnedBarEl = document.getElementById("pinned-bar");
const pinbarJumpBtn = document.getElementById("pinbar-jump");
const pinbarTitleEl = document.getElementById("pinbar-title");
const pinbarSnippetEl = document.getElementById("pinbar-snippet");
const pinbarNextBtn = document.getElementById("pinbar-next");
const pinbarUnpinBtn = document.getElementById("pinbar-unpin");
const msgActionModalEl = document.getElementById("msg-action-modal");
const msgActionCloseBtn = document.getElementById("msg-action-close");
const actionEmojiRowEl = document.getElementById("action-emoji-row");
const actionMsgPreviewEl = document.getElementById("action-msg-preview");
const actionReplyBtn = document.getElementById("action-reply-btn");
const actionPinGroupEl = document.getElementById("action-pin-group");
const actionUnpinBtn = document.getElementById("action-unpin-btn");
const linkGuardModalEl = document.getElementById("link-guard-modal");
const linkGuardCloseBtn = document.getElementById("link-guard-close");
const linkGuardStatusEl = document.getElementById("link-guard-status");
const linkGuardHostEl = document.getElementById("link-guard-host");
const linkGuardReasonsEl = document.getElementById("link-guard-reasons");
const linkGuardUrlEl = document.getElementById("link-guard-url");
const linkGuardCopyBtn = document.getElementById("link-guard-copy");
const linkGuardOpenBtn = document.getElementById("link-guard-open");
const shareScanBarEl = document.getElementById("share-scan-bar");
const shareScanTextEl = document.getElementById("share-scan-text");
const jumpNewBtnEl = document.getElementById("jump-new-btn");
const jumpNewCountEl = document.getElementById("jump-new-count");
const actionEditBtn = document.getElementById("action-edit-btn");
const editChipEl = document.getElementById("edit-chip");
const editSnippetEl = document.getElementById("edit-snippet");
const editCancelBtn = document.getElementById("edit-cancel");

const REACTION_EMOJIS = ["❤️", "👍", "😂", "😮", "😢", "🙏"];
const PIN_DURATION_MS = { "24h": 24 * 3600 * 1000, "7d": 7 * 86400 * 1000, always: null };
const LONG_PRESS_MS = 1000;
const EDIT_WINDOW_MS = 30 * 60 * 1000;
const SHORTENER_HOSTS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "is.gd",
  "rb.gy",
  "cutt.ly",
  "shorturl.at",
  "ow.ly",
  "buff.ly",
  "goo.gl",
]);
const DANGEROUS_SCHEME_RE = /\b(javascript|data|vbscript|file):[^\s]+/gi;
const HTTP_URL_RE = /\b(?:https?:\/\/|www\.)[^\s<>"'`]+/gi;

let convState = null;
let lastCursor = 0;
let pollCount = 0;
let partnerOnline = false;
let partnerLastSeenIso = null;
let partnerDeliveredSeq = 0;
let partnerReadSeq = 0;
let lastSentReadSeq = 0;
let readReceiptInFlight = false;
let vaultSyncTimer = null;
let canSyncVaultBackup = false;
let chatPrefs = { autoPreviewImages: true };
let selectMode = false;
let lastTypingSentAt = 0;
let typingStopTimer = null;
let activeLightboxAtt = null;
let isFetchingMessages = false;
let isNetworkOffline = false;
let sseErrorCount = 0;
let netBannerTimer = null;
let initialSyncDone = false;
let unreadCount = 0;
let audioCtx = null;
let swRegistration = null;
let activeReplyTo = null;
let activeEditTarget = null;
let activeActionKey = null;
let activeGuardedLink = null;
let pinnedCycleIndex = 0;
let suppressClickUntil = 0;
let unseenWhileScrolledUp = 0;
const seenIds = new Set();
const seenCallLogIds = new Set();
const itemMap = new Map();
const selectedKeys = new Set();
const previewUrlCache = new Map();
let deletedKeys = new Set();
let missingAttachmentIds = new Set();

const SAFE_IMAGE_MIMES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
const SAFE_VIDEO_MIMES = new Set(["video/mp4", "video/webm", "video/ogg", "video/quicktime"]);
const SAFE_TEXT_MIMES = new Set(["text/plain", "text/markdown", "text/csv", "application/json"]);
const AUTO_PREVIEW_MAX_BYTES = 25 * 1024 * 1024;
const textPreviewCache = new Map();

async function markAttachmentMissing(attId) {
  if (!attId) return;
  missingAttachmentIds.add(attId);
  const trimmed = Array.from(missingAttachmentIds).slice(-200);
  missingAttachmentIds = new Set(trimmed);
  await idbSet("prefs", "missing_att_ids", trimmed);
}

function getPreviewSpec(att) {
  if (!att) return null;
  const rawMime = String(att.mime || "").toLowerCase().split(";")[0].trim();
  const name = String(att.name || "").toLowerCase();

  if (SAFE_IMAGE_MIMES.has(rawMime)) return { kind: "image", mime: rawMime };
  if (name.endsWith(".png")) return { kind: "image", mime: "image/png" };
  if (name.endsWith(".jpg") || name.endsWith(".jpeg")) return { kind: "image", mime: "image/jpeg" };
  if (name.endsWith(".webp")) return { kind: "image", mime: "image/webp" };
  if (name.endsWith(".gif")) return { kind: "image", mime: "image/gif" };

  if (SAFE_VIDEO_MIMES.has(rawMime)) return { kind: "video", mime: rawMime };
  if (name.endsWith(".mp4") || name.endsWith(".m4v")) return { kind: "video", mime: "video/mp4" };
  if (name.endsWith(".webm")) return { kind: "video", mime: "video/webm" };
  if (name.endsWith(".mov")) return { kind: "video", mime: "video/quicktime" };
  if (name.endsWith(".ogv")) return { kind: "video", mime: "video/ogg" };

  if (rawMime === "application/pdf" || rawMime === "application/x-pdf" || name.endsWith(".pdf")) {
    return { kind: "pdf", mime: "application/pdf" };
  }
  if (
    rawMime === "application/zip" ||
    rawMime === "application/x-zip-compressed" ||
    name.endsWith(".zip")
  ) {
    return { kind: "zip", mime: "application/zip" };
  }
  if (
    SAFE_TEXT_MIMES.has(rawMime) ||
    name.endsWith(".txt") ||
    name.endsWith(".md") ||
    name.endsWith(".csv") ||
    name.endsWith(".json") ||
    name.endsWith(".log")
  ) {
    return { kind: "text", mime: rawMime || "text/plain" };
  }
  return null;
}

function getSafeImageMime(att) {
  const spec = getPreviewSpec(att);
  return spec && spec.kind === "image" ? spec.mime : null;
}

function parseZipEntries(bytes) {
  // Locate ZIP End of Central Directory (0x06054b50) and list filenames + uncompressed sizes.
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const minOffset = Math.max(0, bytes.length - 65557);
  let eocdOffset = -1;
  for (let i = bytes.length - 22; i >= minOffset; i -= 1) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) return null;
  const totalEntries = view.getUint16(eocdOffset + 10, true);
  let ptr = view.getUint32(eocdOffset + 16, true);
  const dec = new TextDecoder("utf-8", { fatal: false });
  const lines = [];
  const cap = Math.min(totalEntries, 60);
  for (let idx = 0; idx < cap && ptr + 46 <= bytes.length; idx += 1) {
    if (view.getUint32(ptr, true) !== 0x02014b50) break;
    const uncompSize = view.getUint32(ptr + 24, true);
    const nameLen = view.getUint16(ptr + 28, true);
    const extraLen = view.getUint16(ptr + 30, true);
    const commentLen = view.getUint16(ptr + 32, true);
    const nameBytes = bytes.slice(ptr + 46, ptr + 46 + nameLen);
    const entryName = dec.decode(nameBytes);
    const sizeText = uncompSize >= 1024 ? `${Math.round(uncompSize / 1024)} KB` : `${uncompSize} B`;
    lines.push(`• ${entryName} (${sizeText})`);
    ptr += 46 + nameLen + extraLen + commentLen;
  }
  if (totalEntries > cap) lines.push(`... and ${totalEntries - cap} more`);
  return `ZIP archive (${totalEntries} files):\n${lines.join("\n")}`;
}

async function decryptAttachmentBytes(att) {
  if (missingAttachmentIds.has(att.id)) {
    const err = new Error("Attachment unavailable.");
    err.code = "NOT_FOUND";
    throw err;
  }
  const resp = await fetch(`/v1/attachments/${att.id}`);
  if (resp.status === 404) {
    await markAttachmentMissing(att.id);
    const err = new Error("Attachment unavailable.");
    err.code = "NOT_FOUND";
    throw err;
  }
  if (!resp.ok) throw new Error("Download failed.");
  const cipherBytes = new Uint8Array(await resp.arrayBuffer());
  return decryptAttachmentFrames(
    att.key,
    att.id,
    Number(att.chunks || 1),
    cipherBytes
  );
}

async function decryptAttachmentBlob(att, mime = "application/octet-stream") {
  const plainBytes = await decryptAttachmentBytes(att);
  return new Blob([plainBytes], { type: mime });
}

const pdfMetaCache = new Map();
const isMobileDevice = /Android|iPhone|iPad|iPod/i.test(navigator.userAgent || "");

function parsePdfSummary(bytes) {
  try {
    const sample = new TextDecoder("latin1").decode(bytes.slice(0, 65536));
    const tail = bytes.length > 65536 ? new TextDecoder("latin1").decode(bytes.slice(-65536)) : sample;
    const verMatch = sample.match(/%PDF-(\d\.\d)/);
    const matches = Array.from((sample + tail).matchAll(/\/Type\s*\/Pages\b[^]*?\/Count\s+(\d+)/g));
    const maxPages = matches.reduce((best, m) => Math.max(best, Number(m[1]) || 0), 0);
    const kb = Math.max(1, Math.round(bytes.length / 1024));
    const parts = [verMatch ? `PDF ${verMatch[1]}` : "PDF document"];
    if (maxPages > 0) parts.push(`${maxPages} page${maxPages === 1 ? "" : "s"}`);
    parts.push(`${kb} KB`);
    return parts.join(" · ");
  } catch (_e) {
    return "PDF document";
  }
}

async function inflateBytes(compressed) {
  if (typeof DecompressionStream !== "function") return null;
  for (const fmt of ["deflate", "deflate-raw"]) {
    try {
      const ds = new DecompressionStream(fmt);
      const writer = ds.writable.getWriter();
      writer.write(compressed).catch(() => null);
      writer.close().catch(() => null);
      const ab = await new Response(ds.readable).arrayBuffer();
      return new Uint8Array(ab);
    } catch (_e) {
      // Try next format.
    }
  }
  return null;
}

function extractPdfOperatorsText(rawAscii) {
  const chunks = [];
  const tjMatches = rawAscii.matchAll(/\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj/g);
  for (const m of tjMatches) {
    const cleaned = m[1].replace(/\\([nrt()\\])/g, "$1").trim();
    if (cleaned) chunks.push(cleaned);
    if (chunks.length >= 250) break;
  }
  return chunks.join(" ").replace(/\s+/g, " ").trim();
}

async function extractPdfTextSnippet(bytes) {
  try {
    const latin = new TextDecoder("latin1").decode(bytes.slice(0, 1024 * 1024));
    const collected = [];
    let start = 0;
    for (let s = 0; s < 6; s += 1) {
      const sIdx = latin.indexOf("stream", start);
      if (sIdx < 0) break;
      let bodyStart = sIdx + 6;
      if (latin[bodyStart] === "\r") bodyStart += 1;
      if (latin[bodyStart] === "\n") bodyStart += 1;
      const eIdx = latin.indexOf("endstream", bodyStart);
      if (eIdx < 0) break;
      const streamBytes = bytes.slice(bodyStart, Math.min(eIdx, bodyStart + 262144));
      const inflated = await inflateBytes(streamBytes);
      const decoded = inflated
        ? new TextDecoder("latin1").decode(inflated)
        : latin.slice(bodyStart, Math.min(eIdx, bodyStart + 65536));
      const text = extractPdfOperatorsText(decoded);
      if (text) collected.push(text);
      start = eIdx + 9;
      if (collected.join(" ").length >= 1500) break;
    }
    if (collected.length === 0) {
      const direct = extractPdfOperatorsText(latin);
      if (direct) collected.push(direct);
    }
    return collected.join("\n\n").slice(0, 1800);
  } catch (_e) {
    return "";
  }
}

async function getPreviewObjectUrl(att, safeMime, includePdfMeta = false) {
  if (previewUrlCache.has(att.id)) return previewUrlCache.get(att.id);
  const plainBytes = await decryptAttachmentBytes(att);
  if (includePdfMeta) {
    const summary = parsePdfSummary(plainBytes);
    const snippet = isMobileDevice ? await extractPdfTextSnippet(plainBytes) : "";
    pdfMetaCache.set(att.id, { summary, snippet });
  }
  const blob = new Blob([plainBytes], { type: safeMime });
  const url = URL.createObjectURL(blob);
  previewUrlCache.set(att.id, url);
  return url;
}

async function getPreviewText(att, kind) {
  if (textPreviewCache.has(att.id)) return textPreviewCache.get(att.id);
  const plainBytes = await decryptAttachmentBytes(att);
  let summary = "";
  if (kind === "zip") {
    summary = parseZipEntries(plainBytes) || "Could not read ZIP directory. Use Download.";
  } else {
    const slice = plainBytes.slice(0, 200000);
    summary = new TextDecoder("utf-8", { fatal: false }).decode(slice);
    if (plainBytes.length > 200000) summary += "\n\n[Preview truncated — Download full file]";
  }
  textPreviewCache.set(att.id, summary);
  return summary;
}

function closeLightbox() {
  if (!lightboxEl) return;
  lightboxEl.classList.add("is-hidden");
  if (lightboxImg) {
    lightboxImg.classList.add("is-hidden");
    lightboxImg.removeAttribute("src");
  }
  if (lightboxVideo) {
    lightboxVideo.pause();
    lightboxVideo.classList.add("is-hidden");
    lightboxVideo.removeAttribute("src");
  }
  if (lightboxPdf) {
    lightboxPdf.classList.add("is-hidden");
    lightboxPdf.removeAttribute("src");
  }
  if (lightboxText) {
    lightboxText.classList.add("is-hidden");
    lightboxText.textContent = "";
  }
  activeLightboxAtt = null;
}

function openLightbox(att, urlOrText, kind = "image") {
  if (!lightboxEl) return;
  closeLightbox();
  activeLightboxAtt = att;
  if (lightboxName) lightboxName.textContent = att.name || "Preview";
  if (kind === "video" && lightboxVideo) {
    lightboxVideo.src = urlOrText;
    lightboxVideo.classList.remove("is-hidden");
  } else if (kind === "pdf" && lightboxPdf) {
    lightboxPdf.src = urlOrText;
    lightboxPdf.classList.remove("is-hidden");
  } else if ((kind === "text" || kind === "zip") && lightboxText) {
    lightboxText.textContent = urlOrText;
    lightboxText.classList.remove("is-hidden");
  } else if (lightboxImg) {
    lightboxImg.src = urlOrText;
    lightboxImg.alt = att.name || "Image preview";
    lightboxImg.classList.remove("is-hidden");
  }
  lightboxEl.classList.remove("is-hidden");
}

function updateSelectUI() {
  if (!threadEl) return;
  threadEl.classList.toggle("is-selecting", selectMode);
  if (selectToggleBtn) {
    selectToggleBtn.setAttribute("aria-pressed", selectMode ? "true" : "false");
  }
  if (!selectBar) return;
  selectBar.classList.toggle("is-hidden", !selectMode);
  if (!selectMode) return;

  const count = selectedKeys.size;
  if (selectCountEl) selectCountEl.textContent = `${count} selected`;
  if (selectDeleteMeBtn) selectDeleteMeBtn.disabled = count === 0;

  let allMine = count > 0;
  let hasReceived = false;
  for (const key of selectedKeys) {
    const it = itemMap.get(key);
    if (!it || !convState || it.sender_account_id !== convState.self.id) {
      allMine = false;
      hasReceived = true;
      break;
    }
  }
  if (selectDeleteAllBtn) {
    selectDeleteAllBtn.classList.toggle("is-hidden", !allMine);
    selectDeleteAllBtn.disabled = !allMine;
  }
  if (selectHintEl) {
    const showHint = count > 0 && hasReceived;
    selectHintEl.classList.toggle("is-hidden", !showHint);
    selectHintEl.textContent = showHint
      ? "Received messages can only be deleted for you."
      : "";
  }
}

function setMessageSelected(msgEl, key, checked) {
  if (checked) {
    selectedKeys.add(key);
  } else {
    selectedKeys.delete(key);
  }
  msgEl.classList.toggle("is-selected", checked);
  const cb = msgEl.querySelector(".msg__checkbox");
  if (cb) cb.checked = checked;
  updateSelectUI();
}

function clearReplySelection() {
  activeReplyTo = null;
  if (replyChip) replyChip.classList.add("is-hidden");
}

function selectMessageForReply(item) {
  if (!item || !item.idempotency_key || selectMode) return;
  if (activeEditTarget) clearEditMode(true);
  const snippet = item.attachment
    ? `Attachment: ${item.attachment.name || "Encrypted file"}`
    : String(item.text || "").trim().slice(0, 120) || "Message";
  activeReplyTo = {
    key: item.idempotency_key,
    sender_account_id: item.sender_account_id,
    sender_name: item.sender_display_name || "Message",
    snippet,
  };
  const visibleReplyName = resolveDisplayName(
    Boolean(convState && item.sender_account_id === convState.self.id),
    activeReplyTo.sender_name,
    chatPrefs
  );
  if (replyLabel) replyLabel.textContent = `Replying to ${visibleReplyName}`;
  if (replySnippet) replySnippet.textContent = activeReplyTo.snippet;
  if (replyChip) replyChip.classList.remove("is-hidden");
  inputEl?.focus();
}

function jumpToMessage(targetKey) {
  if (!threadEl || !targetKey) return;
  const targetNode = Array.from(threadEl.children).find(
    (el) => el.dataset && el.dataset.msgKey === targetKey
  );
  if (!targetNode) return;
  targetNode.scrollIntoView({ behavior: "smooth", block: "center" });
  targetNode.classList.add("msg--highlight");
  setTimeout(() => targetNode.classList.remove("msg--highlight"), 1200);
}

function formatExpiryLabel(isoStr) {
  if (!isoStr) return "";
  const ts = new Date(isoStr).getTime();
  if (!Number.isFinite(ts)) return "";
  const msLeft = ts - Date.now();
  if (msLeft <= 0) return "Expired on server";
  const totalHours = Math.floor(msLeft / 3600000);
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  if (days > 0) return `Expires in ${days}d ${hours}h`;
  if (hours > 0) return `Expires in ${hours}h`;
  return "Expires in <1h";
}

function exitSelectMode() {
  selectMode = false;
  selectedKeys.clear();
  if (threadEl) {
    for (const node of threadEl.querySelectorAll(".msg.is-selected")) {
      node.classList.remove("is-selected");
      const cb = node.querySelector(".msg__checkbox");
      if (cb) cb.checked = false;
    }
  }
  updateSelectUI();
}

function isNearBottom(thresholdPx = 90) {
  if (!threadEl) return true;
  return threadEl.scrollHeight - threadEl.scrollTop - threadEl.clientHeight <= thresholdPx;
}

function updateJumpNewBtn() {
  if (!jumpNewBtnEl || !jumpNewCountEl) return;
  if (unseenWhileScrolledUp <= 0 || isNearBottom(60)) {
    unseenWhileScrolledUp = 0;
    jumpNewBtnEl.classList.add("is-hidden");
    return;
  }
  jumpNewCountEl.textContent = String(unseenWhileScrolledUp);
  jumpNewBtnEl.classList.remove("is-hidden");
}

function updateTypingBanner(isTyping) {
  if (!typingEl) return;
  const wasNear = isNearBottom(90);
  if (isTyping && convState) {
    if (typingTextEl) {
      typingTextEl.textContent = resolveDisplayName(
        false,
        convState.partner ? convState.partner.display_name : "Partner",
        chatPrefs
      );
    }
    if (threadEl && typingEl.parentElement === threadEl) {
      threadEl.appendChild(typingEl);
    }
    typingEl.classList.remove("is-hidden");
    if (threadEl && wasNear) threadEl.scrollTop = threadEl.scrollHeight;
  } else {
    typingEl.classList.add("is-hidden");
  }
}

async function sendTypingSignal(isTyping) {
  if (!convState) return;
  try {
    await fetch("/v1/typing", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        conversation_id: convState.conversation_id,
        typing: Boolean(isTyping),
      }),
    });
  } catch (_err) {
    // Non-fatal ephemeral indicator.
  }
}

function cursorStorageKey() {
  return convState ? `cursor:${convState.self.device_id}:${convState.conversation_id}` : "";
}

function dayKeyFromMs(tsMs) {
  const n = Number(tsMs || 0);
  if (!Number.isFinite(n) || n <= 0) return "";
  const d = new Date(n);
  if (Number.isNaN(d.getTime())) return "";
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function formatDayLabel(dayKey) {
  if (!dayKey) return "";
  const [y, m, day] = dayKey.split("-").map(Number);
  const target = new Date(y, m - 1, day);
  const now = new Date();
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (target.getTime() === today.getTime()) return "Today";
  if (target.getTime() === yesterday.getTime()) return "Yesterday";
  return target.toLocaleDateString([], { day: "2-digit", month: "short", year: "numeric" });
}

function syncDayDividers() {
  if (!threadEl) return;
  for (const old of Array.from(threadEl.querySelectorAll(".day-divider"))) {
    old.remove();
  }
  let lastDayKey = "";
  for (const msg of Array.from(threadEl.querySelectorAll(".msg:not(.msg--typing)"))) {
    const dk = dayKeyFromMs(msg.dataset?.ts);
    if (!dk || dk === lastDayKey) continue;
    lastDayKey = dk;
    const div = document.createElement("div");
    div.className = "day-divider";
    div.dataset.dayKey = dk;
    const chip = document.createElement("span");
    chip.className = "day-divider__chip";
    chip.textContent = formatDayLabel(dk);
    div.appendChild(chip);
    threadEl.insertBefore(div, msg);
  }
}

function updateEmptyState() {
  if (!emptyEl || !threadEl) return;
  syncDayDividers();
  const hasMsgs = threadEl.querySelector(".msg:not(.msg--typing)") !== null;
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
  selectedKeys.delete(targetKey);
  if (threadEl) {
    for (const node of Array.from(threadEl.children)) {
      if (node.dataset && node.dataset.msgKey === targetKey) {
        node.remove();
      }
    }
  }
  updateEmptyState();
  updateSelectUI();
  refreshPinnedBar();
  scheduleVaultBackupSync();
}

async function deleteSelectedMessages(forEveryone = false) {
  if (!convState || selectedKeys.size === 0) return;
  const keys = Array.from(selectedKeys);
  const items = keys.map((k) => itemMap.get(k)).filter(Boolean);
  const allMine =
    items.length === keys.length &&
    items.every((it) => it.sender_account_id === convState.self.id);

  for (const key of keys) {
    await removeMessageLocally(key, itemMap.get(key) || null);
  }
  exitSelectMode();

  if (!forEveryone || !allMine) return;
  try {
    await fetch("/v1/messages/delete", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        conversation_id: convState.conversation_id,
        idempotency_keys: keys,
      }),
    });
    await sendEncryptedPayload({
      v: 1,
      type: "delete",
      target_keys: keys,
      target_key: keys[0],
    });
  } catch (_err) {
    // Local deletion already succeeded; network sync can retry if needed.
  }
}

function getCsrf() {
  return shell ? shell.dataset.csrf || "" : "";
}

function syncRotatedCsrf(resp) {
  const next = resp?.headers?.get?.("X-Rotated-CSRF");
  if (shell && next) shell.dataset.csrf = next;
}

function showBanner(text, kind = "warn", opts = null) {
  if (!bannerSlot) return;
  if (netBannerTimer) {
    clearTimeout(netBannerTimer);
    netBannerTimer = null;
  }
  bannerSlot.textContent = "";
  if (!text) return;
  const p = document.createElement("p");
  p.className = `banner banner--${kind}`;
  p.setAttribute("role", kind === "warn" ? "alert" : "status");
  if (opts && opts.loading) {
    const sp = document.createElement("span");
    sp.className = "spinner spinner--sm";
    sp.setAttribute("aria-hidden", "true");
    p.appendChild(sp);
  }
  const body = document.createElement("span");
  body.className = "banner__body";
  const title = document.createElement("span");
  title.className = "banner__title";
  title.textContent = text;
  body.appendChild(title);
  p.appendChild(body);
  bannerSlot.appendChild(p);
}

function markNetworkDown(msg = null) {
  isNetworkOffline = true;
  const text =
    msg ||
    (navigator.onLine
      ? "Weak network — reconnecting…"
      : "Offline — waiting to reconnect…");
  showBanner(text, navigator.onLine ? "muted" : "warn", { loading: true });
}

function markNetworkRecovered() {
  const wasOffline = isNetworkOffline;
  if (!wasOffline && sseErrorCount === 0) return;
  isNetworkOffline = false;
  sseErrorCount = 0;
  // Normal 25s SSE stream refreshes bump sseErrorCount to 1 without dropping offline; keep those silent.
  if (!wasOffline) return;
  sendPresenceState(true);
  showBanner("Back online — synced.", "accent");
  netBannerTimer = setTimeout(() => {
    netBannerTimer = null;
    if (!isNetworkOffline && bannerSlot?.textContent?.includes("Back online")) {
      showBanner("");
    }
  }, 2200);
}

function formatTime(isoStr) {
  try {
    return new Date(isoStr).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch (_e) {
    return "";
  }
}

function getMsgNode(targetKey) {
  if (!threadEl || !targetKey) return null;
  for (const node of threadEl.children) {
    if (node.dataset && node.dataset.msgKey === targetKey) return node;
  }
  return null;
}

function messagePreviewText(item) {
  if (!item) return "Message";
  if (item.attachment) return `Attachment: ${item.attachment.name || "Encrypted file"}`;
  return String(item.text || "").trim().slice(0, 120) || "Message";
}

function splitTrailingPunctuation(raw) {
  let clean = raw;
  let trail = "";
  while (clean.length > 0) {
    const ch = clean.slice(-1);
    if (/[.,;:!?]/.test(ch)) {
      clean = clean.slice(0, -1);
      trail = ch + trail;
      continue;
    }
    if (ch === ")") {
      const opens = (clean.match(/\(/g) || []).length;
      const closes = (clean.match(/\)/g) || []).length;
      if (closes > opens) {
        clean = clean.slice(0, -1);
        trail = ch + trail;
        continue;
      }
    }
    break;
  }
  return { clean, trail };
}

function scanUrlSecurity(rawToken) {
  const token = String(rawToken || "").trim();
  if (!token) return { status: "blocked", href: null, host: "", reasons: ["Empty link."] };
  if (/^(javascript|data|vbscript|file):/i.test(token)) {
    return {
      status: "blocked",
      href: null,
      host: "unsafe-scheme",
      reasons: ["Blocked unsafe script or data URI scheme."],
    };
  }
  const normalized = /^www\./i.test(token) ? `https://${token}` : token;
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch (_e) {
    return { status: "blocked", href: null, host: "", reasons: ["Malformed URL."] };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return {
      status: "blocked",
      href: null,
      host: parsed.protocol,
      reasons: [`Unsupported URL protocol (${parsed.protocol}).`],
    };
  }
  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^www\./, "");
  const reasons = [];
  if (parsed.protocol === "http:") {
    reasons.push("Unencrypted HTTP link (not HTTPS).");
  }
  if (parsed.username || parsed.password) {
    reasons.push("Contains embedded credentials (@ spoof risk).");
  }
  if (host.split(".").some((lbl) => lbl.startsWith("xn--")) || /[^\x00-\x7F]/.test(host)) {
    reasons.push("Lookalike internationalized / punycode domain.");
  }
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[")) {
    reasons.push("Uses a raw IP address instead of a domain name.");
  }
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
    reasons.push("Points to a local or internal network host.");
  }
  if (/\.(apk|exe|bat|cmd|msi|scr|vbs|ps1|sh|dmg|pkg)$/i.test(parsed.pathname)) {
    reasons.push("Links directly to an executable or installer file.");
  }
  if (SHORTENER_HOSTS.has(bareHost)) {
    reasons.push("Shortened link hides its real destination.");
  }
  return {
    status: reasons.length === 0 ? "verified" : "caution",
    href: parsed.href,
    host: bareHost || host,
    protocol: parsed.protocol.replace(":", "").toUpperCase(),
    reasons,
  };
}

function scanMessageLinks(text) {
  const str = String(text || "");
  const matches = [];
  DANGEROUS_SCHEME_RE.lastIndex = 0;
  let m;
  while ((m = DANGEROUS_SCHEME_RE.exec(str)) !== null) {
    matches.push({
      start: m.index,
      end: m.index + m[0].length,
      display: m[0],
      scan: scanUrlSecurity(m[0]),
    });
  }
  HTTP_URL_RE.lastIndex = 0;
  while ((m = HTTP_URL_RE.exec(str)) !== null) {
    const start = m.index;
    if (matches.some((x) => start >= x.start && start < x.end)) continue;
    const { clean } = splitTrailingPunctuation(m[0]);
    if (!clean) continue;
    matches.push({
      start,
      end: start + clean.length,
      display: clean,
      scan: scanUrlSecurity(clean),
    });
  }
  matches.sort((a, b) => a.start - b.start);
  return matches;
}

function closeLinkGuardModal() {
  activeGuardedLink = null;
  if (linkGuardModalEl) linkGuardModalEl.classList.add("is-hidden");
}

function openLinkGuardModal(scan) {
  if (!linkGuardModalEl || !scan) return;
  activeGuardedLink = scan;
  if (linkGuardStatusEl) {
    linkGuardStatusEl.textContent =
      scan.status === "verified"
        ? "Scanned & secured: HTTPS verified link with no threat flags."
        : scan.status === "caution"
          ? "Security caution: review before opening this link."
          : "Unsafe link blocked.";
  }
  if (linkGuardHostEl) {
    linkGuardHostEl.textContent = scan.host ? `${scan.protocol || "HTTPS"} · ${scan.host}` : "Unknown host";
  }
  if (linkGuardReasonsEl) {
    linkGuardReasonsEl.textContent = "";
    const lines =
      scan.reasons && scan.reasons.length
        ? scan.reasons
        : ["HTTPS protocol verified", "No embedded credentials or punycode spoofing", "No executable installer extension"];
    for (const line of lines) {
      const li = document.createElement("li");
      li.textContent = line;
      linkGuardReasonsEl.appendChild(li);
    }
  }
  if (linkGuardUrlEl) linkGuardUrlEl.textContent = scan.href || "";
  if (linkGuardOpenBtn) {
    linkGuardOpenBtn.classList.toggle("is-hidden", !scan.href || scan.status === "blocked");
    linkGuardOpenBtn.textContent = scan.status === "verified" ? "Open link" : "Open anyway";
  }
  linkGuardModalEl.classList.remove("is-hidden");
}

function updateComposerLinkScan(text) {
  if (!shareScanBarEl || !shareScanTextEl) return { hasBlocked: false };
  const matches = scanMessageLinks(text);
  if (matches.length === 0) {
    shareScanBarEl.className = "scanbar is-hidden";
    shareScanTextEl.textContent = "";
    return { hasBlocked: false };
  }
  const blocked = matches.find((m) => m.scan.status === "blocked");
  const caution = matches.find((m) => m.scan.status === "caution");
  if (blocked) {
    shareScanBarEl.className = "scanbar scanbar--blocked";
    shareScanTextEl.textContent = `Blocked unsafe link: ${blocked.scan.reasons[0]}`;
    return { hasBlocked: true };
  }
  if (caution) {
    shareScanBarEl.className = "scanbar scanbar--warn";
    shareScanTextEl.textContent = `Link check (${caution.scan.host}): ${caution.scan.reasons[0]}`;
    return { hasBlocked: false };
  }
  const hosts = Array.from(new Set(matches.map((m) => m.scan.host))).join(", ");
  shareScanBarEl.className = "scanbar scanbar--ok";
  shareScanTextEl.textContent = `Scanned & secured (${hosts}) · Ready to share`;
  return { hasBlocked: false };
}

function renderLinkifiedText(veilEl, rawText, bubbleEl) {
  const text = String(rawText || "");
  const matches = scanMessageLinks(text);
  if (matches.length === 0) {
    veilEl.textContent = text;
    return;
  }
  veilEl.textContent = "";
  let pos = 0;
  const scannedLinks = [];
  for (const match of matches) {
    if (match.start > pos) {
      veilEl.appendChild(document.createTextNode(text.slice(pos, match.start)));
    }
    const { scan } = match;
    if (scan.status === "blocked" || !scan.href) {
      const blockedSpan = document.createElement("span");
      blockedSpan.className = "muted";
      blockedSpan.textContent = "[Blocked unsafe link]";
      veilEl.appendChild(blockedSpan);
    } else {
      scannedLinks.push(scan);
      const a = document.createElement("a");
      a.className = `msg-link ${scan.status === "verified" ? "msg-link--verified" : "msg-link--caution"}`;
      a.href = scan.href;
      a.target = "_blank";
      a.rel = "noopener noreferrer nofollow";
      a.setAttribute("referrerpolicy", "no-referrer");
      a.textContent = match.display;
      a.addEventListener("click", (e) => {
        if (selectMode || Date.now() < suppressClickUntil) {
          e.preventDefault();
          return;
        }
        const frame = document.querySelector(".chat-frame");
        const hiddenByVeil = !frame?.classList.contains("veil--off") && !veilEl.classList.contains("is-revealed");
        if (hiddenByVeil) {
          e.preventDefault();
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        if (scan.status === "verified") {
          window.open(scan.href, "_blank", "noopener,noreferrer");
        } else {
          openLinkGuardModal(scan);
        }
      });
      veilEl.appendChild(a);
    }
    pos = match.end;
  }
  if (pos < text.length) {
    veilEl.appendChild(document.createTextNode(text.slice(pos)));
  }
  if (bubbleEl && scannedLinks.length > 0) {
    const chipList = document.createElement("div");
    chipList.className = "link-scan-list";
    const seenHosts = new Set();
    for (const scan of scannedLinks) {
      if (seenHosts.has(scan.href)) continue;
      seenHosts.add(scan.href);
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = `link-scan-chip ${
        scan.status === "verified" ? "link-scan-chip--ok" : "link-scan-chip--warn"
      }`;
      const ico = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      ico.setAttribute("class", "icon");
      ico.setAttribute("aria-hidden", "true");
      const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
      use.setAttribute("href", scan.status === "verified" ? "#i-shield" : "#i-alert");
      ico.appendChild(use);
      const lbl = document.createElement("span");
      lbl.className = "link-scan-chip__txt";
      lbl.textContent =
        scan.status === "verified"
          ? `Scanned & secured · ${scan.host}`
          : `Check link · ${scan.host}`;
      chip.append(ico, lbl);
      chip.addEventListener("click", (e) => {
        if (selectMode) return;
        e.stopPropagation();
        openLinkGuardModal(scan);
      });
      chipList.appendChild(chip);
    }
    bubbleEl.appendChild(chipList);
  }
}

function processIncomingShareParams() {
  if (!inputEl) return;
  const params = new URLSearchParams(window.location.search);
  const title = (params.get("share_title") || "").trim();
  const text = (params.get("share_text") || "").trim();
  const url = (params.get("share_url") || "").trim();
  if (!title && !text && !url) return;

  const parts = [];
  if (title && !text.includes(title) && !url.includes(title)) parts.push(title);
  if (text) parts.push(text);
  if (url && !text.includes(url)) parts.push(url);
  const combined = parts.join(" ").trim();
  if (combined) {
    inputEl.value = combined;
    updateComposerLinkScan(combined);
    inputEl.focus();
  }
  try {
    window.history.replaceState({}, "", "/chat");
  } catch (_e) {
    // Ignore history API restrictions.
  }
}

function normalizePinState(item) {
  if (!item || !item.pinned) return null;
  const until = item.pinned.pin_until;
  if (until) {
    const expMs = new Date(until).getTime();
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
      item.pinned = null;
      return null;
    }
  }
  return item.pinned;
}

function pinDurationText(dur) {
  if (dur === "24h") return "24 hours";
  if (dur === "7d") return "7 days";
  return "Always";
}

function applyPinBadgeForNode(node, item) {
  if (!node) return;
  const badge = node.querySelector(".msg__pin-badge");
  if (!badge) return;
  const pin = normalizePinState(item);
  if (!pin) {
    badge.classList.add("is-hidden");
    return;
  }
  badge.classList.remove("is-hidden");
  const txt = badge.querySelector(".msg__pin-text");
  if (txt) txt.textContent = pinDurationText(pin.duration_label);
}

function renderReactionsForNode(node, item) {
  if (!node) return;
  const box = node.querySelector(".msg__reactions");
  if (!box) return;
  box.textContent = "";
  const reactions = item && item.reactions && typeof item.reactions === "object" ? item.reactions : {};
  const counts = new Map();
  const selfId = convState?.self?.id || "";
  const myEmoji = selfId ? reactions[selfId] || "" : "";
  for (const emoji of Object.values(reactions)) {
    if (!emoji) continue;
    counts.set(emoji, (counts.get(emoji) || 0) + 1);
  }
  if (counts.size === 0) {
    box.classList.add("is-hidden");
    return;
  }
  box.classList.remove("is-hidden");
  for (const [emoji, count] of counts.entries()) {
    const pill = document.createElement("button");
    pill.type = "button";
    pill.className = `reaction-pill${myEmoji === emoji ? " reaction-pill--mine" : ""}`;
    pill.textContent = count > 1 ? `${emoji} ${count}` : emoji;
    pill.setAttribute("aria-label", `React ${emoji}`);
    pill.addEventListener("click", (e) => {
      if (selectMode) return;
      e.stopPropagation();
      toggleReaction(itemMap.get(item.idempotency_key) || item, emoji);
    });
    box.appendChild(pill);
  }
}

function getActivePinnedItems() {
  const active = [];
  for (const item of itemMap.values()) {
    if (!item || deletedKeys.has(item.idempotency_key)) continue;
    const pin = normalizePinState(item);
    if (pin) active.push(item);
  }
  active.sort(
    (a, b) =>
      new Date(b.pinned?.pinned_at || 0).getTime() - new Date(a.pinned?.pinned_at || 0).getTime()
  );
  return active;
}

function refreshPinnedBar() {
  if (!pinnedBarEl) return;
  const active = getActivePinnedItems();
  if (active.length === 0) {
    pinnedBarEl.classList.add("is-hidden");
    pinnedCycleIndex = 0;
    return;
  }
  if (pinnedCycleIndex >= active.length) pinnedCycleIndex = 0;
  const current = active[pinnedCycleIndex];
  const pin = current.pinned;
  pinnedBarEl.classList.remove("is-hidden");
  if (pinbarTitleEl) {
    const countNote = active.length > 1 ? ` (${pinnedCycleIndex + 1}/${active.length})` : "";
    pinbarTitleEl.textContent = `Pinned · ${pinDurationText(pin.duration_label)}${countNote}`;
  }
  if (pinbarSnippetEl) {
    const isSelf = Boolean(convState && current.sender_account_id === convState.self.id);
    const who = resolveDisplayName(isSelf, current.sender_display_name, chatPrefs);
    pinbarSnippetEl.textContent = `${who}: ${messagePreviewText(current)}`;
  }
  if (pinbarNextBtn) {
    pinbarNextBtn.classList.toggle("is-hidden", active.length <= 1);
  }
}

function applyReactionUpdate({ targetKey, accountId, emoji, action, updatedAt }) {
  const target = itemMap.get(targetKey);
  if (!target || !accountId) return false;
  const inMs = new Date(updatedAt || 0).getTime() || Date.now();
  target.reaction_ts = target.reaction_ts && typeof target.reaction_ts === "object" ? target.reaction_ts : {};
  if ((target.reaction_ts[accountId] || 0) > inMs) return false;
  target.reaction_ts[accountId] = inMs;
  target.reactions = target.reactions && typeof target.reactions === "object" ? target.reactions : {};
  if (action === "remove" || !emoji) {
    delete target.reactions[accountId];
  } else {
    target.reactions[accountId] = String(emoji);
  }
  const node = getMsgNode(targetKey);
  if (node) renderReactionsForNode(node, target);
  saveEncryptedHistoryItem(target).catch(() => null);
  return true;
}

function applyPinUpdate({ targetKey, pinned, updatedAt }) {
  const target = itemMap.get(targetKey);
  if (!target) return false;
  const inMs = new Date(updatedAt || 0).getTime() || Date.now();
  if ((target.pin_ts || 0) > inMs) return false;
  target.pin_ts = inMs;
  target.pinned = pinned || null;
  normalizePinState(target);
  const node = getMsgNode(targetKey);
  if (node) applyPinBadgeForNode(node, target);
  saveEncryptedHistoryItem(target).catch(() => null);
  refreshPinnedBar();
  return true;
}

function isMessageEditable(item) {
  if (!item || !convState || item.pending || item.failed || item.attachment) return false;
  if (item.sender_account_id !== convState.self.id) return false;
  const sentMs = new Date(item.server_received_at || item.sent_at || 0).getTime();
  if (!Number.isFinite(sentMs) || sentMs <= 0) return false;
  return Date.now() - sentMs <= EDIT_WINDOW_MS;
}

function formatMetaStatusText(item, isMe) {
  if (!item) return "";
  if (item.pending) return "Sending...";
  if (item.failed) return "Failed to send";
  const baseTime = formatTime(item.server_received_at || item.sent_at);
  const editedTag = item.edited_at ? " · edited" : "";
  return isMe ? `${baseTime}${editedTag}` : `${baseTime}${editedTag} · Delivered`;
}

function clearEditMode(clearInput = true) {
  activeEditTarget = null;
  if (editChipEl) editChipEl.classList.add("is-hidden");
  if (editSnippetEl) editSnippetEl.textContent = "";
  if (clearInput && inputEl) {
    inputEl.value = "";
    updateComposerLinkScan("");
  }
}

function startEditingMessage(item) {
  if (!isMessageEditable(item)) {
    showBanner("Messages can only be edited within 30 minutes of sending.", "warn");
    return;
  }
  clearReplySelection();
  activeEditTarget = item;
  if (editSnippetEl) editSnippetEl.textContent = messagePreviewText(item);
  if (editChipEl) editChipEl.classList.remove("is-hidden");
  if (inputEl) {
    inputEl.value = item.text || "";
    updateComposerLinkScan(inputEl.value);
    inputEl.focus();
  }
}

function applyEditUpdate({ targetKey, senderAccountId, text, editedAt }) {
  const target = itemMap.get(targetKey);
  if (!target || target.attachment) return false;
  if (senderAccountId && target.sender_account_id !== senderAccountId) return false;
  const sentMs = new Date(target.sent_at || target.server_received_at || 0).getTime();
  const editMs = new Date(editedAt || 0).getTime() || Date.now();
  if (!Number.isFinite(sentMs) || editMs - sentMs > EDIT_WINDOW_MS + 60000) return false;
  if ((target.edit_ts || 0) > editMs) return false;

  target.edit_ts = editMs;
  target.text = String(text || "");
  target.edited_at = editedAt || new Date(editMs).toISOString();

  const node = getMsgNode(targetKey);
  if (node) {
    const bubble = node.querySelector(".bubble");
    const veil = bubble ? bubble.querySelector(".veil") : null;
    if (bubble) {
      for (const oldScan of bubble.querySelectorAll(".link-scan-list")) oldScan.remove();
      if (veil) renderLinkifiedText(veil, target.text, bubble);
    }
    const isMe = Boolean(convState && target.sender_account_id === convState.self.id);
    const metaSpan = node.querySelector(".msg__meta-text");
    if (metaSpan) metaSpan.textContent = formatMetaStatusText(target, isMe);
  }
  saveEncryptedHistoryItem(target).catch(() => null);
  refreshPinnedBar();
  return true;
}

async function submitMessageEdit(target, newText) {
  if (!convState || !target || !target.idempotency_key) return;
  if (!isMessageEditable(target)) {
    showBanner("Edit window expired (30 minutes).", "warn");
    return;
  }
  const editedAt = new Date().toISOString();
  applyEditUpdate({
    targetKey: target.idempotency_key,
    senderAccountId: convState.self.id,
    text: newText,
    editedAt,
  });
  scheduleVaultBackupSync();
  try {
    await sendEncryptedPayload({
      v: 1,
      type: "edit",
      target_key: target.idempotency_key,
      text: newText,
      edited_at: editedAt,
    });
  } catch (err) {
    showBanner(err && err.message ? err.message : "Could not sync edit.", "warn");
  }
}

function closeMessageActionSheet() {
  activeActionKey = null;
  if (msgActionModalEl) msgActionModalEl.classList.add("is-hidden");
}

function openMessageActionSheet(item) {
  if (!msgActionModalEl || !item || !item.idempotency_key || item.pending || selectMode) return;
  const liveItem = itemMap.get(item.idempotency_key) || item;
  activeActionKey = liveItem.idempotency_key;
  if (actionMsgPreviewEl) {
    actionMsgPreviewEl.textContent = messagePreviewText(liveItem);
  }
  if (actionEmojiRowEl) {
    actionEmojiRowEl.textContent = "";
    const selfId = convState?.self?.id || "";
    const myEmoji = liveItem.reactions?.[selfId] || "";
    for (const emoji of REACTION_EMOJIS) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `emoji-btn${myEmoji === emoji ? " is-active" : ""}`;
      btn.textContent = emoji;
      btn.setAttribute("aria-label", `React with ${emoji}`);
      btn.addEventListener("click", () => {
        const chosen = itemMap.get(activeActionKey) || liveItem;
        closeMessageActionSheet();
        toggleReaction(chosen, emoji);
      });
      actionEmojiRowEl.appendChild(btn);
    }
  }
  const isPinned = Boolean(normalizePinState(liveItem));
  if (actionEditBtn) actionEditBtn.classList.toggle("is-hidden", !isMessageEditable(liveItem));
  if (actionPinGroupEl) actionPinGroupEl.classList.toggle("is-hidden", isPinned);
  if (actionUnpinBtn) actionUnpinBtn.classList.toggle("is-hidden", !isPinned);
  msgActionModalEl.classList.remove("is-hidden");
}

async function toggleReaction(item, emoji) {
  if (!convState || !item || !item.idempotency_key || item.pending) return;
  const selfId = convState.self.id;
  const existing = item.reactions?.[selfId] || "";
  const action = existing === emoji ? "remove" : "set";
  const updatedAt = new Date().toISOString();
  applyReactionUpdate({
    targetKey: item.idempotency_key,
    accountId: selfId,
    emoji,
    action,
    updatedAt,
  });
  scheduleVaultBackupSync();
  try {
    await sendEncryptedPayload({
      v: 1,
      type: "reaction",
      target_key: item.idempotency_key,
      emoji,
      action,
      updated_at: updatedAt,
    });
  } catch (_err) {
    // Local update stays intact; next sync reconciles.
  }
}

async function sendPinAction(item, durKey) {
  if (!convState || !item || !item.idempotency_key || item.pending) return;
  const nowIso = new Date().toISOString();
  const durMs = Object.prototype.hasOwnProperty.call(PIN_DURATION_MS, durKey)
    ? PIN_DURATION_MS[durKey]
    : null;
  const pinned = {
    pinned_by: convState.self.id,
    pinned_at: nowIso,
    duration_label: durKey,
    pin_until: durMs ? new Date(Date.now() + durMs).toISOString() : null,
  };
  applyPinUpdate({
    targetKey: item.idempotency_key,
    pinned,
    updatedAt: nowIso,
  });
  scheduleVaultBackupSync();
  try {
    await sendEncryptedPayload({
      v: 1,
      type: "pin",
      target_key: item.idempotency_key,
      pinned,
      updated_at: nowIso,
    });
  } catch (_err) {
    // Non-fatal; local pin preserved.
  }
}

async function sendUnpinAction(item) {
  if (!convState || !item || !item.idempotency_key) return;
  const nowIso = new Date().toISOString();
  applyPinUpdate({
    targetKey: item.idempotency_key,
    pinned: null,
    updatedAt: nowIso,
  });
  scheduleVaultBackupSync();
  try {
    await sendEncryptedPayload({
      v: 1,
      type: "unpin",
      target_key: item.idempotency_key,
      updated_at: nowIso,
    });
  } catch (_err) {
    // Non-fatal; local unpin preserved.
  }
}

function formatLastSeenLabel(isoStr) {
  if (!isoStr) return "Offline";
  const ms = new Date(isoStr).getTime();
  if (!Number.isFinite(ms) || ms <= 0) return "Offline";
  const diffSec = Math.floor((Date.now() - ms) / 1000);
  if (diffSec < 60) return "Last seen just now";
  const dt = new Date(ms);
  const timeStr = dt.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const dayLabel = formatDayLabel(dayKeyFromMs(ms));
  if (dayLabel === "Today") return `Last seen today, ${timeStr}`;
  if (dayLabel === "Yesterday") return `Last seen yesterday, ${timeStr}`;
  const dateStr = dt.toLocaleDateString([], { day: "numeric", month: "short" });
  return `Last seen ${dateStr}, ${timeStr}`;
}

function updatePresenceUI(isOnline, lastSeenIso) {
  partnerOnline = Boolean(isOnline);
  if (lastSeenIso !== undefined) {
    partnerLastSeenIso = lastSeenIso || null;
  }
  if (presenceEl) {
    presenceEl.classList.toggle("presence--online", partnerOnline);
    presenceEl.classList.toggle("presence--offline", !partnerOnline);
  }
  if (presenceTextEl) {
    presenceTextEl.textContent = partnerOnline
      ? "Online"
      : formatLastSeenLabel(partnerLastSeenIso);
  }
}

function getTickState(item) {
  if (!item || item.pending || item.failed) return null;
  const seq = Number(item.server_seq || 0);
  if (seq > 0 && seq <= partnerReadSeq) {
    return { cls: "tick--double tick--read", double: true, label: "Read" };
  }
  if (seq > 0 && seq <= partnerDeliveredSeq) {
    return { cls: "tick--double", double: true, label: "Delivered" };
  }
  return { cls: "tick--single", double: false, label: "Sent (device offline)" };
}

function buildTickSvg(isDouble) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "icon tick__ico");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("viewBox", isDouble ? "0 0 22 20" : "0 0 20 20");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", isDouble ? "#i-checks" : "#i-check");
  svg.appendChild(use);
  return svg;
}

function applyTickToElement(tickEl, item) {
  if (!tickEl) return;
  const state = getTickState(item);
  tickEl.textContent = "";
  if (!state) {
    tickEl.className = "msg__ticks is-hidden";
    tickEl.removeAttribute("title");
    tickEl.removeAttribute("aria-label");
    return;
  }
  tickEl.className = `msg__ticks ${state.cls}`;
  tickEl.title = state.label;
  tickEl.setAttribute("aria-label", state.label);
  tickEl.appendChild(buildTickSvg(state.double));
}

function refreshSentTicks() {
  if (!threadEl) return;
  for (const node of threadEl.querySelectorAll(".msg--me")) {
    const key = node.dataset?.msgKey;
    const item = key ? itemMap.get(key) : null;
    const tickEl = node.querySelector(".msg__ticks");
    if (tickEl && item) applyTickToElement(tickEl, item);
  }
}

async function maybeSendReadReceipt() {
  if (!convState || !lastCursor || lastCursor <= lastSentReadSeq || readReceiptInFlight) return;
  if (document.hidden || !document.hasFocus()) return;
  const targetSeq = lastCursor;
  readReceiptInFlight = true;
  try {
    const resp = await fetch("/v1/receipts", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        conversation_id: convState.conversation_id,
        kind: "read",
        up_to_seq: targetSeq,
      }),
    });
    syncRotatedCsrf(resp);
    if (resp.ok) {
      lastSentReadSeq = Math.max(lastSentReadSeq, targetSeq);
    }
  } catch (_err) {
    // Retry on next focus/fetch.
  } finally {
    readReceiptInFlight = false;
  }
}

function sendPresenceState(online) {
  try {
    fetch("/v1/presence", {
      method: "POST",
      keepalive: !online,
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({ online: Boolean(online) }),
    }).catch(() => null);
  } catch (_err) {
    // Ignore transient presence errors.
  }
}

function formatCallDurationClock(secsTotal) {
  const s = Math.max(0, Number(secsTotal || 0));
  const m = String(Math.floor(s / 60)).padStart(2, "0");
  const r = String(s % 60).padStart(2, "0");
  return `${m}:${r}`;
}

function computeItemSortMeta(item) {
  if (item && item.call_log) {
    const cl = item.call_log;
    return {
      seq: 0,
      ts: new Date(cl.started_at || cl.ended_at || item.sent_at || item.server_received_at || 0).getTime() || 0,
    };
  }
  const seq = Number(item?.server_seq || 0);
  if (item?.pending && !item?.server_received_at) {
    let maxTs = Date.now();
    if (threadEl) {
      for (const el of threadEl.querySelectorAll(".msg:not(.msg--typing)")) {
        maxTs = Math.max(maxTs, Number(el.dataset.ts || 0) + 1);
      }
    }
    return { seq: 0, ts: maxTs };
  }
  // Prefer authoritative server timestamp over sender device clock so clock skew cannot invert chat order.
  return {
    seq,
    ts: new Date(item?.server_received_at || item?.sent_at || 0).getTime() || 0,
  };
}

function findThreadAfterNode(mySeq, myTs, selfNode = null) {
  if (!threadEl) return null;
  return Array.from(threadEl.querySelectorAll(".msg:not(.msg--typing)")).find((el) => {
    if (selfNode && el === selfNode) return false;
    const elSeq = Number(el.dataset.seq || 0);
    if (elSeq > 0 && mySeq > 0) return elSeq > mySeq;
    return Number(el.dataset.ts || 0) > myTs;
  });
}

function insertThreadNodeByTs(msg, isOwnSender = false) {
  if (!threadEl) return null;
  const emptyVisible = emptyEl && !emptyEl.classList.contains("is-hidden");
  const wasNearBottom = !initialSyncDone || emptyVisible || isNearBottom(90);
  const prevScrollTop = threadEl.scrollTop;
  const prevScrollHeight = threadEl.scrollHeight;
  const mySeq = Number(msg.dataset.seq || 0);
  const myTs = Number(msg.dataset.ts || 0);
  const afterNode = findThreadAfterNode(mySeq, myTs, msg);
  if (afterNode) {
    threadEl.insertBefore(msg, afterNode);
  } else if (typingEl && typingEl.parentElement === threadEl) {
    threadEl.insertBefore(msg, typingEl);
  } else {
    threadEl.appendChild(msg);
  }
  updateEmptyState();
  return { wasNearBottom, prevScrollTop, prevScrollHeight, afterNode };
}

function finalizeThreadInsertScroll(pos, isOwnSender = false) {
  if (!pos || !threadEl) return;
  if (!initialSyncDone || pos.wasNearBottom || isOwnSender) {
    threadEl.scrollTop = threadEl.scrollHeight;
    unseenWhileScrolledUp = 0;
  } else if (pos.afterNode) {
    // Preserve reading position when older items are interleaved above viewport.
    threadEl.scrollTop = pos.prevScrollTop + (threadEl.scrollHeight - pos.prevScrollHeight);
  } else {
    unseenWhileScrolledUp += 1;
  }
  updateJumpNewBtn();
}

function renderMessage(item) {
  if (!threadEl || !item.idempotency_key) return;
  if (seenIds.has(item.idempotency_key) || deletedKeys.has(item.idempotency_key)) return;
  if (item.call_log && item.call_log.call_id && seenCallLogIds.has(item.call_log.call_id)) return;
  seenIds.add(item.idempotency_key);
  if (item.call_log && item.call_log.call_id) seenCallLogIds.add(item.call_log.call_id);
  itemMap.set(item.idempotency_key, item);

  if (item.call_log) {
    const cl = item.call_log;
    const isOutgoing = Boolean(convState && cl.caller_account_id === convState.self.id);
    const otherReal = convState?.partner?.display_name || item.sender_display_name || "Partner";
    const who = resolveDisplayName(false, otherReal, chatPrefs);
    const kindWord = cl.call_kind === "video" ? "Video call" : "Voice call";
    const isMissedOrDeclined = cl.outcome === "missed" || cl.outcome === "declined" || cl.outcome === "failed";

    const msg = document.createElement("div");
    msg.className = "msg msg--call";
    msg.dataset.msgKey = item.idempotency_key;
    const clSort = computeItemSortMeta(item);
    msg.dataset.seq = String(clSort.seq);
    msg.dataset.ts = String(clSort.ts);

    const bubble = document.createElement("div");
    bubble.className = `bubble bubble--call${isMissedOrDeclined ? " bubble--call-missed" : ""}`;

    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const useEl = document.createElementNS("http://www.w3.org/2000/svg", "use");
    useEl.setAttribute("href", cl.call_kind === "video" ? "#i-video" : "#i-phone");
    svg.appendChild(useEl);

    const textCol = document.createElement("div");
    textCol.className = "callcard__text veil";
    textCol.tabIndex = 0;
    let callHideTimer = null;
    textCol.addEventListener("click", (e) => {
      e.stopPropagation();
      textCol.classList.add("is-revealed");
      if (callHideTimer) clearTimeout(callHideTimer);
      callHideTimer = setTimeout(() => textCol.classList.remove("is-revealed"), 8000);
    });

    const titleEl = document.createElement("span");
    titleEl.className = "callcard__title";
    if (cl.outcome === "missed") {
      titleEl.textContent = isOutgoing ? `Unanswered ${kindWord.toLowerCase()} to ${who}` : `Missed ${kindWord.toLowerCase()} from ${who}`;
    } else if (cl.outcome === "declined") {
      titleEl.textContent = isOutgoing ? `${who} declined ${kindWord.toLowerCase()}` : `Declined ${kindWord.toLowerCase()} from ${who}`;
    } else if (cl.outcome === "failed") {
      titleEl.textContent = `${kindWord} failed`;
    } else {
      titleEl.textContent = isOutgoing ? `Outgoing ${kindWord.toLowerCase()} to ${who}` : `Incoming ${kindWord.toLowerCase()} from ${who}`;
    }

    const metaEl = document.createElement("span");
    metaEl.className = "callcard__meta";
    const dt = new Date(cl.started_at || cl.ended_at || item.sent_at || Date.now());
    const whenTxt = Number.isNaN(dt.getTime())
      ? ""
      : dt.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
    const durTxt = !isMissedOrDeclined
      ? formatCallDurationClock(cl.duration_seconds)
      : cl.outcome === "missed"
        ? "Missed"
        : cl.outcome === "declined"
          ? "Declined"
          : "Failed";
    metaEl.textContent = whenTxt ? `${durTxt} · ${whenTxt}` : durTxt;

    textCol.append(titleEl, metaEl);
    bubble.append(svg, textCol);
    msg.appendChild(bubble);

    const insertPos = insertThreadNodeByTs(msg, isOutgoing);
    finalizeThreadInsertScroll(insertPos, isOutgoing);
    return;
  }

  const isMe = item.sender_account_id === convState.self.id;
  const msg = document.createElement("div");
  msg.className = `msg ${isMe ? "msg--me" : "msg--them"}`;
  msg.dataset.msgKey = item.idempotency_key;
  const sortMeta = computeItemSortMeta(item);
  msg.dataset.seq = String(sortMeta.seq);
  msg.dataset.ts = String(sortMeta.ts);

  const sender = document.createElement("p");
  sender.className = "msg__sender";
  sender.textContent = resolveDisplayName(isMe, item.sender_display_name, chatPrefs);

  const bubble = document.createElement("div");
  bubble.className = "bubble";

  if (item.reply_to && item.reply_to.snippet) {
    const quoteBtn = document.createElement("button");
    quoteBtn.type = "button";
    quoteBtn.className = "reply-quote";
    const qName = document.createElement("span");
    qName.className = "reply-quote__name";
    qName.textContent = resolveDisplayName(
      Boolean(convState && item.reply_to.sender_account_id === convState.self.id),
      item.reply_to.sender_name || "Reply",
      chatPrefs
    );
    const qText = document.createElement("span");
    qText.className = "reply-quote__text";
    qText.textContent = item.reply_to.snippet;
    quoteBtn.append(qName, qText);
    quoteBtn.addEventListener("click", (e) => {
      if (selectMode) return;
      e.stopPropagation();
      jumpToMessage(item.reply_to.key);
    });
    bubble.appendChild(quoteBtn);
  }

  if (item.attachment) {
    bubble.classList.add("bubble--file");
    const att = item.attachment;
    const card = document.createElement("div");
    card.className = "att-card";

    const info = document.createElement("span");
    info.className = "fileinfo";
    const fname = document.createElement("span");
    fname.className = "filename";
    fname.textContent = att.name || "Encrypted file";
    const fsize = document.createElement("span");
    fsize.className = "filesize";
    const sizeKb = Math.max(1, Math.round((att.size || 0) / 1024));
    const expiryLabel = formatExpiryLabel(att.retention_until);
    const isExpiredByTime = Boolean(
      att.retention_until && new Date(att.retention_until).getTime() <= Date.now()
    );
    fsize.textContent = expiryLabel ? `${sizeKb} KB · ${expiryLabel}` : `${sizeKb} KB`;
    info.append(fname, fsize);
    card.appendChild(info);

    const actions = document.createElement("div");
    actions.className = "att-actions";
    const previewSpec = getPreviewSpec(att);
    const dl = document.createElement("button");
    dl.type = "button";
    dl.className = "btn btn--outline fs-12";
    dl.textContent = "Download";
    dl.dataset.attachmentId = att.id;
    dl.dataset.attachmentKey = att.key;
    dl.dataset.attachmentName = att.name || "file";
    dl.dataset.attachmentChunks = String(att.chunks || 1);
    dl.dataset.attachmentMime = (previewSpec && previewSpec.mime) || att.mime || "";

    let previewBtn = null;
    let expandBtn = null;
    const markUnavailable = () => {
      fsize.textContent = `${Math.max(1, Math.round((att.size || 0) / 1024))} KB · Unavailable on server`;
      if (previewBtn) previewBtn.classList.add("is-hidden");
      if (expandBtn) expandBtn.classList.add("is-hidden");
      dl.disabled = true;
      dl.textContent = "Unavailable";
    };

    if (previewSpec) {
      const previewWrap = document.createElement("div");
      previewWrap.className = "att-preview is-hidden";
      let mediaNode = null;
      let pdfMetaBar = null;
      let loadedValue = null;

      if (previewSpec.kind === "image") {
        mediaNode = document.createElement("img");
        mediaNode.className = "att-img";
        mediaNode.alt = att.name || "Image preview";
        mediaNode.addEventListener("click", (e) => {
          if (selectMode) return;
          e.stopPropagation();
          if (loadedValue) openLightbox(att, loadedValue, "image");
        });
      } else if (previewSpec.kind === "video") {
        mediaNode = document.createElement("video");
        mediaNode.className = "att-video";
        mediaNode.controls = true;
        mediaNode.playsInline = true;
        mediaNode.preload = "metadata";
      } else if (previewSpec.kind === "pdf") {
        pdfMetaBar = document.createElement("div");
        pdfMetaBar.className = "att-pdf-meta";
        pdfMetaBar.textContent = "PDF document";
        previewWrap.appendChild(pdfMetaBar);
        if (isMobileDevice) {
          // Android browsers do not render blob PDFs inside iframes (shows a sad-page icon).
          mediaNode = document.createElement("pre");
          mediaNode.className = "att-doc-text";
        } else {
          mediaNode = document.createElement("iframe");
          mediaNode.className = "att-pdf";
          mediaNode.title = att.name || "Document preview";
        }
      } else {
        mediaNode = document.createElement("pre");
        mediaNode.className = "att-doc-text";
      }
      previewWrap.appendChild(mediaNode);

      previewBtn = document.createElement("button");
      previewBtn.type = "button";
      previewBtn.className = "btn btn--outline fs-12";
      previewBtn.textContent = "Preview";

      let openPdfLink = null;
      if (previewSpec.kind === "pdf") {
        openPdfLink = document.createElement("a");
        openPdfLink.className = "btn btn--outline fs-12 is-hidden";
        openPdfLink.target = "_blank";
        openPdfLink.rel = "noopener noreferrer";
        openPdfLink.textContent = "Open PDF";
        openPdfLink.addEventListener("click", (e) => e.stopPropagation());
      }

      if (previewSpec.kind !== "image") {
        expandBtn = document.createElement("button");
        expandBtn.type = "button";
        expandBtn.className = "btn btn--outline fs-12 is-hidden";
        expandBtn.textContent = "Full view";
        expandBtn.addEventListener("click", (e) => {
          if (selectMode) return;
          e.stopPropagation();
          if (previewSpec.kind === "pdf" && isMobileDevice) {
            const pdfInfo = pdfMetaCache.get(att.id);
            const fallbackTxt = `${pdfInfo?.summary || "PDF document"}\n\n${
              pdfInfo?.snippet || "Tap Download or Open PDF to view formatted pages."
            }`;
            openLightbox(att, fallbackTxt, "text");
          } else if (loadedValue !== null) {
            openLightbox(att, loadedValue, previewSpec.kind);
          }
        });
      }

      const loadPreview = async () => {
        if (!previewWrap.classList.contains("is-hidden")) {
          if (previewSpec.kind === "video" && mediaNode) mediaNode.pause();
          previewWrap.classList.add("is-hidden");
          previewBtn.textContent = "Preview";
          return;
        }
        if (mediaNode.dataset.loaded === "1" && loadedValue !== null) {
          previewWrap.classList.remove("is-hidden");
          previewBtn.textContent = "Hide preview";
          return;
        }
        previewBtn.disabled = true;
        previewBtn.textContent = "Loading...";
        try {
          if (previewSpec.kind === "text" || previewSpec.kind === "zip") {
            loadedValue = await getPreviewText(att, previewSpec.kind);
            mediaNode.textContent = loadedValue;
          } else {
            loadedValue = await getPreviewObjectUrl(
              att,
              previewSpec.mime,
              previewSpec.kind === "pdf"
            );
            if (previewSpec.kind === "pdf") {
              const pdfInfo = pdfMetaCache.get(att.id);
              if (pdfMetaBar) pdfMetaBar.textContent = pdfInfo?.summary || "PDF document";
              if (isMobileDevice) {
                mediaNode.textContent =
                  pdfInfo?.snippet || "Tap Open PDF or Download to view full formatted pages.";
              } else {
                mediaNode.src = loadedValue;
              }
            } else {
              mediaNode.src = loadedValue;
            }
            if (openPdfLink) {
              openPdfLink.href = loadedValue;
              openPdfLink.classList.remove("is-hidden");
            }
          }
          mediaNode.dataset.loaded = "1";
          previewWrap.classList.remove("is-hidden");
          previewBtn.textContent = "Hide preview";
          if (expandBtn) expandBtn.classList.remove("is-hidden");
        } catch (err) {
          if (err && err.code === "NOT_FOUND") {
            markUnavailable();
          } else {
            previewBtn.textContent = "Preview failed";
          }
        } finally {
          previewBtn.disabled = false;
        }
      };

      previewBtn.addEventListener("click", (e) => {
        if (selectMode) return;
        e.stopPropagation();
        loadPreview();
      });

      card.appendChild(previewWrap);
      actions.appendChild(previewBtn);
      if (openPdfLink) actions.appendChild(openPdfLink);
      if (expandBtn) actions.appendChild(expandBtn);

      if (missingAttachmentIds.has(att.id) || isExpiredByTime) {
        markUnavailable();
      } else if (
        previewSpec.kind === "image" &&
        chatPrefs.autoPreviewImages &&
        (att.size || 0) <= AUTO_PREVIEW_MAX_BYTES
      ) {
        loadPreview();
      }
    } else if (missingAttachmentIds.has(att.id) || isExpiredByTime) {
      markUnavailable();
    }

    actions.appendChild(dl);
    card.appendChild(actions);
    bubble.appendChild(card);
  } else {
    const veil = document.createElement("span");
    veil.className = "veil";
    veil.tabIndex = 0;
    let hideTimer = null;
    const reveal = () => {
      veil.classList.add("is-revealed");
      maybeSendReadReceipt();
      if (hideTimer) clearTimeout(hideTimer);
      hideTimer = setTimeout(() => veil.classList.remove("is-revealed"), 8000);
    };
    veil.addEventListener("click", (e) => {
      if (selectMode || Date.now() < suppressClickUntil) return;
      e.stopPropagation();
      reveal();
    });
    veil.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        reveal();
      }
    });
    bubble.appendChild(veil);
    renderLinkifiedText(veil, item.text || "", bubble);
  }

  const meta = document.createElement("p");
  meta.className = "msg__meta";
  const selectLabel = document.createElement("label");
  selectLabel.className = "msg__select";
  const selectCb = document.createElement("input");
  selectCb.type = "checkbox";
  selectCb.className = "msg__checkbox";
  selectCb.setAttribute("aria-label", "Select message");
  selectCb.addEventListener("click", (e) => e.stopPropagation());
  selectCb.addEventListener("change", () => {
    setMessageSelected(msg, item.idempotency_key, selectCb.checked);
  });
  selectLabel.appendChild(selectCb);

  const metaText = document.createElement("span");
  metaText.className = "msg__meta-text";
  const pinBadge = document.createElement("span");
  pinBadge.className = "msg__pin-badge is-hidden";
  const pinSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  pinSvg.setAttribute("class", "icon");
  pinSvg.setAttribute("aria-hidden", "true");
  const pinUse = document.createElementNS("http://www.w3.org/2000/svg", "use");
  pinUse.setAttribute("href", "#i-pin");
  pinSvg.appendChild(pinUse);
  const pinTxt = document.createElement("span");
  pinTxt.className = "msg__pin-text";
  pinBadge.append(pinSvg, pinTxt);

  metaText.textContent = formatMetaStatusText(item, isMe);
  if (isMe) {
    const tickEl = document.createElement("span");
    tickEl.className = "msg__ticks";
    applyTickToElement(tickEl, item);
    meta.append(selectLabel, metaText, tickEl, pinBadge);
  } else {
    meta.append(selectLabel, metaText, pinBadge);
  }
  applyPinBadgeForNode(msg, item);

  const reactionsEl = document.createElement("div");
  reactionsEl.className = "msg__reactions is-hidden";

  msg.addEventListener("click", () => {
    if (!selectMode || Date.now() < suppressClickUntil) return;
    setMessageSelected(msg, item.idempotency_key, !selectedKeys.has(item.idempotency_key));
  });

  // Hold 1s (pointerdown 1000ms) or right-click to open Emoji Reactions + Pin/Unpin menu.
  let holdCueTimer = null;
  let holdActionTimer = null;
  let holdStartX = 0;
  let holdStartY = 0;
  const clearHoldTimers = () => {
    if (holdCueTimer) clearTimeout(holdCueTimer);
    if (holdActionTimer) clearTimeout(holdActionTimer);
    holdCueTimer = null;
    holdActionTimer = null;
    msg.classList.remove("is-holding");
  };
  msg.addEventListener("pointerdown", (e) => {
    if (selectMode || e.button > 0) return;
    if (e.target && e.target.closest("button, a, input, label, video, iframe")) return;
    clearHoldTimers();
    holdStartX = e.clientX;
    holdStartY = e.clientY;
    holdCueTimer = setTimeout(() => msg.classList.add("is-holding"), 220);
    holdActionTimer = setTimeout(() => {
      clearHoldTimers();
      suppressClickUntil = Date.now() + 600;
      if (navigator.vibrate) navigator.vibrate(18);
      openMessageActionSheet(itemMap.get(item.idempotency_key) || item);
    }, LONG_PRESS_MS);
  });
  msg.addEventListener(
    "pointermove",
    (e) => {
      if (!holdActionTimer) return;
      const dx = e.clientX - holdStartX;
      const dy = e.clientY - holdStartY;
      if (dx * dx + dy * dy > 100) clearHoldTimers();
    },
    { passive: true }
  );
  msg.addEventListener("pointerup", clearHoldTimers);
  msg.addEventListener("pointercancel", clearHoldTimers);
  msg.addEventListener("contextmenu", (e) => {
    if (selectMode) return;
    if (e.target && e.target.closest("button, a, input, label")) return;
    e.preventDefault();
    clearHoldTimers();
    openMessageActionSheet(itemMap.get(item.idempotency_key) || item);
  });

  // Laptop / desktop: double-click a message bubble to reply (tag).
  msg.addEventListener("dblclick", (e) => {
    if (selectMode) return;
    if (e.target && e.target.closest("button, a, input, label")) return;
    selectMessageForReply(itemMap.get(item.idempotency_key) || item);
  });

  // Mobile: left-to-right swipe on a message bubble to reply (tag).
  let swipeStartX = 0;
  let swipeStartY = 0;
  let swiping = false;
  let currentDx = 0;
  msg.addEventListener(
    "touchstart",
    (e) => {
      if (selectMode || e.touches.length !== 1) return;
      swipeStartX = e.touches[0].clientX;
      swipeStartY = e.touches[0].clientY;
      swiping = false;
      currentDx = 0;
    },
    { passive: true }
  );
  msg.addEventListener(
    "touchmove",
    (e) => {
      if (selectMode || e.touches.length !== 1 || !swipeStartX) return;
      const dx = e.touches[0].clientX - swipeStartX;
      const dy = e.touches[0].clientY - swipeStartY;
      if (!swiping) {
        if (dx > 12 && dx > Math.abs(dy) * 1.4) {
          swiping = true;
          msg.classList.add("is-swiping");
        } else {
          return;
        }
      }
      currentDx = Math.max(0, Math.min(dx, 64));
      bubble.style.transform = `translateX(${currentDx}px)`;
    },
    { passive: true }
  );
  const finishSwipe = () => {
    if (!swipeStartX) return;
    const triggered = swiping && currentDx >= 48;
    msg.classList.remove("is-swiping");
    bubble.style.transform = "";
    swipeStartX = 0;
    swipeStartY = 0;
    swiping = false;
    currentDx = 0;
    if (triggered) {
      selectMessageForReply(itemMap.get(item.idempotency_key) || item);
    }
  };
  msg.addEventListener("touchend", finishSwipe, { passive: true });
  msg.addEventListener("touchcancel", finishSwipe, { passive: true });

  msg.append(sender, bubble, reactionsEl, meta);
  renderReactionsForNode(msg, item);
  const insertPos = insertThreadNodeByTs(msg, isMe);
  refreshPinnedBar();
  finalizeThreadInsertScroll(insertPos, isMe);
}

function updateMessageMetaStatus(targetKey, statusText, isFailed = false) {
  if (!threadEl || !targetKey) return;
  const item = itemMap.get(targetKey);
  if (item) {
    item.pending = false;
    item.failed = Boolean(isFailed);
  }
  for (const node of threadEl.children) {
    if (node.dataset && node.dataset.msgKey === targetKey) {
      const span = node.querySelector(".msg__meta-text");
      if (span) span.textContent = statusText;
      const tickEl = node.querySelector(".msg__ticks");
      if (tickEl && item) applyTickToElement(tickEl, item);
    }
  }
}

function unlockAudio() {
  if (audioCtx) {
    if (audioCtx.state === "suspended") audioCtx.resume().catch(() => null);
    return audioCtx;
  }
  const Ctx = window.AudioContext || window.webkitAudioContext;
  if (!Ctx) return null;
  try {
    audioCtx = new Ctx();
    return audioCtx;
  } catch (_e) {
    return null;
  }
}

function playNotificationChime() {
  if (chatPrefs.notifSound === false) return;
  const ctx = unlockAudio();
  if (!ctx || ctx.state !== "running") return;
  try {
    const now = ctx.currentTime;
    const notes = [587.33, 880]; // soft D5 -> A5 chime
    notes.forEach((freq, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.value = freq;
      gain.gain.setValueAtTime(0.0001, now + idx * 0.09);
      gain.gain.exponentialRampToValueAtTime(0.06, now + idx * 0.09 + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + idx * 0.09 + 0.22);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + idx * 0.09);
      osc.stop(now + idx * 0.09 + 0.24);
    });
  } catch (_e) {
    // Ignore audio context errors before user interaction.
  }
}

function resetUnreadTitle() {
  unreadCount = 0;
  document.title = chatPrefs.neutralTitle ? "Untitled" : "Duet";
}

function notifyIncomingMessage() {
  if (document.hidden || !document.hasFocus()) {
    unreadCount += 1;
    const base = chatPrefs.neutralTitle ? "Untitled" : "Duet";
    document.title = `(${unreadCount}) ${base}`;
  }
  playNotificationChime();
  const canVibrate = !navigator.userActivation || navigator.userActivation.hasBeenActive || navigator.userActivation.isActive;
  if (typeof navigator.vibrate === "function" && canVibrate) {
    try {
      navigator.vibrate([70, 40, 70]);
    } catch (_vErr) {
      // Ignore vibrate intervention before first tap.
    }
  }
  if ("Notification" in window && Notification.permission === "granted") {
    const title = chatPrefs.neutralTitle ? "Update" : "Duet";
    const body = chatPrefs.quietNotif ? "New activity" : "New encrypted message";
    const opts = { body, tag: "duet-new-message", renotify: true };
    if (swRegistration && typeof swRegistration.showNotification === "function") {
      swRegistration.showNotification(title, opts).catch(() => null);
    } else {
      try {
        new Notification(title, opts);
      } catch (_e) {
        // Android requires SW notification; ignored if unsupported.
      }
    }
  }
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
      `${resolveDisplayName(false, convState.partner.display_name, chatPrefs)} added or changed a device. Verify fingerprints again.`,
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

function scheduleVaultBackupSync(allowEmpty = false) {
  if (!canSyncVaultBackup || !convState) return;
  if (vaultSyncTimer) clearTimeout(vaultSyncTimer);
  vaultSyncTimer = setTimeout(async () => {
    try {
      const items = (await loadEncryptedHistory(convState.conversation_id)).filter(
        (it) => it && it.idempotency_key && !deletedKeys.has(it.idempotency_key)
      );
      if (items.length === 0 && !allowEmpty) return;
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
  }, allowEmpty ? 200 : 2500);
}

function closeClearModal() {
  if (clearModal) clearModal.classList.add("is-hidden");
}

async function clearChatScope(scope) {
  if (!convState) return;
  const clearBtns = [clear2dBtn, clear1dBtn, clearAllBtn].filter(Boolean);
  for (const b of clearBtns) b.disabled = true;
  try {
    clearReplySelection();
    clearEditMode(true);
    exitSelectMode();
    if (scope === "all") {
      await idbClearHistory();
      deletedKeys.clear();
      await idbSet("prefs", "deleted_keys", []);
      seenIds.clear();
      itemMap.clear();
      selectedKeys.clear();
      for (const url of previewUrlCache.values()) URL.revokeObjectURL(url);
      previewUrlCache.clear();
      textPreviewCache.clear();
      pdfMetaCache.clear();
      if (threadEl) {
        for (const node of Array.from(threadEl.querySelectorAll(".msg:not(.msg--typing)"))) {
          node.remove();
        }
      }
      updateEmptyState();
      refreshPinnedBar();
      unseenWhileScrolledUp = 0;
      updateJumpNewBtn();
    } else {
      const cutoffMs = Date.now() - (scope === "last_1d" ? 1 : 2) * 86400 * 1000;
      const allHist = await loadEncryptedHistory(convState.conversation_id);
      const candidates = new Map(itemMap);
      for (const h of allHist) {
        if (h && h.idempotency_key && !candidates.has(h.idempotency_key)) {
          candidates.set(h.idempotency_key, h);
        }
      }
      for (const [key, item] of candidates.entries()) {
        const ts = new Date(item.sent_at || item.server_received_at || 0).getTime();
        if (Number.isFinite(ts) && ts >= cutoffMs) {
          await idbDeleteHistoryItem(item);
          deletedKeys.add(key);
          seenIds.delete(key);
          itemMap.delete(key);
          selectedKeys.delete(key);
          if (item.attachment && previewUrlCache.has(item.attachment.id)) {
            URL.revokeObjectURL(previewUrlCache.get(item.attachment.id));
            previewUrlCache.delete(item.attachment.id);
          }
          if (threadEl) {
            for (const node of Array.from(threadEl.children)) {
              if (node.dataset && node.dataset.msgKey === key) node.remove();
            }
          }
        }
      }
      const trimmed = Array.from(deletedKeys).slice(-500);
      deletedKeys = new Set(trimmed);
      await idbSet("prefs", "deleted_keys", trimmed);
      updateEmptyState();
    }

    const resp = await fetch("/v1/messages/clear", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        conversation_id: convState.conversation_id,
        scope,
      }),
    });
    syncRotatedCsrf(resp);
    if (scope !== "all") {
      scheduleVaultBackupSync(true);
    }
    closeClearModal();
  } catch (_err) {
    showBanner("Could not finish clearing chat.", "warn");
  } finally {
    for (const b of clearBtns) b.disabled = false;
  }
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
  if (!convState || isFetchingMessages) return;
  isFetchingMessages = true;
  try {
    const prevCursor = lastCursor;
    const r = await fetch(`/v1/messages?cursor=${lastCursor}`);
    syncRotatedCsrf(r);
    if (r.status === 404) {
      window.location.assign("/signin?state=expired");
      return;
    }
    if (!r.ok) {
      if (r.status >= 500) markNetworkDown("Server reconnecting…");
      return;
    }
    const data = await r.json();
    markNetworkRecovered();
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
          const targets = Array.isArray(plain.target_keys)
            ? plain.target_keys
            : plain.target_key
              ? [plain.target_key]
              : [];
          for (const targetKey of targets) {
            const existing = itemMap.get(targetKey);
            if (!existing || existing.sender_account_id === env.sender_account_id) {
              await removeMessageLocally(targetKey, existing);
            }
          }
          continue;
        }
        if (plain.type === "reaction" && plain.target_key) {
          if (
            applyReactionUpdate({
              targetKey: plain.target_key,
              accountId: env.sender_account_id,
              emoji: plain.emoji,
              action: plain.action,
              updatedAt: plain.updated_at || env.server_received_at,
            })
          ) {
            scheduleVaultBackupSync();
          }
          continue;
        }
        if ((plain.type === "pin" || plain.type === "unpin") && plain.target_key) {
          if (
            applyPinUpdate({
              targetKey: plain.target_key,
              pinned: plain.type === "pin" ? plain.pinned : null,
              updatedAt: plain.updated_at || env.server_received_at,
            })
          ) {
            scheduleVaultBackupSync();
          }
          continue;
        }
        if (plain.type === "edit" && plain.target_key) {
          if (
            applyEditUpdate({
              targetKey: plain.target_key,
              senderAccountId: env.sender_account_id,
              text: plain.text,
              editedAt: plain.edited_at || env.server_received_at,
            })
          ) {
            scheduleVaultBackupSync();
          }
          continue;
        }
        if (plain.type === "call_log" && plain.call_log) {
          if (deletedKeys.has(env.idempotency_key)) continue;
          const clItem = {
            conversation_id: env.conversation_id,
            server_seq: env.server_seq,
            server_received_at: env.server_received_at,
            expires_at: env.expires_at,
            idempotency_key: env.idempotency_key,
            sender_account_id: env.sender_account_id,
            sender_display_name: env.sender_display_name,
            sent_at: plain.call_log.started_at || plain.sent_at || plain.call_log.ended_at || env.server_received_at,
            call_log: plain.call_log,
          };
          renderMessage(clItem);
          await saveEncryptedHistoryItem(clItem);
          scheduleVaultBackupSync();
          continue;
        }
        if (deletedKeys.has(env.idempotency_key)) continue;
        const alreadySeen = seenIds.has(env.idempotency_key);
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
          reply_to: plain.reply_to || null,
        };
        renderMessage(item);
        if (
          initialSyncDone &&
          !alreadySeen &&
          env.sender_device_id !== convState.self.device_id
        ) {
          notifyIncomingMessage();
        }
        saveEncryptedHistoryItem(item).catch(() => null);
        scheduleVaultBackupSync();
      } catch (_decErr) {
        // Ignore envelope not decryptable with current key.
      }
    }
    if (lastCursor > prevCursor && cursorStorageKey()) {
      await idbSet("prefs", cursorStorageKey(), lastCursor);
    }
    updateTypingBanner(Boolean(data.partner_typing));
    updatePresenceUI(Boolean(data.partner_online), data.partner_last_seen ?? null);
    const nextDeliv = Number(data.partner_delivered_seq || 0);
    const nextRead = Number(data.partner_read_seq || 0);
    if (nextDeliv > partnerDeliveredSeq || nextRead > partnerReadSeq) {
      partnerDeliveredSeq = Math.max(partnerDeliveredSeq, nextDeliv);
      partnerReadSeq = Math.max(partnerReadSeq, nextRead);
      refreshSentTicks();
    }
    maybeSendReadReceipt();
    if (pollCount > 0 && pollCount % 8 === 0) {
      fetch("/v1/conversations/current")
        .then(async (cResp) => {
          syncRotatedCsrf(cResp);
          if (cResp.ok) convState = await cResp.json();
        })
        .catch(() => null);
    }
    if (pollCount > 0 && pollCount % 3 === 0) {
      await syncHistoryToOwnDevices(false);
    }
  } catch (_netErr) {
    markNetworkDown();
  } finally {
    isFetchingMessages = false;
  }
}

export async function sendEncryptedPayload(payloadObj, idempotencyKeyOverride = null) {
  if (!convState) {
    const curResp = await fetch("/v1/conversations/current");
    syncRotatedCsrf(curResp);
    if (!curResp.ok) throw new Error("Could not load conversation.");
    convState = await curResp.json();
  }

  const idempotencyKey = idempotencyKeyOverride || crypto.randomUUID();
  const encryptAndPost = async () => {
    const devices = convState.trusted_devices || [];
    const envelopes = await Promise.all(
      devices.map(async (dev) => {
        const ct = await encryptEnvelopeForDevice({
          recipientDeviceId: dev.device_id,
          recipientIdentityPubB64: dev.public_identity_key,
          conversationId: convState.conversation_id,
          senderDeviceId: convState.self.device_id,
          idempotencyKey,
          payloadObj,
        });
        return { recipient_device_id: dev.device_id, ciphertext: ct };
      })
    );
    return fetch("/v1/messages", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        conversation_id: convState.conversation_id,
        idempotency_key: idempotencyKey,
        protocol_version: 1,
        envelopes,
      }),
    });
  };
  let resp;
  try {
    resp = await encryptAndPost();
  } catch (_encErr) {
    // Refresh device keys once if a peer/self device updated its identity key after page load.
    const rConv = await fetch("/v1/conversations/current");
    syncRotatedCsrf(rConv);
    if (!rConv.ok) throw _encErr;
    convState = await rConv.json();
    resp = await encryptAndPost();
  }
  syncRotatedCsrf(resp);
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    throw new Error(err.error || "Could not send message.");
  }
  const respJson = await resp.json().catch(() => ({}));
  if (payloadObj.type === "text" || payloadObj.type === "attachment") {
    const ownEnv =
      (respJson.envelopes || []).find(
        (e) => e && e.recipient_device_id === convState.self.device_id
      ) || respJson.envelopes?.[0];
    const serverTs = ownEnv?.server_received_at || new Date().toISOString();
    const mySeq = Number(ownEnv?.server_seq || 0);
    const myItem = {
      conversation_id: convState.conversation_id,
      server_seq: mySeq,
      server_received_at: serverTs,
      expires_at: null,
      idempotency_key: idempotencyKey,
      sender_account_id: convState.self.id,
      sender_display_name: convState.self.display_name,
      text: payloadObj.text || "",
      sent_at: payloadObj.sent_at,
      attachment: payloadObj.attachment || null,
      reply_to: payloadObj.reply_to || null,
    };
    await saveEncryptedHistoryItem(myItem);
    itemMap.set(idempotencyKey, myItem);
    if (seenIds.has(idempotencyKey) && threadEl) {
      const existingNode = Array.from(threadEl.children).find(
        (n) => n.dataset && n.dataset.msgKey === idempotencyKey
      );
      if (existingNode) {
        const confirmedSort = computeItemSortMeta(myItem);
        existingNode.dataset.seq = String(confirmedSort.seq);
        existingNode.dataset.ts = String(confirmedSort.ts);
        const afterNode = findThreadAfterNode(confirmedSort.seq, confirmedSort.ts, existingNode);
        const expectedNext = afterNode || (typingEl && typingEl.parentElement === threadEl ? typingEl : null);
        if (existingNode.nextElementSibling !== expectedNext) {
          insertThreadNodeByTs(existingNode, true);
        } else {
          updateEmptyState();
        }
      }
    } else {
      renderMessage(myItem);
    }
    updateMessageMetaStatus(
      idempotencyKey,
      formatMetaStatusText(myItem, true)
    );
    scheduleVaultBackupSync();
  }
  window.dispatchEvent(new Event("duet:session-activity"));
}

async function initChat() {
  if (!threadEl) return;
  chatPrefs = await loadPrefs();
  document.querySelector(".chat-frame")?.classList.toggle("veil--off", !chatPrefs.discreetHide);

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker
      .register("/sw.js")
      .then((reg) => {
        swRegistration = reg;
      })
      .catch(() => null);
  }
  if (
    notifPrompt &&
    "Notification" in window &&
    Notification.permission === "default" &&
    !(await idbGet("prefs", "notif_dismissed"))
  ) {
    notifPrompt.classList.remove("is-hidden");
  }
  const unlockOnce = () => {
    unlockAudio();
  };
  document.addEventListener("pointerdown", unlockOnce, { once: true, passive: true });
  document.addEventListener("keydown", unlockOnce, { once: true, passive: true });
  window.addEventListener("focus", () => {
    resetUnreadTitle();
    maybeSendReadReceipt();
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      resetUnreadTitle();
      syncDayDividers();
      fetchNewMessages();
      maybeSendReadReceipt();
    }
  });
  threadEl?.addEventListener("pointerdown", () => maybeSendReadReceipt(), { passive: true });
  threadEl?.addEventListener("scroll", () => updateJumpNewBtn(), { passive: true });
  inputEl?.addEventListener("focus", () => maybeSendReadReceipt());

  const curResp = await fetch("/v1/conversations/current");
  syncRotatedCsrf(curResp);
  if (curResp.status === 404) {
    window.location.assign("/signin?state=expired");
    return;
  }
  if (!curResp.ok) return;
  convState = await curResp.json();

  await syncOwnKeysAndDeviceList(
    getCsrf(),
    convState.self.id,
    convState.self.device_id
  );
  const freshConvResp = await fetch("/v1/conversations/current").catch(() => null);
  if (freshConvResp && freshConvResp.ok) {
    syncRotatedCsrf(freshConvResp);
    convState = await freshConvResp.json();
  }
  if (convState?.partner && !partnerOnline) {
    updatePresenceUI(false, convState.partner.last_seen_at ?? null);
  }
  window.dispatchEvent(new CustomEvent("duet:conv-ready", { detail: convState }));
  await checkPartnerTrust();

  const savedDeleted = (await idbGet("prefs", "deleted_keys")) || [];
  deletedKeys = new Set(Array.isArray(savedDeleted) ? savedDeleted : []);
  const savedMissingAtt = (await idbGet("prefs", "missing_att_ids")) || [];
  missingAttachmentIds = new Set(Array.isArray(savedMissingAtt) ? savedMissingAtt : []);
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
  initialSyncDone = true;
  processIncomingShareParams();
  syncHistoryToOwnDevices(false).catch(() => null);

  window.addEventListener("offline", () => {
    markNetworkDown("Offline — waiting to reconnect…");
  });
  window.addEventListener("online", () => {
    markNetworkDown("Reconnecting…");
    fetchNewMessages();
    maybeSendReadReceipt();
  });

  let sseLive = false;
  if ("EventSource" in window) {
    try {
      const es = new EventSource("/v1/stream");
      window.addEventListener("pagehide", () => {
        es.close();
        sendPresenceState(false);
      });
      es.addEventListener("open", () => {
        sseLive = true;
        if (isNetworkOffline || sseErrorCount > 0) {
          markNetworkRecovered();
          fetchNewMessages();
        }
      });
      es.addEventListener("error", () => {
        sseLive = false;
        sseErrorCount += 1;
        if (!navigator.onLine || sseErrorCount >= 2) {
          markNetworkDown();
        }
      });
      es.addEventListener("update", (ev) => {
        try {
          const payload = JSON.parse(ev.data || "{}");
          if (payload.type === "typing") {
            updateTypingBanner(Boolean(payload.typing));
          } else if (payload.type === "presence") {
            updatePresenceUI(Boolean(payload.online), payload.last_seen_at ?? null);
          } else if (payload.type === "receipt") {
            const dSeq = Number(payload.delivered_seq || 0);
            const rSeq = Number(payload.read_seq || 0);
            if (dSeq > partnerDeliveredSeq || rSeq > partnerReadSeq) {
              partnerDeliveredSeq = Math.max(partnerDeliveredSeq, dSeq);
              partnerReadSeq = Math.max(partnerReadSeq, rSeq);
              refreshSentTicks();
            }
          } else if (payload.type === "call") {
            window.dispatchEvent(new CustomEvent("duet:call-wakeup", { detail: payload }));
          } else {
            fetchNewMessages();
          }
        } catch (_e) {
          fetchNewMessages();
        }
      });
    } catch (_e) {
      sseLive = false;
    }
  } else {
    window.addEventListener("pagehide", () => sendPresenceState(false));
  }

  window.addEventListener("duet:call-wakeup", () => {
    // No-op in chat.js; handled by call.js.
  });

  window.addEventListener("duet:call-error", (ev) => {
    const msg = typeof ev.detail === "string" ? ev.detail.trim() : "";
    if (msg) showBanner(msg, "warn");
  });

  window.addEventListener("duet:record-call-log", async (ev) => {
    const cl = ev.detail;
    if (!cl || !cl.call_id || seenCallLogIds.has(cl.call_id) || !convState) return;
    const key = `call-log:${cl.call_id}`;
    if (seenIds.has(key)) return;
    const payload = {
      type: "call_log",
      call_log: cl,
      sent_at: cl.started_at || cl.ended_at || new Date().toISOString(),
    };
    const localItem = {
      conversation_id: convState.conversation_id,
      server_received_at: payload.sent_at,
      idempotency_key: key,
      sender_account_id: convState.self.id,
      sender_display_name: convState.self.display_name,
      sent_at: payload.sent_at,
      call_log: cl,
    };
    renderMessage(localItem);
    await saveEncryptedHistoryItem(localItem);
    try {
      const sent = await sendEncryptedPayload(payload, key);
      if (sent?.envelopes?.length) {
        const ownEnv = sent.envelopes.find((e) => e.recipient_device_id === convState.self.device_id);
        if (ownEnv) localItem.server_seq = ownEnv.server_seq;
        await saveEncryptedHistoryItem(localItem);
      }
      scheduleVaultBackupSync();
    } catch (_err) {
      // Offline: call_sessions table on server still retains metadata in /v1/calls/history.
    }
  });

  setInterval(() => {
    pollCount += 1;
    if (pollCount % 30 === 0) {
      refreshPinnedBar();
      if (!partnerOnline && partnerLastSeenIso) {
        updatePresenceUI(false, partnerLastSeenIso);
      }
    }
    if (document.hidden && pollCount % 4 !== 0) return;
    if (sseLive && pollCount % 4 !== 0) return;
    fetchNewMessages();
  }, 1000);
}

enableNotifBtn?.addEventListener("click", async () => {
  unlockAudio();
  if ("Notification" in window) {
    try {
      await Notification.requestPermission();
    } catch (_e) {
      // Ignore prompt errors.
    }
  }
  notifPrompt?.classList.add("is-hidden");
});

dismissNotifBtn?.addEventListener("click", async () => {
  await idbSet("prefs", "notif_dismissed", true);
  notifPrompt?.classList.add("is-hidden");
});

if (formEl && inputEl) {
  inputEl.addEventListener("input", () => {
    const hasText = inputEl.value.trim().length > 0;
    updateComposerLinkScan(inputEl.value);
    if (typingStopTimer) clearTimeout(typingStopTimer);
    if (!hasText) {
      lastTypingSentAt = 0;
      sendTypingSignal(false);
      return;
    }
    const now = Date.now();
    if (now - lastTypingSentAt >= 1200) {
      lastTypingSentAt = now;
      sendTypingSignal(true);
    }
    typingStopTimer = setTimeout(() => {
      lastTypingSentAt = 0;
      sendTypingSignal(false);
    }, 3200);
  });

  inputEl.addEventListener("blur", () => {
    if (typingStopTimer) clearTimeout(typingStopTimer);
    lastTypingSentAt = 0;
    sendTypingSignal(false);
  });

  if (sendBtnEl) {
    // Prevent blur on tap/click so mobile keyboards do not collapse & swallow the 1st tap.
    sendBtnEl.addEventListener("pointerdown", (e) => e.preventDefault());
    sendBtnEl.addEventListener("mousedown", (e) => e.preventDefault());
  }

  inputEl.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      formEl.requestSubmit();
    }
  });

  formEl.addEventListener("submit", async (e) => {
    e.preventDefault();
    unlockAudio();
    const text = inputEl.value.trim();
    if (!text) return;
    const scanCheck = updateComposerLinkScan(text);
    if (scanCheck.hasBlocked) {
      showBanner("Unsafe script/data link was blocked before sending.", "warn");
      return;
    }
    if (activeEditTarget) {
      const targetToEdit = itemMap.get(activeEditTarget.idempotency_key) || activeEditTarget;
      clearEditMode(true);
      await submitMessageEdit(targetToEdit, text);
      return;
    }
    if (typingStopTimer) clearTimeout(typingStopTimer);
    lastTypingSentAt = 0;
    const sentIso = new Date().toISOString();
    const tempKey = crypto.randomUUID();
    const replySnapshot = activeReplyTo ? { ...activeReplyTo } : null;
    clearReplySelection();
    inputEl.value = "";
    updateComposerLinkScan("");
    inputEl.focus();

    if (convState) {
      renderMessage({
        conversation_id: convState.conversation_id,
        idempotency_key: tempKey,
        sender_account_id: convState.self.id,
        sender_display_name: convState.self.display_name,
        text,
        sent_at: sentIso,
        reply_to: replySnapshot,
        pending: true,
      });
    }
    try {
      await sendEncryptedPayload(
        {
          v: 1,
          type: "text",
          text,
          sent_at: sentIso,
          reply_to: replySnapshot,
        },
        tempKey
      );
    } catch (err) {
      updateMessageMetaStatus(tempKey, "Failed to send", true);
      if (!inputEl.value) inputEl.value = text;
      showBanner(err && err.message ? err.message : "Could not send message.", "warn");
    }
  });
}

function closeChatMoreMenu() {
  if (!chatMoreMenu) return;
  chatMoreMenu.classList.remove("is-open");
  chatMoreBtn?.setAttribute("aria-expanded", "false");
}

chatMoreBtn?.addEventListener("click", (e) => {
  e.stopPropagation();
  const next = !chatMoreMenu?.classList.contains("is-open");
  chatMoreMenu?.classList.toggle("is-open", Boolean(next));
  chatMoreBtn.setAttribute("aria-expanded", String(Boolean(next)));
});

chatMoreMenu?.addEventListener("click", () => {
  closeChatMoreMenu();
});

document.addEventListener("click", (e) => {
  if (chatMoreMenu?.classList.contains("is-open") && !e.target.closest("#chat-more-menu") && !e.target.closest("#chat-more-btn")) {
    closeChatMoreMenu();
  }
});

replyCancelBtn?.addEventListener("click", clearReplySelection);
editCancelBtn?.addEventListener("click", () => clearEditMode(true));
jumpNewBtnEl?.addEventListener("click", () => {
  if (!threadEl) return;
  unseenWhileScrolledUp = 0;
  updateJumpNewBtn();
  threadEl.scrollTo({ top: threadEl.scrollHeight, behavior: "smooth" });
});

selectToggleBtn?.addEventListener("click", () => {
  if (selectMode) {
    exitSelectMode();
  } else {
    clearReplySelection();
    clearEditMode(false);
    selectMode = true;
    updateSelectUI();
  }
});
selectCancelBtn?.addEventListener("click", exitSelectMode);
selectDeleteMeBtn?.addEventListener("click", () => deleteSelectedMessages(false));
selectDeleteAllBtn?.addEventListener("click", () => deleteSelectedMessages(true));

lightboxCloseBtn?.addEventListener("click", closeLightbox);
lightboxEl?.addEventListener("click", (e) => {
  if (e.target && e.target.dataset && e.target.dataset.closeLightbox === "1") {
    closeLightbox();
  }
});
clearChatBtn?.addEventListener("click", () => clearModal?.classList.remove("is-hidden"));
clearCloseBtn?.addEventListener("click", closeClearModal);
clearModal?.addEventListener("click", (e) => {
  if (e.target && e.target.dataset && e.target.dataset.closeClear === "1") {
    closeClearModal();
  }
});
clear2dBtn?.addEventListener("click", () => clearChatScope("last_2d"));
clear1dBtn?.addEventListener("click", () => clearChatScope("last_1d"));
clearAllBtn?.addEventListener("click", () => clearChatScope("all"));
pinbarJumpBtn?.addEventListener("click", () => {
  const active = getActivePinnedItems();
  if (!active.length) return;
  const current = active[pinnedCycleIndex % active.length];
  jumpToMessage(current.idempotency_key);
});
pinbarNextBtn?.addEventListener("click", () => {
  const active = getActivePinnedItems();
  if (active.length <= 1) return;
  pinnedCycleIndex = (pinnedCycleIndex + 1) % active.length;
  refreshPinnedBar();
  jumpToMessage(active[pinnedCycleIndex].idempotency_key);
});
pinbarUnpinBtn?.addEventListener("click", () => {
  const active = getActivePinnedItems();
  if (!active.length) return;
  const current = active[pinnedCycleIndex % active.length];
  sendUnpinAction(current);
});
msgActionCloseBtn?.addEventListener("click", closeMessageActionSheet);
msgActionModalEl?.addEventListener("click", (e) => {
  if (e.target && e.target.dataset && e.target.dataset.closeMsgAction === "1") {
    closeMessageActionSheet();
  }
});
actionReplyBtn?.addEventListener("click", () => {
  const target = activeActionKey ? itemMap.get(activeActionKey) : null;
  closeMessageActionSheet();
  if (target) selectMessageForReply(target);
});
actionEditBtn?.addEventListener("click", () => {
  const target = activeActionKey ? itemMap.get(activeActionKey) : null;
  closeMessageActionSheet();
  if (target) startEditingMessage(target);
});
actionPinGroupEl?.addEventListener("click", (e) => {
  const btn = e.target && e.target.closest("[data-pin-dur]");
  if (!btn) return;
  const target = activeActionKey ? itemMap.get(activeActionKey) : null;
  const dur = btn.dataset.pinDur || "24h";
  closeMessageActionSheet();
  if (target) sendPinAction(target, dur);
});
actionUnpinBtn?.addEventListener("click", () => {
  const target = activeActionKey ? itemMap.get(activeActionKey) : null;
  closeMessageActionSheet();
  if (target) sendUnpinAction(target);
});
linkGuardCloseBtn?.addEventListener("click", closeLinkGuardModal);
linkGuardModalEl?.addEventListener("click", (e) => {
  if (e.target && e.target.dataset && e.target.dataset.closeLinkGuard === "1") {
    closeLinkGuardModal();
  }
});
linkGuardCopyBtn?.addEventListener("click", async () => {
  if (!activeGuardedLink?.href || !navigator.clipboard) return;
  try {
    await navigator.clipboard.writeText(activeGuardedLink.href);
    linkGuardCopyBtn.textContent = "Copied";
    setTimeout(() => {
      if (linkGuardCopyBtn) linkGuardCopyBtn.textContent = "Copy link";
    }, 1500);
  } catch (_e) {
    // Ignore clipboard rejection.
  }
});
linkGuardOpenBtn?.addEventListener("click", () => {
  const href = activeGuardedLink?.href;
  const blocked = activeGuardedLink?.status === "blocked";
  closeLinkGuardModal();
  if (href && !blocked) {
    window.open(href, "_blank", "noopener,noreferrer");
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    closeChatMoreMenu();
    if (lightboxEl && !lightboxEl.classList.contains("is-hidden")) closeLightbox();
    if (msgActionModalEl && !msgActionModalEl.classList.contains("is-hidden")) {
      closeMessageActionSheet();
    }
    if (linkGuardModalEl && !linkGuardModalEl.classList.contains("is-hidden")) {
      closeLinkGuardModal();
    }
  }
});
lightboxDlBtn?.addEventListener("click", async () => {
  if (!activeLightboxAtt) return;
  try {
    const blob = await decryptAttachmentBlob(
      activeLightboxAtt,
      getPreviewSpec(activeLightboxAtt)?.mime ||
        activeLightboxAtt.mime ||
        "application/octet-stream"
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = activeLightboxAtt.name || "file";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (_err) {
    showAttachError(activeLightboxAtt.name || "file", "Failed verification.");
  }
});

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

let uploadCancelled = false;

function setUploadProgress(fileName, pct, detailText) {
  if (!attachChip) return;
  attachChip.classList.remove("is-hidden");
  if (attachNameEl) attachNameEl.textContent = fileName;
  if (attachSizeEl) attachSizeEl.textContent = detailText;
  if (attachProgFill) attachProgFill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
}

function clearUploadProgress(tempMsgKey = null) {
  if (attachChip) attachChip.classList.add("is-hidden");
  if (attachProgFill) attachProgFill.style.width = "0%";
  if (attachBtn) attachBtn.disabled = false;
  if (attachInput) attachInput.value = "";
  if (tempMsgKey && threadEl) {
    seenIds.delete(tempMsgKey);
    itemMap.delete(tempMsgKey);
    for (const node of Array.from(threadEl.children)) {
      if (node.dataset && node.dataset.msgKey === tempMsgKey) {
        node.remove();
      }
    }
    updateEmptyState();
  }
}

attachBtn?.addEventListener("click", () => attachInput?.click());
attachRemoveBtn?.addEventListener("click", () => {
  uploadCancelled = true;
  clearUploadProgress();
});

attachInput?.addEventListener("change", async () => {
  const file = attachInput.files?.[0];
  if (!file || !convState) return;
  if (attachError) attachError.textContent = "";
  if (file.size <= 0 || file.size > MAX_ATT_BYTES) {
    showAttachError(file.name, "This file is over 100 MB.");
    clearUploadProgress();
    return;
  }
  uploadCancelled = false;
  if (attachBtn) attachBtn.disabled = true;
  const totalMb = (file.size / (1024 * 1024)).toFixed(1);
  const sizeHint = file.size >= 1048576 ? `${totalMb} MB` : `${Math.max(1, Math.round(file.size / 1024))} KB`;
  const tempUploadKey = `uploading:${crypto.randomUUID()}`;
  const replySnapshot = activeReplyTo ? { ...activeReplyTo } : null;

  // Render an immediate in-thread bubble showing live upload + sending progress.
  renderMessage({
    conversation_id: convState.conversation_id,
    idempotency_key: tempUploadKey,
    sender_account_id: convState.self.id,
    sender_display_name: convState.self.display_name,
    text: `${file.name} (${sizeHint})`,
    sent_at: new Date().toISOString(),
    reply_to: replySnapshot,
    pending: true,
  });
  const setBothProgress = (pct, label) => {
    setUploadProgress(file.name, pct, label);
    updateMessageMetaStatus(tempUploadKey, label);
  };
  setBothProgress(4, `Preparing (${sizeHint})...`);

  try {
    const fileKey = randomFileKey();
    const numChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
    // Each frame adds 4 (len) + 24 (nonce) + 16 (Poly1305 tag) = 44 bytes.
    const expectedCipherBytes = file.size + numChunks * 44;
    if (expectedCipherBytes > MAX_ATT_BYTES) {
      showAttachError(file.name, "This file is over 100 MB.");
      clearUploadProgress(tempUploadKey);
      return;
    }
    const manifestB64 = toB64u(
      new TextEncoder().encode(JSON.stringify({ v: 1, chunks: numChunks }))
    );
    setBothProgress(8, `Initializing (${sizeHint})...`);
    const initResp = await fetch("/v1/attachments/init", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({
        conversation_id: convState.conversation_id,
        encrypted_manifest: manifestB64,
        expected_ciphertext_bytes: expectedCipherBytes,
      }),
    });
    syncRotatedCsrf(initResp);
    const initBody = await initResp.json().catch(() => ({}));
    if (!initResp.ok) {
      showAttachError(file.name, initBody.error || "Upload failed.");
      clearUploadProgress(tempUploadKey);
      return;
    }

    for (let idx = 0; idx < numChunks; idx += 1) {
      if (uploadCancelled) {
        clearUploadProgress(tempUploadKey);
        return;
      }
      const startPct = Math.round(10 + (idx / numChunks) * 82);
      const sentBytes = Math.min(file.size, idx * CHUNK_SIZE);
      const sentHint =
        file.size >= 1048576
          ? `${(sentBytes / 1048576).toFixed(1)} / ${totalMb} MB`
          : `${Math.round(sentBytes / 1024)} / ${Math.max(1, Math.round(file.size / 1024))} KB`;
      setBothProgress(startPct, `Uploading ${startPct}% (${sentHint})`);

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
      syncRotatedCsrf(upResp);
      if (!upResp.ok) {
        const upErr = await upResp.json().catch(() => ({}));
        showAttachError(file.name, upErr.error || "Upload failed.");
        clearUploadProgress(tempUploadKey);
        return;
      }
      const donePct = Math.round(10 + ((idx + 1) / numChunks) * 82);
      setBothProgress(donePct, `Uploading ${donePct}% (${sizeHint})`);
    }

    if (uploadCancelled) {
      clearUploadProgress(tempUploadKey);
      return;
    }
    setBothProgress(95, "Finalizing encrypted file...");
    const compResp = await fetch("/v1/attachments/complete", {
      method: "POST",
      headers: { "X-CSRF-Token": getCsrf(), "Content-Type": "application/json" },
      body: JSON.stringify({ upload_token: initBody.upload_token }),
    });
    syncRotatedCsrf(compResp);
    const compBody = await compResp.json().catch(() => ({}));
    if (!compResp.ok) {
      showAttachError(file.name, compBody.error || "Upload failed.");
      clearUploadProgress(tempUploadKey);
      return;
    }

    setBothProgress(98, "Sending encrypted message...");
    clearReplySelection();
    const sentAtIso = new Date().toISOString();
    await sendEncryptedPayload({
      v: 1,
      type: "attachment",
      text: "",
      sent_at: sentAtIso,
      reply_to: replySnapshot,
      attachment: {
        id: initBody.attachment_id,
        key: toB64u(fileKey),
        name: file.name,
        mime: file.type || "",
        size: file.size,
        chunks: numChunks,
        retention_until:
          compBody.retention_until || new Date(Date.now() + 3 * 86400 * 1000).toISOString(),
      },
    });
    clearUploadProgress(tempUploadKey);
  } catch (err) {
    showAttachError(file.name, (err && err.message) || "Upload failed.");
    clearUploadProgress(tempUploadKey);
  }
});

document.addEventListener("click", async (e) => {
  if (selectMode) return;
  const dlBtn = e.target.closest("[data-attachment-id]");
  if (!dlBtn) return;
  e.stopPropagation();
  const att = {
    id: dlBtn.dataset.attachmentId,
    key: dlBtn.dataset.attachmentKey,
    name: dlBtn.dataset.attachmentName || "file",
    chunks: Number(dlBtn.dataset.attachmentChunks || "1"),
    mime: dlBtn.dataset.attachmentMime || "",
  };
  try {
    const blob = await decryptAttachmentBlob(att, att.mime || "application/octet-stream");
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = att.name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    if (err && err.code === "NOT_FOUND") {
      dlBtn.disabled = true;
      dlBtn.textContent = "Unavailable";
      showAttachError(att.name, "File is no longer stored on the server.");
    } else {
      showAttachError(att.name, "Failed verification.");
    }
  }
});

initChat();
