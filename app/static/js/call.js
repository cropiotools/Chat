// Phase 7 two-person E2EE calling (S19): signaling via /v1/calls + /v1/stream,
// WebRTC DTLS-SRTP media with Ed25519-signed fingerprints, SAS code, screen share, and mini chat bar.
// Uses textContent-only DOM updates and ephemeral in-memory call state.

import {
  computeCallSasCode,
  signCallData,
  verifyPeerCallSignature,
} from "./crypto.js";
import { loadPrefs, resolveDisplayName } from "./session_ui.js?v=20261214e";

const shell = document.querySelector(".shell");
const audioCallBtn = document.getElementById("call-audio-btn");
const videoCallBtn = document.getElementById("call-video-btn");
const historyBtn = document.getElementById("call-history-btn");
const historyModal = document.getElementById("call-history-modal");
const historyCloseBtn = document.getElementById("call-history-close");
const historyStatusEl = document.getElementById("call-history-status");
const historyListEl = document.getElementById("call-history-list");

const incomingBanner = document.getElementById("call-incoming-banner");
const incomingTitle = document.getElementById("call-incoming-title");
const acceptBtn = document.getElementById("call-accept-btn");
const declineBtn = document.getElementById("call-decline-btn");

const miniBar = document.getElementById("call-mini-bar");
const miniSpinnerEl = document.getElementById("call-mini-spinner");
const miniName = document.getElementById("call-mini-name");
const miniTimer = document.getElementById("call-mini-timer");
const miniMicBtn = document.getElementById("call-mini-mic-btn");
const expandBtn = document.getElementById("call-expand-btn");
const miniEndBtn = document.getElementById("call-mini-end-btn");

const overlayEl = document.getElementById("call-overlay");
const overlayName = document.getElementById("call-overlay-name");
const connBadge = document.getElementById("call-conn-badge");
const connSpinnerEl = document.getElementById("call-conn-spinner");
const connText = document.getElementById("call-conn-text");
const sasBadge = document.getElementById("call-sas-badge");
const timerEl = document.getElementById("call-timer");
const discreetBtn = document.getElementById("call-discreet-btn");
const minimizeBtn = document.getElementById("call-minimize-btn");

const remoteVideoEl = document.getElementById("call-remote-video");
const remoteFallbackEl = document.getElementById("call-remote-fallback");
const remoteLabelEl = document.getElementById("call-remote-label");
const remoteSubEl = document.getElementById("call-remote-sub");
const discreetCoverEl = document.getElementById("call-discreet-cover");
const discreetConnEl = document.getElementById("call-discreet-conn");

const localVideoEl = document.getElementById("call-local-video");
const localFallbackEl = document.getElementById("call-self-fallback");

const statusNoteEl = document.getElementById("call-status-note");
const statusSpinnerEl = document.getElementById("call-status-spinner");
const statusTextEl = document.getElementById("call-status-text");
const micBtn = document.getElementById("call-mic-btn");
const micLbl = document.getElementById("call-mic-lbl");
const camBtn = document.getElementById("call-cam-btn");
const camLbl = document.getElementById("call-cam-lbl");
const screenWrap = document.getElementById("call-screen-wrap");
const screenBtn = document.getElementById("call-screen-btn");
const screenLbl = document.getElementById("call-screen-lbl");
const flipWrap = document.getElementById("call-flip-wrap");
const flipBtn = document.getElementById("call-flip-btn");
const endBtn = document.getElementById("call-end-btn");

let convState = null;
let signalCursor = 0;
let activeCall = null;
let peerConn = null;
let localStream = null;
let screenStream = null;
let remoteStream = null;
let iceQueue = [];
let remoteFp = "";
let localFp = "";
let timerHandle = null;
let startedAtMs = 0;
let isMuted = false;
let isCamOn = false;
let isScreenSharing = false;
let isMinimized = false;
let isDiscreetCall = false;
let facingMode = "user";
let isStartingCall = false;
let isEnding = false;
let lastRingingPromptId = "";
let sigWarningMsg = "";
let iceBaseLabel = "Connecting…";
let isReconnecting = false;
let isLowNetwork = false;
let hasEverConnected = false;
let iceRestartTimer = null;
let statsTimer = null;
let lastIceRestartAt = 0;
let iceRestartAttempts = 0;
let hasTurnConfigured = false;
let poorStatsStreak = 0;
let goodStatsStreak = 0;
let prevStatsSample = null;
let signalPollFailCount = 0;
const recordedCallLogIds = new Set();

function emitCallLogRecord(callObj) {
  if (!callObj || !callObj.call_id || recordedCallLogIds.has(callObj.call_id)) return;
  recordedCallLogIds.add(callObj.call_id);
  window.dispatchEvent(
    new CustomEvent("duet:record-call-log", {
      detail: {
        call_id: callObj.call_id,
        call_kind: callObj.call_kind || "audio",
        outcome: callObj.outcome || "ended",
        caller_account_id: callObj.caller_account_id,
        duration_seconds: Number(callObj.duration_seconds || 0),
        started_at: callObj.started_at || null,
        answered_at: callObj.answered_at || null,
        ended_at: callObj.ended_at || new Date().toISOString(),
      },
    })
  );
}

function closeCallHistoryModal() {
  historyModal?.classList.add("is-hidden");
}

function renderCallHistoryRows(calls, prefs) {
  if (!historyListEl) return;
  historyListEl.textContent = "";
  if (!calls.length) {
    if (historyStatusEl) historyStatusEl.textContent = "No calls yet.";
    return;
  }
  if (historyStatusEl) historyStatusEl.textContent = "";
  const partnerReal = convState?.partner?.display_name || "Partner";
  const partnerName = resolveDisplayName(false, partnerReal, prefs);

  for (const row of calls) {
    const li = document.createElement("li");
    li.className = "callhist-row";

    const isMissedLike = row.outcome === "missed" || row.outcome === "declined" || row.outcome === "failed";
    const icoBox = document.createElement("span");
    icoBox.className = `callhist-row__ico${isMissedLike ? " callhist-row__ico--missed" : ""}`;
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    const useEl = document.createElementNS("http://www.w3.org/2000/svg", "use");
    useEl.setAttribute("href", row.call_kind === "video" ? "#i-video" : "#i-phone");
    svg.appendChild(useEl);
    icoBox.appendChild(svg);

    const body = document.createElement("div");
    body.className = "callhist-row__body";
    const title = document.createElement("span");
    title.className = "callhist-row__title";
    const kindWord = row.call_kind === "video" ? "Video call" : "Voice call";
    if (row.outcome === "missed") {
      title.textContent = row.direction === "outgoing"
        ? `Unanswered ${kindWord.toLowerCase()} to ${partnerName}`
        : `Missed ${kindWord.toLowerCase()} from ${partnerName}`;
    } else if (row.outcome === "declined") {
      title.textContent = row.direction === "outgoing"
        ? `${partnerName} declined ${kindWord.toLowerCase()}`
        : `Declined ${kindWord.toLowerCase()} from ${partnerName}`;
    } else if (row.outcome === "failed") {
      title.textContent = `${kindWord} failed`;
    } else {
      title.textContent = row.direction === "outgoing"
        ? `Outgoing ${kindWord.toLowerCase()} to ${partnerName}`
        : `Incoming ${kindWord.toLowerCase()} from ${partnerName}`;
    }

    const sub = document.createElement("span");
    sub.className = "callhist-row__sub tnum";
    const dt = new Date(row.started_at || row.ended_at || Date.now());
    sub.textContent = Number.isNaN(dt.getTime())
      ? ""
      : dt.toLocaleString([], { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

    body.append(title, sub);

    const dur = document.createElement("span");
    dur.className = "callhist-row__dur tnum";
    dur.textContent = !isMissedLike && row.outcome !== "ringing"
      ? formatDuration(Number(row.duration_seconds || 0))
      : row.outcome === "missed"
        ? "Missed"
        : row.outcome === "declined"
          ? "Declined"
          : row.outcome === "ringing"
            ? "Ringing"
            : "Failed";

    li.append(icoBox, body, dur);
    historyListEl.appendChild(li);
  }
}

async function openCallHistoryModal() {
  if (!historyModal) return;
  historyModal.classList.remove("is-hidden");
  if (historyStatusEl) historyStatusEl.textContent = "Loading call history…";
  if (historyListEl) historyListEl.textContent = "";
  try {
    const [resp, prefs] = await Promise.all([fetch("/v1/calls/history"), loadPrefs()]);
    syncRotatedCsrf(resp);
    if (!resp.ok) {
      if (historyStatusEl) historyStatusEl.textContent = "Could not load call history.";
      return;
    }
    const data = await resp.json();
    renderCallHistoryRows(data.calls || [], prefs);
  } catch (_e) {
    if (historyStatusEl) historyStatusEl.textContent = "Offline — call history unavailable.";
  }
}

function getCsrf() {
  return shell?.dataset?.csrf || "";
}

function syncRotatedCsrf(resp) {
  const rot = resp?.headers?.get("X-Rotated-CSRF");
  if (rot && shell) shell.dataset.csrf = rot;
}

function setStatusNote(msg, loading = false) {
  if (!statusNoteEl) return;
  if (statusTextEl) {
    statusTextEl.textContent = msg || "";
  } else {
    statusNoteEl.textContent = msg || "";
  }
  statusSpinnerEl?.classList.toggle("is-hidden", !msg || !loading);
  statusNoteEl.classList.toggle("is-hidden", !msg);
}

function setConnVisualState({ mode = "normal", badgeText = "", noteText = "", loading = false } = {}) {
  const showSpin = Boolean(loading || mode === "reconnecting" || mode === "connecting");
  const isWarn = mode === "reconnecting" || mode === "weak";
  connSpinnerEl?.classList.toggle("is-hidden", !showSpin);
  miniSpinnerEl?.classList.toggle("is-hidden", !(mode === "reconnecting" || mode === "connecting"));
  miniBar?.classList.toggle("callmini--warn", isWarn);
  if (connBadge) {
    connBadge.classList.toggle("badge--warn", isWarn);
    connBadge.classList.toggle("badge--accent", !isWarn && iceBaseLabel === "Relay connection");
  }
  if (connText) {
    connText.textContent =
      badgeText ||
      (mode === "reconnecting"
        ? "Reconnecting…"
        : mode === "weak"
          ? "Weak signal"
          : iceBaseLabel);
  }
  if (mode === "reconnecting" || mode === "weak" || noteText) {
    setStatusNote(noteText || sigWarningMsg, showSpin && isWarn);
  } else {
    setStatusNote(sigWarningMsg, false);
  }
}

function clearReconnectTimers() {
  if (iceRestartTimer) {
    clearTimeout(iceRestartTimer);
    iceRestartTimer = null;
  }
}

function stopQualityMonitor() {
  if (statsTimer) {
    clearInterval(statsTimer);
    statsTimer = null;
  }
  poorStatsStreak = 0;
  goodStatsStreak = 0;
  prevStatsSample = null;
  isLowNetwork = false;
}

async function applyVideoBitrateCap(lowNet) {
  if (!peerConn) return;
  const sender = peerConn.getSenders().find((s) => s.track && s.track.kind === "video");
  if (!sender || typeof sender.getParameters !== "function") return;
  try {
    const params = sender.getParameters();
    if (!params.encodings || !params.encodings.length) params.encodings = [{}];
    const targetBitrate = lowNet ? 160000 : 900000;
    if (params.encodings[0].maxBitrate === targetBitrate) return;
    params.encodings[0].maxBitrate = targetBitrate;
    await sender.setParameters(params);
  } catch (_e) {
    // Some browsers disallow mid-call bitrate updates.
  }
}

function startQualityMonitor() {
  stopQualityMonitor();
  statsTimer = setInterval(async () => {
    if (!peerConn || !activeCall || activeCall.outcome !== "active") return;
    if (peerConn.connectionState !== "connected" || isReconnecting) return;
    try {
      const report = await peerConn.getStats();
      let rtt = null;
      let availOut = null;
      let totalPackets = 0;
      let totalLost = 0;
      report.forEach((stat) => {
        if (stat.type === "candidate-pair" && stat.nominated && stat.state === "succeeded") {
          if (typeof stat.currentRoundTripTime === "number") rtt = stat.currentRoundTripTime;
          if (typeof stat.availableOutgoingBitrate === "number") availOut = stat.availableOutgoingBitrate;
        } else if (stat.type === "inbound-rtp" && !stat.isRemote) {
          totalPackets += Number(stat.packetsReceived || 0) + Math.max(0, Number(stat.packetsLost || 0));
          totalLost += Math.max(0, Number(stat.packetsLost || 0));
        } else if (stat.type === "remote-inbound-rtp") {
          totalLost += Math.max(0, Number(stat.packetsLost || 0));
        }
      });

      let lossRatio = 0;
      if (prevStatsSample && totalPackets > prevStatsSample.packets) {
        const dPkts = totalPackets - prevStatsSample.packets;
        const dLost = Math.max(0, totalLost - prevStatsSample.lost);
        lossRatio = dPkts > 0 ? dLost / dPkts : 0;
      }
      prevStatsSample = { packets: totalPackets, lost: totalLost };

      const poorNow =
        (rtt !== null && rtt > 0.45) ||
        lossRatio > 0.08 ||
        (availOut !== null && availOut < 120000);
      const healthyNow =
        (rtt === null || rtt < 0.25) &&
        lossRatio < 0.02 &&
        (availOut === null || availOut >= 220000);

      if (poorNow) {
        poorStatsStreak += 1;
        goodStatsStreak = 0;
        if (!isLowNetwork && poorStatsStreak >= 2) {
          isLowNetwork = true;
          await applyVideoBitrateCap(true);
          setConnVisualState({
            mode: "weak",
            noteText: "Low network — optimizing audio clarity.",
            loading: false,
          });
        }
      } else if (healthyNow) {
        goodStatsStreak += 1;
        poorStatsStreak = 0;
        if (isLowNetwork && goodStatsStreak >= 2) {
          isLowNetwork = false;
          await applyVideoBitrateCap(false);
          setConnVisualState({ mode: "normal" });
        }
      }
    } catch (_e) {
      // Ignore transient stats errors.
    }
  }, 3000);
}

function setIconHref(btn, iconId) {
  const useEl = btn?.querySelector("use");
  if (useEl) useEl.setAttribute("href", `#${iconId}`);
}

function extractSdpFingerprint(sdpOrDesc) {
  const raw =
    sdpOrDesc && typeof sdpOrDesc === "object"
      ? sdpOrDesc.sdp
      : sdpOrDesc;
  const m = String(raw || "").match(/^a=fingerprint:\S+\s+(\S+)/m);
  return m ? m[1].trim() : "";
}

function formatDuration(secTotal) {
  const mins = String(Math.floor(secTotal / 60)).padStart(2, "0");
  const secs = String(secTotal % 60).padStart(2, "0");
  return `${mins}:${secs}`;
}

function startCallClock(anchorIso = null) {
  stopCallClock();
  startedAtMs = anchorIso ? new Date(anchorIso).getTime() : Date.now();
  const tick = () => {
    const secs = Math.max(0, Math.floor((Date.now() - startedAtMs) / 1000));
    const txt = formatDuration(secs);
    if (timerEl) timerEl.textContent = txt;
    if (miniTimer) miniTimer.textContent = txt;
  };
  tick();
  timerHandle = setInterval(tick, 1000);
}

function stopCallClock() {
  if (timerHandle) clearInterval(timerHandle);
  timerHandle = null;
  if (timerEl) timerEl.textContent = "00:00";
  if (miniTimer) miniTimer.textContent = "00:00";
}

function reportCallError(msg) {
  const txt = String(msg || "").trim();
  if (!txt) return;
  window.dispatchEvent(new CustomEvent("duet:call-error", { detail: txt }));
}

function formatMediaError(err) {
  const name = err?.name || "";
  if (name === "NotAllowedError" || name === "PermissionDeniedError") {
    return "Microphone permission blocked — allow Mic access in your browser site settings.";
  }
  if (name === "NotFoundError" || name === "DevicesNotFoundError") {
    return "No microphone was found on this device.";
  }
  if (name === "NotReadableError" || name === "TrackStartError") {
    return "Microphone is busy in another app — close other apps using mic and try again.";
  }
  return err?.message || "Could not access microphone.";
}

async function safeLoadPrefs() {
  try {
    return (await loadPrefs()) || {};
  } catch (_e) {
    return {};
  }
}

async function partnerLabel() {
  const prefs = await safeLoadPrefs();
  const raw = convState?.partner?.display_name || document.getElementById("chat-partner-name")?.dataset?.realName || "Partner";
  return resolveDisplayName(false, raw, prefs);
}

async function syncDiscreetFromPrefs() {
  const prefs = await safeLoadPrefs();
  isDiscreetCall = Boolean(prefs.discreetHide);
  updateDiscreetView();
}

function updateDiscreetView() {
  if (discreetBtn) {
    discreetBtn.setAttribute("aria-pressed", String(isDiscreetCall));
    const span = discreetBtn.querySelector("span");
    if (span) span.textContent = isDiscreetCall ? "Show video" : "Hide video";
  }
  if (discreetCoverEl) discreetCoverEl.classList.toggle("is-hidden", !isDiscreetCall);
}

function updateMediaViews() {
  const hasRemoteVideo = Boolean(
    remoteStream && remoteStream.getVideoTracks().some((t) => t.readyState === "live" && t.enabled)
  );
  if (remoteVideoEl) {
    remoteVideoEl.classList.toggle("is-hidden", !hasRemoteVideo);
  }
  if (remoteFallbackEl) {
    remoteFallbackEl.classList.toggle("is-hidden", hasRemoteVideo);
  }

  const hasLocalVideo = Boolean(
    (isScreenSharing && screenStream) ||
      (isCamOn && localStream && localStream.getVideoTracks().some((t) => t.enabled))
  );
  if (localVideoEl) localVideoEl.classList.toggle("is-hidden", !hasLocalVideo);
  if (localFallbackEl) localFallbackEl.classList.toggle("is-hidden", hasLocalVideo);

  if (micBtn) {
    micBtn.setAttribute("aria-pressed", String(isMuted));
    setIconHref(micBtn, isMuted ? "i-mic-off" : "i-mic");
  }
  if (micLbl) micLbl.textContent = isMuted ? "Muted" : "Mic on";
  if (miniMicBtn) miniMicBtn.textContent = isMuted ? "Unmute" : "Mute";

  if (camBtn) {
    camBtn.setAttribute("aria-pressed", String(isCamOn));
    setIconHref(camBtn, isCamOn ? "i-video" : "i-video-off");
  }
  if (camLbl) camLbl.textContent = isCamOn ? "Camera on" : "Camera off";

  if (screenBtn) {
    screenBtn.setAttribute("aria-pressed", String(isScreenSharing));
  }
  if (screenLbl) screenLbl.textContent = isScreenSharing ? "Stop share" : "Share screen";
  if (flipWrap) flipWrap.classList.toggle("is-hidden", !isCamOn || isScreenSharing);
}

function showOverlayOrMini() {
  if (!activeCall) {
    overlayEl?.classList.add("is-hidden");
    miniBar?.classList.add("is-hidden");
    return;
  }
  overlayEl?.classList.toggle("is-hidden", isMinimized);
  miniBar?.classList.toggle("is-hidden", !isMinimized);
}

function stopMediaTracks() {
  if (localStream) {
    for (const tr of localStream.getTracks()) tr.stop();
    localStream = null;
  }
  if (screenStream) {
    for (const tr of screenStream.getTracks()) tr.stop();
    screenStream = null;
  }
  if (remoteVideoEl) remoteVideoEl.srcObject = null;
  if (localVideoEl) localVideoEl.srcObject = null;
  remoteStream = null;
}

function cleanupCallState() {
  stopCallClock();
  clearReconnectTimers();
  stopQualityMonitor();
  if (peerConn) {
    try {
      peerConn.close();
    } catch (_e) {
      // ignore close errors
    }
    peerConn = null;
  }
  stopMediaTracks();
  activeCall = null;
  iceQueue = [];
  remoteFp = "";
  localFp = "";
  isMuted = false;
  isCamOn = false;
  isScreenSharing = false;
  isMinimized = false;
  isEnding = false;
  isReconnecting = false;
  hasEverConnected = false;
  hasTurnConfigured = false;
  lastIceRestartAt = 0;
  iceRestartAttempts = 0;
  signalPollFailCount = 0;
  iceBaseLabel = "Connecting…";
  lastRingingPromptId = "";
  sigWarningMsg = "";
  incomingBanner?.classList.add("is-hidden");
  sasBadge?.classList.add("is-hidden");
  setConnVisualState({ mode: "normal", badgeText: "Connecting…", noteText: "", loading: false });
  if (discreetConnEl) discreetConnEl.textContent = "Relay connection";
  showOverlayOrMini();
  updateMediaViews();
}

async function callApi(url, method = "POST", bodyObj = null, keepalive = false) {
  const headers = { "X-CSRF-Token": getCsrf() };
  if (bodyObj !== null) headers["Content-Type"] = "application/json";
  const resp = await fetch(url, {
    method,
    keepalive: Boolean(keepalive),
    headers,
    body: bodyObj !== null ? JSON.stringify(bodyObj) : undefined,
  });
  syncRotatedCsrf(resp);
  if (resp.status === 404) {
    cleanupCallState();
    return null;
  }
  return resp;
}

async function sendSignal(callId, kind, payload) {
  await callApi(`/v1/calls/${callId}/signal`, "POST", { kind, payload });
}

async function updateSasIfReady() {
  if (!localFp || !remoteFp || !sasBadge) return;
  const code = await computeCallSasCode(localFp, remoteFp);
  sasBadge.textContent = `Code ${code}`;
  sasBadge.classList.remove("is-hidden");
}

async function findTrustedDevicePub(accountId, deviceId, forceRefresh = false) {
  if (forceRefresh || !convState?.trusted_devices?.length) {
    const r = await fetch("/v1/conversations/current").catch(() => null);
    if (r && r.ok) {
      syncRotatedCsrf(r);
      convState = await r.json();
    }
  }
  const list = convState?.trusted_devices || [];
  const dev = list.find((d) => d.account_id === accountId && d.device_id === deviceId);
  if (!dev?.public_identity_key && !forceRefresh) {
    return findTrustedDevicePub(accountId, deviceId, true);
  }
  return dev?.public_identity_key || null;
}

async function verifyRemoteSdpFingerprint(sdp, accountId, deviceId, sigB64) {
  const fp = extractSdpFingerprint(sdp);
  if (!fp) return { ok: false, fp: "" };
  if (!sigB64) return { ok: false, fp };
  const payload = `${activeCall?.call_id || ""}|${fp}`;
  let pub = await findTrustedDevicePub(accountId, deviceId, false);
  let ok = pub ? await verifyPeerCallSignature(pub, payload, sigB64) : false;
  if (!ok) {
    pub = await findTrustedDevicePub(accountId, deviceId, true);
    ok = pub ? await verifyPeerCallSignature(pub, payload, sigB64) : false;
  }
  return { ok, fp };
}

async function fetchIceConfig() {
  const turnResp = await callApi("/v1/calls/turn-credentials", "POST", {}).catch(() => null);
  return turnResp && turnResp.ok
    ? await turnResp.json()
    : { ice_servers: [{ urls: ["stun:stun.l.google.com:19302"] }], relay_only: false, has_turn: false };
}

async function triggerIceRestart(reason = "network_drop") {
  if (!activeCall || activeCall.outcome !== "active" || !peerConn || isEnding) return;
  if (!navigator.onLine) {
    isReconnecting = true;
    setConnVisualState({
      mode: "reconnecting",
      noteText: "Offline — waiting to reconnect call…",
      loading: true,
    });
    return;
  }
  const now = Date.now();
  if (now - lastIceRestartAt < 3000) return;
  if (iceRestartAttempts >= 4) {
    const noTurnMsg = !hasTurnConfigured
      ? "Mobile data calls need TURN relay — check TURN keys on server."
      : "Relay connection failed — check TURN credentials or network.";
    setConnVisualState({
      mode: "reconnecting",
      badgeText: "Weak signal",
      noteText: noTurnMsg,
      loading: false,
    });
    reportCallError(noTurnMsg);
    return;
  }
  lastIceRestartAt = now;
  iceRestartAttempts += 1;
  isReconnecting = true;
  if (remoteSubEl) remoteSubEl.textContent = "Reconnecting…";
  setConnVisualState({
    mode: "reconnecting",
    noteText: "Reconnecting call…",
    loading: true,
  });

  const isCaller = activeCall.caller_account_id === convState?.self?.id;
  if (!isCaller) {
    // Callee asks caller to issue the single ICE-restart offer so there is zero SDP glare.
    await sendSignal(activeCall.call_id, "media_state", { want_ice_restart: true, reason }).catch(() => null);
    return;
  }

  try {
    const freshCfg = await fetchIceConfig();
    if (typeof peerConn.setConfiguration === "function") {
      try {
        peerConn.setConfiguration({
          iceServers: freshCfg.ice_servers || [],
          iceTransportPolicy: freshCfg.relay_only ? "relay" : "all",
        });
      } catch (_cfgErr) {
        // Ignore if browser rejects live TURN update and proceed with ICE restart.
      }
    }
    const offer = await peerConn.createOffer({ iceRestart: true });
    await peerConn.setLocalDescription(offer);
    localFp = extractSdpFingerprint(offer.sdp);
    const fpSig = localFp ? await signCallData(`${activeCall.call_id}|${localFp}`) : "";
    await sendSignal(activeCall.call_id, "renegotiate", {
      sdp: peerConn.localDescription,
      fp_sig: fpSig,
    });
  } catch (_err) {
    // Next poll / timer retry handles transient network outages.
  }
}

async function createPeerConnection(callId) {
  const iceCfg = await fetchIceConfig();
  hasTurnConfigured = Boolean(iceCfg.has_turn);

  iceBaseLabel = iceCfg.relay_only ? "Relay connection" : "Direct peer";
  if (discreetConnEl) discreetConnEl.textContent = iceBaseLabel;
  setConnVisualState({
    mode: activeCall?.outcome === "active" ? "connecting" : "normal",
    badgeText: iceBaseLabel,
    loading: activeCall?.outcome === "active",
  });

  let pc;
  try {
    pc = new RTCPeerConnection({
      iceServers: iceCfg.ice_servers || [],
      iceTransportPolicy: iceCfg.relay_only ? "relay" : "all",
    });
  } catch (_rtcErr) {
    pc = new RTCPeerConnection({
      iceServers: [{ urls: ["stun:stun.l.google.com:19302"] }],
      iceTransportPolicy: "all",
    });
    hasTurnConfigured = false;
    setStatusNote("Invalid TURN URL config — using fallback STUN.");
    reportCallError("Invalid TURN server URL config — check TURN_URLS on Railway.");
  }

  remoteStream = new MediaStream();
  if (remoteVideoEl) remoteVideoEl.srcObject = remoteStream;

  pc.addEventListener("track", (ev) => {
    for (const track of ev.streams[0] ? ev.streams[0].getTracks() : [ev.track]) {
      if (!remoteStream.getTracks().includes(track)) {
        remoteStream.addTrack(track);
      }
      track.addEventListener("mute", updateMediaViews);
      track.addEventListener("unmute", updateMediaViews);
      track.addEventListener("ended", updateMediaViews);
    }
    updateMediaViews();
  });

  pc.addEventListener("icecandidate", (ev) => {
    if (ev.candidate && activeCall && activeCall.call_id === callId) {
      sendSignal(callId, "ice", { candidate: ev.candidate.toJSON() }).catch(() => null);
    }
  });

  const markConnectionHealthy = () => {
    clearReconnectTimers();
    isReconnecting = false;
    hasEverConnected = true;
    iceRestartAttempts = 0;
    if (remoteSubEl) remoteSubEl.textContent = isCamOn ? "Connected" : "Camera is off";
    setConnVisualState({ mode: isLowNetwork ? "weak" : "normal" });
    startQualityMonitor();
  };

  const handleConnChange = () => {
    if (!peerConn || !activeCall) return;
    const st = peerConn.connectionState;
    const iceSt = peerConn.iceConnectionState;
    if (st === "connected") {
      markConnectionHealthy();
    } else if (st === "connecting" || iceSt === "checking") {
      if (hasEverConnected) {
        isReconnecting = true;
        if (remoteSubEl) remoteSubEl.textContent = "Reconnecting…";
        setConnVisualState({ mode: "reconnecting", noteText: "Reconnecting call…", loading: true });
      } else {
        setConnVisualState({ mode: "connecting", loading: true });
      }
    } else if (st === "disconnected" || iceSt === "disconnected") {
      isReconnecting = true;
      if (remoteSubEl) remoteSubEl.textContent = "Reconnecting…";
      setConnVisualState({
        mode: "reconnecting",
        noteText: "Connection interrupted — reconnecting…",
        loading: true,
      });
      if (!iceRestartTimer) {
        iceRestartTimer = setTimeout(() => {
          iceRestartTimer = null;
          if (peerConn && (peerConn.connectionState === "disconnected" || peerConn.iceConnectionState === "disconnected")) {
            triggerIceRestart("ice_disconnected");
          }
        }, 1800);
      }
    } else if (st === "failed" || iceSt === "failed") {
      clearReconnectTimers();
      isReconnecting = true;
      triggerIceRestart("ice_failed");
    }
  };
  pc.addEventListener("connectionstatechange", handleConnChange);
  pc.addEventListener("iceconnectionstatechange", handleConnChange);

  if (localStream) {
    for (const track of localStream.getTracks()) {
      pc.addTrack(track, localStream);
    }
  }

  peerConn = pc;
  return pc;
}

async function acquireMedia(wantVideo) {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    throw new Error("Microphone/camera is blocked in this browser. Open in Chrome or Safari over HTTPS.");
  }
  const audioOpt = { echoCancellation: true, noiseSuppression: true };
  try {
    localStream = await navigator.mediaDevices.getUserMedia({
      audio: audioOpt,
      video: wantVideo ? { facingMode } : false,
    });
  } catch (err) {
    if (wantVideo) {
      try {
        localStream = await navigator.mediaDevices.getUserMedia({
          audio: audioOpt,
          video: false,
        });
        setStatusNote("Camera unavailable — joined with audio only.");
      } catch (audioErr) {
        try {
          localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
          setStatusNote("Camera unavailable — joined with audio only.");
        } catch (_fallbackErr) {
          throw new Error(formatMediaError(audioErr));
        }
      }
    } else {
      try {
        localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
      } catch (audioErr) {
        throw new Error(formatMediaError(err || audioErr));
      }
    }
  }
  isCamOn = Boolean(wantVideo && localStream.getVideoTracks().length > 0);
  if (localVideoEl) localVideoEl.srcObject = localStream;
  updateMediaViews();
}

async function handleOfferSignal(sig) {
  if (!peerConn || !activeCall) return;
  const sdp = sig.payload?.sdp;
  const sigB64 = sig.payload?.fp_sig;
  if (!sdp) return;

  const check = await verifyRemoteSdpFingerprint(sdp, sig.from_account_id, sig.from_device_id, sigB64);
  if (!check.ok) {
    sigWarningMsg = "Warning: could not verify partner device signature for this call.";
    setStatusNote(sigWarningMsg);
  } else {
    sigWarningMsg = "";
  }
  remoteFp = check.fp;
  await updateSasIfReady();

  await peerConn.setRemoteDescription(new RTCSessionDescription(sdp));
  for (const cand of iceQueue) {
    await peerConn.addIceCandidate(new RTCIceCandidate(cand)).catch(() => null);
  }
  iceQueue = [];

  const answer = await peerConn.createAnswer();
  await peerConn.setLocalDescription(answer);
  localFp = extractSdpFingerprint(answer.sdp);
  const fpSig = localFp ? await signCallData(`${activeCall.call_id}|${localFp}`) : "";
  await updateSasIfReady();
  await sendSignal(activeCall.call_id, "answer", { sdp: peerConn.localDescription, fp_sig: fpSig });
  if (peerConn.connectionState === "connected") {
    isReconnecting = false;
    iceRestartAttempts = 0;
    if (remoteSubEl) remoteSubEl.textContent = isCamOn ? "Connected" : "Camera is off";
    setConnVisualState({ mode: isLowNetwork ? "weak" : "normal" });
  }
}

async function handleAnswerSignal(sig) {
  if (!peerConn || !activeCall) return;
  const sdp = sig.payload?.sdp;
  const sigB64 = sig.payload?.fp_sig;
  if (!sdp) return;

  const check = await verifyRemoteSdpFingerprint(sdp, sig.from_account_id, sig.from_device_id, sigB64);
  if (!check.ok) {
    sigWarningMsg = "Warning: could not verify partner device signature for this call.";
    setStatusNote(sigWarningMsg);
  } else {
    sigWarningMsg = "";
  }
  remoteFp = check.fp;
  await updateSasIfReady();

  await peerConn.setRemoteDescription(new RTCSessionDescription(sdp));
  for (const cand of iceQueue) {
    await peerConn.addIceCandidate(new RTCIceCandidate(cand)).catch(() => null);
  }
  iceQueue = [];
  if (peerConn.connectionState === "connected") {
    isReconnecting = false;
    iceRestartAttempts = 0;
    if (remoteSubEl) remoteSubEl.textContent = isCamOn ? "Connected" : "Camera is off";
    setConnVisualState({ mode: isLowNetwork ? "weak" : "normal" });
  }
}

async function startOutgoingCall(callKind) {
  if (!convState || !convState.partner || activeCall || isStartingCall) return;
  isStartingCall = true;
  try {
    setStatusNote("");
    await acquireMedia(callKind === "video");
    const r = await callApi("/v1/calls/invite", "POST", { call_kind: callKind });
    if (!r || !r.ok) {
      const err = await r?.json().catch(() => ({}));
      const msg = err?.error || "Could not start call.";
      stopMediaTracks();
      reportCallError(msg);
      return;
    }
    activeCall = await r.json();
    const label = await partnerLabel();
    if (overlayName) overlayName.textContent = label;
    if (miniName) miniName.textContent = label;
    if (remoteLabelEl) remoteLabelEl.textContent = label;
    if (remoteSubEl) remoteSubEl.textContent = "Calling…";
    await syncDiscreetFromPrefs();
    isMinimized = false;
    showOverlayOrMini();
    updateMediaViews();
    await createPeerConnection(activeCall.call_id);
  } catch (err) {
    const msg = err?.message || "Could not start call.";
    if (activeCall?.call_id) {
      await endCurrentCall("failed");
    } else {
      cleanupCallState();
    }
    reportCallError(msg);
  } finally {
    isStartingCall = false;
  }
}

async function acceptIncomingCall() {
  if (!activeCall || activeCall.outcome !== "ringing") return;
  try {
    incomingBanner?.classList.add("is-hidden");
    const wantVideo = activeCall.call_kind === "video";
    await acquireMedia(wantVideo);
    const r = await callApi(`/v1/calls/${activeCall.call_id}/accept`, "POST", {});
    if (!r || !r.ok) {
      const err = await r?.json().catch(() => ({}));
      cleanupCallState();
      reportCallError(err?.error || "Call invitation is no longer active.");
      return;
    }
    activeCall = await r.json();
    const label = await partnerLabel();
    if (overlayName) overlayName.textContent = label;
    if (miniName) miniName.textContent = label;
    if (remoteLabelEl) remoteLabelEl.textContent = label;
    if (remoteSubEl) remoteSubEl.textContent = "Answered · Connecting…";
    await syncDiscreetFromPrefs();
    isMinimized = false;
    showOverlayOrMini();
    startCallClock(activeCall.answered_at);
    await createPeerConnection(activeCall.call_id);
    setConnVisualState({ mode: "connecting", loading: true });
    await pollPendingSignals();
  } catch (err) {
    const msg = err?.message || "Could not answer call.";
    await endCurrentCall("failed");
    reportCallError(msg);
  }
}

async function endCurrentCall(reason = "ended", keepalive = false) {
  if (isEnding) return;
  const snapshot = activeCall ? { ...activeCall } : null;
  const cid = snapshot?.call_id;
  isEnding = true;
  let endedObj = null;
  if (cid) {
    const r = await callApi(`/v1/calls/${cid}/end`, "POST", { reason }, keepalive).catch(() => null);
    if (r && r.ok) {
      endedObj = await r.json().catch(() => null);
    }
  }
  cleanupCallState();
  if (endedObj) {
    emitCallLogRecord(endedObj);
  } else if (snapshot) {
    emitCallLogRecord({ ...snapshot, outcome: reason, ended_at: new Date().toISOString() });
  }
}

async function processSignal(sig) {
  if (sig.seq && sig.seq > signalCursor) signalCursor = sig.seq;
  if (!activeCall || sig.call_id !== activeCall.call_id) return;

  if (sig.kind === "ringing") {
    if (activeCall.outcome === "ringing" && activeCall.caller_account_id === convState?.self?.id) {
      if (remoteSubEl) remoteSubEl.textContent = "Ringing…";
    }
  } else if (sig.kind === "accept") {
    activeCall.outcome = "active";
    activeCall.callee_device_id = sig.callee_device_id;
    startCallClock();
    if (remoteSubEl) remoteSubEl.textContent = "Answered · Connecting…";
    setConnVisualState({ mode: "connecting", loading: true });
    if (!peerConn) await createPeerConnection(activeCall.call_id);
    const offer = await peerConn.createOffer();
    await peerConn.setLocalDescription(offer);
    localFp = extractSdpFingerprint(offer.sdp);
    const fpSig = localFp ? await signCallData(`${activeCall.call_id}|${localFp}`) : "";
    await sendSignal(activeCall.call_id, "offer", { sdp: peerConn.localDescription, fp_sig: fpSig });
  } else if (sig.kind === "media_state") {
    if (sig.payload?.want_ice_restart && activeCall.caller_account_id === convState?.self?.id) {
      await triggerIceRestart("peer_request");
    }
  } else if (sig.kind === "offer" || sig.kind === "renegotiate") {
    await handleOfferSignal(sig);
  } else if (sig.kind === "answer") {
    await handleAnswerSignal(sig);
  } else if (sig.kind === "ice") {
    const cand = sig.payload?.candidate;
    if (!cand) return;
    if (peerConn && peerConn.remoteDescription) {
      await peerConn.addIceCandidate(new RTCIceCandidate(cand)).catch(() => null);
    } else {
      iceQueue.push(cand);
    }
  } else if (sig.kind === "end") {
    cleanupCallState();
  }
}

async function pollPendingSignals() {
  if (!convState) return;
  try {
    const resp = await fetch(`/v1/calls/pending?after=${signalCursor}`);
    syncRotatedCsrf(resp);
    if (!resp.ok) {
      if (resp.status >= 500 && activeCall && activeCall.outcome === "active") {
        signalPollFailCount += 1;
        if (signalPollFailCount >= 2) {
          setConnVisualState({ mode: "reconnecting", noteText: "Reconnecting to server…", loading: true });
        }
      }
      return;
    }
    if (signalPollFailCount > 0) {
      signalPollFailCount = 0;
      if (activeCall && peerConn?.connectionState === "connected" && !isReconnecting) {
        setConnVisualState({ mode: isLowNetwork ? "weak" : "normal" });
      }
    }
    const data = await resp.json();
    if (typeof data.next_seq === "number" && data.next_seq > signalCursor) {
      signalCursor = data.next_seq;
    }

    const srvCall = data.call;
    if (!srvCall) {
      if (activeCall) cleanupCallState();
      return;
    }

    const isSelfCaller = srvCall.caller_account_id === convState.self.id;
    if (srvCall.outcome === "ringing") {
      if (!isSelfCaller && lastRingingPromptId !== srvCall.call_id) {
        activeCall = srvCall;
        lastRingingPromptId = srvCall.call_id;
        const label = await partnerLabel();
        if (incomingTitle) {
          incomingTitle.textContent =
            srvCall.call_kind === "video"
              ? `Incoming video call from ${label}`
              : `Incoming call from ${label}`;
        }
        incomingBanner?.classList.remove("is-hidden");
        sendSignal(srvCall.call_id, "ringing", { device_id: convState.self.device_id }).catch(() => null);
        const prefs = await safeLoadPrefs();
        const canVibrate = !navigator.userActivation || navigator.userActivation.hasBeenActive || navigator.userActivation.isActive;
        if (prefs.notifSound && typeof navigator.vibrate === "function" && canVibrate) {
          try {
            navigator.vibrate([120, 80, 120]);
          } catch (_vErr) {
            // Ignore blocked vibrate before user gesture.
          }
        }
      }
    } else if (srvCall.outcome === "active") {
      if (!activeCall || activeCall.call_id !== srvCall.call_id) {
        // Answered elsewhere on another device; hide incoming banner.
        incomingBanner?.classList.add("is-hidden");
      }
    } else {
      // Ended / declined / missed
      if (srvCall.outcome === "missed" && isSelfCaller) {
        emitCallLogRecord(srvCall);
      }
      if (activeCall && activeCall.call_id === srvCall.call_id) {
        cleanupCallState();
        return;
      }
      incomingBanner?.classList.add("is-hidden");
    }

    for (const sig of data.signals || []) {
      await processSignal(sig);
    }
  } catch (_e) {
    if (activeCall && activeCall.outcome === "active") {
      signalPollFailCount += 1;
      if (signalPollFailCount >= 2) {
        setConnVisualState({
          mode: "reconnecting",
          noteText: navigator.onLine ? "Weak signal — reconnecting…" : "Offline — waiting to reconnect…",
          loading: true,
        });
      }
    }
  }
}

async function toggleMute() {
  if (!localStream) return;
  isMuted = !isMuted;
  for (const track of localStream.getAudioTracks()) {
    track.enabled = !isMuted;
  }
  updateMediaViews();
}

async function toggleCamera() {
  if (!peerConn || !activeCall) return;
  try {
    if (!isCamOn) {
      const vidStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode } });
      const newTrack = vidStream.getVideoTracks()[0];
      if (!newTrack) return;
      if (!localStream) localStream = new MediaStream();
      for (const old of localStream.getVideoTracks()) {
        localStream.removeTrack(old);
        old.stop();
      }
      localStream.addTrack(newTrack);
      const sender = peerConn.getSenders().find((s) => s.track && s.track.kind === "video");
      if (sender) {
        await sender.replaceTrack(newTrack);
      } else {
        peerConn.addTrack(newTrack, localStream);
        const offer = await peerConn.createOffer();
        await peerConn.setLocalDescription(offer);
        const fp = extractSdpFingerprint(offer.sdp);
        const fpSig = fp ? await signCallData(`${activeCall.call_id}|${fp}`) : "";
        await sendSignal(activeCall.call_id, "renegotiate", { sdp: peerConn.localDescription, fp_sig: fpSig });
      }
      if (localVideoEl) localVideoEl.srcObject = localStream;
      isCamOn = true;
    } else {
      for (const track of localStream?.getVideoTracks() || []) {
        track.enabled = false;
        track.stop();
        localStream.removeTrack(track);
      }
      const sender = peerConn.getSenders().find((s) => s.track && s.track.kind === "video");
      if (sender) await sender.replaceTrack(null).catch(() => null);
      isCamOn = false;
    }
    updateMediaViews();
  } catch (_e) {
    setStatusNote("Camera access was blocked.");
  }
}

async function flipCamera() {
  if (!isCamOn || isScreenSharing) return;
  facingMode = facingMode === "user" ? "environment" : "user";
  isCamOn = false;
  await toggleCamera();
}

async function stopScreenShare() {
  if (!isScreenSharing) return;
  if (screenStream) {
    for (const tr of screenStream.getTracks()) tr.stop();
    screenStream = null;
  }
  isScreenSharing = false;
  if (peerConn) {
    const sender = peerConn.getSenders().find((s) => s.track && s.track.kind === "video");
    const camTrack = localStream?.getVideoTracks()?.[0] || null;
    if (sender) await sender.replaceTrack(camTrack).catch(() => null);
  }
  if (localVideoEl) localVideoEl.srcObject = localStream;
  updateMediaViews();
}

async function toggleScreenShare() {
  if (!peerConn || !activeCall) return;
  if (isScreenSharing) {
    await stopScreenShare();
    return;
  }
  if (!navigator.mediaDevices || typeof navigator.mediaDevices.getDisplayMedia !== "function") {
    setStatusNote("Screen sharing is not supported in this browser.");
    return;
  }
  try {
    screenStream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
    const scrTrack = screenStream.getVideoTracks()[0];
    if (!scrTrack) return;
    scrTrack.addEventListener("ended", () => {
      stopScreenShare().catch(() => null);
    });
    const sender = peerConn.getSenders().find((s) => s.track && s.track.kind === "video");
    if (sender) {
      await sender.replaceTrack(scrTrack);
    } else {
      peerConn.addTrack(scrTrack, screenStream);
      const offer = await peerConn.createOffer();
      await peerConn.setLocalDescription(offer);
      const fp = extractSdpFingerprint(offer.sdp);
      const fpSig = fp ? await signCallData(`${activeCall.call_id}|${fp}`) : "";
      await sendSignal(activeCall.call_id, "renegotiate", { sdp: peerConn.localDescription, fp_sig: fpSig });
    }
    if (localVideoEl) localVideoEl.srcObject = screenStream;
    isScreenSharing = true;
    updateMediaViews();
  } catch (_e) {
    setStatusNote("Screen sharing cancelled or unavailable.");
  }
}

function initCallControls() {
  const canScreen = Boolean(navigator.mediaDevices && typeof navigator.mediaDevices.getDisplayMedia === "function");
  if (screenWrap && !canScreen) screenWrap.classList.add("is-hidden");

  audioCallBtn?.addEventListener("click", () => startOutgoingCall("audio"));
  videoCallBtn?.addEventListener("click", () => startOutgoingCall("video"));
  historyBtn?.addEventListener("click", () => openCallHistoryModal());
  historyCloseBtn?.addEventListener("click", () => closeCallHistoryModal());
  historyModal?.addEventListener("click", (e) => {
    if (e.target && e.target.dataset?.closeCallHistory === "1") closeCallHistoryModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && historyModal && !historyModal.classList.contains("is-hidden")) {
      closeCallHistoryModal();
    }
  });
  acceptBtn?.addEventListener("click", () => acceptIncomingCall());
  declineBtn?.addEventListener("click", () => endCurrentCall("declined"));
  endBtn?.addEventListener("click", () => endCurrentCall("ended"));
  miniEndBtn?.addEventListener("click", () => endCurrentCall("ended"));

  micBtn?.addEventListener("click", () => toggleMute());
  miniMicBtn?.addEventListener("click", () => toggleMute());
  camBtn?.addEventListener("click", () => toggleCamera());
  screenBtn?.addEventListener("click", () => toggleScreenShare());
  flipBtn?.addEventListener("click", () => flipCamera());

  minimizeBtn?.addEventListener("click", () => {
    isMinimized = true;
    showOverlayOrMini();
  });
  expandBtn?.addEventListener("click", () => {
    isMinimized = false;
    showOverlayOrMini();
  });
  discreetBtn?.addEventListener("click", () => {
    isDiscreetCall = !isDiscreetCall;
    updateDiscreetView();
  });

  window.addEventListener("duet:conv-ready", (ev) => {
    convState = ev.detail || null;
    if (convState?.partner) {
      if (audioCallBtn) audioCallBtn.disabled = false;
      if (videoCallBtn) videoCallBtn.disabled = false;
    }
    pollPendingSignals();
  });

  window.addEventListener("duet:call-wakeup", () => {
    pollPendingSignals();
  });

  window.addEventListener("offline", () => {
    if (activeCall && activeCall.outcome === "active") {
      isReconnecting = true;
      if (remoteSubEl) remoteSubEl.textContent = "Reconnecting…";
      setConnVisualState({
        mode: "reconnecting",
        noteText: "Offline — waiting to reconnect call…",
        loading: true,
      });
    }
  });

  window.addEventListener("online", () => {
    if (!convState) return;
    pollPendingSignals();
    if (activeCall && activeCall.outcome === "active") {
      triggerIceRestart("network_online");
    }
  });

  window.addEventListener("pagehide", () => {
    if (activeCall) endCurrentCall("ended", true);
  });

  setInterval(() => {
    if (!convState) return;
    if (activeCall || !incomingBanner?.classList.contains("is-hidden")) {
      pollPendingSignals();
    }
  }, 1200);

  setInterval(() => {
    if (convState && !activeCall) pollPendingSignals();
  }, 5000);
}

initCallControls();
