// Ephemeral office scratchpad for S09 (/panic).
// Resets cleanly on every page refresh (never persists edits to DB, storage, or file downloads).

const DEFAULT_TASKS = [
  { text: "Review service latency metrics and weekly SLO summary", done: false },
  { text: "Verify staging environment deployment checklist", done: true },
  { text: "Confirm weekend maintenance window with infra team", done: false },
  { text: "Update API deprecation notes in internal handbook", done: false },
];

const DEFAULT_NOTES = [
  "Weekly Sync - Notes",
  "- Build pipeline timings look steady after yesterday's index cleanup.",
  "- Waiting on confirmation for Tuesday release cut-off; keep rollback steps ready.",
  "- Follow up on staging log retention settings before end of week.",
].join("\n");

const titleInput = document.getElementById("panic-title");
const crumbDoc = document.getElementById("panic-crumb-doc");
const wordCountEl = document.getElementById("panic-word-count");
const statusEl = document.getElementById("panic-save-status");
const saveBtn = document.getElementById("panic-save-btn");
const addTaskBtn = document.getElementById("panic-add-task-btn");
const timestampBtn = document.getElementById("panic-timestamp-btn");
const clearDoneBtn = document.getElementById("panic-clear-done-btn");
const checklistEl = document.getElementById("panic-checklist");
const editorEl = document.getElementById("panic-editor");

let saveTimer = null;

function nowTimeLabel() {
  try {
    return new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch (_e) {
    return "";
  }
}

function updateWordCount() {
  if (!wordCountEl) return;
  const parts = [titleInput?.value || "", editorEl?.value || ""];
  if (checklistEl) {
    for (const inp of checklistEl.querySelectorAll(".paniclist__input")) {
      parts.push(inp.value || "");
    }
  }
  const words = parts
    .join(" ")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  wordCountEl.textContent = `${words.length} ${words.length === 1 ? "word" : "words"}`;
}

function markDirty() {
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
  if (statusEl) {
    statusEl.textContent = "Unsaved";
    statusEl.classList.remove("is-saved");
  }
  enforceServerLockOnPanic();
  window.addEventListener("pageshow", () => {
    enforceServerLockOnPanic();
  });

  updateWordCount();
}

function triggerEphemeralSave() {
  if (!statusEl || !saveBtn) return;
  if (saveTimer) clearTimeout(saveTimer);
  saveBtn.disabled = true;
  statusEl.textContent = "Saving...";
  statusEl.classList.remove("is-saved");
  saveTimer = setTimeout(() => {
    saveTimer = null;
    const t = nowTimeLabel();
    statusEl.textContent = t ? `Saved · ${t}` : "Saved";
    statusEl.classList.add("is-saved");
    saveBtn.disabled = false;
  }, 160);
}

function createTaskRow(task, focusNew = false) {
  if (!checklistEl) return;
  const li = document.createElement("li");
  li.className = "paniclist__row";
  if (task.done) li.classList.add("is-done");

  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.className = "paniclist__cb";
  cb.checked = Boolean(task.done);
  cb.setAttribute("aria-label", "Toggle action item");
  cb.addEventListener("change", () => {
    li.classList.toggle("is-done", cb.checked);
    markDirty();
  });

  const inp = document.createElement("textarea");
  inp.rows = 1;
  inp.className = "paniclist__input";
  inp.value = task.text || "";
  inp.placeholder = "Action item...";
  inp.setAttribute("aria-label", "Action item text");
  const syncHeight = () => {
    inp.style.height = "auto";
    inp.style.height = `${inp.scrollHeight}px`;
  };
  inp.addEventListener("input", () => {
    syncHeight();
    markDirty();
  });

  li.appendChild(cb);
  li.appendChild(inp);
  checklistEl.appendChild(li);
  syncHeight();
  if (focusNew) inp.focus();
}

async function enforceServerLockOnPanic() {
  try {
    const r = await fetch("/v1/auth/session", { cache: "no-store" });
    if (!r.ok) return;
    const body = await r.json().catch(() => null);
    if (!body || !body.csrf_token || body.locked) return;
    await fetch("/v1/auth/lock", {
      method: "POST",
      keepalive: true,
      headers: { "X-CSRF-Token": body.csrf_token },
    });
  } catch (_e) {
    // Silent on unauthenticated or offline /panic loads.
  }
}

function openLockScreen() {
  window.location.replace("/lock");
}

function initPanicScratchpad() {
  if (checklistEl) {
    for (const item of DEFAULT_TASKS) {
      createTaskRow(item, false);
    }
  }
  if (editorEl) {
    editorEl.value = DEFAULT_NOTES;
    editorEl.addEventListener("input", markDirty);
  }
  if (titleInput) {
    titleInput.addEventListener("input", () => {
      const clean = titleInput.value.trim() || "Untitled note";
      if (crumbDoc) crumbDoc.textContent = clean;
      markDirty();
    });
  }

  saveBtn?.addEventListener("click", triggerEphemeralSave);

  addTaskBtn?.addEventListener("click", () => {
    createTaskRow({ text: "", done: false }, true);
    markDirty();
  });

  timestampBtn?.addEventListener("click", () => {
    if (!editorEl) return;
    const stamp = `[${nowTimeLabel()}] `;
    const start = editorEl.selectionStart ?? editorEl.value.length;
    const end = editorEl.selectionEnd ?? editorEl.value.length;
    const before = editorEl.value.slice(0, start);
    const after = editorEl.value.slice(end);
    const prefix = before && !before.endsWith("\n") ? "\n" : "";
    editorEl.value = `${before}${prefix}${stamp}${after}`;
    const nextPos = (before + prefix + stamp).length;
    editorEl.focus();
    editorEl.setSelectionRange(nextPos, nextPos);
    markDirty();
  });

  clearDoneBtn?.addEventListener("click", () => {
    if (!checklistEl) return;
    let removed = false;
    for (const row of [...checklistEl.querySelectorAll(".paniclist__row")]) {
      const cb = row.querySelector(".paniclist__cb");
      if (cb && cb.checked) {
        row.remove();
        removed = true;
      }
    }
    if (removed) markDirty();
  });

  // Laptop resume: Ctrl+Shift+L (or Cmd+Shift+L). Also intercept Ctrl/Cmd+S so browser never downloads HTML.
  document.addEventListener("keydown", (ev) => {
    const k = String(ev.key || "").toLowerCase();
    if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && k === "l") {
      ev.preventDefault();
      openLockScreen();
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && k === "s") {
      ev.preventDefault();
      triggerEphemeralSave();
    }
  });

  // Phone & mouse resume: double-tap / double-click the Saved badge -> /lock.
  if (statusEl) {
    statusEl.addEventListener("dblclick", (ev) => {
      ev.preventDefault();
      openLockScreen();
    });
    let lastStatusTap = 0;
    statusEl.addEventListener("pointerup", (ev) => {
      if (ev.pointerType && ev.pointerType !== "touch") return;
      const now = Date.now();
      if (lastStatusTap && now - lastStatusTap <= 450) {
        lastStatusTap = 0;
        openLockScreen();
        return;
      }
      lastStatusTap = now;
    });
  }

  enforceServerLockOnPanic();
  window.addEventListener("pageshow", () => {
    enforceServerLockOnPanic();
  });

  updateWordCount();
}

initPanicScratchpad();
