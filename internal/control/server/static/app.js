(function () {
  "use strict";

  // 47 printable physical ANSI keycodes across 2 Shift layers + unshifted Space
  // form a 95-slot 1-to-1 bijection with printable ASCII 0x20..0x7E.
  const ANSI_CODES = [
    "KeyA", "KeyB", "KeyC", "KeyD", "KeyE", "KeyF", "KeyG", "KeyH", "KeyI", "KeyJ",
    "KeyK", "KeyL", "KeyM", "KeyN", "KeyO", "KeyP", "KeyQ", "KeyR", "KeyS", "KeyT",
    "KeyU", "KeyV", "KeyW", "KeyX", "KeyY", "KeyZ",
    "Digit0", "Digit1", "Digit2", "Digit3", "Digit4", "Digit5", "Digit6", "Digit7", "Digit8", "Digit9",
    "Minus", "Equal", "BracketLeft", "BracketRight", "Backslash",
    "Semicolon", "Quote", "Comma", "Period", "Slash", "Backquote"
  ];

  const MAX_SECRET_BYTES = 256;
  const SLOT_COUNT = 95;
  const IDLE_TIMEOUT_MS = 120000;

  const permTable = new Uint8Array(SLOT_COUNT);
  const maskedBuf = new Uint8Array(MAX_SECRET_BYTES);
  let maskedLen = 0;
  let activeInput = null;
  let shiftActive = false;
  let autoShuffle = false;
  let idleTimer = null;

  const panel = document.getElementById("vkb-panel");
  const grid = document.getElementById("vkb-grid");
  const btnShuffle = document.getElementById("vkb-shuffle");
  const chkAuto = document.getElementById("vkb-auto-shuffle");
  const btnShift = document.getElementById("vkb-shift");
  const btnBackspace = document.getElementById("vkb-backspace");
  const btnClear = document.getElementById("vkb-clear");
  const btnDone = document.getElementById("vkb-done");

  function secureRandIndex(bound) {
    const max = Math.floor(0x100000000 / bound) * bound;
    const arr = new Uint32Array(1);
    do {
      crypto.getRandomValues(arr);
    } while (arr[0] >= max);
    return arr[0] % bound;
  }

  function shufflePerm() {
    for (let i = 0; i < SLOT_COUNT; i++) {
      permTable[i] = 0x20 + i;
    }
    for (let i = SLOT_COUNT - 1; i > 0; i--) {
      const j = secureRandIndex(i + 1);
      const tmp = permTable[i];
      permTable[i] = permTable[j];
      permTable[j] = tmp;
    }
  }

  function slotForEvent(code, shifted) {
    if (code === "Space") {
      return shifted ? -1 : 94;
    }
    const idx = ANSI_CODES.indexOf(code);
    if (idx < 0) {
      return -1;
    }
    return shifted ? idx + 47 : idx;
  }

  function legendForSlot(slot) {
    if (slot === 94) {
      return "Space";
    }
    const shifted = slot >= 47;
    const code = ANSI_CODES[shifted ? slot - 47 : slot];
    const short = code.replace("Key", "").replace("Digit", "");
    return shifted ? "S+" + short : short;
  }

  function wipeBuffers() {
    maskedBuf.fill(0);
    permTable.fill(0);
    maskedLen = 0;
    if (activeInput) {
      activeInput.value = "";
    }
  }

  function renderBullets() {
    if (!activeInput) {
      return;
    }
    activeInput.value = maskedLen > 0 ? "\u2022".repeat(maskedLen) : "";
  }

  function resetIdleTimer() {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
    }
    if (activeInput) {
      idleTimer = setTimeout(closeKeyboard, IDLE_TIMEOUT_MS);
    }
  }

  function renderGrid() {
    grid.textContent = "";
    const start = shiftActive ? 47 : 0;
    const end = shiftActive ? 94 : 47;
    for (let slot = start; slot < end; slot++) {
      appendKeyButton(slot);
    }
    if (!shiftActive) {
      appendKeyButton(94);
    }
  }

  function appendKeyButton(slot) {
    const ch = permTable[slot];
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "vkb-key";
    const glyph = document.createElement("span");
    glyph.textContent = ch === 0x20 ? "SPC" : String.fromCharCode(ch);
    const legend = document.createElement("span");
    legend.className = "legend";
    legend.textContent = legendForSlot(slot);
    btn.appendChild(glyph);
    btn.appendChild(legend);
    btn.addEventListener("click", function () {
      pushByte(permTable[slot]);
    });
    grid.appendChild(btn);
  }

  function pushByte(b) {
    if (!activeInput || maskedLen >= MAX_SECRET_BYTES) {
      return;
    }
    maskedBuf[maskedLen++] = b;
    renderBullets();
    resetIdleTimer();
    if (autoShuffle) {
      shufflePerm();
      renderGrid();
    }
  }

  function openKeyboard(input, toggleBtn) {
    if (activeInput && activeInput !== input) {
      closeKeyboard();
    }
    activeInput = input;
    activeInput.value = "";
    activeInput.setAttribute("readonly", "readonly");
    activeInput.setAttribute("inputmode", "none");
    toggleBtn.setAttribute("aria-pressed", "true");
    shiftActive = false;
    btnShift.setAttribute("aria-pressed", "false");
    maskedBuf.fill(0);
    maskedLen = 0;
    shufflePerm();
    renderGrid();
    panel.hidden = false;
    resetIdleTimer();
  }

  function closeKeyboard() {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    if (activeInput) {
      const btn = document.querySelector('[data-vkb-for="' + activeInput.id + '"]');
      if (btn) {
        btn.setAttribute("aria-pressed", "false");
      }
      activeInput.removeAttribute("readonly");
      activeInput.removeAttribute("inputmode");
    }
    wipeBuffers();
    activeInput = null;
    panel.hidden = true;
  }

  document.querySelectorAll(".vkb-toggle").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const id = btn.getAttribute("data-vkb-for");
      const input = document.getElementById(id);
      if (!input) {
        return;
      }
      if (activeInput === input) {
        closeKeyboard();
      } else {
        openKeyboard(input, btn);
      }
    });
  });

  btnShuffle.addEventListener("click", function () {
    if (!activeInput) {
      return;
    }
    shufflePerm();
    renderGrid();
    resetIdleTimer();
  });

  chkAuto.addEventListener("change", function () {
    autoShuffle = !!chkAuto.checked;
  });

  btnShift.addEventListener("click", function () {
    shiftActive = !shiftActive;
    btnShift.setAttribute("aria-pressed", shiftActive ? "true" : "false");
    renderGrid();
  });

  btnBackspace.addEventListener("click", function () {
    if (!activeInput || maskedLen === 0) {
      return;
    }
    maskedBuf[--maskedLen] = 0;
    renderBullets();
    resetIdleTimer();
  });

  btnClear.addEventListener("click", function () {
    if (!activeInput) {
      return;
    }
    maskedBuf.fill(0);
    maskedLen = 0;
    renderBullets();
    resetIdleTimer();
  });

  btnDone.addEventListener("click", function () {
    if (activeInput) {
      panel.hidden = true;
    }
  });

  // Capture-phase physical key translator.
  window.addEventListener("keydown", function (ev) {
    if (!activeInput || panel.hidden) {
      return;
    }
    if (ev.isComposing) {
      ev.preventDefault();
      ev.stopPropagation();
      return;
    }
    if (ev.ctrlKey || ev.metaKey || ev.altKey) {
      return;
    }
    if (ev.code === "ShiftLeft" || ev.code === "ShiftRight") {
      shiftActive = true;
      btnShift.setAttribute("aria-pressed", "true");
      renderGrid();
      return;
    }
    if (ev.code === "Backspace") {
      ev.preventDefault();
      ev.stopPropagation();
      if (maskedLen > 0) {
        maskedBuf[--maskedLen] = 0;
        renderBullets();
      }
      resetIdleTimer();
      return;
    }
    const slot = slotForEvent(ev.code, ev.shiftKey);
    if (ev.code === "Space" && ev.shiftKey) {
      ev.preventDefault();
      ev.stopPropagation();
      return;
    }
    if (slot >= 0) {
      ev.preventDefault();
      ev.stopPropagation();
      pushByte(permTable[slot]);
    }
  }, true);

  window.addEventListener("keyup", function (ev) {
    if (!activeInput || panel.hidden) {
      return;
    }
    if (ev.code === "ShiftLeft" || ev.code === "ShiftRight") {
      shiftActive = false;
      btnShift.setAttribute("aria-pressed", "false");
      renderGrid();
    }
  }, true);

  window.addEventListener("pagehide", wipeBuffers);
  window.addEventListener("unload", wipeBuffers);

  const authForm = document.getElementById("auth-form");
  const authMsg = document.getElementById("auth-msg");
  authForm.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    const csrf = document.cookie.split("; ").find(function (c) { return c.startsWith("ivmesh_csrf="); });
    const headers = { "Content-Type": "application/octet-stream" };
    if (csrf) {
      headers["X-CSRF-Token"] = csrf.split("=")[1];
    }
    let bodyBytes;
    if (activeInput && activeInput.id === "admin-secret") {
      bodyBytes = maskedBuf.slice(0, maskedLen);
    } else {
      const enc = new TextEncoder();
      const input = document.getElementById("admin-secret");
      bodyBytes = enc.encode(input.value);
      input.value = "";
    }
    try {
      const resp = await fetch("/api/v1/login", { method: "POST", headers: headers, body: bodyBytes });
      bodyBytes.fill(0);
      authMsg.textContent = resp.ok ? "Authenticated." : "Authentication failed.";
    } catch (_) {
      bodyBytes.fill(0);
      authMsg.textContent = "Request failed.";
    } finally {
      closeKeyboard();
    }
  });
})();
