(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.IVMeshVKB = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var ASCII_MIN = 0x20;
  var ASCII_MAX = 0x7e;
  var SLOT_COUNT = 95;
  var DUAL_LAYER_KEYS = 47;
  var SPACE_SLOT = 94;

  var ANSI_KEY_CODES = [
    'Backquote',
    'Digit1', 'Digit2', 'Digit3', 'Digit4', 'Digit5',
    'Digit6', 'Digit7', 'Digit8', 'Digit9', 'Digit0',
    'Minus', 'Equal',
    'KeyQ', 'KeyW', 'KeyE', 'KeyR', 'KeyT',
    'KeyY', 'KeyU', 'KeyI', 'KeyO', 'KeyP',
    'BracketLeft', 'BracketRight', 'Backslash',
    'KeyA', 'KeyS', 'KeyD', 'KeyF', 'KeyG',
    'KeyH', 'KeyJ', 'KeyK', 'KeyL',
    'Semicolon', 'Quote',
    'KeyZ', 'KeyX', 'KeyC', 'KeyV', 'KeyB',
    'KeyN', 'KeyM', 'Comma', 'Period', 'Slash'
  ];

  var PHYSICAL_LEGENDS_UNSHIFTED = [
    '`', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=',
    'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', '[', ']', '\\',
    'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'',
    'z', 'x', 'c', 'v', 'b', 'n', 'm', ',', '.', '/'
  ];

  var PHYSICAL_LEGENDS_SHIFTED = [
    '~', '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_', '+',
    'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '|',
    'A', 'S', 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '"',
    'Z', 'X', 'C', 'V', 'B', 'N', 'M', '<', '>', '?'
  ];

  var CODE_TO_BASE = Object.create(null);
  for (var i = 0; i < ANSI_KEY_CODES.length; i++) {
    CODE_TO_BASE[ANSI_KEY_CODES[i]] = i;
  }

  function defaultRandomBytes(buf) {
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      return crypto.getRandomValues(buf);
    }
    if (typeof require === 'function') {
      var nodeCrypto = require('crypto');
      return nodeCrypto.randomFillSync(buf);
    }
    throw new Error('CSPRNG unavailable');
  }

  function uniformIndex(bound, randFn) {
    if (bound <= 1) return 0;
    var limit = 256 - (256 % bound);
    var sample = new Uint8Array(1);
    while (true) {
      randFn(sample);
      var v = sample[0];
      if (v < limit) {
        sample.fill(0);
        return v % bound;
      }
    }
  }

  function slotIndexForPhysical(code, shift) {
    if (code === 'Space') {
      return shift ? -1 : SPACE_SLOT;
    }
    var base = CODE_TO_BASE[code];
    if (base === undefined) {
      return -1;
    }
    return shift ? (DUAL_LAYER_KEYS + base) : base;
  }

  function physicalLegendForSlot(slotIdx) {
    if (slotIdx === SPACE_SLOT) {
      return 'Space';
    }
    if (slotIdx >= 0 && slotIdx < DUAL_LAYER_KEYS) {
      return PHYSICAL_LEGENDS_UNSHIFTED[slotIdx];
    }
    if (slotIdx >= DUAL_LAYER_KEYS && slotIdx < SPACE_SLOT) {
      return 'S+' + PHYSICAL_LEGENDS_SHIFTED[slotIdx - DUAL_LAYER_KEYS];
    }
    return '';
  }

  function displayGlyphForByte(b) {
    if (b === 0x20) return 'SP';
    return String.fromCharCode(b);
  }

  /**
   * SecureVirtualKeyboardEngine manages the mutable Uint8Array permutation table
   * and mutable Uint8Array secret buffer without constructing plaintext JS strings.
   */
  function SecureVirtualKeyboardEngine(options) {
    options = options || {};
    this.maxLen = options.maxLen || 256;
    this.randFn = options.randFn || defaultRandomBytes;
    this.permTable = new Uint8Array(SLOT_COUNT);
    this.secretBuf = new Uint8Array(this.maxLen);
    this.secretLen = 0;
    this.shiftLayer = false;
    this.autoRearrange = Boolean(options.autoRearrange);
    this.active = false;
    this.shuffle();
  }

  SecureVirtualKeyboardEngine.prototype.shuffle = function () {
    for (var i = 0; i < SLOT_COUNT; i++) {
      this.permTable[i] = ASCII_MIN + i;
    }
    for (var j = SLOT_COUNT - 1; j > 0; j--) {
      var k = uniformIndex(j + 1, this.randFn);
      var tmp = this.permTable[j];
      this.permTable[j] = this.permTable[k];
      this.permTable[k] = tmp;
    }
  };

  SecureVirtualKeyboardEngine.prototype.appendSlot = function (slotIdx) {
    if (slotIdx < 0 || slotIdx >= SLOT_COUNT) return false;
    if (this.secretLen >= this.maxLen) return false;
    var ascii = this.permTable[slotIdx];
    if (ascii < ASCII_MIN || ascii > ASCII_MAX) return false;
    this.secretBuf[this.secretLen] = ascii;
    this.secretLen++;
    if (this.autoRearrange) {
      this.shuffle();
    }
    return true;
  };

  SecureVirtualKeyboardEngine.prototype.backspace = function () {
    if (this.secretLen <= 0) return false;
    this.secretLen--;
    this.secretBuf[this.secretLen] = 0;
    return true;
  };

  SecureVirtualKeyboardEngine.prototype.clearSecret = function () {
    this.secretBuf.fill(0);
    this.secretLen = 0;
  };

  SecureVirtualKeyboardEngine.prototype.wipeAll = function () {
    this.secretBuf.fill(0);
    this.secretLen = 0;
    this.permTable.fill(0);
    this.shiftLayer = false;
    this.active = false;
  };

  /**
   * Returns a fresh Uint8Array copy of the entered secret bytes so the caller can
   * transmit it directly as application/octet-stream and immediately .fill(0) it.
   */
  SecureVirtualKeyboardEngine.prototype.copySecretBytes = function () {
    var out = new Uint8Array(this.secretLen);
    out.set(this.secretBuf.subarray(0, this.secretLen));
    return out;
  };

  /**
   * Handles a capture-phase KeyboardEvent.
   * Returns an object describing the action taken:
   *   { handled: bool, action: 'passthrough'|'ime-rejected'|'shift'|'noop'|'char'|'backspace'|'done'|'cancel'|'unmapped' }
   */
  SecureVirtualKeyboardEngine.prototype.handleKeyDown = function (event) {
    if (!this.active) {
      return { handled: false, action: 'passthrough' };
    }
    // Reject/cancel IME composition.
    if (event.isComposing || event.keyCode === 229) {
      if (event.preventDefault) event.preventDefault();
      if (event.stopPropagation) event.stopPropagation();
      return { handled: true, action: 'ime-rejected' };
    }
    // Pass through OS/browser modifier shortcuts (Ctrl/Cmd/Alt).
    if (event.ctrlKey || event.metaKey || event.altKey) {
      return { handled: false, action: 'passthrough' };
    }
    // Bare ShiftLeft / ShiftRight toggles layer only; never triggers auto-rearrange.
    if (event.code === 'ShiftLeft' || event.code === 'ShiftRight') {
      this.shiftLayer = true;
      return { handled: true, action: 'shift' };
    }
    if (event.code === 'Backspace') {
      if (event.preventDefault) event.preventDefault();
      if (event.stopPropagation) event.stopPropagation();
      this.backspace();
      return { handled: true, action: 'backspace' };
    }
    if (event.code === 'Enter') {
      if (event.preventDefault) event.preventDefault();
      if (event.stopPropagation) event.stopPropagation();
      return { handled: true, action: 'done' };
    }
    if (event.code === 'Escape') {
      if (event.preventDefault) event.preventDefault();
      if (event.stopPropagation) event.stopPropagation();
      this.wipeAll();
      return { handled: true, action: 'cancel' };
    }

    var effectiveShift = Boolean(event.shiftKey || this.shiftLayer);
    // Suppress unmapped Shift+Space as a strict no-op.
    if (event.code === 'Space' && effectiveShift) {
      if (event.preventDefault) event.preventDefault();
      if (event.stopPropagation) event.stopPropagation();
      return { handled: true, action: 'noop' };
    }

    var slotIdx = slotIndexForPhysical(event.code, effectiveShift);
    if (slotIdx < 0) {
      return { handled: false, action: 'unmapped' };
    }
    if (event.preventDefault) event.preventDefault();
    if (event.stopPropagation) event.stopPropagation();
    this.appendSlot(slotIdx);
    return { handled: true, action: 'char', slotIdx: slotIdx };
  };

  SecureVirtualKeyboardEngine.prototype.handleKeyUp = function (event) {
    if (!this.active) return;
    if (event.code === 'ShiftLeft' || event.code === 'ShiftRight') {
      this.shiftLayer = false;
    }
  };

  /**
   * Attaches the inline toggle button + optional virtual keyboard panel to a
   * password/secret input wrapper in the browser DOM.
   */
  function attachToInput(inputEl, options) {
    options = options || {};
    var idleTimeoutMs = options.idleTimeoutMs || 120000;
    var engine = new SecureVirtualKeyboardEngine({ maxLen: options.maxLen || 256 });
    var idleTimer = null;

    inputEl.setAttribute('autocomplete', 'off');
    inputEl.setAttribute('autocorrect', 'off');
    inputEl.setAttribute('autocapitalize', 'off');
    inputEl.setAttribute('spellcheck', 'false');

    var wrapper = inputEl.parentElement;
    var toggleBtn = wrapper.querySelector('.vkb-inline-toggle');
    var bulletMirror = wrapper.querySelector('.vkb-bullet-mirror');
    var panel = document.createElement('div');
    panel.className = 'vkb-panel hidden';
    panel.setAttribute('role', 'region');
    panel.setAttribute('aria-label', 'Secure Virtual Keyboard');
    wrapper.insertAdjacentElement('afterend', panel);

    function resetIdleTimer() {
      if (idleTimer) clearTimeout(idleTimer);
      if (!engine.active) return;
      idleTimer = setTimeout(function () {
        deactivateAndWipe();
      }, idleTimeoutMs);
    }

    function syncBullets() {
      if (bulletMirror) {
        bulletMirror.textContent = '\u2022'.repeat(engine.secretLen);
      }
      // Never write plaintext to <input>.value when VKB is active.
      if (engine.active) {
        inputEl.value = '';
        inputEl.placeholder = engine.secretLen > 0 ? ('\u2022'.repeat(engine.secretLen)) : 'Virtual keyboard active';
      }
    }

    function renderPanel() {
      panel.textContent = '';
      var toolbar = document.createElement('div');
      toolbar.className = 'vkb-toolbar';

      var shiftBtn = document.createElement('button');
      shiftBtn.type = 'button';
      shiftBtn.className = 'vkb-ctrl' + (engine.shiftLayer ? ' active' : '');
      shiftBtn.textContent = engine.shiftLayer ? 'Shift (ON)' : 'Shift';
      shiftBtn.addEventListener('click', function () {
        engine.shiftLayer = !engine.shiftLayer;
        resetIdleTimer();
        renderPanel();
      });

      var shuffleBtn = document.createElement('button');
      shuffleBtn.type = 'button';
      shuffleBtn.className = 'vkb-ctrl vkb-rearrange-btn';
      shuffleBtn.title = 'Rearrange layout';
      shuffleBtn.textContent = 'Rearrange';
      shuffleBtn.addEventListener('click', function () {
        engine.shuffle();
        resetIdleTimer();
        renderPanel();
      });

      var autoLabel = document.createElement('label');
      autoLabel.className = 'vkb-auto-toggle';
      var autoCheck = document.createElement('input');
      autoCheck.type = 'checkbox';
      autoCheck.checked = engine.autoRearrange;
      autoCheck.addEventListener('change', function () {
        engine.autoRearrange = autoCheck.checked;
        resetIdleTimer();
      });
      autoLabel.appendChild(autoCheck);
      autoLabel.appendChild(document.createTextNode(' Auto-rearrange'));

      var bkspBtn = document.createElement('button');
      bkspBtn.type = 'button';
      bkspBtn.className = 'vkb-ctrl';
      bkspBtn.textContent = 'Backspace';
      bkspBtn.addEventListener('click', function () {
        engine.backspace();
        syncBullets();
        resetIdleTimer();
      });

      var clearBtn = document.createElement('button');
      clearBtn.type = 'button';
      clearBtn.className = 'vkb-ctrl';
      clearBtn.textContent = 'Clear';
      clearBtn.addEventListener('click', function () {
        engine.clearSecret();
        syncBullets();
        resetIdleTimer();
      });

      var doneBtn = document.createElement('button');
      doneBtn.type = 'button';
      doneBtn.className = 'vkb-ctrl vkb-done';
      doneBtn.textContent = 'Done';
      doneBtn.addEventListener('click', function () {
        panel.classList.add('hidden');
      });

      toolbar.appendChild(shiftBtn);
      toolbar.appendChild(shuffleBtn);
      toolbar.appendChild(autoLabel);
      toolbar.appendChild(bkspBtn);
      toolbar.appendChild(clearBtn);
      toolbar.appendChild(doneBtn);
      panel.appendChild(toolbar);

      var grid = document.createElement('div');
      grid.className = 'vkb-grid';
      var startSlot = engine.shiftLayer ? DUAL_LAYER_KEYS : 0;
      var endSlot = engine.shiftLayer ? SPACE_SLOT : DUAL_LAYER_KEYS;

      for (var s = startSlot; s < endSlot; s++) {
        grid.appendChild(makeKeyButton(s));
      }
      if (!engine.shiftLayer) {
        var spaceBtn = makeKeyButton(SPACE_SLOT);
        spaceBtn.classList.add('vkb-key-space');
        grid.appendChild(spaceBtn);
      }
      panel.appendChild(grid);
    }

    function makeKeyButton(slotIdx) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'vkb-key';
      var glyph = document.createElement('span');
      glyph.className = 'vkb-glyph';
      glyph.textContent = displayGlyphForByte(engine.permTable[slotIdx]);
      var legend = document.createElement('span');
      legend.className = 'vkb-legend';
      legend.textContent = physicalLegendForSlot(slotIdx);
      btn.appendChild(glyph);
      btn.appendChild(legend);
      btn.addEventListener('click', function () {
        engine.appendSlot(slotIdx);
        syncBullets();
        resetIdleTimer();
        if (engine.autoRearrange) {
          renderPanel();
        }
      });
      return btn;
    }

    function activate() {
      inputEl.value = ''; // Clear any prior unmasked plaintext immediately.
      inputEl.readOnly = true;
      inputEl.setAttribute('inputmode', 'none');
      engine.clearSecret();
      engine.shuffle();
      engine.active = true;
      if (toggleBtn) toggleBtn.setAttribute('aria-pressed', 'true');
      panel.classList.remove('hidden');
      syncBullets();
      renderPanel();
      resetIdleTimer();
    }

    function deactivateAndWipe() {
      if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = null;
      }
      engine.wipeAll();
      inputEl.readOnly = false;
      inputEl.removeAttribute('inputmode');
      inputEl.value = '';
      inputEl.placeholder = inputEl.getAttribute('data-default-placeholder') || '';
      if (bulletMirror) bulletMirror.textContent = '';
      if (toggleBtn) toggleBtn.setAttribute('aria-pressed', 'false');
      panel.classList.add('hidden');
      panel.textContent = '';
    }

    if (toggleBtn) {
      toggleBtn.setAttribute('aria-pressed', 'false');
      toggleBtn.addEventListener('click', function () {
        if (engine.active) {
          deactivateAndWipe();
        } else {
          activate();
        }
      });
    }

    // Block clipboard operations when VKB is active.
    ['copy', 'cut', 'paste'].forEach(function (evName) {
      inputEl.addEventListener(evName, function (ev) {
        if (engine.active) ev.preventDefault();
      });
    });

    // Capture-phase keydown / keyup translation.
    document.addEventListener('keydown', function (ev) {
      if (!engine.active || panel.classList.contains('hidden')) return;
      var res = engine.handleKeyDown(ev);
      if (res.action === 'shift') {
        renderPanel();
      } else if (res.action === 'char') {
        syncBullets();
        resetIdleTimer();
        if (engine.autoRearrange) renderPanel();
      } else if (res.action === 'backspace') {
        syncBullets();
        resetIdleTimer();
      } else if (res.action === 'done') {
        panel.classList.add('hidden');
      } else if (res.action === 'cancel') {
        deactivateAndWipe();
      }
    }, true);

    document.addEventListener('keyup', function (ev) {
      if (!engine.active) return;
      if (ev.code === 'ShiftLeft' || ev.code === 'ShiftRight') {
        engine.handleKeyUp(ev);
        if (!panel.classList.contains('hidden')) {
          renderPanel();
        }
      }
    }, true);

    window.addEventListener('pagehide', deactivateAndWipe);
    window.addEventListener('unload', deactivateAndWipe);

    return {
      engine: engine,
      isActive: function () { return engine.active; },
      takeSecretBytes: function () {
        if (engine.active) {
          var bytes = engine.copySecretBytes();
          deactivateAndWipe();
          return bytes;
        }
        // Standard typing fallback when virtual keyboard toggle is left off.
        var encoded = new TextEncoder().encode(inputEl.value);
        inputEl.value = '';
        return encoded;
      },
      wipe: deactivateAndWipe
    };
  }

  return {
    ASCII_MIN: ASCII_MIN,
    ASCII_MAX: ASCII_MAX,
    SLOT_COUNT: SLOT_COUNT,
    DUAL_LAYER_KEYS: DUAL_LAYER_KEYS,
    SPACE_SLOT: SPACE_SLOT,
    ANSI_KEY_CODES: ANSI_KEY_CODES,
    slotIndexForPhysical: slotIndexForPhysical,
    physicalLegendForSlot: physicalLegendForSlot,
    SecureVirtualKeyboardEngine: SecureVirtualKeyboardEngine,
    attachToInput: attachToInput
  };
}));
