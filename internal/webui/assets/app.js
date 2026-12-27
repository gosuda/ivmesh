(function () {
  'use strict';

  var THEME_STORAGE_KEY = 'ivmesh_console_theme';

  function getCSRFToken() {
    var meta = document.querySelector('meta[name="ivmesh-csrf"]');
    return meta ? meta.getAttribute('content') : '';
  }

  function showStatus(el, text, isError) {
    if (!el) return;
    el.textContent = text;
    el.className = isError ? 'status-msg error' : 'status-msg ok';
  }

  function getSystemDarkPreference() {
    return typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-color-scheme: dark)').matches;
  }

  function getCurrentTheme() {
    var attr = document.documentElement.getAttribute('data-theme');
    if (attr === 'dark' || attr === 'light') {
      return attr;
    }
    return getSystemDarkPreference() ? 'dark' : 'light';
  }

  function updateThemeButton() {
    var label = document.getElementById('theme-label');
    var btn = document.getElementById('btn-theme');
    var isDark = getCurrentTheme() === 'dark';
    if (label) {
      label.textContent = isDark ? 'Light theme' : 'Dark theme';
    }
    if (btn) {
      btn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
    }
  }

  function applyStoredTheme() {
    try {
      var saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === 'light' || saved === 'dark') {
        document.documentElement.setAttribute('data-theme', saved);
      }
    } catch (err) {
      // Storage may be disabled in strict private browsing modes; fall back to system preference.
      document.documentElement.removeAttribute('data-theme');
      if (typeof console !== 'undefined' && typeof console.warn === 'function') {
        console.warn('Unable to read theme preference from localStorage:', err);
      }
    }
    updateThemeButton();
  }

  function toggleTheme() {
    var next = getCurrentTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch (err) {
      // Theme attribute is still applied in memory when storage writes are unavailable.
      if (typeof console !== 'undefined' && typeof console.warn === 'function') {
        console.warn('Unable to persist theme preference:', err);
      }
    }
    updateThemeButton();
  }

  function setInputVisibility(inputEl, toggleBtn, visible) {
    if (!inputEl || !toggleBtn) return;
    inputEl.type = visible ? 'text' : 'password';
    toggleBtn.setAttribute('aria-pressed', visible ? 'true' : 'false');
    var openIcon = toggleBtn.querySelector('.icon-eye-open');
    var closedIcon = toggleBtn.querySelector('.icon-eye-closed');
    if (openIcon) openIcon.classList.toggle('hidden', visible);
    if (closedIcon) closedIcon.classList.toggle('hidden', !visible);
  }

  function setStatusMetrics(state, title, detail, version, meshCount) {
    var strip = document.getElementById('status-strip');
    var stateEl = document.getElementById('metric-daemon-state');
    var detailEl = document.getElementById('metric-daemon-detail');
    var versionEl = document.getElementById('metric-daemon-version');
    var meshEl = document.getElementById('metric-mesh-count');

    if (strip) strip.setAttribute('data-state', state);
    if (stateEl) stateEl.textContent = title;
    if (detailEl) detailEl.textContent = detail;
    if (versionEl) versionEl.textContent = version;
    if (meshEl) meshEl.textContent = String(meshCount);
  }

  async function refreshStatus() {
    try {
      var resp = await fetch('/api/status', {
        method: 'GET',
        credentials: 'same-origin'
      });
      if (resp.status === 401) {
        enterSessionEndedState();
        return;
      }
      if (!resp.ok) {
        setStatusMetrics('offline', 'Unavailable', 'Status endpoint returned ' + resp.status, 'Unknown', 0);
        return;
      }
      var data = await resp.json();
      if (data && data.connected === false) {
        setStatusMetrics(
          'offline',
          'Daemon offline',
          data.error ? String(data.error) : 'Local daemon unreachable',
          'Unavailable',
          0
        );
        return;
      }
      var version = (data && data.daemonVersion) ? String(data.daemonVersion) : 'Local session';
      var count = (data && typeof data.meshCount === 'number') ? data.meshCount : 0;
      setStatusMetrics('connected', 'Connected', 'Loopback control channel ready', version, count);
    } catch (_) {
      setStatusMetrics('offline', 'Disconnected', 'Loopback request failed', 'Unavailable', 0);
    }
  }

  async function submitSecret(endpoint, inputEl, toggleBtn, submitBtn, statusEl, successMessage) {
    var rawValue = inputEl.value;
    if (!rawValue) {
      showStatus(statusEl, 'Enter a value before submitting', true);
      inputEl.focus();
      return;
    }

    var secretBytes = new TextEncoder().encode(rawValue);
    inputEl.value = '';
    setInputVisibility(inputEl, toggleBtn, false);
    if (submitBtn) submitBtn.disabled = true;

    try {
      var resp = await fetch(endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-IVMesh-CSRF': getCSRFToken()
        },
        body: secretBytes
      });
      if (resp.status === 401) {
        enterSessionEndedState();
        return;
      }
      if (!resp.ok) {
        showStatus(statusEl, 'Request rejected (' + resp.status + ')', true);
      } else {
        showStatus(statusEl, successMessage, false);
        refreshStatus();
      }
    } catch (_) {
      showStatus(statusEl, 'Loopback connection error', true);
    } finally {
      secretBytes.fill(0);
      if (submitBtn && !document.body.classList.contains('session-ended')) {
        submitBtn.disabled = false;
      }
    }
  }

  function enterSessionEndedState(detail) {
    document.body.classList.add('session-ended');
    var banner = document.getElementById('session-banner');
    if (banner) {
      banner.classList.remove('hidden');
      if (window.IVMeshClothoid && typeof window.IVMeshClothoid.applyElement === 'function') {
        window.IVMeshClothoid.applyElement(banner);
      }
    }

    var inputs = document.querySelectorAll('#workspace-main input');
    inputs.forEach(function (inp) {
      inp.value = '';
      inp.disabled = true;
    });
    var buttons = document.querySelectorAll('#workspace-main button, #btn-refresh, #btn-logout');
    buttons.forEach(function (btn) {
      btn.disabled = true;
    });
    setStatusMetrics('offline', 'Session ended', detail || 'Session cookie cleared', 'Locked', 0);
  }

  async function logoutSession() {
    var detail = 'Session cookie cleared';
    try {
      await fetch('/api/logout', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'X-IVMesh-CSRF': getCSRFToken()
        }
      });
    } catch (err) {
      // Transition UI to ended state even if daemon already closed.
      detail = 'Session locked locally (daemon unreachable)';
      if (typeof console !== 'undefined' && typeof console.warn === 'function') {
        console.warn('Logout request failed:', err);
      }
    }
    enterSessionEndedState(detail);
  }

  function observeThemeChanges() {
    if (typeof window.matchMedia === 'function') {
      var mq = window.matchMedia('(prefers-color-scheme: dark)');
      if (typeof mq.addEventListener === 'function') {
        mq.addEventListener('change', updateThemeButton);
      } else if (typeof mq.addListener === 'function') {
        mq.addListener(updateThemeButton);
      }
    }
    if (typeof MutationObserver === 'function') {
      var mo = new MutationObserver(updateThemeButton);
      mo.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['data-theme']
      });
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    applyStoredTheme();
    observeThemeChanges();
    if (window.IVMeshClothoid && typeof window.IVMeshClothoid.observeClothoidElements === 'function') {
      window.IVMeshClothoid.observeClothoidElements(document);
    }

    var themeBtn = document.getElementById('btn-theme');
    if (themeBtn) {
      themeBtn.addEventListener('click', toggleTheme);
    }

    var refreshBtn = document.getElementById('btn-refresh');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', refreshStatus);
    }

    var logoutBtn = document.getElementById('btn-logout');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', logoutSession);
    }

    var visToggles = document.querySelectorAll('.secret-vis-toggle');
    visToggles.forEach(function (btn) {
      var targetId = btn.getAttribute('data-target');
      var input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;
      btn.addEventListener('click', function () {
        var nextVisible = input.type === 'password';
        setInputVisibility(input, btn, nextVisible);
      });
    });

    var forms = [
      {
        formId: 'form-unlock',
        inputId: 'keystore-passphrase',
        endpoint: '/api/unlock',
        statusId: 'status-unlock',
        successMessage: 'KeyStore unlocked'
      },
      {
        formId: 'form-preauth',
        inputId: 'preauth-key',
        endpoint: '/api/preauth',
        statusId: 'status-preauth',
        successMessage: 'Enrollment key submitted'
      },
      {
        formId: 'form-psk',
        inputId: 'manual-psk',
        endpoint: '/api/psk',
        statusId: 'status-psk',
        successMessage: 'Peer PSK saved'
      }
    ];

    forms.forEach(function (cfg) {
      var form = document.getElementById(cfg.formId);
      var input = document.getElementById(cfg.inputId);
      var statusEl = document.getElementById(cfg.statusId);
      if (!form || !input) return;
      var toggleBtn = form.querySelector('.secret-vis-toggle');
      var submitBtn = form.querySelector('button[type="submit"]');

      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        submitSecret(cfg.endpoint, input, toggleBtn, submitBtn, statusEl, cfg.successMessage);
      });
    });

    refreshStatus();
  });
}());
