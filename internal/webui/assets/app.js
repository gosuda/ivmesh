(function () {
  'use strict';

  function getCSRFToken() {
    var meta = document.querySelector('meta[name="ivmesh-csrf"]');
    return meta ? meta.getAttribute('content') : '';
  }

  function showStatus(el, text, isError) {
    if (!el) return;
    el.textContent = text;
    el.className = isError ? 'status-msg error' : 'status-msg ok';
  }

  async function submitSecret(endpoint, secretBytes, statusEl) {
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
      if (!resp.ok) {
        showStatus(statusEl, 'Request rejected (' + resp.status + ')', true);
      } else {
        showStatus(statusEl, 'Submitted securely', false);
      }
    } catch (err) {
      showStatus(statusEl, 'Network error', true);
    } finally {
      if (secretBytes && typeof secretBytes.fill === 'function') {
        secretBytes.fill(0);
      }
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    var forms = [
      { formId: 'form-unlock', inputId: 'keystore-passphrase', endpoint: '/api/unlock', statusId: 'status-unlock' },
      { formId: 'form-preauth', inputId: 'preauth-key', endpoint: '/api/preauth', statusId: 'status-preauth' },
      { formId: 'form-psk', inputId: 'manual-psk', endpoint: '/api/psk', statusId: 'status-psk' }
    ];

    forms.forEach(function (cfg) {
      var form = document.getElementById(cfg.formId);
      var input = document.getElementById(cfg.inputId);
      var statusEl = document.getElementById(cfg.statusId);
      if (!form || !input) return;

      var vkb = window.IVMeshVKB.attachToInput(input);
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var secretBytes = vkb.takeSecretBytes();
        submitSecret(cfg.endpoint, secretBytes, statusEl);
      });
    });
  });
}());
