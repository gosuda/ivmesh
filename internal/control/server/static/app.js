(function () {
  "use strict";

  const VIEW_TITLES = {
    overview: "Control cluster and mesh admin",
    nodes: "Nodes and pending approvals",
    credentials: "Pre-Auth keys and OIDC settings",
    policies: "Sealed policies and audit log"
  };

  let currentOverview = null;
  let currentView = "overview";
  let isAuthenticated = false;
  let clothoidController = null;

  const titleEl = document.getElementById("workspace-title");
  const clusterSummaryEl = document.getElementById("cluster-summary");
  const sessionIndicator = document.getElementById("session-indicator");
  const sessionLabel = document.getElementById("session-label");
  const btnRefresh = document.getElementById("btn-refresh");
  const btnLogout = document.getElementById("btn-logout");

  const metricQuorum = document.getElementById("metric-quorum");
  const metricQuorumDetail = document.getElementById("metric-quorum-detail");
  const quorumMeterFill = document.getElementById("quorum-meter-fill");
  const metricMeshes = document.getElementById("metric-meshes");
  const metricMeshesDetail = document.getElementById("metric-meshes-detail");
  const metricEpoch = document.getElementById("metric-epoch");
  const metricAudit = document.getElementById("metric-audit");
  const metricAuditDetail = document.getElementById("metric-audit-detail");
  const clusterIdLabel = document.getElementById("cluster-id-label");
  const policyEpochLabel = document.getElementById("policy-epoch-label");

  const replicasTbody = document.getElementById("replicas-tbody");
  const meshesTbody = document.getElementById("meshes-tbody");
  const pendingPreview = document.getElementById("pending-preview");
  const auditPreviewTbody = document.getElementById("audit-preview-tbody");
  const nodesTbody = document.getElementById("nodes-tbody");
  const preauthTbody = document.getElementById("preauth-tbody");
  const policiesTbody = document.getElementById("policies-tbody");
  const auditFullTbody = document.getElementById("audit-full-tbody");

  const nodeFilterInput = document.getElementById("node-filter");
  const authForm = document.getElementById("auth-form");
  const authMsg = document.getElementById("auth-msg");
  const preauthForm = document.getElementById("preauth-form");
  const preauthMsg = document.getElementById("preauth-msg");
  const oidcForm = document.getElementById("oidc-form");
  const oidcMsg = document.getElementById("oidc-msg");
  const nodesMsg = document.getElementById("nodes-msg");

  function getCSRFCookie() {
    const entry = document.cookie.split("; ").find(function (c) {
      return c.startsWith("ivmesh_csrf=");
    });
    return entry ? decodeURIComponent(entry.split("=")[1] || "") : "";
  }

  function formatNumber(n) {
    return typeof n === "number" ? n.toLocaleString("en-US") : String(n || 0);
  }

  function setStatusMessage(el, text, tone) {
    if (!el) return;
    el.textContent = text;
    el.className = "form-status" + (tone ? " " + tone : "");
  }

  function updateSessionUI(authenticated) {
    isAuthenticated = Boolean(authenticated);
    if (sessionIndicator) {
      sessionIndicator.classList.toggle("authenticated", isAuthenticated);
    }
    if (sessionLabel) {
      sessionLabel.textContent = isAuthenticated ? "Admin session active" : "Session locked";
    }
    if (btnLogout) {
      btnLogout.classList.toggle("hidden", !isAuthenticated);
    }
  }

  // Theme management (supports system preference + explicit Light/Dark toggle)
  function applyTheme(theme) {
    const root = document.documentElement;
    if (theme === "light" || theme === "dark") {
      root.setAttribute("data-theme", theme);
    } else {
      root.removeAttribute("data-theme");
    }
    const effective = theme || (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    document.querySelectorAll(".theme-btn").forEach(function (btn) {
      const choice = btn.getAttribute("data-theme-choice");
      btn.setAttribute("aria-pressed", choice === effective ? "true" : "false");
    });
  }

  function initTheme() {
    let saved = null;
    try {
      saved = window.localStorage.getItem("ivmesh_admin_theme");
    } catch (_) {
      saved = null;
    }
    applyTheme(saved);
    document.querySelectorAll(".theme-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const choice = btn.getAttribute("data-theme-choice");
        try {
          window.localStorage.setItem("ivmesh_admin_theme", choice);
        } catch (err) {
          if (typeof console !== "undefined" && typeof console.warn === "function") {
            console.warn("Admin theme preference not persisted:", err);
          }
        }
        applyTheme(choice);
      });
    });
  }

  // Navigation switching
  function switchView(viewName) {
    if (!VIEW_TITLES[viewName]) return;
    currentView = viewName;
    if (titleEl) {
      titleEl.textContent = VIEW_TITLES[viewName];
    }
    document.querySelectorAll(".nav-item").forEach(function (btn) {
      const active = btn.getAttribute("data-view") === viewName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".view-section").forEach(function (sec) {
      sec.classList.toggle("hidden", sec.id !== "view-" + viewName);
    });
    if (clothoidController) {
      window.requestAnimationFrame(function () {
        clothoidController.refreshAll();
      });
    }
  }

  function initNavigation() {
    document.querySelectorAll(".nav-item").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchView(btn.getAttribute("data-view"));
      });
    });
    document.querySelectorAll("[data-jump]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchView(btn.getAttribute("data-jump"));
      });
    });
  }

  // Standard password show/hide toggles
  function initPasswordToggles() {
    document.querySelectorAll(".secret-reveal").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const targetId = btn.getAttribute("data-reveal-for");
        const input = document.getElementById(targetId);
        if (!input) return;
        const showing = input.type === "text";
        input.type = showing ? "password" : "text";
        btn.setAttribute("aria-pressed", showing ? "false" : "true");
        const eye = btn.querySelector(".icon-eye");
        const eyeOff = btn.querySelector(".icon-eye-off");
        if (eye) eye.classList.toggle("hidden", !showing);
        if (eyeOff) eyeOff.classList.toggle("hidden", showing);
      });
    });
  }

  function appendCell(tr, text, className, label) {
    const td = document.createElement("td");
    td.textContent = text;
    if (className) td.className = className;
    if (label) td.setAttribute("data-label", label);
    tr.appendChild(td);
    return td;
  }

  function stateClass(status) {
    const low = String(status || "").toLowerCase();
    if (low === "active" || low === "fresh" || low === "live" || low === "ok" || low === "primary" || low === "committed" || low === "allowed" || low === "allow") {
      return "state-text state-ok";
    }
    if (low === "pending" || low === "queued") {
      return "state-text state-pending";
    }
    if (low === "revoked" || low === "denied") {
      return "state-text state-revoked";
    }
    return "state-text";
  }

  function renderOverview(data) {
    currentOverview = data;
    const c = data.cluster || {};
    const meshes = data.meshes || [];
    const nodes = data.nodes || [];

    let totalActive = 0;
    let totalPending = 0;
    meshes.forEach(function (m) {
      totalActive += m.activeNodes || 0;
      totalPending += m.pending || 0;
    });

    if (clusterSummaryEl) {
      clusterSummaryEl.textContent =
        (c.status || "Quorum healthy") +
        " \u00b7 View " + formatNumber(c.view) +
        " \u00b7 Commit " + formatNumber(c.commitOp);
    }
    if (metricQuorum) {
      metricQuorum.textContent = String(c.quorumReady || 0) + " / " + String(c.quorumTotal || 0);
    }
    if (metricQuorumDetail) {
      metricQuorumDetail.textContent =
        "Primary " + (c.primaryId || "replica-0") +
        " \u00b7 " + (c.medianRttMs || "0") + " ms RTT";
    }
    if (quorumMeterFill && c.quorumTotal > 0) {
      const pct = Math.min(100, Math.round((c.quorumReady / c.quorumTotal) * 100));
      quorumMeterFill.style.width = pct + "%";
    }
    if (metricMeshes) {
      metricMeshes.textContent = String(meshes.length);
    }
    if (metricMeshesDetail) {
      metricMeshesDetail.textContent =
        formatNumber(totalActive) + " enrolled \u00b7 " + formatNumber(totalPending) + " pending approval";
    }
    if (metricEpoch) {
      metricEpoch.textContent = "v" + String(c.policyEpoch || 0);
    }
    if (policyEpochLabel) {
      policyEpochLabel.textContent = "Epoch v" + String(c.policyEpoch || 0);
    }
    if (metricAudit) {
      metricAudit.textContent = formatNumber(c.auditEvents || 0);
    }
    if (metricAuditDetail) {
      metricAuditDetail.textContent =
        (c.auditSink || "Async SQLite") + " \u00b7 " + formatNumber(c.auditDropped || 0) + " dropped";
    }
    if (clusterIdLabel) {
      clusterIdLabel.textContent = c.clusterId || "cluster-01";
    }

    renderReplicas(data.replicas || []);
    renderMeshes(meshes);
    renderPendingPreview(nodes);
    renderNodesTable(nodes);
    renderPreAuthKeys(data.preAuthKeys || []);
    renderPolicies(data.policies || []);
    renderAuditTables(data.auditLog || []);
    renderOIDC(data.oidc || {});
  }

  function renderReplicas(replicas) {
    if (!replicasTbody) return;
    replicasTbody.textContent = "";
    replicas.forEach(function (r) {
      const tr = document.createElement("tr");
      appendCell(tr, r.replicaId, "mono", "Replica");
      appendCell(tr, r.role, String(r.role || "").toLowerCase() === "primary" ? "state-text state-ok" : "", "Role");
      appendCell(tr, r.address, "mono", "Endpoint");
      appendCell(tr, formatNumber(r.view), "tabular", "View");
      appendCell(tr, formatNumber(r.commitOp), "tabular", "Commit op");
      appendCell(tr, r.freshness + " (" + r.lagOps + " lag)", stateClass(r.freshness) + " tabular", "Freshness");
      replicasTbody.appendChild(tr);
    });
  }

  function renderMeshes(meshes) {
    if (!meshesTbody) return;
    meshesTbody.textContent = "";
    meshes.forEach(function (m) {
      const tr = document.createElement("tr");
      appendCell(tr, m.meshId, "mono", "Mesh ID");
      appendCell(tr, m.ipv4Cidr + " / " + m.ipv6Cidr, "mono", "CIDRs");
      appendCell(tr, m.activeNodes + " active, " + m.pending + " pending", "tabular", "Nodes");
      appendCell(tr, "r" + formatNumber(m.revision), "mono tabular", "Revision");
      appendCell(tr, m.cryptoSuite, "mono", "Suite");
      meshesTbody.appendChild(tr);
    });
  }

  function renderPendingPreview(nodes) {
    if (!pendingPreview) return;
    pendingPreview.textContent = "";
    const pending = nodes.filter(function (n) {
      return String(n.status || "").toLowerCase() === "pending";
    });
    if (pending.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state clothoid-ctrl";
      empty.setAttribute("data-clothoid", "12");
      empty.textContent = "No nodes awaiting approval.";
      pendingPreview.appendChild(empty);
      return;
    }
    pending.forEach(function (n) {
      const row = document.createElement("div");
      row.className = "approval-row clothoid-ctrl";
      row.setAttribute("data-clothoid", "12");

      const info = document.createElement("div");
      info.className = "approval-info";
      const host = document.createElement("div");
      host.className = "approval-host";
      host.textContent = n.hostname + " (" + n.meshId + ")";
      const meta = document.createElement("div");
      meta.className = "approval-meta";
      meta.textContent = n.nodeId + " \u00b7 " + n.meshIp;
      info.appendChild(host);
      info.appendChild(meta);

      const actions = document.createElement("div");
      actions.className = "approval-actions";

      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn-primary btn-compact clothoid-ctrl";
      approveBtn.setAttribute("data-clothoid", "9");
      approveBtn.textContent = "Approve";
      approveBtn.addEventListener("click", function () {
        submitNodeDecision(n.nodeId, true);
      });

      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "btn-danger btn-compact clothoid-ctrl";
      rejectBtn.setAttribute("data-clothoid", "9");
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", function () {
        submitNodeDecision(n.nodeId, false);
      });

      actions.appendChild(approveBtn);
      actions.appendChild(rejectBtn);
      row.appendChild(info);
      row.appendChild(actions);
      pendingPreview.appendChild(row);
    });
  }

  function renderNodesTable(nodes) {
    if (!nodesTbody) return;
    const query = (nodeFilterInput ? nodeFilterInput.value : "").trim().toLowerCase();
    const filtered = nodes.filter(function (n) {
      if (!query) return true;
      return (
        String(n.hostname || "").toLowerCase().includes(query) ||
        String(n.nodeId || "").toLowerCase().includes(query) ||
        String(n.meshId || "").toLowerCase().includes(query) ||
        String(n.meshIp || "").toLowerCase().includes(query)
      );
    });
    nodesTbody.textContent = "";
    filtered.forEach(function (n) {
      const tr = document.createElement("tr");
      appendCell(tr, n.hostname, "", "Hostname");
      appendCell(tr, n.nodeId, "mono", "Node ID");
      appendCell(tr, n.meshId, "mono", "Mesh");
      appendCell(tr, n.meshIp, "mono tabular", "Mesh IP");
      appendCell(tr, (n.tags || []).join(", "), "mono", "Tags");
      appendCell(tr, n.status, stateClass(n.status), "Status");

      const tdAct = document.createElement("td");
      tdAct.setAttribute("data-label", "Actions");
      const statusLow = String(n.status || "").toLowerCase();
      if (statusLow === "pending") {
        const wrap = document.createElement("div");
        wrap.className = "approval-actions";
        const btnOk = document.createElement("button");
        btnOk.type = "button";
        btnOk.className = "btn-primary btn-compact clothoid-ctrl";
        btnOk.setAttribute("data-clothoid", "9");
        btnOk.textContent = "Approve";
        btnOk.addEventListener("click", function () {
          submitNodeDecision(n.nodeId, true);
        });
        const btnNo = document.createElement("button");
        btnNo.type = "button";
        btnNo.className = "btn-danger btn-compact clothoid-ctrl";
        btnNo.setAttribute("data-clothoid", "9");
        btnNo.textContent = "Reject";
        btnNo.addEventListener("click", function () {
          submitNodeDecision(n.nodeId, false);
        });
        wrap.appendChild(btnOk);
        wrap.appendChild(btnNo);
        tdAct.appendChild(wrap);
      } else if (statusLow === "active") {
        const btnRevoke = document.createElement("button");
        btnRevoke.type = "button";
        btnRevoke.className = "btn-danger btn-compact clothoid-ctrl";
        btnRevoke.setAttribute("data-clothoid", "9");
        btnRevoke.textContent = "Revoke";
        btnRevoke.addEventListener("click", function () {
          submitNodeDecision(n.nodeId, false);
        });
        tdAct.appendChild(btnRevoke);
      } else {
        tdAct.textContent = n.lastSeen || "revoked";
      }
      tr.appendChild(tdAct);
      nodesTbody.appendChild(tr);
    });
  }

  function renderPreAuthKeys(keys) {
    if (!preauthTbody) return;
    preauthTbody.textContent = "";
    keys.forEach(function (k) {
      const tr = document.createElement("tr");
      appendCell(tr, k.keyId, "mono", "Key ID");
      appendCell(tr, k.meshId, "mono", "Mesh");
      appendCell(tr, k.tags, "mono", "Tags");
      appendCell(tr, k.scope, "", "Scope");
      appendCell(tr, k.expiresAt, "mono tabular", "Expires");
      appendCell(tr, k.status, stateClass(k.status), "Status");
      preauthTbody.appendChild(tr);
    });
  }

  function renderPolicies(policies) {
    if (!policiesTbody) return;
    policiesTbody.textContent = "";
    policies.forEach(function (p) {
      const tr = document.createElement("tr");
      appendCell(tr, p.ruleId, "mono", "Rule");
      appendCell(tr, p.meshId, "mono", "Mesh");
      appendCell(tr, p.source, "mono", "Source");
      appendCell(tr, p.target, "mono", "Destination");
      appendCell(tr, p.ports, "mono", "Ports");
      appendCell(tr, p.action, stateClass(p.action), "Action");
      policiesTbody.appendChild(tr);
    });
  }

  function renderAuditTables(entries) {
    function fill(tbody, list) {
      if (!tbody) return;
      tbody.textContent = "";
      list.forEach(function (e) {
        const tr = document.createElement("tr");
        appendCell(tr, "#" + formatNumber(e.seq), "mono tabular", "Seq");
        appendCell(tr, e.timestamp, "mono tabular", "Timestamp");
        appendCell(tr, e.actor, "mono", "Actor");
        appendCell(tr, e.action, "mono", "Action");
        appendCell(tr, e.target, "mono", "Target");
        appendCell(tr, e.outcome, stateClass(e.outcome), "Outcome");
        tbody.appendChild(tr);
      });
    }
    fill(auditPreviewTbody, entries.slice(0, 5));
    fill(auditFullTbody, entries);
  }

  function renderOIDC(oidc) {
    const issuerInput = document.getElementById("oidc-issuer");
    const clientInput = document.getElementById("oidc-client-id");
    if (issuerInput && !issuerInput.value) {
      issuerInput.value = oidc.issuer || "";
    }
    if (clientInput && !clientInput.value) {
      clientInput.value = oidc.clientId || "";
    }
  }

  function renderLockedState() {
    currentOverview = null;
    if (clusterSummaryEl) {
      clusterSummaryEl.textContent = "Authenticate an admin session to inspect live VSR cluster state";
    }
    if (metricQuorum) metricQuorum.textContent = "--";
    if (metricQuorumDetail) metricQuorumDetail.textContent = "Authentication required";
    if (quorumMeterFill) quorumMeterFill.style.width = "0%";
    if (metricMeshes) metricMeshes.textContent = "--";
    if (metricMeshesDetail) metricMeshesDetail.textContent = "Authentication required";
    if (metricEpoch) metricEpoch.textContent = "--";
    if (metricAudit) metricAudit.textContent = "--";
    if (metricAuditDetail) metricAuditDetail.textContent = "Authentication required";

    function fillLockedRow(tbody, cols, msg) {
      if (!tbody) return;
      tbody.textContent = "";
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = cols;
      td.textContent = msg;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }

    const lockedMsg = "Authenticate an admin session to view live cluster data.";
    fillLockedRow(replicasTbody, 6, lockedMsg);
    fillLockedRow(meshesTbody, 5, lockedMsg);
    fillLockedRow(auditPreviewTbody, 6, lockedMsg);
    fillLockedRow(nodesTbody, 7, lockedMsg);
    fillLockedRow(preauthTbody, 6, lockedMsg);
    fillLockedRow(policiesTbody, 6, lockedMsg);
    fillLockedRow(auditFullTbody, 6, lockedMsg);

    if (pendingPreview) {
      pendingPreview.textContent = "";
      const empty = document.createElement("div");
      empty.className = "empty-state clothoid-ctrl";
      empty.setAttribute("data-clothoid", "12");
      empty.textContent = lockedMsg;
      pendingPreview.appendChild(empty);
    }
  }

  async function refreshAll() {
    try {
      const [sessResp, overResp] = await Promise.all([
        fetch("/api/v1/session", { credentials: "same-origin" }),
        fetch("/api/v1/overview", { credentials: "same-origin" })
      ]);
      if (sessResp.ok) {
        const sessData = await sessResp.json();
        updateSessionUI(sessData.authenticated);
      }
      if (overResp.ok) {
        const overData = await overResp.json();
        renderOverview(overData);
      } else if (overResp.status === 401) {
        updateSessionUI(false);
        renderLockedState();
      }
    } catch (_) {
      setStatusMessage(authMsg, "Unable to reach control admin listener.", "error");
    }
  }

  async function submitNodeDecision(nodeId, approve) {
    const csrf = getCSRFCookie();
    try {
      const resp = await fetch("/api/v1/approvals", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrf
        },
        body: JSON.stringify({ nodeId: nodeId, approve: approve })
      });
      if (resp.status === 403) {
        const msg = "Authenticate an admin session first to modify node state.";
        setStatusMessage(nodesMsg, msg, "error");
        setStatusMessage(authMsg, msg, "error");
        return;
      }
      if (!resp.ok) {
        setStatusMessage(nodesMsg, "Node update failed.", "error");
        return;
      }
      setStatusMessage(nodesMsg, (approve ? "Approved " : "Updated ") + nodeId + ".", "ok");
      await refreshAll();
    } catch (_) {
      setStatusMessage(nodesMsg, "Request failed.", "error");
    }
  }

  if (authForm) {
    authForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const input = document.getElementById("admin-secret");
      const enc = new TextEncoder();
      const bodyBytes = enc.encode(input.value);
      input.value = "";

      const headers = { "Content-Type": "application/octet-stream" };
      const csrf = getCSRFCookie();
      if (csrf) {
        headers["X-CSRF-Token"] = csrf;
      }

      try {
        const resp = await fetch("/api/v1/login", {
          method: "POST",
          credentials: "same-origin",
          headers: headers,
          body: bodyBytes
        });
        bodyBytes.fill(0);
        if (resp.ok) {
          setStatusMessage(authMsg, "Admin session authenticated.", "ok");
          await refreshAll();
        } else {
          setStatusMessage(authMsg, "Authentication failed.", "error");
        }
      } catch (_) {
        bodyBytes.fill(0);
        setStatusMessage(authMsg, "Request failed.", "error");
      }
    });
  }

  if (btnLogout) {
    btnLogout.addEventListener("click", async function () {
      const csrf = getCSRFCookie();
      try {
        const resp = await fetch("/api/v1/logout", {
          method: "POST",
          credentials: "same-origin",
          headers: { "X-CSRF-Token": csrf }
        });
        if (resp.ok) {
          updateSessionUI(false);
          setStatusMessage(authMsg, "Session signed out.", "ok");
          await refreshAll();
        }
      } catch (_) {
        setStatusMessage(authMsg, "Sign out failed.", "error");
      }
    });
  }

  if (preauthForm) {
    preauthForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const meshInput = document.getElementById("preauth-mesh");
      const tagsInput = document.getElementById("preauth-tags");
      const secretInput = document.getElementById("preauth-secret");
      const payload = {
        meshId: meshInput.value,
        tags: tagsInput.value,
        secret: secretInput.value
      };
      secretInput.value = "";
      try {
        const resp = await fetch("/api/v1/preauth", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCSRFCookie()
          },
          body: JSON.stringify(payload)
        });
        if (resp.status === 403) {
          setStatusMessage(preauthMsg, "Authenticate an admin session first.", "error");
          return;
        }
        if (!resp.ok) {
          setStatusMessage(preauthMsg, "Failed to create Pre-Auth key.", "error");
          return;
        }
        const res = await resp.json();
        setStatusMessage(preauthMsg, "Created key " + (res.key ? res.key.keyId : "") + ".", "ok");
        tagsInput.value = "";
        await refreshAll();
      } catch (_) {
        setStatusMessage(preauthMsg, "Request failed.", "error");
      }
    });
  }

  if (oidcForm) {
    oidcForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const issuerInput = document.getElementById("oidc-issuer");
      const clientInput = document.getElementById("oidc-client-id");
      const secretInput = document.getElementById("oidc-client-secret");
      const payload = {
        issuer: issuerInput.value,
        clientId: clientInput.value,
        clientSecret: secretInput.value
      };
      secretInput.value = "";
      try {
        const resp = await fetch("/api/v1/oidc", {
          method: "POST",
          credentials: "same-origin",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCSRFCookie()
          },
          body: JSON.stringify(payload)
        });
        if (resp.status === 403) {
          setStatusMessage(oidcMsg, "Authenticate an admin session first.", "error");
          return;
        }
        if (!resp.ok) {
          setStatusMessage(oidcMsg, "Failed to save OIDC settings.", "error");
          return;
        }
        setStatusMessage(oidcMsg, "OIDC provider settings committed.", "ok");
        await refreshAll();
      } catch (_) {
        setStatusMessage(oidcMsg, "Request failed.", "error");
      }
    });
  }

  if (nodeFilterInput) {
    nodeFilterInput.addEventListener("input", function () {
      if (currentOverview) {
        renderNodesTable(currentOverview.nodes || []);
      }
    });
  }

  if (btnRefresh) {
    btnRefresh.addEventListener("click", refreshAll);
  }

  initTheme();
  initNavigation();
  initPasswordToggles();
  if (window.IVMeshClothoid && typeof window.IVMeshClothoid.initClothoidObserver === "function") {
    clothoidController = window.IVMeshClothoid.initClothoidObserver();
  }
  switchView(currentView);
  refreshAll();
})();
