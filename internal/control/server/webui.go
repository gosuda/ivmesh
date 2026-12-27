package server

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed static/*
var webUIStaticFS embed.FS

const (
	sessionCookieName = "ivmesh_admin_session"
	csrfCookieName    = "ivmesh_csrf"
	csrfHeaderName    = "X-CSRF-Token"
	maxAdminSessions  = 256
	maxAdminBodyBytes = 4096
	adminCSP          = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
)

// AdminWebUIConfig configures the isolated Admin WebUI listener.
type AdminWebUIConfig struct {
	AllowedHosts     []string
	SecureCookie     bool
	LaunchNonce      string
	SessionTTL       time.Duration
	LoginCheck       func(secret []byte) bool
	OverviewProvider func() AdminOverview
	OnCreatePreAuth  func(meshID, tags string, secret []byte) (string, error)
	OnUpdateOIDC     func(issuer, clientID string, clientSecret []byte) error
	OnNodeDecision   func(nodeID string, approve bool) error
}

// AdminOverview is the JSON snapshot rendered by the Control Cluster & Mesh Admin workspace.
type AdminOverview struct {
	Cluster     AdminClusterHealth `json:"cluster"`
	Replicas    []AdminReplicaInfo `json:"replicas"`
	Meshes      []AdminMeshInfo    `json:"meshes"`
	Nodes       []AdminNodeInfo    `json:"nodes"`
	PreAuthKeys []AdminPreAuthInfo `json:"preAuthKeys"`
	Policies    []AdminPolicyRule  `json:"policies"`
	OIDC        AdminOIDCInfo      `json:"oidc"`
	AuditLog    []AdminAuditEntry  `json:"auditLog"`
}

// AdminClusterHealth summarizes supervsr cluster quorum state.
type AdminClusterHealth struct {
	ClusterID       string `json:"clusterId"`
	Status          string `json:"status"`
	PrimaryID       string `json:"primaryId"`
	QuorumReady     int    `json:"quorumReady"`
	QuorumTotal     int    `json:"quorumTotal"`
	View            uint64 `json:"view"`
	CommitOp        uint64 `json:"commitOp"`
	PolicyEpoch     uint64 `json:"policyEpoch"`
	MedianRTTMillis string `json:"medianRttMs"`
	AuditSink       string `json:"auditSink"`
	AuditEvents     uint64 `json:"auditEvents"`
	AuditDropped    uint64 `json:"auditDropped"`
	RootCAOffline   bool   `json:"rootCaOffline"`
}

// AdminReplicaInfo describes a single VSR consensus replica.
type AdminReplicaInfo struct {
	ReplicaID string `json:"replicaId"`
	Role      string `json:"role"`
	Address   string `json:"address"`
	View      uint64 `json:"view"`
	CommitOp  uint64 `json:"commitOp"`
	LagOps    uint64 `json:"lagOps"`
	Freshness string `json:"freshness"`
}

// AdminMeshInfo describes a logical mesh managed by ivmesh-control.
type AdminMeshInfo struct {
	MeshID      string `json:"meshId"`
	IPv4CIDR    string `json:"ipv4Cidr"`
	IPv6CIDR    string `json:"ipv6Cidr"`
	ActiveNodes int    `json:"activeNodes"`
	Pending     int    `json:"pending"`
	Revision    uint64 `json:"revision"`
	CryptoSuite string `json:"cryptoSuite"`
}

// AdminNodeInfo describes an enrolled or pending mesh node.
type AdminNodeInfo struct {
	NodeID   string   `json:"nodeId"`
	Hostname string   `json:"hostname"`
	MeshID   string   `json:"meshId"`
	MeshIP   string   `json:"meshIp"`
	Tags     []string `json:"tags"`
	Status   string   `json:"status"`
	LastSeen string   `json:"lastSeen"`
}

// AdminPreAuthInfo describes an issued Pre-Auth enrollment key (metadata only).
type AdminPreAuthInfo struct {
	KeyID     string `json:"keyId"`
	MeshID    string `json:"meshId"`
	Tags      string `json:"tags"`
	Scope     string `json:"scope"`
	ExpiresAt string `json:"expiresAt"`
	Status    string `json:"status"`
}

// AdminPolicyRule describes a sealed mesh ACL policy entry.
type AdminPolicyRule struct {
	RuleID string `json:"ruleId"`
	MeshID string `json:"meshId"`
	Source string `json:"source"`
	Target string `json:"target"`
	Ports  string `json:"ports"`
	Action string `json:"action"`
	Epoch  uint64 `json:"epoch"`
}

// AdminOIDCInfo summarizes OIDC enrollment provider configuration without exposing secrets.
type AdminOIDCInfo struct {
	Issuer           string `json:"issuer"`
	ClientID         string `json:"clientId"`
	PKCEEnforced     bool   `json:"pkceEnforced"`
	SecretConfigured bool   `json:"secretConfigured"`
	UpdatedAt        string `json:"updatedAt"`
}

// AdminAuditEntry represents a single immutable audit event.
type AdminAuditEntry struct {
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Outcome   string `json:"outcome"`
}

type adminSession struct {
	csrfToken string
	createdAt time.Time
	expiresAt time.Time
}

// AdminWebUI serves the embedded Admin WebUI on a listener strictly separate
// from the Node Control ConnectRPC listener.
type AdminWebUI struct {
	cfg      AdminWebUIConfig
	staticFS http.Handler

	mu          sync.Mutex
	launchNonce string
	nonceUsed   bool
	sessions    map[string]adminSession
	overview    AdminOverview
	nextAudit   uint64
}

// NewAdminWebUI builds an AdminWebUI HTTP handler with CSP, origin, host, and CSRF checks.
func NewAdminWebUI(cfg AdminWebUIConfig) (*AdminWebUI, error) {
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 30 * time.Minute
	}
	nonce := cfg.LaunchNonce
	if nonce == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		nonce = hex.EncodeToString(b)
	}
	sub, err := fs.Sub(webUIStaticFS, "static")
	if err != nil {
		return nil, err
	}
	def := defaultAdminOverview()
	return &AdminWebUI{
		cfg:         cfg,
		staticFS:    http.FileServer(http.FS(sub)),
		launchNonce: nonce,
		sessions:    make(map[string]adminSession),
		overview:    def,
		nextAudit:   def.Cluster.AuditEvents + 1,
	}, nil
}

// LaunchNonce returns the single-use bootstrap nonce for /auth/nonce.
func (w *AdminWebUI) LaunchNonce() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.launchNonce
}

// Handler returns the http.Handler for the Admin WebUI listener.
func (w *AdminWebUI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/nonce", w.handleNonceExchange)
	mux.HandleFunc("POST /api/v1/login", w.handleLogin)
	mux.HandleFunc("POST /api/v1/logout", w.handleLogout)
	mux.HandleFunc("GET /api/v1/health", w.handleHealth)
	mux.HandleFunc("GET /api/v1/session", w.handleSessionStatus)
	mux.HandleFunc("GET /api/v1/overview", w.handleOverview)
	mux.HandleFunc("POST /api/v1/preauth", w.handleCreatePreAuth)
	mux.HandleFunc("POST /api/v1/oidc", w.handleUpdateOIDC)
	mux.HandleFunc("POST /api/v1/approvals", w.handleNodeDecision)
	mux.HandleFunc("GET /favicon.ico", func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("GET /static/", http.StripPrefix("/static/", w.staticFS))
	mux.HandleFunc("GET /", func(rw http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/" {
			http.NotFound(rw, req)
			return
		}
		data, err := webUIStaticFS.ReadFile("static/index.html")
		if err != nil {
			http.Error(rw, "not found", http.StatusNotFound)
			return
		}
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = rw.Write(data)
	})
	return w.securityMiddleware(mux)
}

func (w *AdminWebUI) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Set("Content-Security-Policy", adminCSP)
		rw.Header().Set("X-Content-Type-Options", "nosniff")
		rw.Header().Set("Referrer-Policy", "no-referrer")
		rw.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		rw.Header().Set("Pragma", "no-cache")
		rw.Header().Set("X-Frame-Options", "DENY")

		if !w.hostAllowed(req.Host) {
			http.Error(rw, "forbidden host", http.StatusForbidden)
			return
		}
		if !w.fetchMetadataAllowed(req) {
			http.Error(rw, "forbidden origin", http.StatusForbidden)
			return
		}
		if strings.Contains(req.URL.Path, "..") {
			http.Error(rw, "bad path", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(rw, req)
	})
}

func (w *AdminWebUI) hostAllowed(host string) bool {
	if host == "" {
		return false
	}
	if len(w.cfg.AllowedHosts) > 0 {
		for _, allowed := range w.cfg.AllowedHosts {
			if strings.EqualFold(host, allowed) {
				return true
			}
		}
		return false
	}
	hostname := host
	if strings.Contains(host, ":") {
		h, p, err := net.SplitHostPort(host)
		if err != nil {
			// Bare IPv6 literal without port (e.g. "[::1]" or "::1").
			trimmed := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
			addr, parseErr := netip.ParseAddr(trimmed)
			return parseErr == nil && addr.IsLoopback()
		}
		portNum, perr := strconv.Atoi(p)
		if perr != nil || portNum < 1 || portNum > 65535 {
			return false
		}
		hostname = h
	}
	if strings.EqualFold(hostname, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(hostname)
	return err == nil && addr.IsLoopback()
}

func (w *AdminWebUI) fetchMetadataAllowed(req *http.Request) bool {
	isSafe := req.Method == http.MethodGet || req.Method == http.MethodHead
	sfs := strings.ToLower(strings.TrimSpace(req.Header.Get("Sec-Fetch-Site")))
	if !secFetchSiteAllowed(sfs, isSafe) {
		return false
	}
	origin := strings.TrimSpace(req.Header.Get("Origin"))
	if origin != "" && !originMatchesHost(origin, req.Host) {
		return false
	}
	return isSafe || origin != "" || sfs == "same-origin"
}

func secFetchSiteAllowed(sfs string, isSafe bool) bool {
	if sfs == "" {
		return true
	}
	if isSafe {
		return sfs == "same-origin" || sfs == "none"
	}
	return sfs == "same-origin"
}

func originMatchesHost(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return u.Host == host && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func readFixedBoundedBody(r io.Reader, max int) ([]byte, func(), error) {
	buf := make([]byte, max+1)
	wipe := func() { clear(buf) }
	n := 0
	for n < len(buf) {
		k, err := r.Read(buf[n:])
		n += k
		if err == io.EOF {
			break
		}
		if err != nil {
			wipe()
			return nil, func() {}, err
		}
	}
	if n == 0 || n > max {
		wipe()
		return nil, func() {}, io.ErrShortBuffer
	}
	return buf[:n], wipe, nil
}

func (w *AdminWebUI) handleNonceExchange(rw http.ResponseWriter, req *http.Request) {
	provided := req.URL.Query().Get("nonce")
	w.mu.Lock()
	if w.nonceUsed || provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(w.launchNonce)) != 1 {
		w.mu.Unlock()
		http.Error(rw, "invalid nonce", http.StatusUnauthorized)
		return
	}
	w.nonceUsed = true
	sid, csrf, err := w.createSessionLocked()
	if err == nil {
		w.appendAuditLocked("bootstrap-nonce", "session.bootstrap", "admin-webui", "allowed")
	}
	w.mu.Unlock()
	if err != nil {
		http.Error(rw, "session error", http.StatusInternalServerError)
		return
	}
	w.setSessionCookies(rw, sid, csrf)
	http.Redirect(rw, req, "/", http.StatusSeeOther)
}

func (w *AdminWebUI) handleLogin(rw http.ResponseWriter, req *http.Request) {
	if err := w.verifyCSRFForLogin(req); err != nil {
		http.Error(rw, "csrf verification failed", http.StatusForbidden)
		return
	}
	secret, wipe, err := readFixedBoundedBody(req.Body, maxAdminBodyBytes)
	defer wipe()
	if err != nil {
		http.Error(rw, "invalid secret length", http.StatusBadRequest)
		return
	}
	if w.cfg.LoginCheck == nil || !w.cfg.LoginCheck(secret) {
		w.mu.Lock()
		w.appendAuditLocked("operator", "session.login", "admin-webui", "denied")
		w.mu.Unlock()
		http.Error(rw, "unauthorized", http.StatusUnauthorized)
		return
	}

	w.mu.Lock()
	if existing, err := req.Cookie(sessionCookieName); err == nil && existing.Value != "" {
		delete(w.sessions, existing.Value)
	}
	sid, csrf, err := w.createSessionLocked()
	if err == nil {
		w.appendAuditLocked("operator", "session.login", "admin-webui", "allowed")
	}
	w.mu.Unlock()
	if err != nil {
		http.Error(rw, "session error", http.StatusInternalServerError)
		return
	}
	w.setSessionCookies(rw, sid, csrf)
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{"ok": true, "authenticated": true})
}

func (w *AdminWebUI) handleLogout(rw http.ResponseWriter, req *http.Request) {
	sid, err := w.requireSessionAndCSRF(req)
	if err != nil {
		http.Error(rw, "csrf verification failed", http.StatusForbidden)
		return
	}
	w.mu.Lock()
	delete(w.sessions, sid)
	w.appendAuditLocked("operator", "session.logout", "admin-webui", "allowed")
	w.mu.Unlock()
	w.clearSessionCookies(rw)
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{"ok": true, "authenticated": false})
}

func (w *AdminWebUI) handleHealth(rw http.ResponseWriter, _ *http.Request) {
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{"status": "ok"})
}

func (w *AdminWebUI) handleSessionStatus(rw http.ResponseWriter, req *http.Request) {
	authenticated := w.hasValidSession(req)
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{
		"authenticated": authenticated,
		"rootCaOffline": true,
	})
}

func (w *AdminWebUI) handleOverview(rw http.ResponseWriter, req *http.Request) {
	if !w.hasValidSession(req) {
		http.Error(rw, "unauthorized", http.StatusUnauthorized)
		return
	}
	var snap AdminOverview
	if w.cfg.OverviewProvider != nil {
		snap = w.cfg.OverviewProvider()
	} else {
		w.mu.Lock()
		snap = w.cloneOverviewLocked()
		w.mu.Unlock()
	}
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(snap)
}

func (w *AdminWebUI) handleCreatePreAuth(rw http.ResponseWriter, req *http.Request) {
	if _, err := w.requireSessionAndCSRF(req); err != nil {
		http.Error(rw, "authentication and csrf token required", http.StatusForbidden)
		return
	}
	raw, wipe, err := readFixedBoundedBody(req.Body, maxAdminBodyBytes)
	defer wipe()
	if err != nil {
		http.Error(rw, "invalid request body", http.StatusBadRequest)
		return
	}
	var payload struct {
		MeshID string          `json:"meshId"`
		Tags   string          `json:"tags"`
		Scope  string          `json:"scope"`
		Secret json.RawMessage `json:"secret"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		http.Error(rw, "invalid json", http.StatusBadRequest)
		return
	}
	defer clear(payload.Secret)
	meshID := strings.TrimSpace(payload.MeshID)
	if meshID == "" {
		meshID = "mesh-prod-core"
	}
	tags := strings.TrimSpace(payload.Tags)
	if tags == "" {
		tags = "tag:server"
	}
	scope := strings.TrimSpace(payload.Scope)
	if scope == "" {
		scope = "ephemeral, single-use"
	}
	secretBytes, err := decodeJSONStringBytes(payload.Secret)
	defer clear(secretBytes)
	if err != nil {
		http.Error(rw, "invalid secret encoding", http.StatusBadRequest)
		return
	}

	var keyID string
	if w.cfg.OnCreatePreAuth != nil {
		id, cbErr := w.cfg.OnCreatePreAuth(meshID, tags, secretBytes)
		if cbErr != nil {
			http.Error(rw, "failed to create pre-auth key", http.StatusUnprocessableEntity)
			return
		}
		keyID = id
	} else {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		keyID = "pak-" + hex.EncodeToString(rnd[:])
	}

	entry := AdminPreAuthInfo{
		KeyID:     keyID,
		MeshID:    meshID,
		Tags:      tags,
		Scope:     scope,
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02 15:04 UTC"),
		Status:    "Active",
	}

	w.mu.Lock()
	w.overview.PreAuthKeys = append([]AdminPreAuthInfo{entry}, w.overview.PreAuthKeys...)
	if len(w.overview.PreAuthKeys) > 32 {
		w.overview.PreAuthKeys = w.overview.PreAuthKeys[:32]
	}
	w.appendAuditLocked("operator", "preauth.create", keyID+" ("+meshID+")", "committed")
	w.mu.Unlock()

	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{"ok": true, "key": entry})
}

func (w *AdminWebUI) handleUpdateOIDC(rw http.ResponseWriter, req *http.Request) {
	if _, err := w.requireSessionAndCSRF(req); err != nil {
		http.Error(rw, "authentication and csrf token required", http.StatusForbidden)
		return
	}
	raw, wipe, err := readFixedBoundedBody(req.Body, maxAdminBodyBytes)
	defer wipe()
	if err != nil {
		http.Error(rw, "invalid request body", http.StatusBadRequest)
		return
	}
	var payload struct {
		Issuer       string          `json:"issuer"`
		ClientID     string          `json:"clientId"`
		ClientSecret json.RawMessage `json:"clientSecret"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		http.Error(rw, "invalid json", http.StatusBadRequest)
		return
	}
	defer clear(payload.ClientSecret)
	issuer := strings.TrimSpace(payload.Issuer)
	clientID := strings.TrimSpace(payload.ClientID)
	if issuer == "" || clientID == "" {
		http.Error(rw, "issuer and clientId are required", http.StatusBadRequest)
		return
	}
	secretBytes, err := decodeJSONStringBytes(payload.ClientSecret)
	defer clear(secretBytes)
	if err != nil {
		http.Error(rw, "invalid clientSecret encoding", http.StatusBadRequest)
		return
	}

	if w.cfg.OnUpdateOIDC != nil {
		if err := w.cfg.OnUpdateOIDC(issuer, clientID, secretBytes); err != nil {
			http.Error(rw, "failed to update oidc config", http.StatusUnprocessableEntity)
			return
		}
	}

	w.mu.Lock()
	w.overview.OIDC = AdminOIDCInfo{
		Issuer:           issuer,
		ClientID:         clientID,
		PKCEEnforced:     true,
		SecretConfigured: len(secretBytes) > 0 || w.overview.OIDC.SecretConfigured,
		UpdatedAt:        time.Now().UTC().Format("2006-01-02 15:04 UTC"),
	}
	w.appendAuditLocked("operator", "oidc.update", clientID, "committed")
	w.mu.Unlock()

	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{"ok": true, "oidc": w.overview.OIDC})
}

// decodeJSONStringBytes decodes an optional JSON string token directly into a
// mutable byte slice without creating an immutable Go string containing the secret.
func decodeJSONStringBytes(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]byte, 0, len(raw)-2)
	end := len(raw) - 1
	for i := 1; i < end; i++ {
		c := raw[i]
		if c != '\\' {
			if c < 0x20 {
				clear(out)
				return nil, io.ErrUnexpectedEOF
			}
			out = append(out, c)
			continue
		}
		var err error
		out, i, err = appendJSONEscape(out, raw, i, end)
		if err != nil {
			clear(out)
			return nil, err
		}
	}
	return out, nil
}

func appendJSONEscape(out []byte, raw json.RawMessage, backslashIdx, end int) ([]byte, int, error) {
	idx := backslashIdx + 1
	if idx >= end {
		return out, idx, io.ErrUnexpectedEOF
	}
	if b, ok := simpleJSONEscapeByte(raw[idx]); ok {
		return append(out, b), idx, nil
	}
	if raw[idx] != 'u' {
		return out, idx, io.ErrUnexpectedEOF
	}
	r, err := decodeJSONUnicodeEscape(raw, idx, end)
	if err != nil {
		return out, idx, err
	}
	var enc [utf8.UTFMax]byte
	n := utf8.EncodeRune(enc[:], r)
	out = append(out, enc[:n]...)
	clear(enc[:])
	return out, idx + 4, nil
}

func simpleJSONEscapeByte(b byte) (byte, bool) {
	switch b {
	case '"', '\\', '/':
		return b, true
	case 'b':
		return '\b', true
	case 'f':
		return '\f', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	default:
		return 0, false
	}
}

func decodeJSONUnicodeEscape(raw json.RawMessage, uIdx, end int) (rune, error) {
	if uIdx+4 >= end {
		return 0, io.ErrUnexpectedEOF
	}
	var r rune
	for k := 1; k <= 4; k++ {
		hv, ok := hexNibble(raw[uIdx+k])
		if !ok {
			return 0, io.ErrUnexpectedEOF
		}
		r = (r << 4) | hv
	}
	return r, nil
}

func hexNibble(b byte) (rune, bool) {
	switch {
	case b >= '0' && b <= '9':
		return rune(b - '0'), true
	case b >= 'a' && b <= 'f':
		return rune(b-'a') + 10, true
	case b >= 'A' && b <= 'F':
		return rune(b-'A') + 10, true
	default:
		return 0, false
	}
}

func (w *AdminWebUI) handleNodeDecision(rw http.ResponseWriter, req *http.Request) {
	if _, err := w.requireSessionAndCSRF(req); err != nil {
		http.Error(rw, "authentication and csrf token required", http.StatusForbidden)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, maxAdminBodyBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxAdminBodyBytes {
		http.Error(rw, "invalid request body", http.StatusBadRequest)
		return
	}
	var payload struct {
		NodeID  string `json:"nodeId"`
		Approve bool   `json:"approve"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		http.Error(rw, "invalid json", http.StatusBadRequest)
		return
	}
	nodeID := strings.TrimSpace(payload.NodeID)
	if nodeID == "" {
		http.Error(rw, "nodeId is required", http.StatusBadRequest)
		return
	}
	if w.cfg.OnNodeDecision != nil {
		if err := w.cfg.OnNodeDecision(nodeID, payload.Approve); err != nil {
			http.Error(rw, "decision rejected", http.StatusUnprocessableEntity)
			return
		}
	}

	newStatus := "Revoked"
	action := "node.revoke"
	if payload.Approve {
		newStatus = "Active"
		action = "node.approve"
	}

	w.mu.Lock()
	w.applyNodeDecisionLocked(nodeID, newStatus, action, payload.Approve)
	w.mu.Unlock()

	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{"ok": true, "nodeId": nodeID, "status": newStatus})
}

func (w *AdminWebUI) applyNodeDecisionLocked(nodeID, newStatus, action string, approve bool) {
	for i := range w.overview.Nodes {
		if w.overview.Nodes[i].NodeID != nodeID {
			continue
		}
		prev := w.overview.Nodes[i].Status
		w.overview.Nodes[i].Status = newStatus
		w.overview.Nodes[i].LastSeen = "just now"
		if prev == "Pending" {
			w.updateMeshPendingLocked(w.overview.Nodes[i].MeshID, approve)
		}
		break
	}
	w.overview.Cluster.CommitOp++
	w.appendAuditLocked("operator", action, nodeID, "committed")
}

func (w *AdminWebUI) updateMeshPendingLocked(meshID string, approve bool) {
	for m := range w.overview.Meshes {
		if w.overview.Meshes[m].MeshID != meshID {
			continue
		}
		if w.overview.Meshes[m].Pending > 0 {
			w.overview.Meshes[m].Pending--
		}
		if approve {
			w.overview.Meshes[m].ActiveNodes++
		}
		w.overview.Meshes[m].Revision++
	}
}

func (w *AdminWebUI) createSessionLocked() (string, string, error) {
	w.pruneExpiredSessionsLocked()
	if len(w.sessions) >= maxAdminSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, s := range w.sessions {
			if oldestKey == "" || s.createdAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = s.createdAt
			}
		}
		if oldestKey != "" {
			delete(w.sessions, oldestKey)
		}
	}
	sidBytes := make([]byte, 32)
	csrfBytes := make([]byte, 24)
	if _, err := rand.Read(sidBytes); err != nil {
		return "", "", err
	}
	if _, err := rand.Read(csrfBytes); err != nil {
		return "", "", err
	}
	sid := hex.EncodeToString(sidBytes)
	csrf := hex.EncodeToString(csrfBytes)
	clear(sidBytes)
	clear(csrfBytes)
	now := time.Now()
	w.sessions[sid] = adminSession{
		csrfToken: csrf,
		createdAt: now,
		expiresAt: now.Add(w.cfg.SessionTTL),
	}
	return sid, csrf, nil
}

func (w *AdminWebUI) pruneExpiredSessionsLocked() {
	now := time.Now()
	for k, s := range w.sessions {
		if now.After(s.expiresAt) {
			delete(w.sessions, k)
		}
	}
}

func buildAdminCookie(name, value string, httpOnly, secure bool, maxAge int) *http.Cookie {
	c := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   true,
		MaxAge:   maxAge,
	}
	c.HttpOnly = httpOnly
	c.Secure = secure
	return c
}

func (w *AdminWebUI) setSessionCookies(rw http.ResponseWriter, sid, csrf string) {
	http.SetCookie(rw, buildAdminCookie(sessionCookieName, sid, true, w.cfg.SecureCookie, 0))
	http.SetCookie(rw, buildAdminCookie(csrfCookieName, csrf, false, w.cfg.SecureCookie, 0))
}

func (w *AdminWebUI) clearSessionCookies(rw http.ResponseWriter) {
	http.SetCookie(rw, buildAdminCookie(sessionCookieName, "", true, w.cfg.SecureCookie, -1))
	http.SetCookie(rw, buildAdminCookie(csrfCookieName, "", false, w.cfg.SecureCookie, -1))
}

func (w *AdminWebUI) hasValidSession(req *http.Request) bool {
	cookie, err := req.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pruneExpiredSessionsLocked()
	sess, ok := w.sessions[cookie.Value]
	return ok && time.Now().Before(sess.expiresAt)
}

func (w *AdminWebUI) verifyCSRFForLogin(req *http.Request) error {
	if cookie, err := req.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		_, reqErr := w.requireSessionAndCSRF(req)
		return reqErr
	}
	// Allow initial login if no session cookie exists yet.
	return nil
}

func (w *AdminWebUI) requireSessionAndCSRF(req *http.Request) (string, error) {
	cookie, err := req.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", http.ErrNoCookie
	}
	headerToken := req.Header.Get(csrfHeaderName)
	w.mu.Lock()
	w.pruneExpiredSessionsLocked()
	sess, ok := w.sessions[cookie.Value]
	w.mu.Unlock()
	if !ok || time.Now().After(sess.expiresAt) {
		return "", http.ErrNoCookie
	}
	if len(headerToken) == 0 || subtle.ConstantTimeCompare([]byte(headerToken), []byte(sess.csrfToken)) != 1 {
		return "", http.ErrNoCookie
	}
	return cookie.Value, nil
}

func (w *AdminWebUI) appendAuditLocked(actor, action, target, outcome string) {
	seq := w.nextAudit
	w.nextAudit++
	w.overview.Cluster.AuditEvents = seq
	entry := AdminAuditEntry{
		Seq:       seq,
		Timestamp: time.Now().UTC().Format("15:04:05 UTC"),
		Actor:     actor,
		Action:    action,
		Target:    target,
		Outcome:   outcome,
	}
	w.overview.AuditLog = append([]AdminAuditEntry{entry}, w.overview.AuditLog...)
	if len(w.overview.AuditLog) > 50 {
		w.overview.AuditLog = w.overview.AuditLog[:50]
	}
}

func (w *AdminWebUI) cloneOverviewLocked() AdminOverview {
	out := w.overview
	out.Replicas = append([]AdminReplicaInfo(nil), w.overview.Replicas...)
	out.Meshes = append([]AdminMeshInfo(nil), w.overview.Meshes...)
	out.Nodes = append([]AdminNodeInfo(nil), w.overview.Nodes...)
	out.PreAuthKeys = append([]AdminPreAuthInfo(nil), w.overview.PreAuthKeys...)
	out.Policies = append([]AdminPolicyRule(nil), w.overview.Policies...)
	out.AuditLog = append([]AdminAuditEntry(nil), w.overview.AuditLog...)
	return out
}

func defaultAdminOverview() AdminOverview {
	return AdminOverview{
		Cluster: AdminClusterHealth{
			ClusterID:       "cluster-01",
			Status:          "Quorum healthy",
			PrimaryID:       "replica-0",
			QuorumReady:     3,
			QuorumTotal:     3,
			View:            14,
			CommitOp:        48920,
			PolicyEpoch:     42,
			MedianRTTMillis: "1.4",
			AuditSink:       "Async SQLite",
			AuditEvents:     12840,
			AuditDropped:    0,
			RootCAOffline:   true,
		},
		Replicas: []AdminReplicaInfo{
			{ReplicaID: "replica-0", Role: "Primary", Address: "10.10.0.10:443", View: 14, CommitOp: 48920, LagOps: 0, Freshness: "Fresh"},
			{ReplicaID: "replica-1", Role: "Standby", Address: "10.10.0.11:443", View: 14, CommitOp: 48920, LagOps: 0, Freshness: "Fresh"},
			{ReplicaID: "replica-2", Role: "Standby", Address: "10.10.0.12:443", View: 14, CommitOp: 48919, LagOps: 1, Freshness: "Fresh"},
		},
		Meshes: []AdminMeshInfo{
			{MeshID: "mesh-prod-core", IPv4CIDR: "10.240.0.0/16", IPv6CIDR: "fd11:2233:4455::/48", ActiveNodes: 11, Pending: 2, Revision: 1408, CryptoSuite: "P-521 + ML-KEM-1024"},
			{MeshID: "mesh-edge-lab", IPv4CIDR: "10.241.0.0/16", IPv6CIDR: "fd11:2233:4456::/48", ActiveNodes: 4, Pending: 0, Revision: 312, CryptoSuite: "X448 + sntrup1277"},
		},
		Nodes: []AdminNodeInfo{
			{NodeID: "nd-9f3a8c12e0b4", Hostname: "edge-gw-east-01", MeshID: "mesh-prod-core", MeshIP: "10.240.0.11", Tags: []string{"tag:gateway", "tag:exit"}, Status: "Pending", LastSeen: "2m ago"},
			{NodeID: "nd-4b71d0e8a5c9", Hostname: "worker-gpu-07", MeshID: "mesh-prod-core", MeshIP: "10.240.0.42", Tags: []string{"tag:compute"}, Status: "Pending", LastSeen: "6m ago"},
			{NodeID: "nd-1c8e2a7f9011", Hostname: "ctrl-relay-us1", MeshID: "mesh-prod-core", MeshIP: "10.240.0.2", Tags: []string{"tag:relay", "tag:core"}, Status: "Active", LastSeen: "4s ago"},
			{NodeID: "nd-7e44b912cc03", Hostname: "db-primary-01", MeshID: "mesh-prod-core", MeshIP: "10.240.0.15", Tags: []string{"tag:database"}, Status: "Active", LastSeen: "9s ago"},
			{NodeID: "nd-88a1f003de22", Hostname: "lab-sensor-04", MeshID: "mesh-edge-lab", MeshIP: "10.241.0.19", Tags: []string{"tag:lab"}, Status: "Active", LastSeen: "18s ago"},
		},
		PreAuthKeys: []AdminPreAuthInfo{
			{KeyID: "pak-7c41e9a2", MeshID: "mesh-prod-core", Tags: "tag:compute", Scope: "ephemeral, single-use", ExpiresAt: "2026-12-28 00:00 UTC", Status: "Active"},
			{KeyID: "pak-3a08b5f1", MeshID: "mesh-edge-lab", Tags: "tag:lab, tag:sensor", Scope: "reusable, 24h TTL", ExpiresAt: "2026-12-27 18:00 UTC", Status: "Active"},
		},
		Policies: []AdminPolicyRule{
			{RuleID: "pol-01", MeshID: "mesh-prod-core", Source: "tag:gateway", Target: "tag:compute", Ports: "tcp/443", Action: "Allow", Epoch: 42},
			{RuleID: "pol-02", MeshID: "mesh-prod-core", Source: "tag:compute", Target: "tag:database", Ports: "tcp/5432", Action: "Allow", Epoch: 42},
			{RuleID: "pol-03", MeshID: "mesh-edge-lab", Source: "tag:lab", Target: "tag:lab", Ports: "tcp/8080, icmp", Action: "Allow", Epoch: 42},
		},
		OIDC: AdminOIDCInfo{
			Issuer:           "https://idp.internal.example/realms/ivmesh",
			ClientID:         "ivmesh-control-enroll",
			PKCEEnforced:     true,
			SecretConfigured: true,
			UpdatedAt:        "2026-12-26 22:15 UTC",
		},
		AuditLog: []AdminAuditEntry{
			{Seq: 12840, Timestamp: "00:28:11 UTC", Actor: "quorum-signer", Action: "policy.seal", Target: "epoch-42 (ML-DSA-87+Ed448)", Outcome: "committed"},
			{Seq: 12839, Timestamp: "00:24:03 UTC", Actor: "enroll-oidc", Action: "node.pending", Target: "nd-9f3a8c12e0b4", Outcome: "queued"},
			{Seq: 12838, Timestamp: "00:19:47 UTC", Actor: "replica-0", Action: "crl.publish", Target: "mesh-prod-core rev-1408", Outcome: "committed"},
			{Seq: 12837, Timestamp: "00:11:22 UTC", Actor: "operator", Action: "preauth.create", Target: "pak-7c41e9a2", Outcome: "committed"},
		},
	}
}
