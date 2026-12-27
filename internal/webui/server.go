package webui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

//go:embed assets/*
var embeddedAssets embed.FS

const (
	sessionCookieName = "ivmesh_session"
	csrfHeaderName    = "X-IVMesh-CSRF"
	maxSecretBodySize = 4096
	maxPendingNonces  = 64
	maxActiveSessions = 64
	strictCSPHeader   = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
)

var (
	ErrNonLoopbackAddress = errors.New("webui: bind address must be strictly loopback (127.0.0.1 or ::1)")
	ErrTooManyNonces      = errors.New("webui: pending launch nonce capacity exceeded")
)

// SecretHandlers receives raw secret byte slices submitted by the WebUI.
// The WebUI server wipes the slice with clear() immediately after each callback returns.
type SecretHandlers struct {
	OnUnlockKeyStore func(passphrase []byte) error
	OnPreAuthKey     func(key []byte) error
	OnManualPSK      func(psk []byte) error
	OnStatus         func() (any, error)
}

// Config configures the loopback WebUI server.
type Config struct {
	// ListenAddr must be a loopback host:port (defaults to "127.0.0.1:0").
	ListenAddr string
	// NonceTTL bounds how long a single-use launch nonce stays valid (defaults to 60s).
	NonceTTL time.Duration
	// SessionTTL bounds how long a session cookie remains valid (defaults to 30m).
	SessionTTL time.Duration
	// Handlers wires secret submission callbacks.
	Handlers SecretHandlers
}

type launchNonce struct {
	expiresAt time.Time
}

type sessionRecord struct {
	csrfToken string
	expiresAt time.Time
}

// Server implements the loopback WebUI server with single-use launch nonces,
// HttpOnly + SameSite=Strict cookies, Host/Origin/Sec-Fetch-Site validation, and strict CSP.
type Server struct {
	cfg          Config
	allowedHosts map[string]struct{}
	indexTmpl    *template.Template
	staticFS     http.Handler

	mu       sync.Mutex
	nonces   map[string]launchNonce
	sessions map[string]sessionRecord
	nowFunc  func() time.Time
}

// NewServer constructs a loopback WebUI server bound to allowedHost
// (e.g. "127.0.0.1:43123" or "[::1]:43123").
func NewServer(allowedHost string, cfg Config) (*Server, error) {
	if err := validateLoopbackHostPort(allowedHost); err != nil {
		return nil, err
	}
	if cfg.NonceTTL <= 0 {
		cfg.NonceTTL = 60 * time.Second
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 30 * time.Minute
	}

	tmpl, err := template.ParseFS(embeddedAssets, "assets/index.html")
	if err != nil {
		return nil, fmt.Errorf("webui: parse index template: %w", err)
	}
	sub, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:          cfg,
		allowedHosts: map[string]struct{}{allowedHost: {}},
		indexTmpl:    tmpl,
		staticFS:     http.FileServer(http.FS(sub)),
		nonces:       make(map[string]launchNonce),
		sessions:     make(map[string]sessionRecord),
		nowFunc:      time.Now,
	}
	return s, nil
}

// ListenAndServe binds a loopback TCP listener and configures the WebUI HTTP server.
func ListenAndServe(cfg Config) (*Server, net.Listener, *http.Server, error) {
	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if err := validateLoopbackHostPort(addr); err != nil {
		return nil, nil, nil, err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, nil, err
	}
	srv, err := NewServer(ln.Addr().String(), cfg)
	if err != nil {
		_ = ln.Close()
		return nil, nil, nil, err
	}
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv, ln, httpSrv, nil
}

// IssueLaunchNonce creates a single-use 256-bit launch nonce valid for NonceTTL.
// Opening http://<host>/auth/launch?nonce=<nonce> consumes it immediately and sets
// an HttpOnly; SameSite=Strict session cookie before redirecting to /.
func (s *Server) IssueLaunchNonce() (string, error) {
	tok, err := randomToken(32)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.pruneExpiredLocked()
	if len(s.nonces) >= maxPendingNonces {
		s.mu.Unlock()
		return "", ErrTooManyNonces
	}
	s.nonces[tok] = launchNonce{expiresAt: s.nowFunc().Add(s.cfg.NonceTTL)}
	s.mu.Unlock()
	return tok, nil
}

// Handler returns the http.Handler with Host, Origin, Sec-Fetch-Site, and CSP checks active.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/launch", s.handleLaunch)
	mux.HandleFunc("GET /favicon.ico", s.handleFavicon)
	mux.HandleFunc("GET /", s.handleIndex)
	mux.HandleFunc("GET /static/", s.handleStatic)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/unlock", s.handleSecretSubmit(s.cfg.Handlers.OnUnlockKeyStore))
	mux.HandleFunc("POST /api/preauth", s.handleSecretSubmit(s.cfg.Handlers.OnPreAuthKey))
	mux.HandleFunc("POST /api/psk", s.handleSecretSubmit(s.cfg.Handlers.OnManualPSK))
	mux.HandleFunc("POST /api/logout", s.handleLogout)

	return s.securityMiddleware(mux)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always emit strict security headers.
		w.Header().Set("Content-Security-Policy", strictCSPHeader)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
		w.Header().Set("Pragma", "no-cache")

		// Strict Host validation against exact loopback host:port (blocks DNS rebinding).
		if _, ok := s.allowedHosts[r.Host]; !ok {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}

		// Strict Sec-Fetch-Site validation.
		fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
		if fetchSite != "" {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				if fetchSite != "same-origin" && fetchSite != "none" {
					http.Error(w, "forbidden cross-site request", http.StatusForbidden)
					return
				}
			} else if fetchSite != "same-origin" {
				http.Error(w, "forbidden cross-site mutation", http.StatusForbidden)
				return
			}
		}

		// Strict Origin validation (required on non-GET/HEAD if present, and rejects mismatches on all methods).
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		expectedOrigin := "http://" + r.Host
		if origin != "" && origin != expectedOrigin {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && origin == "" && fetchSite != "same-origin" {
			http.Error(w, "missing origin or same-origin fetch metadata", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleLaunch(w http.ResponseWriter, r *http.Request) {
	nonce := r.URL.Query().Get("nonce")
	if nonce == "" {
		http.Error(w, "missing launch nonce", http.StatusUnauthorized)
		return
	}

	s.mu.Lock()
	s.pruneExpiredLocked()
	rec, ok := s.nonces[nonce]
	if ok {
		delete(s.nonces, nonce) // Single-use: consume immediately.
	}
	s.mu.Unlock()

	if !ok || s.nowFunc().After(rec.expiresAt) {
		http.Error(w, "invalid or expired launch nonce", http.StatusUnauthorized)
		return
	}

	sessID, err := randomToken(32)
	if err != nil {
		http.Error(w, "session generation error", http.StatusInternalServerError)
		return
	}
	csrfTok, err := randomToken(24)
	if err != nil {
		http.Error(w, "csrf generation error", http.StatusInternalServerError)
		return
	}

	s.mu.Lock()
	s.pruneExpiredLocked()
	if len(s.sessions) >= maxActiveSessions {
		s.mu.Unlock()
		http.Error(w, "too many active sessions", http.StatusServiceUnavailable)
		return
	}
	s.sessions[sessID] = sessionRecord{
		csrfToken: csrfTok,
		expiresAt: s.nowFunc().Add(s.cfg.SessionTTL),
	}
	s.mu.Unlock()

	// Loopback (127.0.0.1 / ::1) is a Secure Context per RFC 6265bis, so Secure cookies
	// work on local HTTP while ensuring the cookie is never transmitted over non-trustworthy origins.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
	})
	// Redirect to / so the launch nonce never persists in the URL bar or history.
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) requireSession(r *http.Request, checkCSRF bool) (sessionRecord, string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return sessionRecord{}, "", false
	}
	s.mu.Lock()
	s.pruneExpiredLocked()
	rec, ok := s.sessions[c.Value]
	s.mu.Unlock()
	if !ok || s.nowFunc().After(rec.expiresAt) {
		return sessionRecord{}, "", false
	}
	if checkCSRF {
		got := r.Header.Get(csrfHeaderName)
		if len(got) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(rec.csrfToken)) != 1 {
			return sessionRecord{}, "", false
		}
	}
	return rec, c.Value, true
}

func (s *Server) handleFavicon(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	rec, _, ok := s.requireSession(r, false)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.indexTmpl.Execute(w, struct{ CSRFToken string }{CSRFToken: rec.csrfToken})
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireSession(r, false); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	http.StripPrefix("/static/", s.staticFS).ServeHTTP(w, r)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireSession(r, false); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var payload any = map[string]any{"status": "ok"}
	if s.cfg.Handlers.OnStatus != nil {
		st, err := s.cfg.Handlers.OnStatus()
		if err != nil {
			http.Error(w, "status error", http.StatusInternalServerError)
			return
		}
		payload = st
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *Server) handleSecretSubmit(cb func([]byte) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := s.requireSession(r, true); !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var buf [maxSecretBodySize + 1]byte
		defer clear(buf[:])
		n, err := readIntoFixedBuffer(r.Body, buf[:])
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		if n == 0 || n > maxSecretBodySize {
			http.Error(w, "invalid secret length", http.StatusBadRequest)
			return
		}
		if cb != nil {
			if err := cb(buf[:n]); err != nil {
				http.Error(w, "handler rejected secret", http.StatusUnprocessableEntity)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func readIntoFixedBuffer(r io.Reader, dst []byte) (int, error) {
	total := 0
	for total < len(dst) {
		n, err := r.Read(dst[total:])
		total += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
	}
	return total, nil
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	_, sessID, ok := s.requireSession(r, true)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	s.mu.Lock()
	delete(s.sessions, sessID)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) pruneExpiredLocked() {
	now := s.nowFunc()
	for k, v := range s.nonces {
		if now.After(v.expiresAt) {
			delete(s.nonces, k)
		}
	}
	for k, v := range s.sessions {
		if now.After(v.expiresAt) {
			delete(s.sessions, k)
		}
	}
}

func validateLoopbackHostPort(hostPort string) error {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil || port == "" {
		return fmt.Errorf("%w: %q", ErrNonLoopbackAddress, hostPort)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return fmt.Errorf("%w: %q", ErrNonLoopbackAddress, hostPort)
	}
	return nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	defer clear(b)
	return base64.RawURLEncoding.EncodeToString(b), nil
}
