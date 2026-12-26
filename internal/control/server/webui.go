package server

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"
)

//go:embed static/*
var webUIStaticFS embed.FS

const (
	sessionCookieName = "ivmesh_admin_session"
	csrfCookieName    = "ivmesh_csrf"
	csrfHeaderName    = "X-CSRF-Token"
	adminCSP          = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

// AdminWebUIConfig configures the isolated Admin WebUI listener.
type AdminWebUIConfig struct {
	AllowedHosts []string
	SecureCookie bool
	LaunchNonce  string
	SessionTTL   time.Duration
	LoginCheck   func(secret []byte) bool
}

type adminSession struct {
	csrfToken string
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
}

// NewAdminWebUI builds an AdminWebUI HTTP handler with hardened browser headers.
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
	return &AdminWebUI{
		cfg:         cfg,
		staticFS:    http.FileServer(http.FS(sub)),
		launchNonce: nonce,
		sessions:    make(map[string]adminSession),
	}, nil
}

// LaunchNonce returns the single-use bootstrap nonce for /auth/nonce.
func (w *AdminWebUI) LaunchNonce() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.launchNonce
}

// Handler returns the hardened http.Handler for the Admin WebUI listener.
func (w *AdminWebUI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/nonce", w.handleNonceExchange)
	mux.HandleFunc("POST /api/v1/login", w.handleLogin)
	mux.HandleFunc("GET /api/v1/health", w.handleHealth)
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
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("X-Frame-Options", "DENY")

		if !w.hostAllowed(req.Host) {
			http.Error(rw, "forbidden host", http.StatusForbidden)
			return
		}
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			if !w.originAllowed(req) {
				http.Error(rw, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(rw, req)
	})
}

func (w *AdminWebUI) hostAllowed(host string) bool {
	if len(w.cfg.AllowedHosts) == 0 {
		return strings.HasPrefix(host, "127.0.0.1:") ||
			host == "127.0.0.1" ||
			strings.HasPrefix(host, "[::1]:") ||
			host == "[::1]" ||
			strings.HasPrefix(host, "localhost:") ||
			host == "localhost"
	}
	for _, allowed := range w.cfg.AllowedHosts {
		if strings.EqualFold(host, allowed) {
			return true
		}
	}
	return false
}

func (w *AdminWebUI) originAllowed(req *http.Request) bool {
	if sfs := req.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	origin := req.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if strings.HasPrefix(origin, "http://"+req.Host) || strings.HasPrefix(origin, "https://"+req.Host) {
		return true
	}
	return false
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
	w.mu.Unlock()
	if err != nil {
		http.Error(rw, "session error", http.StatusInternalServerError)
		return
	}
	w.setSessionCookies(rw, sid, csrf)
	http.Redirect(rw, req, "/", http.StatusSeeOther)
}

func (w *AdminWebUI) handleLogin(rw http.ResponseWriter, req *http.Request) {
	if err := w.verifyCSRF(req); err != nil {
		http.Error(rw, "csrf verification failed", http.StatusForbidden)
		return
	}
	secret, err := io.ReadAll(io.LimitReader(req.Body, 4096))
	if err != nil {
		http.Error(rw, "read error", http.StatusBadRequest)
		return
	}
	defer clear(secret)
	if w.cfg.LoginCheck != nil && !w.cfg.LoginCheck(secret) {
		http.Error(rw, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.mu.Lock()
	sid, csrf, err := w.createSessionLocked()
	w.mu.Unlock()
	if err != nil {
		http.Error(rw, "session error", http.StatusInternalServerError)
		return
	}
	w.setSessionCookies(rw, sid, csrf)
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{"ok": true})
}

func (w *AdminWebUI) handleHealth(rw http.ResponseWriter, _ *http.Request) {
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(map[string]any{"status": "ok"})
}

func (w *AdminWebUI) createSessionLocked() (string, string, error) {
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
	w.sessions[sid] = adminSession{
		csrfToken: csrf,
		expiresAt: time.Now().Add(w.cfg.SessionTTL),
	}
	return sid, csrf, nil
}

func (w *AdminWebUI) setSessionCookies(rw http.ResponseWriter, sid, csrf string) {
	http.SetCookie(rw, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   w.cfg.SecureCookie,
	})
	http.SetCookie(rw, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrf,
		Path:     "/",
		HttpOnly: false,
		SameSite: http.SameSiteStrictMode,
		Secure:   w.cfg.SecureCookie,
	})
}

func (w *AdminWebUI) verifyCSRF(req *http.Request) error {
	cookie, err := req.Cookie(sessionCookieName)
	if err != nil {
		// Allow initial login if no session cookie exists yet.
		return nil
	}
	headerToken := req.Header.Get(csrfHeaderName)
	w.mu.Lock()
	sess, ok := w.sessions[cookie.Value]
	w.mu.Unlock()
	if !ok || time.Now().After(sess.expiresAt) {
		return http.ErrNoCookie
	}
	if subtle.ConstantTimeCompare([]byte(headerToken), []byte(sess.csrfToken)) != 1 {
		return http.ErrNoCookie
	}
	return nil
}
