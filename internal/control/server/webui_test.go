package server

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminWebUISecurityAndVirtualKeyboard(t *testing.T) {
	ui, err := NewAdminWebUI(AdminWebUIConfig{
		AllowedHosts: []string{"127.0.0.1:8443"},
		SecureCookie: false,
		LoginCheck: func(secret []byte) bool {
			return bytes.Equal(secret, []byte("super-secret"))
		},
	})
	if err != nil {
		t.Fatalf("NewAdminWebUI: %v", err)
	}
	h := ui.Handler()

	// Bad Host must be rejected.
	badHostReq := httptest.NewRequest(http.MethodGet, "http://evil.example/", nil)
	badHostRec := httptest.NewRecorder()
	h.ServeHTTP(badHostRec, badHostReq)
	if badHostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Host, got %d", badHostRec.Code)
	}

	// Root HTML must include CSP and virtual keyboard toggle hooks.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for root, got %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("missing strict CSP header: %q", csp)
	}
	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(string(body), "vkb-toggle") || !strings.Contains(string(body), "vkb-auto-shuffle") {
		t.Fatal("missing virtual keyboard controls in Admin WebUI HTML")
	}

	// Single-use launch nonce exchange.
	nonce := ui.LaunchNonce()
	nReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/auth/nonce?nonce="+nonce, nil)
	nRec := httptest.NewRecorder()
	h.ServeHTTP(nRec, nReq)
	if nRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid nonce, got %d", nRec.Code)
	}
	cookies := nRec.Result().Cookies()
	var hasSession bool
	var sessCookie, csrfCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == sessionCookieName {
			hasSession = c.HttpOnly && c.SameSite == http.SameSiteStrictMode
			sessCookie = c
		}
		if c.Name == csrfCookieName {
			csrfCookie = c
		}
	}
	if !hasSession || sessCookie == nil || csrfCookie == nil {
		t.Fatal("expected HttpOnly SameSite=Strict session cookie and CSRF cookie")
	}

	// Reuse of nonce must fail.
	nRec2 := httptest.NewRecorder()
	h.ServeHTTP(nRec2, nReq)
	if nRec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed nonce, got %d", nRec2.Code)
	}

	// Login without CSRF header must fail when session cookie present.
	loginBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("super-secret")))
	loginBad.AddCookie(sessCookie)
	loginBadRec := httptest.NewRecorder()
	h.ServeHTTP(loginBadRec, loginBad)
	if loginBadRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing CSRF token, got %d", loginBadRec.Code)
	}

	// Login with valid CSRF header succeeds.
	loginOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("super-secret")))
	loginOK.AddCookie(sessCookie)
	loginOK.Header.Set(csrfHeaderName, csrfCookie.Value)
	loginOK.Header.Set("Origin", "http://127.0.0.1:8443")
	loginOKRec := httptest.NewRecorder()
	h.ServeHTTP(loginOKRec, loginOK)
	if loginOKRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", loginOKRec.Code)
	}

	// Cross-origin POST rejected.
	xOrg := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("super-secret")))
	xOrg.Header.Set("Origin", "http://evil.example")
	xOrgRec := httptest.NewRecorder()
	h.ServeHTTP(xOrgRec, xOrg)
	if xOrgRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got %d", xOrgRec.Code)
	}

	// Static app.js must contain 95-slot ANSI bijection and zeroing logic.
	jsReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/static/app.js", nil)
	jsRec := httptest.NewRecorder()
	h.ServeHTTP(jsRec, jsReq)
	if jsRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for app.js, got %d", jsRec.Code)
	}
	jsBody, _ := io.ReadAll(jsRec.Body)
	for _, needle := range []string{"SLOT_COUNT = 95", "Uint8Array", "fill(0)", "isComposing", "readonly", "inputmode"} {
		if !strings.Contains(string(jsBody), needle) {
			t.Fatalf("app.js missing required virtual keyboard primitive %q", needle)
		}
	}
}
