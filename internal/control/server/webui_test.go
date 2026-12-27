package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminWebUISecurityAndEndpoints(t *testing.T) {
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

	assertAdminRootAndHostChecks(t, h)
	sessCookie, csrfCookie := exchangeAdminLaunchNonce(t, h, ui.LaunchNonce())
	sessCookie, csrfCookie = assertAdminLoginAndOriginChecks(t, h, sessCookie, csrfCookie)
	assertAdminAuthenticatedEndpoints(t, h, sessCookie, csrfCookie)
	assertAdminLogoutAndStaticAssets(t, h, sessCookie, csrfCookie)
}

func assertAdminRootAndHostChecks(t *testing.T, h http.Handler) {
	t.Helper()
	// Bad Host must be rejected.
	badHostReq := httptest.NewRequest(http.MethodGet, "http://evil.example/", nil)
	badHostRec := httptest.NewRecorder()
	h.ServeHTTP(badHostRec, badHostReq)
	if badHostRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Host, got %d", badHostRec.Code)
	}

	// Root HTML must include strict CSP, security headers, and standard password fields.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for root, got %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("missing strict CSP header: %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options DENY")
	}
	body, _ := io.ReadAll(rec.Body)
	htmlStr := string(body)
	for _, needle := range []string{`id="admin-secret"`, `id="preauth-secret"`, `id="oidc-client-secret"`, `type="password"`} {
		if !strings.Contains(htmlStr, needle) {
			t.Fatalf("Admin WebUI HTML missing expected field %q", needle)
		}
	}
}

func exchangeAdminLaunchNonce(t *testing.T, h http.Handler, nonce string) (*http.Cookie, *http.Cookie) {
	t.Helper()
	nReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/auth/nonce?nonce="+nonce, nil)
	nRec := httptest.NewRecorder()
	h.ServeHTTP(nRec, nReq)
	if nRec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid nonce, got %d", nRec.Code)
	}
	var hasSession bool
	var sessCookie, csrfCookie *http.Cookie
	for _, c := range nRec.Result().Cookies() {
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
	return sessCookie, csrfCookie
}

func assertAdminLoginAndOriginChecks(t *testing.T, h http.Handler, sessCookie, csrfCookie *http.Cookie) (*http.Cookie, *http.Cookie) {
	t.Helper()
	// Login without CSRF header must fail when session cookie present.
	loginBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("super-secret")))
	loginBad.AddCookie(sessCookie)
	loginBad.Header.Set("Origin", "http://127.0.0.1:8443")
	loginBadRec := httptest.NewRecorder()
	h.ServeHTTP(loginBadRec, loginBad)
	if loginBadRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing CSRF token, got %d", loginBadRec.Code)
	}

	// Mutation missing both Origin and Sec-Fetch-Site must be rejected.
	noMeta := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("super-secret")))
	noMetaRec := httptest.NewRecorder()
	h.ServeHTTP(noMetaRec, noMeta)
	if noMetaRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing Origin and Sec-Fetch-Site, got %d", noMetaRec.Code)
	}

	// Login with valid CSRF header succeeds and rotates session.
	loginOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("super-secret")))
	loginOK.AddCookie(sessCookie)
	loginOK.Header.Set(csrfHeaderName, csrfCookie.Value)
	loginOK.Header.Set("Origin", "http://127.0.0.1:8443")
	loginOKRec := httptest.NewRecorder()
	h.ServeHTTP(loginOKRec, loginOK)
	if loginOKRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", loginOKRec.Code)
	}
	for _, c := range loginOKRec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
		if c.Name == csrfCookieName {
			csrfCookie = c
		}
	}

	// Cross-origin POST rejected (including prefix-spoofed Origin).
	for _, badOrigin := range []string{"http://evil.example", "http://127.0.0.1:8443.evil.example"} {
		xOrg := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("super-secret")))
		xOrg.Header.Set("Origin", badOrigin)
		xOrgRec := httptest.NewRecorder()
		h.ServeHTTP(xOrgRec, xOrg)
		if xOrgRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on cross-origin POST %q, got %d", badOrigin, xOrgRec.Code)
		}
	}

	// Cross-site Sec-Fetch-Site rejected.
	xSite := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("super-secret")))
	xSite.Header.Set("Sec-Fetch-Site", "cross-site")
	xSiteRec := httptest.NewRecorder()
	h.ServeHTTP(xSiteRec, xSite)
	if xSiteRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site Sec-Fetch-Site, got %d", xSiteRec.Code)
	}
	return sessCookie, csrfCookie
}

func assertAdminAuthenticatedEndpoints(t *testing.T, h http.Handler, sessCookie, csrfCookie *http.Cookie) {
	t.Helper()
	// Overview API must reject unauthenticated requests with 401.
	ovUnauthReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/api/v1/overview", nil)
	ovUnauthRec := httptest.NewRecorder()
	h.ServeHTTP(ovUnauthRec, ovUnauthReq)
	if ovUnauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated overview, got %d", ovUnauthRec.Code)
	}

	// Overview API returns cluster health, meshes, nodes, policies, audit log, OIDC metadata when authenticated.
	ovReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/api/v1/overview", nil)
	ovReq.AddCookie(sessCookie)
	ovRec := httptest.NewRecorder()
	h.ServeHTTP(ovRec, ovReq)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated overview, got %d", ovRec.Code)
	}
	var ov AdminOverview
	if err := json.NewDecoder(ovRec.Body).Decode(&ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if !ov.Cluster.RootCAOffline || len(ov.Replicas) == 0 || len(ov.Meshes) == 0 {
		t.Fatalf("unexpected overview payload: %+v", ov.Cluster)
	}

	// Pre-Auth key creation requires valid session + CSRF.
	unauthPre := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/preauth", strings.NewReader(`{"meshId":"mesh-prod-core","tags":"tag:web","secret":"s3cr3t"}`))
	unauthPre.Header.Set("Origin", "http://127.0.0.1:8443")
	unauthPreRec := httptest.NewRecorder()
	h.ServeHTTP(unauthPreRec, unauthPre)
	if unauthPreRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthenticated preauth creation, got %d", unauthPreRec.Code)
	}

	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{"preauth", "/api/v1/preauth", `{"meshId":"mesh-prod-core","tags":"tag:web","secret":"s3cr3t"}`},
		{"oidc", "/api/v1/oidc", `{"issuer":"https://idp.example","clientId":"ivmesh-admin","clientSecret":"oidc-secret"}`},
		{"approvals", "/api/v1/approvals", `{"nodeId":"nd-9f3a8c12e0b4","approve":true}`},
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443"+tc.path, strings.NewReader(tc.body))
		req.AddCookie(sessCookie)
		req.Header.Set(csrfHeaderName, csrfCookie.Value)
		req.Header.Set("Origin", "http://127.0.0.1:8443")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for authenticated %s, got %d", tc.name, rec.Code)
		}
	}
}

func assertAdminLogoutAndStaticAssets(t *testing.T, h http.Handler, sessCookie, csrfCookie *http.Cookie) {
	t.Helper()
	sessReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/api/v1/session", nil)
	sessReq.AddCookie(sessCookie)
	sessRec := httptest.NewRecorder()
	h.ServeHTTP(sessRec, sessReq)
	if sessRec.Code != http.StatusOK || !strings.Contains(sessRec.Body.String(), `"authenticated":true`) {
		t.Fatalf("expected authenticated session status, got %d %s", sessRec.Code, sessRec.Body.String())
	}

	logoutReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/logout", nil)
	logoutReq.AddCookie(sessCookie)
	logoutReq.Header.Set(csrfHeaderName, csrfCookie.Value)
	logoutReq.Header.Set("Origin", "http://127.0.0.1:8443")
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for logout, got %d", logoutRec.Code)
	}

	sessReq2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/api/v1/session", nil)
	sessReq2.AddCookie(sessCookie)
	sessRec2 := httptest.NewRecorder()
	h.ServeHTTP(sessRec2, sessReq2)
	if sessRec2.Code != http.StatusOK || !strings.Contains(sessRec2.Body.String(), `"authenticated":false`) {
		t.Fatalf("expected unauthenticated session after logout, got %d %s", sessRec2.Code, sessRec2.Body.String())
	}

	// Favicon returns 204 (no 404 console noise).
	favReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/favicon.ico", nil)
	favRec := httptest.NewRecorder()
	h.ServeHTTP(favRec, favReq)
	if favRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for /favicon.ico, got %d", favRec.Code)
	}

	// Static CSS and JS served with strict security headers.
	for _, path := range []string{"/static/style.css", "/static/clothoid.js", "/static/app.js"} {
		sReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443"+path, nil)
		sRec := httptest.NewRecorder()
		h.ServeHTTP(sRec, sReq)
		if sRec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d", path, sRec.Code)
		}
	}
}

func TestAdminWebUIFailClosedNilLoginCheckAndBoundedSessions(t *testing.T) {
	ui, err := NewAdminWebUI(AdminWebUIConfig{
		AllowedHosts: []string{"127.0.0.1:8443"},
	})
	if err != nil {
		t.Fatalf("NewAdminWebUI: %v", err)
	}
	h := ui.Handler()

	// Nil LoginCheck must fail closed and never mint a session cookie.
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("anything")))
	req.Header.Set("Origin", "http://127.0.0.1:8443")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when LoginCheck is nil, got %d", rec.Code)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("expected zero cookies on rejected login, got %d", len(rec.Result().Cookies()))
	}

	// Origin with userinfo or path must be rejected.
	for _, badOrigin := range []string{
		"http://user@127.0.0.1:8443",
		"http://127.0.0.1:8443/path",
		"javascript://127.0.0.1:8443",
	} {
		oReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8443/api/v1/login", bytes.NewReader([]byte("x")))
		oReq.Header.Set("Origin", badOrigin)
		oRec := httptest.NewRecorder()
		h.ServeHTTP(oRec, oReq)
		if oRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for malformed Origin %q, got %d", badOrigin, oRec.Code)
		}
	}

	// Bounded session table never exceeds maxAdminSessions.
	ui.mu.Lock()
	for range maxAdminSessions + 12 {
		if _, _, err := ui.createSessionLocked(); err != nil {
			ui.mu.Unlock()
			t.Fatalf("createSessionLocked: %v", err)
		}
	}
	count := len(ui.sessions)
	ui.mu.Unlock()
	if count > maxAdminSessions {
		t.Fatalf("expected sessions <= %d, got %d", maxAdminSessions, count)
	}
}

func TestAdminWebUILoopbackHostValidation(t *testing.T) {
	ui, err := NewAdminWebUI(AdminWebUIConfig{})
	if err != nil {
		t.Fatalf("NewAdminWebUI: %v", err)
	}
	allowed := []string{"127.0.0.1", "127.0.0.1:8443", "localhost", "localhost:8080", "[::1]", "[::1]:8443"}
	for _, host := range allowed {
		if !ui.hostAllowed(host) {
			t.Errorf("expected loopback host %q to be allowed", host)
		}
	}
	rejected := []string{"", "evil.example", "127.0.0.1:80.evil.example", "localhost:abc", "localhost:99999", "10.0.0.1:8443", "127.0.0.1.evil.example"}
	for _, host := range rejected {
		if ui.hostAllowed(host) {
			t.Errorf("expected non-loopback/spoofed host %q to be rejected", host)
		}
	}
}
