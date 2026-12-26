package webui

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestWebUISecurityHeadersNonceCookieAndSecretFlow(t *testing.T) {
	const host = "127.0.0.1:43210"
	var gotUnlock, gotPreAuth, gotPSK []byte
	srv, err := NewServer(host, Config{
		Handlers: SecretHandlers{
			OnUnlockKeyStore: func(passphrase []byte) error {
				gotUnlock = append([]byte(nil), passphrase...)
				return nil
			},
			OnPreAuthKey: func(key []byte) error {
				gotPreAuth = append([]byte(nil), key...)
				return nil
			},
			OnManualPSK: func(psk []byte) error {
				gotPSK = append([]byte(nil), psk...)
				return nil
			},
			OnStatus: func() (any, error) {
				return map[string]any{
					"connected":     true,
					"daemonVersion": "0.1.0-test",
					"meshCount":     2,
				}, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	h := srv.Handler()

	// Reject non-loopback bind addresses.
	if _, err := NewServer("0.0.0.0:8080", Config{}); err == nil {
		t.Fatalf("expected non-loopback host to be rejected")
	}

	// 1. Host header DNS rebinding check.
	reqBadHost := httptest.NewRequest(http.MethodGet, "http://evil.example/", nil)
	reqBadHost.Host = "evil.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad Host status: got %d want 403", rec.Code)
	}

	// 2. Unauthenticated access to index and API must fail with 401; favicon returns 204.
	reqFav := httptest.NewRequest(http.MethodGet, "http://"+host+"/favicon.ico", nil)
	reqFav.Host = host
	recFav := httptest.NewRecorder()
	h.ServeHTTP(recFav, reqFav)
	if recFav.Code != http.StatusNoContent {
		t.Fatalf("favicon status: got %d want 204", recFav.Code)
	}

	reqUnauth := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
	reqUnauth.Host = host
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated index status: got %d want 401", recUnauth.Code)
	}

	// 3. Single-use launch nonce exchanges for HttpOnly; SameSite=Strict cookie + 303 redirect.
	nonce, err := srv.IssueLaunchNonce()
	if err != nil {
		t.Fatalf("IssueLaunchNonce failed: %v", err)
	}
	reqLaunch := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/launch?nonce="+nonce, nil)
	reqLaunch.Host = host
	reqLaunch.Header.Set("Sec-Fetch-Site", "none")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqLaunch)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("launch status: got %d want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/" {
		t.Fatalf("expected redirect to /, got %q", loc)
	}

	// Verify strict security headers.
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing DENY frame header")
	}

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 session cookie, got %d", len(cookies))
	}
	sessCookie := cookies[0]
	if !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie must be HttpOnly and SameSite=Strict: %+v", sessCookie)
	}

	// 4. Replaying the same launch nonce must fail with 401.
	reqReplay := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/launch?nonce="+nonce, nil)
	reqReplay.Host = host
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed launch nonce status: got %d want 401", recReplay.Code)
	}

	// 5. Fetch index page with session cookie to read CSRF token & verify standard password fields.
	reqIdx := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
	reqIdx.Host = host
	reqIdx.Header.Set("Sec-Fetch-Site", "same-origin")
	reqIdx.AddCookie(sessCookie)
	recIdx := httptest.NewRecorder()
	h.ServeHTTP(recIdx, reqIdx)
	if recIdx.Code != http.StatusOK {
		t.Fatalf("index status: got %d want 200", recIdx.Code)
	}
	htmlBody := recIdx.Body.String()
	if strings.Contains(strings.ToLower(htmlBody), "vkb") || strings.Contains(strings.ToLower(htmlBody), "virtual keyboard") {
		t.Fatalf("index HTML must not contain virtual keyboard elements")
	}
	if strings.Count(htmlBody, `type="password"`) < 3 {
		t.Fatalf("expected standard password inputs for all 3 secret forms")
	}
	csrfRe := regexp.MustCompile(`<meta name="ivmesh-csrf" content="([^"]+)">`)
	m := csrfRe.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("missing CSRF meta tag in index HTML")
	}
	csrfToken := m[1]

	// 6. Verify /api/status returns daemon status JSON.
	reqStatus := httptest.NewRequest(http.MethodGet, "http://"+host+"/api/status", nil)
	reqStatus.Host = host
	reqStatus.Header.Set("Sec-Fetch-Site", "same-origin")
	reqStatus.AddCookie(sessCookie)
	recStatus := httptest.NewRecorder()
	h.ServeHTTP(recStatus, reqStatus)
	if recStatus.Code != http.StatusOK {
		t.Fatalf("status endpoint: got %d want 200", recStatus.Code)
	}
	var statusPayload map[string]any
	if err := json.Unmarshal(recStatus.Body.Bytes(), &statusPayload); err != nil {
		t.Fatalf("decode status JSON: %v", err)
	}
	if statusPayload["daemonVersion"] != "0.1.0-test" {
		t.Fatalf("unexpected status payload: %+v", statusPayload)
	}

	// 7. Cross-site POST must be blocked by Sec-Fetch-Site / Origin.
	reqCross := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/unlock", bytes.NewReader([]byte("secret")))
	reqCross.Host = host
	reqCross.Header.Set("Origin", "http://attacker.invalid")
	reqCross.Header.Set("Sec-Fetch-Site", "cross-site")
	reqCross.Header.Set(csrfHeaderName, csrfToken)
	reqCross.AddCookie(sessCookie)
	recCross := httptest.NewRecorder()
	h.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST status: got %d want 403", recCross.Code)
	}

	// 8. Missing CSRF token on same-origin POST must fail with 401.
	reqNoCSRF := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/unlock", bytes.NewReader([]byte("secret")))
	reqNoCSRF.Host = host
	reqNoCSRF.Header.Set("Origin", "http://"+host)
	reqNoCSRF.Header.Set("Sec-Fetch-Site", "same-origin")
	reqNoCSRF.AddCookie(sessCookie)
	recNoCSRF := httptest.NewRecorder()
	h.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusUnauthorized {
		t.Fatalf("missing CSRF POST status: got %d want 401", recNoCSRF.Code)
	}

	// 9. Legitimate same-origin binary secret POSTs succeed for unlock, preauth, and psk.
	postSecret := func(path, val string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://"+host+path, bytes.NewReader([]byte(val)))
		req.Host = host
		req.Header.Set("Origin", "http://"+host)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(csrfHeaderName, csrfToken)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("POST %s status: got %d want 204", path, rec.Code)
		}
	}
	postSecret("/api/unlock", "P@ssw0rd! 95")
	postSecret("/api/preauth", "ivm-preauth-token-123")
	postSecret("/api/psk", "peer-psk-secret-512")

	if string(gotUnlock) != "P@ssw0rd! 95" {
		t.Fatalf("unlock handler received %q, want %q", string(gotUnlock), "P@ssw0rd! 95")
	}
	if string(gotPreAuth) != "ivm-preauth-token-123" {
		t.Fatalf("preauth handler received %q, want %q", string(gotPreAuth), "ivm-preauth-token-123")
	}
	if string(gotPSK) != "peer-psk-secret-512" {
		t.Fatalf("psk handler received %q, want %q", string(gotPSK), "peer-psk-secret-512")
	}

	// 10. Logout invalidates the session immediately.
	reqLogout := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/logout", nil)
	reqLogout.Host = host
	reqLogout.Header.Set("Origin", "http://"+host)
	reqLogout.Header.Set("Sec-Fetch-Site", "same-origin")
	reqLogout.Header.Set(csrfHeaderName, csrfToken)
	reqLogout.AddCookie(sessCookie)
	recLogout := httptest.NewRecorder()
	h.ServeHTTP(recLogout, reqLogout)
	if recLogout.Code != http.StatusNoContent {
		t.Fatalf("logout status: got %d want 204", recLogout.Code)
	}

	reqAfter := httptest.NewRequest(http.MethodGet, "http://"+host+"/api/status", nil)
	reqAfter.Host = host
	reqAfter.Header.Set("Sec-Fetch-Site", "same-origin")
	reqAfter.AddCookie(sessCookie)
	recAfter := httptest.NewRecorder()
	h.ServeHTTP(recAfter, reqAfter)
	if recAfter.Code != http.StatusUnauthorized {
		t.Fatalf("status after logout: got %d want 401", recAfter.Code)
	}
}

func TestWebUIAssetsDesignInvariants(t *testing.T) {
	entries, err := fs.ReadDir(embeddedAssets, "assets")
	if err != nil {
		t.Fatalf("read embedded assets: %v", err)
	}

	nonZeroRadiusRe := regexp.MustCompile(`border-radius\s*:\s*([^;]+)`)
	borderHorizRe := regexp.MustCompile(`border-(top|bottom)\b`)
	svgPathRe := regexp.MustCompile(`<path[^>]*\bd="([^"]+)"`)
	curvedCmdRe := regexp.MustCompile(`[CcSsQqTtAa]`)
	externalURLRe := regexp.MustCompile(`https?://`)

	var hasReducedMotion, hasSurfaceTokens, hasLinearEnergy, hasClothoidJS, hasClipPathPolygon bool

	for _, entry := range entries {
		name := entry.Name()
		if name == "clothoid.js" {
			hasClothoidJS = true
		}
		if strings.Contains(strings.ToLower(name), "vkb") {
			t.Fatalf("unexpected virtual keyboard asset: %s", name)
		}
		raw, err := embeddedAssets.ReadFile("assets/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(raw)
		lower := strings.ToLower(text)

		if strings.Contains(text, "\u2014") {
			t.Fatalf("%s contains prohibited em-dash", name)
		}
		if strings.Contains(lower, "vkb") || strings.Contains(lower, "virtual keyboard") {
			t.Fatalf("%s contains virtual keyboard reference", name)
		}
		if strings.Contains(lower, "radial-gradient") {
			t.Fatalf("%s contains prohibited radial-gradient", name)
		}
		if strings.Contains(lower, "<hr") {
			t.Fatalf("%s contains prohibited <hr> tag", name)
		}
		if strings.Contains(lower, "<circle") || strings.Contains(lower, "<ellipse") {
			t.Fatalf("%s contains prohibited curved SVG element", name)
		}
		if strings.Contains(lower, `stroke-linecap="round"`) || strings.Contains(lower, `stroke-linejoin="round"`) {
			t.Fatalf("%s contains prohibited round SVG stroke", name)
		}
		if externalURLRe.MatchString(text) {
			t.Fatalf("%s contains external URL violating CSP self-hosting", name)
		}

		for _, m := range nonZeroRadiusRe.FindAllStringSubmatch(text, -1) {
			val := strings.TrimSpace(m[1])
			if val != "0" && val != "0px" && val != "none" {
				t.Fatalf("%s contains non-zero border-radius: %q", name, val)
			}
		}
		if borderHorizRe.MatchString(lower) {
			t.Fatalf("%s contains prohibited border-top or border-bottom rule", name)
		}
		if strings.Contains(lower, "transition: all") || strings.Contains(lower, "transition:all") {
			t.Fatalf("%s contains prohibited transition: all", name)
		}
		for _, m := range svgPathRe.FindAllStringSubmatch(text, -1) {
			if curvedCmdRe.MatchString(m[1]) {
				t.Fatalf("%s contains curved SVG path command: %q", name, m[1])
			}
		}

		if strings.Contains(text, "prefers-reduced-motion: reduce") {
			hasReducedMotion = true
		}
		if strings.Contains(text, "--md-sys-color-surface-container-highest") {
			hasSurfaceTokens = true
		}
		if strings.Contains(text, "linear-gradient(") {
			hasLinearEnergy = true
		}
		if strings.Contains(text, "clip-path: polygon(") {
			hasClipPathPolygon = true
		}
	}

	if !hasReducedMotion {
		t.Fatalf("assets missing @media (prefers-reduced-motion: reduce)")
	}
	if !hasSurfaceTokens {
		t.Fatalf("assets missing M3 Expressive surface container tokens")
	}
	if !hasLinearEnergy {
		t.Fatalf("assets missing Google AI Era linear-gradient energy accent")
	}
	if !hasClothoidJS {
		t.Fatalf("assets missing clothoid.js Fresnel integral sampler")
	}
	if !hasClipPathPolygon {
		t.Fatalf("assets missing clip-path: polygon(...) Clothoid contours")
	}
}

func TestFresnelClothoidQuadratureInNode(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping Fresnel JS quadrature test")
	}
	clothoidPath, err := filepath.Abs("assets/clothoid.js")
	if err != nil {
		t.Fatalf("abs path: %v", err)
	}

	script := `
const assert = require('assert');
const cl = require(process.argv[1]);

const c1 = cl.fresnelC(1);
const s1 = cl.fresnelS(1);
assert(Math.abs(c1 - 0.7798934004) < 1e-6, 'C(1) inaccurate: ' + c1);
assert(Math.abs(s1 - 0.4382591473903548) < 1e-6, 'S(1) inaccurate: ' + s1);
assert.strictEqual(cl.fresnelC(0), 0);
assert.strictEqual(cl.fresnelS(0), 0);
assert(Math.abs(cl.fresnelC(-1) + c1) < 1e-12);
assert(Math.abs(cl.fresnelS(-1) + s1) < 1e-12);

const corner = cl.sampleTwinClothoidCorner(12);
assert(corner.length >= 24, 'expected >= 24 samples per corner, got ' + corner.length);
assert(Math.abs(corner[0].u + 1) < 1e-9 && Math.abs(corner[0].v) < 1e-9);
assert(Math.abs(corner[corner.length - 1].u) < 1e-9 && Math.abs(corner[corner.length - 1].v - 1) < 1e-9);

const rectPts = cl.clothoidRectPoints(320, 48, 16, 12);
assert(rectPts.length >= 96, 'expected >= 96 contour points, got ' + rectPts.length);
const poly = cl.clothoidClipPath(320, 48, 16, 12);
assert(poly.startsWith('polygon(') && poly.endsWith(')'));
assert(!poly.includes('NaN'));
assert(poly.split(',').length >= 96);

const eyePts = cl.clothoidEyeSvgPoints(12, 12, 10, 6, 12);
assert(eyePts.split(' ').length >= 48);
const archPts = cl.clothoidArchSvgPoints(8, 16, 11, 4, 12);
assert(archPts.split(' ').length >= 50);
`
	cmd := exec.Command(nodeBin, "-e", script, clothoidPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node Fresnel Clothoid verification failed: %v\noutput:\n%s", err, string(out))
	}
}

func TestWebUIBoundedMapsAndFixedSecretBuffer(t *testing.T) {
	const host = "127.0.0.1:43211"
	srv, err := NewServer(host, Config{})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	h := srv.Handler()

	// 1. Bound pending launch nonces to maxPendingNonces.
	nonces := make([]string, 0, maxPendingNonces)
	for i := 0; i < maxPendingNonces; i++ {
		n, err := srv.IssueLaunchNonce()
		if err != nil {
			t.Fatalf("IssueLaunchNonce %d failed: %v", i, err)
		}
		nonces = append(nonces, n)
	}
	if _, err := srv.IssueLaunchNonce(); !errors.Is(err, ErrTooManyNonces) {
		t.Fatalf("expected ErrTooManyNonces at capacity, got %v", err)
	}

	// 2. Exchange all maxActiveSessions nonces for sessions; next launch must fail with 503.
	var firstCookie *http.Cookie
	for i := 0; i < maxActiveSessions; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/launch?nonce="+nonces[i], nil)
		req.Host = host
		req.Header.Set("Sec-Fetch-Site", "none")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("launch %d status: got %d want 303", i, rec.Code)
		}
		if i == 0 {
			firstCookie = rec.Result().Cookies()[0]
		}
	}

	extraNonce, err := srv.IssueLaunchNonce()
	if err != nil {
		t.Fatalf("IssueLaunchNonce after consumption failed: %v", err)
	}
	reqOver := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/launch?nonce="+extraNonce, nil)
	reqOver.Host = host
	reqOver.Header.Set("Sec-Fetch-Site", "none")
	recOver := httptest.NewRecorder()
	h.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusServiceUnavailable {
		t.Fatalf("over-capacity session launch status: got %d want 503", recOver.Code)
	}

	// 3. Oversized secret body (> maxSecretBodySize) must be rejected with 400.
	reqIdx := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
	reqIdx.Host = host
	reqIdx.Header.Set("Sec-Fetch-Site", "same-origin")
	reqIdx.AddCookie(firstCookie)
	recIdx := httptest.NewRecorder()
	h.ServeHTTP(recIdx, reqIdx)
	csrfRe := regexp.MustCompile(`<meta name="ivmesh-csrf" content="([^"]+)">`)
	m := csrfRe.FindStringSubmatch(recIdx.Body.String())
	if len(m) != 2 {
		t.Fatalf("missing CSRF token")
	}

	oversized := bytes.Repeat([]byte("A"), maxSecretBodySize+1)
	reqBig := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/unlock", bytes.NewReader(oversized))
	reqBig.Host = host
	reqBig.Header.Set("Origin", "http://"+host)
	reqBig.Header.Set("Sec-Fetch-Site", "same-origin")
	reqBig.Header.Set("Content-Type", "application/octet-stream")
	reqBig.Header.Set(csrfHeaderName, m[1])
	reqBig.AddCookie(firstCookie)
	recBig := httptest.NewRecorder()
	h.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusBadRequest {
		t.Fatalf("oversized secret POST status: got %d want 400", recBig.Code)
	}
}
