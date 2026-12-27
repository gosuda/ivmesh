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

func launchWebUISession(t *testing.T, srv *Server, h http.Handler, host string) *http.Cookie {
	t.Helper()
	nonce, err := srv.IssueLaunchNonce()
	if err != nil {
		t.Fatalf("IssueLaunchNonce failed: %v", err)
	}
	reqLaunch := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/launch?nonce="+nonce, nil)
	reqLaunch.Host = host
	reqLaunch.Header.Set("Sec-Fetch-Site", "none")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqLaunch)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("launch response: status=%d loc=%q want 303 /", rec.Code, rec.Header().Get("Location"))
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: nosniff=%q frame=%q", rec.Header().Get("X-Content-Type-Options"), rec.Header().Get("X-Frame-Options"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected single HttpOnly SameSite=Strict cookie, got %+v", cookies)
	}

	reqReplay := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/launch?nonce="+nonce, nil)
	reqReplay.Host = host
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed launch nonce status: got %d want 401", recReplay.Code)
	}
	return cookies[0]
}

func fetchWebUIIndexAndCSRF(t *testing.T, h http.Handler, host string, sessCookie *http.Cookie) string {
	t.Helper()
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
	m := regexp.MustCompile(`<meta name="ivmesh-csrf" content="([^"]+)">`).FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("missing CSRF meta tag in index HTML")
	}
	return m[1]
}

func verifyWebUISecretsAndLogout(t *testing.T, h http.Handler, host string, sessCookie *http.Cookie, csrfToken string) {
	t.Helper()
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

	for _, s := range [][2]string{
		{"/api/unlock", "P@ssw0rd! 95"},
		{"/api/preauth", "ivm-preauth-token-123"},
		{"/api/psk", "peer-psk-secret-512"},
	} {
		req := httptest.NewRequest(http.MethodPost, "http://"+host+s[0], bytes.NewReader([]byte(s[1])))
		req.Host = host
		req.Header.Set("Origin", "http://"+host)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(csrfHeaderName, csrfToken)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("POST %s status: got %d want 204", s[0], rec.Code)
		}
	}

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
	if _, err := NewServer("0.0.0.0:8080", Config{}); err == nil {
		t.Fatalf("expected non-loopback host to be rejected")
	}
	h := srv.Handler()

	reqBadHost := httptest.NewRequest(http.MethodGet, "http://evil.example/", nil)
	reqBadHost.Host = "evil.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadHost)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad Host status: got %d want 403", rec.Code)
	}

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

	sessCookie := launchWebUISession(t, srv, h, host)
	csrfToken := fetchWebUIIndexAndCSRF(t, h, host, sessCookie)

	reqStatus := httptest.NewRequest(http.MethodGet, "http://"+host+"/api/status", nil)
	reqStatus.Host = host
	reqStatus.Header.Set("Sec-Fetch-Site", "same-origin")
	reqStatus.AddCookie(sessCookie)
	recStatus := httptest.NewRecorder()
	h.ServeHTTP(recStatus, reqStatus)
	var statusPayload map[string]any
	if recStatus.Code != http.StatusOK || json.Unmarshal(recStatus.Body.Bytes(), &statusPayload) != nil || statusPayload["daemonVersion"] != "0.1.0-test" {
		t.Fatalf("unexpected status response: code=%d payload=%+v", recStatus.Code, statusPayload)
	}

	verifyWebUISecretsAndLogout(t, h, host, sessCookie, csrfToken)
	if string(gotUnlock) != "P@ssw0rd! 95" || string(gotPreAuth) != "ivm-preauth-token-123" || string(gotPSK) != "peer-psk-secret-512" {
		t.Fatalf("unexpected secret callbacks: unlock=%q preauth=%q psk=%q", string(gotUnlock), string(gotPreAuth), string(gotPSK))
	}
}

type assetInvariantRegexes struct {
	nonZeroRadius *regexp.Regexp
	borderHoriz   *regexp.Regexp
	svgPath       *regexp.Regexp
	curvedCmd     *regexp.Regexp
	externalURL   *regexp.Regexp
}

type assetFeatureFlags struct {
	hasReducedMotion   bool
	hasSurfaceTokens   bool
	hasLinearEnergy    bool
	hasClothoidJS      bool
	hasClipPathPolygon bool
}

func checkSingleAssetInvariants(t *testing.T, name, text string, rx assetInvariantRegexes, flags *assetFeatureFlags) {
	t.Helper()
	lower := strings.ToLower(text)
	prohibited := []struct {
		needle string
		msg    string
	}{
		{"\u2014", "prohibited em-dash"},
		{"vkb", "virtual keyboard reference"},
		{"virtual keyboard", "virtual keyboard reference"},
		{"radial-gradient", "prohibited radial-gradient"},
		{"<hr", "prohibited <hr> tag"},
		{"<circle", "prohibited curved SVG element"},
		{"<ellipse", "prohibited curved SVG element"},
		{`stroke-linecap="round"`, "prohibited round SVG stroke"},
		{`stroke-linejoin="round"`, "prohibited round SVG stroke"},
		{"transition: all", "prohibited transition: all"},
		{"transition:all", "prohibited transition: all"},
	}
	for _, p := range prohibited {
		if strings.Contains(lower, p.needle) {
			t.Fatalf("%s contains %s", name, p.msg)
		}
	}
	if rx.externalURL.MatchString(text) {
		t.Fatalf("%s contains external URL violating CSP self-hosting", name)
	}
	for _, m := range rx.nonZeroRadius.FindAllStringSubmatch(text, -1) {
		val := strings.TrimSpace(m[1])
		if val != "0" && val != "0px" && val != "none" {
			t.Fatalf("%s contains non-zero border-radius: %q", name, val)
		}
	}
	if rx.borderHoriz.MatchString(lower) {
		t.Fatalf("%s contains prohibited border-top or border-bottom rule", name)
	}
	for _, m := range rx.svgPath.FindAllStringSubmatch(text, -1) {
		if rx.curvedCmd.MatchString(m[1]) {
			t.Fatalf("%s contains curved SVG path command: %q", name, m[1])
		}
	}

	flags.hasReducedMotion = flags.hasReducedMotion || strings.Contains(text, "prefers-reduced-motion: reduce")
	flags.hasSurfaceTokens = flags.hasSurfaceTokens || strings.Contains(text, "--md-sys-color-surface-container-highest")
	flags.hasLinearEnergy = flags.hasLinearEnergy || strings.Contains(text, "linear-gradient(")
	flags.hasClipPathPolygon = flags.hasClipPathPolygon || strings.Contains(text, "clip-path: polygon(")
}

func TestWebUIAssetsDesignInvariants(t *testing.T) {
	entries, err := fs.ReadDir(embeddedAssets, "assets")
	if err != nil {
		t.Fatalf("read embedded assets: %v", err)
	}
	rx := assetInvariantRegexes{
		nonZeroRadius: regexp.MustCompile(`border-radius\s*:\s*([^;]+)`),
		borderHoriz:   regexp.MustCompile(`border-(top|bottom)\b`),
		svgPath:       regexp.MustCompile(`<path[^>]*\bd="([^"]+)"`),
		curvedCmd:     regexp.MustCompile(`[CcSsQqTtAa]`),
		externalURL:   regexp.MustCompile(`https?://`),
	}
	var flags assetFeatureFlags

	for _, entry := range entries {
		name := entry.Name()
		if name == "clothoid.js" {
			flags.hasClothoidJS = true
		}
		if strings.Contains(strings.ToLower(name), "vkb") {
			t.Fatalf("unexpected virtual keyboard asset: %s", name)
		}
		raw, err := embeddedAssets.ReadFile("assets/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		checkSingleAssetInvariants(t, name, string(raw), rx, &flags)
	}

	if !flags.hasReducedMotion || !flags.hasSurfaceTokens || !flags.hasLinearEnergy || !flags.hasClothoidJS || !flags.hasClipPathPolygon {
		t.Fatalf("missing required design system invariants: %+v", flags)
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

	// Bound pending launch nonces to maxPendingNonces.
	nonces := make([]string, 0, maxPendingNonces)
	for i := range maxPendingNonces {
		n, err := srv.IssueLaunchNonce()
		if err != nil {
			t.Fatalf("IssueLaunchNonce %d failed: %v", i, err)
		}
		nonces = append(nonces, n)
	}
	if _, err := srv.IssueLaunchNonce(); !errors.Is(err, ErrTooManyNonces) {
		t.Fatalf("expected ErrTooManyNonces at capacity, got %v", err)
	}

	// Exchange all maxActiveSessions nonces for sessions; next launch must fail with 503.
	var firstCookie *http.Cookie
	for i := range maxActiveSessions {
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
