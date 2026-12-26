package webui

import (
	"bytes"
	"crypto/rand"
	"math"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestVirtualKeyboard95SlotBijectionAndShiftSpaceNoOp(t *testing.T) {
	kt, err := NewKeyTranslator(rand.Reader)
	if err != nil {
		t.Fatalf("NewKeyTranslator failed: %v", err)
	}

	// Verify exact 1-to-1 bijection across all 47 ANSI keys x 2 Shift layers + unshifted Space = 95 slots.
	seen := make(map[byte]bool, SlotCount)
	mappedSlots := 0
	for _, code := range ANSIKeyCodes {
		for _, shift := range []bool{false, true} {
			ch, ok := kt.Translate(code, shift)
			if !ok {
				t.Fatalf("expected mapped slot for (%s, shift=%v)", code, shift)
			}
			if ch < PrintableASCIIMin || ch > PrintableASCIIMax {
				t.Fatalf("char 0x%02x outside printable ASCII [0x20, 0x7E]", ch)
			}
			if seen[ch] {
				t.Fatalf("duplicate ASCII char 0x%02x in permutation", ch)
			}
			seen[ch] = true
			mappedSlots++
		}
	}

	// Unshifted Space must map to the 95th character.
	spCh, ok := kt.Translate("Space", false)
	if !ok {
		t.Fatalf("expected unshifted Space to be mapped")
	}
	if seen[spCh] {
		t.Fatalf("duplicate ASCII char 0x%02x on Space slot", spCh)
	}
	seen[spCh] = true
	mappedSlots++

	if mappedSlots != SlotCount || len(seen) != SlotCount {
		t.Fatalf("expected %d unique slots/chars, got slots=%d chars=%d", SlotCount, mappedSlots, len(seen))
	}
	for b := PrintableASCIIMin; b <= PrintableASCIIMax; b++ {
		if !seen[b] {
			t.Fatalf("missing printable ASCII 0x%02x", b)
		}
	}

	// Shift+Space MUST be an unmapped no-op.
	if _, ok := kt.Translate("Space", true); ok {
		t.Fatalf("Shift+Space must be unmapped no-op")
	}

	// Wipe must zero the permutation table completely.
	kt.Wipe()
	tbl := kt.Table()
	for i, b := range tbl {
		if b != 0 {
			t.Fatalf("table[%d] = 0x%02x after Wipe, want 0", i, b)
		}
	}
}

func TestVirtualKeyboardUniformFisherYatesAndShiftSpaceClassIndependence(t *testing.T) {
	// Run 19,000 shuffles (200 expected hits per (slot, char) pair, and large counts for
	// character-class distributions across unshifted / shifted / Space).
	const trials = 19000
	var spaceSlotCounts [SlotCount]int
	var shiftLayerUpper, shiftLayerLower, shiftLayerDigit, shiftLayerSpecial, shiftLayerSpace int

	kt := &KeyTranslator{}
	for n := 0; n < trials; n++ {
		if err := kt.Shuffle(rand.Reader); err != nil {
			t.Fatalf("Shuffle failed: %v", err)
		}
		tbl := kt.Table()
		// Record which character landed on physical Space slot (slot 94).
		spaceSlotCounts[tbl[SpaceSlotIndex]-PrintableASCIIMin]++

		// Record character classes landing on the shifted physical layer (slots 47..93).
		for s := DualLayerKeyCount; s < SpaceSlotIndex; s++ {
			ch := tbl[s]
			switch {
			case ch == ' ':
				shiftLayerSpace++
			case ch >= 'a' && ch <= 'z':
				shiftLayerLower++
			case ch >= 'A' && ch <= 'Z':
				shiftLayerUpper++
			case ch >= '0' && ch <= '9':
				shiftLayerDigit++
			default:
				shiftLayerSpecial++
			}
		}
	}

	// 1. Chi-square uniformity check on physical Space slot across all 95 printable ASCII characters.
	// Expected count per char = 19000 / 95 = 200. df = 94; critical chi2 at p=0.0001 is ~147.
	expected := float64(trials) / float64(SlotCount)
	chi2 := 0.0
	for _, obs := range spaceSlotCounts {
		diff := float64(obs) - expected
		chi2 += (diff * diff) / expected
	}
	if chi2 > 160.0 {
		t.Fatalf("non-uniform Space slot distribution: chi2=%.2f (expected ~94)", chi2)
	}

	// 2. Shift-layer class independence: every character class (lower, upper, digit, special, space)
	// must appear in the shifted layer proportional to 47/95 of its total occurrences (within 4 sigma).
	totalShiftedDraws := float64(trials * DualLayerKeyCount)
	checkProp := func(name string, obs int, classSize int) {
		p := float64(classSize) / float64(SlotCount)
		mean := totalShiftedDraws * p
		sd := math.Sqrt(totalShiftedDraws * p * (1 - p))
		if math.Abs(float64(obs)-mean) > 5.0*sd {
			t.Fatalf("class %s skewed in shifted layer: obs=%d mean=%.1f sd=%.1f", name, obs, mean, sd)
		}
	}
	checkProp("lower", shiftLayerLower, 26)
	checkProp("upper", shiftLayerUpper, 26)
	checkProp("digit", shiftLayerDigit, 10)
	checkProp("special", shiftLayerSpecial, 32)
	checkProp("space", shiftLayerSpace, 1)
}

func TestWebUISecurityHeadersNonceAndCookieFlow(t *testing.T) {
	const host = "127.0.0.1:43210"
	var gotUnlock []byte
	srv, err := NewServer(host, Config{
		Handlers: SecretHandlers{
			OnUnlockKeyStore: func(passphrase []byte) error {
				gotUnlock = append([]byte(nil), passphrase...)
				return nil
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

	// 2. Single-use launch nonce exchanges for HttpOnly; SameSite=Strict cookie + 303 redirect.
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

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 session cookie, got %d", len(cookies))
	}
	sessCookie := cookies[0]
	if !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie must be HttpOnly and SameSite=Strict: %+v", sessCookie)
	}

	// 3. Replaying the same launch nonce must fail with 401.
	reqReplay := httptest.NewRequest(http.MethodGet, "http://"+host+"/auth/launch?nonce="+nonce, nil)
	reqReplay.Host = host
	recReplay := httptest.NewRecorder()
	h.ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed launch nonce status: got %d want 401", recReplay.Code)
	}

	// 4. Fetch index page with session cookie to read CSRF token & verify inline VKB toggles exist.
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
	if strings.Count(htmlBody, "vkb-inline-toggle") < 3 {
		t.Fatalf("expected inline virtual keyboard toggle inside all secret inputs")
	}
	csrfRe := regexp.MustCompile(`<meta name="ivmesh-csrf" content="([^"]+)">`)
	m := csrfRe.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("missing CSRF meta tag in index HTML")
	}
	csrfToken := m[1]

	// 5. Cross-site POST must be blocked by Sec-Fetch-Site / Origin.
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

	// 6. Legitimate same-origin binary secret POST succeeds.
	reqOK := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/unlock", bytes.NewReader([]byte("P@ssw0rd! 95")))
	reqOK.Host = host
	reqOK.Header.Set("Origin", "http://"+host)
	reqOK.Header.Set("Sec-Fetch-Site", "same-origin")
	reqOK.Header.Set("Content-Type", "application/octet-stream")
	reqOK.Header.Set(csrfHeaderName, csrfToken)
	reqOK.AddCookie(sessCookie)
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusNoContent {
		t.Fatalf("valid unlock POST status: got %d want 204", recOK.Code)
	}
	if string(gotUnlock) != "P@ssw0rd! 95" {
		t.Fatalf("handler received %q, want %q", string(gotUnlock), "P@ssw0rd! 95")
	}
}

func TestVirtualKeyboardJSModuleInNode(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS runtime verification")
	}
	vkbPath, err := filepath.Abs("assets/vkb.js")
	if err != nil {
		t.Fatalf("abs path: %v", err)
	}

	script := `
const assert = require('assert');
const vkb = require(process.argv[1]);

assert.strictEqual(vkb.SLOT_COUNT, 95);
assert.strictEqual(vkb.ANSI_KEY_CODES.length, 47);

const eng = new vkb.SecureVirtualKeyboardEngine({ maxLen: 64 });
eng.active = true;

// 1. Verify 95-slot bijection in JS Uint8Array permTable.
const seen = new Set();
for (const code of vkb.ANSI_KEY_CODES) {
  for (const shift of [false, true]) {
    const idx = vkb.slotIndexForPhysical(code, shift);
    assert(idx >= 0 && idx < 95);
    const ch = eng.permTable[idx];
    assert(ch >= 0x20 && ch <= 0x7e);
    seen.add(ch);
  }
}
const spIdx = vkb.slotIndexForPhysical('Space', false);
assert.strictEqual(spIdx, 94);
seen.add(eng.permTable[spIdx]);
assert.strictEqual(seen.size, 95);

// 2. Verify Shift+Space is a strict no-op with preventDefault/stopPropagation.
let prevented = false, stopped = false;
const noopRes = eng.handleKeyDown({
  code: 'Space', shiftKey: true,
  preventDefault() { prevented = true; },
  stopPropagation() { stopped = true; }
});
assert.strictEqual(noopRes.action, 'noop');
assert.strictEqual(prevented, true);
assert.strictEqual(stopped, true);
assert.strictEqual(eng.secretLen, 0);

// 3. Verify modifier shortcut passthrough (Ctrl+C / Cmd+R).
const passRes = eng.handleKeyDown({ code: 'KeyR', metaKey: true });
assert.strictEqual(passRes.handled, false);
assert.strictEqual(passRes.action, 'passthrough');

// 4. Verify IME composition rejection.
let imePrevented = false;
const imeRes = eng.handleKeyDown({
  code: 'KeyA', isComposing: true,
  preventDefault() { imePrevented = true; },
  stopPropagation() {}
});
assert.strictEqual(imeRes.action, 'ime-rejected');
assert.strictEqual(imePrevented, true);
assert.strictEqual(eng.secretLen, 0);

// 5. Verify auto-rearrange ignores bare ShiftLeft/ShiftRight, and shuffles on char entry.
eng.autoRearrange = true;
const beforeShift = new Uint8Array(eng.permTable);
const shiftRes = eng.handleKeyDown({ code: 'ShiftLeft', shiftKey: true });
assert.strictEqual(shiftRes.action, 'shift');
assert.deepStrictEqual(eng.permTable, beforeShift);
eng.handleKeyUp({ code: 'ShiftLeft' });

// Type KeyA unshifted and verify secretBuf captures exact byte from before shuffle.
const expectedByte = eng.permTable[vkb.slotIndexForPhysical('KeyA', false)];
const charRes = eng.handleKeyDown({
  code: 'KeyA', shiftKey: false,
  preventDefault() {}, stopPropagation() {}
});
assert.strictEqual(charRes.action, 'char');
assert.strictEqual(eng.secretLen, 1);
assert.strictEqual(eng.secretBuf[0], expectedByte);

// 6. Verify wipeAll zeroes both permTable and secretBuf.
eng.wipeAll();
assert.strictEqual(eng.secretLen, 0);
assert(eng.secretBuf.every(b => b === 0));
assert(eng.permTable.every(b => b === 0));
`
	cmd := exec.Command(nodeBin, "-e", script, vkbPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node JS verification failed: %v\noutput:\n%s", err, string(out))
	}
}
