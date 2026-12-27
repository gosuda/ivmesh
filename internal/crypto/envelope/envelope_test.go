package envelope

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
)

func makePair(t *testing.T, suiteID uint16, created time.Time) (*SessionCipher, *SessionCipher) {
	t.Helper()
	s, err := aead.Lookup(suiteID)
	if err != nil {
		t.Fatal(err)
	}
	k1 := make([]byte, s.KeySize())
	k2 := make([]byte, s.KeySize())
	iv1 := make([]byte, s.NonceSize())
	iv2 := make([]byte, s.NonceSize())
	_, _ = rand.Read(k1)
	_, _ = rand.Read(k2)
	_, _ = rand.Read(iv1)
	_, _ = rand.Read(iv2)

	a, err := NewSessionCipher(SessionKeys{
		SuiteID: suiteID, LocalRxIndex: 101, RemoteRxIndex: 202,
		TxKey: k1, TxIV: iv1, RxKey: k2, RxIV: iv2, CreatedAt: created,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSessionCipher(SessionKeys{
		SuiteID: suiteID, LocalRxIndex: 202, RemoteRxIndex: 101,
		TxKey: k2, TxIV: iv2, RxKey: k1, RxIV: iv1, CreatedAt: created,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func TestEnvelopeRoundtripAndFrames(t *testing.T) {
	base := time.Now()
	for _, suiteID := range aead.SupportedIDs() {
		verifyEnvelopeSuiteRoundtrip(t, suiteID, base)
	}
}

func verifyEnvelopeSuiteRoundtrip(t *testing.T, suiteID uint16, base time.Time) {
	t.Helper()
	a, b := makePair(t, suiteID, base)
	defer a.Close()
	defer b.Close()

	payload := []byte("IPv4-packet-data")
	verifyEnvelopeDataAndReplay(t, a, b, payload, base)
	verifyEnvelopeControlFrames(t, a, b, payload, base)
	verifyEnvelopeRekeyBounds(t, a, payload, base)
}

func verifyEnvelopeDataAndReplay(t *testing.T, a, b *SessionCipher, payload []byte, base time.Time) {
	t.Helper()
	pkt, ctr, err := a.SealFrameAt(nil, FrameData, payload, base)
	if err != nil || ctr != 0 || len(pkt) != len(payload)+Overhead {
		t.Fatalf("SealFrame Data: len=%d ctr=%d err=%v", len(pkt), ctr, err)
	}
	if idx, ok := PeekReceiverIndex(pkt); !ok || idx != 202 {
		t.Fatalf("PeekReceiverIndex got (%d,%v)", idx, ok)
	}
	ft, pt, gotCtr, err := b.OpenFrameAt(nil, pkt, base)
	if err != nil || ft != FrameData || gotCtr != 0 || !bytes.Equal(pt, payload) {
		t.Fatalf("OpenFrame Data: ft=%v ctr=%d err=%v", ft, gotCtr, err)
	}
	if _, _, _, err := b.OpenFrameAt(nil, pkt, base); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected replay error, got %v", err)
	}
}

func verifyEnvelopeControlFrames(t *testing.T, a, b *SessionCipher, payload []byte, base time.Time) {
	t.Helper()
	kpkt, _, err := a.SealFrameAt(nil, FrameKeepalive, nil, base)
	if err != nil || len(kpkt) != Overhead {
		t.Fatalf("SealFrame Keepalive: len=%d err=%v", len(kpkt), err)
	}
	ft, pt, _, err := b.OpenFrameAt(nil, kpkt, base)
	if err != nil || ft != FrameKeepalive || len(pt) != 0 {
		t.Fatalf("OpenFrame Keepalive: %v %d %v", ft, len(pt), err)
	}

	verifyEnvelopePingProbe(t, a, b, base)

	if _, _, err := a.SealFrameAt(nil, FrameReserved, []byte("x"), base); !errors.Is(err, ErrInvalidFrameType) {
		t.Fatalf("expected ErrInvalidFrameType, got %v", err)
	}

	pkt2, _, err := a.SealFrameAt(nil, FrameData, payload, base)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), pkt2...)
	tampered[len(tampered)-1] ^= 0x01
	if _, _, _, err := b.OpenFrameAt(nil, tampered, base); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed, got %v", err)
	}
	if _, _, _, err := b.OpenFrameAt(nil, pkt2, base); err != nil {
		t.Fatalf("tampered packet poisoned replay window: %v", err)
	}
}

func verifyEnvelopePingProbe(t *testing.T, a, b *SessionCipher, base time.Time) {
	t.Helper()
	pp, err := (PingProbe{Kind: PingKindRequest, ProbeID: 99, TxMonoNano: 123456}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ppkt, _, err := a.SealFrameAt(nil, FramePingProbe, pp[:], base)
	if err != nil {
		t.Fatal(err)
	}
	ft, pt, _, err := b.OpenFrameAt(nil, ppkt, base)
	if err != nil || ft != FramePingProbe {
		t.Fatalf("OpenFrame PingProbe: %v %v", ft, err)
	}
	gotPP, err := UnmarshalPingProbe(pt)
	if err != nil || gotPP.Kind != PingKindRequest || gotPP.ProbeID != 99 || gotPP.TxMonoNano != 123456 {
		t.Fatalf("PingProbe mismatch: %+v %v", gotPP, err)
	}
}

func verifyEnvelopeRekeyBounds(t *testing.T, a *SessionCipher, payload []byte, base time.Time) {
	t.Helper()
	softAfter := a.SoftRekeyAfter()
	if softAfter < SoftRekeyMin || softAfter > SoftRekeyMax {
		t.Fatalf("SoftRekeyAfter=%v outside [%v, %v]", softAfter, SoftRekeyMin, SoftRekeyMax)
	}
	if a.NeedsSoftRekey(base.Add(softAfter - time.Second)) {
		t.Fatalf("premature soft rekey before %v", softAfter)
	}
	if !a.NeedsSoftRekey(base.Add(softAfter)) {
		t.Fatalf("expected soft rekey at %v", softAfter)
	}
	if a.IsHardExpired(base.Add(HardRekeyTime - time.Second)) {
		t.Fatalf("premature hard expiry")
	}
	if !a.IsHardExpired(base.Add(HardRekeyTime)) {
		t.Fatalf("expected hard expiry at 180s")
	}
	if _, _, err := a.SealFrameAt(nil, FrameData, payload, base.Add(HardRekeyTime)); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}
}

func TestSoftRekeyJitterDistribution(t *testing.T) {
	const (
		samples       = 256
		streamTimeout = 15 * time.Second
	)
	if SoftRekeyMax+streamTimeout+RekeyOverlapTime >= HardRekeyTime {
		t.Fatalf("rekey safety bound violated: %v + %v + %v >= %v",
			SoftRekeyMax, streamTimeout, RekeyOverlapTime, HardRekeyTime)
	}

	suite, err := aead.Lookup(aead.SuiteAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x42}, suite.KeySize())
	iv := bytes.Repeat([]byte{0x24}, suite.NonceSize())
	base := time.Now()

	seen := make(map[time.Duration]struct{}, samples)
	vals := make([]float64, samples)
	minVal := time.Duration(math.MaxInt64)
	var maxVal time.Duration
	var sum float64

	for i := range samples {
		sc, err := NewSessionCipher(SessionKeys{
			SuiteID: aead.SuiteAES256GCM, LocalRxIndex: 1, RemoteRxIndex: 2,
			TxKey: key, TxIV: iv, RxKey: key, RxIV: iv, CreatedAt: base,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := sc.SoftRekeyAfter()
		sc.Close()

		if d < SoftRekeyMin || d > SoftRekeyMax {
			t.Fatalf("sample %d: SoftRekeyAfter=%v outside [%v, %v]", i, d, SoftRekeyMin, SoftRekeyMax)
		}
		if d < minVal {
			minVal = d
		}
		if d > maxVal {
			maxVal = d
		}
		seen[d] = struct{}{}
		sec := d.Seconds()
		vals[i] = sec
		sum += sec
	}

	if len(seen) < 200 {
		t.Fatalf("distinct jitter values=%d, want >= 200", len(seen))
	}
	mean := sum / float64(samples)
	if mean < 100.0 || mean > 110.0 {
		t.Fatalf("jitter mean=%.3fs outside [100s, 110s]", mean)
	}
	var varSum float64
	for _, v := range vals {
		diff := v - mean
		varSum += diff * diff
	}
	stddev := math.Sqrt(varSum / float64(samples))
	if stddev < 5.0 {
		t.Fatalf("jitter stddev=%.3fs, want >= 5s", stddev)
	}
}

func TestReplayWindow2048(t *testing.T) {
	var w ReplayWindow
	if !w.Accept(0) {
		t.Fatal("seq 0 should be accepted")
	}
	if w.Accept(0) {
		t.Fatal("duplicate seq 0 should fail")
	}
	if !w.Accept(2047) {
		t.Fatal("seq 2047 should be accepted")
	}
	// Seq 0 is now diff=2047 < 2048, duplicate must still be rejected.
	if w.Check(0) || w.Accept(0) {
		t.Fatal("seq 0 replay should fail at highest=2047")
	}
	// Seq 1 is diff=2046 < 2048, unseen must succeed.
	if !w.Accept(1) {
		t.Fatal("seq 1 should be accepted within 2048 window")
	}
	// Advance to 2048: seq 0 falls out of window (diff=2048 >= 2048).
	if !w.Accept(2048) {
		t.Fatal("seq 2048 should be accepted")
	}
	if w.Check(0) || w.Accept(0) {
		t.Fatal("seq 0 should be rejected outside 2048 window")
	}
	if !w.Accept(2046) {
		t.Fatal("seq 2046 should be accepted")
	}
	// Large jump > ReplayWindowSize resets the window.
	if !w.Accept(10000) {
		t.Fatal("large jump should be accepted")
	}
	if w.Accept(7952) {
		t.Fatal("diff=2048 must be rejected")
	}
	if !w.Accept(7953) {
		t.Fatal("diff=2047 must be accepted")
	}
}

func TestReplayWindowNoWordAliasing(t *testing.T) {
	// Minimal 3-call reproducer: a 2048-bit window spans 33 distinct 64-bit words
	// whenever (highest & 63) != 63, so word 32 must never alias word 0.
	var w ReplayWindow
	if !w.Accept(63) {
		t.Fatal("Accept(63) should succeed")
	}
	if !w.Accept(2048) {
		t.Fatal("Accept(2048) should succeed")
	}
	if w.Check(63) || w.Accept(63) {
		t.Fatal("duplicate seq 63 must be rejected at highest=2048 (diff=1985 < 2048)")
	}

	// Fuzzer boundary case: highest=3295, seq=1248 (diff=2047).
	var w2 ReplayWindow
	if !w2.Accept(1248) {
		t.Fatal("Accept(1248) should succeed")
	}
	if !w2.Accept(3295) {
		t.Fatal("Accept(3295) should succeed")
	}
	if w2.Check(1248) || w2.Accept(1248) {
		t.Fatal("duplicate seq 1248 must be rejected at highest=3295 (diff=2047 < 2048)")
	}

	// Exhaustive sweep across every word-alignment offset for diff = 2047.
	for base := range uint64(128) {
		var w3 ReplayWindow
		if !w3.Accept(base) {
			t.Fatalf("base=%d initial Accept failed", base)
		}
		hi := base + ReplayWindowSize - 1
		if !w3.Accept(hi) {
			t.Fatalf("base=%d Accept(%d) failed", base, hi)
		}
		if w3.Check(base) || w3.Accept(base) {
			t.Fatalf("base=%d replay escaped at hi=%d (diff=%d)", base, hi, hi-base)
		}
	}
}
