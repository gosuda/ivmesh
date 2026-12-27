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

func TestReplayWindow8192(t *testing.T) {
	var w ReplayWindow
	if !w.Accept(0) {
		t.Fatal("seq 0 should be accepted")
	}
	if w.Accept(0) {
		t.Fatal("duplicate seq 0 should fail")
	}
	if !w.Accept(ReplayWindowSize - 1) {
		t.Fatal("seq 8191 should be accepted")
	}
	// Seq 0 is now diff=8191 < 8192, duplicate must still be rejected.
	if w.Check(0) || w.Accept(0) {
		t.Fatal("seq 0 replay should fail at highest=8191")
	}
	// Seq 1 is diff=8190 < 8192, unseen must succeed.
	if !w.Accept(1) {
		t.Fatal("seq 1 should be accepted within 8192 window")
	}
	// Advance to 8192: seq 0 falls out of window (diff=8192 >= 8192).
	if !w.Accept(ReplayWindowSize) {
		t.Fatal("seq 8192 should be accepted")
	}
	if w.Check(0) || w.Accept(0) {
		t.Fatal("seq 0 should be rejected outside 8192 window")
	}
	if !w.Accept(ReplayWindowSize - 2) {
		t.Fatal("seq 8190 should be accepted")
	}
	// Large jump > ReplayWindowSize resets the window.
	if !w.Accept(30000) {
		t.Fatal("large jump should be accepted")
	}
	if w.Accept(30000 - ReplayWindowSize) {
		t.Fatal("diff=8192 must be rejected")
	}
	if !w.Accept(30000 - ReplayWindowSize + 1) {
		t.Fatal("diff=8191 must be accepted")
	}
}

func assertReplaySequentialNoAliasing(t *testing.T) {
	t.Helper()
	var wFill ReplayWindow
	for seq := range uint64(ReplayWindowSize) {
		if !wFill.Accept(seq) {
			t.Fatalf("Accept(%d) failed", seq)
		}
	}
	if !wFill.Accept(ReplayWindowSize) {
		t.Fatal("Accept(8192) failed")
	}
	for seq := uint64(1); seq < 64; seq++ {
		if wFill.Check(seq) || wFill.Accept(seq) {
			t.Fatalf("word-aliasing escape at seq=%d after highest=8192", seq)
		}
	}
}

func assertReplayAllAlignmentsNoAliasing(t *testing.T) {
	t.Helper()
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

func TestReplayWindowNoWordAliasing(t *testing.T) {
	// An 8192-bit window spans 129 distinct 64-bit words whenever (highest & 63) != 63,
	// so word 128 must never alias word 0.
	var w ReplayWindow
	if !w.Accept(63) || !w.Accept(ReplayWindowSize) {
		t.Fatal("Accept(63) and Accept(8192) should succeed")
	}
	if w.Check(63) || w.Accept(63) {
		t.Fatal("duplicate seq 63 must be rejected at highest=8192")
	}
	assertReplaySequentialNoAliasing(t)
	assertReplayAllAlignmentsNoAliasing(t)
}

func assertInPlaceErrorAndReplayPaths(t *testing.T, a, b *SessionCipher, base time.Time) {
	t.Helper()
	const headroom = 48
	shortBuf := make([]byte, headroom+8, headroom+8+TagSize-1)
	copy(shortBuf[headroom:], []byte("12345678"))
	origSnap := append([]byte(nil), shortBuf...)
	beforeStats := a.Stats()
	if _, _, err := a.SealFrameInPlace(shortBuf, headroom, 8, FrameData, base); !errors.Is(err, ErrPacketTooShort) {
		t.Fatalf("short cap err = %v, want ErrPacketTooShort", err)
	}
	if !bytes.Equal(shortBuf, origSnap) || a.Stats().TxPackets != beforeStats.TxPackets {
		t.Fatal("SealFrameInPlace mutated buffer or txCounter on error")
	}

	badKeepalive := make([]byte, headroom+8, headroom+8+TagSize)
	copy(badKeepalive[headroom:], []byte("SECRET!!"))
	if _, _, err := a.SealFrameInPlace(badKeepalive, headroom, 8, FrameKeepalive, base); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("bad keepalive seal err = %v, want ErrInvalidPayload", err)
	}

	rawWire, _, err := a.SealFrameAt(nil, FrameData, []byte("SENSITIVE"), base)
	if err != nil {
		t.Fatal(err)
	}
	rawCopy := append([]byte(nil), rawWire...)
	if _, _, _, err := b.OpenFrameInPlace(rawWire, base); err != nil {
		t.Fatalf("first OpenFrameInPlace: %v", err)
	}
	if _, _, _, err := b.OpenFrameInPlace(rawCopy, base); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("replay OpenFrameInPlace err = %v, want ErrReplayDetected", err)
	}
}

func TestInPlaceSealOpenBoundsAndZeroing(t *testing.T) {
	base := time.Now()
	a, b := makePair(t, aead.SuiteAES256GCM, base)
	defer a.Close()
	defer b.Close()

	// Valid in-place roundtrip preserving full remaining capacity after HeaderSize.
	const headroom = 48
	const tailroom = 128
	payload := []byte("in-place-aead-payload-0123456789")
	buf := make([]byte, headroom+len(payload), headroom+len(payload)+tailroom)
	copy(buf[headroom:], payload)

	wire, ctr, err := a.SealFrameInPlace(buf, headroom, len(payload), FrameData, base)
	if err != nil || ctr != 0 || len(wire) != len(payload)+Overhead {
		t.Fatalf("SealFrameInPlace: len=%d ctr=%d err=%v", len(wire), ctr, err)
	}
	ft, pt, gotCtr, err := b.OpenFrameInPlace(wire, base)
	if err != nil || ft != FrameData || gotCtr != 0 || !bytes.Equal(pt, payload) {
		t.Fatalf("OpenFrameInPlace: ft=%v ctr=%d err=%v", ft, gotCtr, err)
	}
	if wantCap := cap(wire) - HeaderSize; cap(pt) != wantCap {
		t.Fatalf("OpenFrameInPlace cap(pt)=%d, want %d", cap(pt), wantCap)
	}

	assertInPlaceErrorAndReplayPaths(t, a, b, base)

	// Idempotent concurrent Close().
	a.Close()
	a.Close()
}

func TestVolumeRekeyRoleJitterCV(t *testing.T) {
	suite, err := aead.Lookup(aead.SuiteAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x42}, suite.KeySize())
	iv := bytes.Repeat([]byte{0x24}, suite.NonceSize())
	base := time.Now()

	const samples = 512
	effPkts := make([]float64, samples)
	effBytes := make([]float64, samples)
	for i := range samples {
		p, err := NewSessionCipher(SessionKeys{
			SuiteID: aead.SuiteAES256GCM, LocalRxIndex: 1, RemoteRxIndex: 2, RekeyRole: RekeyRolePrimary,
			TxKey: key, TxIV: iv, RxKey: key, RxIV: iv, CreatedAt: base,
		})
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewSessionCipher(SessionKeys{
			SuiteID: aead.SuiteAES256GCM, LocalRxIndex: 2, RemoteRxIndex: 1, RekeyRole: RekeyRoleSecondary,
			TxKey: key, TxIV: iv, RxKey: key, RxIV: iv, CreatedAt: base,
		})
		if err != nil {
			p.Close()
			t.Fatal(err)
		}
		if p.SoftRekeyPackets() > s.SoftRekeyPackets() || p.SoftRekeyBytes() > s.SoftRekeyBytes() {
			t.Fatalf("primary threshold (%d, %d) exceeded secondary (%d, %d)",
				p.SoftRekeyPackets(), p.SoftRekeyBytes(), s.SoftRekeyPackets(), s.SoftRekeyBytes())
		}
		if s.SoftRekeyPackets() > SoftRekeyPackets || s.SoftRekeyBytes() > SoftRekeyBytes {
			t.Fatalf("secondary exceeded hard soft-rekey ceiling")
		}
		effPkts[i] = float64(min(p.SoftRekeyPackets(), s.SoftRekeyPackets()))
		effBytes[i] = float64(min(p.SoftRekeyBytes(), s.SoftRekeyBytes()))
		p.Close()
		s.Close()
	}

	checkCV := func(name string, vals []float64) {
		var sum float64
		for _, v := range vals {
			sum += v
		}
		mean := sum / float64(len(vals))
		var sq float64
		for _, v := range vals {
			d := v - mean
			sq += d * d
		}
		cv := math.Sqrt(sq/float64(len(vals))) / mean
		if cv < 0.12 {
			t.Fatalf("%s CV = %.4f, want >= 0.12", name, cv)
		}
	}
	checkCV("effective-packets", effPkts)
	checkCV("effective-bytes", effBytes)
}
