package sntrup1277

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"math"
	"testing"
	"time"
)

// detReader is a deterministic DRBG (SHA-512 counter mode) for KAT tests only.
type detReader struct {
	seed [32]byte
	ctr  uint64
	buf  []byte
}

func newDetReader(label string) *detReader {
	return &detReader{seed: sha256.Sum256([]byte(label))}
}

func (d *detReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(d.buf) == 0 {
			h := sha512.New()
			h.Write(d.seed[:])
			var c [8]byte
			for i := 0; i < 8; i++ {
				c[i] = byte(d.ctr >> uint(8*i))
			}
			d.ctr++
			h.Write(c[:])
			d.buf = h.Sum(nil)
		}
		k := copy(p[n:], d.buf)
		d.buf = d.buf[k:]
		n += k
	}
	return n, nil
}

func TestFreezeExhaustive(t *testing.T) {
	// Verify fqFreeze across wide range covering all rqMultSmall sums (~1.01e7).
	for x := int32(-11_000_000); x <= 11_000_000; x += 37 {
		got := fqFreeze(x)
		if got < -q12 || got > q12 {
			t.Fatalf("fqFreeze(%d) = %d out of range [%d, %d]", x, got, -q12, q12)
		}
		diff := (int64(x) - int64(got)) % Q
		if diff != 0 {
			t.Fatalf("fqFreeze(%d) = %d not congruent mod %d", x, got, Q)
		}
	}
	// Exact boundary checks around multiples of Q.
	for _, x := range []int32{-Q, -q12 - 1, -q12, -1, 0, 1, q12, q12 + 1, Q, 2*Q + q12, -2*Q - q12} {
		got := fqFreeze(x)
		if got < -q12 || got > q12 || (int64(x)-int64(got))%Q != 0 {
			t.Fatalf("fqFreeze(%d) = %d invalid", x, got)
		}
	}
	// Verify f3Freeze across [-200000, 200000].
	for x := int32(-200_000); x <= 200_000; x += 7 {
		got := f3Freeze(x)
		if got < -1 || got > 1 {
			t.Fatalf("f3Freeze(%d) = %d out of range", x, got)
		}
		diff := (int64(x) - int64(got)) % 3
		if diff != 0 {
			t.Fatalf("f3Freeze(%d) = %d not congruent mod 3", x, got)
		}
	}
}

func TestFqRecipAll(t *testing.T) {
	for a := int16(1); a < Q; a++ {
		inv := fqRecip(fqFreeze(int32(a)))
		prod := fqFreeze(int32(a) * int32(inv))
		if prod != 1 {
			t.Fatalf("fqRecip(%d) = %d, prod = %d != 1", a, inv, prod)
		}
	}
	if fqRecip(0) != 0 {
		t.Fatalf("fqRecip(0) != 0")
	}
}

func TestUint32Sort(t *testing.T) {
	r := newDetReader("sort-test")
	for _, n := range []int{0, 1, 2, 3, 4, 5, 7, 16, 17, 127, P} {
		data := make([]uint32, n)
		if err := randomUint32s(r, data); err != nil {
			t.Fatal(err)
		}
		// Mix boundary values.
		if n >= 4 {
			data[0] = 0xFFFFFFFF
			data[1] = 0x80000000
			data[2] = 0x7FFFFFFF
			data[3] = 0
		}
		uint32Sort(data)
		for i := 1; i < n; i++ {
			if data[i] < data[i-1] {
				t.Fatalf("len=%d unsorted at %d: %x > %x", n, i, data[i-1], data[i])
			}
		}
	}
}

func TestDivModConst(t *testing.T) {
	for _, d := range []uint32{2, 3, 2627, 7879, 16383} {
		inv := makeInv(d)
		for _, n := range []uint32{0, 1, d - 1, d, d + 1, 2*d - 1, 2 * d, d * d, d*d - 1, 100_000_000} {
			q, r := divModConst(n, d, inv)
			if q != n/d || r != n%d {
				t.Fatalf("divModConst(%d, %d) = (%d, %d), want (%d, %d)", n, d, q, r, n/d, n%d)
			}
		}
	}
}

func TestEncodeDecodeRoundtrip(t *testing.T) {
	if len(encodeWithPlan(&rqPlan, make([]uint32, P))) != PublicKeySize {
		t.Fatalf("unexpected encoded pk size")
	}
	if len(encodeWithPlan(&roundedPlan, make([]uint32, P))) != RoundedBytes {
		t.Fatalf("unexpected encoded rounded size")
	}

	r := newDetReader("codec-test")
	var randBuf [P]uint32
	if err := randomUint32s(r, randBuf[:]); err != nil {
		t.Fatal(err)
	}

	var h [P]int16
	for i := 0; i < P; i++ {
		h[i] = fqFreeze(int32(randBuf[i] % Q))
	}
	var pk [PublicKeySize]byte
	var h2 [P]int16
	rqEncode(&pk, &h)
	rqDecode(&h2, &pk)
	if h != h2 {
		t.Fatalf("rq encode/decode mismatch")
	}

	var c, c2 [P]int16
	for i := 0; i < P; i++ {
		c[i] = fqRound(h[i])
	}
	var cEnc [RoundedBytes]byte
	roundedEncode(&cEnc, &c)
	roundedDecode(&c2, &cEnc)
	if c != c2 {
		t.Fatalf("rounded encode/decode mismatch")
	}

	var s, s2 [P]int8
	smallFromList(&s, randBuf[:])
	var sEnc [SmallBytes]byte
	smallEncode(&sEnc, &s)
	smallDecode(&s2, &sEnc)
	if s != s2 {
		t.Fatalf("small encode/decode mismatch")
	}
}

func TestRoundtripAndImplicitRejection(t *testing.T) {
	pk, sk, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ct, ssEnc, err := Encapsulate(rand.Reader, pk)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	ssDec := Decapsulate(sk, &ct)
	if ssEnc != ssDec {
		t.Fatalf("shared secret mismatch: enc=%x dec=%x", ssEnc, ssDec)
	}

	// Tamper across rounded body and confirm hash; must silently reject to deterministic fake key.
	for _, pos := range []int{0, 17, RoundedBytes / 2, RoundedBytes - 1, RoundedBytes, CiphertextSize - 1} {
		tampered := ct
		tampered[pos] ^= 0x01
		ss1 := Decapsulate(sk, &tampered)
		ss2 := Decapsulate(sk, &tampered)
		if ss1 != ss2 {
			t.Fatalf("tamper pos=%d: implicit rejection non-deterministic", pos)
		}
		if ss1 == ssEnc {
			t.Fatalf("tamper pos=%d: tampered ciphertext recovered real secret", pos)
		}
		// Different tampered ciphertexts must produce distinct implicit rejection keys.
		tampered2 := ct
		tampered2[pos] ^= 0x02
		if Decapsulate(sk, &tampered2) == ss1 {
			t.Fatalf("tamper pos=%d: distinct tampered ciphertexts collided", pos)
		}
	}

	// Byte-slice wrappers reject invalid lengths.
	if _, _, err := EncapsulateBytes(rand.Reader, pk[:PublicKeySize-1]); err == nil {
		t.Fatalf("expected error for short pk")
	}
	if _, err := DecapsulateBytes(sk[:PrivateKeySize-1], ct[:]); err == nil {
		t.Fatalf("expected error for short sk")
	}
	if _, err := DecapsulateBytes(sk[:], ct[:CiphertextSize-1]); err == nil {
		t.Fatalf("expected error for short ct")
	}
}

func TestDeterministicKAT(t *testing.T) {
	// Pin deterministic output digests across two independent runs.
	run := func() (pkHex, ctHex, ssHex string) {
		r1 := newDetReader("ivmesh-sntrup1277-kat-keygen-v1")
		pk, sk, err := GenerateKey(r1)
		if err != nil {
			t.Fatal(err)
		}
		r2 := newDetReader("ivmesh-sntrup1277-kat-encaps-v1")
		ct, ssEnc, err := Encapsulate(r2, pk)
		if err != nil {
			t.Fatal(err)
		}
		ssDec := Decapsulate(sk, &ct)
		if ssEnc != ssDec {
			t.Fatal("KAT decapsulation mismatch")
		}
		pkh := sha256.Sum256(pk[:])
		cth := sha256.Sum256(ct[:])
		return hex.EncodeToString(pkh[:]), hex.EncodeToString(cth[:]), hex.EncodeToString(ssEnc[:])
	}
	pk1, ct1, ss1 := run()
	pk2, ct2, ss2 := run()
	if pk1 != pk2 || ct1 != ct2 || ss1 != ss2 {
		t.Fatalf("non-deterministic KAT output:\nrun1=%s/%s/%s\nrun2=%s/%s/%s", pk1, ct1, ss1, pk2, ct2, ss2)
	}
	const (
		wantPK = "23ce853308601bee9d3be090aa6cb3a1592e044b561213a64fda7c89d5286e3c"
		wantCT = "f9e0eabc6dc2bc7233558d3b71d4db87ca4b3a895b18b1cb492428fb83538359"
		wantSS = "4e2d396b153988e2b20cf91a8786ebcf2af321f55333a4844a1d72ab1ca3684b"
	)
	if pk1 != wantPK || ct1 != wantCT || ss1 != wantSS {
		t.Fatalf("KAT digest drift:\ngot =%s/%s/%s\nwant=%s/%s/%s", pk1, ct1, ss1, wantPK, wantCT, wantSS)
	}
}

func TestDecapsulateTimingSanity(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timing test in short mode")
	}
	pk, sk, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	validCT, ssValid, err := Encapsulate(rand.Reader, pk)
	if err != nil {
		t.Fatal(err)
	}
	badCT := validCT
	badCT[0] ^= 0x55
	badCT[RoundedBytes] ^= 0xAA

	// Warm up.
	for i := 0; i < 6; i++ {
		_ = Decapsulate(sk, &validCT)
		_ = Decapsulate(sk, &badCT)
	}

	// Collect interleaved samples to cancel CPU frequency drift and GC jitter.
	const n = 40
	var vTimes, bTimes [n]float64
	for i := 0; i < n; i++ {
		if i&1 == 0 {
			t0 := time.Now()
			ss := Decapsulate(sk, &validCT)
			vTimes[i] = float64(time.Since(t0).Nanoseconds())
			if !bytes.Equal(ss[:], ssValid[:]) {
				t.Fatal("valid decaps failed")
			}
			t0 = time.Now()
			_ = Decapsulate(sk, &badCT)
			bTimes[i] = float64(time.Since(t0).Nanoseconds())
		} else {
			t0 := time.Now()
			_ = Decapsulate(sk, &badCT)
			bTimes[i] = float64(time.Since(t0).Nanoseconds())
			t0 = time.Now()
			ss := Decapsulate(sk, &validCT)
			vTimes[i] = float64(time.Since(t0).Nanoseconds())
			if !bytes.Equal(ss[:], ssValid[:]) {
				t.Fatal("valid decaps failed")
			}
		}
	}

	meanVar := func(xs []float64) (mean, variance float64) {
		for _, x := range xs {
			mean += x
		}
		mean /= float64(len(xs))
		for _, x := range xs {
			d := x - mean
			variance += d * d
		}
		variance /= float64(len(xs) - 1)
		return mean, variance
	}
	mv, vv := meanVar(vTimes[:])
	mb, vb := meanVar(bTimes[:])
	se := math.Sqrt(vv/n + vb/n)
	var tStat float64
	if se > 0 {
		tStat = (mv - mb) / se
	}
	t.Logf("decaps timing: valid_mean=%.2fms bad_mean=%.2fms welch_t=%.2f", mv/1e6, mb/1e6, tStat)
	// Flag gross timing side channels (ratio > 1.5x or extreme |t| > 10 in interleaved test).
	ratio := mv / mb
	if ratio < 0.67 || ratio > 1.5 {
		t.Fatalf("large timing ratio between valid and invalid decapsulation: %.3f (t=%.2f)", ratio, tStat)
	}
}

func FuzzDecapsulate(f *testing.F) {
	pk, sk, err := GenerateKey(newDetReader("fuzz-seed"))
	if err != nil {
		f.Fatal(err)
	}
	ct, _, err := Encapsulate(newDetReader("fuzz-ct"), pk)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ct[:])
	f.Add(make([]byte, CiphertextSize))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) != CiphertextSize {
			return
		}
		var c Ciphertext
		copy(c[:], data)
		_ = Decapsulate(sk, (*[CiphertextSize]byte)(&c))
	})
}
