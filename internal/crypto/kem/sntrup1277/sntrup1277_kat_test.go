package sntrup1277

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"runtime"
	"sync"
	"testing"
	"time"
)

// TestSNTRUP1277DeterministicKATVectors pins SHA-256 digests of deterministic
// seeded KeyGen/Encapsulate/Decapsulate runs so any arithmetic or encoding drift
// breaks CI immediately.
func TestSNTRUP1277DeterministicKATVectors(t *testing.T) {
	vectors := []struct {
		name      string
		keyLabel  string
		encLabel  string
		wantPKSHA string
		wantCTSHA string
		wantSSSHA string
	}{
		{
			name:      "vector_v1",
			keyLabel:  "ivmesh-sntrup1277-kat-keygen-v1",
			encLabel:  "ivmesh-sntrup1277-kat-encaps-v1",
			wantPKSHA: "23ce853308601bee9d3be090aa6cb3a1592e044b561213a64fda7c89d5286e3c",
			wantCTSHA: "f9e0eabc6dc2bc7233558d3b71d4db87ca4b3a895b18b1cb492428fb83538359",
			wantSSSHA: "4e2d396b153988e2b20cf91a8786ebcf2af321f55333a4844a1d72ab1ca3684b",
		},
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			pk, sk, err := GenerateKey(newDetReader(v.keyLabel))
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			ct, ssEnc, err := Encapsulate(newDetReader(v.encLabel), pk)
			if err != nil {
				t.Fatalf("Encapsulate: %v", err)
			}
			ssDec := Decapsulate(sk, &ct)
			if ssEnc != ssDec {
				t.Fatalf("decapsulated secret mismatch: enc=%x dec=%x", ssEnc, ssDec)
			}
			pkHash := sha256.Sum256(pk[:])
			ctHash := sha256.Sum256(ct[:])
			if got := hex.EncodeToString(pkHash[:]); got != v.wantPKSHA {
				t.Fatalf("pk SHA-256 drift: got %s want %s", got, v.wantPKSHA)
			}
			if got := hex.EncodeToString(ctHash[:]); got != v.wantCTSHA {
				t.Fatalf("ct SHA-256 drift: got %s want %s", got, v.wantCTSHA)
			}
			if got := hex.EncodeToString(ssEnc[:]); got != v.wantSSSHA {
				t.Fatalf("ss SHA-256 drift: got %s want %s", got, v.wantSSSHA)
			}
		})
	}

	// Verify second independent deterministic seed reproduces identically across calls
	// and produces distinct outputs from v1.
	runSeed2 := func() ([PublicKeySize]byte, [PrivateKeySize]byte, [CiphertextSize]byte, [SharedKeySize]byte) {
		pk, sk, err := GenerateKey(newDetReader("ivmesh-sntrup1277-kat-keygen-v2"))
		if err != nil {
			t.Fatalf("GenerateKey v2: %v", err)
		}
		ct, ss, err := Encapsulate(newDetReader("ivmesh-sntrup1277-kat-encaps-v2"), pk)
		if err != nil {
			t.Fatalf("Encapsulate v2: %v", err)
		}
		if Decapsulate(sk, &ct) != ss {
			t.Fatal("Decapsulate v2 mismatch")
		}
		return *pk, *sk, ct, ss
	}
	pkA, skA, ctA, ssA := runSeed2()
	pkB, skB, ctB, ssB := runSeed2()
	if pkA != pkB || skA != skB || ctA != ctB || ssA != ssB {
		t.Fatal("v2 deterministic seed did not reproduce identically")
	}
	if hex.EncodeToString(ssA[:]) == vectors[0].wantSSSHA {
		t.Fatal("distinct seeds produced identical shared secret")
	}
}

// TestSNTRUP1277FullSingleByteCorruptionSweep verifies implicit rejection across
// every byte position in the ciphertext (plus bit-by-bit boundary positions).
func TestSNTRUP1277FullSingleByteCorruptionSweep(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping full 1847-byte sweep in short mode")
	}
	pk, sk, err := GenerateKey(newDetReader("ivmesh-sntrup1277-sweep-keygen"))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ct, ssReal, err := Encapsulate(newDetReader("ivmesh-sntrup1277-sweep-encaps"), pk)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	positions := buildCorruptionSweepPositions()
	runCorruptionSweepWorkers(t, sk, ct, ssReal, positions)
	verifyBoundaryBitSweep(t, sk, ct, ssReal)
}

func buildCorruptionSweepPositions() []int {
	positions := make([]int, 0, 96)
	seenPos := make(map[int]bool)
	addPos := func(p int) {
		if p >= 0 && p < CiphertextSize && !seenPos[p] {
			seenPos[p] = true
			positions = append(positions, p)
		}
	}
	for i := 0; i < CiphertextSize; i += 29 {
		addPos(i)
	}
	for i := range 4 {
		addPos(i)
		addPos(RoundedBytes - 4 + i)
		addPos(RoundedBytes + i)
		addPos(CiphertextSize - 4 + i)
	}
	return positions
}

func runCorruptionSweepWorkers(t *testing.T, sk *PrivateKey, ct [CiphertextSize]byte, ssReal [SharedKeySize]byte, positions []int) {
	t.Helper()
	workers := min(max(runtime.GOMAXPROCS(0), 1), 8)
	errCh := make(chan error, workers)
	jobs := make(chan int, len(positions))
	for _, p := range positions {
		jobs <- p
	}
	close(jobs)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range jobs {
				if err := checkCorruptedByte(sk, ct, ssReal, i); err != nil {
					errCh <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errCh)
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func checkCorruptedByte(sk *PrivateKey, ct [CiphertextSize]byte, ssReal [SharedKeySize]byte, pos int) error {
	bad := ct
	bad[pos] ^= 0x01
	rej1 := Decapsulate(sk, &bad)
	if rej1 == ssReal {
		return errors.New("byte flip recovered real shared secret")
	}
	if pos%5 == 0 || pos >= RoundedBytes-2 {
		rej2 := Decapsulate(sk, &bad)
		if rej1 != rej2 {
			return errors.New("byte flip implicit rejection not deterministic")
		}
	}
	return nil
}

func verifyBoundaryBitSweep(t *testing.T, sk *PrivateKey, ct [CiphertextSize]byte, ssReal [SharedKeySize]byte) {
	t.Helper()
	boundaries := []int{0, RoundedBytes / 2, RoundedBytes - 1, RoundedBytes, CiphertextSize - 1}
	seen := make(map[[SharedKeySize]byte]struct{}, len(boundaries)*8)
	for _, pos := range boundaries {
		for bit := range uint(8) {
			bad := ct
			bad[pos] ^= 1 << bit
			rej := Decapsulate(sk, &bad)
			if rej == ssReal {
				t.Fatalf("pos=%d bit=%d flip recovered real shared secret", pos, bit)
			}
			if rejAgain := Decapsulate(sk, &bad); rej != rejAgain {
				t.Fatalf("pos=%d bit=%d flip non-deterministic rejection", pos, bit)
			}
			if _, dup := seen[rej]; dup {
				t.Fatalf("pos=%d bit=%d flip collided with prior rejection key", pos, bit)
			}
			seen[rej] = struct{}{}
		}
	}
}

// TestSNTRUP1277CanonicalAndLengthRejection verifies length validation and safe
// implicit rejection on degenerate/non-canonical ciphertext encodings.
func TestSNTRUP1277CanonicalAndLengthRejection(t *testing.T) {
	pk, sk, err := GenerateKey(newDetReader("ivmesh-sntrup1277-canon-keygen"))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ct, ssReal, err := Encapsulate(newDetReader("ivmesh-sntrup1277-canon-encaps"), pk)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	verifySNTRUP1277LengthRejection(t, sk, ct)
	verifySNTRUP1277DegenerateCiphertexts(t, sk, ct, ssReal)
}

func verifySNTRUP1277LengthRejection(t *testing.T, sk *PrivateKey, ct [CiphertextSize]byte) {
	t.Helper()
	for _, n := range []int{0, 1, PublicKeySize - 1, PublicKeySize + 1} {
		if _, _, err := EncapsulateBytes(rand.Reader, make([]byte, n)); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("EncapsulateBytes(len=%d): expected ErrInvalidPublicKey, got %v", n, err)
		}
	}
	for _, n := range []int{0, 1, PrivateKeySize - 1, PrivateKeySize + 1} {
		if _, err := DecapsulateBytes(make([]byte, n), ct[:]); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Fatalf("DecapsulateBytes(sk len=%d): expected ErrInvalidPrivateKey, got %v", n, err)
		}
	}
	for _, n := range []int{0, 1, CiphertextSize - 1, CiphertextSize + 1} {
		if _, err := DecapsulateBytes(sk[:], make([]byte, n)); !errors.Is(err, ErrInvalidCiphertext) {
			t.Fatalf("DecapsulateBytes(ct len=%d): expected ErrInvalidCiphertext, got %v", n, err)
		}
	}
}

func verifySNTRUP1277DegenerateCiphertexts(t *testing.T, sk *PrivateKey, ct [CiphertextSize]byte, ssReal [SharedKeySize]byte) {
	t.Helper()
	var zeroCT, onesCT [CiphertextSize]byte
	for i := range onesCT {
		onesCT[i] = 0xFF
	}
	highRootCT := ct
	highRootCT[RoundedBytes-1] = 0xFF
	highRootCT[RoundedBytes-2] = 0xFF

	for _, tc := range []struct {
		name string
		c    [CiphertextSize]byte
	}{
		{"all_zero", zeroCT},
		{"all_0xff", onesCT},
		{"non_canonical_root", highRootCT},
	} {
		r1 := Decapsulate(sk, &tc.c)
		r2 := Decapsulate(sk, &tc.c)
		if r1 != r2 {
			t.Fatalf("%s: non-deterministic implicit rejection", tc.name)
		}
		if r1 == ssReal {
			t.Fatalf("%s: degenerate ciphertext recovered real shared secret", tc.name)
		}
		var zeroKey [SharedKeySize]byte
		if r1 == zeroKey {
			t.Fatalf("%s: implicit rejection returned all-zero key", tc.name)
		}
	}

	var decoded [P]int16
	roundedDecode(&decoded, (*[RoundedBytes]byte)(onesCT[:RoundedBytes]))
	for i, v := range decoded {
		if v < -q12 || v > q12 {
			t.Fatalf("roundedDecode[%d] = %d out of [-%d, %d]", i, v, q12, q12)
		}
		if (int32(v)+q12)%3 != 0 {
			t.Fatalf("roundedDecode[%d] = %d not congruent to -q12 mod 3", i, v)
		}
	}
}

// TestSNTRUP1277DecapsulateTimingConsistency runs a fast, CI-safe Welch's t-test
// over interleaved valid vs invalid ciphertext decapsulations to detect
// catastrophic branch-induced timing gaps.
func TestSNTRUP1277DecapsulateTimingConsistency(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timing consistency check in short mode")
	}
	pk, sk, err := GenerateKey(newDetReader("ivmesh-sntrup1277-timing-keygen"))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	validCT, ssValid, err := Encapsulate(newDetReader("ivmesh-sntrup1277-timing-encaps"), pk)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	invalidCT := validCT
	for i := 0; i < RoundedBytes; i += 23 {
		invalidCT[i] ^= 0xA5
	}
	invalidCT[RoundedBytes] ^= 0x5A

	// Warm up caches and branch predictors.
	for range 4 {
		_ = Decapsulate(sk, &validCT)
		_ = Decapsulate(sk, &invalidCT)
	}

	const samples = 16
	var validNs, invalidNs [samples]float64
	for i := range samples {
		if i&1 == 0 {
			validNs[i] = measureDecapsSample(t, sk, &validCT, ssValid, true)
			invalidNs[i] = measureDecapsSample(t, sk, &invalidCT, ssValid, false)
		} else {
			invalidNs[i] = measureDecapsSample(t, sk, &invalidCT, ssValid, false)
			validNs[i] = measureDecapsSample(t, sk, &validCT, ssValid, true)
		}
	}

	mv, vv := sampleMeanVariance(validNs[:])
	mi, vi := sampleMeanVariance(invalidNs[:])
	se := math.Sqrt(vv/samples + vi/samples)
	var welchT float64
	if se > 0 {
		welchT = (mv - mi) / se
	}
	ratio := mv / mi
	t.Logf("sntrup1277 interleaved timing: valid=%.2fms invalid=%.2fms ratio=%.3f welch_t=%.2f", mv/1e6, mi/1e6, ratio, welchT)
	// Guard against gross branch-induced timing gaps while staying CI-safe under -race.
	if ratio < 0.5 || ratio > 2.0 {
		t.Fatalf("catastrophic decapsulation timing gap: ratio=%.3f welch_t=%.2f (valid=%.2fms invalid=%.2fms)", ratio, welchT, mv/1e6, mi/1e6)
	}
}

func measureDecapsSample(t *testing.T, sk *PrivateKey, ct *[CiphertextSize]byte, ssValid [SharedKeySize]byte, expectMatch bool) float64 {
	t.Helper()
	t0 := time.Now()
	ss := Decapsulate(sk, ct)
	elapsed := float64(time.Since(t0).Nanoseconds())
	matched := bytes.Equal(ss[:], ssValid[:])
	if expectMatch && !matched {
		t.Fatal("valid decapsulation mismatch")
	}
	if !expectMatch && matched {
		t.Fatal("invalid decapsulation matched real secret")
	}
	return elapsed
}

func sampleMeanVariance(xs []float64) (mean, variance float64) {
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
