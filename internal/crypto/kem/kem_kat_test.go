package kem

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"testing"
)

type kemDetReader struct {
	seed [32]byte
	ctr  uint64
	buf  []byte
}

func newKEMDetReader(label string) *kemDetReader {
	return &kemDetReader{seed: sha256.Sum256([]byte(label))}
}

func (d *kemDetReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if len(d.buf) == 0 {
			h := sha512.New()
			h.Write(d.seed[:])
			var c [8]byte
			for i := range 8 {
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

// TestMLKEM1024DeterministicSeedKAT validates FIPS 203 ML-KEM-1024 deterministic
// seed-based key derivation, round-trip, implicit rejection determinism, and
// malformed length rejection.
func TestMLKEM1024DeterministicSeedKAT(t *testing.T) {
	seed := make([]byte, mlkem.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	dk1, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatalf("NewDecapsulationKey1024(1): %v", err)
	}
	dk2, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatalf("NewDecapsulationKey1024(2): %v", err)
	}
	ek1Bytes := dk1.EncapsulationKey().Bytes()
	ek2Bytes := dk2.EncapsulationKey().Bytes()
	if len(ek1Bytes) != mlkem.EncapsulationKeySize1024 {
		t.Fatalf("unexpected ek len: %d", len(ek1Bytes))
	}
	if !bytes.Equal(ek1Bytes, ek2Bytes) {
		t.Fatal("ML-KEM-1024 key derivation from identical seed is non-deterministic")
	}

	// Verify pinned encapsulation key digest so FIPS 203 derivation drift is caught.
	const wantEKSHA = "3a05c1d65fcaec3bec38e85c46d68bbcebf4070bf604e77024b5c19d7163b627"
	ekSum := sha256.Sum256(ek1Bytes)
	if ekHex := hex.EncodeToString(ekSum[:]); ekHex != wantEKSHA {
		t.Fatalf("ML-KEM-1024 encapsulation key SHA-256 drift: got %s want %s", ekHex, wantEKSHA)
	}

	// Encapsulate + Decapsulate round-trip.
	ssEnc, ct := dk1.EncapsulationKey().Encapsulate()
	if len(ct) != mlkem.CiphertextSize1024 || len(ssEnc) != mlkem.SharedKeySize {
		t.Fatalf("unexpected ct/ss sizes: ct=%d ss=%d", len(ct), len(ssEnc))
	}
	ssDec, err := dk2.Decapsulate(ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatal("ML-KEM-1024 shared secret mismatch")
	}

	verifyMLKEM1024ImplicitRejection(t, dk1, dk2, ct, ssEnc)
	verifyMLKEM1024LengthRejection(t, dk1, seed, ek1Bytes, ct)
}

func verifyMLKEM1024ImplicitRejection(t *testing.T, dk1, dk2 *mlkem.DecapsulationKey1024, ct, ssEnc []byte) {
	t.Helper()
	badCT := append([]byte(nil), ct...)
	badCT[0] ^= 0x01
	rej1, err := dk1.Decapsulate(badCT)
	if err != nil {
		t.Fatalf("expected implicit rejection, got error: %v", err)
	}
	rej2, err := dk2.Decapsulate(badCT)
	if err != nil {
		t.Fatalf("expected implicit rejection(2), got error: %v", err)
	}
	if !bytes.Equal(rej1, rej2) {
		t.Fatal("ML-KEM-1024 implicit rejection non-deterministic")
	}
	if bytes.Equal(rej1, ssEnc) {
		t.Fatal("ML-KEM-1024 mutated ciphertext recovered real shared secret")
	}
}

func verifyMLKEM1024LengthRejection(t *testing.T, dk *mlkem.DecapsulationKey1024, seed, ekBytes, ct []byte) {
	t.Helper()
	if _, err := mlkem.NewDecapsulationKey1024(seed[:mlkem.SeedSize-1]); err == nil {
		t.Fatal("expected error for short seed")
	}
	if _, err := mlkem.NewEncapsulationKey1024(ekBytes[:len(ekBytes)-1]); err == nil {
		t.Fatal("expected error for short encapsulation key")
	}
	if _, err := dk.Decapsulate(ct[:len(ct)-1]); err == nil {
		t.Fatal("expected error for truncated ciphertext")
	}
}

// TestHybridKEMDomainSeparationAndRejection tests cross-suite domain separation,
// wrong-key decapsulation, truncated/wrong-length inputs, invalid curve points,
// low-order X448 points, and fail-closed classical downgrade gating.
func TestHybridKEMDomainSeparationAndRejection(t *testing.T) {
	// 1. Domain separation in combineSecrets across suite IDs.
	ssC := bytes.Repeat([]byte{0x11}, 66)
	ssPQ := bytes.Repeat([]byte{0x22}, 32)
	k1, err := combineSecrets(SuiteP521MLKEM1024, ssC, ssPQ)
	if err != nil {
		t.Fatalf("combineSecrets(SuiteP521MLKEM1024): %v", err)
	}
	k2, err := combineSecrets(SuiteX448SNTRUP1277, ssC, ssPQ)
	if err != nil {
		t.Fatalf("combineSecrets(SuiteX448SNTRUP1277): %v", err)
	}
	k3, err := combineSecrets(SuiteP521Classical, ssC, nil)
	if err != nil {
		t.Fatalf("combineSecrets(SuiteP521Classical): %v", err)
	}
	if bytes.Equal(k1, k2) || bytes.Equal(k1, k3) || bytes.Equal(k2, k3) {
		t.Fatal("combineSecrets failed domain separation across suite IDs")
	}

	// Classical downgrade must stay disabled unless explicitly opted in.
	if _, err := Lookup(SuiteP521Classical, false); !errors.Is(err, ErrClassicalDowngradeDisabled) {
		t.Fatalf("expected ErrClassicalDowngradeDisabled, got %v", err)
	}

	// 2. Hybrid suite negative tests (P-521+ML-KEM-1024 and X448+sntrup1277).
	for _, id := range []uint16{SuiteP521MLKEM1024, SuiteX448SNTRUP1277} {
		s, err := Lookup(id, false)
		if err != nil {
			t.Fatalf("Lookup(0x%04x): %v", id, err)
		}
		t.Run(s.Name(), func(t *testing.T) {
			verifyHybridKEMSuiteNegativeCases(t, id, s)
		})
	}
}

func verifyHybridKEMSuiteNegativeCases(t *testing.T, id uint16, s Suite) {
	t.Helper()
	pubA, privA, err := s.GenerateKey(newKEMDetReader(s.Name() + "-a"))
	if err != nil {
		t.Fatalf("GenerateKey(A): %v", err)
	}
	_, privB, err := s.GenerateKey(newKEMDetReader(s.Name() + "-b"))
	if err != nil {
		t.Fatalf("GenerateKey(B): %v", err)
	}
	ct, ssEnc, err := s.Encapsulate(rand.Reader, pubA)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	ssOK, err := s.Decapsulate(privA, ct)
	if err != nil || !bytes.Equal(ssOK, ssEnc) {
		t.Fatalf("valid Decapsulate failed: err=%v", err)
	}
	ssWrong, err := s.Decapsulate(privB, ct)
	if err == nil && bytes.Equal(ssWrong, ssEnc) {
		t.Fatal("wrong private key recovered real shared secret")
	}

	verifyHybridKEMLengthChecks(t, s, pubA, privA, ct)
	verifyHybridKEMCrossSuite(t, id, s, privA)
	verifyHybridKEMMutations(t, id, s, hybridKEMFixture{pubA: pubA, privA: privA, ct: ct, ssEnc: ssEnc})
}

func verifyHybridKEMLengthChecks(t *testing.T, s Suite, pubA, privA, ct []byte) {
	t.Helper()
	if _, _, err := s.Encapsulate(rand.Reader, pubA[:len(pubA)-1]); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("truncated pubkey: expected ErrInvalidPublicKey, got %v", err)
	}
	if _, _, err := s.Encapsulate(rand.Reader, append(append([]byte(nil), pubA...), 0x00)); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("extended pubkey: expected ErrInvalidPublicKey, got %v", err)
	}
	if _, err := s.Decapsulate(privA[:len(privA)-1], ct); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("truncated privkey: expected ErrInvalidPrivateKey, got %v", err)
	}
	if _, err := s.Decapsulate(privA, ct[:len(ct)-1]); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("truncated ct: expected ErrInvalidCiphertext, got %v", err)
	}
	if _, err := s.Decapsulate(privA, append(append([]byte(nil), ct...), 0x00)); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("extended ct: expected ErrInvalidCiphertext, got %v", err)
	}
}

func verifyHybridKEMCrossSuite(t *testing.T, id uint16, s Suite, privA []byte) {
	t.Helper()
	otherID := SuiteX448SNTRUP1277
	if id == SuiteX448SNTRUP1277 {
		otherID = SuiteP521MLKEM1024
	}
	other, _ := Lookup(otherID, false)
	otherPub, _, err := other.GenerateKey(newKEMDetReader(other.Name() + "-cross"))
	if err != nil {
		t.Fatalf("other GenerateKey: %v", err)
	}
	otherCT, _, err := other.Encapsulate(rand.Reader, otherPub)
	if err != nil {
		t.Fatalf("other Encapsulate: %v", err)
	}
	if _, err := s.Decapsulate(privA, otherCT); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("cross-suite ct: expected ErrInvalidCiphertext, got %v", err)
	}
	if _, _, err := s.Encapsulate(rand.Reader, otherPub); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("cross-suite pubkey: expected ErrInvalidPublicKey, got %v", err)
	}
}

type hybridKEMFixture struct {
	pubA  []byte
	privA []byte
	ct    []byte
	ssEnc []byte
}

func verifyHybridKEMMutations(t *testing.T, id uint16, s Suite, fx hybridKEMFixture) {
	t.Helper()
	badC := append([]byte(nil), fx.ct...)
	badC[0] ^= 0x01
	if ssBadC, err := s.Decapsulate(fx.privA, badC); err == nil && bytes.Equal(ssBadC, fx.ssEnc) {
		t.Fatal("mutated classical ciphertext component recovered real shared secret")
	}

	badPQ := append([]byte(nil), fx.ct...)
	badPQ[len(badPQ)-1] ^= 0x01
	ssBadPQ, err := s.Decapsulate(fx.privA, badPQ)
	if err != nil {
		t.Fatalf("mutated PQ ciphertext expected implicit rejection, got err: %v", err)
	}
	if bytes.Equal(ssBadPQ, fx.ssEnc) {
		t.Fatal("mutated PQ ciphertext component recovered real shared secret")
	}

	if id == SuiteX448SNTRUP1277 {
		zeroPub := make([]byte, s.PublicKeySize())
		copy(zeroPub[s.ClassicalPubKeySize():], fx.pubA[s.ClassicalPubKeySize():])
		if _, _, err := s.Encapsulate(rand.Reader, zeroPub); !errors.Is(err, ErrLowOrderPoint) {
			t.Fatalf("X448 all-zero pubkey: expected ErrLowOrderPoint, got %v", err)
		}
		zeroCT := make([]byte, s.CiphertextSize())
		copy(zeroCT[s.ClassicalCTSize():], fx.ct[s.ClassicalCTSize():])
		if _, err := s.Decapsulate(fx.privA, zeroCT); !errors.Is(err, ErrLowOrderPoint) {
			t.Fatalf("X448 all-zero ct: expected ErrLowOrderPoint, got %v", err)
		}
	}
	if id == SuiteP521MLKEM1024 {
		badPtPub := append([]byte(nil), fx.pubA...)
		badPtPub[0] = 0x02
		if _, _, err := s.Encapsulate(rand.Reader, badPtPub); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("P-521 invalid point prefix: expected ErrInvalidPublicKey, got %v", err)
		}
	}
}
