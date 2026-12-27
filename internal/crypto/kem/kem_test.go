package kem

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestAllKEMSuites(t *testing.T) {
	// Classical-only P-521 must be rejected fail-closed by default.
	if _, err := Lookup(SuiteP521Classical, false); !errors.Is(err, ErrClassicalDowngradeDisabled) {
		t.Fatalf("expected ErrClassicalDowngradeDisabled, got %v", err)
	}
	if _, err := Lookup(0xFFFF, true); !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("expected ErrUnknownSuite, got %v", err)
	}

	for _, id := range SupportedIDs(true) {
		verifyKEMSuiteRoundTrip(t, id)
	}

	// Nil io.Reader must default to crypto/rand.Reader without panicking.
	def := Default()
	pub, priv, err := def.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey(nil): %v", err)
	}
	ct, ss1, err := def.Encapsulate(nil, pub)
	if err != nil {
		t.Fatalf("Encapsulate(nil): %v", err)
	}
	ss2, err := def.Decapsulate(priv, ct)
	if err != nil || !bytes.Equal(ss1, ss2) {
		t.Fatalf("Decapsulate after nil rand failed: %v", err)
	}
}

func verifyKEMSuiteRoundTrip(t *testing.T, id uint16) {
	t.Helper()
	s, err := Lookup(id, true)
	if err != nil {
		t.Fatalf("Lookup(0x%04x): %v", id, err)
	}
	pub, priv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("%s GenerateKey: %v", s.Name(), err)
	}
	if len(pub) != s.PublicKeySize() || len(priv) != s.PrivateKeySize() {
		t.Fatalf("%s size mismatch: pub=%d/%d priv=%d/%d", s.Name(), len(pub), s.PublicKeySize(), len(priv), s.PrivateKeySize())
	}
	ct, ssEnc, err := s.Encapsulate(rand.Reader, pub)
	if err != nil {
		t.Fatalf("%s Encapsulate: %v", s.Name(), err)
	}
	if len(ct) != s.CiphertextSize() || len(ssEnc) != s.SharedSecretSize() {
		t.Fatalf("%s ct/ss size mismatch", s.Name())
	}
	ssDec, err := s.Decapsulate(priv, ct)
	if err != nil {
		t.Fatalf("%s Decapsulate: %v", s.Name(), err)
	}
	if !bytes.Equal(ssEnc, ssDec) {
		t.Fatalf("%s shared secret mismatch", s.Name())
	}

	verifyKEMSplitRoundTrip(t, s)

	badCT := append([]byte(nil), ct...)
	badCT[len(badCT)-1] ^= 0x40
	ssBad, err := s.Decapsulate(priv, badCT)
	if err == nil && bytes.Equal(ssBad, ssEnc) {
		t.Fatalf("%s tampered ciphertext matched shared secret", s.Name())
	}
}

func verifyKEMSplitRoundTrip(t *testing.T, s Suite) {
	t.Helper()
	kp, err := s.GenerateKeySplit(rand.Reader)
	if err != nil {
		t.Fatalf("%s GenerateKeySplit: %v", s.Name(), err)
	}
	enc, err := s.EncapsulateSplit(rand.Reader, kp.PubClassical, kp.PubPQ)
	if err != nil {
		t.Fatalf("%s EncapsulateSplit: %v", s.Name(), err)
	}
	ssC, ssPQ, err := s.DecapsulateSplit(kp.PrivClassical, kp.PrivPQ, enc.CTClassical, enc.CTPQ)
	if err != nil {
		t.Fatalf("%s DecapsulateSplit: %v", s.Name(), err)
	}
	if !bytes.Equal(ssC, enc.SSClassical) || !bytes.Equal(ssPQ, enc.SSPQ) {
		t.Fatalf("%s split secret mismatch", s.Name())
	}
	enc.Clear()
	kp.Clear()
}
