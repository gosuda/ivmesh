package sign

import (
	"crypto/rand"
	"errors"
	"testing"
)

func TestSignatureSuites(t *testing.T) {
	if _, err := Lookup(0x9999); !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("expected ErrUnknownSuite, got %v", err)
	}
	msg := []byte("ivmesh-category-5-signature-test")
	for _, id := range SupportedIDs() {
		// In short mode, test hybrid ML-DSA-87+Ed448 and fast SLH-DSA-SHAKE-256f;
		// full mode covers all 5 suites including slow -256s variants.
		if testing.Short() && id != SuiteMLDSA87Ed448 && id != SuiteSLHDSASHAKE256f {
			continue
		}
		verifySignatureSuiteRoundTrip(t, id, msg)
	}
}

func verifySignatureSuiteRoundTrip(t *testing.T, id uint16, msg []byte) {
	t.Helper()
	s, err := Lookup(id)
	if err != nil {
		t.Fatalf("Lookup(0x%04x): %v", id, err)
	}
	pub, priv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("%s GenerateKey: %v", s.Name(), err)
	}
	if len(pub) != s.PublicKeySize() || len(priv) != s.PrivateKeySize() {
		t.Fatalf("%s key size mismatch", s.Name())
	}
	sig, err := s.Sign(rand.Reader, priv, msg)
	if err != nil {
		t.Fatalf("%s Sign: %v", s.Name(), err)
	}
	if len(sig) != s.SignatureSize() {
		t.Fatalf("%s sig size mismatch: got %d want %d", s.Name(), len(sig), s.SignatureSize())
	}
	if !s.Verify(pub, msg, sig) {
		t.Fatalf("%s Verify failed on valid signature", s.Name())
	}
	badMsg := append([]byte(nil), msg...)
	badMsg[0] ^= 1
	if s.Verify(pub, badMsg, sig) {
		t.Fatalf("%s Verify accepted tampered message", s.Name())
	}
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 1
	if s.Verify(pub, msg, badSig) {
		t.Fatalf("%s Verify accepted tampered sig", s.Name())
	}
	if id == SuiteMLDSA87Ed448 {
		badTail := append([]byte(nil), sig...)
		badTail[len(badTail)-1] ^= 1
		if s.Verify(pub, msg, badTail) {
			t.Fatalf("hybrid Verify accepted tampered Ed448 component")
		}
	}
}
