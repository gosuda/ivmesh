package aead

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestSuitesRoundtripAndXORNonce(t *testing.T) {
	for _, id := range SupportedIDs() {
		s, err := Lookup(id)
		if err != nil {
			t.Fatalf("Lookup(0x%04x): %v", id, err)
		}
		key := make([]byte, s.KeySize())
		iv := make([]byte, s.NonceSize())
		_, _ = rand.Read(key)
		_, _ = rand.Read(iv)

		c, err := s.NewAEAD(key)
		if err != nil {
			t.Fatalf("NewAEAD: %v", err)
		}
		nonce := make([]byte, s.NonceSize())
		if err := XORNonce(nonce, iv, 0x0102030405060708); err != nil {
			t.Fatalf("XORNonce: %v", err)
		}
		// LE64 last byte must XOR with 0x01, first of trailing 8 bytes with 0x08.
		off := len(iv) - 8
		if nonce[off] != iv[off]^0x08 || nonce[off+7] != iv[off+7]^0x01 {
			t.Fatalf("unexpected XORNonce layout for %s", s.Name())
		}
		// Prefix bytes before trailing 8 bytes must remain untouched.
		if !bytes.Equal(nonce[:off], iv[:off]) {
			t.Fatalf("XORNonce mutated prefix bytes for %s", s.Name())
		}

		aad := []byte("header-aad-12")
		pt := []byte("hello NIST category 5")
		ct := c.Seal(nil, nonce, pt, aad)
		got, err := c.Open(nil, nonce, ct, aad)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("roundtrip mismatch for %s", s.Name())
		}
		// Tampered AAD must fail.
		aad[0] ^= 1
		if _, err := c.Open(nil, nonce, ct, aad); err == nil {
			t.Fatalf("expected auth failure on tampered AAD for %s", s.Name())
		}
	}

	if _, err := Lookup(0x9999); !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("expected ErrUnknownSuite, got %v", err)
	}
	got, err := Negotiate([]uint16{SuiteXChaCha20Poly1305}, nil)
	if err != nil || got.ID() != SuiteXChaCha20Poly1305 {
		t.Fatalf("Negotiate failed: %v %v", got, err)
	}
}
