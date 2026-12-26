package kem

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func benchmarkKEMRoundTrip(b *testing.B, suiteID uint16) {
	suite, err := Lookup(suiteID, false)
	if err != nil {
		b.Fatalf("Lookup(0x%04x): %v", suiteID, err)
	}
	pub, priv, err := suite.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey: %v", err)
	}
	b.Cleanup(func() { clear(priv) })

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ct, ssEnc, err := suite.Encapsulate(rand.Reader, pub)
		if err != nil {
			b.Fatalf("Encapsulate: %v", err)
		}
		ssDec, err := suite.Decapsulate(priv, ct)
		if err != nil {
			b.Fatalf("Decapsulate: %v", err)
		}
		if !bytes.Equal(ssEnc, ssDec) {
			b.Fatalf("%s shared secret mismatch", suite.Name())
		}
	}
}

func BenchmarkP521MLKEM1024RoundTrip(b *testing.B) {
	benchmarkKEMRoundTrip(b, SuiteP521MLKEM1024)
}

func BenchmarkX448SNTRUP1277RoundTrip(b *testing.B) {
	benchmarkKEMRoundTrip(b, SuiteX448SNTRUP1277)
}
