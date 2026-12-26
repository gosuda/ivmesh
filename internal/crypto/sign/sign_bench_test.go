package sign

import (
	"crypto/rand"
	"testing"
)

func benchmarkSignVerifySuite(b *testing.B, suiteID uint16) {
	suite, err := Lookup(suiteID)
	if err != nil {
		b.Fatalf("Lookup(0x%04x): %v", suiteID, err)
	}
	pub, priv, err := suite.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("GenerateKey: %v", err)
	}
	b.Cleanup(func() { clear(priv) })

	msg := []byte("ivmesh-cat5-handshake-transcript-digest-benchmark-payload-v1")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sig, err := suite.Sign(rand.Reader, priv, msg)
		if err != nil {
			b.Fatalf("Sign: %v", err)
		}
		if !suite.Verify(pub, msg, sig) {
			b.Fatalf("%s Verify failed", suite.Name())
		}
	}
}

func BenchmarkMLDSA87Ed448SignVerify(b *testing.B) {
	benchmarkSignVerifySuite(b, SuiteMLDSA87Ed448)
}

func BenchmarkSLHDSA256SignVerify(b *testing.B) {
	// Use the fast FIPS 205 Cat-5 parameter set (SLH-DSA-SHAKE-256f) so CI
	// benchmark sweeps remain fast while exercising full FIPS 205 Sign+Verify.
	benchmarkSignVerifySuite(b, SuiteSLHDSASHAKE256f)
}
