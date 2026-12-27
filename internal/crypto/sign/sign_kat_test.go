package sign

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

type signDetReader struct {
	seed [32]byte
	ctr  uint64
	buf  []byte
}

func newSignDetReader(label string) *signDetReader {
	return &signDetReader{seed: sha256.Sum256([]byte(label))}
}

func (d *signDetReader) Read(p []byte) (int, error) {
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

// TestMLDSA87Ed448ContextAndMalleability verifies FIPS 204 ML-DSA-87 deterministic
// key derivation, context binding, Ed448 context binding, hybrid domain separation,
// and rejection of mutated messages, signatures, and mismatched keys.
func TestMLDSA87Ed448ContextAndMalleability(t *testing.T) {
	msg := []byte("ivmesh-fips204-kat-message")
	verifyMLDSA87ContextBinding(t, msg)
	verifyEd448ContextBinding(t, msg)
	verifyHybridSignDomainAndMalleability(t, msg)
}

func verifyMLDSA87ContextBinding(t *testing.T, msg []byte) {
	t.Helper()
	var seed [mldsa87.SeedSize]byte
	for i := range seed {
		seed[i] = byte(0xA0 + i)
	}
	pk1, sk1 := mldsa87.NewKeyFromSeed(&seed)
	pk2, sk2 := mldsa87.NewKeyFromSeed(&seed)
	pk1Bytes, err := pk1.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	pk2Bytes, err := pk2.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pk1Bytes, pk2Bytes) {
		t.Fatal("ML-DSA-87 NewKeyFromSeed is non-deterministic")
	}
	ctxA := []byte("ivmesh-ctx-a")
	ctxB := []byte("ivmesh-ctx-b")

	var sig1, sig2 [mldsa87.SignatureSize]byte
	if err := mldsa87.SignTo(sk1, msg, ctxA, false, sig1[:]); err != nil {
		t.Fatal(err)
	}
	if err := mldsa87.SignTo(sk2, msg, ctxA, false, sig2[:]); err != nil {
		t.Fatal(err)
	}
	if sig1 != sig2 {
		t.Fatal("ML-DSA-87 deterministic SignTo diverged across identical inputs")
	}
	if !mldsa87.Verify(pk1, msg, ctxA, sig1[:]) {
		t.Fatal("ML-DSA-87 Verify rejected valid signature")
	}
	if mldsa87.Verify(pk1, msg, ctxB, sig1[:]) {
		t.Fatal("ML-DSA-87 Verify accepted mutated context")
	}
	if mldsa87.Verify(pk1, msg, nil, sig1[:]) {
		t.Fatal("ML-DSA-87 Verify accepted stripped context")
	}
}

func verifyEd448ContextBinding(t *testing.T, msg []byte) {
	t.Helper()
	edPub, edPriv, err := ed448.GenerateKey(newSignDetReader("ivmesh-ed448-kat"))
	if err != nil {
		t.Fatal(err)
	}
	edSig := ed448.Sign(edPriv, msg, "ctx-a")
	if !ed448.Verify(edPub, msg, edSig, "ctx-a") {
		t.Fatal("Ed448 Verify rejected valid signature")
	}
	if ed448.Verify(edPub, msg, edSig, "ctx-b") {
		t.Fatal("Ed448 Verify accepted mutated context")
	}
	if ed448.Verify(edPub, msg, edSig, "") {
		t.Fatal("Ed448 Verify accepted stripped context")
	}
}

func verifyHybridSignDomainAndMalleability(t *testing.T, msg []byte) {
	t.Helper()
	d1 := hybridDigest(0x01, msg)
	d2 := hybridDigest(0x02, msg)
	if d1 == d2 {
		t.Fatal("hybridDigest failed component domain separation")
	}
	suite, err := Lookup(SuiteMLDSA87Ed448)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := suite.GenerateKey(newSignDetReader("ivmesh-hybrid-sign-kat-a"))
	if err != nil {
		t.Fatal(err)
	}
	pubOther, _, err := suite.GenerateKey(newSignDetReader("ivmesh-hybrid-sign-kat-b"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := suite.Sign(rand.Reader, priv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !suite.Verify(pub, msg, sig) {
		t.Fatal("hybrid Verify rejected valid signature")
	}
	if suite.Verify(pubOther, msg, sig) {
		t.Fatal("hybrid Verify accepted signature under wrong public key")
	}
	verifyHybridSignMutations(t, suite, pub, priv, msg, sig)
}

func verifyHybridSignMutations(t *testing.T, suite Suite, pub, priv, msg, sig []byte) {
	t.Helper()
	badMsg := append([]byte(nil), msg...)
	badMsg[len(badMsg)-1] ^= 0x01
	if suite.Verify(pub, badMsg, sig) {
		t.Fatal("hybrid Verify accepted mutated message")
	}
	for _, pos := range []int{0, 137, mldsa87.SignatureSize - 1, mldsa87.SignatureSize, len(sig) - 1} {
		badSig := append([]byte(nil), sig...)
		badSig[pos] ^= 0x01
		if suite.Verify(pub, msg, badSig) {
			t.Fatalf("hybrid Verify accepted bit-flipped signature at byte %d", pos)
		}
	}
	if suite.Verify(pub, msg, sig[:len(sig)-1]) {
		t.Fatal("hybrid Verify accepted truncated signature")
	}
	if suite.Verify(pub, msg, append(append([]byte(nil), sig...), 0x00)) {
		t.Fatal("hybrid Verify accepted extended signature")
	}
	var pqPub mldsa87.PublicKey
	if err := pqPub.UnmarshalBinary(pub[:mldsa87.PublicKeySize]); err != nil {
		t.Fatal(err)
	}
	if mldsa87.Verify(&pqPub, msg, nil, sig[:mldsa87.SignatureSize]) {
		t.Fatal("hybrid PQ component verified against un-prefixed raw message")
	}
	if _, err := suite.Sign(rand.Reader, priv[:len(priv)-1], msg); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected ErrInvalidPrivateKey, got %v", err)
	}
}

// TestSLHDSA256DeterministicAndRejection validates FIPS 205 SLH-DSA-256
// deterministic signing, context binding, malleability rejection, and
// cross-variant rejection.
func TestSLHDSA256DeterministicAndRejection(t *testing.T) {
	msg := []byte("ivmesh-fips205-slhdsa-kat")
	// Always cover -256f variants (SHAKE and SHA2); include -256s (SHA2) outside -short
	// to keep CI fast while covering both parameter sizes and hash families.
	suiteIDs := []uint16{SuiteSLHDSASHAKE256f, SuiteSLHDSASHA2256f}
	if !testing.Short() {
		suiteIDs = append(suiteIDs, SuiteSLHDSASHA2256s)
	}

	for _, id := range suiteIDs {
		s, err := Lookup(id)
		if err != nil {
			t.Fatalf("Lookup(0x%04x): %v", id, err)
		}
		t.Run(s.Name(), func(t *testing.T) {
			pub, priv, err := s.GenerateKey(newSignDetReader("slh-" + s.Name() + "-a"))
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			pubOther, _, err := s.GenerateKey(newSignDetReader("slh-" + s.Name() + "-b"))
			if err != nil {
				t.Fatalf("GenerateKey(other): %v", err)
			}
			// Deterministic signing (rand == nil) must produce identical signatures.
			sig1, err := s.Sign(nil, priv, msg)
			if err != nil {
				t.Fatalf("Sign(nil,1): %v", err)
			}
			sig2, err := s.Sign(nil, priv, msg)
			if err != nil {
				t.Fatalf("Sign(nil,2): %v", err)
			}
			if !bytes.Equal(sig1, sig2) {
				t.Fatal("SLH-DSA deterministic signing diverged across identical inputs")
			}
			if !s.Verify(pub, msg, sig1) {
				t.Fatal("Verify rejected valid deterministic signature")
			}
			if s.Verify(pubOther, msg, sig1) {
				t.Fatal("Verify accepted signature under wrong public key")
			}
			// Mutated message.
			badMsg := append([]byte(nil), msg...)
			badMsg[0] ^= 0x80
			if s.Verify(pub, badMsg, sig1) {
				t.Fatal("Verify accepted mutated message")
			}
			// Bit flips at start, middle, and end of signature.
			for _, pos := range []int{0, len(sig1) / 2, len(sig1) - 1} {
				badSig := append([]byte(nil), sig1...)
				badSig[pos] ^= 0x01
				if s.Verify(pub, msg, badSig) {
					t.Fatalf("Verify accepted bit-flipped signature at byte %d", pos)
				}
			}
			// Truncated/extended signature must be rejected.
			if s.Verify(pub, msg, sig1[:len(sig1)-1]) {
				t.Fatal("Verify accepted truncated signature")
			}
			// Invalid private key length.
			if _, err := s.Sign(nil, priv[:len(priv)-1], msg); !errors.Is(err, ErrInvalidPrivateKey) {
				t.Fatalf("expected ErrInvalidPrivateKey, got %v", err)
			}
		})
	}

	// Verify FIPS 205 context binding directly on slhdsa.SHAKE_256f.
	pub, priv, err := slhdsa.GenerateKey(newSignDetReader("slh-ctx-check"), slhdsa.SHAKE_256f)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(msg), []byte("ctx-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, []byte("ctx-1")) {
		t.Fatal("SLH-DSA Verify rejected valid context signature")
	}
	if slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, []byte("ctx-2")) {
		t.Fatal("SLH-DSA Verify accepted mutated context")
	}
	if slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, nil) {
		t.Fatal("SLH-DSA Verify accepted stripped context")
	}
}

// TestSignCrossSuiteRejection ensures signatures and keys cannot be downgraded
// or substituted across different suite IDs.
func TestSignCrossSuiteRejection(t *testing.T) {
	msg := []byte("cross-suite-rejection-test")
	hybrid, err := Lookup(SuiteMLDSA87Ed448)
	if err != nil {
		t.Fatal(err)
	}
	shakeF, err := Lookup(SuiteSLHDSASHAKE256f)
	if err != nil {
		t.Fatal(err)
	}
	sha2F, err := Lookup(SuiteSLHDSASHA2256f)
	if err != nil {
		t.Fatal(err)
	}

	hPub, hPriv, err := hybrid.GenerateKey(newSignDetReader("xsuite-hybrid"))
	if err != nil {
		t.Fatal(err)
	}
	hSig, err := hybrid.Sign(rand.Reader, hPriv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if shakeF.Verify(hPub, msg, hSig) {
		t.Fatal("SLH-DSA-SHAKE-256f accepted hybrid ML-DSA-87+Ed448 signature")
	}

	skPub, skPriv, err := shakeF.GenerateKey(newSignDetReader("xsuite-shake"))
	if err != nil {
		t.Fatal(err)
	}
	skSig, err := shakeF.Sign(nil, skPriv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if hybrid.Verify(skPub, msg, skSig) {
		t.Fatal("hybrid ML-DSA-87+Ed448 accepted SLH-DSA-SHAKE-256f signature")
	}
	if sha2F.Verify(skPub, msg, skSig) {
		t.Fatal("SLH-DSA-SHA2-256f accepted SLH-DSA-SHAKE-256f signature")
	}

	// Unknown / legacy suite IDs must fail closed.
	for _, badID := range []uint16{0x0000, 0x0001, 0x0100, 0x01FF, 0xFFFF} {
		if _, err := Lookup(badID); !errors.Is(err, ErrUnknownSuite) {
			t.Fatalf("Lookup(0x%04x): expected ErrUnknownSuite, got %v", badID, err)
		}
	}
}
