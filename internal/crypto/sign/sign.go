// Package sign implements the NIST Category 5 signature suite registry for ivmesh.
//
// Supported suites:
//   - 0x0101: ML-DSA-87 + Ed448 hybrid (default)
//   - 0x0102: SLH-DSA-SHAKE-256s (default FIPS 205 hash-based suite)
//   - 0x0103: SLH-DSA-SHAKE-256f
//   - 0x0104: SLH-DSA-SHA2-256s
//   - 0x0105: SLH-DSA-SHA2-256f
package sign

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	// SuiteMLDSA87Ed448 is the default hybrid Category 5 signature suite.
	SuiteMLDSA87Ed448 uint16 = 0x0101
	// SuiteSLHDSASHAKE256s is the default FIPS 205 hash-based suite (29,792 B sig).
	SuiteSLHDSASHAKE256s uint16 = 0x0102
	// SuiteSLHDSASHAKE256f is the fast FIPS 205 SHAKE variant (49,856 B sig).
	SuiteSLHDSASHAKE256f uint16 = 0x0103
	// SuiteSLHDSASHA2256s is the small FIPS 205 SHA-2 variant.
	SuiteSLHDSASHA2256s uint16 = 0x0104
	// SuiteSLHDSASHA2256f is the fast FIPS 205 SHA-2 variant.
	SuiteSLHDSASHA2256f uint16 = 0x0105
)

var (
	// ErrUnknownSuite indicates an unrecognized signature suite wire ID.
	ErrUnknownSuite = errors.New("sign: unknown suite")
	// ErrInvalidPublicKey indicates a malformed or wrong-length public key.
	ErrInvalidPublicKey = errors.New("sign: invalid public key")
	// ErrInvalidPrivateKey indicates a malformed or wrong-length private key.
	ErrInvalidPrivateKey = errors.New("sign: invalid private key")
	// ErrInvalidSignature indicates a malformed or wrong-length signature.
	ErrInvalidSignature = errors.New("sign: invalid signature")
)

// Suite defines the common interface for all ivmesh signature suites.
type Suite interface {
	ID() uint16
	Name() string
	PublicKeySize() int
	PrivateKeySize() int
	SignatureSize() int
	GenerateKey(rand io.Reader) (pub []byte, priv []byte, err error)
	Sign(rand io.Reader, priv []byte, msg []byte) (sig []byte, err error)
	Verify(pub []byte, msg []byte, sig []byte) bool
}

// Lookup returns the signature suite for the given wire ID.
func Lookup(id uint16) (Suite, error) {
	switch id {
	case SuiteMLDSA87Ed448:
		return mldsaEd448Suite{}, nil
	case SuiteSLHDSASHAKE256s:
		return slhSuite{id: SuiteSLHDSASHAKE256s, name: "SLH-DSA-SHAKE-256s", param: slhdsa.SHAKE_256s}, nil
	case SuiteSLHDSASHAKE256f:
		return slhSuite{id: SuiteSLHDSASHAKE256f, name: "SLH-DSA-SHAKE-256f", param: slhdsa.SHAKE_256f}, nil
	case SuiteSLHDSASHA2256s:
		return slhSuite{id: SuiteSLHDSASHA2256s, name: "SLH-DSA-SHA2-256s", param: slhdsa.SHA2_256s}, nil
	case SuiteSLHDSASHA2256f:
		return slhSuite{id: SuiteSLHDSASHA2256f, name: "SLH-DSA-SHA2-256f", param: slhdsa.SHA2_256f}, nil
	default:
		return nil, fmt.Errorf("%w: 0x%04x", ErrUnknownSuite, id)
	}
}

// Default returns the default hybrid signature suite (ML-DSA-87 + Ed448).
func Default() Suite {
	return mldsaEd448Suite{}
}

// SupportedIDs returns all registered signature suite wire IDs.
func SupportedIDs() []uint16 {
	return []uint16{
		SuiteMLDSA87Ed448,
		SuiteSLHDSASHAKE256s,
		SuiteSLHDSASHAKE256f,
		SuiteSLHDSASHA2256s,
		SuiteSLHDSASHA2256f,
	}
}

// --- 0x0101: ML-DSA-87 + Ed448 hybrid ---

type mldsaEd448Suite struct{}

func (mldsaEd448Suite) ID() uint16          { return SuiteMLDSA87Ed448 }
func (mldsaEd448Suite) Name() string        { return "ML-DSA-87+Ed448" }
func (mldsaEd448Suite) PublicKeySize() int  { return mldsa87.PublicKeySize + ed448.PublicKeySize }
func (mldsaEd448Suite) PrivateKeySize() int { return mldsa87.PrivateKeySize + ed448.PrivateKeySize }
func (mldsaEd448Suite) SignatureSize() int  { return mldsa87.SignatureSize + ed448.SignatureSize }

// hybridDigest hashes msg with domain separation so hybrid component signatures
// cannot be stripped or replayed across standalone contexts.
func hybridDigest(component byte, msg []byte) [64]byte {
	h := sha512.New()
	h.Write([]byte("ivmesh-hybrid-sig-v1"))
	h.Write([]byte{component})
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(msg)))
	h.Write(lenBuf[:])
	h.Write(msg)
	var out [64]byte
	h.Sum(out[:0])
	return out
}

func (mldsaEd448Suite) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	pqPub, pqPriv, err := mldsa87.GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	cPub, cPriv, err := ed448.GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	pub := make([]byte, mldsa87.PublicKeySize+ed448.PublicKeySize)
	pqPubBytes, err := pqPub.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	copy(pub, pqPubBytes)
	copy(pub[mldsa87.PublicKeySize:], cPub)

	priv := make([]byte, mldsa87.PrivateKeySize+ed448.PrivateKeySize)
	pqPrivBytes, err := pqPriv.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	copy(priv, pqPrivBytes)
	copy(priv[mldsa87.PrivateKeySize:], cPriv)
	clear(pqPrivBytes)
	clear(cPriv)
	return pub, priv, nil
}

func (mldsaEd448Suite) Sign(rand io.Reader, priv, msg []byte) ([]byte, error) {
	if len(priv) != mldsa87.PrivateKeySize+ed448.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	var pqPriv mldsa87.PrivateKey
	if err := pqPriv.UnmarshalBinary(priv[:mldsa87.PrivateKeySize]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	cPriv := ed448.PrivateKey(make([]byte, ed448.PrivateKeySize))
	copy(cPriv, priv[mldsa87.PrivateKeySize:])
	defer clear(cPriv)

	dPQ := hybridDigest(0x01, msg)
	dC := hybridDigest(0x02, msg)

	sig := make([]byte, mldsa87.SignatureSize+ed448.SignatureSize)
	if err := mldsa87.SignTo(&pqPriv, dPQ[:], nil, false, sig[:mldsa87.SignatureSize]); err != nil {
		clear(sig)
		return nil, err
	}
	cSig := ed448.Sign(cPriv, dC[:], "")
	copy(sig[mldsa87.SignatureSize:], cSig)
	return sig, nil
}

func (mldsaEd448Suite) Verify(pub, msg, sig []byte) bool {
	if len(pub) != mldsa87.PublicKeySize+ed448.PublicKeySize {
		return false
	}
	if len(sig) != mldsa87.SignatureSize+ed448.SignatureSize {
		return false
	}
	var pqPub mldsa87.PublicKey
	if err := pqPub.UnmarshalBinary(pub[:mldsa87.PublicKeySize]); err != nil {
		return false
	}
	cPub := ed448.PublicKey(pub[mldsa87.PublicKeySize:])

	dPQ := hybridDigest(0x01, msg)
	dC := hybridDigest(0x02, msg)

	okPQ := mldsa87.Verify(&pqPub, dPQ[:], nil, sig[:mldsa87.SignatureSize])
	okC := ed448.Verify(cPub, dC[:], sig[mldsa87.SignatureSize:], "")
	return okPQ && okC
}

// --- 0x0102..0x0105: SLH-DSA-256 (FIPS 205) ---

type slhSuite struct {
	id    uint16
	name  string
	param slhdsa.ID
}

func (s slhSuite) ID() uint16          { return s.id }
func (s slhSuite) Name() string        { return s.name }
func (s slhSuite) PublicKeySize() int  { return s.param.Scheme().PublicKeySize() }
func (s slhSuite) PrivateKeySize() int { return s.param.Scheme().PrivateKeySize() }
func (s slhSuite) SignatureSize() int  { return s.param.Scheme().SignatureSize() }

func (s slhSuite) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	pub, priv, err := slhdsa.GenerateKey(rand, s.param)
	if err != nil {
		return nil, nil, err
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pubBytes, privBytes, nil
}

func (s slhSuite) Sign(rand io.Reader, priv, msg []byte) ([]byte, error) {
	if len(priv) != s.param.Scheme().PrivateKeySize() {
		return nil, ErrInvalidPrivateKey
	}
	var sk slhdsa.PrivateKey
	sk.ID = s.param
	if err := sk.UnmarshalBinary(priv); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	if rand == nil {
		return slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(msg), nil)
	}
	return slhdsa.SignRandomized(&sk, rand, slhdsa.NewMessage(msg), nil)
}

func (s slhSuite) Verify(pub, msg, sig []byte) bool {
	if len(pub) != s.param.Scheme().PublicKeySize() || len(sig) != s.param.Scheme().SignatureSize() {
		return false
	}
	var pk slhdsa.PublicKey
	pk.ID = s.param
	if err := pk.UnmarshalBinary(pub); err != nil {
		return false
	}
	return slhdsa.Verify(&pk, slhdsa.NewMessage(msg), sig, nil)
}
