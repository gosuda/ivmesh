// Package kem implements the NIST Category 5 KEM suite registry for ivmesh.
//
// Supported suites:
//   - 0x0001: P-521 + ML-KEM-1024 hybrid (default)
//   - 0x0002: X448 + sntrup1277 hybrid (opt-in diversity suite)
//   - 0x0003: P-521 classical-only (gated behind allowClassicalDowngrade: true)
package kem

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	crand "crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/dh/x448"
	"gosuda.org/ivmesh/internal/crypto/kem/sntrup1277"
)

const (
	// SuiteP521MLKEM1024 is the default Category 5 hybrid KEM.
	SuiteP521MLKEM1024 uint16 = 0x0001
	// SuiteX448SNTRUP1277 is the opt-in Montgomery + NTRU Prime hybrid KEM.
	SuiteX448SNTRUP1277 uint16 = 0x0002
	// SuiteP521Classical is classical-only P-521 (requires allowClassicalDowngrade).
	SuiteP521Classical uint16 = 0x0003

	p521PubSize  = 133 // uncompressed SEC1 point for P-521
	p521PrivSize = 66
	p521SSSize   = 66

	combinedSSSize = 32
)

var (
	// ErrUnknownSuite indicates an unrecognized KEM suite wire ID.
	ErrUnknownSuite = errors.New("kem: unknown suite")
	// ErrClassicalDowngradeDisabled is returned when SuiteP521Classical is requested without explicit opt-in.
	ErrClassicalDowngradeDisabled = errors.New("kem: classical-only P-521 requires allowClassicalDowngrade")
	// ErrInvalidPublicKey indicates a malformed or wrong-length public key.
	ErrInvalidPublicKey = errors.New("kem: invalid public key")
	// ErrInvalidPrivateKey indicates a malformed or wrong-length private key.
	ErrInvalidPrivateKey = errors.New("kem: invalid private key")
	// ErrInvalidCiphertext indicates a malformed or wrong-length ciphertext.
	ErrInvalidCiphertext = errors.New("kem: invalid ciphertext")
	// ErrLowOrderPoint indicates an all-zero X448 shared secret.
	ErrLowOrderPoint = errors.New("kem: low-order X448 point")
)

// KeyPair holds split classical and post-quantum ephemeral key material.
type KeyPair struct {
	PubClassical  []byte
	PubPQ         []byte
	PrivClassical []byte
	PrivPQ        []byte
}

// Clear zeroes private key slices in kp.
func (kp *KeyPair) Clear() {
	clear(kp.PrivClassical)
	clear(kp.PrivPQ)
}

// EncapResult holds split classical and post-quantum encapsulation outputs.
type EncapResult struct {
	CTClassical []byte
	CTPQ        []byte
	SSClassical []byte
	SSPQ        []byte
}

// Clear zeroes shared secret slices in r.
func (r *EncapResult) Clear() {
	clear(r.SSClassical)
	clear(r.SSPQ)
}

// SuiteDescriptor describes the wire identity and combined key/ciphertext sizes of a KEM suite.
type SuiteDescriptor interface {
	ID() uint16
	Name() string
	IsHybrid() bool
	PublicKeySize() int
	PrivateKeySize() int
	CiphertextSize() int
	SharedSecretSize() int
}

// ComponentSizes exposes the classical and post-quantum wire sizes of a KEM suite.
type ComponentSizes interface {
	ClassicalPubKeySize() int
	PQPubKeySize() int
	ClassicalCTSize() int
	PQCTSize() int
}

// SplitKEM exposes classical and post-quantum components separately for
// chained HKDF-Extract handshake transcripts.
type SplitKEM interface {
	GenerateKeySplit(rand io.Reader) (*KeyPair, error)
	EncapsulateSplit(rand io.Reader, pubC, pubPQ []byte) (*EncapResult, error)
	DecapsulateSplit(privC, privPQ, ctC, ctPQ []byte) (ssC, ssPQ []byte, err error)
}

// Suite defines the common interface for all ivmesh KEM suites.
type Suite interface {
	SuiteDescriptor
	ComponentSizes
	SplitKEM
	GenerateKey(rand io.Reader) (pub []byte, priv []byte, err error)
	Encapsulate(rand io.Reader, pub []byte) (ct []byte, ss []byte, err error)
	Decapsulate(priv []byte, ct []byte) (ss []byte, err error)
}

// Lookup returns the KEM suite for id.
// SuiteP521Classical is rejected fail-closed unless allowClassicalDowngrade is true.
func Lookup(id uint16, allowClassicalDowngrade bool) (Suite, error) {
	switch id {
	case SuiteP521MLKEM1024:
		return p521MLKEMSuite{}, nil
	case SuiteX448SNTRUP1277:
		return x448SNTRUPSuite{}, nil
	case SuiteP521Classical:
		if !allowClassicalDowngrade {
			return nil, ErrClassicalDowngradeDisabled
		}
		return p521ClassicalSuite{}, nil
	default:
		return nil, fmt.Errorf("%w: 0x%04x", ErrUnknownSuite, id)
	}
}

// Default returns the default Category 5 hybrid KEM (P-521 + ML-KEM-1024).
func Default() Suite {
	return p521MLKEMSuite{}
}

// SupportedIDs returns the registered KEM wire IDs (excluding classical-only unless requested).
func SupportedIDs(includeClassicalDowngrade bool) []uint16 {
	if includeClassicalDowngrade {
		return []uint16{SuiteP521MLKEM1024, SuiteX448SNTRUP1277, SuiteP521Classical}
	}
	return []uint16{SuiteP521MLKEM1024, SuiteX448SNTRUP1277}
}

// combineSecrets applies chained HKDF-Extract(SHA-512) with len32 prefixes
// matching the ivmesh handshake combiner.
func combineSecrets(suiteID uint16, ssC, ssPQ []byte) ([]byte, error) {
	var salt [64]byte
	h := sha512.New()
	h.Write([]byte("ivmesh-kem-combine-v1"))
	var idBuf [2]byte
	binary.BigEndian.PutUint16(idBuf[:], suiteID)
	h.Write(idBuf[:])
	h.Sum(salt[:0])

	ck, err := hkdf.Extract(sha512.New, len32Prefixed(ssC), salt[:])
	if err != nil {
		clear(salt[:])
		return nil, err
	}
	clear(salt[:])
	if len(ssPQ) > 0 {
		ck2, err := hkdf.Extract(sha512.New, len32Prefixed(ssPQ), ck)
		clear(ck)
		if err != nil {
			return nil, err
		}
		ck = ck2
	}
	out, err := hkdf.Expand(sha512.New, ck, "ivmesh-kem-ss-v1", combinedSSSize)
	clear(ck)
	return out, err
}

func len32Prefixed(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

func join2(a, b []byte) []byte {
	out := make([]byte, len(a)+len(b))
	copy(out, a)
	copy(out[len(a):], b)
	return out
}

// 0x0001: P-521 + ML-KEM-1024.

type p521MLKEMSuite struct{}

func (p521MLKEMSuite) ID() uint16               { return SuiteP521MLKEM1024 }
func (p521MLKEMSuite) Name() string             { return "P-521+ML-KEM-1024" }
func (p521MLKEMSuite) IsHybrid() bool           { return true }
func (p521MLKEMSuite) ClassicalPubKeySize() int { return p521PubSize }
func (p521MLKEMSuite) PQPubKeySize() int        { return mlkem.EncapsulationKeySize1024 }
func (p521MLKEMSuite) ClassicalCTSize() int     { return p521PubSize }
func (p521MLKEMSuite) PQCTSize() int            { return mlkem.CiphertextSize1024 }
func (p521MLKEMSuite) PublicKeySize() int       { return p521PubSize + mlkem.EncapsulationKeySize1024 }
func (p521MLKEMSuite) PrivateKeySize() int      { return p521PrivSize + mlkem.SeedSize }
func (p521MLKEMSuite) CiphertextSize() int      { return p521PubSize + mlkem.CiphertextSize1024 }
func (p521MLKEMSuite) SharedSecretSize() int    { return combinedSSSize }

func randOrDefault(r io.Reader) io.Reader {
	if r == nil {
		return crand.Reader
	}
	return r
}

func (s p521MLKEMSuite) GenerateKeySplit(rand io.Reader) (*KeyPair, error) {
	rand = randOrDefault(rand)
	cPriv, err := ecdh.P521().GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, mlkem.SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		clear(seed)
		return nil, err
	}
	pqPriv, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		clear(seed)
		return nil, err
	}
	return &KeyPair{
		PubClassical:  cPriv.PublicKey().Bytes(),
		PubPQ:         pqPriv.EncapsulationKey().Bytes(),
		PrivClassical: cPriv.Bytes(),
		PrivPQ:        seed,
	}, nil
}

func (s p521MLKEMSuite) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	kp, err := s.GenerateKeySplit(rand)
	if err != nil {
		return nil, nil, err
	}
	defer kp.Clear()
	return join2(kp.PubClassical, kp.PubPQ), join2(kp.PrivClassical, kp.PrivPQ), nil
}

func (s p521MLKEMSuite) EncapsulateSplit(rand io.Reader, pubC, pubPQ []byte) (*EncapResult, error) {
	rand = randOrDefault(rand)
	if len(pubC) != p521PubSize {
		return nil, fmt.Errorf("%w: P-521 pub len %d", ErrInvalidPublicKey, len(pubC))
	}
	peerPub, err := ecdh.P521().NewPublicKey(pubC)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	ek, err := mlkem.NewEncapsulationKey1024(pubPQ)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	ephPriv, err := ecdh.P521().GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	ssC, err := ephPriv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	// Note: Go's crypto/mlkem.Encapsulate uses crypto/rand internally (FIPS 203).
	ssPQ, ctPQ := ek.Encapsulate()
	return &EncapResult{
		CTClassical: ephPriv.PublicKey().Bytes(),
		CTPQ:        ctPQ,
		SSClassical: ssC,
		SSPQ:        ssPQ,
	}, nil
}

func (s p521MLKEMSuite) Encapsulate(rand io.Reader, pub []byte) ([]byte, []byte, error) {
	if len(pub) != s.PublicKeySize() {
		return nil, nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidPublicKey, len(pub), s.PublicKeySize())
	}
	res, err := s.EncapsulateSplit(rand, pub[:p521PubSize], pub[p521PubSize:])
	if err != nil {
		return nil, nil, err
	}
	defer res.Clear()
	ss, err := combineSecrets(s.ID(), res.SSClassical, res.SSPQ)
	if err != nil {
		return nil, nil, err
	}
	return join2(res.CTClassical, res.CTPQ), ss, nil
}

func (s p521MLKEMSuite) DecapsulateSplit(privC, privPQ, ctC, ctPQ []byte) ([]byte, []byte, error) {
	if len(privC) != p521PrivSize {
		return nil, nil, ErrInvalidPrivateKey
	}
	if len(privPQ) != mlkem.SeedSize {
		return nil, nil, ErrInvalidPrivateKey
	}
	if len(ctC) != p521PubSize || len(ctPQ) != mlkem.CiphertextSize1024 {
		return nil, nil, ErrInvalidCiphertext
	}
	cPriv, err := ecdh.P521().NewPrivateKey(privC)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidPrivateKey, err)
	}
	ephPub, err := ecdh.P521().NewPublicKey(ctC)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidCiphertext, err)
	}
	ssC, err := cPriv.ECDH(ephPub)
	if err != nil {
		return nil, nil, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(privPQ)
	if err != nil {
		clear(ssC)
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidPrivateKey, err)
	}
	ssPQ, err := dk.Decapsulate(ctPQ)
	if err != nil {
		clear(ssC)
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidCiphertext, err)
	}
	return ssC, ssPQ, nil
}

func (s p521MLKEMSuite) Decapsulate(priv, ct []byte) ([]byte, error) {
	if len(priv) != s.PrivateKeySize() {
		return nil, ErrInvalidPrivateKey
	}
	if len(ct) != s.CiphertextSize() {
		return nil, ErrInvalidCiphertext
	}
	ssC, ssPQ, err := s.DecapsulateSplit(priv[:p521PrivSize], priv[p521PrivSize:], ct[:p521PubSize], ct[p521PubSize:])
	if err != nil {
		return nil, err
	}
	defer clear(ssC)
	defer clear(ssPQ)
	return combineSecrets(s.ID(), ssC, ssPQ)
}

// 0x0002: X448 + sntrup1277.

type x448SNTRUPSuite struct{}

func (x448SNTRUPSuite) ID() uint16               { return SuiteX448SNTRUP1277 }
func (x448SNTRUPSuite) Name() string             { return "X448+sntrup1277" }
func (x448SNTRUPSuite) IsHybrid() bool           { return true }
func (x448SNTRUPSuite) ClassicalPubKeySize() int { return x448.Size }
func (x448SNTRUPSuite) PQPubKeySize() int        { return sntrup1277.PublicKeySize }
func (x448SNTRUPSuite) ClassicalCTSize() int     { return x448.Size }
func (x448SNTRUPSuite) PQCTSize() int            { return sntrup1277.CiphertextSize }
func (x448SNTRUPSuite) PublicKeySize() int       { return x448.Size + sntrup1277.PublicKeySize }
func (x448SNTRUPSuite) PrivateKeySize() int      { return x448.Size + sntrup1277.PrivateKeySize }
func (x448SNTRUPSuite) CiphertextSize() int      { return x448.Size + sntrup1277.CiphertextSize }
func (x448SNTRUPSuite) SharedSecretSize() int    { return combinedSSSize }

func checkNonZeroX448(ss *x448.Key) bool {
	var zero x448.Key
	return subtle.ConstantTimeCompare(ss[:], zero[:]) == 0
}

func (s x448SNTRUPSuite) GenerateKeySplit(rand io.Reader) (*KeyPair, error) {
	rand = randOrDefault(rand)
	var cPriv, cPub x448.Key
	if _, err := io.ReadFull(rand, cPriv[:]); err != nil {
		return nil, err
	}
	x448.KeyGen(&cPub, &cPriv)

	pqPub, pqPriv, err := sntrup1277.GenerateKey(rand)
	if err != nil {
		clear(cPriv[:])
		return nil, err
	}
	pubC := make([]byte, x448.Size)
	privC := make([]byte, x448.Size)
	copy(pubC, cPub[:])
	copy(privC, cPriv[:])
	clear(cPriv[:])

	pubPQ := make([]byte, sntrup1277.PublicKeySize)
	privPQ := make([]byte, sntrup1277.PrivateKeySize)
	copy(pubPQ, pqPub[:])
	copy(privPQ, pqPriv[:])
	clear(pqPriv[:])

	return &KeyPair{
		PubClassical:  pubC,
		PubPQ:         pubPQ,
		PrivClassical: privC,
		PrivPQ:        privPQ,
	}, nil
}

func (s x448SNTRUPSuite) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	kp, err := s.GenerateKeySplit(rand)
	if err != nil {
		return nil, nil, err
	}
	defer kp.Clear()
	return join2(kp.PubClassical, kp.PubPQ), join2(kp.PrivClassical, kp.PrivPQ), nil
}

func (s x448SNTRUPSuite) EncapsulateSplit(rand io.Reader, pubC, pubPQ []byte) (*EncapResult, error) {
	rand = randOrDefault(rand)
	if len(pubC) != x448.Size {
		return nil, fmt.Errorf("%w: X448 pub len %d", ErrInvalidPublicKey, len(pubC))
	}
	if len(pubPQ) != sntrup1277.PublicKeySize {
		return nil, fmt.Errorf("%w: sntrup1277 pub len %d", ErrInvalidPublicKey, len(pubPQ))
	}
	var ephPriv, ephPub, peerPub, ssArr x448.Key
	if _, err := io.ReadFull(rand, ephPriv[:]); err != nil {
		return nil, err
	}
	x448.KeyGen(&ephPub, &ephPriv)
	copy(peerPub[:], pubC)
	ok := x448.Shared(&ssArr, &ephPriv, &peerPub)
	clear(ephPriv[:])
	if !ok || !checkNonZeroX448(&ssArr) {
		clear(ssArr[:])
		return nil, ErrLowOrderPoint
	}

	ctPQ, ssPQ, err := sntrup1277.EncapsulateBytes(rand, pubPQ)
	if err != nil {
		clear(ssArr[:])
		return nil, err
	}

	ctC := make([]byte, x448.Size)
	ssC := make([]byte, x448.Size)
	copy(ctC, ephPub[:])
	copy(ssC, ssArr[:])
	clear(ssArr[:])

	return &EncapResult{
		CTClassical: ctC,
		CTPQ:        ctPQ,
		SSClassical: ssC,
		SSPQ:        ssPQ,
	}, nil
}

func (s x448SNTRUPSuite) Encapsulate(rand io.Reader, pub []byte) ([]byte, []byte, error) {
	if len(pub) != s.PublicKeySize() {
		return nil, nil, ErrInvalidPublicKey
	}
	res, err := s.EncapsulateSplit(rand, pub[:x448.Size], pub[x448.Size:])
	if err != nil {
		return nil, nil, err
	}
	defer res.Clear()
	ss, err := combineSecrets(s.ID(), res.SSClassical, res.SSPQ)
	if err != nil {
		return nil, nil, err
	}
	return join2(res.CTClassical, res.CTPQ), ss, nil
}

func (s x448SNTRUPSuite) DecapsulateSplit(privC, privPQ, ctC, ctPQ []byte) ([]byte, []byte, error) {
	if len(privC) != x448.Size || len(privPQ) != sntrup1277.PrivateKeySize {
		return nil, nil, ErrInvalidPrivateKey
	}
	if len(ctC) != x448.Size || len(ctPQ) != sntrup1277.CiphertextSize {
		return nil, nil, ErrInvalidCiphertext
	}
	var sk, peerPub, ssArr x448.Key
	copy(sk[:], privC)
	copy(peerPub[:], ctC)
	ok := x448.Shared(&ssArr, &sk, &peerPub)
	clear(sk[:])
	if !ok || !checkNonZeroX448(&ssArr) {
		clear(ssArr[:])
		return nil, nil, ErrLowOrderPoint
	}
	ssPQ, err := sntrup1277.DecapsulateBytes(privPQ, ctPQ)
	if err != nil {
		clear(ssArr[:])
		return nil, nil, err
	}
	ssC := make([]byte, x448.Size)
	copy(ssC, ssArr[:])
	clear(ssArr[:])
	return ssC, ssPQ, nil
}

func (s x448SNTRUPSuite) Decapsulate(priv, ct []byte) ([]byte, error) {
	if len(priv) != s.PrivateKeySize() {
		return nil, ErrInvalidPrivateKey
	}
	if len(ct) != s.CiphertextSize() {
		return nil, ErrInvalidCiphertext
	}
	ssC, ssPQ, err := s.DecapsulateSplit(priv[:x448.Size], priv[x448.Size:], ct[:x448.Size], ct[x448.Size:])
	if err != nil {
		return nil, err
	}
	defer clear(ssC)
	defer clear(ssPQ)
	return combineSecrets(s.ID(), ssC, ssPQ)
}

// 0x0003: P-521 classical-only (gated).

type p521ClassicalSuite struct{}

func (p521ClassicalSuite) ID() uint16               { return SuiteP521Classical }
func (p521ClassicalSuite) Name() string             { return "P-521" }
func (p521ClassicalSuite) IsHybrid() bool           { return false }
func (p521ClassicalSuite) ClassicalPubKeySize() int { return p521PubSize }
func (p521ClassicalSuite) PQPubKeySize() int        { return 0 }
func (p521ClassicalSuite) ClassicalCTSize() int     { return p521PubSize }
func (p521ClassicalSuite) PQCTSize() int            { return 0 }
func (p521ClassicalSuite) PublicKeySize() int       { return p521PubSize }
func (p521ClassicalSuite) PrivateKeySize() int      { return p521PrivSize }
func (p521ClassicalSuite) CiphertextSize() int      { return p521PubSize }
func (p521ClassicalSuite) SharedSecretSize() int    { return combinedSSSize }

func (s p521ClassicalSuite) GenerateKeySplit(rand io.Reader) (*KeyPair, error) {
	rand = randOrDefault(rand)
	cPriv, err := ecdh.P521().GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		PubClassical:  cPriv.PublicKey().Bytes(),
		PrivClassical: cPriv.Bytes(),
	}, nil
}

func (s p521ClassicalSuite) GenerateKey(rand io.Reader) ([]byte, []byte, error) {
	kp, err := s.GenerateKeySplit(rand)
	if err != nil {
		return nil, nil, err
	}
	return kp.PubClassical, kp.PrivClassical, nil
}

func (s p521ClassicalSuite) EncapsulateSplit(rand io.Reader, pubC, pubPQ []byte) (*EncapResult, error) {
	rand = randOrDefault(rand)
	if len(pubC) != p521PubSize || len(pubPQ) != 0 {
		return nil, ErrInvalidPublicKey
	}
	peerPub, err := ecdh.P521().NewPublicKey(pubC)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}
	ephPriv, err := ecdh.P521().GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	ssC, err := ephPriv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	return &EncapResult{
		CTClassical: ephPriv.PublicKey().Bytes(),
		SSClassical: ssC,
	}, nil
}

func (s p521ClassicalSuite) Encapsulate(rand io.Reader, pub []byte) ([]byte, []byte, error) {
	res, err := s.EncapsulateSplit(rand, pub, nil)
	if err != nil {
		return nil, nil, err
	}
	defer res.Clear()
	ss, err := combineSecrets(s.ID(), res.SSClassical, nil)
	if err != nil {
		return nil, nil, err
	}
	return res.CTClassical, ss, nil
}

func (s p521ClassicalSuite) DecapsulateSplit(privC, privPQ, ctC, ctPQ []byte) ([]byte, []byte, error) {
	if len(privC) != p521PrivSize || len(privPQ) != 0 {
		return nil, nil, ErrInvalidPrivateKey
	}
	if len(ctC) != p521PubSize || len(ctPQ) != 0 {
		return nil, nil, ErrInvalidCiphertext
	}
	cPriv, err := ecdh.P521().NewPrivateKey(privC)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidPrivateKey, err)
	}
	ephPub, err := ecdh.P521().NewPublicKey(ctC)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidCiphertext, err)
	}
	ssC, err := cPriv.ECDH(ephPub)
	if err != nil {
		return nil, nil, err
	}
	return ssC, nil, nil
}

func (s p521ClassicalSuite) Decapsulate(priv, ct []byte) ([]byte, error) {
	ssC, _, err := s.DecapsulateSplit(priv, nil, ct, nil)
	if err != nil {
		return nil, err
	}
	defer clear(ssC)
	return combineSecrets(s.ID(), ssC, nil)
}
