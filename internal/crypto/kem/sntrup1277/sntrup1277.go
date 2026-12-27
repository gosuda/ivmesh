// Package sntrup1277 implements the Streamlined NTRU Prime sntrup1277
// post-quantum key encapsulation mechanism (p=1277, q=7879, w=492) in
// constant-time pure Go using crypto/subtle and integer masks.
//
// Parameters match the NTRU Prime Round 3 / SUPERCOP specification:
//   - Public key size:  2067 bytes
//   - Secret key size:  3059 bytes
//   - Ciphertext size:  1847 bytes
//   - Shared key size:    32 bytes
package sntrup1277

import (
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"io"
)

const (
	// P is the ring polynomial degree (x^P - x - 1).
	P = 1277
	// Q is the prime ciphertext modulus.
	Q = 7879
	// W is the fixed Hamming weight of short polynomials.
	W = 492

	q12 = (Q - 1) / 2 // 3939

	// SmallBytes is the encoded byte length of a polynomial in R/3.
	SmallBytes = (P + 3) / 4 // 320
	// RoundedBytes is the encoded byte length of a rounded ciphertext polynomial.
	RoundedBytes = 1815
	// ConfirmBytes is the length of the confirmation hash inside the ciphertext.
	ConfirmBytes = 32
	// HashBytes is the length of truncated SHA-512 outputs.
	HashBytes = 32

	// PublicKeySize is the serialized public key length in bytes.
	PublicKeySize = 2067
	// PrivateKeySize is the serialized secret key length in bytes.
	PrivateKeySize = 2*SmallBytes + PublicKeySize + SmallBytes + HashBytes // 3059
	// CiphertextSize is the serialized ciphertext length in bytes.
	CiphertextSize = RoundedBytes + ConfirmBytes // 1847
	// SharedKeySize is the encapsulated shared secret length in bytes.
	SharedKeySize = 32

	roundedMod = (Q + 2) / 3 // 2627
)

var (
	// ErrInvalidPublicKey indicates a malformed or wrong-length public key.
	ErrInvalidPublicKey = errors.New("sntrup1277: invalid public key")
	// ErrInvalidPrivateKey indicates a malformed or wrong-length private key.
	ErrInvalidPrivateKey = errors.New("sntrup1277: invalid private key")
	// ErrInvalidCiphertext indicates a malformed or wrong-length ciphertext.
	ErrInvalidCiphertext = errors.New("sntrup1277: invalid ciphertext")
)

// PublicKey represents a serialized sntrup1277 encapsulation key.
type PublicKey [PublicKeySize]byte

// PrivateKey represents a serialized sntrup1277 decapsulation key.
type PrivateKey [PrivateKeySize]byte

// Ciphertext represents a serialized sntrup1277 ciphertext.
type Ciphertext [CiphertextSize]byte

// Domain-separated SHA-512 hash helpers (NTRU Prime Round 3).

func hashPrefix(prefix byte, chunks ...[]byte) [HashBytes]byte {
	h := sha512.New()
	h.Write([]byte{prefix})
	for _, c := range chunks {
		h.Write(c)
	}
	var sum [64]byte
	h.Sum(sum[:0])
	var out [HashBytes]byte
	copy(out[:], sum[:HashBytes])
	clear(sum[:])
	return out
}

func hashConfirm(rEnc *[SmallBytes]byte, pkHash *[HashBytes]byte) [ConfirmBytes]byte {
	return hashPrefix(2, rEnc[:], pkHash[:])
}

func hashSession(b byte, y *[HashBytes]byte, ct *[CiphertextSize]byte) [SharedKeySize]byte {
	return hashPrefix(b, y[:], ct[:])
}

// Public KEM API.

// GenerateKey generates a fresh sntrup1277 key pair using rand.
func GenerateKey(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	var (
		f, g, ginv, rho [P]int8
		finv, h         [P]int16
		randBuf         [P]uint32
		pk              PublicKey
		sk              PrivateKey
		fEnc, ginvEnc   [SmallBytes]byte
		rhoEnc          [SmallBytes]byte
	)
	defer func() {
		clear(f[:])
		clear(g[:])
		clear(ginv[:])
		clear(rho[:])
		clear(finv[:])
		clear(h[:])
		clear(randBuf[:])
		clear(fEnc[:])
		clear(ginvEnc[:])
		clear(rhoEnc[:])
	}()

	// Sample g invertible in R/3.
	for {
		if err := randomUint32s(rand, randBuf[:]); err != nil {
			return nil, nil, err
		}
		smallFromList(&g, randBuf[:])
		if r3Recip(&ginv, &g) == 0 {
			break
		}
	}

	// Sample short f of weight W (3*f is invertible in R/Q with overwhelming probability).
	for {
		if err := randomUint32s(rand, randBuf[:]); err != nil {
			return nil, nil, err
		}
		shortFromList(&f, randBuf[:])
		if rqRecip3(&finv, &f) == 0 {
			break
		}
	}

	// h = g / (3*f) in R/Q.
	rqMultSmall(&h, &finv, &g)
	rqEncode((*[PublicKeySize]byte)(&pk), &h)

	// Uniform random implicit rejection secret rho in R/3.
	if err := randomUint32s(rand, randBuf[:]); err != nil {
		return nil, nil, err
	}
	smallFromList(&rho, randBuf[:])
	smallEncode(&rhoEnc, &rho)

	smallEncode(&fEnc, &f)
	smallEncode(&ginvEnc, &ginv)
	pkHash := hashPrefix(4, pk[:])

	off := 0
	copy(sk[off:], fEnc[:])
	off += SmallBytes
	copy(sk[off:], ginvEnc[:])
	off += SmallBytes
	copy(sk[off:], pk[:])
	off += PublicKeySize
	copy(sk[off:], rhoEnc[:])
	off += SmallBytes
	copy(sk[off:], pkHash[:])

	return &pk, &sk, nil
}

// Encapsulate generates a ciphertext and 32-byte shared secret for pk.
func Encapsulate(rand io.Reader, pk *PublicKey) (ct [CiphertextSize]byte, ss [SharedKeySize]byte, err error) {
	var (
		randBuf [P]uint32
		r       [P]int8
		rEnc    [SmallBytes]byte
	)
	defer func() {
		clear(randBuf[:])
		clear(r[:])
		clear(rEnc[:])
	}()

	if err = randomUint32s(rand, randBuf[:]); err != nil {
		return ct, ss, err
	}
	shortFromList(&r, randBuf[:])
	smallEncode(&rEnc, &r)
	encapsulateWithShort(pk, &r, &rEnc, &ct, &ss)
	return ct, ss, nil
}

// EncapsulateBytes wraps Encapsulate with byte slices.
func EncapsulateBytes(rand io.Reader, pub []byte) (ct []byte, ss []byte, err error) {
	if len(pub) != PublicKeySize {
		return nil, nil, ErrInvalidPublicKey
	}
	var pk PublicKey
	copy(pk[:], pub)
	ctArr, ssArr, err := Encapsulate(rand, &pk)
	if err != nil {
		return nil, nil, err
	}
	ctOut := make([]byte, CiphertextSize)
	ssOut := make([]byte, SharedKeySize)
	copy(ctOut, ctArr[:])
	copy(ssOut, ssArr[:])
	clear(ssArr[:])
	return ctOut, ssOut, nil
}

func encryptShortToCiphertext(pk *PublicKey, pkHash *[HashBytes]byte, r *[P]int8, rEnc *[SmallBytes]byte, ct *[CiphertextSize]byte) {
	var (
		h, hr, c [P]int16
		cEnc     [RoundedBytes]byte
	)
	defer func() {
		clear(h[:])
		clear(hr[:])
		clear(c[:])
		clear(cEnc[:])
	}()

	rqDecode(&h, (*[PublicKeySize]byte)(pk))
	rqMultSmall(&hr, &h, r)
	for i := range P {
		c[i] = fqRound(hr[i])
	}
	roundedEncode(&cEnc, &c)

	conf := hashConfirm(rEnc, pkHash)
	copy(ct[:RoundedBytes], cEnc[:])
	copy(ct[RoundedBytes:], conf[:])
}

func encapsulateWithShort(pk *PublicKey, r *[P]int8, rEnc *[SmallBytes]byte, ct *[CiphertextSize]byte, ss *[SharedKeySize]byte) {
	pkHash := hashPrefix(4, pk[:])
	encryptShortToCiphertext(pk, &pkHash, r, rEnc, ct)
	y := hashPrefix(3, rEnc[:])
	*ss = hashSession(1, &y, ct)
	clear(y[:])
}

type unpackedSK struct {
	f      [P]int8
	ginv   [P]int8
	pk     PublicKey
	rhoEnc [SmallBytes]byte
	pkHash [HashBytes]byte
}

func (u *unpackedSK) clear() {
	clear(u.f[:])
	clear(u.ginv[:])
	clear(u.rhoEnc[:])
}

func unpackPrivateKey(sk *PrivateKey, out *unpackedSK) {
	var fEnc, ginvEnc [SmallBytes]byte
	defer func() {
		clear(fEnc[:])
		clear(ginvEnc[:])
	}()

	off := 0
	copy(fEnc[:], sk[off:])
	off += SmallBytes
	copy(ginvEnc[:], sk[off:])
	off += SmallBytes
	copy(out.pk[:], sk[off:])
	off += PublicKeySize
	copy(out.rhoEnc[:], sk[off:])
	off += SmallBytes
	copy(out.pkHash[:], sk[off:])

	smallDecode(&out.f, &fEnc)
	smallDecode(&out.ginv, &ginvEnc)
}

// Decapsulate recovers the 32-byte shared secret from ct using sk.
// Uses constant-time implicit rejection on invalid ciphertexts or weight mismatch.
func Decapsulate(sk *PrivateKey, ct *[CiphertextSize]byte) (ss [SharedKeySize]byte) {
	var (
		u       unpackedSK
		r, e    [P]int8
		c, cf   [P]int16
		rEnc    [SmallBytes]byte
		rNew    [SmallBytes]byte
		ctCheck [CiphertextSize]byte
		y       [HashBytes]byte
	)
	defer func() {
		u.clear()
		clear(r[:])
		clear(e[:])
		clear(c[:])
		clear(cf[:])
		clear(rEnc[:])
		clear(rNew[:])
		clear(ctCheck[:])
		clear(y[:])
	}()

	unpackPrivateKey(sk, &u)
	roundedDecode(&c, (*[RoundedBytes]byte)(ct[:RoundedBytes]))

	// Compute 3 * f * c in R/Q, reduce mod 3, multiply by ginv in R/3.
	rqMultSmall(&cf, &c, &u.f)
	rqMult3(&cf, &cf)
	for i := range P {
		e[i] = f3FromFq(cf[i])
	}
	r3Mult(&r, &e, &u.ginv)

	// Constant-time weight check: if weight != W, force invalid mask (-1).
	invalid := weightWMask(&r)
	inv8 := int8(invalid)
	for i := range P {
		// Default invalid r to (1 for i<W, 0 for i>=W) as in ref, then re-encrypt check fails.
		var def int8
		if i < W {
			def = 1
		}
		r[i] = int8Select(inv8, def, r[i])
	}
	smallEncode(&rEnc, &r)

	// Re-encrypt r and verify full ciphertext match in constant time.
	encryptShortToCiphertext(&u.pk, &u.pkHash, &r, &rEnc, &ctCheck)

	// Constant-time equality: eq == 1 iff ctCheck == ct and weight == W.
	ctEq := subtle.ConstantTimeCompare(ct[:], ctCheck[:])
	ok := ctEq & subtle.ConstantTimeEq(invalid, 0)

	// Implicit rejection: choose rEnc if ok == 1, else rhoEnc.
	copy(rNew[:], u.rhoEnc[:])
	subtle.ConstantTimeCopy(ok, rNew[:], rEnc[:])

	y = hashPrefix(3, rNew[:])
	return hashSession(byte(ok), &y, ct)
}

// DecapsulateBytes wraps Decapsulate with byte slices.
func DecapsulateBytes(priv []byte, ct []byte) ([]byte, error) {
	if len(priv) != PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	if len(ct) != CiphertextSize {
		return nil, ErrInvalidCiphertext
	}
	var sk PrivateKey
	var ctArr Ciphertext
	copy(sk[:], priv)
	copy(ctArr[:], ct)
	ssArr := Decapsulate(&sk, (*[CiphertextSize]byte)(&ctArr))
	clear(sk[:])
	out := make([]byte, SharedKeySize)
	copy(out, ssArr[:])
	clear(ssArr[:])
	return out, nil
}
