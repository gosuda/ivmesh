// Package aead implements the NIST Category 5 AEAD suite registry and
// RFC 8446 Section 5.3 XOR nonce construction for ivmesh.
package aead

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// SuiteAES256GCM is the wire ID for AES-256-GCM (hardware AES default).
	SuiteAES256GCM uint16 = 0x0201
	// SuiteXChaCha20Poly1305 is the wire ID for XChaCha20-Poly1305.
	SuiteXChaCha20Poly1305 uint16 = 0x0202

	// KeySize is 32 bytes (256-bit key) for all Category 5 AEAD suites.
	KeySize = 32
	// TagSize is 16 bytes (128-bit tag) for all Category 5 AEAD suites.
	TagSize = 16

	// MaxMessagesAES256GCM is the hard per-key ceiling for AES-256-GCM (2^24).
	MaxMessagesAES256GCM uint64 = 1 << 24
	// MaxMessagesXChaCha20Poly1305 is the hard per-key ceiling for XChaCha20-Poly1305 (2^32).
	MaxMessagesXChaCha20Poly1305 uint64 = 1 << 32
)

var (
	// ErrUnknownSuite indicates an unrecognized AEAD suite wire ID.
	ErrUnknownSuite = errors.New("aead: unknown suite")
	// ErrInvalidKeySize indicates a key length mismatch.
	ErrInvalidKeySize = errors.New("aead: invalid key size")
	// ErrInvalidIVSize indicates a write IV length mismatch.
	ErrInvalidIVSize = errors.New("aead: invalid iv size")
)

// Suite defines a registered AEAD algorithm suite.
type Suite interface {
	ID() uint16
	Name() string
	KeySize() int
	NonceSize() int
	Overhead() int
	RejectAfterMessages() uint64
	NewAEAD(key []byte) (cipher.AEAD, error)
}

type aes256GCMSuite struct{}

func (aes256GCMSuite) ID() uint16                  { return SuiteAES256GCM }
func (aes256GCMSuite) Name() string                { return "AES-256-GCM" }
func (aes256GCMSuite) KeySize() int                { return KeySize }
func (aes256GCMSuite) NonceSize() int              { return 12 }
func (aes256GCMSuite) Overhead() int               { return TagSize }
func (aes256GCMSuite) RejectAfterMessages() uint64 { return MaxMessagesAES256GCM }
func (aes256GCMSuite) NewAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type xchacha20Poly1305Suite struct{}

func (xchacha20Poly1305Suite) ID() uint16                  { return SuiteXChaCha20Poly1305 }
func (xchacha20Poly1305Suite) Name() string                { return "XChaCha20-Poly1305" }
func (xchacha20Poly1305Suite) KeySize() int                { return KeySize }
func (xchacha20Poly1305Suite) NonceSize() int              { return chacha20poly1305.NonceSizeX } // 24
func (xchacha20Poly1305Suite) Overhead() int               { return chacha20poly1305.Overhead }   // 16
func (xchacha20Poly1305Suite) RejectAfterMessages() uint64 { return MaxMessagesXChaCha20Poly1305 }
func (xchacha20Poly1305Suite) NewAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(key), KeySize)
	}
	return chacha20poly1305.NewX(key)
}

var (
	aesGCM   Suite = aes256GCMSuite{}
	xchacha  Suite = xchacha20Poly1305Suite{}
	allIDs         = []uint16{SuiteAES256GCM, SuiteXChaCha20Poly1305}
)

// Lookup returns the AEAD suite for the given wire ID.
func Lookup(id uint16) (Suite, error) {
	switch id {
	case SuiteAES256GCM:
		return aesGCM, nil
	case SuiteXChaCha20Poly1305:
		return xchacha, nil
	default:
		return nil, fmt.Errorf("%w: 0x%04x", ErrUnknownSuite, id)
	}
}

// SupportedIDs returns the ordered list of supported AEAD wire IDs.
func SupportedIDs() []uint16 {
	out := make([]uint16, len(allIDs))
	copy(out, allIDs)
	return out
}

// Negotiate picks the responder's preferred suite present in offered.
// If preferred is empty, uses default server preference order.
func Negotiate(offered []uint16, preferred []uint16) (Suite, error) {
	if len(preferred) == 0 {
		preferred = allIDs
	}
	for _, want := range preferred {
		for _, got := range offered {
			if got == want {
				return Lookup(got)
			}
		}
	}
	return nil, ErrUnknownSuite
}

// XORNonce computes the per-packet nonce per RFC 8446 Section 5.3 using the
// secret WriteIV and little-endian 64-bit counter:
//   - AES-256-GCM (12 B):        WriteIV[0:12] XOR (0x00*4  || LE64(counter))
//   - XChaCha20-Poly1305 (24 B): WriteIV[0:24] XOR (0x00*16 || LE64(counter))
//
// dst must have length equal to len(writeIV).
func XORNonce(dst, writeIV []byte, counter uint64) error {
	if len(writeIV) != 12 && len(writeIV) != 24 {
		return fmt.Errorf("%w: got %d", ErrInvalidIVSize, len(writeIV))
	}
	if len(dst) != len(writeIV) {
		return fmt.Errorf("%w: dst len %d != iv len %d", ErrInvalidIVSize, len(dst), len(writeIV))
	}
	copy(dst, writeIV)
	var le [8]byte
	binary.LittleEndian.PutUint64(le[:], counter)
	off := len(dst) - 8
	for i := 0; i < 8; i++ {
		dst[off+i] ^= le[i]
	}
	return nil
}
