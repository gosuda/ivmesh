package aead

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

// TestRFC8439ChaCha20Poly1305KAT verifies the official RFC 8439 Section 2.8.2
// AEAD_CHACHA20_POLY1305 test vector byte-for-byte.
func TestRFC8439ChaCha20Poly1305KAT(t *testing.T) {
	key := mustDecodeHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustDecodeHex(t, "070000004041424344454647")
	aad := mustDecodeHex(t, "50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT := mustDecodeHex(t,
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"+
			"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"+
			"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"+
			"3ff4def08e4b7a9de576d26586cec64b6116")
	wantTag := mustDecodeHex(t, "1ae10b594f09e26a7e902ecbd0600691")
	wantSealed := append(append([]byte(nil), wantCT...), wantTag...)

	c, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20poly1305.New: %v", err)
	}
	sealed := c.Seal(nil, nonce, plaintext, aad)
	if !bytes.Equal(sealed, wantSealed) {
		t.Fatalf("RFC 8439 ciphertext+tag mismatch:\ngot : %x\nwant: %x", sealed, wantSealed)
	}
	gotPT, err := c.Open(nil, nonce, sealed, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(gotPT, plaintext) {
		t.Fatalf("plaintext mismatch")
	}

	// Single-bit mutations in ciphertext, tag, nonce, or AAD must fail authentication.
	badSealed := append([]byte(nil), sealed...)
	badSealed[0] ^= 0x01
	if _, err := c.Open(nil, nonce, badSealed, aad); err == nil {
		t.Fatal("expected auth failure on mutated ciphertext")
	}
	badTag := append([]byte(nil), sealed...)
	badTag[len(badTag)-1] ^= 0x80
	if _, err := c.Open(nil, nonce, badTag, aad); err == nil {
		t.Fatal("expected auth failure on mutated tag")
	}
	badAAD := append([]byte(nil), aad...)
	badAAD[len(badAAD)-1] ^= 0x01
	if _, err := c.Open(nil, nonce, sealed, badAAD); err == nil {
		t.Fatal("expected auth failure on mutated AAD")
	}
}

// TestCFRGXChaCha20Poly1305KAT verifies the draft-irtf-cfrg-xchacha Appendix A.3.1
// test vector against SuiteXChaCha20Poly1305.
func TestCFRGXChaCha20Poly1305KAT(t *testing.T) {
	suite, err := Lookup(SuiteXChaCha20Poly1305)
	if err != nil {
		t.Fatalf("Lookup(SuiteXChaCha20Poly1305): %v", err)
	}
	key := mustDecodeHex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := mustDecodeHex(t, "404142434445464748494a4b4c4d4e4f5051525354555657")
	aad := mustDecodeHex(t, "50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT := mustDecodeHex(t,
		"bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"+
			"731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"+
			"2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"+
			"21f9664c97637da9768812f615c68b13b52e")
	wantTag := mustDecodeHex(t, "c0875924c1c7987947deafd8780acf49")
	wantSealed := append(append([]byte(nil), wantCT...), wantTag...)

	c, err := suite.NewAEAD(key)
	if err != nil {
		t.Fatalf("NewAEAD: %v", err)
	}
	sealed := c.Seal(nil, nonce, plaintext, aad)
	if !bytes.Equal(sealed, wantSealed) {
		t.Fatalf("XChaCha20-Poly1305 ciphertext+tag mismatch:\ngot : %x\nwant: %x", sealed, wantSealed)
	}
	gotPT, err := c.Open(nil, nonce, sealed, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(gotPT, plaintext) {
		t.Fatal("plaintext mismatch")
	}

	// Wrong-length key must fail closed.
	if _, err := suite.NewAEAD(key[:31]); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize, got %v", err)
	}
}

// TestNISTSP80038DAES256GCMKAT verifies NIST SP 800-38D AES-256-GCM
// Test Cases 14, 15, and 16 against SuiteAES256GCM.
func TestNISTSP80038DAES256GCMKAT(t *testing.T) {
	suite, err := Lookup(SuiteAES256GCM)
	if err != nil {
		t.Fatalf("Lookup(SuiteAES256GCM): %v", err)
	}

	cases := []struct {
		name string
		key  string
		iv   string
		pt   string
		aad  string
		ct   string
		tag  string
	}{
		{
			name: "TC14_zero_key_zero_iv_single_block",
			key:  "0000000000000000000000000000000000000000000000000000000000000000",
			iv:   "000000000000000000000000",
			pt:   "00000000000000000000000000000000",
			aad:  "",
			ct:   "cea7403d4d606b6e074ec5d3baf39d18",
			tag:  "d0d1c8a799996bf0265b98b5d48ab919",
		},
		{
			name: "TC15_multiblock_no_aad",
			key:  "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
			iv:   "cafebabefacedbaddecaf888",
			pt:   "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
			aad:  "",
			ct:   "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
			tag:  "b094dac5d93471bdec1a502270e3cc6c",
		},
		{
			name: "TC16_partial_final_block_with_aad",
			key:  "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
			iv:   "cafebabefacedbaddecaf888",
			pt:   "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
			aad:  "feedfacedeadbeeffeedfacedeadbeefabaddad2",
			ct:   "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
			tag:  "76fc6ece0f4e1768cddf8853bb2d551b",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key := mustDecodeHex(t, tc.key)
			iv := mustDecodeHex(t, tc.iv)
			pt := mustDecodeHex(t, tc.pt)
			aad := mustDecodeHex(t, tc.aad)
			wantCT := mustDecodeHex(t, tc.ct)
			wantTag := mustDecodeHex(t, tc.tag)
			wantSealed := append(append([]byte(nil), wantCT...), wantTag...)

			c, err := suite.NewAEAD(key)
			if err != nil {
				t.Fatalf("NewAEAD: %v", err)
			}
			sealed := c.Seal(nil, iv, pt, aad)
			if !bytes.Equal(sealed, wantSealed) {
				t.Fatalf("ciphertext+tag mismatch:\ngot : %x\nwant: %x", sealed, wantSealed)
			}
			gotPT, err := c.Open(nil, iv, sealed, aad)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(gotPT, pt) {
				t.Fatal("plaintext mismatch")
			}

			// Mutated tag must be rejected.
			bad := append([]byte(nil), sealed...)
			bad[len(bad)-1] ^= 0x01
			if _, err := c.Open(nil, iv, bad, aad); err == nil {
				t.Fatal("expected auth failure on mutated tag")
			}
			// Mutated AAD (or non-empty AAD where empty expected) must be rejected.
			badAAD := append([]byte(nil), aad...)
			if len(badAAD) == 0 {
				badAAD = []byte{0x01}
			} else {
				badAAD[0] ^= 0x01
			}
			if _, err := c.Open(nil, iv, sealed, badAAD); err == nil {
				t.Fatal("expected auth failure on mutated AAD")
			}
		})
	}

	if _, err := suite.NewAEAD(make([]byte, 16)); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("expected ErrInvalidKeySize for 128-bit key, got %v", err)
	}
}

// TestXORNonceKAT verifies RFC 8446 Section 5.3 WriteIV XOR nonce construction
// using the documented LE64 counter layout for 12-byte and 24-byte IVs.
func TestXORNonceKAT(t *testing.T) {
	cases := []struct {
		name    string
		writeIV string
		counter uint64
		want    string
	}{
		{
			name:    "aes12_zero_counter",
			writeIV: "e5a1b2c3d4e5f60718293a4b",
			counter: 0,
			want:    "e5a1b2c3d4e5f60718293a4b",
		},
		{
			name:    "aes12_counter_1",
			writeIV: "000102030405060708090a0b",
			counter: 1,
			want:    "000102030505060708090a0b",
		},
		{
			name:    "aes12_counter_pattern",
			writeIV: "000102030405060708090a0b",
			counter: 0x0102030405060708,
			want:    "000102030c0200020c0a080a",
		},
		{
			name:    "aes12_counter_max",
			writeIV: "11223344ffffffffffffffff",
			counter: ^uint64(0),
			want:    "112233440000000000000000",
		},
		{
			name:    "xchacha24_zero_counter",
			writeIV: "000102030405060708090a0b0c0d0e0f1011121314151617",
			counter: 0,
			want:    "000102030405060708090a0b0c0d0e0f1011121314151617",
		},
		{
			name:    "xchacha24_counter_1",
			writeIV: "000102030405060708090a0b0c0d0e0f1011121314151617",
			counter: 1,
			want:    "000102030405060708090a0b0c0d0e0f1111121314151617",
		},
		{
			name:    "xchacha24_counter_pattern",
			writeIV: "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0011223344556677",
			counter: 0x0102030405060708,
			want:    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0816243640566476",
		},
		{
			name:    "xchacha24_counter_max",
			writeIV: "00112233445566778899aabbccddeeff0000000000000000",
			counter: ^uint64(0),
			want:    "00112233445566778899aabbccddeeff" + "ffffffffffffffff",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iv := mustDecodeHex(t, tc.writeIV)
			want := mustDecodeHex(t, tc.want)
			dst := make([]byte, len(iv))
			if err := XORNonce(dst, iv, tc.counter); err != nil {
				t.Fatalf("XORNonce: %v", err)
			}
			if !bytes.Equal(dst, want) {
				t.Fatalf("XORNonce mismatch:\ngot : %x\nwant: %x", dst, want)
			}
		})
	}

	// Verify strict length checks fail closed.
	var badDst [12]byte
	if err := XORNonce(badDst[:], make([]byte, 16), 0); !errors.Is(err, ErrInvalidIVSize) {
		t.Fatalf("expected ErrInvalidIVSize for 16-byte IV, got %v", err)
	}
	if err := XORNonce(badDst[:11], make([]byte, 12), 0); !errors.Is(err, ErrInvalidIVSize) {
		t.Fatalf("expected ErrInvalidIVSize for mismatched dst length, got %v", err)
	}
}
