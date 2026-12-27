package keystore

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func fuzzMakeSealedBlob(t testing.TB, sealer KEKSealer, entries map[string][]byte) []byte {
	t.Helper()
	pt := marshalEntries(entries)
	defer clear(pt)

	idBytes := []byte(sealer.ID())
	aad := make([]byte, fileHeader+len(idBytes))
	copy(aad[:8], fileMagic)
	binary.BigEndian.PutUint32(aad[8:12], uint32(len(idBytes)))
	copy(aad[fileHeader:], idBytes)

	ct, err := sealer.Seal(pt, aad)
	if err != nil {
		t.Fatalf("sealer.Seal: %v", err)
	}
	blob := make([]byte, len(aad)+len(ct))
	copy(blob, aad)
	copy(blob[len(aad):], ct)
	return blob
}

func FuzzKeyStoreLoadBytes(f *testing.F) {
	masterKey := bytes.Repeat([]byte{0x3c}, kekKeySize)
	sealer, err := NewSoftwareKEK("fuzz-kek", masterKey)
	if err != nil {
		f.Fatalf("NewSoftwareKEK: %v", err)
	}
	defer sealer.Close()

	emptyEntries := map[string][]byte{}
	singleEntry := map[string][]byte{
		"node-identity": []byte("secret-key-material"),
	}
	multiEntries := map[string][]byte{
		"a":       {},
		"mesh-id": []byte("ops-mesh"),
		"psk-01":  bytes.Repeat([]byte{0xab}, 64),
	}

	validEmpty := fuzzMakeSealedBlob(f, sealer, emptyEntries)
	validSingle := fuzzMakeSealedBlob(f, sealer, singleEntry)
	validMulti := fuzzMakeSealedBlob(f, sealer, multiEntries)

	// Valid encrypted keystore blobs.
	f.Add(validEmpty)
	f.Add(validSingle)
	f.Add(validMulti)

	// Valid canonical entry plaintexts for direct unmarshalEntries coverage.
	f.Add(marshalEntries(emptyEntries))
	f.Add(marshalEntries(singleEntry))
	f.Add(marshalEntries(multiEntries))

	// Corrupted headers, lengths, and truncated/tampered blobs.
	f.Add([]byte{})
	f.Add([]byte(fileMagic))
	f.Add([]byte("BADMAGIC\x00\x00\x00\x04test"))
	f.Add([]byte(fileMagic + "\xff\xff\xff\xffshort"))
	f.Add([]byte(fileMagic + "\x00\x00\x00\x08wrongkek" + "012345678901234567890123456789"))

	tampered := append([]byte(nil), validSingle...)
	tampered[len(tampered)-1] ^= 0x01
	f.Add(tampered)
	f.Add(validSingle[:len(validSingle)-1])

	// Corrupted entry counts / key lengths / trailing garbage for unmarshalEntries.
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 'k', 0xff, 0xff, 0xff, 0xff})
	f.Add(append(marshalEntries(singleEntry), 0x00))

	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzVerifyLoadBytes(t, masterKey, data)
		fuzzVerifyUnmarshalRoundTrip(t, data)
	})
}

func fuzzVerifyLoadBytes(t *testing.T, masterKey, data []byte) {
	t.Helper()
	k, err := NewSoftwareKEK("fuzz-kek", masterKey)
	if err != nil {
		t.Fatalf("NewSoftwareKEK: %v", err)
	}
	defer k.Close()

	fs := &FileKeyStore{
		sealer:  k,
		entries: make(map[string][]byte),
	}
	if err := fs.loadBytes(data); err != nil {
		return
	}
	for key := range fs.entries {
		if key == "" {
			t.Fatalf("loadBytes accepted empty key ID")
		}
	}
	_ = fs.Close()
}

func fuzzVerifyUnmarshalRoundTrip(t *testing.T, data []byte) {
	t.Helper()
	entries, err := unmarshalEntries(data)
	if err != nil {
		return
	}
	for key := range entries {
		if key == "" {
			t.Fatalf("unmarshalEntries accepted empty key ID")
		}
	}
	rtBytes := marshalEntries(entries)
	rtEntries, rtErr := unmarshalEntries(rtBytes)
	if rtErr != nil {
		t.Fatalf("unmarshalEntries round-trip failed: %v", rtErr)
	}
	if len(rtEntries) != len(entries) {
		t.Fatalf("round-trip entry count = %d, want %d", len(rtEntries), len(entries))
	}
	for key, wantVal := range entries {
		gotVal, ok := rtEntries[key]
		if !ok || !bytes.Equal(gotVal, wantVal) {
			t.Fatalf("round-trip mismatch for key %q", key)
		}
		clear(wantVal)
		clear(gotVal)
	}
}
