package keystore

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFileKeyStorePermissionsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.ks")
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)

	sealer, err := DeriveSoftwareKEK("sw-test", []byte("correct horse battery staple"), salt)
	if err != nil {
		t.Fatal(err)
	}
	defer sealer.Close()

	secret := make([]byte, 512)
	_, _ = rand.Read(secret)
	writeInitialKeyStore(t, path, sealer, secret)
	verifyReopenedKeyStore(t, path, sealer, secret)
	verifyWrongKEKRejection(t, path, salt)
}

func writeInitialKeyStore(t *testing.T, path string, sealer KEKSealer, secret []byte) {
	t.Helper()
	ks, err := OpenFileKeyStore(path, sealer)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Put("psk:pair-1", secret); err != nil {
		t.Fatal(err)
	}
	if err := ks.Put("node-id-key", []byte("identity-priv-bytes")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", fi.Mode().Perm())
	}
	if err := ks.Close(); err != nil {
		t.Fatal(err)
	}
}

func verifyReopenedKeyStore(t *testing.T, path string, sealer KEKSealer, secret []byte) {
	t.Helper()
	ks2, err := OpenFileKeyStore(path, sealer)
	if err != nil {
		t.Fatal(err)
	}
	defer ks2.Close()
	got, err := ks2.Get("psk:pair-1")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Get mismatch: err=%v", err)
	}
	list, err := ks2.List()
	if err != nil || len(list) != 2 || list[0] != "node-id-key" || list[1] != "psk:pair-1" {
		t.Fatalf("List unexpected: %v %v", list, err)
	}
	if err := ks2.Delete("psk:pair-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks2.Get("psk:pair-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func verifyWrongKEKRejection(t *testing.T, path string, salt []byte) {
	t.Helper()
	wrong, err := DeriveSoftwareKEK("sw-test", []byte("wrong passphrase"), salt)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if _, err := OpenFileKeyStore(path, wrong); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat on wrong KEK, got %v", err)
	}

	other, err := DeriveSoftwareKEK("other-sealer", []byte("correct horse battery staple"), salt)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := OpenFileKeyStore(path, other); !errors.Is(err, ErrSealerMismatch) {
		t.Fatalf("expected ErrSealerMismatch, got %v", err)
	}
}

func TestMemoryKeyStoreCloseWipes(t *testing.T) {
	m := NewMemoryKeyStore()
	if err := m.Put("k", []byte("secret-data")); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get("k"); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed, got %v", err)
	}
}

func TestFileKeyStorePermissionsAndOverflowGuards(t *testing.T) {
	dir := t.TempDir()
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	sealer, err := DeriveSoftwareKEK("sw-test", []byte("passphrase"), salt)
	if err != nil {
		t.Fatal(err)
	}
	defer sealer.Close()

	if runtime.GOOS != "windows" {
		// Reject overly permissive existing keystore file.
		loose := filepath.Join(dir, "loose.ks")
		if err := os.WriteFile(loose, []byte("IVMKS001\x00\x00\x00\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenFileKeyStore(loose, sealer); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions on 0644 file, got %v", err)
		}

		// Reject symlink keystore path.
		target := filepath.Join(dir, "real.ks")
		if err := os.WriteFile(target, []byte("IVMKS001\x00\x00\x00\x00"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.ks")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenFileKeyStore(link, sealer); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions on symlink, got %v", err)
		}
	}

	// Huge uint32 lengths must return ErrInvalidFormat without panic.
	ks := &FileKeyStore{sealer: sealer, entries: make(map[string][]byte)}
	var hdr [12]byte
	copy(hdr[:8], fileMagic)
	binary.BigEndian.PutUint32(hdr[8:12], 0x7fffffff)
	if err := ks.loadBytes(hdr[:]); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat on 0x7fffffff sealer id len, got %v", err)
	}
	var badEntry [8]byte
	binary.BigEndian.PutUint32(badEntry[0:4], 1)
	binary.BigEndian.PutUint32(badEntry[4:8], 0x7fffffff)
	if _, err := unmarshalEntries(badEntry[:]); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat on 0x7fffffff key len, got %v", err)
	}
}
