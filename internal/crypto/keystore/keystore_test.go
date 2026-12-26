package keystore

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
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

	ks, err := OpenFileKeyStore(path, sealer)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 512)
	_, _ = rand.Read(secret)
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

	// Re-open with same KEK.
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

	// Wrong KEK must fail closed.
	wrong, err := DeriveSoftwareKEK("sw-test", []byte("wrong passphrase"), salt)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if _, err := OpenFileKeyStore(path, wrong); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("expected ErrInvalidFormat on wrong KEK, got %v", err)
	}

	// Different sealer ID must fail closed.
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
