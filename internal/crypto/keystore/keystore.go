// Package keystore defines the KeyStore interface, a 0600 encrypted file
// implementation, and pluggable KEK sealing wrappers (software AES-256-GCM
// plus descriptors for OS TPM2, Keychain, and DPAPI providers).
package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	fileMagic   = "IVMKS001"
	fileHeader  = 8 + 4 // magic + uint32 BE sealer ID len
	kekKeySize  = 32
	gcmNonceLen = 12
	gcmTagLen   = 16
)

var (
	// ErrNotFound indicates the requested key ID does not exist.
	ErrNotFound = errors.New("keystore: key not found")
	// ErrInvalidFormat indicates a corrupt or tampered encrypted keystore file.
	ErrInvalidFormat = errors.New("keystore: invalid keystore format")
	// ErrClosed indicates the keystore or KEK sealer has been closed.
	ErrClosed = errors.New("keystore: closed")
	// ErrInvalidKeySize indicates an invalid KEK size.
	ErrInvalidKeySize = errors.New("keystore: invalid KEK size")
	// ErrSealerMismatch indicates the file was sealed with a different KEK sealer.
	ErrSealerMismatch = errors.New("keystore: KEK sealer mismatch")
	// ErrEmptyID indicates an empty key ID.
	ErrEmptyID = errors.New("keystore: empty key id")
	// ErrPlatformUnsupported indicates an OS hardware sealer plugin is not registered.
	ErrPlatformUnsupported = errors.New("keystore: platform KEK sealer not registered")
	// ErrInsecurePermissions indicates an existing keystore file is a symlink or has overly permissive mode.
	ErrInsecurePermissions = errors.New("keystore: insecure file permissions")
)

// KeyStore persists named secret byte slices with explicit wiping on delete/close.
type KeyStore interface {
	Put(id string, secret []byte) error
	Get(id string) ([]byte, error)
	Delete(id string) error
	List() ([]string, error)
	Close() error
}

// KEKSealer wraps/unwraps an encrypted keystore blob using a key-encryption key.
// OS plugins (TPM2, Keychain, DPAPI) implement this interface purely as
// at-rest sealing wrappers for Category 5 key files.
type KEKSealer interface {
	ID() string
	Seal(plaintext, aad []byte) ([]byte, error)
	Open(ciphertext, aad []byte) ([]byte, error)
	Close() error
}

// PlatformKEKBackend enumerates supported OS sealing wrapper backends.
type PlatformKEKBackend string

const (
	BackendSoftware PlatformKEKBackend = "software"
	BackendTPM2     PlatformKEKBackend = "tpm2"
	BackendKeychain PlatformKEKBackend = "keychain"
	BackendDPAPI    PlatformKEKBackend = "dpapi"
)

// PlatformKEKProvider is implemented by external OS-specific KEK wrapper plugins.
type PlatformKEKProvider interface {
	Backend() PlatformKEKBackend
	OpenSealer(ref string) (KEKSealer, error)
}

// SoftwareKEK is an in-memory AES-256-GCM KEKSealer with explicit key clearing.
type SoftwareKEK struct {
	mu     sync.Mutex
	id     string
	key    [kekKeySize]byte
	aead   cipher.AEAD
	closed bool
}

// NewSoftwareKEK constructs a SoftwareKEK from a 32-byte master key.
func NewSoftwareKEK(id string, masterKey []byte) (*SoftwareKEK, error) {
	if len(masterKey) != kekKeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrInvalidKeySize, len(masterKey), kekKeySize)
	}
	if id == "" {
		id = string(BackendSoftware)
	}
	k := &SoftwareKEK{id: id}
	copy(k.key[:], masterKey)
	block, err := aes.NewCipher(k.key[:])
	if err != nil {
		clear(k.key[:])
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		clear(k.key[:])
		return nil, err
	}
	k.aead = aead
	return k, nil
}

// DeriveSoftwareKEK derives a 32-byte SoftwareKEK from a passphrase and salt
// using HKDF-SHA512. Passphrase bytes are never retained.
func DeriveSoftwareKEK(id string, passphrase, salt []byte) (*SoftwareKEK, error) {
	if len(passphrase) == 0 {
		return nil, ErrInvalidKeySize
	}
	derived, err := hkdf.Key(sha512.New, passphrase, salt, "ivmesh-keystore-kek-v1", kekKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	return NewSoftwareKEK(id, derived)
}

// DeriveArgon2KEK derives a 32-byte SoftwareKEK from a human passphrase and
// 32-byte random salt using Argon2id (t=3, m=64 MiB, p=4, keyLen=32).
func DeriveArgon2KEK(id string, passphrase, salt []byte) (*SoftwareKEK, error) {
	if len(passphrase) == 0 || len(salt) < 16 {
		return nil, ErrInvalidKeySize
	}
	const (
		argonTime    uint32 = 3
		argonMemory  uint32 = 64 * 1024
		argonThreads uint8  = 4
	)
	derived := argon2.IDKey(passphrase, salt, argonTime, argonMemory, argonThreads, kekKeySize)
	defer clear(derived)
	return NewSoftwareKEK(id, derived)
}

func (k *SoftwareKEK) ID() string { return k.id }

func (k *SoftwareKEK) Seal(plaintext, aad []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil, ErrClosed
	}
	nonce := make([]byte, gcmNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, gcmNonceLen, gcmNonceLen+len(plaintext)+gcmTagLen)
	copy(out, nonce)
	out = k.aead.Seal(out, nonce, plaintext, aad)
	clear(nonce)
	return out, nil
}

func (k *SoftwareKEK) Open(ciphertext, aad []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil, ErrClosed
	}
	if len(ciphertext) < gcmNonceLen+gcmTagLen {
		return nil, ErrInvalidFormat
	}
	nonce := ciphertext[:gcmNonceLen]
	pt, err := k.aead.Open(nil, nonce, ciphertext[gcmNonceLen:], aad)
	if err != nil {
		return nil, ErrInvalidFormat
	}
	return pt, nil
}

func (k *SoftwareKEK) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closed = true
	clear(k.key[:])
	k.aead = nil
	return nil
}

// MemoryKeyStore is an ephemeral in-memory KeyStore that clears buffers on delete/close.
type MemoryKeyStore struct {
	mu      sync.Mutex
	entries map[string][]byte
	closed  bool
}

// NewMemoryKeyStore creates an empty MemoryKeyStore.
func NewMemoryKeyStore() *MemoryKeyStore {
	return &MemoryKeyStore{entries: make(map[string][]byte)}
}

func (m *MemoryKeyStore) Put(id string, secret []byte) error {
	if id == "" {
		return ErrEmptyID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	if old, ok := m.entries[id]; ok {
		clear(old)
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	m.entries[id] = cp
	return nil
}

func (m *MemoryKeyStore) Get(id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrClosed
	}
	v, ok := m.entries[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, nil
}

func (m *MemoryKeyStore) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	v, ok := m.entries[id]
	if !ok {
		return ErrNotFound
	}
	clear(v)
	delete(m.entries, id)
	return nil
}

func (m *MemoryKeyStore) List() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrClosed
	}
	keys := make([]string, 0, len(m.entries))
	for k := range m.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func (m *MemoryKeyStore) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	for k, v := range m.entries {
		clear(v)
		delete(m.entries, k)
	}
	return nil
}

// FileKeyStore stores encrypted secrets in a single 0600 file protected by a KEKSealer.
// All mutations write atomically via temp file + sync + rename with 0600 permissions.
type FileKeyStore struct {
	mu      sync.Mutex
	path    string
	sealer  KEKSealer
	entries map[string][]byte
	closed  bool
}

// OpenFileKeyStore opens or initializes a 0600 encrypted file keystore at path.
func OpenFileKeyStore(path string, sealer KEKSealer) (*FileKeyStore, error) {
	if sealer == nil {
		return nil, errors.New("keystore: nil KEKSealer")
	}
	fs := &FileKeyStore{
		path:    path,
		sealer:  sealer,
		entries: make(map[string][]byte),
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return fs, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: non-regular keystore path", ErrInsecurePermissions)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: mode %04o exceeds 0600", ErrInsecurePermissions, fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := fs.loadBytes(data); err != nil {
		clear(data)
		return nil, err
	}
	clear(data)
	return fs, nil
}

func (f *FileKeyStore) loadBytes(data []byte) error {
	if len(data) < fileHeader {
		return ErrInvalidFormat
	}
	if string(data[:8]) != fileMagic {
		return ErrInvalidFormat
	}
	idLenU32 := binary.BigEndian.Uint32(data[8:12])
	if uint64(idLenU32) > uint64(len(data)-fileHeader) {
		return ErrInvalidFormat
	}
	idLen := int(idLenU32)
	sealerID := string(data[fileHeader : fileHeader+idLen])
	if sealerID != f.sealer.ID() {
		return fmt.Errorf("%w: file uses %q, sealer is %q", ErrSealerMismatch, sealerID, f.sealer.ID())
	}
	aad := data[:fileHeader+idLen]
	ct := data[fileHeader+idLen:]
	pt, err := f.sealer.Open(ct, aad)
	if err != nil {
		return err
	}
	defer clear(pt)
	entries, err := unmarshalEntries(pt)
	if err != nil {
		return err
	}
	f.entries = entries
	return nil
}

func (f *FileKeyStore) flushLocked() error {
	pt := marshalEntries(f.entries)
	defer clear(pt)

	idBytes := []byte(f.sealer.ID())
	aad := make([]byte, fileHeader+len(idBytes))
	copy(aad[:8], fileMagic)
	binary.BigEndian.PutUint32(aad[8:12], uint32(len(idBytes)))
	copy(aad[fileHeader:], idBytes)

	ct, err := f.sealer.Seal(pt, aad)
	if err != nil {
		return err
	}
	blob := make([]byte, len(aad)+len(ct))
	copy(blob, aad)
	copy(blob[len(aad):], ct)

	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ivmesh-ks-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, f.path); err != nil {
		return err
	}
	cleanup = false
	// Ensure final file permission is strictly 0600.
	return os.Chmod(f.path, 0o600)
}

func (f *FileKeyStore) Put(id string, secret []byte) error {
	if id == "" {
		return ErrEmptyID
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ErrClosed
	}
	prev, hadPrev := f.entries[id]
	cp := make([]byte, len(secret))
	copy(cp, secret)
	f.entries[id] = cp
	if err := f.flushLocked(); err != nil {
		clear(cp)
		if hadPrev {
			f.entries[id] = prev
		} else {
			delete(f.entries, id)
		}
		return err
	}
	if hadPrev {
		clear(prev)
	}
	return nil
}

func (f *FileKeyStore) Get(id string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, ErrClosed
	}
	v, ok := f.entries[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, nil
}

func (f *FileKeyStore) Delete(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ErrClosed
	}
	prev, ok := f.entries[id]
	if !ok {
		return ErrNotFound
	}
	delete(f.entries, id)
	if err := f.flushLocked(); err != nil {
		f.entries[id] = prev
		return err
	}
	clear(prev)
	return nil
}

func (f *FileKeyStore) List() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, ErrClosed
	}
	out := make([]string, 0, len(f.entries))
	for k := range f.entries {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (f *FileKeyStore) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	for k, v := range f.entries {
		clear(v)
		delete(f.entries, k)
	}
	return nil
}

// CloseWithSealer closes the FileKeyStore, wipes all in-memory entries, and
// closes and zeroes the underlying KEKSealer.
func (f *FileKeyStore) CloseWithSealer() error {
	_ = f.Close()
	if f.sealer != nil {
		return f.sealer.Close()
	}
	return nil
}

// Deterministic canonical serialization (sorted keys) for keystore plaintext.
func marshalEntries(entries map[string][]byte) []byte {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	size := 4
	for _, k := range keys {
		size += 4 + len(k) + 4 + len(entries[k])
	}
	out := make([]byte, 0, size)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(keys)))
	out = append(out, lenBuf[:]...)
	for _, k := range keys {
		v := entries[k]
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(k)))
		out = append(out, lenBuf[:]...)
		out = append(out, k...)
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(v)))
		out = append(out, lenBuf[:]...)
		out = append(out, v...)
	}
	return out
}

func readEntry(data []byte, pos int) (key string, val []byte, nextPos int, err error) {
	if len(data)-pos < 4 {
		return "", nil, 0, ErrInvalidFormat
	}
	kLenU32 := binary.BigEndian.Uint32(data[pos : pos+4])
	pos += 4
	if kLenU32 == 0 || uint64(kLenU32) > uint64(len(data)-pos) {
		return "", nil, 0, ErrInvalidFormat
	}
	kLen := int(kLenU32)
	key = string(data[pos : pos+kLen])
	pos += kLen
	if len(data)-pos < 4 {
		return "", nil, 0, ErrInvalidFormat
	}
	vLenU32 := binary.BigEndian.Uint32(data[pos : pos+4])
	pos += 4
	if uint64(vLenU32) > uint64(len(data)-pos) {
		return "", nil, 0, ErrInvalidFormat
	}
	vLen := int(vLenU32)
	val = make([]byte, vLen)
	copy(val, data[pos:pos+vLen])
	return key, val, pos + vLen, nil
}

func unmarshalEntries(data []byte) (map[string][]byte, error) {
	if len(data) < 4 {
		return nil, ErrInvalidFormat
	}
	countU32 := binary.BigEndian.Uint32(data[:4])
	if countU32 > 1<<20 {
		return nil, ErrInvalidFormat
	}
	pos := 4
	count := int(countU32)
	entries := make(map[string][]byte, count)
	for range count {
		key, val, nextPos, err := readEntry(data, pos)
		if err != nil {
			for _, v := range entries {
				clear(v)
			}
			return nil, err
		}
		pos = nextPos
		entries[key] = val
	}
	if pos != len(data) {
		for _, v := range entries {
			clear(v)
		}
		return nil, ErrInvalidFormat
	}
	return entries, nil
}
