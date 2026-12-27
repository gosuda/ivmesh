package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	ctrlclient "gosuda.org/ivmesh/internal/control/client"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/keystore"
	"gosuda.org/ivmesh/internal/crypto/psk"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

const (
	keystorePassphraseEnv = "IVMESH_KEYSTORE_PASSPHRASE"
	preAuthKeyEnv         = "IVMESH_PRE_AUTH_KEY"
)

type meshIdentity struct {
	nodeID      [cert.NodeIDSize]byte
	signSuiteID uint16
	pubKey      []byte
	privKey     []byte
	ivnpID      *ivnp.Identity
}

func (id *meshIdentity) wipe() {
	if id == nil {
		return
	}
	clear(id.privKey)
	id.privKey = nil
	if id.ivnpID != nil {
		id.ivnpID.ReleaseSensitive()
		id.ivnpID = nil
	}
}

type pinnedRootRecord struct {
	SuiteID   uint16 `json:"suiteId"`
	PubKeyHex string `json:"pubKeyHex"`
}

func openDaemonKeyStore(spec *v1alpha1.NodeConfigSpec) (keystore.KeyStore, func() error, error) {
	stateDir := strings.TrimSpace(spec.GetStateDir())
	if stateDir == "" {
		return keystore.NewMemoryKeyStore(), func() error { return nil }, nil
	}
	provider := strings.ToLower(strings.TrimSpace(spec.GetKeystoreKekProvider()))
	switch provider {
	case "", "file", "software":
		// Supported software/file-backed KEK sealer.
	default:
		return nil, nil, fmt.Errorf("ivmeshd: unsupported keystore_kek_provider %q (fail closed)", spec.GetKeystoreKekProvider())
	}

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("ivmeshd: mkdir state_dir %q: %w", stateDir, err)
	}

	sealer, err := openStateDirSealer(stateDir)
	if err != nil {
		return nil, nil, err
	}
	ksPath := filepath.Join(stateDir, "keystore.enc")
	ks, err := keystore.OpenFileKeyStore(ksPath, sealer)
	if err != nil {
		_ = sealer.Close()
		return nil, nil, fmt.Errorf("ivmeshd: open FileKeyStore %q: %w", ksPath, err)
	}
	return ks, ks.CloseWithSealer, nil
}

func openStateDirSealer(stateDir string) (keystore.KEKSealer, error) {
	if pass := os.Getenv(keystorePassphraseEnv); pass != "" {
		passBytes := []byte(pass)
		defer clear(passBytes)

		saltPath := filepath.Join(stateDir, "kek.salt")
		salt, err := loadOrCreateSecretFile(saltPath, 32)
		if err != nil {
			return nil, fmt.Errorf("ivmeshd: load/create kek.salt: %w", err)
		}
		defer clear(salt)

		return keystore.DeriveArgon2KEK("ivmeshd-passphrase", passBytes, salt)
	}

	keyPath := filepath.Join(stateDir, "kek.key")
	kek, err := loadOrCreateSecretFile(keyPath, 32)
	if err != nil {
		return nil, fmt.Errorf("ivmeshd: load/create kek.key: %w", err)
	}
	defer clear(kek)
	return keystore.NewSoftwareKEK("ivmeshd-file", kek)
}

func loadOrCreateSecretFile(path string, n int) ([]byte, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular non-symlink file", path)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s has insecure permissions %04o (require 0600)", path, info.Mode().Perm())
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, rerr
		}
		if len(raw) != n {
			clear(raw)
			return nil, fmt.Errorf("%s has invalid length %d (want %d)", path, len(raw), n)
		}
		return raw, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	if err := writePrivateFileAtomic(path, buf); err != nil {
		clear(buf)
		return nil, err
	}
	return buf, nil
}

func writePrivateFileAtomic(path string, data []byte) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ksKey(meshID, suffix string) string {
	return "mesh:" + meshID + ":" + suffix
}

func loadOrCreateMeshIdentity(ks keystore.KeyStore, meshID string, signSuiteID uint16) (*meshIdentity, error) {
	if signSuiteID == 0 {
		signSuiteID = sign.SuiteMLDSA87Ed448
	}
	s, err := sign.Lookup(signSuiteID)
	if err != nil {
		return nil, err
	}
	nodeID, err := loadOrCreateMeshNodeID(ks, meshID)
	if err != nil {
		return nil, err
	}
	pubKey, privKey, err := loadOrCreateMeshSigningKeypair(ks, meshID, s)
	if err != nil {
		return nil, err
	}
	ivnpID, err := loadOrCreateMeshIVNPIdentity(ks, meshID)
	if err != nil {
		clear(privKey)
		return nil, err
	}
	return &meshIdentity{
		nodeID:      nodeID,
		signSuiteID: signSuiteID,
		pubKey:      pubKey,
		privKey:     privKey,
		ivnpID:      ivnpID,
	}, nil
}

func loadOrCreateMeshNodeID(ks keystore.KeyStore, meshID string) ([cert.NodeIDSize]byte, error) {
	var nodeID [cert.NodeIDSize]byte
	if raw, err := ks.Get(ksKey(meshID, "node-id")); err == nil && len(raw) == cert.NodeIDSize {
		copy(nodeID[:], raw)
		return nodeID, nil
	}
	if _, err := rand.Read(nodeID[:]); err != nil {
		return nodeID, err
	}
	if err := ks.Put(ksKey(meshID, "node-id"), nodeID[:]); err != nil {
		return nodeID, err
	}
	return nodeID, nil
}

func loadOrCreateMeshSigningKeypair(ks keystore.KeyStore, meshID string, s sign.Suite) ([]byte, []byte, error) {
	pubKey, errPub := ks.Get(ksKey(meshID, "identity-pub"))
	privKey, errPriv := ks.Get(ksKey(meshID, "identity-priv"))
	if errPub == nil && errPriv == nil && len(pubKey) > 0 && len(privKey) > 0 {
		return pubKey, privKey, nil
	}
	clear(privKey)
	pubKey, privKey, err := s.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := ks.Put(ksKey(meshID, "identity-pub"), pubKey); err != nil {
		clear(privKey)
		return nil, nil, err
	}
	if err := ks.Put(ksKey(meshID, "identity-priv"), privKey); err != nil {
		clear(privKey)
		return nil, nil, err
	}
	return pubKey, privKey, nil
}

func loadOrCreateMeshIVNPIdentity(ks keystore.KeyStore, meshID string) (*ivnp.Identity, error) {
	if rawID, err := ks.Get(ksKey(meshID, "ivnp-identity")); err == nil && len(rawID) > 0 {
		ivnpID, impErr := ivnp.ImportIdentity(rawID)
		clear(rawID)
		if impErr != nil {
			return nil, fmt.Errorf("ivmeshd: import persisted ivnp identity: %w", impErr)
		}
		return ivnpID, nil
	}
	ivnpID, err := ivnp.GenerateIdentity()
	if err != nil {
		return nil, fmt.Errorf("ivmeshd: generate ivnp identity: %w", err)
	}
	exported, err := ivnp.ExportIdentity(ivnpID)
	if err != nil {
		ivnpID.ReleaseSensitive()
		return nil, err
	}
	putErr := ks.Put(ksKey(meshID, "ivnp-identity"), exported)
	clear(exported)
	if putErr != nil {
		ivnpID.ReleaseSensitive()
		return nil, putErr
	}
	return ivnpID, nil
}

func loadPersistedNodeCert(ks keystore.KeyStore, meshID string) (*v1alpha1.SignedNodeCert, error) {
	raw, err := ks.Get(ksKey(meshID, "node-cert"))
	if errors.Is(err, keystore.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sc v1alpha1.SignedNodeCert
	if err := sc.UnmarshalVT(raw); err != nil {
		return nil, err
	}
	return &sc, nil
}

func savePersistedNodeCert(ks keystore.KeyStore, meshID string, sc *v1alpha1.SignedNodeCert) error {
	if sc == nil {
		return nil
	}
	raw, err := sc.MarshalVT()
	if err != nil {
		return err
	}
	return ks.Put(ksKey(meshID, "node-cert"), raw)
}

func loadPersistedWatermarks(ks keystore.KeyStore, meshID string) ctrlclient.Watermarks {
	raw, err := ks.Get(ksKey(meshID, "watermarks"))
	if err != nil || len(raw) == 0 {
		return ctrlclient.Watermarks{}
	}
	var wm ctrlclient.Watermarks
	_ = json.Unmarshal(raw, &wm)
	return wm
}

func savePersistedWatermarks(ks keystore.KeyStore, meshID string, wm ctrlclient.Watermarks) error {
	raw, err := json.Marshal(wm)
	if err != nil {
		return err
	}
	return ks.Put(ksKey(meshID, "watermarks"), raw)
}

func loadPersistedEndpointSeq(ks keystore.KeyStore, meshID string) uint64 {
	raw, err := ks.Get(ksKey(meshID, "endpoint-seq"))
	if err != nil || len(raw) == 0 {
		return 0
	}
	seq, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0
	}
	return seq
}

func savePersistedEndpointSeq(ks keystore.KeyStore, meshID string, seq uint64) error {
	return ks.Put(ksKey(meshID, "endpoint-seq"), []byte(strconv.FormatUint(seq, 10)))
}

func loadPinnedRoot(ks keystore.KeyStore, meshID string, tb *v1alpha1.SignedReplicaTrustBundle) (uint16, []byte, error) {
	if raw, err := ks.Get(ksKey(meshID, "pinned-root")); err == nil && len(raw) > 0 {
		var rec pinnedRootRecord
		if jerr := json.Unmarshal(raw, &rec); jerr == nil && rec.SuiteID != 0 {
			if pub, herr := hex.DecodeString(rec.PubKeyHex); herr == nil && len(pub) > 0 {
				return rec.SuiteID, pub, nil
			}
		}
	}
	if tb == nil || len(tb.BodyBytes) == 0 {
		return 0, nil, errors.New("ivmeshd: missing trust bundle")
	}
	var body v1alpha1.ReplicaTrustBundleBody
	if err := body.UnmarshalVT(tb.BodyBytes); err != nil {
		return 0, nil, err
	}
	if body.RootSignSuiteId == 0 || body.RootSignSuiteId > 0xffff || len(body.RootPublicKey) == 0 {
		return 0, nil, errors.New("ivmeshd: trust bundle missing root signing key")
	}
	suiteID := uint16(body.RootSignSuiteId)
	if err := savePinnedRoot(ks, meshID, suiteID, body.RootPublicKey); err != nil {
		return 0, nil, err
	}
	return suiteID, body.RootPublicKey, nil
}

func savePinnedRoot(ks keystore.KeyStore, meshID string, suiteID uint16, pubKey []byte) error {
	raw, err := json.Marshal(pinnedRootRecord{
		SuiteID:   suiteID,
		PubKeyHex: hex.EncodeToString(pubKey),
	})
	if err != nil {
		return err
	}
	return ks.Put(ksKey(meshID, "pinned-root"), raw)
}

func hasVotingTrustBundle(prof *v1alpha1.MeshProfileSpec) bool {
	if prof == nil || len(prof.ControlEndpoints) == 0 || prof.TrustBundle == nil || len(prof.TrustBundle.BodyBytes) == 0 {
		return false
	}
	var body v1alpha1.ReplicaTrustBundleBody
	if err := body.UnmarshalVT(prof.TrustBundle.BodyBytes); err != nil {
		return false
	}
	return body.RequiredQuorum > 0 &&
		uint32(len(body.ActiveVotingReplicaCerts)) >= body.RequiredQuorum &&
		len(body.RootPublicKey) > 0 &&
		body.RootSignSuiteId > 0 &&
		len(prof.TrustBundle.RootSignature) > 0
}

type pskSlotRecord struct {
	Epoch   uint64 `json:"epoch"`
	CurrHex string `json:"currHex"`
	HasPrev bool   `json:"hasPrev,omitempty"`
	PrevHex string `json:"prevHex,omitempty"`
}

type pskCache struct {
	mu    sync.Mutex
	ks    keystore.KeyStore
	slots map[string]*psk.RatchetSlot
}

func newPSKCache(ks keystore.KeyStore) *pskCache {
	return &pskCache{
		ks:    ks,
		slots: make(map[string]*psk.RatchetSlot),
	}
}

func (c *pskCache) Lookup(pairID []byte) *psk.RatchetSlot {
	if len(pairID) == 0 || c == nil || c.ks == nil {
		return nil
	}
	k := hex.EncodeToString(pairID)
	c.mu.Lock()
	defer c.mu.Unlock()
	if slot, ok := c.slots[k]; ok {
		return slot
	}
	raw, err := c.ks.Get("psk:" + k)
	if err != nil || len(raw) == 0 {
		return nil
	}
	defer clear(raw)
	var rec pskSlotRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil
	}
	currBytes, err := hex.DecodeString(rec.CurrHex)
	if err != nil || len(currBytes) != psk.PSKSize {
		clear(currBytes)
		return nil
	}
	var currArr [psk.PSKSize]byte
	copy(currArr[:], currBytes)
	clear(currBytes)
	slot := psk.NewRatchetSlot(rec.Epoch, currArr)
	clear(currArr[:])
	if rec.HasPrev {
		if prevBytes, perr := hex.DecodeString(rec.PrevHex); perr == nil && len(prevBytes) == psk.PSKSize {
			slot.HasPrev = true
			copy(slot.PrevPSK[:], prevBytes)
			clear(prevBytes)
		}
	}
	c.slots[k] = slot
	return slot
}

func (c *pskCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	for k, slot := range c.slots {
		if slot != nil {
			slot.Clear()
		}
		delete(c.slots, k)
	}
	c.mu.Unlock()
}
