package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

type replicaKeyFile struct {
	ReplicaID     string `json:"replicaId"`
	SignSuiteID   uint16 `json:"signSuiteId"`
	PublicKeyHex  string `json:"publicKeyHex"`
	PrivateKeyHex string `json:"privateKeyHex"`
}

type replicaPubFile struct {
	ReplicaID    string `json:"replicaId"`
	SignSuiteID  uint16 `json:"signSuiteId"`
	PublicKeyHex string `json:"publicKeyHex"`
}

type replicaIdentity struct {
	replicaID   []byte
	signSuiteID uint16
	pubKey      []byte
	privKey     []byte
	cert        *v1alpha1.SignedReplicaCert
}

func (r *replicaIdentity) wipe() {
	if r == nil {
		return
	}
	clear(r.privKey)
	r.privKey = nil
}

func checkPrivateFilePerms(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("ivmesh-control: %s must be a regular non-symlink file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("ivmesh-control: %s has insecure permissions %04o (require 0600)", path, info.Mode().Perm())
	}
	return nil
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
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

func resolveReplicaIDBytes(spec *v1alpha1.ControlServerSpec) []byte {
	if len(spec.ReplicaId) > 0 {
		return bytes.Clone(spec.ReplicaId)
	}
	return fmt.Appendf(nil, "replica-%d", spec.ReplicaIndex)
}

func generateReplicaKeyFiles(dataDir, replicaID string, suiteID uint16) (replicaPubFile, error) {
	if suiteID == 0 {
		suiteID = sign.SuiteMLDSA87Ed448
	}
	s, err := sign.Lookup(suiteID)
	if err != nil {
		return replicaPubFile{}, err
	}
	pub, priv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		return replicaPubFile{}, err
	}
	defer clear(priv)

	keyRec := replicaKeyFile{
		ReplicaID:     replicaID,
		SignSuiteID:   suiteID,
		PublicKeyHex:  hex.EncodeToString(pub),
		PrivateKeyHex: hex.EncodeToString(priv),
	}
	keyJSON, err := json.MarshalIndent(keyRec, "", "  ")
	if err != nil {
		return replicaPubFile{}, err
	}
	defer clear(keyJSON)
	if err := writeFileAtomic0600(filepath.Join(dataDir, "replica.key"), keyJSON); err != nil {
		return replicaPubFile{}, err
	}

	pubRec := replicaPubFile{
		ReplicaID:    replicaID,
		SignSuiteID:  suiteID,
		PublicKeyHex: hex.EncodeToString(pub),
	}
	pubJSON, err := json.MarshalIndent(pubRec, "", "  ")
	if err != nil {
		return replicaPubFile{}, err
	}
	if err := writeFileAtomic0600(filepath.Join(dataDir, "replica.pub.json"), pubJSON); err != nil {
		return replicaPubFile{}, err
	}
	return pubRec, nil
}

func loadOrCreateReplicaIdentity(spec *v1alpha1.ControlServerSpec) (*replicaIdentity, error) {
	suiteID := uint16(spec.SignSuiteId)
	if suiteID == 0 {
		suiteID = sign.SuiteMLDSA87Ed448
	}
	rid := resolveReplicaIDBytes(spec)

	rid, suiteID, pub, priv, err := loadExistingReplicaKey(spec.DataDir, rid, suiteID)
	if err != nil {
		return nil, err
	}
	s, err := sign.Lookup(suiteID)
	if err != nil {
		clear(priv)
		return nil, err
	}
	if len(priv) == 0 {
		pub, priv, err = generateAndPersistReplicaKey(spec.DataDir, rid, suiteID, s)
		if err != nil {
			return nil, err
		}
	}

	repCert, err := loadOrSelfSignReplicaCert(spec, rid, suiteID, pub, priv, s)
	if err != nil {
		clear(priv)
		return nil, err
	}
	return &replicaIdentity{
		replicaID:   rid,
		signSuiteID: suiteID,
		pubKey:      pub,
		privKey:     priv,
		cert:        repCert,
	}, nil
}

func loadExistingReplicaKey(dataDir string, defaultRID []byte, defaultSuite uint16) ([]byte, uint16, []byte, []byte, error) {
	if dataDir == "" {
		return defaultRID, defaultSuite, nil, nil, nil
	}
	loaded, err := loadReplicaKeyFile(filepath.Join(dataDir, "replica.key"))
	if errors.Is(err, os.ErrNotExist) {
		return defaultRID, defaultSuite, nil, nil, nil
	}
	if err != nil {
		return nil, 0, nil, nil, err
	}
	pub, priv, err := decodeReplicaKeyMaterial(loaded)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	return []byte(loaded.ReplicaID), loaded.SignSuiteID, pub, priv, nil
}

func generateAndPersistReplicaKey(dataDir string, rid []byte, suiteID uint16, s sign.Suite) ([]byte, []byte, error) {
	pub, priv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if dataDir == "" {
		return pub, priv, nil
	}
	keyJSON, err := json.MarshalIndent(replicaKeyFile{
		ReplicaID:     string(rid),
		SignSuiteID:   suiteID,
		PublicKeyHex:  hex.EncodeToString(pub),
		PrivateKeyHex: hex.EncodeToString(priv),
	}, "", "  ")
	if err != nil {
		clear(priv)
		return nil, nil, err
	}
	werr := writeFileAtomic0600(filepath.Join(dataDir, "replica.key"), keyJSON)
	clear(keyJSON)
	if werr != nil {
		clear(priv)
		return nil, nil, werr
	}
	return pub, priv, nil
}

func loadReplicaKeyFile(path string) (replicaKeyFile, error) {
	if err := checkPrivateFilePerms(path); err != nil {
		return replicaKeyFile{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return replicaKeyFile{}, err
	}
	defer clear(raw)
	var rec replicaKeyFile
	if err := json.Unmarshal(raw, &rec); err != nil {
		return replicaKeyFile{}, fmt.Errorf("ivmesh-control: decode %s: %w", path, err)
	}
	return rec, nil
}

func decodeReplicaKeyMaterial(rec replicaKeyFile) ([]byte, []byte, error) {
	pub, err := hex.DecodeString(rec.PublicKeyHex)
	if err != nil || len(pub) == 0 {
		return nil, nil, errors.New("ivmesh-control: invalid replica.key publicKeyHex")
	}
	priv, err := hex.DecodeString(rec.PrivateKeyHex)
	if err != nil || len(priv) == 0 {
		return nil, nil, errors.New("ivmesh-control: invalid replica.key privateKeyHex")
	}
	return pub, priv, nil
}

func loadOrSelfSignReplicaCert(
	spec *v1alpha1.ControlServerSpec,
	rid []byte,
	suiteID uint16,
	pub, priv []byte,
	s sign.Suite,
) (*v1alpha1.SignedReplicaCert, error) {
	if spec.DataDir != "" {
		certPath := filepath.Join(spec.DataDir, "replica.cert")
		raw, err := os.ReadFile(certPath)
		if err == nil {
			var sc v1alpha1.SignedReplicaCert
			if uerr := sc.UnmarshalVT(raw); uerr != nil {
				return nil, fmt.Errorf("ivmesh-control: decode %s: %w", certPath, uerr)
			}
			var cb v1alpha1.ReplicaCertBody
			if uerr := cb.UnmarshalVT(sc.BodyBytes); uerr != nil {
				return nil, fmt.Errorf("ivmesh-control: decode replica cert body: %w", uerr)
			}
			if !bytes.Equal(cb.PublicKey, pub) || uint16(cb.SignSuiteId) != suiteID {
				return nil, fmt.Errorf("ivmesh-control: %s public key does not match replica.key", certPath)
			}
			return &sc, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	// Standalone/ephemeral test fallback: synthesize a self-signed ReplicaCert matching replica.key.
	now := time.Now().Unix()
	meshID := spec.IvnpMeshId
	if meshID == "" {
		meshID = "local"
	}
	bodyBytes, err := (&v1alpha1.ReplicaCertBody{
		MeshId:        meshID,
		ReplicaId:     bytes.Clone(rid),
		SignSuiteId:   uint32(suiteID),
		PublicKey:     bytes.Clone(pub),
		CanSignCa:     !spec.IsStandby,
		NotBeforeUnix: now - 300,
		NotAfterUnix:  now + 365*24*3600,
		Serial:        1,
	}).MarshalVT()
	if err != nil {
		return nil, err
	}
	digest := cert.ReplicaCertProtoSignDigest(bodyBytes)
	sig, err := s.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, err
	}
	return &v1alpha1.SignedReplicaCert{
		BodyBytes:       bodyBytes,
		RootSignSuiteId: uint32(suiteID),
		RootSignature:   sig,
	}, nil
}
