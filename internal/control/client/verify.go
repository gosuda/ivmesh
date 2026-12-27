package client

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

var (
	// ErrReplicaAuthFailed indicates missing or invalid replica cert or handshake signature.
	ErrReplicaAuthFailed = errors.New("client: replica handshake authentication failed")
	// ErrConfirmMismatch indicates the server confirmation MAC failed constant-time check.
	ErrConfirmMismatch = errors.New("client: handshake confirmation tag mismatch")
)

type replicaHandshakeVerifyParams struct {
	meshID          string
	protocolVersion uint32
	authMode        uint32
	kemSuiteID      uint16
	selectedAEAD    uint16
	sessionID       [controlcrypto.SessionIDSize]byte
	clientNonce     []byte
	epkC            []byte
	epkPQ           []byte
	ctC             []byte
	ctPQ            []byte
	expiresAtUnix   int64
	nowUnix         int64
}

// verifyReplicaHandshakeCert validates the replica's certificate and handshake
// signature against the verified ReplicaTrustBundle (accepting both active
// voting and standby transport replicas while never granting standbys CA rights).
func verifyReplicaHandshakeCert(
	tb *cert.ReplicaTrustBundle,
	rcMsg *v1alpha1.SignedReplicaCert,
	sig []byte,
	p replicaHandshakeVerifyParams,
) error {
	pinned, err := lookupPinnedReplicaCert(tb, rcMsg, sig, p.meshID, p.nowUnix)
	if err != nil {
		return err
	}
	rs, err := sign.Lookup(pinned.SuiteID)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReplicaAuthFailed, err)
	}
	signBytes := controlcrypto.HandshakeReplicaSignBytes(controlcrypto.HandshakeReplicaSignInput{
		ProtocolVersion:      p.protocolVersion,
		AuthMode:             p.authMode,
		MeshID:               p.meshID,
		SessionID:            p.sessionID,
		KEMSuiteID:           p.kemSuiteID,
		SelectedAEAD:         p.selectedAEAD,
		ClientNonce:          p.clientNonce,
		EpkC:                 p.epkC,
		EpkPQ:                p.epkPQ,
		CtC:                  p.ctC,
		CtPQ:                 p.ctPQ,
		ReplicaCertBodyBytes: rcMsg.BodyBytes,
		ExpiresAtUnix:        p.expiresAtUnix,
	})
	if !rs.Verify(pinned.PubKey, signBytes, sig) {
		return ErrReplicaAuthFailed
	}
	return nil
}

func lookupPinnedReplicaCert(
	tb *cert.ReplicaTrustBundle,
	rcMsg *v1alpha1.SignedReplicaCert,
	sig []byte,
	meshID string,
	nowUnix int64,
) (*cert.ReplicaCert, error) {
	if tb == nil || rcMsg == nil || len(rcMsg.BodyBytes) == 0 || len(sig) == 0 {
		return nil, ErrReplicaAuthFailed
	}
	var rcBody v1alpha1.ReplicaCertBody
	if err := rcBody.UnmarshalVT(rcMsg.BodyBytes); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReplicaAuthFailed, err)
	}
	if rcBody.MeshId != meshID || len(rcBody.ReplicaId) == 0 {
		return nil, ErrReplicaAuthFailed
	}
	pinned, ok := cert.FindReplicaCert(tb, string(rcBody.ReplicaId))
	if !ok {
		return nil, fmt.Errorf("%w: unknown replica %q", ErrReplicaAuthFailed, string(rcBody.ReplicaId))
	}
	if rcBody.CanSignCa != pinned.CanSignCA ||
		rcBody.Serial != pinned.Serial ||
		uint16(rcBody.SignSuiteId) != pinned.SuiteID ||
		!bytes.Equal(rcBody.PublicKey, pinned.PubKey) {
		return nil, ErrReplicaAuthFailed
	}
	if nowUnix < pinned.NotBefore || nowUnix > pinned.NotAfter {
		return nil, fmt.Errorf("%w: %w", ErrReplicaAuthFailed, cert.ErrExpired)
	}
	return pinned, nil
}

// BuildFetchCertPoP constructs a fresh session-bound SignedNodeEndpoints proof
// of possession (Seq == 0, IvnpRouterInfoWire == sessionID[:], short TTL) for
// ProcedureControlFetchCert under AuthModeEnroll or AuthModeNode.
func BuildFetchCertPoP(
	meshID string,
	nodeID []byte,
	sessionID [controlcrypto.SessionIDSize]byte,
	signSuiteID uint16,
	privKey []byte,
	nowUnix int64,
) (*v1alpha1.SignedNodeEndpoints, error) {
	if len(nodeID) != cert.NodeIDSize || len(privKey) == 0 {
		return nil, errors.New("client: valid 16-byte nodeID and identity private key required for FetchCert PoP")
	}
	s, err := sign.Lookup(signSuiteID)
	if err != nil {
		return nil, err
	}
	bodyBytes, err := (&v1alpha1.NodeEndpointsBody{
		MeshId:             meshID,
		NodeId:             bytes.Clone(nodeID),
		Seq:                0,
		ExpiresAtUnix:      nowUnix + 60,
		IvnpRouterInfoWire: bytes.Clone(sessionID[:]),
	}).MarshalVT()
	if err != nil {
		return nil, err
	}
	digest := cert.NodeEndpointsProtoSignDigest(bodyBytes)
	sig, err := s.Sign(rand.Reader, privKey, digest[:])
	if err != nil {
		return nil, err
	}
	return &v1alpha1.SignedNodeEndpoints{
		BodyBytes:   bodyBytes,
		SignSuiteId: uint32(signSuiteID),
		Signature:   sig,
	}, nil
}
