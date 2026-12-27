package controlcrypto

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"io"
)

const (
	domCtrlChain     = "ivmesh-ctrl-chain-v1"
	domCtrlConfirm   = "ivmesh-ctrl-confirm-v1"
	domCtrlClientSig = "ivmesh-ctrl-client-sig-v1"
	domCtrlRepSig    = "ivmesh-ctrl-replica-sig-v1"
)

// HandshakeClientSignInput binds all client-side handshake negotiation fields
// signed by the node's identity key during AuthModeNode.
type HandshakeClientSignInput struct {
	ProtocolVersion uint32
	AuthMode        uint32
	MeshID          string
	KEMSuiteID      uint16
	OfferedAEADs    []uint16
	ClientNonce     []byte
	EpkC            []byte
	EpkPQ           []byte
}

// HandshakeReplicaSignInput binds the full handshake transcript signed by the
// replica's signing key during ControlAuthService.Handshake.
type HandshakeReplicaSignInput struct {
	ProtocolVersion      uint32
	AuthMode             uint32
	MeshID               string
	SessionID            [SessionIDSize]byte
	KEMSuiteID           uint16
	SelectedAEAD         uint16
	ClientNonce          []byte
	EpkC                 []byte
	EpkPQ                []byte
	CtC                  []byte
	CtPQ                 []byte
	ReplicaCertBodyBytes []byte
	ExpiresAtUnix        int64
}

// MasterSecretParams holds all transcript inputs for control session master secret derivation.
type MasterSecretParams struct {
	ProtocolVersion uint32
	AuthMode        uint32
	MeshID          string
	SessionID       [SessionIDSize]byte
	KEMSuiteID      uint16
	AEADSuiteID     uint16
	ClientNonce     []byte
	SSClassical     []byte
	SSPQ            []byte
	ExpiresAtUnix   int64
}

// DeriveMasterSecret computes the 64-byte control session PRK bound to full
// negotiation parameters and both split KEM shared secrets.
func DeriveMasterSecret(p MasterSecretParams) []byte {
	h := sha512.New()
	_, _ = h.Write([]byte(domCtrlChain))
	writeU32(h, p.ProtocolVersion)
	writeU32(h, p.AuthMode)
	writeLenBytes(h, []byte(p.MeshID))
	_, _ = h.Write(p.SessionID[:])
	writeU16(h, p.KEMSuiteID)
	writeU16(h, p.AEADSuiteID)
	writeI64(h, p.ExpiresAtUnix)
	writeLenBytes(h, p.ClientNonce)
	writeLenBytes(h, p.SSClassical)
	writeLenBytes(h, p.SSPQ)
	return h.Sum(nil)
}

// ComputeHandshakeConfirm computes the 32-byte HMAC-SHA512 handshake confirmation tag.
func ComputeHandshakeConfirm(
	masterSecret []byte,
	sessionID [SessionIDSize]byte,
	authMode uint32,
	expiresAtUnix int64,
	clientNonce []byte,
) []byte {
	mac := hmac.New(sha512.New, masterSecret)
	_, _ = mac.Write([]byte(domCtrlConfirm))
	_, _ = mac.Write(sessionID[:])
	writeU32(mac, authMode)
	writeI64(mac, expiresAtUnix)
	_, _ = mac.Write(clientNonce)
	return mac.Sum(nil)[:32]
}

// HandshakeClientSignBytes returns the SHA-512 digest signed by the client in AuthModeNode.
func HandshakeClientSignBytes(in HandshakeClientSignInput) []byte {
	h := sha512.New()
	_, _ = h.Write([]byte(domCtrlClientSig))
	writeU32(h, in.ProtocolVersion)
	writeU32(h, in.AuthMode)
	writeLenBytes(h, []byte(in.MeshID))
	writeU16(h, in.KEMSuiteID)
	writeU32(h, uint32(len(in.OfferedAEADs)))
	for _, a := range in.OfferedAEADs {
		writeU16(h, a)
	}
	writeLenBytes(h, in.ClientNonce)
	writeLenBytes(h, in.EpkC)
	writeLenBytes(h, in.EpkPQ)
	return h.Sum(nil)
}

// HandshakeReplicaSignBytes returns the SHA-512 digest signed by the replica
// covering client ephemeral keys, KEM ciphertexts, replica cert body, and expiry.
func HandshakeReplicaSignBytes(in HandshakeReplicaSignInput) []byte {
	h := sha512.New()
	_, _ = h.Write([]byte(domCtrlRepSig))
	writeU32(h, in.ProtocolVersion)
	writeU32(h, in.AuthMode)
	writeLenBytes(h, []byte(in.MeshID))
	_, _ = h.Write(in.SessionID[:])
	writeU16(h, in.KEMSuiteID)
	writeU16(h, in.SelectedAEAD)
	writeI64(h, in.ExpiresAtUnix)
	writeLenBytes(h, in.ClientNonce)
	writeLenBytes(h, in.EpkC)
	writeLenBytes(h, in.EpkPQ)
	writeLenBytes(h, in.CtC)
	writeLenBytes(h, in.CtPQ)
	certDigest := sha512.Sum512(in.ReplicaCertBodyBytes)
	_, _ = h.Write(certDigest[:])
	return h.Sum(nil)
}

func writeU16(w io.Writer, v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	_, _ = w.Write(b[:])
}

func writeU32(w io.Writer, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	_, _ = w.Write(b[:])
}

func writeI64(w io.Writer, v int64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(v))
	_, _ = w.Write(b[:])
}

func writeLenBytes(w io.Writer, b []byte) {
	writeU32(w, uint32(len(b)))
	_, _ = w.Write(b)
}
