// Package handshake implements the 3-flight Cat-5 port-1 peer handshake,
// length-prefixed stream framing, glare resolution, chained HKDF-Extract
// IND-CCA2 combiner, hitless authenticated soft rekeying, and CRL sync messages.
package handshake

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/psk"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

const (
	// ProtocolVersion is the current Cat-5 peer handshake wire version.
	ProtocolVersion uint16 = 1
	// MaxFrameSize is the hard maximum length-prefixed frame size on port 1 (256 KiB).
	MaxFrameSize = 256 * 1024
	// maxFramePadding caps random zero padding on port-1 PeerStreamFrame payloads.
	maxFramePadding = 255
	// StreamTimeout is the default handshake stream deadline (15s).
	StreamTimeout = 15 * time.Second
	// ConfirmSize is the length of ConfirmI and ConfirmR tags (32 bytes).
	ConfirmSize = 32
	// RekeyAuthKeySize is the length of RekeyAuthKey (32 bytes).
	RekeyAuthKeySize = 32
	// ChainKeySize is the length of ChainKey (64 bytes).
	ChainKeySize = 64

	// Frame kind prefixes inside port-1 length-prefixed payloads.
	MsgHandshakeInit   uint8 = 0x01
	MsgHandshakeResp   uint8 = 0x02
	MsgHandshakeCommit uint8 = 0x03
	MsgRekeyInit       uint8 = 0x04
	MsgRekeyResp       uint8 = 0x05
	MsgRekeyCommit     uint8 = 0x06
	MsgCRLSyncReq      uint8 = 0x07
	MsgCRLSyncResp     uint8 = 0x08
)

var (
	// ErrFrameTooLarge indicates a port-1 frame exceeded MaxFrameSize (256 KiB).
	ErrFrameTooLarge = errors.New("handshake: frame exceeds 256 KiB limit")
	// ErrUnexpectedMessage indicates an out-of-order or wrong message kind.
	ErrUnexpectedMessage = errors.New("handshake: unexpected message kind")
	// ErrProtocolVersion indicates an unsupported protocol version.
	ErrProtocolVersion = errors.New("handshake: unsupported protocol version")
	// ErrMeshMismatch indicates peer MeshID does not match local MeshID.
	ErrMeshMismatch = errors.New("handshake: mesh ID mismatch")
	// ErrKEMMismatch indicates peer offered a KEM suite not matching MeshProfile.
	ErrKEMMismatch = errors.New("handshake: KEM suite mismatch")
	// ErrDestHashMismatch indicates SignedNodeCert.IVNPDestHash != IVNP remote dest hash.
	ErrDestHashMismatch = errors.New("handshake: IVNP destination hash mismatch")
	// ErrInvalidConfirmation indicates ConfirmI or ConfirmR verification failed.
	ErrInvalidConfirmation = errors.New("handshake: confirmation MAC mismatch")
	// ErrInvalidSignature indicates peer identity signature verification failed.
	ErrInvalidSignature = errors.New("handshake: invalid peer signature")
	// ErrInvalidRekeyMAC indicates RekeyInit authentication MAC verification failed.
	ErrInvalidRekeyMAC = errors.New("handshake: invalid rekey MAC")
	// ErrReflection indicates SenderNodeID == LocalNodeID on RekeyInit.
	ErrReflection = errors.New("handshake: rekey reflection detected")
	// ErrStaleRekeyEpoch indicates duplicate, stale, or unexpected RekeyEpoch.
	ErrStaleRekeyEpoch = errors.New("handshake: stale or duplicate rekey epoch")
	// ErrSessionIDMismatch indicates previous session IDs did not match active session.
	ErrSessionIDMismatch = errors.New("handshake: session ID mismatch")
	// ErrInvalidSessionID indicates a zero or out-of-range 30-bit session index.
	ErrInvalidSessionID = errors.New("handshake: invalid session index")
	// ErrPeerCertExpired indicates the peer certificate expired before rekey completion.
	ErrPeerCertExpired = errors.New("handshake: peer cert expired")
	// ErrRekeyCommitDropped indicates RekeyCommit was not received after RekeyResp was sent.
	ErrRekeyCommitDropped = errors.New("handshake: rekey commit not received")
	// ErrMalformedWireFrame indicates a port-1 vtprotobuf frame failed validation.
	ErrMalformedWireFrame = errors.New("handshake: malformed wire frame")
)

// ShouldKeepDial resolves simultaneous-dial glare by keeping the stream initiated
// by the lexicographically greater NodeID.
func ShouldKeepDial(initiatorID, responderID [cert.NodeIDSize]byte) bool {
	return bytes.Compare(initiatorID[:], responderID[:]) > 0
}

// Configuration and Session result.

// Config supplies local identity, pinned trust bundle, crypto policy, and optional PSK lookup.
type Config struct {
	MeshID                  string
	KEMSuiteID              uint16
	OfferedAEADs            []uint16
	PreferredAEADs          []uint16
	AllowClassicalDowngrade bool

	LocalCert      *cert.NodeCert
	LocalPrivKey   []byte
	TrustBundle    *cert.ReplicaTrustBundle
	CRL            *cert.CRL
	Now            func() time.Time
	Rand           io.Reader
	RemoteDestHash *[cert.DestHashSize]byte // if non-nil, enforces SignedNodeCert.IVNPDestHash == remote IVNP dest hash

	// PSKLookup returns the RatchetSlot for pairID, or nil if no PSK is persisted.
	PSKLookup func(pairID []byte) *psk.RatchetSlot

	// OnProvisionalRekey, when non-nil, is invoked by RespondRekey immediately
	// before sending MsgRekeyResp so the caller can install (NewSessionID_R, NewRxKey)
	// provisionally and promote on either MsgRekeyCommit or the first authenticated
	// Cat-5 packet carrying NewSessionID_R.
	OnProvisionalRekey func(provisional *SessionState)
}

func (c *Config) nowUnix() int64 {
	if c.Now != nil {
		return c.Now().Unix()
	}
	return time.Now().Unix()
}

func (c *Config) nowTime() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Config) randReader() io.Reader {
	if c.Rand != nil {
		return c.Rand
	}
	return rand.Reader
}

// SessionState holds the established Cat-5 session cipher and rekey material.
type SessionState struct {
	Cipher          *envelope.SessionCipher
	PeerCert        *cert.NodeCert
	LocalCert       *cert.NodeCert
	SelectedAEAD    uint16
	KEMSuiteID      uint16
	PSKApplied      bool
	RekeyEpoch      uint64
	RekeyAuthKey    [RekeyAuthKeySize]byte
	NextChainKey    [ChainKeySize]byte
	RemoteCRLEpoch  uint64
	RemoteCRLDigest [32]byte

	provisionalOnce sync.Once
	commitPSK       func()
	abortPSK        func()
}

// ConfirmProvisional commits any tentative +1 PSK ratchet step associated with
// a provisional rekey session (idempotent).
func (s *SessionState) ConfirmProvisional() {
	if s == nil {
		return
	}
	s.provisionalOnce.Do(func() {
		if s.commitPSK != nil {
			s.commitPSK()
		}
	})
}

// AbortProvisional aborts any unconfirmed tentative +1 PSK ratchet step associated
// with a provisional rekey session (idempotent).
func (s *SessionState) AbortProvisional() {
	if s == nil {
		return
	}
	s.provisionalOnce.Do(func() {
		if s.abortPSK != nil {
			s.abortPSK()
		}
	})
}

// Clear wipes sensitive rekeying keys and closes the underlying SessionCipher.
func (s *SessionState) Clear() {
	if s == nil {
		return
	}
	s.AbortProvisional()
	if s.Cipher != nil {
		s.Cipher.Close()
	}
	clear(s.RekeyAuthKey[:])
	clear(s.NextChainKey[:])
}

func validSessionID(id uint32) bool {
	return id != 0 && id <= envelope.MaxReceiverIndex
}

func applyStreamDeadline(stream io.ReadWriter) func() {
	conn, ok := stream.(net.Conn)
	if !ok {
		return func() {}
	}
	_ = conn.SetDeadline(time.Now().Add(StreamTimeout))
	return func() {
		_ = conn.SetDeadline(time.Time{})
	}
}

func localCRLInfo(c *cert.CRL) (uint64, [32]byte) {
	if c == nil {
		return 0, [32]byte{}
	}
	return c.CRLEpoch, c.SummaryDigest()
}

func snapshotLocalPSK(cfg Config, peerNodeID [cert.NodeIDSize]byte) (psk.Meta, []byte, error) {
	if cfg.PSKLookup == nil {
		return psk.NoneMeta(), nil, nil
	}
	pairID := psk.PairID(cfg.MeshID, cfg.LocalCert.NodeID, peerNodeID)
	slot := cfg.PSKLookup(pairID)
	if slot == nil {
		return psk.NoneMeta(), nil, nil
	}
	m, keyCopy, err := slot.SnapshotMetaAndKey(pairID)
	if err != nil {
		return psk.Meta{}, nil, err
	}
	pskBytes := make([]byte, psk.PSKSize)
	copy(pskBytes, keyCopy[:])
	clear(keyCopy[:])
	return m, pskBytes, nil
}

type responderPSKResult struct {
	slot       *psk.RatchetSlot
	pskBytes   []byte
	tentToken  uint64
	pskApplied uint8
}

func (r *responderPSKResult) abort() {
	if r.tentToken != 0 && r.slot != nil {
		r.slot.AbortTentativeToken(r.tentToken)
	}
}

func resolveResponderPSK(cfg Config, peerNodeID [cert.NodeIDSize]byte, rawMeta [25]byte) (responderPSKResult, error) {
	peerMeta, err := psk.UnmarshalMeta(rawMeta[:])
	if err != nil {
		return responderPSKResult{}, err
	}
	if cfg.PSKLookup == nil {
		if peerMeta.Mode == psk.ModeRequired {
			return responderPSKResult{}, psk.ErrPSKRequired
		}
		return responderPSKResult{pskApplied: psk.ModeNone}, nil
	}
	pairID := psk.PairID(cfg.MeshID, cfg.LocalCert.NodeID, peerNodeID)
	slot := cfg.PSKLookup(pairID)
	if slot == nil {
		if peerMeta.Mode == psk.ModeRequired {
			return responderPSKResult{}, psk.ErrPSKRequired
		}
		return responderPSKResult{pskApplied: psk.ModeNone}, nil
	}
	matched, tok, err := slot.ResolveForPeerToken(pairID, peerMeta)
	if err != nil {
		return responderPSKResult{}, err
	}
	pskBytes := make([]byte, psk.PSKSize)
	copy(pskBytes, matched[:])
	clear(matched[:])
	return responderPSKResult{
		slot:       slot,
		pskBytes:   pskBytes,
		tentToken:  tok,
		pskApplied: psk.ModeRequired,
	}, nil
}

func verifyPeerCertAndDest(cfg Config, peerCert *cert.NodeCert) error {
	if err := cert.VerifyNodeCert(peerCert, cfg.TrustBundle, cfg.CRL, cfg.nowUnix()); err != nil {
		return err
	}
	if peerCert.NodeID == cfg.LocalCert.NodeID {
		return ErrReflection
	}
	if cfg.RemoteDestHash != nil && peerCert.IVNPDestHash != *cfg.RemoteDestHash {
		return ErrDestHashMismatch
	}
	return nil
}

func rekeyRoleFor(localID, peerID [cert.NodeIDSize]byte) envelope.RekeyRole {
	if ShouldKeepDial(localID, peerID) {
		return envelope.RekeyRolePrimary
	}
	return envelope.RekeyRoleSecondary
}

type directionalCipherSpec struct {
	suiteID     uint16
	localID     uint32
	remoteID    uint32
	dm          *derivedMaterial
	isInitiator bool
	role        envelope.RekeyRole
	createdAt   time.Time
}

func newDirectionalCipher(spec directionalCipherSpec) (*envelope.SessionCipher, error) {
	keys := envelope.SessionKeys{
		SuiteID:       spec.suiteID,
		LocalRxIndex:  spec.localID,
		RemoteRxIndex: spec.remoteID,
		RekeyRole:     spec.role,
		CreatedAt:     spec.createdAt,
	}
	if spec.isInitiator {
		keys.TxKey = spec.dm.txKeyI2R
		keys.TxIV = spec.dm.txIVI2R
		keys.RxKey = spec.dm.txKeyR2I
		keys.RxIV = spec.dm.txIVR2I
	} else {
		keys.TxKey = spec.dm.txKeyR2I
		keys.TxIV = spec.dm.txIVR2I
		keys.RxKey = spec.dm.txKeyI2R
		keys.RxIV = spec.dm.txIVI2R
	}
	return envelope.NewSessionCipher(keys)
}

type decapDeriveInput struct {
	kemSuite  kem.Suite
	aeadSuite aead.Suite
	kp        *kem.KeyPair
	ctC       []byte
	ctPQ      []byte
	chainPrev [ChainKeySize]byte
	pskBytes  []byte
	th        [64]byte
}

func decapsulateAndDerive(in decapDeriveInput) (*derivedMaterial, error) {
	ssC, ssPQ, err := in.kemSuite.DecapsulateSplit(in.kp.PrivClassical, in.kp.PrivPQ, in.ctC, in.ctPQ)
	if err != nil {
		return nil, err
	}
	defer clear(ssC)
	defer clear(ssPQ)
	return deriveSessionKeys(deriveKeysInput{
		aeadSuite:      in.aeadSuite,
		isHybrid:       in.kemSuite.IsHybrid(),
		chainPrev:      in.chainPrev,
		ssC:            ssC,
		ssPQ:           ssPQ,
		pskBytes:       in.pskBytes,
		transcriptHash: in.th,
	})
}

// Full 3-flight handshake.

// Initiate runs the Initiator side of the 3-flight peer handshake on stream.
func Initiate(stream io.ReadWriter, cfg Config, localSessionID uint32) (*SessionState, error) {
	return initiateHandshake(stream, cfg, nil, localSessionID)
}

// InitiateWithPSK runs the Initiator handshake when the peer's NodeID is known
// up front so PSKMeta(mode=0x01) is sent in flight 1.
func InitiateWithPSK(stream io.ReadWriter, cfg Config, peerNodeID [cert.NodeIDSize]byte, localSessionID uint32) (*SessionState, error) {
	return initiateHandshake(stream, cfg, &peerNodeID, localSessionID)
}

func verifyInitiatorRespPSK(cfg Config, knownPeerID *[cert.NodeIDSize]byte, pskMeta psk.Meta, resp *HandshakeResp) error {
	if knownPeerID != nil {
		if resp.PSKApplied != pskMeta.Mode {
			return psk.ErrPSKMismatch
		}
		return nil
	}
	var localSlot *psk.RatchetSlot
	if cfg.PSKLookup != nil {
		pairID := psk.PairID(cfg.MeshID, cfg.LocalCert.NodeID, resp.NodeCertR.NodeID)
		localSlot = cfg.PSKLookup(pairID)
	}
	if localSlot != nil && resp.PSKApplied != psk.ModeRequired {
		return psk.ErrPSKRequired
	}
	if localSlot == nil && resp.PSKApplied != psk.ModeNone {
		return psk.ErrPSKRequired
	}
	if resp.PSKApplied != psk.ModeNone && resp.PSKApplied != psk.ModeRequired {
		return psk.ErrInvalidMode
	}
	return nil
}

type initiatorHandshakeContext struct {
	cfg            Config
	knownPeerID    *[cert.NodeIDSize]byte
	localSessionID uint32
	kemSuite       kem.Suite
	sigSuite       sign.Suite
	offered        []uint16
	kp             *kem.KeyPair
	pskMeta        psk.Meta
	metaBytes      [25]byte
	localPSKBytes  []byte
}

func validateInitiatorResp(hc *initiatorHandshakeContext, resp *HandshakeResp) (aead.Suite, error) {
	if !validSessionID(resp.SessionIDR) {
		return nil, ErrInvalidSessionID
	}
	aeadSuite, err := aead.Negotiate(hc.offered, []uint16{resp.SelectedAEAD})
	if err != nil {
		return nil, err
	}
	if err := cert.VerifyNodeCert(resp.NodeCertR, hc.cfg.TrustBundle, hc.cfg.CRL, hc.cfg.nowUnix()); err != nil {
		return nil, err
	}
	if resp.NodeCertR.NodeID == hc.cfg.LocalCert.NodeID {
		return nil, ErrReflection
	}
	if hc.knownPeerID != nil && resp.NodeCertR.NodeID != *hc.knownPeerID {
		return nil, ErrMeshMismatch
	}
	if hc.cfg.RemoteDestHash != nil && resp.NodeCertR.IVNPDestHash != *hc.cfg.RemoteDestHash {
		return nil, ErrDestHashMismatch
	}
	if err := verifyInitiatorRespPSK(hc.cfg, hc.knownPeerID, hc.pskMeta, resp); err != nil {
		return nil, err
	}
	return aeadSuite, nil
}

func buildHandshakeSessionState(
	hc *initiatorHandshakeContext,
	resp *HandshakeResp,
	aeadID uint16,
	sc *envelope.SessionCipher,
	dm *derivedMaterial,
) *SessionState {
	return &SessionState{
		Cipher:          sc,
		PeerCert:        resp.NodeCertR,
		LocalCert:       hc.cfg.LocalCert,
		SelectedAEAD:    aeadID,
		KEMSuiteID:      hc.kemSuite.ID(),
		PSKApplied:      resp.PSKApplied == psk.ModeRequired,
		RekeyEpoch:      0,
		RekeyAuthKey:    dm.rekeyAuthKey,
		NextChainKey:    dm.nextChainKey,
		RemoteCRLEpoch:  resp.CRLEpoch,
		RemoteCRLDigest: resp.CRLDigest,
	}
}

func completeInitiatorHandshake(stream io.ReadWriter, hc *initiatorHandshakeContext, resp *HandshakeResp) (*SessionState, error) {
	aeadSuite, err := validateInitiatorResp(hc, resp)
	if err != nil {
		return nil, err
	}
	th := computeTranscriptHash(transcriptInput{
		protoVer: ProtocolVersion, kemSuite: hc.kemSuite.ID(), selectedAEAD: aeadSuite.ID(),
		pskApplied: resp.PSKApplied, meshID: hc.cfg.MeshID,
		certI: hc.cfg.LocalCert.CanonicalBytes(), certR: resp.NodeCertR.CanonicalBytes(),
		ePKC: hc.kp.PubClassical, ePKPQ: hc.kp.PubPQ, ctC: resp.CTClassical, ctPQ: resp.CTPQ,
		sessIDI: hc.localSessionID, sessIDR: resp.SessionIDR, pskMeta: hc.metaBytes,
	})
	peerSigSuite, err := sign.Lookup(resp.NodeCertR.IdentitySuiteID)
	if err != nil {
		return nil, err
	}
	if !peerSigSuite.Verify(resp.NodeCertR.IdentityPubKey, sigInput("ivmesh-cat5-sig-resp-v1", th), resp.Signature) {
		return nil, ErrInvalidSignature
	}
	dm, err := decapsulateAndDerive(decapDeriveInput{
		kemSuite: hc.kemSuite, aeadSuite: aeadSuite, kp: hc.kp,
		ctC: resp.CTClassical, ctPQ: resp.CTPQ,
		chainPrev: chainKey0(hc.cfg.MeshID), pskBytes: hc.localPSKBytes, th: th,
	})
	if err != nil {
		return nil, err
	}
	defer dm.Clear()

	if subtle.ConstantTimeCompare(dm.confirmR[:], resp.ConfirmR[:]) != 1 {
		return nil, ErrInvalidConfirmation
	}
	commitSig, err := hc.sigSuite.Sign(hc.cfg.randReader(), hc.cfg.LocalPrivKey, sigInput("ivmesh-cat5-sig-init-v1", th))
	if err != nil {
		return nil, err
	}
	sc, err := newDirectionalCipher(directionalCipherSpec{
		suiteID: aeadSuite.ID(), localID: hc.localSessionID, remoteID: resp.SessionIDR,
		dm: dm, isInitiator: true,
		role: rekeyRoleFor(hc.cfg.LocalCert.NodeID, resp.NodeCertR.NodeID), createdAt: hc.cfg.nowTime(),
	})
	if err != nil {
		return nil, err
	}
	if err := marshalMsg(stream, MsgHandshakeCommit, &HandshakeCommit{Signature: commitSig, ConfirmI: dm.confirmI}); err != nil {
		sc.Close()
		return nil, err
	}
	return buildHandshakeSessionState(hc, resp, aeadSuite.ID(), sc, dm), nil
}

func initiateHandshake(stream io.ReadWriter, cfg Config, knownPeerID *[cert.NodeIDSize]byte, localSessionID uint32) (*SessionState, error) {
	if !validSessionID(localSessionID) {
		return nil, ErrInvalidSessionID
	}
	kemSuite, err := kem.Lookup(cfg.KEMSuiteID, cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, err
	}
	sigSuite, err := sign.Lookup(cfg.LocalCert.IdentitySuiteID)
	if err != nil {
		return nil, err
	}
	offered := cfg.OfferedAEADs
	if len(offered) == 0 {
		offered = aead.SupportedIDs()
	}
	defer applyStreamDeadline(stream)()

	kp, err := kemSuite.GenerateKeySplit(cfg.randReader())
	if err != nil {
		return nil, err
	}
	defer kp.Clear()

	pskMeta := psk.NoneMeta()
	var localPSKBytes []byte
	if knownPeerID != nil {
		pskMeta, localPSKBytes, err = snapshotLocalPSK(cfg, *knownPeerID)
		if err != nil {
			return nil, err
		}
		defer clear(localPSKBytes)
	}
	metaBytes, err := pskMeta.Marshal()
	if err != nil {
		return nil, err
	}
	crlEpoch, crlDigest := localCRLInfo(cfg.CRL)
	initMsg := HandshakeInit{
		ProtocolVersion: ProtocolVersion,
		MeshID:          cfg.MeshID,
		KEMSuiteID:      kemSuite.ID(),
		OfferedAEADs:    offered,
		EphemPubC:       kp.PubClassical,
		EphemPubPQ:      kp.PubPQ,
		SessionIDI:      localSessionID,
		NodeCertI:       cfg.LocalCert,
		CRLEpoch:        crlEpoch,
		CRLDigest:       crlDigest,
		PSKMeta:         metaBytes,
	}
	if err := marshalMsg(stream, MsgHandshakeInit, &initMsg); err != nil {
		return nil, err
	}
	var resp HandshakeResp
	if err := unmarshalMsg(stream, MsgHandshakeResp, &resp); err != nil {
		return nil, err
	}
	return completeInitiatorHandshake(stream, &initiatorHandshakeContext{
		cfg:            cfg,
		knownPeerID:    knownPeerID,
		localSessionID: localSessionID,
		kemSuite:       kemSuite,
		sigSuite:       sigSuite,
		offered:        offered,
		kp:             kp,
		pskMeta:        pskMeta,
		metaBytes:      metaBytes,
		localPSKBytes:  localPSKBytes,
	}, &resp)
}

func validateHandshakeInit(cfg Config, initMsg *HandshakeInit) (kem.Suite, aead.Suite, error) {
	if initMsg.ProtocolVersion != ProtocolVersion {
		return nil, nil, ErrProtocolVersion
	}
	if initMsg.MeshID != cfg.MeshID {
		return nil, nil, ErrMeshMismatch
	}
	if initMsg.KEMSuiteID != cfg.KEMSuiteID {
		return nil, nil, ErrKEMMismatch
	}
	if !validSessionID(initMsg.SessionIDI) {
		return nil, nil, ErrInvalidSessionID
	}
	kemSuite, err := kem.Lookup(initMsg.KEMSuiteID, cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, nil, err
	}
	aeadSuite, err := aead.Negotiate(initMsg.OfferedAEADs, cfg.PreferredAEADs)
	if err != nil {
		return nil, nil, err
	}
	if err := verifyPeerCertAndDest(cfg, initMsg.NodeCertI); err != nil {
		return nil, nil, err
	}
	return kemSuite, aeadSuite, nil
}

func verifyResponderCommit(stream io.ReadWriter, peerCert *cert.NodeCert, th [64]byte, wantConfirmI [ConfirmSize]byte) error {
	var commit HandshakeCommit
	if err := unmarshalMsg(stream, MsgHandshakeCommit, &commit); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(wantConfirmI[:], commit.ConfirmI[:]) != 1 {
		return ErrInvalidConfirmation
	}
	peerSigSuite, err := sign.Lookup(peerCert.IdentitySuiteID)
	if err != nil {
		return err
	}
	if !peerSigSuite.Verify(peerCert.IdentityPubKey, sigInput("ivmesh-cat5-sig-init-v1", th), commit.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

type responderHandshakeParams struct {
	cfg            Config
	initMsg        *HandshakeInit
	kemSuite       kem.Suite
	aeadSuite      aead.Suite
	pskRes         responderPSKResult
	localSessionID uint32
}

func buildResponderFlight(p responderHandshakeParams) (HandshakeResp, *derivedMaterial, [64]byte, error) {
	var zeroTH [64]byte
	encap, err := p.kemSuite.EncapsulateSplit(p.cfg.randReader(), p.initMsg.EphemPubC, p.initMsg.EphemPubPQ)
	if err != nil {
		return HandshakeResp{}, nil, zeroTH, err
	}
	defer encap.Clear()

	th := computeTranscriptHash(transcriptInput{
		protoVer:     ProtocolVersion,
		kemSuite:     p.kemSuite.ID(),
		selectedAEAD: p.aeadSuite.ID(),
		pskApplied:   p.pskRes.pskApplied,
		meshID:       p.cfg.MeshID,
		certI:        p.initMsg.NodeCertI.CanonicalBytes(),
		certR:        p.cfg.LocalCert.CanonicalBytes(),
		ePKC:         p.initMsg.EphemPubC,
		ePKPQ:        p.initMsg.EphemPubPQ,
		ctC:          encap.CTClassical,
		ctPQ:         encap.CTPQ,
		sessIDI:      p.initMsg.SessionIDI,
		sessIDR:      p.localSessionID,
		pskMeta:      p.initMsg.PSKMeta,
	})
	sigSuite, err := sign.Lookup(p.cfg.LocalCert.IdentitySuiteID)
	if err != nil {
		return HandshakeResp{}, nil, zeroTH, err
	}
	respSig, err := sigSuite.Sign(p.cfg.randReader(), p.cfg.LocalPrivKey, sigInput("ivmesh-cat5-sig-resp-v1", th))
	if err != nil {
		return HandshakeResp{}, nil, zeroTH, err
	}
	dm, err := deriveSessionKeys(deriveKeysInput{
		aeadSuite:      p.aeadSuite,
		isHybrid:       p.kemSuite.IsHybrid(),
		chainPrev:      chainKey0(p.cfg.MeshID),
		ssC:            encap.SSClassical,
		ssPQ:           encap.SSPQ,
		pskBytes:       p.pskRes.pskBytes,
		transcriptHash: th,
	})
	if err != nil {
		return HandshakeResp{}, nil, zeroTH, err
	}
	crlEpoch, crlDigest := localCRLInfo(p.cfg.CRL)
	resp := HandshakeResp{
		SelectedAEAD: p.aeadSuite.ID(),
		PSKApplied:   p.pskRes.pskApplied,
		CTClassical:  encap.CTClassical,
		CTPQ:         encap.CTPQ,
		SessionIDR:   p.localSessionID,
		NodeCertR:    p.cfg.LocalCert,
		CRLEpoch:     crlEpoch,
		CRLDigest:    crlDigest,
		Signature:    respSig,
		ConfirmR:     dm.confirmR,
	}
	return resp, dm, th, nil
}

// Respond runs the Responder side of the 3-flight peer handshake on stream.
func Respond(stream io.ReadWriter, cfg Config, localSessionID uint32) (*SessionState, error) {
	if !validSessionID(localSessionID) {
		return nil, ErrInvalidSessionID
	}
	defer applyStreamDeadline(stream)()

	var initMsg HandshakeInit
	if err := unmarshalMsg(stream, MsgHandshakeInit, &initMsg); err != nil {
		return nil, err
	}
	kemSuite, aeadSuite, err := validateHandshakeInit(cfg, &initMsg)
	if err != nil {
		return nil, err
	}

	pskRes, err := resolveResponderPSK(cfg, initMsg.NodeCertI.NodeID, initMsg.PSKMeta)
	if err != nil {
		return nil, err
	}
	defer clear(pskRes.pskBytes)
	committedPSK := false
	defer func() {
		if !committedPSK {
			pskRes.abort()
		}
	}()

	resp, dm, th, err := buildResponderFlight(responderHandshakeParams{
		cfg:            cfg,
		initMsg:        &initMsg,
		kemSuite:       kemSuite,
		aeadSuite:      aeadSuite,
		pskRes:         pskRes,
		localSessionID: localSessionID,
	})
	if err != nil {
		return nil, err
	}
	defer dm.Clear()

	if err := marshalMsg(stream, MsgHandshakeResp, &resp); err != nil {
		return nil, err
	}
	if err := verifyResponderCommit(stream, initMsg.NodeCertI, th, dm.confirmI); err != nil {
		return nil, err
	}

	// Commit tentative +1 PSK ratchet step strictly on authenticated HandshakeCommit.
	if pskRes.tentToken != 0 && pskRes.slot != nil {
		pskRes.slot.CommitTentativeToken(pskRes.tentToken)
		committedPSK = true
	}
	sc, err := newDirectionalCipher(directionalCipherSpec{
		suiteID:     aeadSuite.ID(),
		localID:     localSessionID,
		remoteID:    initMsg.SessionIDI,
		dm:          dm,
		isInitiator: false,
		role:        rekeyRoleFor(cfg.LocalCert.NodeID, initMsg.NodeCertI.NodeID),
		createdAt:   cfg.nowTime(),
	})
	if err != nil {
		return nil, err
	}
	return &SessionState{
		Cipher:          sc,
		PeerCert:        initMsg.NodeCertI,
		LocalCert:       cfg.LocalCert,
		SelectedAEAD:    aeadSuite.ID(),
		KEMSuiteID:      kemSuite.ID(),
		PSKApplied:      pskRes.pskApplied == psk.ModeRequired,
		RekeyEpoch:      0,
		RekeyAuthKey:    dm.rekeyAuthKey,
		NextChainKey:    dm.nextChainKey,
		RemoteCRLEpoch:  initMsg.CRLEpoch,
		RemoteCRLDigest: initMsg.CRLDigest,
	}, nil
}
