package handshake

import (
	"crypto/subtle"
	"fmt"
	"io"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/psk"
)

// Hitless authenticated soft rekeying.

func validateRekeyPreconditions(cfg Config, prev *SessionState, newLocalSessionID uint32) (int64, error) {
	if !validSessionID(newLocalSessionID) {
		return 0, ErrInvalidSessionID
	}
	nowUnix := cfg.nowUnix()
	if nowUnix >= prev.PeerCert.NotAfter {
		return 0, ErrPeerCertExpired
	}
	if cfg.CRL != nil {
		if cfg.CRL.MeshID != cfg.MeshID {
			return 0, cert.ErrMeshMismatch
		}
		if cfg.CRL.IsRevoked(prev.PeerCert.Serial, prev.PeerCert.NodeID) {
			return 0, cert.ErrRevoked
		}
	}
	return nowUnix, nil
}

func mergeRemoteCRL(prev *SessionState, epoch uint64, digest [32]byte) (uint64, [32]byte) {
	remoteEpoch := prev.RemoteCRLEpoch
	remoteDigest := prev.RemoteCRLDigest
	if epoch > remoteEpoch || (epoch == remoteEpoch && digest != ([32]byte{})) {
		return epoch, digest
	}
	return remoteEpoch, remoteDigest
}

func canonicalCertOrNil(nc *cert.NodeCert) []byte {
	if nc == nil {
		return nil
	}
	return nc.CanonicalBytes()
}

type initiatorRekeyContext struct {
	cfg               Config
	prev              *SessionState
	kemSuite          kem.Suite
	aeadSuite         aead.Suite
	kp                *kem.KeyPair
	newLocalSessionID uint32
	updatedLocalCert  *cert.NodeCert
	updCertIBytes     []byte
	pskMeta           psk.Meta
	metaBytes         [25]byte
	pskBytes          []byte
	nextEpoch         uint64
	nowUnix           int64
}

func sendRekeyInit(stream io.ReadWriter, rc *initiatorRekeyContext) error {
	macInput := computeRekeyInitMACInput(rekeyMACInput{
		senderID:     rc.cfg.LocalCert.NodeID,
		receiverID:   rc.prev.PeerCert.NodeID,
		prevLocalRx:  rc.prev.Cipher.LocalRxIndex(),
		prevRemoteRx: rc.prev.Cipher.RemoteRxIndex(),
		rekeyEpoch:   rc.nextEpoch,
		newSessIDI:   rc.newLocalSessionID,
		ePKC:         rc.kp.PubClassical,
		ePKPQ:        rc.kp.PubPQ,
		pskMeta:      rc.metaBytes,
		updatedCertI: rc.updCertIBytes,
	})
	mac := computeRekeyMAC(rc.prev.RekeyAuthKey, macInput)
	crlEpoch, crlDigest := localCRLInfo(rc.cfg.CRL)
	req := RekeyInit{
		SenderNodeID:          rc.cfg.LocalCert.NodeID,
		ReceiverNodeID:        rc.prev.PeerCert.NodeID,
		PrevLocalRxSessionID:  rc.prev.Cipher.LocalRxIndex(),
		PrevRemoteRxSessionID: rc.prev.Cipher.RemoteRxIndex(),
		RekeyEpoch:            rc.nextEpoch,
		NewSessionIDI:         rc.newLocalSessionID,
		EphemPubC:             rc.kp.PubClassical,
		EphemPubPQ:            rc.kp.PubPQ,
		PSKMeta:               rc.metaBytes,
		UpdatedNodeCertI:      rc.updatedLocalCert,
		CRLEpoch:              crlEpoch,
		CRLDigest:             crlDigest,
		MAC:                   mac,
	}
	return marshalMsg(stream, MsgRekeyInit, &req)
}

func buildRekeySessionState(
	rc *initiatorRekeyContext,
	resp *RekeyResp,
	peerCert *cert.NodeCert,
	sc *envelope.SessionCipher,
	dm *derivedMaterial,
) *SessionState {
	localCert := rc.prev.LocalCert
	if rc.updatedLocalCert != nil {
		localCert = rc.updatedLocalCert
	}
	remoteEpoch, remoteDigest := mergeRemoteCRL(rc.prev, resp.CRLEpoch, resp.CRLDigest)
	return &SessionState{
		Cipher:          sc,
		PeerCert:        peerCert,
		LocalCert:       localCert,
		SelectedAEAD:    rc.aeadSuite.ID(),
		KEMSuiteID:      rc.kemSuite.ID(),
		PSKApplied:      rc.pskMeta.Mode == psk.ModeRequired,
		RekeyEpoch:      rc.nextEpoch,
		RekeyAuthKey:    dm.rekeyAuthKey,
		NextChainKey:    dm.nextChainKey,
		RemoteCRLEpoch:  remoteEpoch,
		RemoteCRLDigest: remoteDigest,
	}
}

func completeInitiatorRekey(stream io.ReadWriter, rc *initiatorRekeyContext, resp *RekeyResp) (*SessionState, error) {
	if !validSessionID(resp.NewSessionIDR) {
		return nil, ErrInvalidSessionID
	}
	peerCert := rc.prev.PeerCert
	var updCertRBytes []byte
	if resp.UpdatedNodeCertR != nil {
		if err := cert.VerifyNodeCertRenewal(rc.prev.PeerCert, resp.UpdatedNodeCertR, rc.cfg.TrustBundle, rc.cfg.CRL, rc.nowUnix); err != nil {
			return nil, err
		}
		peerCert = resp.UpdatedNodeCertR
		updCertRBytes = resp.UpdatedNodeCertR.CanonicalBytes()
	}

	th := computeRekeyTranscriptHash(rekeyTranscriptInput{
		senderID: rc.cfg.LocalCert.NodeID, receiverID: rc.prev.PeerCert.NodeID,
		prevChainKey: rc.prev.NextChainKey, prevLocalRx: rc.prev.Cipher.LocalRxIndex(),
		prevRemoteRx: rc.prev.Cipher.RemoteRxIndex(), rekeyEpoch: rc.nextEpoch,
		newSessIDI: rc.newLocalSessionID, newSessIDR: resp.NewSessionIDR,
		ePKC: rc.kp.PubClassical, ePKPQ: rc.kp.PubPQ, ctC: resp.CTClassical, ctPQ: resp.CTPQ,
		pskMeta: rc.metaBytes, updatedCertI: rc.updCertIBytes, updatedCertR: updCertRBytes,
	})
	dm, err := decapsulateAndDerive(decapDeriveInput{
		kemSuite: rc.kemSuite, aeadSuite: rc.aeadSuite, kp: rc.kp,
		ctC: resp.CTClassical, ctPQ: resp.CTPQ,
		chainPrev: rc.prev.NextChainKey, pskBytes: rc.pskBytes, th: th,
	})
	if err != nil {
		return nil, err
	}
	defer dm.Clear()

	if subtle.ConstantTimeCompare(dm.confirmR[:], resp.ConfirmR[:]) != 1 {
		return nil, ErrInvalidConfirmation
	}
	sc, err := newDirectionalCipher(directionalCipherSpec{
		suiteID: rc.aeadSuite.ID(), localID: rc.newLocalSessionID, remoteID: resp.NewSessionIDR,
		dm: dm, isInitiator: true,
		role: rekeyRoleFor(rc.cfg.LocalCert.NodeID, peerCert.NodeID), createdAt: rc.cfg.nowTime(),
	})
	if err != nil {
		return nil, err
	}
	if err := marshalMsg(stream, MsgRekeyCommit, &RekeyCommit{ConfirmI: dm.confirmI}); err != nil {
		sc.Close()
		return nil, err
	}
	return buildRekeySessionState(rc, resp, peerCert, sc, dm), nil
}

// InitiateRekey runs the initiator side of authenticated soft rekeying over stream.
// updatedLocalCert is optional (nil keeps existing cert).
func InitiateRekey(
	stream io.ReadWriter,
	cfg Config,
	prev *SessionState,
	newLocalSessionID uint32,
	updatedLocalCert *cert.NodeCert,
) (*SessionState, error) {
	nowUnix, err := validateRekeyPreconditions(cfg, prev, newLocalSessionID)
	if err != nil {
		return nil, err
	}
	defer applyStreamDeadline(stream)()

	kemSuite, err := kem.Lookup(prev.KEMSuiteID, cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, err
	}
	aeadSuite, err := aead.Lookup(prev.SelectedAEAD)
	if err != nil {
		return nil, err
	}
	kp, err := kemSuite.GenerateKeySplit(cfg.randReader())
	if err != nil {
		return nil, err
	}
	defer kp.Clear()

	pskMeta, pskBytes, err := snapshotLocalPSK(cfg, prev.PeerCert.NodeID)
	if err != nil {
		return nil, err
	}
	defer clear(pskBytes)
	metaBytes, err := pskMeta.Marshal()
	if err != nil {
		return nil, err
	}

	rc := &initiatorRekeyContext{
		cfg:               cfg,
		prev:              prev,
		kemSuite:          kemSuite,
		aeadSuite:         aeadSuite,
		kp:                kp,
		newLocalSessionID: newLocalSessionID,
		updatedLocalCert:  updatedLocalCert,
		updCertIBytes:     canonicalCertOrNil(updatedLocalCert),
		pskMeta:           pskMeta,
		metaBytes:         metaBytes,
		pskBytes:          pskBytes,
		nextEpoch:         prev.RekeyEpoch + 1,
		nowUnix:           nowUnix,
	}
	if err := sendRekeyInit(stream, rc); err != nil {
		return nil, err
	}
	var resp RekeyResp
	if err := unmarshalMsg(stream, MsgRekeyResp, &resp); err != nil {
		return nil, err
	}
	return completeInitiatorRekey(stream, rc, &resp)
}

func validateRekeyInitBinding(cfg Config, prev *SessionState, req *RekeyInit) error {
	if req.SenderNodeID == cfg.LocalCert.NodeID {
		return ErrReflection
	}
	if req.SenderNodeID != prev.PeerCert.NodeID || req.ReceiverNodeID != cfg.LocalCert.NodeID {
		return ErrMeshMismatch
	}
	if req.PrevLocalRxSessionID != prev.Cipher.RemoteRxIndex() || req.PrevRemoteRxSessionID != prev.Cipher.LocalRxIndex() {
		return ErrSessionIDMismatch
	}
	if req.RekeyEpoch != prev.RekeyEpoch+1 {
		return ErrStaleRekeyEpoch
	}
	if !validSessionID(req.NewSessionIDI) {
		return ErrInvalidSessionID
	}
	return nil
}

func authenticateRekeyInit(cfg Config, prev *SessionState, req *RekeyInit, nowUnix int64) (*cert.NodeCert, []byte, error) {
	if err := validateRekeyInitBinding(cfg, prev, req); err != nil {
		return nil, nil, err
	}
	updCertIBytes := canonicalCertOrNil(req.UpdatedNodeCertI)
	macInput := computeRekeyInitMACInput(rekeyMACInput{
		senderID:     req.SenderNodeID,
		receiverID:   req.ReceiverNodeID,
		prevLocalRx:  req.PrevLocalRxSessionID,
		prevRemoteRx: req.PrevRemoteRxSessionID,
		rekeyEpoch:   req.RekeyEpoch,
		newSessIDI:   req.NewSessionIDI,
		ePKC:         req.EphemPubC,
		ePKPQ:        req.EphemPubPQ,
		pskMeta:      req.PSKMeta,
		updatedCertI: updCertIBytes,
	})
	expectedMAC := computeRekeyMAC(prev.RekeyAuthKey, macInput)
	if subtle.ConstantTimeCompare(expectedMAC[:], req.MAC[:]) != 1 {
		return nil, nil, ErrInvalidRekeyMAC
	}
	peerCert := prev.PeerCert
	if req.UpdatedNodeCertI != nil {
		if err := cert.VerifyNodeCertRenewal(prev.PeerCert, req.UpdatedNodeCertI, cfg.TrustBundle, cfg.CRL, nowUnix); err != nil {
			return nil, nil, err
		}
		peerCert = req.UpdatedNodeCertI
	}
	return peerCert, updCertIBytes, nil
}

type responderRekeyParams struct {
	cfg               Config
	prev              *SessionState
	req               *RekeyInit
	peerCert          *cert.NodeCert
	updCertIBytes     []byte
	updatedLocalCert  *cert.NodeCert
	newLocalSessionID uint32
	pskRes            responderPSKResult
}

func deriveResponderRekeyState(p responderRekeyParams) (*SessionState, *kem.EncapResult, [ConfirmSize]byte, [ConfirmSize]byte, error) {
	var zeroC [ConfirmSize]byte
	kemSuite, err := kem.Lookup(p.prev.KEMSuiteID, p.cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, nil, zeroC, zeroC, err
	}
	aeadSuite, err := aead.Lookup(p.prev.SelectedAEAD)
	if err != nil {
		return nil, nil, zeroC, zeroC, err
	}
	encap, err := kemSuite.EncapsulateSplit(p.cfg.randReader(), p.req.EphemPubC, p.req.EphemPubPQ)
	if err != nil {
		return nil, nil, zeroC, zeroC, err
	}

	th := computeRekeyTranscriptHash(rekeyTranscriptInput{
		senderID:     p.req.SenderNodeID,
		receiverID:   p.req.ReceiverNodeID,
		prevChainKey: p.prev.NextChainKey,
		prevLocalRx:  p.req.PrevLocalRxSessionID,
		prevRemoteRx: p.req.PrevRemoteRxSessionID,
		rekeyEpoch:   p.req.RekeyEpoch,
		newSessIDI:   p.req.NewSessionIDI,
		newSessIDR:   p.newLocalSessionID,
		ePKC:         p.req.EphemPubC,
		ePKPQ:        p.req.EphemPubPQ,
		ctC:          encap.CTClassical,
		ctPQ:         encap.CTPQ,
		pskMeta:      p.req.PSKMeta,
		updatedCertI: p.updCertIBytes,
		updatedCertR: canonicalCertOrNil(p.updatedLocalCert),
	})

	dm, err := deriveSessionKeys(deriveKeysInput{
		aeadSuite:      aeadSuite,
		isHybrid:       kemSuite.IsHybrid(),
		chainPrev:      p.prev.NextChainKey,
		ssC:            encap.SSClassical,
		ssPQ:           encap.SSPQ,
		pskBytes:       p.pskRes.pskBytes,
		transcriptHash: th,
	})
	if err != nil {
		encap.Clear()
		return nil, nil, zeroC, zeroC, err
	}
	defer dm.Clear()

	sc, err := newDirectionalCipher(directionalCipherSpec{
		suiteID: aeadSuite.ID(), localID: p.newLocalSessionID, remoteID: p.req.NewSessionIDI,
		dm: dm, isInitiator: false, role: rekeyRoleFor(p.cfg.LocalCert.NodeID, p.peerCert.NodeID), createdAt: p.cfg.nowTime(),
	})
	if err != nil {
		encap.Clear()
		return nil, nil, zeroC, zeroC, err
	}
	localCert := p.prev.LocalCert
	if p.updatedLocalCert != nil {
		localCert = p.updatedLocalCert
	}
	remoteEpoch, remoteDigest := mergeRemoteCRL(p.prev, p.req.CRLEpoch, p.req.CRLDigest)
	nextState := &SessionState{
		Cipher: sc, PeerCert: p.peerCert, LocalCert: localCert, SelectedAEAD: aeadSuite.ID(),
		KEMSuiteID: kemSuite.ID(), PSKApplied: p.pskRes.pskApplied == psk.ModeRequired,
		RekeyEpoch: p.req.RekeyEpoch, RekeyAuthKey: dm.rekeyAuthKey, NextChainKey: dm.nextChainKey,
		RemoteCRLEpoch: remoteEpoch, RemoteCRLDigest: remoteDigest,
	}
	if p.pskRes.tentToken != 0 && p.pskRes.slot != nil {
		tok, s := p.pskRes.tentToken, p.pskRes.slot
		nextState.commitPSK = func() { s.CommitTentativeToken(tok) }
		nextState.abortPSK = func() { s.AbortTentativeToken(tok) }
	}
	return nextState, encap, dm.confirmR, dm.confirmI, nil
}

func finishResponderRekey(
	stream io.ReadWriter,
	cfg Config,
	nextState *SessionState,
	resp *RekeyResp,
	wantConfirmI [ConfirmSize]byte,
) (keepTentative bool, err error) {
	// Install provisional RX session BEFORE transmitting RekeyResp so an initiator
	// sending Cat-5 packets under NewSessionID_R immediately never races.
	if cfg.OnProvisionalRekey != nil {
		cfg.OnProvisionalRekey(nextState)
	}
	if err := marshalMsg(stream, MsgRekeyResp, resp); err != nil {
		if cfg.OnProvisionalRekey == nil {
			nextState.Clear()
		}
		return false, err
	}
	var commit RekeyCommit
	if err := unmarshalMsg(stream, MsgRekeyCommit, &commit); err != nil {
		if cfg.OnProvisionalRekey != nil {
			// RekeyCommit was lost or timed out; leave provisional RX live for the
			// caller to promote upon first authenticated packet on NewSessionID_R.
			return true, fmt.Errorf("%w: %w", ErrRekeyCommitDropped, err)
		}
		nextState.Clear()
		return false, err
	}
	if subtle.ConstantTimeCompare(wantConfirmI[:], commit.ConfirmI[:]) != 1 {
		if cfg.OnProvisionalRekey == nil {
			nextState.Clear()
		}
		return false, ErrInvalidConfirmation
	}
	nextState.ConfirmProvisional()
	return true, nil
}

// RespondRekey runs the responder side of authenticated soft rekeying over stream.
func RespondRekey(
	stream io.ReadWriter,
	cfg Config,
	prev *SessionState,
	newLocalSessionID uint32,
	updatedLocalCert *cert.NodeCert,
) (*SessionState, error) {
	nowUnix, err := validateRekeyPreconditions(cfg, prev, newLocalSessionID)
	if err != nil {
		return nil, err
	}
	defer applyStreamDeadline(stream)()

	var req RekeyInit
	if err := unmarshalMsg(stream, MsgRekeyInit, &req); err != nil {
		return nil, err
	}
	peerCert, updCertIBytes, err := authenticateRekeyInit(cfg, prev, &req, nowUnix)
	if err != nil {
		return nil, err
	}

	pskRes, err := resolveResponderPSK(cfg, peerCert.NodeID, req.PSKMeta)
	if err != nil {
		return nil, err
	}
	defer clear(pskRes.pskBytes)
	keepTentative := false
	defer func() {
		if !keepTentative {
			pskRes.abort()
		}
	}()

	nextState, encap, confirmR, confirmI, err := deriveResponderRekeyState(responderRekeyParams{
		cfg:               cfg,
		prev:              prev,
		req:               &req,
		peerCert:          peerCert,
		updCertIBytes:     updCertIBytes,
		updatedLocalCert:  updatedLocalCert,
		newLocalSessionID: newLocalSessionID,
		pskRes:            pskRes,
	})
	if err != nil {
		return nil, err
	}
	defer encap.Clear()

	crlEpoch, crlDigest := localCRLInfo(cfg.CRL)
	resp := RekeyResp{
		CTClassical:      encap.CTClassical,
		CTPQ:             encap.CTPQ,
		NewSessionIDR:    newLocalSessionID,
		UpdatedNodeCertR: updatedLocalCert,
		CRLEpoch:         crlEpoch,
		CRLDigest:        crlDigest,
		ConfirmR:         confirmR,
	}
	keepTentative, err = finishResponderRekey(stream, cfg, nextState, &resp, confirmI)
	if err != nil {
		return nil, err
	}
	return nextState, nil
}
