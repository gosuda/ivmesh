package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"connectrpc.com/connect"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

// ControlAuthService.Handshake.

func (s *ControlServer) handleHandshake(
	_ context.Context,
	req *connect.Request[v1alpha1.ControlHandshakeRequest],
) (*connect.Response[v1alpha1.ControlHandshakeResponse], error) {
	msg := req.Msg
	if err := validateHandshakeRequest(msg); err != nil {
		return nil, err
	}
	now := time.Now()
	if err := s.recordReplayNonce(msg.ClientNonce, now); err != nil {
		return nil, err
	}
	kemSuite, aeadSuite, err := s.negotiateHandshakeSuites(msg)
	if err != nil {
		return nil, err
	}
	nodeID, isAdmin, err := s.authenticateHandshakeClient(msg, now)
	if err != nil {
		return nil, err
	}
	return s.completeHandshakeSession(msg, kemSuite, aeadSuite, nodeID, isAdmin, now)
}

func validateHandshakeRequest(msg *v1alpha1.ControlHandshakeRequest) error {
	if msg == nil || msg.ProtocolVersion != v1alpha1.ProtocolVersion {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("unsupported protocol version"))
	}
	if msg.AuthMode != v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL &&
		msg.AuthMode != v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("invalid auth mode"))
	}
	if len(msg.ClientNonce) != 32 {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("client_nonce must be 32 bytes"))
	}
	return nil
}

func (s *ControlServer) recordReplayNonce(rawNonce []byte, now time.Time) error {
	var nonce [32]byte
	copy(nonce[:], rawNonce)

	s.mu.Lock()
	defer s.mu.Unlock()

	for steps := 0; steps < maxPruneStepsPerOp && s.replayCount > 0; steps++ {
		head := s.replayRing[s.replayHead]
		if !now.After(head.expiresAt) {
			break
		}
		if exp, ok := s.replayNonces[head.nonce]; ok && exp.Equal(head.expiresAt) {
			delete(s.replayNonces, head.nonce)
		}
		s.replayHead = (s.replayHead + 1) % len(s.replayRing)
		s.replayCount--
	}
	if exp, seen := s.replayNonces[nonce]; seen && !now.After(exp) {
		return connect.NewError(connect.CodeAlreadyExists, errors.New("handshake nonce replayed"))
	}
	if s.replayCount == len(s.replayRing) {
		oldest := s.replayRing[s.replayHead]
		if exp, ok := s.replayNonces[oldest.nonce]; ok && exp.Equal(oldest.expiresAt) {
			delete(s.replayNonces, oldest.nonce)
		}
		s.replayHead = (s.replayHead + 1) % len(s.replayRing)
		s.replayCount--
	}
	nonceExp := now.Add(replayNonceTTL)
	s.replayNonces[nonce] = nonceExp
	s.replayRing[(s.replayHead+s.replayCount)%len(s.replayRing)] = nonceRingEntry{
		nonce:     nonce,
		expiresAt: nonceExp,
	}
	s.replayCount++
	return nil
}

func (s *ControlServer) negotiateHandshakeSuites(msg *v1alpha1.ControlHandshakeRequest) (kem.Suite, aead.Suite, error) {
	kemSuite, err := kem.Lookup(uint16(msg.KemSuiteId), s.cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	offered := make([]uint16, len(msg.OfferedAeads))
	for i, id := range msg.OfferedAeads {
		offered[i] = uint16(id)
	}
	aeadSuite, err := aead.Negotiate(offered, []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305})
	if err != nil {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return kemSuite, aeadSuite, nil
}

func (s *ControlServer) authenticateHandshakeClient(msg *v1alpha1.ControlHandshakeRequest, now time.Time) ([]byte, bool, error) {
	if msg.AuthMode != v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE {
		return nil, false, nil
	}
	cb, err := s.verifyHandshakeNodeCert(msg, now)
	if err != nil {
		return nil, false, err
	}
	if err := s.verifyEnrolledNodeForHandshake(msg, cb, now); err != nil {
		return nil, false, err
	}
	nodeID := bytes.Clone(cb.NodeId)
	isAdmin := s.cfg.AdminNodeAuthorizer != nil && s.cfg.AdminNodeAuthorizer(msg.MeshId, nodeID, cb)
	return nodeID, isAdmin, nil
}

func (s *ControlServer) verifyHandshakeNodeCert(msg *v1alpha1.ControlHandshakeRequest, now time.Time) (*v1alpha1.NodeCertBody, error) {
	if msg.NodeCert == nil || len(msg.NodeCert.BodyBytes) == 0 || len(msg.ClientSignature) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("node cert and signature required"))
	}
	var cb v1alpha1.NodeCertBody
	if err := cb.UnmarshalVT(msg.NodeCert.BodyBytes); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if cb.MeshId != msg.MeshId {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
	}
	if len(cb.NodeId) != cert.NodeIDSize {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid node_id in cert"))
	}
	nowUnix := now.Unix()
	if cb.NotAfterUnix <= 0 || cb.NotAfterUnix < cb.NotBeforeUnix || nowUnix < cb.NotBeforeUnix || nowUnix > cb.NotAfterUnix {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("node cert expired or not yet valid"))
	}
	meta := s.cfg.StateMachine.MeshMeta(msg.MeshId)
	if meta == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("mesh not found"))
	}
	certTB, err := protoTrustBundleToCert(meta.TrustBundle, msg.MeshId)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("invalid mesh trust bundle: %w", err))
	}
	certSigs := protoQuorumSigsToCert(msg.NodeCert.QuorumSignatures)
	bodyDigest := sha512.Sum512(msg.NodeCert.BodyBytes)
	if err := cert.VerifyQuorum(certTB, bodyDigest[:], certSigs, nowUnix); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("node cert quorum verification failed: %w", err))
	}
	if s.cfg.StateMachine.IsCertRevoked(msg.MeshId, cb.Serial, cb.NodeId) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("node cert revoked"))
	}
	return &cb, nil
}

func (s *ControlServer) verifyEnrolledNodeForHandshake(
	msg *v1alpha1.ControlHandshakeRequest,
	cb *v1alpha1.NodeCertBody,
	now time.Time,
) error {
	rec := s.cfg.StateMachine.NodeRecord(msg.MeshId, cb.NodeId)
	if rec == nil {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("node not enrolled in mesh"))
	}
	if rec.Revoked {
		return connect.NewError(connect.CodePermissionDenied, errors.New("node revoked"))
	}
	if !rec.Approved {
		return connect.NewError(connect.CodePermissionDenied, errors.New("node not approved"))
	}
	if rec.ExpiresAtNano > 0 && uint64(now.UnixNano()) >= uint64(rec.ExpiresAtNano) {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("node lease expired"))
	}
	if len(rec.IdentityPubKey) == 0 || rec.IdentitySignSuiteId != cb.IdentitySignSuiteId || !bytes.Equal(rec.IdentityPubKey, cb.IdentityPubKey) {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("node identity key mismatch"))
	}
	ns, err := sign.Lookup(uint16(cb.IdentitySignSuiteId))
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	clientMsg := controlHandshakeClientSignBytes(msg.MeshId, msg.ClientNonce, msg.EphemPubClassical, msg.EphemPubPq)
	if !ns.Verify(cb.IdentityPubKey, clientMsg, msg.ClientSignature) {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("client signature verification failed"))
	}
	return nil
}

func (s *ControlServer) completeHandshakeSession(
	msg *v1alpha1.ControlHandshakeRequest,
	kemSuite kem.Suite,
	aeadSuite aead.Suite,
	nodeID []byte,
	isAdmin bool,
	now time.Time,
) (*connect.Response[v1alpha1.ControlHandshakeResponse], error) {
	encap, err := kemSuite.EncapsulateSplit(rand.Reader, msg.EphemPubClassical, msg.EphemPubPq)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	defer clear(encap.SSClassical)
	defer clear(encap.SSPQ)

	var sessionID [controlcrypto.SessionIDSize]byte
	if _, err := rand.Read(sessionID[:]); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	masterSecret := deriveControlMasterSecret(masterSecretParams{
		meshID:      msg.MeshId,
		sessionID:   sessionID,
		kemSuiteID:  uint16(msg.KemSuiteId),
		aeadSuiteID: aeadSuite.ID(),
		clientNonce: msg.ClientNonce,
		ssClassical: encap.SSClassical,
		ssPQ:        encap.SSPQ,
	})
	defer clear(masterSecret)

	confirm := computeHandshakeConfirm(masterSecret, sessionID, msg.ClientNonce)
	replicaSig, err := s.signHandshakeReplicaResponse(msg.MeshId, sessionID, msg.ClientNonce, encap.CTClassical, encap.CTPQ)
	if err != nil {
		return nil, err
	}

	mode := controlcrypto.AuthModeNode
	if msg.AuthMode == v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL {
		mode = controlcrypto.AuthModeEnroll
	}
	sess, err := controlcrypto.NewSession(sessionID, aeadSuite.ID(), masterSecret, mode, true)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	exp := now.Add(s.cfg.SessionTTL)
	s.storeHandshakeSession(sessionID, &sessionEntry{
		sess:      sess,
		meshID:    msg.MeshId,
		nodeID:    nodeID,
		isAdmin:   isAdmin,
		expiresAt: exp,
	}, now)

	return connect.NewResponse(&v1alpha1.ControlHandshakeResponse{
		SessionId:           sessionID[:],
		SelectedAead:        uint32(aeadSuite.ID()),
		CiphertextClassical: encap.CTClassical,
		CiphertextPq:        encap.CTPQ,
		ReplicaCert:         s.cfg.ReplicaCert.CloneVT(),
		ReplicaSignature:    replicaSig,
		Confirm:             confirm,
		ExpiresAtUnix:       exp.Unix(),
	}), nil
}

func computeHandshakeConfirm(masterSecret []byte, sessionID [controlcrypto.SessionIDSize]byte, clientNonce []byte) []byte {
	mac := hmac.New(sha512.New, masterSecret)
	mac.Write([]byte(domCtrlConfirm))
	mac.Write(sessionID[:])
	mac.Write(clientNonce)
	return mac.Sum(nil)[:32]
}

func (s *ControlServer) signHandshakeReplicaResponse(
	meshID string,
	sessionID [controlcrypto.SessionIDSize]byte,
	clientNonce, ctC, ctPQ []byte,
) ([]byte, error) {
	if len(s.cfg.ReplicaSignPrivKey) == 0 {
		return nil, nil
	}
	rs, err := sign.Lookup(s.cfg.ReplicaSignSuiteID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	repMsg := controlHandshakeReplicaSignBytes(meshID, sessionID, clientNonce, ctC, ctPQ)
	replicaSig, err := rs.Sign(rand.Reader, s.cfg.ReplicaSignPrivKey, repMsg)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return replicaSig, nil
}

func (s *ControlServer) storeHandshakeSession(sessionID [controlcrypto.SessionIDSize]byte, entry *sessionEntry, now time.Time) {
	var evicted []*controlcrypto.Session
	s.mu.Lock()
	for steps := 0; steps < maxPruneStepsPerOp && s.sessionCount > 0; steps++ {
		head := s.sessionRing[s.sessionHead]
		existing, ok := s.sessions[head.id]
		if !ok {
			s.sessionHead = (s.sessionHead + 1) % len(s.sessionRing)
			s.sessionCount--
			continue
		}
		if !now.After(existing.expiresAt) {
			break
		}
		delete(s.sessions, head.id)
		evicted = append(evicted, existing.sess)
		s.sessionHead = (s.sessionHead + 1) % len(s.sessionRing)
		s.sessionCount--
	}
	for s.sessionCount >= len(s.sessionRing) || len(s.sessions) >= s.maxSessions {
		if s.sessionCount == 0 {
			break
		}
		oldest := s.sessionRing[s.sessionHead]
		if existing, ok := s.sessions[oldest.id]; ok {
			delete(s.sessions, oldest.id)
			evicted = append(evicted, existing.sess)
		}
		s.sessionHead = (s.sessionHead + 1) % len(s.sessionRing)
		s.sessionCount--
	}
	s.sessions[sessionID] = entry
	s.sessionRing[(s.sessionHead+s.sessionCount)%len(s.sessionRing)] = sessionRingEntry{
		id:        sessionID,
		expiresAt: entry.expiresAt,
	}
	s.sessionCount++
	s.mu.Unlock()
	for _, oldSess := range evicted {
		oldSess.Close()
	}
}

func protoTrustBundleToCert(tb *v1alpha1.SignedReplicaTrustBundle, meshID string) (*cert.ReplicaTrustBundle, error) {
	if tb == nil || len(tb.BodyBytes) == 0 {
		return nil, cert.ErrInvalidBundle
	}
	var body v1alpha1.ReplicaTrustBundleBody
	if err := body.UnmarshalVT(tb.BodyBytes); err != nil {
		return nil, fmt.Errorf("%w: %w", cert.ErrInvalidBundle, err)
	}
	if body.MeshId != meshID || body.RequiredQuorum == 0 {
		return nil, cert.ErrInvalidBundle
	}
	voting := make([]cert.ReplicaCert, 0, len(body.ActiveVotingReplicaCerts))
	for _, rcSigned := range body.ActiveVotingReplicaCerts {
		if rcSigned == nil || len(rcSigned.BodyBytes) == 0 {
			continue
		}
		var rc v1alpha1.ReplicaCertBody
		if err := rc.UnmarshalVT(rcSigned.BodyBytes); err != nil {
			continue
		}
		if rc.MeshId != meshID || !rc.CanSignCa {
			continue
		}
		voting = append(voting, cert.ReplicaCert{
			MeshID:    rc.MeshId,
			ReplicaID: string(rc.ReplicaId),
			SuiteID:   uint16(rc.SignSuiteId),
			PubKey:    rc.PublicKey,
			CanSignCA: rc.CanSignCa,
			NotBefore: rc.NotBeforeUnix,
			NotAfter:  rc.NotAfterUnix,
			Serial:    rc.Serial,
		})
	}
	if len(voting) < int(body.RequiredQuorum) {
		return nil, cert.ErrInvalidBundle
	}
	return &cert.ReplicaTrustBundle{
		RootEpoch:                body.RootEpoch,
		MeshID:                   body.MeshId,
		RequiredQuorum:           body.RequiredQuorum,
		ActiveVotingReplicaCerts: voting,
	}, nil
}

func protoQuorumSigsToCert(sigs []*v1alpha1.QuorumSignature) []cert.QuorumSignature {
	out := make([]cert.QuorumSignature, 0, len(sigs))
	for _, qs := range sigs {
		if qs == nil {
			continue
		}
		out = append(out, cert.QuorumSignature{
			SignerReplicaID: string(qs.SignerReplicaId),
			SuiteID:         uint16(qs.SignSuiteId),
			Signature:       qs.Signature,
		})
	}
	return out
}

// Handshake transcript helpers.

type masterSecretParams struct {
	meshID      string
	sessionID   [controlcrypto.SessionIDSize]byte
	kemSuiteID  uint16
	aeadSuiteID uint16
	clientNonce []byte
	ssClassical []byte
	ssPQ        []byte
}

func deriveControlMasterSecret(p masterSecretParams) []byte {
	h := sha512.New()
	h.Write([]byte(domCtrlChain))
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(p.meshID)))
	h.Write(b[:])
	h.Write([]byte(p.meshID))
	h.Write(p.sessionID[:])
	binary.BigEndian.PutUint16(b[:2], p.kemSuiteID)
	h.Write(b[:2])
	binary.BigEndian.PutUint16(b[:2], p.aeadSuiteID)
	h.Write(b[:2])
	h.Write(p.clientNonce)
	writeLenBytes(h, p.ssClassical)
	writeLenBytes(h, p.ssPQ)
	return h.Sum(nil)
}

func controlHandshakeClientSignBytes(meshID string, nonce, epkC, epkPQ []byte) []byte {
	h := sha512.New()
	h.Write([]byte("ivmesh-ctrl-client-sig-v1"))
	writeLenBytes(h, []byte(meshID))
	writeLenBytes(h, nonce)
	writeLenBytes(h, epkC)
	writeLenBytes(h, epkPQ)
	return h.Sum(nil)
}

func controlHandshakeReplicaSignBytes(meshID string, sid [controlcrypto.SessionIDSize]byte, nonce, ctC, ctPQ []byte) []byte {
	h := sha512.New()
	h.Write([]byte(domCtrlRepSig))
	writeLenBytes(h, []byte(meshID))
	h.Write(sid[:])
	writeLenBytes(h, nonce)
	writeLenBytes(h, ctC)
	writeLenBytes(h, ctPQ)
	return h.Sum(nil)
}

func writeLenBytes(w io.Writer, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write(b)
}
