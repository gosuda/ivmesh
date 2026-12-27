package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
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
	nowUnix := now.Unix()
	cb, err := parseHandshakeNodeCertBody(msg, nowUnix)
	if err != nil {
		return nil, err
	}
	if err := s.verifyNodeCertQuorumAgainstMesh(msg, cb, nowUnix); err != nil {
		return nil, err
	}
	return cb, nil
}

func parseHandshakeNodeCertBody(msg *v1alpha1.ControlHandshakeRequest, nowUnix int64) (*v1alpha1.NodeCertBody, error) {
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
	if cb.NotAfterUnix <= 0 || cb.NotAfterUnix < cb.NotBeforeUnix || nowUnix < cb.NotBeforeUnix || nowUnix > cb.NotAfterUnix {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("node cert expired or not yet valid"))
	}
	return &cb, nil
}

func (s *ControlServer) verifyNodeCertQuorumAgainstMesh(msg *v1alpha1.ControlHandshakeRequest, cb *v1alpha1.NodeCertBody, nowUnix int64) error {
	meta := s.cfg.StateMachine.MeshMeta(msg.MeshId)
	if meta == nil || meta.TrustBundle == nil || len(meta.TrustBundle.BodyBytes) == 0 {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("mesh not found"))
	}
	var tbBody v1alpha1.ReplicaTrustBundleBody
	if err := tbBody.UnmarshalVT(meta.TrustBundle.BodyBytes); err != nil {
		return connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("invalid mesh trust bundle: %w", err))
	}
	certTB, _, err := cert.VerifyAndConvertTrustBundle(meta.TrustBundle, cert.TrustBundleVerifyParams{
		ExpectedMeshID:    msg.MeshId,
		PinnedRootPub:     tbBody.RootPublicKey,
		PinnedRootSuiteID: uint16(tbBody.RootSignSuiteId),
		MinRootEpoch:      0,
		NowUnix:           nowUnix,
	})
	if err != nil {
		return connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("invalid mesh trust bundle: %w", err))
	}
	certSigs, err := cert.QuorumSigsFromProto(msg.NodeCert.QuorumSignatures)
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	bodyDigest := cert.NodeCertProtoSignDigest(msg.NodeCert.BodyBytes)
	if err := cert.VerifyQuorum(certTB, bodyDigest[:], certSigs, nowUnix); err != nil {
		return connect.NewError(connect.CodeUnauthenticated, fmt.Errorf("node cert quorum verification failed: %w", err))
	}
	if s.cfg.StateMachine.IsCertRevoked(msg.MeshId, cb.Serial, cb.NodeId) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("node cert revoked"))
	}
	return nil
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
	offered := make([]uint16, len(msg.OfferedAeads))
	for i, a := range msg.OfferedAeads {
		offered[i] = uint16(a)
	}
	clientMsg := controlcrypto.HandshakeClientSignBytes(controlcrypto.HandshakeClientSignInput{
		ProtocolVersion: msg.ProtocolVersion,
		AuthMode:        uint32(msg.AuthMode),
		MeshID:          msg.MeshId,
		KEMSuiteID:      uint16(msg.KemSuiteId),
		OfferedAEADs:    offered,
		ClientNonce:     msg.ClientNonce,
		EpkC:            msg.EphemPubClassical,
		EpkPQ:           msg.EphemPubPq,
	})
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
	mode := controlcrypto.AuthModeNode
	ttl := s.cfg.SessionTTL
	if msg.AuthMode == v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL {
		mode = controlcrypto.AuthModeEnroll
		ttl = s.cfg.EnrollSessionTTL
	}
	exp := now.Add(ttl)
	expUnix := exp.Unix()

	masterSecret := controlcrypto.DeriveMasterSecret(controlcrypto.MasterSecretParams{
		ProtocolVersion: msg.ProtocolVersion,
		AuthMode:        uint32(msg.AuthMode),
		MeshID:          msg.MeshId,
		SessionID:       sessionID,
		KEMSuiteID:      uint16(msg.KemSuiteId),
		AEADSuiteID:     aeadSuite.ID(),
		ClientNonce:     msg.ClientNonce,
		SSClassical:     encap.SSClassical,
		SSPQ:            encap.SSPQ,
		ExpiresAtUnix:   expUnix,
	})
	defer clear(masterSecret)

	confirm := controlcrypto.ComputeHandshakeConfirm(masterSecret, sessionID, uint32(msg.AuthMode), expUnix, msg.ClientNonce)
	replicaSig, err := s.signHandshakeReplicaResponse(msg, sessionID, aeadSuite.ID(), encap.CTClassical, encap.CTPQ, expUnix)
	if err != nil {
		return nil, err
	}

	sess, err := controlcrypto.NewSession(sessionID, aeadSuite.ID(), masterSecret, mode, true)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	s.storeHandshakeSession(mode, sessionID, &sessionEntry{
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
		ExpiresAtUnix:       expUnix,
	}), nil
}

func (s *ControlServer) signHandshakeReplicaResponse(
	msg *v1alpha1.ControlHandshakeRequest,
	sessionID [controlcrypto.SessionIDSize]byte,
	selectedAEAD uint16,
	ctC, ctPQ []byte,
	expiresAtUnix int64,
) ([]byte, error) {
	if len(s.cfg.ReplicaSignPrivKey) == 0 || s.cfg.ReplicaCert == nil {
		if s.cfg.RequireReplicaSigning {
			return nil, connect.NewError(connect.CodeInternal, errors.New("replica signing credentials not configured"))
		}
		return nil, nil
	}
	rs, err := sign.Lookup(s.cfg.ReplicaSignSuiteID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	repMsg := controlcrypto.HandshakeReplicaSignBytes(controlcrypto.HandshakeReplicaSignInput{
		ProtocolVersion:      msg.ProtocolVersion,
		AuthMode:             uint32(msg.AuthMode),
		MeshID:               msg.MeshId,
		SessionID:            sessionID,
		KEMSuiteID:           uint16(msg.KemSuiteId),
		SelectedAEAD:         selectedAEAD,
		ClientNonce:          msg.ClientNonce,
		EpkC:                 msg.EphemPubClassical,
		EpkPQ:                msg.EphemPubPq,
		CtC:                  ctC,
		CtPQ:                 ctPQ,
		ReplicaCertBodyBytes: s.cfg.ReplicaCert.BodyBytes,
		ExpiresAtUnix:        expiresAtUnix,
	})
	replicaSig, err := rs.Sign(rand.Reader, s.cfg.ReplicaSignPrivKey, repMsg)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return replicaSig, nil
}

func (s *ControlServer) storeHandshakeSession(
	mode controlcrypto.AuthMode,
	sessionID [controlcrypto.SessionIDSize]byte,
	entry *sessionEntry,
	now time.Time,
) {
	var evicted []*controlcrypto.Session
	s.mu.Lock()
	tbl := s.nodeSessions
	if mode == controlcrypto.AuthModeEnroll {
		tbl = s.enrollSessions
	}
	for steps := 0; steps < maxPruneStepsPerOp && tbl.count > 0; steps++ {
		head := tbl.ring[tbl.head]
		existing, ok := tbl.items[head.id]
		if !ok {
			tbl.head = (tbl.head + 1) % len(tbl.ring)
			tbl.count--
			continue
		}
		if !now.After(existing.expiresAt) {
			break
		}
		delete(tbl.items, head.id)
		evicted = append(evicted, existing.sess)
		tbl.head = (tbl.head + 1) % len(tbl.ring)
		tbl.count--
	}
	for tbl.count >= len(tbl.ring) || len(tbl.items) >= tbl.max {
		if tbl.count == 0 {
			break
		}
		oldest := tbl.ring[tbl.head]
		if existing, ok := tbl.items[oldest.id]; ok {
			delete(tbl.items, oldest.id)
			evicted = append(evicted, existing.sess)
		}
		tbl.head = (tbl.head + 1) % len(tbl.ring)
		tbl.count--
	}
	tbl.items[sessionID] = entry
	tbl.ring[(tbl.head+tbl.count)%len(tbl.ring)] = sessionRingEntry{
		id:        sessionID,
		expiresAt: entry.expiresAt,
	}
	tbl.count++
	s.mu.Unlock()
	for _, oldSess := range evicted {
		oldSess.Close()
	}
}
