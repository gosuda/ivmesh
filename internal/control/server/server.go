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
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

const (
	// IVNPControlPort is the dedicated IVNP stream port for ivmesh-control h2c
	// (distinct from peer port 1).
	IVNPControlPort uint16 = 443

	domCtrlChain   = "ivmesh-ctrl-chain-v1"
	domCtrlConfirm = "ivmesh-ctrl-confirm-v1"
	domCtrlRepSig  = "ivmesh-ctrl-replica-sig-v1"
)

var (
	ErrSessionNotFound = errors.New("server: control session not found")
	ErrStaleStandby    = errors.New("server: standby replica exceeds freshness ceiling")
)

// SubmitFunc submits a consensus operation to the VSR primary (typically via
// vsrbus.ManagedClientPool) and returns the raw committed reply bytes.
type SubmitFunc func(ctx context.Context, op protocol.Operation, body []byte) ([]byte, error)

// OIDCVerifier validates an enrollment OIDC ID/access token (PKCE flow).
type OIDCVerifier func(ctx context.Context, token string) (userID string, groups []string, err error)

// Config configures the Node Control ConnectRPC listener.
type Config struct {
	StateMachine            *statemachine.StateMachine
	Submit                  SubmitFunc
	Freshness               *statemachine.StandbyFreshness
	ReplicaSnapshot         func() replication.ReplicaSnapshot
	ReplicaMetrics          func() replication.ReplicaMetricSnapshot
	IsPrimary               func() bool
	ReplicaCert             *v1alpha1.SignedReplicaCert
	ReplicaSignSuiteID      uint16
	ReplicaSignPrivKey      []byte
	AllowClassicalDowngrade bool
	OIDCVerifier            OIDCVerifier
	SessionTTL              time.Duration
}

type sessionEntry struct {
	sess      *controlcrypto.Session
	meshID    string
	nodeID    []byte
	expiresAt time.Time
}

// ControlServer serves ConnectRPC Node Control RPCs wrapped in typed Cat-5
// EncryptedEnvelope payloads over HTTPS/HTTP2 or IVNP h2c port 443.
type ControlServer struct {
	cfg      Config
	codec    connect.Codec
	mu       sync.RWMutex
	sessions map[[controlcrypto.SessionIDSize]byte]*sessionEntry
	// replayNonces tracks recent client_nonce values during Handshake (AuthModeNode).
	replayNonces map[[32]byte]time.Time
}

// NewControlServer creates a ControlServer instance.
func NewControlServer(cfg Config) (*ControlServer, error) {
	if cfg.StateMachine == nil {
		return nil, errors.New("server: StateMachine is required")
	}
	if cfg.ReplicaSignSuiteID == 0 {
		cfg.ReplicaSignSuiteID = sign.SuiteMLDSA87Ed448
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = controlcrypto.MaxSessionDuration
	}
	return &ControlServer{
		cfg:          cfg,
		codec:        v1alpha1.VTProtoCodec{},
		sessions:     make(map[[controlcrypto.SessionIDSize]byte]*sessionEntry),
		replayNonces: make(map[[32]byte]time.Time),
	}, nil
}

// Handler returns the ConnectRPC http.Handler serving ControlAuthService and
// EncryptedEnvelope ControlService procedures.
func (s *ControlServer) Handler() http.Handler {
	mux := http.NewServeMux()
	opts := []connect.HandlerOption{connect.WithCodec(s.codec)}

	mux.Handle(v1alpha1.ProcedureControlAuthHandshake, connect.NewUnaryHandler(
		v1alpha1.ProcedureControlAuthHandshake,
		s.handleHandshake,
		opts...,
	))
	mux.Handle(v1alpha1.ProcedureControlEnroll, connect.NewUnaryHandler(
		v1alpha1.ProcedureControlEnroll,
		s.wrapUnary(v1alpha1.ProcedureControlEnroll, true, s.handleEnroll),
		opts...,
	))
	mux.Handle(v1alpha1.ProcedureControlSubmitBatch, connect.NewUnaryHandler(
		v1alpha1.ProcedureControlSubmitBatch,
		s.wrapUnary(v1alpha1.ProcedureControlSubmitBatch, false, s.handleSubmitBatch),
		opts...,
	))
	mux.Handle(v1alpha1.ProcedureControlLinearizableRead, connect.NewUnaryHandler(
		v1alpha1.ProcedureControlLinearizableRead,
		s.wrapUnary(v1alpha1.ProcedureControlLinearizableRead, false, s.handleLinearizableRead),
		opts...,
	))
	mux.Handle(v1alpha1.ProcedureControlUpdateEndpoints, connect.NewUnaryHandler(
		v1alpha1.ProcedureControlUpdateEndpoints,
		s.wrapUnary(v1alpha1.ProcedureControlUpdateEndpoints, false, s.handleUpdateEndpoints),
		opts...,
	))
	mux.Handle(v1alpha1.ProcedureControlSyncStream, connect.NewServerStreamHandler(
		v1alpha1.ProcedureControlSyncStream,
		s.handleSyncStream,
		opts...,
	))
	return h2c.NewHandler(mux, &http2.Server{})
}

// ServeIVNP serves the Node Control h2c ConnectRPC listener over an IVNP
// destination on port 443 (distinct from peer handshake/data port 1).
func (s *ControlServer) ServeIVNP(ctx context.Context, dest *ivnp.Destination) error {
	ln, err := dest.ListenContext(ctx, "mesh", fmt.Sprintf(":%d", IVNPControlPort))
	if err != nil {
		return fmt.Errorf("server: ivnp listen port %d: %w", IVNPControlPort, err)
	}
	srv := &http.Server{Handler: s.Handler()}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = srv.Close()
	}()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}

// --- ControlAuthService.Handshake ---

func (s *ControlServer) handleHandshake(
	_ context.Context,
	req *connect.Request[v1alpha1.ControlHandshakeRequest],
) (*connect.Response[v1alpha1.ControlHandshakeResponse], error) {
	msg := req.Msg
	if msg == nil || msg.ProtocolVersion != v1alpha1.ProtocolVersion {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unsupported protocol version"))
	}
	if msg.AuthMode != v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL &&
		msg.AuthMode != v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid auth mode"))
	}
	if len(msg.ClientNonce) != 32 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("client_nonce must be 32 bytes"))
	}

	// Replay cache check on client_nonce.
	var nonce [32]byte
	copy(nonce[:], msg.ClientNonce)
	now := time.Now()
	s.mu.Lock()
	for k, exp := range s.replayNonces {
		if now.After(exp) {
			delete(s.replayNonces, k)
		}
	}
	if _, seen := s.replayNonces[nonce]; seen {
		s.mu.Unlock()
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("handshake nonce replayed"))
	}
	s.replayNonces[nonce] = now.Add(5 * time.Minute)
	s.mu.Unlock()

	kemSuite, err := kem.Lookup(uint16(msg.KemSuiteId), s.cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	offered := make([]uint16, len(msg.OfferedAeads))
	for i, id := range msg.OfferedAeads {
		offered[i] = uint16(id)
	}
	aeadSuite, err := aead.Negotiate(offered, []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305})
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	// Mutual auth required for AuthModeNode.
	var nodeID []byte
	if msg.AuthMode == v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE {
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
		ns, err := sign.Lookup(uint16(cb.IdentitySignSuiteId))
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		clientMsg := controlHandshakeClientSignBytes(msg.MeshId, msg.ClientNonce, msg.EphemPubClassical, msg.EphemPubPq)
		if !ns.Verify(cb.IdentityPubKey, clientMsg, msg.ClientSignature) {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("client signature verification failed"))
		}
		nodeID = bytes.Clone(cb.NodeId)
	}

	// Encapsulate against client's ephemeral KEM public key(s).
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
	masterSecret := deriveControlMasterSecret(
		msg.MeshId,
		sessionID,
		uint16(msg.KemSuiteId),
		aeadSuite.ID(),
		msg.ClientNonce,
		encap.SSClassical,
		encap.SSPQ,
	)
	defer clear(masterSecret)

	// Confirm MAC over session_id || client_nonce.
	mac := hmac.New(sha512.New, masterSecret)
	mac.Write([]byte(domCtrlConfirm))
	mac.Write(sessionID[:])
	mac.Write(msg.ClientNonce)
	confirm := mac.Sum(nil)[:32]

	// Sign response with replica's signing key.
	var replicaSig []byte
	if len(s.cfg.ReplicaSignPrivKey) > 0 {
		rs, err := sign.Lookup(s.cfg.ReplicaSignSuiteID)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		repMsg := controlHandshakeReplicaSignBytes(msg.MeshId, sessionID, msg.ClientNonce, encap.CTClassical, encap.CTPQ)
		replicaSig, err = rs.Sign(rand.Reader, s.cfg.ReplicaSignPrivKey, repMsg)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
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
	s.mu.Lock()
	s.sessions[sessionID] = &sessionEntry{
		sess:      sess,
		meshID:    msg.MeshId,
		nodeID:    nodeID,
		expiresAt: exp,
	}
	s.mu.Unlock()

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

// --- EncryptedEnvelope unary wrapper ---

type innerUnaryFunc func(ctx context.Context, entry *sessionEntry, plaintext []byte) ([]byte, error)

func (s *ControlServer) wrapUnary(
	procedure string,
	allowEnroll bool,
	fn innerUnaryFunc,
) func(context.Context, *connect.Request[v1alpha1.EncryptedEnvelope]) (*connect.Response[v1alpha1.EncryptedEnvelope], error) {
	return func(ctx context.Context, req *connect.Request[v1alpha1.EncryptedEnvelope]) (*connect.Response[v1alpha1.EncryptedEnvelope], error) {
		entry, ef, err := s.lookupAndParseEnvelope(req.Msg)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnauthenticated, err)
		}
		if !allowEnroll && entry.sess.AuthMode() != controlcrypto.AuthModeNode {
			return nil, connect.NewError(connect.CodePermissionDenied, controlcrypto.ErrModeDenied)
		}
		pt, err := entry.sess.OpenC2S(procedure, ef)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnauthenticated, err)
		}
		defer clear(pt)

		respPT, err := fn(ctx, entry, pt)
		if err != nil {
			return nil, err
		}
		defer clear(respPT)

		sealed, err := entry.sess.SealS2CUnary(procedure, ef.Seq, respPT)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		return connect.NewResponse(&v1alpha1.EncryptedEnvelope{
			SessionId:  sealed.SessionID[:],
			Seq:        sealed.Seq,
			Ciphertext: sealed.Ciphertext,
		}), nil
	}
}

func (s *ControlServer) lookupAndParseEnvelope(msg *v1alpha1.EncryptedEnvelope) (*sessionEntry, controlcrypto.EncryptedFrame, error) {
	if msg == nil || len(msg.SessionId) != controlcrypto.SessionIDSize {
		return nil, controlcrypto.EncryptedFrame{}, controlcrypto.ErrInvalidSessionID
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], msg.SessionId)
	s.mu.RLock()
	entry, ok := s.sessions[sid]
	s.mu.RUnlock()
	if !ok {
		return nil, controlcrypto.EncryptedFrame{}, ErrSessionNotFound
	}
	if time.Now().After(entry.expiresAt) {
		s.mu.Lock()
		delete(s.sessions, sid)
		s.mu.Unlock()
		entry.sess.Close()
		return nil, controlcrypto.EncryptedFrame{}, controlcrypto.ErrControlSessionExpired
	}
	return entry, controlcrypto.EncryptedFrame{
		SessionID:  sid,
		Seq:        msg.Seq,
		Ciphertext: msg.Ciphertext,
	}, nil
}

// --- RPC handlers ---

func (s *ControlServer) handleEnroll(ctx context.Context, _ *sessionEntry, pt []byte) ([]byte, error) {
	if s.cfg.Submit == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("submit backend not configured"))
	}
	var batch v1alpha1.ControlCommandBatch
	if err := batch.UnmarshalVT(pt); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	for _, cmd := range batch.Commands {
		if cmd == nil || cmd.GetEnrollNode() == nil {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("enroll endpoint accepts EnrollNode only"))
		}
		en := cmd.GetEnrollNode()
		// Optional OIDC bearer token verification encoded inside UserId prefix "oidc:".
		if len(en.UserId) > 5 && en.UserId[:5] == "oidc:" && s.cfg.OIDCVerifier != nil {
			uid, _, err := s.cfg.OIDCVerifier(ctx, en.UserId[5:])
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, err)
			}
			en.UserId = uid
		}
	}
	raw, err := batch.MarshalVT()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return s.cfg.Submit(ctx, statemachine.OpControlBatch, raw)
}

func (s *ControlServer) handleSubmitBatch(ctx context.Context, _ *sessionEntry, pt []byte) ([]byte, error) {
	if s.cfg.Submit == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("submit backend not configured"))
	}
	return s.cfg.Submit(ctx, statemachine.OpControlBatch, pt)
}

func (s *ControlServer) handleLinearizableRead(ctx context.Context, _ *sessionEntry, pt []byte) ([]byte, error) {
	if s.cfg.Submit == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("submit backend not configured"))
	}
	return s.cfg.Submit(ctx, statemachine.OpControlReadLinearizable, pt)
}

func (s *ControlServer) handleUpdateEndpoints(ctx context.Context, _ *sessionEntry, pt []byte) ([]byte, error) {
	if s.cfg.Submit == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("submit backend not configured"))
	}
	return s.cfg.Submit(ctx, statemachine.OpControlBatch, pt)
}

func (s *ControlServer) handleSyncStream(
	ctx context.Context,
	req *connect.Request[v1alpha1.EncryptedEnvelope],
	stream *connect.ServerStream[v1alpha1.EncryptedEnvelope],
) error {
	entry, ef, err := s.lookupAndParseEnvelope(req.Msg)
	if err != nil {
		return connect.NewError(connect.CodeUnauthenticated, err)
	}
	if entry.sess.AuthMode() != controlcrypto.AuthModeNode {
		return connect.NewError(connect.CodePermissionDenied, controlcrypto.ErrModeDenied)
	}
	// Check standby freshness circuit-breaker before serving SyncStream.
	if s.cfg.Freshness != nil && s.cfg.ReplicaSnapshot != nil && s.cfg.ReplicaMetrics != nil {
		isPrimary := s.cfg.IsPrimary != nil && s.cfg.IsPrimary()
		if !s.cfg.Freshness.IsFresh(s.cfg.ReplicaSnapshot(), s.cfg.ReplicaMetrics(), s.cfg.Freshness.NowMono(), isPrimary) {
			return connect.NewError(connect.CodeUnavailable, ErrStaleStandby)
		}
	}

	pt, err := entry.sess.OpenC2S(v1alpha1.ProcedureControlSyncStream, ef)
	if err != nil {
		return connect.NewError(connect.CodeUnauthenticated, err)
	}
	var subReq v1alpha1.SyncStreamRequest
	uerr := subReq.UnmarshalVT(pt)
	clear(pt)
	if uerr != nil {
		return connect.NewError(connect.CodeInvalidArgument, uerr)
	}

	sc, err := entry.sess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, ef.Seq)
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	defer sc.Close()

	dc := s.cfg.StateMachine.DeltaChain(subReq.MeshId)
	if dc == nil {
		return connect.NewError(connect.CodeNotFound, errors.New("mesh not found"))
	}

	sendDelta := func(d *v1alpha1.MeshDelta) error {
		raw, merr := d.MarshalVT()
		if merr != nil {
			return merr
		}
		defer clear(raw)
		frame, serr := sc.Seal(raw)
		if serr != nil {
			return serr
		}
		return stream.Send(&v1alpha1.EncryptedEnvelope{
			SessionId:  frame.SessionID[:],
			Seq:        frame.Seq,
			Ciphertext: frame.Ciphertext,
		})
	}

	cur, evicted := dc.CursorForRevision(subReq.LastSeenRevision)
	if evicted || subReq.LastSeenRevision == 0 {
		snap := s.cfg.StateMachine.MeshSnapshot(subReq.MeshId)
		full := s.buildFullMeshDelta(subReq.MeshId, snap)
		if err := sendDelta(full); err != nil {
			return err
		}
		cur = dc.Cursor()
	}

	for {
		nxt, delta, status := statemachine.NextDelta(cur, ctx.Done())
		switch status {
		case statemachine.DeltaClosed:
			return nil
		case statemachine.DeltaReset, statemachine.DeltaEvicted:
			snap := s.cfg.StateMachine.MeshSnapshot(subReq.MeshId)
			full := s.buildFullMeshDelta(subReq.MeshId, snap)
			if err := sendDelta(full); err != nil {
				return err
			}
			cur = dc.Cursor()
		case statemachine.DeltaOK:
			wireDelta := s.buildIncrementalDelta(delta)
			if err := sendDelta(wireDelta); err != nil {
				return err
			}
			cur = nxt
		}
	}
}

func (s *ControlServer) buildFullMeshDelta(meshID string, snap *statemachine.MeshReadSnapshot) *v1alpha1.MeshDelta {
	meta := s.cfg.StateMachine.MeshMeta(meshID)
	nodes := s.cfg.StateMachine.ActiveNodes(meshID)
	d := &v1alpha1.MeshDelta{
		MeshId:     meshID,
		FullResync: true,
	}
	if snap != nil {
		d.MeshRevision = snap.Revision
		for _, bv := range snap.BucketVersions {
			d.BucketVersions = append(d.BucketVersions, &v1alpha1.BucketVersion{
				Bucket:               uint32(bv.Key.Bucket()),
				LastModifiedRevision: bv.Revision,
			})
		}
	}
	if meta != nil {
		d.TrustBundle = meta.TrustBundle.CloneVT()
		d.PolicyEpoch = meta.SealedPolicy.CloneVT()
		d.Crl = meta.LatestCrl.CloneVT()
		if meta.Profile != nil {
			d.Relays = meta.Profile.BootstrapRelays
		}
	}
	for _, n := range nodes {
		d.NodesAdded = append(d.NodesAdded, &v1alpha1.PeerState{
			NodeId:    n.NodeId,
			Hostname:  n.Hostname,
			Cert:      n.Cert,
			Endpoints: n.Endpoints,
		})
	}
	return d
}

func (s *ControlServer) buildIncrementalDelta(delta *statemachine.MeshDelta) *v1alpha1.MeshDelta {
	d := &v1alpha1.MeshDelta{
		MeshId:       delta.MeshID,
		MeshRevision: delta.Revision,
	}
	for _, bv := range delta.DirtyBuckets {
		d.BucketVersions = append(d.BucketVersions, &v1alpha1.BucketVersion{
			Bucket:               uint32(bv.Key.Bucket()),
			LastModifiedRevision: bv.Revision,
		})
	}
	nodesByID := make(map[string]*v1alpha1.NodeRecord)
	for _, n := range s.cfg.StateMachine.ActiveNodes(delta.MeshID) {
		nodesByID[string(n.NodeId)] = n
	}
	for _, ev := range delta.Events {
		switch ev.Kind {
		case statemachine.DeltaNodeAdded:
			if n := nodesByID[string(ev.EntityID)]; n != nil {
				d.NodesAdded = append(d.NodesAdded, &v1alpha1.PeerState{
					NodeId: n.NodeId, Hostname: n.Hostname, Cert: n.Cert, Endpoints: n.Endpoints,
				})
			}
		case statemachine.DeltaNodeUpdated, statemachine.DeltaEndpointsUpdated, statemachine.DeltaCertSealed:
			if n := nodesByID[string(ev.EntityID)]; n != nil {
				d.NodesUpdated = append(d.NodesUpdated, &v1alpha1.PeerState{
					NodeId: n.NodeId, Hostname: n.Hostname, Cert: n.Cert, Endpoints: n.Endpoints,
				})
			}
		case statemachine.DeltaNodeRemoved:
			d.NodesRemoved = append(d.NodesRemoved, bytes.Clone(ev.EntityID))
		case statemachine.DeltaPolicyUpdated:
			if meta := s.cfg.StateMachine.MeshMeta(delta.MeshID); meta != nil {
				d.PolicyEpoch = meta.SealedPolicy.CloneVT()
			}
		case statemachine.DeltaCRLUpdated:
			if meta := s.cfg.StateMachine.MeshMeta(delta.MeshID); meta != nil {
				d.Crl = meta.LatestCrl.CloneVT()
			}
		case statemachine.DeltaMeshUpdated:
			if meta := s.cfg.StateMachine.MeshMeta(delta.MeshID); meta != nil {
				d.TrustBundle = meta.TrustBundle.CloneVT()
			}
		}
	}
	return d
}

// --- Handshake transcript helpers ---

func deriveControlMasterSecret(
	meshID string,
	sessionID [controlcrypto.SessionIDSize]byte,
	kemSuiteID uint16,
	aeadSuiteID uint16,
	clientNonce []byte,
	ssC, ssPQ []byte,
) []byte {
	h := sha512.New()
	h.Write([]byte(domCtrlChain))
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(meshID)))
	h.Write(b[:])
	h.Write([]byte(meshID))
	h.Write(sessionID[:])
	binary.BigEndian.PutUint16(b[:2], kemSuiteID)
	h.Write(b[:2])
	binary.BigEndian.PutUint16(b[:2], aeadSuiteID)
	h.Write(b[:2])
	h.Write(clientNonce)
	writeLenBytes(h, ssC)
	writeLenBytes(h, ssPQ)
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

// CloseSessions zeroes and drops all active EncryptedEnvelope sessions.
func (s *ControlServer) CloseSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.sessions {
		e.sess.Close()
		delete(s.sessions, k)
	}
}
