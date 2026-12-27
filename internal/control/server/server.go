package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"connectrpc.com/connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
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

	// DefaultMaxReplayNonces bounds the handshake replay nonce cache.
	DefaultMaxReplayNonces = 65536

	// DefaultMaxSessions bounds concurrent control sessions.
	DefaultMaxSessions = 16384

	replayNonceTTL     = 5 * time.Minute
	maxPruneStepsPerOp = 64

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
	// AdminNodeAuthorizer optionally authorizes a verified AuthModeNode cert
	// as an admin session allowed to submit administrative ControlCommands via
	// SubmitBatch. When nil, no AuthModeNode session receives admin privileges.
	AdminNodeAuthorizer func(meshID string, nodeID []byte, certBody *v1alpha1.NodeCertBody) bool
	SessionTTL          time.Duration
	MaxReplayNonces     int
	MaxSessions         int
}

type sessionEntry struct {
	sess      *controlcrypto.Session
	meshID    string
	nodeID    []byte
	isAdmin   bool
	expiresAt time.Time
}

type nonceRingEntry struct {
	nonce     [32]byte
	expiresAt time.Time
}

type sessionRingEntry struct {
	id        [controlcrypto.SessionIDSize]byte
	expiresAt time.Time
}

// ControlServer serves ConnectRPC Node Control RPCs wrapped in typed Cat-5
// EncryptedEnvelope payloads over HTTPS/HTTP2 or IVNP h2c port 443.
type ControlServer struct {
	cfg   Config
	codec connect.Codec

	mu              sync.RWMutex
	maxSessions     int
	sessions        map[[controlcrypto.SessionIDSize]byte]*sessionEntry
	sessionRing     []sessionRingEntry
	sessionHead     int
	sessionCount    int
	maxReplayNonces int
	// replayNonces tracks recent client_nonce values during Handshake with bounded FIFO ring eviction.
	replayNonces map[[32]byte]time.Time
	replayRing   []nonceRingEntry
	replayHead   int
	replayCount  int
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
	maxReplay := cfg.MaxReplayNonces
	if maxReplay <= 0 {
		maxReplay = DefaultMaxReplayNonces
	}
	maxSess := cfg.MaxSessions
	if maxSess <= 0 {
		maxSess = DefaultMaxSessions
	}
	return &ControlServer{
		cfg:             cfg,
		codec:           v1alpha1.VTProtoCodec{},
		maxSessions:     maxSess,
		sessions:        make(map[[controlcrypto.SessionIDSize]byte]*sessionEntry),
		sessionRing:     make([]sessionRingEntry, maxSess),
		maxReplayNonces: maxReplay,
		replayNonces:    make(map[[32]byte]time.Time),
		replayRing:      make([]nonceRingEntry, maxReplay),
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
	if dest == nil {
		return errors.New("server: ivnp destination is required")
	}
	ln, err := dest.ListenContext(ctx, "mesh", fmt.Sprintf(":%d", IVNPControlPort))
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("server: ivnp listen port %d: %w", IVNPControlPort, err)
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	serveDone := make(chan struct{})
	shutDone := make(chan struct{})
	go func() {
		defer close(shutDone)
		select {
		case <-ctx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutCtx); err != nil {
				_ = srv.Close()
			}
			_ = ln.Close()
		case <-serveDone:
		}
	}()
	err = srv.Serve(ln)
	close(serveDone)
	<-shutDone
	if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}

// NewIVNPHTTPClient constructs an HTTP/2 (h2c) client that dials targetB32
// over dest on the "mesh" network. Callers should pass an http:// base URL
// (for example "http://ivmesh-control.internal") because DialTLSContext dials
// the validated IVNP destination directly over Veil.
func NewIVNPHTTPClient(dest *ivnp.Destination, targetB32 string) (*http.Client, error) {
	if dest == nil {
		return nil, errors.New("server: ivnp destination is required")
	}
	target := strings.TrimSpace(targetB32)
	if target == "" {
		return nil, errors.New("server: ivnp target address is required")
	}
	for _, r := range target {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return nil, errors.New("server: ivnp target address contains invalid whitespace or control character")
		}
	}

	var dialAddr string
	if strings.Contains(target, ":") {
		host, portStr, err := net.SplitHostPort(target)
		if err != nil || host == "" || portStr == "" {
			return nil, fmt.Errorf("server: invalid ivnp target address %q", targetB32)
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, fmt.Errorf("server: invalid ivnp target port %q", portStr)
		}
		dialAddr = net.JoinHostPort(host, portStr)
	} else {
		dialAddr = net.JoinHostPort(target, strconv.Itoa(int(IVNPControlPort)))
	}

	return &http.Client{
		Timeout: 0,
		Transport: &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				return dest.DialContext(ctx, "mesh", dialAddr)
			},
		},
	}, nil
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

	// Bounded O(1) amortized replay cache check on client_nonce.
	var nonce [32]byte
	copy(nonce[:], msg.ClientNonce)
	now := time.Now()
	s.mu.Lock()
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
		s.mu.Unlock()
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("handshake nonce replayed"))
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

	// Mutual auth required for AuthModeNode: verify quorum signatures against
	// the mesh trust bundle, validity window, CRL/revocation, enrolled+approved
	// node state, and client handshake signature.
	var nodeID []byte
	var isAdmin bool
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
		rec := s.cfg.StateMachine.NodeRecord(msg.MeshId, cb.NodeId)
		if rec == nil {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("node not enrolled in mesh"))
		}
		if rec.Revoked {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("node revoked"))
		}
		if !rec.Approved {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("node not approved"))
		}
		if rec.ExpiresAtNano > 0 && uint64(now.UnixNano()) >= uint64(rec.ExpiresAtNano) {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("node lease expired"))
		}
		if len(rec.IdentityPubKey) == 0 || rec.IdentitySignSuiteId != cb.IdentitySignSuiteId || !bytes.Equal(rec.IdentityPubKey, cb.IdentityPubKey) {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("node identity key mismatch"))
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
		if s.cfg.AdminNodeAuthorizer != nil && s.cfg.AdminNodeAuthorizer(msg.MeshId, nodeID, &cb) {
			isAdmin = true
		}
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
	var evicted []*controlcrypto.Session
	s.mu.Lock()
	// Amortized sweep of expired or already-removed sessions from the ring head.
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
	// Enforce bounded session map size with O(1) FIFO eviction.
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
	s.sessions[sessionID] = &sessionEntry{
		sess:      sess,
		meshID:    msg.MeshId,
		nodeID:    nodeID,
		isAdmin:   isAdmin,
		expiresAt: exp,
	}
	s.sessionRing[(s.sessionHead+s.sessionCount)%len(s.sessionRing)] = sessionRingEntry{
		id:        sessionID,
		expiresAt: exp,
	}
	s.sessionCount++
	s.mu.Unlock()
	for _, oldSess := range evicted {
		oldSess.Close()
	}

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
		if cur, exists := s.sessions[sid]; exists && cur == entry {
			delete(s.sessions, sid)
		}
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

func (s *ControlServer) handleEnroll(ctx context.Context, entry *sessionEntry, pt []byte) ([]byte, error) {
	if s.cfg.Submit == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("submit backend not configured"))
	}
	var batch v1alpha1.ControlCommandBatch
	if err := batch.UnmarshalVT(pt); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if len(batch.Commands) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("empty command batch"))
	}
	for _, cmd := range batch.Commands {
		if cmd == nil || cmd.GetEnrollNode() == nil {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("enroll endpoint accepts EnrollNode only"))
		}
		if cmd.MeshId == "" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("mesh_id required"))
		}
		if entry.meshID != "" && cmd.MeshId != entry.meshID {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
		}
		en := cmd.GetEnrollNode()
		if len(en.PreAuthKeyHash) > 0 {
			// Pre-auth key hash will be cryptographically matched and validated
			// against Domain 4 in the state machine. If an OIDC token was also
			// supplied, verify it fail-closed.
			if strings.HasPrefix(en.UserId, "oidc:") {
				if s.cfg.OIDCVerifier == nil || len(en.UserId) <= 5 {
					return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC verifier required for oidc token"))
				}
				uid, _, err := s.cfg.OIDCVerifier(ctx, en.UserId[5:])
				if err != nil || uid == "" {
					return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC verification failed"))
				}
				en.UserId = uid
			}
			continue
		}
		// Non-PAK enrollment fails closed: requires configured OIDCVerifier and
		// a valid "oidc:<token>" bearer token.
		if s.cfg.OIDCVerifier == nil {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("enrollment requires pre-auth key or configured OIDC verifier"))
		}
		if !strings.HasPrefix(en.UserId, "oidc:") || len(en.UserId) <= 5 {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC bearer token or pre-auth key required"))
		}
		uid, _, err := s.cfg.OIDCVerifier(ctx, en.UserId[5:])
		if err != nil || uid == "" {
			return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC verification failed"))
		}
		en.UserId = uid
	}
	raw, err := batch.MarshalVT()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return s.cfg.Submit(ctx, statemachine.OpControlBatch, raw)
}

func (s *ControlServer) handleSubmitBatch(ctx context.Context, entry *sessionEntry, pt []byte) ([]byte, error) {
	if s.cfg.Submit == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("submit backend not configured"))
	}
	var batch v1alpha1.ControlCommandBatch
	if err := batch.UnmarshalVT(pt); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if len(batch.Commands) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("empty command batch"))
	}
	for _, cmd := range batch.Commands {
		if cmd == nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("nil command"))
		}
		if entry.isAdmin {
			continue
		}
		if entry.meshID == "" || cmd.MeshId != entry.meshID {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
		}
		switch body := cmd.Body.(type) {
		case *v1alpha1.ControlCommand_UpdateEndpoints:
			if body.UpdateEndpoints == nil || !bytes.Equal(body.UpdateEndpoints.NodeId, entry.nodeID) {
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("node may only update its own endpoints"))
			}
		case *v1alpha1.ControlCommand_RenewLease:
			if body.RenewLease == nil || !bytes.Equal(body.RenewLease.NodeId, entry.nodeID) {
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("node may only renew its own lease"))
			}
		default:
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("command requires admin privileges"))
		}
	}
	return s.cfg.Submit(ctx, statemachine.OpControlBatch, pt)
}

func (s *ControlServer) handleLinearizableRead(ctx context.Context, entry *sessionEntry, pt []byte) ([]byte, error) {
	if s.cfg.Submit == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("submit backend not configured"))
	}
	var req v1alpha1.LinearizableReadRequest
	if len(pt) > 0 {
		if err := req.UnmarshalVT(pt); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	if !entry.isAdmin && (entry.meshID == "" || req.MeshId != entry.meshID) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
	}
	return s.cfg.Submit(ctx, statemachine.OpControlReadLinearizable, pt)
}

func (s *ControlServer) handleUpdateEndpoints(ctx context.Context, entry *sessionEntry, pt []byte) ([]byte, error) {
	if s.cfg.Submit == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("submit backend not configured"))
	}
	var batch v1alpha1.ControlCommandBatch
	if err := batch.UnmarshalVT(pt); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if len(batch.Commands) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("empty command batch"))
	}
	for _, cmd := range batch.Commands {
		if cmd == nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("nil command"))
		}
		if entry.meshID == "" || cmd.MeshId != entry.meshID {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
		}
		ue := cmd.GetUpdateEndpoints()
		if ue == nil {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("update_endpoints endpoint accepts UpdateEndpoints only"))
		}
		if !bytes.Equal(ue.NodeId, entry.nodeID) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("node may only update its own endpoints"))
		}
		if ue.Endpoints == nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("endpoints payload required"))
		}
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
	if entry.meshID == "" || subReq.MeshId != entry.meshID {
		return connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
	}
	if len(subReq.NodeId) > 0 && !bytes.Equal(subReq.NodeId, entry.nodeID) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("node_id mismatch"))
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

	knownPeers := make(map[string]struct{})
	cur, evicted := dc.CursorForRevision(subReq.LastSeenRevision)
	if evicted || subReq.LastSeenRevision == 0 {
		snap := s.cfg.StateMachine.MeshSnapshot(subReq.MeshId)
		full, ferr := s.buildFullMeshDelta(subReq.MeshId, entry.nodeID, snap, knownPeers)
		if ferr != nil {
			return ferr
		}
		if err := sendDelta(full); err != nil {
			return err
		}
		cur = dc.Cursor()
	} else {
		// Seed knownPeers with currently visible peers so incremental ACL transitions
		// emit accurate added/removed deltas.
		snap := s.cfg.StateMachine.MeshSnapshot(subReq.MeshId)
		if _, ferr := s.buildFullMeshDelta(subReq.MeshId, entry.nodeID, snap, knownPeers); ferr != nil {
			return ferr
		}
	}

	for {
		nxt, delta, status := statemachine.NextDelta(cur, ctx.Done())
		switch status {
		case statemachine.DeltaClosed:
			return nil
		case statemachine.DeltaReset, statemachine.DeltaEvicted:
			snap := s.cfg.StateMachine.MeshSnapshot(subReq.MeshId)
			full, ferr := s.buildFullMeshDelta(subReq.MeshId, entry.nodeID, snap, knownPeers)
			if ferr != nil {
				return ferr
			}
			if err := sendDelta(full); err != nil {
				return err
			}
			cur = dc.Cursor()
		case statemachine.DeltaOK:
			wireDelta, derr := s.buildIncrementalDelta(delta, entry.nodeID, knownPeers)
			if derr != nil {
				return derr
			}
			if wireDelta != nil {
				if err := sendDelta(wireDelta); err != nil {
					return err
				}
			}
			cur = nxt
		}
	}
}

func canSeePeer(tbl *statemachine.SelectorClassTable, viewer, peer *v1alpha1.NodeRecord) bool {
	if viewer == nil || peer == nil {
		return false
	}
	if bytes.Equal(viewer.NodeId, peer.NodeId) {
		return true
	}
	if tbl == nil {
		return false
	}
	vc := tbl.ClassForNode(statemachine.NodeClassIdentity{
		NodeID: string(viewer.NodeId),
		Tags:   viewer.Tags,
	})
	pc := tbl.ClassForNode(statemachine.NodeClassIdentity{
		NodeID: string(peer.NodeId),
		Tags:   peer.Tags,
	})
	return tbl.CanSee(vc, pc)
}

func (s *ControlServer) buildFullMeshDelta(
	meshID string,
	viewerNodeID []byte,
	snap *statemachine.MeshReadSnapshot,
	knownPeers map[string]struct{},
) (*v1alpha1.MeshDelta, error) {
	viewer := s.cfg.StateMachine.NodeRecord(meshID, viewerNodeID)
	if viewer == nil || viewer.Revoked || !viewer.Approved {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("subscriber node not active"))
	}
	var tbl *statemachine.SelectorClassTable
	if snap != nil {
		tbl = snap.PolicyClasses
	}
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
	clear(knownPeers)
	for _, n := range nodes {
		if !canSeePeer(tbl, viewer, n) {
			continue
		}
		knownPeers[string(n.NodeId)] = struct{}{}
		d.NodesAdded = append(d.NodesAdded, &v1alpha1.PeerState{
			NodeId:    n.NodeId,
			Hostname:  n.Hostname,
			Cert:      n.Cert,
			Endpoints: n.Endpoints,
		})
	}
	return d, nil
}

func (s *ControlServer) buildIncrementalDelta(
	delta *statemachine.MeshDelta,
	viewerNodeID []byte,
	knownPeers map[string]struct{},
) (*v1alpha1.MeshDelta, error) {
	viewer := s.cfg.StateMachine.NodeRecord(delta.MeshID, viewerNodeID)
	if viewer == nil || viewer.Revoked || !viewer.Approved {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("subscriber node revoked or inactive"))
	}
	snap := s.cfg.StateMachine.MeshSnapshot(delta.MeshID)
	var tbl *statemachine.SelectorClassTable
	if snap != nil {
		tbl = snap.PolicyClasses
	}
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
	activeNodes := s.cfg.StateMachine.ActiveNodes(delta.MeshID)
	nodesByID := make(map[string]*v1alpha1.NodeRecord, len(activeNodes))
	for _, n := range activeNodes {
		nodesByID[string(n.NodeId)] = n
	}
	policyChanged := false
	for _, ev := range delta.Events {
		switch ev.Kind {
		case statemachine.DeltaNodeAdded:
			id := string(ev.EntityID)
			if n := nodesByID[id]; n != nil && canSeePeer(tbl, viewer, n) {
				knownPeers[id] = struct{}{}
				d.NodesAdded = append(d.NodesAdded, &v1alpha1.PeerState{
					NodeId: n.NodeId, Hostname: n.Hostname, Cert: n.Cert, Endpoints: n.Endpoints,
				})
			}
		case statemachine.DeltaNodeUpdated, statemachine.DeltaEndpointsUpdated, statemachine.DeltaCertSealed:
			id := string(ev.EntityID)
			n := nodesByID[id]
			if n != nil && canSeePeer(tbl, viewer, n) {
				if _, known := knownPeers[id]; known {
					d.NodesUpdated = append(d.NodesUpdated, &v1alpha1.PeerState{
						NodeId: n.NodeId, Hostname: n.Hostname, Cert: n.Cert, Endpoints: n.Endpoints,
					})
				} else {
					knownPeers[id] = struct{}{}
					d.NodesAdded = append(d.NodesAdded, &v1alpha1.PeerState{
						NodeId: n.NodeId, Hostname: n.Hostname, Cert: n.Cert, Endpoints: n.Endpoints,
					})
				}
			} else if _, known := knownPeers[id]; known {
				delete(knownPeers, id)
				d.NodesRemoved = append(d.NodesRemoved, bytes.Clone(ev.EntityID))
			}
		case statemachine.DeltaNodeRemoved:
			id := string(ev.EntityID)
			if _, known := knownPeers[id]; known {
				delete(knownPeers, id)
				d.NodesRemoved = append(d.NodesRemoved, bytes.Clone(ev.EntityID))
			}
		case statemachine.DeltaPolicyUpdated:
			policyChanged = true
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
	if policyChanged {
		// Reconcile visibility transitions triggered by policy update.
		visibleNow := make(map[string]*v1alpha1.NodeRecord, len(activeNodes))
		for _, n := range activeNodes {
			if canSeePeer(tbl, viewer, n) {
				id := string(n.NodeId)
				visibleNow[id] = n
				if _, wasKnown := knownPeers[id]; !wasKnown {
					knownPeers[id] = struct{}{}
					d.NodesAdded = append(d.NodesAdded, &v1alpha1.PeerState{
						NodeId: n.NodeId, Hostname: n.Hostname, Cert: n.Cert, Endpoints: n.Endpoints,
					})
				}
			}
		}
		for id := range knownPeers {
			if _, stillVisible := visibleNow[id]; !stillVisible {
				delete(knownPeers, id)
				d.NodesRemoved = append(d.NodesRemoved, []byte(id))
			}
		}
	}
	if len(d.NodesAdded) == 0 && len(d.NodesUpdated) == 0 && len(d.NodesRemoved) == 0 &&
		d.PolicyEpoch == nil && d.Crl == nil && d.TrustBundle == nil {
		return nil, nil
	}
	return d, nil
}

func protoTrustBundleToCert(tb *v1alpha1.SignedReplicaTrustBundle, meshID string) (*cert.ReplicaTrustBundle, error) {
	if tb == nil || len(tb.BodyBytes) == 0 {
		return nil, cert.ErrInvalidBundle
	}
	var body v1alpha1.ReplicaTrustBundleBody
	if err := body.UnmarshalVT(tb.BodyBytes); err != nil {
		return nil, fmt.Errorf("%w: %v", cert.ErrInvalidBundle, err)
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
	clear(s.sessionRing)
	s.sessionHead = 0
	s.sessionCount = 0
}
