package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"connectrpc.com/connect"
	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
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

	// DefaultMaxSessions bounds concurrent authenticated node control sessions.
	DefaultMaxSessions = 16384

	// DefaultMaxEnrollSessions bounds unauthenticated AuthModeEnroll sessions
	// separately so enrollment floods cannot evict active AuthModeNode sessions.
	DefaultMaxEnrollSessions = 1024

	// DefaultEnrollSessionTTL caps AuthModeEnroll session lifetime (5 minutes).
	DefaultEnrollSessionTTL = 5 * time.Minute

	replayNonceTTL     = 5 * time.Minute
	maxPruneStepsPerOp = 64
	maxFetchCertSkew   = 120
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
	RequireReplicaSigning   bool
	AllowClassicalDowngrade bool
	OIDCVerifier            OIDCVerifier
	// OnStateChanged optionally wakes background reconcilers after Enroll/SubmitBatch commits.
	OnStateChanged func()
	// AdminNodeAuthorizer optionally authorizes a verified AuthModeNode cert
	// as an admin session allowed to submit administrative ControlCommands via
	// SubmitBatch. When nil, no AuthModeNode session receives admin privileges.
	AdminNodeAuthorizer func(meshID string, nodeID []byte, certBody *v1alpha1.NodeCertBody) bool
	SessionTTL          time.Duration
	EnrollSessionTTL    time.Duration
	MaxReplayNonces     int
	MaxSessions         int
	MaxEnrollSessions   int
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

type sessionTable struct {
	max   int
	items map[[controlcrypto.SessionIDSize]byte]*sessionEntry
	ring  []sessionRingEntry
	head  int
	count int
}

func newSessionTable(maxItems int) *sessionTable {
	return &sessionTable{
		max:   maxItems,
		items: make(map[[controlcrypto.SessionIDSize]byte]*sessionEntry),
		ring:  make([]sessionRingEntry, maxItems),
	}
}

// ControlServer serves ConnectRPC Node Control RPCs wrapped in typed Cat-5
// EncryptedEnvelope payloads over HTTPS/HTTP2 or IVNP h2c port 443.
type ControlServer struct {
	cfg   Config
	codec connect.Codec

	mu              sync.RWMutex
	nodeSessions    *sessionTable
	enrollSessions  *sessionTable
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
	if cfg.RequireReplicaSigning && (cfg.ReplicaCert == nil || len(cfg.ReplicaSignPrivKey) == 0) {
		return nil, errors.New("server: replica cert and signing private key are required")
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = controlcrypto.MaxSessionDuration
	}
	if cfg.EnrollSessionTTL <= 0 {
		cfg.EnrollSessionTTL = DefaultEnrollSessionTTL
	}
	maxReplay := cfg.MaxReplayNonces
	if maxReplay <= 0 {
		maxReplay = DefaultMaxReplayNonces
	}
	maxSess := cfg.MaxSessions
	if maxSess <= 0 {
		maxSess = DefaultMaxSessions
	}
	maxEnroll := cfg.MaxEnrollSessions
	if maxEnroll <= 0 {
		maxEnroll = DefaultMaxEnrollSessions
	}
	return &ControlServer{
		cfg:             cfg,
		codec:           v1alpha1.VTProtoCodec{},
		nodeSessions:    newSessionTable(maxSess),
		enrollSessions:  newSessionTable(maxEnroll),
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
	mux.Handle(v1alpha1.ProcedureControlFetchCert, connect.NewUnaryHandler(
		v1alpha1.ProcedureControlFetchCert,
		s.wrapUnary(v1alpha1.ProcedureControlFetchCert, true, s.handleFetchCert),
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
	return mux
}

// ServeIVNP serves the Node Control h2c ConnectRPC listener over an IVNP
// destination on port 443 (distinct from peer handshake/data port 1).
func (s *ControlServer) ServeIVNP(ctx context.Context, dest *ivnp.Destination) error {
	if dest == nil {
		return errors.New("server: ivnp destination is required")
	}
	ln, err := dest.ListenContext(ctx, "mesh", fmt.Sprintf(":%d", IVNPControlPort))
	if err != nil && ctx.Err() == nil {
		return fmt.Errorf("server: ivnp listen port %d: %w", IVNPControlPort, err)
	}
	if ln == nil {
		return nil
	}
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:           s.Handler(),
		Protocols:         &protocols,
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
			shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if serr := srv.Shutdown(shutCtx); serr != nil {
				_ = srv.Close()
			}
			_ = ln.Close()
		case <-serveDone:
		}
	}()
	err = srv.Serve(ln)
	close(serveDone)
	<-shutDone
	if !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		return err
	}
	return nil
}

// NewIVNPHTTPClient constructs an HTTP/2 (h2c) client that dials targetB32
// over dest on the "mesh" network. Callers should pass an http:// base URL
// (for example "http://ivmesh-control.internal") because DialContext dials
// the validated IVNP destination directly over Veil.
func NewIVNPHTTPClient(dest *ivnp.Destination, targetB32 string) (*http.Client, error) {
	if dest == nil {
		return nil, errors.New("server: ivnp destination is required")
	}
	dialAddr, err := parseIVNPDialAddr(targetB32)
	if err != nil {
		return nil, err
	}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	return &http.Client{
		Timeout: 0,
		Transport: &http.Transport{
			Protocols: &protocols,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dest.DialContext(ctx, "mesh", dialAddr)
			},
		},
	}, nil
}

func parseIVNPDialAddr(targetB32 string) (string, error) {
	target := strings.TrimSpace(targetB32)
	if target == "" {
		return "", errors.New("server: ivnp target address is required")
	}
	for _, r := range target {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "", errors.New("server: ivnp target address contains invalid whitespace or control character")
		}
	}
	if !strings.Contains(target, ":") {
		return net.JoinHostPort(target, strconv.Itoa(int(IVNPControlPort))), nil
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" || portStr == "" {
		return "", fmt.Errorf("server: invalid ivnp target address %q", targetB32)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", fmt.Errorf("server: invalid ivnp target port %q", portStr)
	}
	return net.JoinHostPort(host, portStr), nil
}

// EncryptedEnvelope unary wrapper.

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
	entry, ok := s.nodeSessions.items[sid]
	tbl := s.nodeSessions
	if !ok {
		entry, ok = s.enrollSessions.items[sid]
		tbl = s.enrollSessions
	}
	s.mu.RUnlock()
	if !ok {
		return nil, controlcrypto.EncryptedFrame{}, ErrSessionNotFound
	}
	if time.Now().After(entry.expiresAt) {
		s.mu.Lock()
		if cur, exists := tbl.items[sid]; exists && cur == entry {
			delete(tbl.items, sid)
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

// RPC handlers.

func (s *ControlServer) parseCommandBatch(pt []byte) (*v1alpha1.ControlCommandBatch, error) {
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
	return &batch, nil
}

func (s *ControlServer) handleEnroll(ctx context.Context, entry *sessionEntry, pt []byte) ([]byte, error) {
	batch, err := s.parseCommandBatch(pt)
	if err != nil {
		return nil, err
	}
	if entry.sess.AuthMode() == controlcrypto.AuthModeEnroll && len(batch.Commands) != 1 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("enroll accepts a single command per request"))
	}
	for _, cmd := range batch.Commands {
		if err := s.authorizeEnrollCommand(ctx, entry, cmd); err != nil {
			return nil, err
		}
	}
	raw, err := batch.MarshalVT()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	defer clear(raw)
	defer func() {
		for _, cmd := range batch.Commands {
			if en := cmd.GetEnrollNode(); en != nil {
				clear(en.PreAuthKeyHash)
			}
		}
	}()
	replyBytes, err := s.cfg.Submit(ctx, statemachine.OpControlBatch, raw)
	if err == nil && s.cfg.OnStateChanged != nil {
		s.cfg.OnStateChanged()
	}
	return replyBytes, err
}

func (s *ControlServer) authorizeEnrollCommand(ctx context.Context, entry *sessionEntry, cmd *v1alpha1.ControlCommand) error {
	if cmd == nil || cmd.GetEnrollNode() == nil {
		return connect.NewError(connect.CodePermissionDenied, errors.New("enroll endpoint accepts EnrollNode only"))
	}
	if cmd.MeshId == "" {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("mesh_id required"))
	}
	if entry.meshID != "" && cmd.MeshId != entry.meshID {
		return connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
	}
	en := cmd.GetEnrollNode()
	if en.InitialEndpoints == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("initial_endpoints proof of possession is required"))
	}
	return s.verifyEnrollCredentials(ctx, en)
}

func (s *ControlServer) handleFetchCert(_ context.Context, entry *sessionEntry, pt []byte) ([]byte, error) {
	pop, eb, err := parseFetchCertPoP(entry, pt, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	rec, err := s.verifyFetchCertNode(pop, eb)
	if err != nil {
		return nil, err
	}
	return rec.Cert.MarshalVT()
}

func parseFetchCertPoP(entry *sessionEntry, pt []byte, nowUnix int64) (*v1alpha1.SignedNodeEndpoints, *v1alpha1.NodeEndpointsBody, error) {
	var pop v1alpha1.SignedNodeEndpoints
	if err := pop.UnmarshalVT(pt); err != nil {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if len(pop.BodyBytes) == 0 || len(pop.Signature) == 0 || pop.SignSuiteId == 0 || pop.SignSuiteId > 0xffff {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, errors.New("signed proof of possession required"))
	}
	var eb v1alpha1.NodeEndpointsBody
	if err := eb.UnmarshalVT(pop.BodyBytes); err != nil {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := validateFetchCertPoPBody(entry, &eb, nowUnix); err != nil {
		return nil, nil, err
	}
	return &pop, &eb, nil
}

func validateFetchCertPoPBody(entry *sessionEntry, eb *v1alpha1.NodeEndpointsBody, nowUnix int64) error {
	if entry.meshID == "" || eb.MeshId != entry.meshID || len(eb.NodeId) != cert.NodeIDSize {
		return connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id or node_id mismatch"))
	}
	if eb.Seq != 0 {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("fetch_cert proof of possession requires seq=0"))
	}
	sid := entry.sess.SessionID()
	if !bytes.Equal(eb.IvnpRouterInfoWire, sid[:]) {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("fetch_cert session binding mismatch"))
	}
	if eb.ExpiresAtUnix < nowUnix || eb.ExpiresAtUnix > nowUnix+maxFetchCertSkew {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("fetch_cert proof of possession expired or skew too large"))
	}
	if entry.sess.AuthMode() == controlcrypto.AuthModeNode && !bytes.Equal(eb.NodeId, entry.nodeID) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("node may only fetch its own certificate"))
	}
	return nil
}

func (s *ControlServer) verifyFetchCertNode(pop *v1alpha1.SignedNodeEndpoints, eb *v1alpha1.NodeEndpointsBody) (*v1alpha1.NodeRecord, error) {
	rec := s.cfg.StateMachine.NodeRecord(eb.MeshId, eb.NodeId)
	if rec == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("node not found"))
	}
	if rec.Revoked {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("node revoked"))
	}
	if pop.SignSuiteId != rec.IdentitySignSuiteId || len(rec.IdentityPubKey) == 0 {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("node identity key mismatch"))
	}
	ns, err := sign.Lookup(uint16(rec.IdentitySignSuiteId))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	digest := cert.NodeEndpointsProtoSignDigest(pop.BodyBytes)
	if !ns.Verify(rec.IdentityPubKey, digest[:], pop.Signature) {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("fetch_cert proof of possession signature invalid"))
	}
	if !rec.Approved || rec.Cert == nil || len(rec.Cert.BodyBytes) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("node certificate pending approval or quorum sealing"))
	}
	return rec, nil
}

func (s *ControlServer) verifyEnrollCredentials(ctx context.Context, en *v1alpha1.EnrollNodeCmd) error {
	hasPAK := len(en.PreAuthKeyHash) > 0
	if hasPAK && !strings.HasPrefix(en.UserId, "oidc:") {
		// Pre-auth key hash is cryptographically matched and validated against Domain 4 in the state machine.
		return nil
	}
	if s.cfg.OIDCVerifier == nil {
		if hasPAK {
			return connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC verifier required for oidc token"))
		}
		return connect.NewError(connect.CodeUnauthenticated, errors.New("enrollment requires pre-auth key or configured OIDC verifier"))
	}
	if !strings.HasPrefix(en.UserId, "oidc:") || len(en.UserId) <= 5 {
		if hasPAK {
			return connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC verifier required for oidc token"))
		}
		return connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC bearer token or pre-auth key required"))
	}
	uid, _, err := s.cfg.OIDCVerifier(ctx, en.UserId[5:])
	if err != nil || uid == "" {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("OIDC verification failed"))
	}
	en.UserId = uid
	return nil
}

func (s *ControlServer) handleSubmitBatch(ctx context.Context, entry *sessionEntry, pt []byte) ([]byte, error) {
	batch, err := s.parseCommandBatch(pt)
	if err != nil {
		return nil, err
	}
	for _, cmd := range batch.Commands {
		if err := authorizeBatchCommand(entry, cmd); err != nil {
			return nil, err
		}
	}
	replyBytes, err := s.cfg.Submit(ctx, statemachine.OpControlBatch, pt)
	if err == nil && s.cfg.OnStateChanged != nil {
		s.cfg.OnStateChanged()
	}
	return replyBytes, err
}

func authorizeBatchCommand(entry *sessionEntry, cmd *v1alpha1.ControlCommand) error {
	if cmd == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("nil command"))
	}
	if entry.isAdmin {
		return nil
	}
	if entry.meshID == "" || cmd.MeshId != entry.meshID {
		return connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
	}
	switch body := cmd.Body.(type) {
	case *v1alpha1.ControlCommand_UpdateEndpoints:
		if body.UpdateEndpoints == nil || !bytes.Equal(body.UpdateEndpoints.NodeId, entry.nodeID) {
			return connect.NewError(connect.CodePermissionDenied, errors.New("node may only update its own endpoints"))
		}
	case *v1alpha1.ControlCommand_RenewLease:
		if body.RenewLease == nil || !bytes.Equal(body.RenewLease.NodeId, entry.nodeID) {
			return connect.NewError(connect.CodePermissionDenied, errors.New("node may only renew its own lease"))
		}
	default:
		return connect.NewError(connect.CodePermissionDenied, errors.New("command requires admin privileges"))
	}
	return nil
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
	batch, err := s.parseCommandBatch(pt)
	if err != nil {
		return nil, err
	}
	for _, cmd := range batch.Commands {
		if err := validateUpdateEndpointsCommand(entry, cmd); err != nil {
			return nil, err
		}
	}
	replyBytes, err := s.cfg.Submit(ctx, statemachine.OpControlBatch, pt)
	if err == nil && s.cfg.OnStateChanged != nil {
		s.cfg.OnStateChanged()
	}
	return replyBytes, err
}

func validateUpdateEndpointsCommand(entry *sessionEntry, cmd *v1alpha1.ControlCommand) error {
	if cmd == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("nil command"))
	}
	if entry.meshID == "" || cmd.MeshId != entry.meshID {
		return connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
	}
	ue := cmd.GetUpdateEndpoints()
	if ue == nil {
		return connect.NewError(connect.CodePermissionDenied, errors.New("update_endpoints endpoint accepts UpdateEndpoints only"))
	}
	if !bytes.Equal(ue.NodeId, entry.nodeID) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("node may only update its own endpoints"))
	}
	if ue.Endpoints == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("endpoints payload required"))
	}
	return nil
}

// CloseSessions zeroes and drops all active EncryptedEnvelope sessions.
func (s *ControlServer) CloseSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, tbl := range []*sessionTable{s.nodeSessions, s.enrollSessions} {
		for k, e := range tbl.items {
			e.sess.Close()
			delete(tbl.items, k)
		}
		clear(tbl.ring)
		tbl.head = 0
		tbl.count = 0
	}
}
