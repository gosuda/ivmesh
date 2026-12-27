// Package client implements the Cat-5 mutually authenticated ConnectRPC client
// for ivmesh-control (ControlAuthService.Handshake, EncryptedEnvelope unary
// RPCs, session-bound PoP FetchCert, and monotonic SyncStream delta sync).
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

var (
	// ErrClosed indicates the control client has been closed.
	ErrClosed = errors.New("client: control client closed")
	// ErrNodeCredentialsRequired indicates AuthModeNode was requested without a NodeCert or private key.
	ErrNodeCredentialsRequired = errors.New("client: node cert and identity private key required for AuthModeNode")
	// ErrEmptyReply indicates a ControlCommandBatchReply contained no command results.
	ErrEmptyReply = errors.New("client: empty command batch reply")
)

// Config configures a Cat-5 control-plane Client.
type Config struct {
	MeshID                  string
	Endpoints               []string
	TrustBundle             *v1alpha1.SignedReplicaTrustBundle
	PinnedRootPubKey        []byte
	PinnedRootSignSuiteID   uint16
	KEMSuiteID              uint16
	PreferredAEADs          []uint16
	AllowClassicalDowngrade bool
	StrictCamouflage        bool

	// Node credentials (NodeSignPrivKey + NodeSignSuiteID required for FetchCert PoP and AuthModeNode).
	NodeCert        *v1alpha1.SignedNodeCert
	NodeSignSuiteID uint16
	NodeSignPrivKey []byte

	// Transport dependencies.
	SocketControl     func() routing.SocketControlConfig
	IVNPDest          *ivnp.Destination
	TLSConfig         *tls.Config
	HTTPClientFactory func(endpoint string) (*http.Client, string, error)

	// Anti-rollback initial watermarks restored from persistent storage.
	InitialWatermarks Watermarks

	Now    func() time.Time
	Logger *slog.Logger
}

// Client manages Cat-5 EncryptedEnvelope sessions, replica failover, unary RPCs,
// and monotonic SyncStream delta delivery against ivmesh-control.
type Client struct {
	cfg       Config
	codec     connect.Codec
	endpoints []*preparedEndpoint
	nowFn     func() time.Time
	logger    *slog.Logger

	mu             sync.Mutex
	closed         bool
	epIdx          int
	sess           *controlcrypto.Session
	sessMode       controlcrypto.AuthMode
	sessExpiresAt  time.Time
	sessCreatedAt  time.Time
	pinnedRootPub  []byte
	pinnedRootID   uint16
	verifiedTB     *cert.ReplicaTrustBundle
	rawTB          *v1alpha1.SignedReplicaTrustBundle
	nodeCert       *v1alpha1.SignedNodeCert
	parsedNodeCert *cert.NodeCert
	nodeSignSuite  uint16
	nodeSignPriv   []byte
	watermarks     Watermarks
}

// New constructs and validates a Cat-5 control-plane Client.
func New(cfg Config) (*Client, error) {
	if cfg.MeshID == "" {
		return nil, errors.New("client: MeshID is required")
	}
	if cfg.KEMSuiteID == 0 {
		cfg.KEMSuiteID = kem.SuiteP521MLKEM1024
	}
	if len(cfg.PreferredAEADs) == 0 {
		cfg.PreferredAEADs = []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305}
	}
	if cfg.NodeSignSuiteID == 0 {
		cfg.NodeSignSuiteID = sign.SuiteMLDSA87Ed448
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	verifiedTB, tbBody, err := cert.VerifyAndConvertTrustBundle(cfg.TrustBundle, cert.TrustBundleVerifyParams{
		ExpectedMeshID:    cfg.MeshID,
		PinnedRootPub:     cfg.PinnedRootPubKey,
		PinnedRootSuiteID: cfg.PinnedRootSignSuiteID,
		MinRootEpoch:      cfg.InitialWatermarks.RootEpoch,
		NowUnix:           nowFn().Unix(),
	})
	if err != nil {
		return nil, fmt.Errorf("client: verify initial trust bundle: %w", err)
	}
	eps, err := prepareEndpoints(cfg)
	if err != nil {
		return nil, err
	}
	wm := cfg.InitialWatermarks
	if tbBody.RootEpoch > wm.RootEpoch {
		wm.RootEpoch = tbBody.RootEpoch
	}
	var parsedNC *cert.NodeCert
	if cfg.NodeCert != nil {
		parsedNC, err = cert.NodeCertFromProto(cfg.NodeCert)
		if err != nil {
			closePreparedEndpoints(eps)
			return nil, fmt.Errorf("client: parse initial node cert: %w", err)
		}
	}
	return &Client{
		cfg:            cfg,
		codec:          v1alpha1.VTProtoCodec{},
		endpoints:      eps,
		nowFn:          nowFn,
		logger:         logger,
		pinnedRootPub:  bytes.Clone(tbBody.RootPublicKey),
		pinnedRootID:   uint16(tbBody.RootSignSuiteId),
		verifiedTB:     verifiedTB,
		rawTB:          cfg.TrustBundle.CloneVT(),
		nodeCert:       cfg.NodeCert.CloneVT(),
		parsedNodeCert: parsedNC,
		nodeSignSuite:  cfg.NodeSignSuiteID,
		nodeSignPriv:   bytes.Clone(cfg.NodeSignPrivKey),
		watermarks:     wm,
	}, nil
}

// UpdateNodeCert installs a verified SignedNodeCert for subsequent AuthModeNode sessions.
func (c *Client) UpdateNodeCert(sc *v1alpha1.SignedNodeCert) error {
	parsed, err := cert.NodeCertFromProto(sc)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	if err := cert.VerifyNodeCert(parsed, c.verifiedTB, nil, c.nowFn().Unix()); err != nil {
		return err
	}
	c.nodeCert = sc.CloneVT()
	c.parsedNodeCert = parsed
	return nil
}

// Watermarks returns a copy of the client's current monotonic anti-rollback watermarks.
func (c *Client) Watermarks() Watermarks {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.watermarks
}

// VerifiedTrustBundle returns the currently verified ReplicaTrustBundle.
func (c *Client) VerifiedTrustBundle() *cert.ReplicaTrustBundle {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.verifiedTB
}

// CloseIdleConnections drops pooled transport connections (for example on network/exit transitions).
func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	eps := c.endpoints
	c.mu.Unlock()
	closePreparedEndpoints(eps)
}

// Close zeroes active session keys and private key copies, and closes pooled transports.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	oldSess := c.sess
	c.sess = nil
	clear(c.nodeSignPriv)
	c.nodeSignPriv = nil
	eps := c.endpoints
	c.mu.Unlock()

	if oldSess != nil {
		oldSess.Close()
	}
	closePreparedEndpoints(eps)
	return nil
}

// Handshake establishes a fresh Cat-5 control session in mode against the active
// replica endpoint, rotating across configured endpoints on failure.
func (c *Client) Handshake(ctx context.Context, mode controlcrypto.AuthMode) (*controlcrypto.Session, error) {
	if mode != controlcrypto.AuthModeEnroll && mode != controlcrypto.AuthModeNode {
		return nil, controlcrypto.ErrModeDenied
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	startIdx := c.epIdx
	epCount := len(c.endpoints)
	c.mu.Unlock()

	var lastErr error
	for attempt := range epCount {
		idx := (startIdx + attempt) % epCount
		sess, exp, created, err := c.handshakeEndpoint(ctx, idx, mode)
		if err == nil {
			c.installSession(idx, mode, sess, created, exp)
			return sess, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

func (c *Client) installSession(idx int, mode controlcrypto.AuthMode, sess *controlcrypto.Session, created, exp time.Time) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		sess.Close()
		return
	}
	old := c.sess
	c.sess = sess
	c.sessMode = mode
	c.sessCreatedAt = created
	c.sessExpiresAt = exp
	c.epIdx = idx
	c.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

type handshakeRespContext struct {
	kemSuite  kem.Suite
	kp        *kem.KeyPair
	nonce     []byte
	protoMode v1alpha1.ControlAuthMode
	mode      controlcrypto.AuthMode
	tb        *cert.ReplicaTrustBundle
}

func (c *Client) handshakeEndpoint(
	ctx context.Context,
	idx int,
	mode controlcrypto.AuthMode,
) (*controlcrypto.Session, time.Time, time.Time, error) {
	kemSuite, err := kem.Lookup(c.cfg.KEMSuiteID, c.cfg.AllowClassicalDowngrade)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	kp, err := kemSuite.GenerateKeySplit(rand.Reader)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	defer kp.Clear()

	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, time.Time{}, time.Time{}, err
	}

	protoMode := v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL
	if mode == controlcrypto.AuthModeNode {
		protoMode = v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE
	}
	ep, tb, hsReq, err := c.buildHandshakeRequest(idx, mode, protoMode, kemSuite, kp, nonce[:])
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}

	hsCli := connect.NewClient[v1alpha1.ControlHandshakeRequest, v1alpha1.ControlHandshakeResponse](
		ep.httpCli,
		ep.baseURL+v1alpha1.ProcedureControlAuthHandshake,
		connect.WithCodec(c.codec),
	)
	resp, err := hsCli.CallUnary(ctx, connect.NewRequest(hsReq))
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	return c.completeHandshakeResp(resp.Msg, handshakeRespContext{
		kemSuite:  kemSuite,
		kp:        kp,
		nonce:     nonce[:],
		protoMode: protoMode,
		mode:      mode,
		tb:        tb,
	})
}

func (c *Client) buildHandshakeRequest(
	idx int,
	mode controlcrypto.AuthMode,
	protoMode v1alpha1.ControlAuthMode,
	kemSuite kem.Suite,
	kp *kem.KeyPair,
	nonce []byte,
) (*preparedEndpoint, *cert.ReplicaTrustBundle, *v1alpha1.ControlHandshakeRequest, error) {
	c.mu.Lock()
	ep := c.endpoints[idx]
	tb := c.verifiedTB
	nc := c.nodeCert.CloneVT()
	privCopy := bytes.Clone(c.nodeSignPriv)
	signSuiteID := c.nodeSignSuite
	c.mu.Unlock()
	defer clear(privCopy)

	var clientSig []byte
	if mode == controlcrypto.AuthModeNode {
		if nc == nil || len(privCopy) == 0 {
			return nil, nil, nil, ErrNodeCredentialsRequired
		}
		ns, err := sign.Lookup(signSuiteID)
		if err != nil {
			return nil, nil, nil, err
		}
		signInput := controlcrypto.HandshakeClientSignBytes(controlcrypto.HandshakeClientSignInput{
			ProtocolVersion: v1alpha1.ProtocolVersion,
			AuthMode:        uint32(protoMode),
			MeshID:          c.cfg.MeshID,
			KEMSuiteID:      kemSuite.ID(),
			OfferedAEADs:    c.cfg.PreferredAEADs,
			ClientNonce:     nonce,
			EpkC:            kp.PubClassical,
			EpkPQ:           kp.PubPQ,
		})
		clientSig, err = ns.Sign(rand.Reader, privCopy, signInput)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	offered := make([]uint32, len(c.cfg.PreferredAEADs))
	for i, a := range c.cfg.PreferredAEADs {
		offered[i] = uint32(a)
	}
	hsReq := &v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          protoMode,
		MeshId:            c.cfg.MeshID,
		KemSuiteId:        uint32(kemSuite.ID()),
		OfferedAeads:      offered,
		EphemPubClassical: kp.PubClassical,
		EphemPubPq:        kp.PubPQ,
		ClientNonce:       nonce,
	}
	if mode == controlcrypto.AuthModeNode {
		hsReq.NodeCert = nc
		hsReq.ClientSignature = clientSig
	}
	return ep, tb, hsReq, nil
}

func (c *Client) completeHandshakeResp(
	msg *v1alpha1.ControlHandshakeResponse,
	hc handshakeRespContext,
) (*controlcrypto.Session, time.Time, time.Time, error) {
	now := c.nowFn()
	if msg == nil || len(msg.SessionId) != controlcrypto.SessionIDSize {
		return nil, time.Time{}, time.Time{}, controlcrypto.ErrInvalidSessionID
	}
	if msg.ExpiresAtUnix <= now.Unix() {
		return nil, time.Time{}, time.Time{}, controlcrypto.ErrControlSessionExpired
	}
	if msg.SelectedAead == 0 || msg.SelectedAead > 0xffff || !slices.Contains(c.cfg.PreferredAEADs, uint16(msg.SelectedAead)) {
		return nil, time.Time{}, time.Time{}, errors.New("client: invalid or unoffered selected AEAD suite")
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], msg.SessionId)

	if err := verifyReplicaHandshakeCert(hc.tb, msg.ReplicaCert, msg.ReplicaSignature, replicaHandshakeVerifyParams{
		meshID:          c.cfg.MeshID,
		protocolVersion: v1alpha1.ProtocolVersion,
		authMode:        uint32(hc.protoMode),
		kemSuiteID:      hc.kemSuite.ID(),
		selectedAEAD:    uint16(msg.SelectedAead),
		sessionID:       sid,
		clientNonce:     hc.nonce,
		epkC:            hc.kp.PubClassical,
		epkPQ:           hc.kp.PubPQ,
		ctC:             msg.CiphertextClassical,
		ctPQ:            msg.CiphertextPq,
		expiresAtUnix:   msg.ExpiresAtUnix,
		nowUnix:         now.Unix(),
	}); err != nil {
		return nil, time.Time{}, time.Time{}, err
	}

	ssC, ssPQ, err := hc.kemSuite.DecapsulateSplit(hc.kp.PrivClassical, hc.kp.PrivPQ, msg.CiphertextClassical, msg.CiphertextPq)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	defer clear(ssC)
	defer clear(ssPQ)

	ms := controlcrypto.DeriveMasterSecret(controlcrypto.MasterSecretParams{
		ProtocolVersion: v1alpha1.ProtocolVersion,
		AuthMode:        uint32(hc.protoMode),
		MeshID:          c.cfg.MeshID,
		SessionID:       sid,
		KEMSuiteID:      hc.kemSuite.ID(),
		AEADSuiteID:     uint16(msg.SelectedAead),
		ClientNonce:     hc.nonce,
		SSClassical:     ssC,
		SSPQ:            ssPQ,
		ExpiresAtUnix:   msg.ExpiresAtUnix,
	})
	defer clear(ms)

	wantConfirm := controlcrypto.ComputeHandshakeConfirm(ms, sid, uint32(hc.protoMode), msg.ExpiresAtUnix, hc.nonce)
	if subtle.ConstantTimeCompare(msg.Confirm, wantConfirm) != 1 {
		return nil, time.Time{}, time.Time{}, ErrConfirmMismatch
	}
	sess, err := controlcrypto.NewSession(sid, uint16(msg.SelectedAead), ms, hc.mode, false)
	if err != nil {
		return nil, time.Time{}, time.Time{}, err
	}
	clampedExp := time.Unix(msg.ExpiresAtUnix, 0)
	maxExp := now.Add(controlcrypto.MaxSessionDuration)
	if clampedExp.After(maxExp) {
		clampedExp = maxExp
	}
	return sess, clampedExp, now, nil
}

func (c *Client) ensureSession(ctx context.Context, mode controlcrypto.AuthMode) (*controlcrypto.Session, *preparedEndpoint, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, nil, ErrClosed
	}
	now := c.nowFn()
	if c.sess != nil && c.sessMode == mode && !c.sess.IsExpired(now) {
		lifetime := c.sessExpiresAt.Sub(c.sessCreatedAt)
		renewAt := c.sessCreatedAt.Add(lifetime * 4 / 5)
		if now.Before(renewAt) && now.Before(c.sessExpiresAt) {
			sess := c.sess
			ep := c.endpoints[c.epIdx]
			c.mu.Unlock()
			return sess, ep, nil
		}
	}
	c.mu.Unlock()

	sess, err := c.Handshake(ctx, mode)
	if err != nil {
		return nil, nil, err
	}
	c.mu.Lock()
	ep := c.endpoints[c.epIdx]
	c.mu.Unlock()
	return sess, ep, nil
}

func (c *Client) invalidateAndRotate(failed *controlcrypto.Session) {
	c.mu.Lock()
	var toClose *controlcrypto.Session
	if c.sess == failed {
		toClose = c.sess
		c.sess = nil
		if len(c.endpoints) > 1 {
			c.epIdx = (c.epIdx + 1) % len(c.endpoints)
		}
	}
	c.mu.Unlock()
	if toClose != nil {
		toClose.Close()
	}
}

func (c *Client) callEncryptedUnary(
	ctx context.Context,
	mode controlcrypto.AuthMode,
	procedure string,
	reqPT []byte,
) ([]byte, error) {
	for attempt := range 2 {
		sess, ep, err := c.ensureSession(ctx, mode)
		if err != nil {
			return nil, err
		}
		ef, err := sess.SealC2S(procedure, reqPT)
		if err != nil {
			c.invalidateAndRotate(sess)
			if attempt == 0 {
				continue
			}
			return nil, err
		}
		rpcCli := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
			ep.httpCli,
			ep.baseURL+procedure,
			connect.WithCodec(c.codec),
		)
		resp, err := rpcCli.CallUnary(ctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
			SessionId:  ef.SessionID[:],
			Seq:        ef.Seq,
			Ciphertext: ef.Ciphertext,
		}))
		if err != nil {
			if shouldRetrySessionError(err) && attempt == 0 {
				c.invalidateAndRotate(sess)
				continue
			}
			return nil, err
		}
		if len(resp.Msg.SessionId) != controlcrypto.SessionIDSize {
			return nil, controlcrypto.ErrInvalidSessionID
		}
		var sid [controlcrypto.SessionIDSize]byte
		copy(sid[:], resp.Msg.SessionId)
		return sess.OpenS2CUnary(procedure, ef.Seq, controlcrypto.EncryptedFrame{
			SessionID:  sid,
			Seq:        resp.Msg.Seq,
			Ciphertext: resp.Msg.Ciphertext,
		})
	}
	return nil, errors.New("client: encrypted unary call failed")
}

func shouldRetrySessionError(err error) bool {
	code := connect.CodeOf(err)
	return code == connect.CodeUnauthenticated || code == connect.CodeUnavailable
}

// Enroll submits a single EnrollNodeCmd under AuthModeEnroll and unwraps the command result.
func (c *Client) Enroll(ctx context.Context, cmd *v1alpha1.EnrollNodeCmd) (*v1alpha1.ControlCommandResult, error) {
	if cmd == nil {
		return nil, errors.New("client: nil EnrollNodeCmd")
	}
	var reqID [16]byte
	if _, err := rand.Read(reqID[:]); err != nil {
		return nil, err
	}
	batch := &v1alpha1.ControlCommandBatch{
		Atomic: true,
		Commands: []*v1alpha1.ControlCommand{{
			ClientRequestId: reqID[:],
			MeshId:          c.cfg.MeshID,
			Body:            &v1alpha1.ControlCommand_EnrollNode{EnrollNode: cmd},
		}},
	}
	raw, err := batch.MarshalVT()
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	respPT, err := c.callEncryptedUnary(ctx, controlcrypto.AuthModeEnroll, v1alpha1.ProcedureControlEnroll, raw)
	if err != nil {
		return nil, err
	}
	defer clear(respPT)
	return unwrapSingleCommandResult(respPT)
}

// FetchCert retrieves the node's quorum-signed SignedNodeCert using a fresh
// session-bound SignedNodeEndpoints (Seq=0) proof of possession, verifying the
// returned certificate against the client's verified ReplicaTrustBundle.
func (c *Client) FetchCert(ctx context.Context, mode controlcrypto.AuthMode, nodeID []byte) (*v1alpha1.SignedNodeCert, error) {
	for attempt := range 2 {
		sc, retry, err := c.fetchCertOnce(ctx, mode, nodeID)
		if err == nil {
			return sc, nil
		}
		if retry && attempt == 0 {
			continue
		}
		return nil, err
	}
	return nil, errors.New("client: FetchCert failed")
}

func (c *Client) fetchCertOnce(ctx context.Context, mode controlcrypto.AuthMode, nodeID []byte) (*v1alpha1.SignedNodeCert, bool, error) {
	sess, ep, err := c.ensureSession(ctx, mode)
	if err != nil {
		return nil, false, err
	}
	c.mu.Lock()
	privCopy := bytes.Clone(c.nodeSignPriv)
	suiteID := c.nodeSignSuite
	tb := c.verifiedTB
	c.mu.Unlock()

	pop, err := BuildFetchCertPoP(c.cfg.MeshID, nodeID, sess.SessionID(), suiteID, privCopy, c.nowFn().Unix())
	clear(privCopy)
	if err != nil {
		return nil, false, err
	}
	raw, err := pop.MarshalVT()
	if err != nil {
		return nil, false, err
	}
	ef, err := sess.SealC2S(v1alpha1.ProcedureControlFetchCert, raw)
	clear(raw)
	if err != nil {
		c.invalidateAndRotate(sess)
		return nil, true, err
	}
	rpcCli := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		ep.httpCli,
		ep.baseURL+v1alpha1.ProcedureControlFetchCert,
		connect.WithCodec(c.codec),
	)
	resp, err := rpcCli.CallUnary(ctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId:  ef.SessionID[:],
		Seq:        ef.Seq,
		Ciphertext: ef.Ciphertext,
	}))
	if err != nil {
		if shouldRetrySessionError(err) {
			c.invalidateAndRotate(sess)
			return nil, true, err
		}
		return nil, false, err
	}
	sc, err := c.verifyFetchedNodeCert(sess, ef.Seq, resp.Msg, tb, nodeID)
	return sc, false, err
}

func (c *Client) verifyFetchedNodeCert(
	sess *controlcrypto.Session,
	reqSeq uint64,
	msg *v1alpha1.EncryptedEnvelope,
	tb *cert.ReplicaTrustBundle,
	expectedNodeID []byte,
) (*v1alpha1.SignedNodeCert, error) {
	if len(msg.SessionId) != controlcrypto.SessionIDSize {
		return nil, controlcrypto.ErrInvalidSessionID
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], msg.SessionId)
	pt, err := sess.OpenS2CUnary(v1alpha1.ProcedureControlFetchCert, reqSeq, controlcrypto.EncryptedFrame{
		SessionID:  sid,
		Seq:        msg.Seq,
		Ciphertext: msg.Ciphertext,
	})
	if err != nil {
		return nil, err
	}
	var sc v1alpha1.SignedNodeCert
	uerr := sc.UnmarshalVT(pt)
	clear(pt)
	if uerr != nil {
		return nil, uerr
	}
	parsed, err := cert.NodeCertFromProto(&sc)
	if err != nil {
		return nil, err
	}
	if parsed.MeshID != c.cfg.MeshID || !bytes.Equal(parsed.NodeID[:], expectedNodeID) {
		return nil, cert.ErrMeshMismatch
	}
	if err := cert.VerifyNodeCert(parsed, tb, nil, c.nowFn().Unix()); err != nil {
		return nil, err
	}
	return &sc, nil
}

// SubmitBatch submits a ControlCommandBatch under AuthModeNode.
func (c *Client) SubmitBatch(ctx context.Context, batch *v1alpha1.ControlCommandBatch) (*v1alpha1.ControlCommandBatchReply, error) {
	if batch == nil {
		return nil, errors.New("client: nil ControlCommandBatch")
	}
	raw, err := batch.MarshalVT()
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	respPT, err := c.callEncryptedUnary(ctx, controlcrypto.AuthModeNode, v1alpha1.ProcedureControlSubmitBatch, raw)
	if err != nil {
		return nil, err
	}
	defer clear(respPT)
	var reply v1alpha1.ControlCommandBatchReply
	if err := reply.UnmarshalVT(respPT); err != nil {
		return nil, err
	}
	return &reply, nil
}

// LinearizableRead executes OpControlReadLinearizable under AuthModeNode.
func (c *Client) LinearizableRead(ctx context.Context) (*v1alpha1.LinearizableReadReply, error) {
	raw, err := (&v1alpha1.LinearizableReadRequest{MeshId: c.cfg.MeshID}).MarshalVT()
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	respPT, err := c.callEncryptedUnary(ctx, controlcrypto.AuthModeNode, v1alpha1.ProcedureControlLinearizableRead, raw)
	if err != nil {
		return nil, err
	}
	defer clear(respPT)
	var reply v1alpha1.LinearizableReadReply
	if err := reply.UnmarshalVT(respPT); err != nil {
		return nil, err
	}
	return &reply, nil
}

// UpdateEndpoints publishes self-signed NodeEndpoints under AuthModeNode.
func (c *Client) UpdateEndpoints(ctx context.Context, nodeID []byte, ep *v1alpha1.SignedNodeEndpoints) (*v1alpha1.ControlCommandResult, error) {
	if len(nodeID) != cert.NodeIDSize || ep == nil {
		return nil, errors.New("client: valid nodeID and SignedNodeEndpoints required")
	}
	batch := &v1alpha1.ControlCommandBatch{
		Atomic: true,
		Commands: []*v1alpha1.ControlCommand{{
			MeshId: c.cfg.MeshID,
			Body: &v1alpha1.ControlCommand_UpdateEndpoints{
				UpdateEndpoints: &v1alpha1.UpdateEndpointsCmd{
					NodeId:    bytes.Clone(nodeID),
					Endpoints: ep,
				},
			},
		}},
	}
	raw, err := batch.MarshalVT()
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	respPT, err := c.callEncryptedUnary(ctx, controlcrypto.AuthModeNode, v1alpha1.ProcedureControlUpdateEndpoints, raw)
	if err != nil {
		return nil, err
	}
	defer clear(respPT)
	return unwrapSingleCommandResult(respPT)
}

func unwrapSingleCommandResult(respPT []byte) (*v1alpha1.ControlCommandResult, error) {
	var reply v1alpha1.ControlCommandBatchReply
	if err := reply.UnmarshalVT(respPT); err != nil {
		return nil, err
	}
	if len(reply.Results) != 1 {
		return nil, fmt.Errorf("%w: got %d results", ErrEmptyReply, len(reply.Results))
	}
	return reply.Results[0], nil
}
