package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
)

const (
	syncMinBackoff = 250 * time.Millisecond
	syncMaxBackoff = 30 * time.Second
)

// ErrAntiRollback indicates a monotonic epoch or revision regression or equal-epoch payload substitution.
var ErrAntiRollback = errors.New("client: anti-rollback violation in MeshDelta")

// Watermarks tracks persistent monotonic anti-rollback watermarks and accepted
// body digests for a single mounted mesh.
type Watermarks struct {
	RootEpoch    uint64   `json:"rootEpoch"`
	PolicyEpoch  uint64   `json:"policyEpoch"`
	CRLEpoch     uint64   `json:"crlEpoch"`
	MeshRevision uint64   `json:"meshRevision"`
	PolicyDigest [64]byte `json:"policyDigest"`
	CRLDigest    [64]byte `json:"crlDigest"`
}

// VerifiedDelta wraps a MeshDelta after all cryptographic trust-bundle, CRL,
// policy-epoch, self-cert renewal, and anti-rollback checks have succeeded.
type VerifiedDelta struct {
	Raw          *v1alpha1.MeshDelta
	TrustBundle  *cert.ReplicaTrustBundle
	CRL          *cert.CRL
	PolicyEpoch  *cert.PolicyEpoch
	PolicyBody   *v1alpha1.PolicyEpochBody
	SelfCert     *cert.NodeCert
	RawSelfCert  *v1alpha1.SignedNodeCert
	Watermarks   Watermarks
	PinnedRootID uint16
	PinnedRoot   []byte
}

// DeltaHandler processes cryptographically verified SyncStream deltas.
type DeltaHandler interface {
	OnDelta(ctx context.Context, d VerifiedDelta) error
}

// DeltaHandlerFunc adapts a function to DeltaHandler.
type DeltaHandlerFunc func(ctx context.Context, d VerifiedDelta) error

func (f DeltaHandlerFunc) OnDelta(ctx context.Context, d VerifiedDelta) error {
	return f(ctx, d)
}

// RunSync maintains a reconnecting, mutually authenticated SyncStream until ctx
// is cancelled, verifying every MeshDelta against anti-rollback watermarks and
// quorum signatures before calling handler.
func (c *Client) RunSync(ctx context.Context, handler DeltaHandler) error {
	if handler == nil {
		return errors.New("client: DeltaHandler is required")
	}
	backoff := syncMinBackoff
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		receivedAny, err := c.runSyncOnce(ctx, handler)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if receivedAny {
			backoff = syncMinBackoff
		}
		if err != nil {
			c.logger.Warn("control sync stream disconnected", "mesh", c.cfg.MeshID, "err", err, "retryIn", backoff)
		}
		if !sleepWithJitter(ctx, backoff) {
			return ctx.Err()
		}
		backoff = min(backoff*2, syncMaxBackoff)
	}
}

func (c *Client) runSyncOnce(ctx context.Context, handler DeltaHandler) (bool, error) {
	sess, sc, stream, err := c.openSyncStream(ctx)
	if err != nil {
		return false, err
	}
	defer sc.Close()
	defer stream.Close()

	receivedAny := false
	for stream.Receive() {
		vd, commitFn, err := c.openAndVerifySyncDelta(sc, stream.Msg())
		if err != nil {
			c.invalidateAndRotate(sess)
			return receivedAny, err
		}
		receivedAny = true
		if herr := handler.OnDelta(ctx, vd); herr != nil {
			c.invalidateAndRotate(sess)
			return receivedAny, herr
		}
		commitFn()
	}
	if err := stream.Err(); err != nil {
		c.invalidateAndRotate(sess)
		return receivedAny, err
	}
	c.invalidateAndRotate(sess)
	return receivedAny, nil
}

func (c *Client) openSyncStream(ctx context.Context) (*controlcrypto.Session, *controlcrypto.StreamCipher, *connect.ServerStreamForClient[v1alpha1.EncryptedEnvelope], error) {
	sess, ep, err := c.ensureSession(ctx, controlcrypto.AuthModeNode)
	if err != nil {
		return nil, nil, nil, err
	}
	c.mu.Lock()
	wm := c.watermarks
	var nodeID []byte
	if c.parsedNodeCert != nil {
		nodeID = append([]byte(nil), c.parsedNodeCert.NodeID[:]...)
	}
	c.mu.Unlock()

	raw, err := (&v1alpha1.SyncStreamRequest{
		MeshId:           c.cfg.MeshID,
		NodeId:           nodeID,
		LastSeenRevision: wm.MeshRevision,
		KnownRootEpoch:   wm.RootEpoch,
		KnownPolicyEpoch: wm.PolicyEpoch,
		KnownCrlEpoch:    wm.CRLEpoch,
	}).MarshalVT()
	if err != nil {
		return nil, nil, nil, err
	}
	ef, err := sess.SealC2S(v1alpha1.ProcedureControlSyncStream, raw)
	clear(raw)
	if err != nil {
		c.invalidateAndRotate(sess)
		return nil, nil, nil, err
	}
	sc, err := sess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, ef.Seq)
	if err != nil {
		c.invalidateAndRotate(sess)
		return nil, nil, nil, err
	}
	streamCli := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		ep.httpCli,
		ep.baseURL+v1alpha1.ProcedureControlSyncStream,
		connect.WithCodec(c.codec),
	)
	stream, err := streamCli.CallServerStream(ctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId:  ef.SessionID[:],
		Seq:        ef.Seq,
		Ciphertext: ef.Ciphertext,
	}))
	if err != nil {
		sc.Close()
		c.invalidateAndRotate(sess)
		return nil, nil, nil, err
	}
	return sess, sc, stream, nil
}

func (c *Client) openAndVerifySyncDelta(sc *controlcrypto.StreamCipher, env *v1alpha1.EncryptedEnvelope) (VerifiedDelta, func(), error) {
	if len(env.SessionId) != controlcrypto.SessionIDSize {
		return VerifiedDelta{}, nil, controlcrypto.ErrInvalidSessionID
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], env.SessionId)
	pt, err := sc.Open(controlcrypto.EncryptedFrame{
		SessionID:  sid,
		Seq:        env.Seq,
		Ciphertext: env.Ciphertext,
	})
	if err != nil {
		return VerifiedDelta{}, nil, err
	}
	var delta v1alpha1.MeshDelta
	uerr := delta.UnmarshalVT(pt)
	clear(pt)
	if uerr != nil {
		return VerifiedDelta{}, nil, uerr
	}
	return c.verifyDelta(&delta)
}

type deltaVerifyState struct {
	wm         Watermarks
	curTB      *cert.ReplicaTrustBundle
	curRootPub []byte
	curRootID  uint16
	curNC      *cert.NodeCert
}

func (c *Client) snapshotDeltaVerifyState() deltaVerifyState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return deltaVerifyState{
		wm:         c.watermarks,
		curTB:      c.verifiedTB,
		curRootPub: c.pinnedRootPub,
		curRootID:  c.pinnedRootID,
		curNC:      c.parsedNodeCert,
	}
}

func (c *Client) verifyDelta(delta *v1alpha1.MeshDelta) (VerifiedDelta, func(), error) {
	if delta == nil || delta.MeshId != c.cfg.MeshID {
		return VerifiedDelta{}, nil, cert.ErrMeshMismatch
	}
	nowUnix := c.nowFn().Unix()
	st := c.snapshotDeltaVerifyState()
	if delta.MeshRevision < st.wm.MeshRevision {
		return VerifiedDelta{}, nil, fmt.Errorf("%w: mesh revision %d < %d", ErrAntiRollback, delta.MeshRevision, st.wm.MeshRevision)
	}

	vd := VerifiedDelta{
		Raw:          delta,
		PinnedRootID: st.curRootID,
		PinnedRoot:   st.curRootPub,
	}
	if err := c.verifyDeltaArtifacts(delta, &st, &vd, nowUnix); err != nil {
		return VerifiedDelta{}, nil, err
	}
	if delta.MeshRevision > st.wm.MeshRevision {
		st.wm.MeshRevision = delta.MeshRevision
	}
	vd.Watermarks = st.wm
	commitFn := func() {
		c.commitVerifiedDelta(delta, st, vd)
	}
	return vd, commitFn, nil
}

func (c *Client) verifyDeltaArtifacts(delta *v1alpha1.MeshDelta, st *deltaVerifyState, vd *VerifiedDelta, nowUnix int64) error {
	if delta.TrustBundle != nil {
		nextTB, body, err := cert.VerifyAndConvertTrustBundle(delta.TrustBundle, cert.TrustBundleVerifyParams{
			ExpectedMeshID:    c.cfg.MeshID,
			PinnedRootPub:     st.curRootPub,
			PinnedRootSuiteID: st.curRootID,
			MinRootEpoch:      st.wm.RootEpoch,
			NowUnix:           nowUnix,
		})
		if err != nil {
			return fmt.Errorf("client: verify delta trust bundle: %w", err)
		}
		st.curTB = nextTB
		st.curRootPub = body.RootPublicKey
		st.curRootID = uint16(body.RootSignSuiteId)
		st.wm.RootEpoch = body.RootEpoch
		vd.TrustBundle = nextTB
		vd.PinnedRoot = st.curRootPub
		vd.PinnedRootID = st.curRootID
	}
	if delta.Crl != nil {
		crl, err := verifyDeltaCRL(delta.Crl, st.curTB, &st.wm, nowUnix)
		if err != nil {
			return err
		}
		vd.CRL = crl
	}
	if delta.PolicyEpoch != nil {
		pe, body, err := verifyDeltaPolicyEpoch(delta.PolicyEpoch, st.curTB, &st.wm, nowUnix)
		if err != nil {
			return err
		}
		vd.PolicyEpoch = pe
		vd.PolicyBody = body
	}
	if delta.SelfCert != nil {
		nextNC, err := verifyDeltaSelfCert(delta.SelfCert, st.curNC, st.curTB, vd.CRL, nowUnix)
		if err != nil {
			return err
		}
		if nextNC != nil {
			vd.SelfCert = nextNC
			vd.RawSelfCert = delta.SelfCert.CloneVT()
		}
	}
	return nil
}

func (c *Client) commitVerifiedDelta(delta *v1alpha1.MeshDelta, st deltaVerifyState, vd VerifiedDelta) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.watermarks = st.wm
	if vd.TrustBundle != nil {
		c.verifiedTB = vd.TrustBundle
		c.rawTB = delta.TrustBundle.CloneVT()
		c.pinnedRootPub = append([]byte(nil), st.curRootPub...)
		c.pinnedRootID = st.curRootID
	}
	if vd.SelfCert != nil {
		c.parsedNodeCert = vd.SelfCert
		c.nodeCert = vd.RawSelfCert.CloneVT()
	}
}

func verifyDeltaCRL(sc *v1alpha1.SignedCRL, tb *cert.ReplicaTrustBundle, wm *Watermarks, nowUnix int64) (*cert.CRL, error) {
	crl, err := cert.CRLFromProto(sc)
	if err != nil {
		return nil, fmt.Errorf("client: parse delta CRL: %w", err)
	}
	if err := cert.VerifyCRL(crl, tb, nowUnix); err != nil {
		return nil, fmt.Errorf("client: verify delta CRL: %w", err)
	}
	digest := sha512.Sum512(crl.RawProtoBody())
	if crl.CRLEpoch < wm.CRLEpoch {
		return nil, fmt.Errorf("%w: CRL epoch %d < %d", ErrAntiRollback, crl.CRLEpoch, wm.CRLEpoch)
	}
	if crl.CRLEpoch == wm.CRLEpoch && wm.CRLDigest != ([64]byte{}) && digest != wm.CRLDigest {
		return nil, fmt.Errorf("%w: CRL epoch %d digest substitution", ErrAntiRollback, crl.CRLEpoch)
	}
	wm.CRLEpoch = crl.CRLEpoch
	wm.CRLDigest = digest
	return crl, nil
}

func verifyDeltaPolicyEpoch(
	sp *v1alpha1.SignedPolicyEpoch,
	tb *cert.ReplicaTrustBundle,
	wm *Watermarks,
	nowUnix int64,
) (*cert.PolicyEpoch, *v1alpha1.PolicyEpochBody, error) {
	pe, body, err := cert.PolicyEpochFromProto(sp)
	if err != nil {
		return nil, nil, fmt.Errorf("client: parse delta PolicyEpoch: %w", err)
	}
	if err := cert.VerifyPolicyEpoch(pe, tb, nowUnix); err != nil {
		return nil, nil, fmt.Errorf("client: verify delta PolicyEpoch: %w", err)
	}
	digest := sha512.Sum512(pe.RawProtoBody())
	if pe.Epoch < wm.PolicyEpoch {
		return nil, nil, fmt.Errorf("%w: policy epoch %d < %d", ErrAntiRollback, pe.Epoch, wm.PolicyEpoch)
	}
	if pe.Epoch == wm.PolicyEpoch && wm.PolicyDigest != ([64]byte{}) && digest != wm.PolicyDigest {
		return nil, nil, fmt.Errorf("%w: policy epoch %d digest substitution", ErrAntiRollback, pe.Epoch)
	}
	wm.PolicyEpoch = pe.Epoch
	wm.PolicyDigest = digest
	return pe, body, nil
}

func verifyDeltaSelfCert(
	sc *v1alpha1.SignedNodeCert,
	curNC *cert.NodeCert,
	tb *cert.ReplicaTrustBundle,
	crl *cert.CRL,
	nowUnix int64,
) (*cert.NodeCert, error) {
	nextNC, err := cert.NodeCertFromProto(sc)
	if err != nil {
		return nil, fmt.Errorf("client: parse delta SelfCert: %w", err)
	}
	if curNC != nil && nextNC.Serial == curNC.Serial {
		sameBody := nextNC.NodeID == curNC.NodeID &&
			nextNC.IdentitySuiteID == curNC.IdentitySuiteID &&
			bytes.Equal(nextNC.IdentityPubKey, curNC.IdentityPubKey) &&
			nextNC.IVNPDestHash == curNC.IVNPDestHash &&
			bytes.Equal(nextNC.RawProtoBody(), curNC.RawProtoBody())
		if sameBody {
			if err := cert.VerifyNodeCert(nextNC, tb, crl, nowUnix); err != nil {
				return nil, fmt.Errorf("client: verify delta SelfCert: %w", err)
			}
			// Identical cert on FullResync is a verified no-op.
			return nil, nil
		}
	}
	if curNC != nil {
		if err := cert.VerifyNodeCertRenewal(curNC, nextNC, tb, crl, nowUnix); err != nil {
			return nil, fmt.Errorf("client: verify SelfCert renewal: %w", err)
		}
		return nextNC, nil
	}
	if err := cert.VerifyNodeCert(nextNC, tb, crl, nowUnix); err != nil {
		return nil, fmt.Errorf("client: verify SelfCert: %w", err)
	}
	return nextNC, nil
}

func sleepWithJitter(ctx context.Context, base time.Duration) bool {
	var b [4]byte
	_, _ = rand.Read(b[:])
	jitterFrac := float64(binary.BigEndian.Uint32(b[:])) / float64(^uint32(0))
	delay := base + time.Duration(jitterFrac*float64(base/4))
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
