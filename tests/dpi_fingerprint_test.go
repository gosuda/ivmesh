package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"gosuda.org/ivnp"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/server"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

type dpiProbeSpec struct {
	name    string
	payload []byte
}

func dpiActiveProbes(t *testing.T) []dpiProbeSpec {
	t.Helper()
	randPayload := make([]byte, 64)
	if _, err := rand.Read(randPayload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	// Minimal TLS ClientHello record: header (5) + handshake (4) + version (2) +
	// random (32) + session_id_len (1) + cipher_suites (4) + compression (2) + ext_len (2).
	fakeClientHello := []byte{
		0x16, 0x03, 0x01, 0x00, 0x2f,
		0x01, 0x00, 0x00, 0x2b,
		0x03, 0x03,
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
		0x00,
		0x00, 0x02, 0x13, 0x01,
		0x01, 0x00,
		0x00, 0x00,
	}
	return []dpiProbeSpec{
		{
			name:    "http-get",
			payload: []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		},
		{
			name:    "fake-tls-client-hello",
			payload: fakeClientHello,
		},
		{
			name:    "random-64",
			payload: randPayload,
		},
	}
}

func dpiSendTCPProbe(addr string, payload []byte, readWindow time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetWriteDeadline(time.Now().Add(readWindow))
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(readWindow))

	var out []byte
	buf := make([]byte, 1024)
	for len(out) < 4096 {
		n, rerr := conn.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if rerr != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, rerr
		}
	}
	return out, nil
}

func dpiFindLeakBanner(raw []byte) (string, bool) {
	lower := strings.ToLower(string(raw))
	for _, token := range []string{"http/1.", "connect", "ivmesh"} {
		if strings.Contains(lower, token) {
			return token, true
		}
	}
	return "", false
}

type dpiControlFixture struct {
	sm       *statemachine.StateMachine
	ctrl     *server.ControlServer
	meshID   string
	nodeID   []byte
	nodeCert *v1alpha1.SignedNodeCert
	nodePriv []byte
	repPub   []byte
	cleanup  func()
}

func newDPIControlFixture(t *testing.T, meshID string) *dpiControlFixture {
	t.Helper()
	sm, err := statemachine.New(statemachine.Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("statemachine.New: %v", err)
	}

	var opMu sync.Mutex
	var opCounter uint64
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	submitFn := func(_ context.Context, op protocol.Operation, body []byte) ([]byte, error) {
		opMu.Lock()
		defer opMu.Unlock()
		opCounter++
		n, cerr := sm.Commit(replication.CommitInput{
			Operation: op,
			Body:      body,
			Timestamp: uint64(time.Now().UnixNano()),
			Op:        protocol.Op(opCounter),
		}, 0, replyBuf)
		if cerr != nil {
			return nil, cerr
		}
		out := make([]byte, n)
		copy(out, replyBuf[:n])
		return out, nil
	}

	sigSuite := sign.Default()
	voting := make([]*v1alpha1.SignedReplicaCert, 3)
	caPrivs := make([][]byte, 3)
	caIDs := make([][]byte, 3)
	for i := range 3 {
		pub, priv, gerr := sigSuite.GenerateKey(rand.Reader)
		if gerr != nil {
			sm.Close()
			t.Fatalf("replica CA GenerateKey: %v", gerr)
		}
		rid := []byte(fmt.Sprintf("dpi-rep-%d", i))
		cb, merr := (&v1alpha1.ReplicaCertBody{
			MeshId:        meshID,
			ReplicaId:     rid,
			SignSuiteId:   uint32(sigSuite.ID()),
			PublicKey:     pub,
			CanSignCa:     true,
			NotBeforeUnix: 0,
			NotAfterUnix:  1 << 40,
			Serial:        uint64(i + 1),
		}).MarshalVT()
		if merr != nil {
			sm.Close()
			t.Fatalf("MarshalVT ReplicaCertBody: %v", merr)
		}
		voting[i] = &v1alpha1.SignedReplicaCert{BodyBytes: cb}
		caPrivs[i] = priv
		caIDs[i] = rid
	}
	tbBody, err := (&v1alpha1.ReplicaTrustBundleBody{
		MeshId:                   meshID,
		RootEpoch:                1,
		RequiredQuorum:           2,
		RootSignSuiteId:          uint32(sigSuite.ID()),
		ActiveVotingReplicaCerts: voting,
	}).MarshalVT()
	if err != nil {
		sm.Close()
		t.Fatalf("MarshalVT ReplicaTrustBundleBody: %v", err)
	}
	trustBundle := &v1alpha1.SignedReplicaTrustBundle{BodyBytes: tbBody}

	pakHashSum := sha512.Sum512([]byte("dpi-probe-enroll-pak"))
	pakHash := pakHashSum[:]
	nodePub, nodePriv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		sm.Close()
		t.Fatalf("node GenerateKey: %v", err)
	}
	repPub, repPriv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		sm.Close()
		t.Fatalf("control replica GenerateKey: %v", err)
	}
	nodeID := bytes.Repeat([]byte{0x42}, 16)

	initBatch, err := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: bytes.Repeat([]byte{0x01}, 16),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.241.0.0/16"},
						TrustBundle: trustBundle,
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{0x02}, 16),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
					CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
						KeyHash:       pakHash,
						CreatedBy:     "admin",
						Reusable:      false,
						ExpiresAtNano: time.Now().Add(time.Hour).UnixNano(),
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{0x03}, 16),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              nodeID,
						Hostname:            "dpi-node-1",
						IdentitySignSuiteId: uint32(sigSuite.ID()),
						IdentityPubKey:      nodePub,
						PreAuthKeyHash:      pakHash,
						LeaseTtlSeconds:     3600,
					},
				},
			},
		},
	}).MarshalVT()
	if err != nil {
		sm.Close()
		t.Fatalf("MarshalVT initBatch: %v", err)
	}
	if _, err := submitFn(context.Background(), statemachine.OpControlBatch, initBatch); err != nil {
		sm.Close()
		t.Fatalf("init control batch commit: %v", err)
	}

	certBody, err := (&v1alpha1.NodeCertBody{
		MeshId:              meshID,
		NodeId:              nodeID,
		IdentitySignSuiteId: uint32(sigSuite.ID()),
		IdentityPubKey:      nodePub,
		NotBeforeUnix:       time.Now().Add(-time.Minute).Unix(),
		NotAfterUnix:        time.Now().Add(time.Hour).Unix(),
		Serial:              1,
	}).MarshalVT()
	if err != nil {
		sm.Close()
		t.Fatalf("MarshalVT NodeCertBody: %v", err)
	}
	digest := sha512.Sum512(certBody)
	sigs := make([]*v1alpha1.QuorumSignature, 0, 2)
	for i := range 2 {
		sig, serr := sigSuite.Sign(rand.Reader, caPrivs[i], digest[:])
		if serr != nil {
			sm.Close()
			t.Fatalf("sign NodeCert: %v", serr)
		}
		sigs = append(sigs, &v1alpha1.QuorumSignature{
			SignerReplicaId: caIDs[i],
			SignSuiteId:     uint32(sigSuite.ID()),
			Signature:       sig,
		})
	}
	nodeCert := &v1alpha1.SignedNodeCert{
		BodyBytes:        certBody,
		QuorumSignatures: sigs,
	}

	freshness := statemachine.NewStandbyFreshness(5*time.Second, 64)
	freshness.ObservePrimaryFrame()
	ctrl, err := server.NewControlServer(server.Config{
		StateMachine: sm,
		Submit:       submitFn,
		Freshness:    freshness,
		ReplicaSnapshot: func() replication.ReplicaSnapshot {
			return replication.ReplicaSnapshot{Status: replication.StatusNormal}
		},
		ReplicaMetrics: func() replication.ReplicaMetricSnapshot {
			return replication.ReplicaMetricSnapshot{FaultDetectorLevel: 0}
		},
		IsPrimary:          func() bool { return true },
		ReplicaSignSuiteID: sigSuite.ID(),
		ReplicaSignPrivKey: repPriv,
	})
	if err != nil {
		sm.Close()
		t.Fatalf("NewControlServer: %v", err)
	}

	return &dpiControlFixture{
		sm:       sm,
		ctrl:     ctrl,
		meshID:   meshID,
		nodeID:   nodeID,
		nodeCert: nodeCert,
		nodePriv: nodePriv,
		repPub:   repPub,
		cleanup: func() {
			ctrl.CloseSessions()
			sm.Close()
		},
	}
}

func startDPIVeilNode(t *testing.T, ctx context.Context, opts engine.IVNPOptions) (*ivnp.Router, *ivnp.Destination, func()) {
	t.Helper()
	rCfg, err := engine.BuildIVNPRouterConfig(opts)
	if err != nil {
		t.Fatalf("BuildIVNPRouterConfig: %v", err)
	}
	router, err := ivnp.NewRouter(ctx, rCfg)
	if err != nil {
		t.Fatalf("ivnp.NewRouter: %v", err)
	}
	dCfg := engine.BuildIVNPDestinationConfig(opts, nil)
	dest, err := router.NewDestination(ctx, dCfg)
	if err != nil {
		_ = router.Close()
		t.Fatalf("router.NewDestination: %v", err)
	}
	cleanup := func() {
		_ = dest.Close()
		_ = router.Close()
	}
	return router, dest, cleanup
}

func dpiControlHandshake(
	t *testing.T,
	ctx context.Context,
	httpClient *http.Client,
	fx *dpiControlFixture,
) (*controlcrypto.Session, [controlcrypto.SessionIDSize]byte) {
	t.Helper()
	const baseURL = "http://ivmesh-control.internal"
	codecOpt := connect.WithCodec(v1alpha1.VTProtoCodec{})

	k := kem.Default()
	s := sign.Default()
	eKP, err := k.GenerateKeySplit(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeySplit: %v", err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read nonce: %v", err)
	}
	cSig, err := s.Sign(rand.Reader, fx.nodePriv, simCtrlClientSignBytes(fx.meshID, nonce, eKP.PubClassical, eKP.PubPQ))
	if err != nil {
		t.Fatalf("client Sign: %v", err)
	}

	hsClient := connect.NewClient[v1alpha1.ControlHandshakeRequest, v1alpha1.ControlHandshakeResponse](
		httpClient,
		baseURL+v1alpha1.ProcedureControlAuthHandshake,
		codecOpt,
	)
	hsResp, err := hsClient.CallUnary(ctx, connect.NewRequest(&v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE,
		MeshId:            fx.meshID,
		KemSuiteId:        uint32(k.ID()),
		OfferedAeads:      []uint32{uint32(v1alpha1.AEADSuiteAES256GCM)},
		EphemPubClassical: eKP.PubClassical,
		EphemPubPq:        eKP.PubPQ,
		ClientNonce:       nonce,
		NodeCert:          fx.nodeCert,
		ClientSignature:   cSig,
	}))
	if err != nil {
		t.Fatalf("ControlAuthService.Handshake over Veil: %v", err)
	}
	ssC, ssPQ, err := k.DecapsulateSplit(eKP.PrivClassical, eKP.PrivPQ, hsResp.Msg.CiphertextClassical, hsResp.Msg.CiphertextPq)
	if err != nil {
		t.Fatalf("DecapsulateSplit: %v", err)
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], hsResp.Msg.SessionId)
	if !s.Verify(fx.repPub, simCtrlReplicaSignBytes(fx.meshID, sid, nonce, hsResp.Msg.CiphertextClassical, hsResp.Msg.CiphertextPq), hsResp.Msg.ReplicaSignature) {
		t.Fatal("replica signature verification failed over Veil")
	}
	ms := simDeriveCtrlMasterSecret(simCtrlSecretInput{
		meshID:      fx.meshID,
		sessionID:   sid,
		kemSuiteID:  k.ID(),
		aeadSuiteID: uint16(hsResp.Msg.SelectedAead),
		clientNonce: nonce,
		ssC:         ssC,
		ssPQ:        ssPQ,
	})
	sess, err := controlcrypto.NewSession(sid, uint16(hsResp.Msg.SelectedAead), ms, controlcrypto.AuthModeNode, false)
	if err != nil {
		t.Fatalf("controlcrypto.NewSession: %v", err)
	}
	return sess, sid
}

func dpiHandshakeAndSyncStream(
	t *testing.T,
	ctx context.Context,
	httpClient *http.Client,
	fx *dpiControlFixture,
) {
	t.Helper()
	const baseURL = "http://ivmesh-control.internal"
	codecOpt := connect.WithCodec(v1alpha1.VTProtoCodec{})

	sess, sid := dpiControlHandshake(t, ctx, httpClient, fx)
	defer sess.Close()

	streamClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		httpClient,
		baseURL+v1alpha1.ProcedureControlSyncStream,
		codecOpt,
	)
	subReqBytes, err := (&v1alpha1.SyncStreamRequest{MeshId: fx.meshID, NodeId: fx.nodeID}).MarshalVT()
	if err != nil {
		t.Fatalf("MarshalVT SyncStreamRequest: %v", err)
	}
	efSub, err := sess.SealC2S(v1alpha1.ProcedureControlSyncStream, subReqBytes)
	if err != nil {
		t.Fatalf("SealC2S SyncStreamRequest: %v", err)
	}
	sc, err := sess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, efSub.Seq)
	if err != nil {
		t.Fatalf("OpenStreamCipher: %v", err)
	}
	defer sc.Close()

	sCtx, sCancel := context.WithTimeout(ctx, 10*time.Second)
	defer sCancel()
	stream, err := streamClient.CallServerStream(sCtx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId:  efSub.SessionID[:],
		Seq:        efSub.Seq,
		Ciphertext: efSub.Ciphertext,
	}))
	if err != nil {
		t.Fatalf("SyncStream CallServerStream over Veil: %v", err)
	}
	defer stream.Close()

	if !stream.Receive() {
		t.Fatalf("expected initial MeshDelta on Veil SyncStream, err=%v", stream.Err())
	}
	msg := stream.Msg()
	ptDelta, err := sc.Open(controlcrypto.EncryptedFrame{
		SessionID:  sid,
		Seq:        msg.Seq,
		Ciphertext: msg.Ciphertext,
	})
	if err != nil {
		t.Fatalf("sc.Open MeshDelta: %v", err)
	}
	var delta v1alpha1.MeshDelta
	if err := delta.UnmarshalVT(ptDelta); err != nil {
		t.Fatalf("UnmarshalVT MeshDelta: %v", err)
	}
	if !delta.FullResync || len(delta.NodesAdded) != 1 || !bytes.Equal(delta.NodesAdded[0].NodeId, fx.nodeID) {
		t.Fatalf("unexpected SyncStream delta: full=%v nodes=%d", delta.FullResync, len(delta.NodesAdded))
	}
}

func runDPIActiveProbeComparison(t *testing.T, plainAddr, veilAddr string) {
	t.Helper()
	probes := dpiActiveProbes(t)
	const probeReadWindow = 500 * time.Millisecond
	plainHTTPBanners := 0
	veilLeakBanners := 0

	t.Log("Active probe Before (plain TCP) vs After (Veil VTLS TCP bind port):")
	for _, p := range probes {
		plainResp, plainErr := dpiSendTCPProbe(plainAddr, p.payload, probeReadWindow)
		plainBanner, plainLeak := dpiFindLeakBanner(plainResp)
		if plainLeak {
			plainHTTPBanners++
		}
		if p.name == "http-get" {
			if !strings.Contains(string(plainResp), "HTTP/1.") ||
				(!strings.Contains(string(plainResp), " 400 ") && !strings.Contains(string(plainResp), " 404 ")) {
				t.Fatalf("expected plain TCP HTTP/1.x 400/404 response to %s, got err=%v bytes=%q", p.name, plainErr, string(plainResp))
			}
		}

		veilResp, veilErr := dpiSendTCPProbe(veilAddr, p.payload, probeReadWindow)
		veilBanner, veilLeak := dpiFindLeakBanner(veilResp)
		if veilLeak {
			veilLeakBanners++
			t.Errorf("Veil outer VTLS port leaked banner %q for probe %s: %q", veilBanner, p.name, string(veilResp))
		}
		t.Logf("  probe=%-22s plainBytes=%-4d plainLeak=%-5v(%s) plainErr=%v | veilBytes=%-4d veilLeak=%-5v veilErr=%v",
			p.name, len(plainResp), plainLeak, plainBanner, plainErr, len(veilResp), veilLeak, veilErr)
	}
	if plainHTTPBanners == 0 {
		t.Fatal("expected plain TCP baseline to leak at least one HTTP/1.x banner")
	}
	if veilLeakBanners != 0 {
		t.Fatalf("expected zero leaked banners on Veil outer VTLS port, got %d", veilLeakBanners)
	}
}

func verifyDPIVeilClientControlSession(
	t *testing.T,
	ctx context.Context,
	srvRouter *ivnp.Router,
	srvDest *ivnp.Destination,
	fx *dpiControlFixture,
	cliOpts engine.IVNPOptions,
) {
	t.Helper()
	srvRI, err := srvRouter.ExportLocalRouterInfo(engine.IVNPNetworkHandle)
	if err != nil {
		t.Fatalf("srvRouter.ExportLocalRouterInfo: %v", err)
	}
	cliOpts.BootstrapRouterInfos = [][]byte{srvRI}
	cliRouter, cliDest, stopCli := startDPIVeilNode(t, ctx, cliOpts)
	defer stopCli()

	cliRI, err := cliRouter.ExportLocalRouterInfo(engine.IVNPNetworkHandle)
	if err != nil {
		t.Fatalf("cliRouter.ExportLocalRouterInfo: %v", err)
	}
	if _, err := srvRouter.ImportRouterInfo(ctx, engine.IVNPNetworkHandle, cliRI); err != nil {
		t.Fatalf("srvRouter.ImportRouterInfo: %v", err)
	}
	if _, err := cliRouter.ImportRouterInfo(ctx, engine.IVNPNetworkHandle, srvRI); err != nil {
		t.Fatalf("cliRouter.ImportRouterInfo: %v", err)
	}

	wCtx, wCancel := context.WithTimeout(ctx, 15*time.Second)
	defer wCancel()
	if err := srvDest.WaitReady(wCtx); err != nil {
		t.Fatalf("srvDest.WaitReady: %v", err)
	}
	if err := cliDest.WaitReady(wCtx); err != nil {
		t.Fatalf("cliDest.WaitReady: %v", err)
	}

	httpClient, err := server.NewIVNPHTTPClient(cliDest, srvDest.B32())
	if err != nil {
		t.Fatalf("server.NewIVNPHTTPClient: %v", err)
	}
	dpiHandshakeAndSyncStream(t, ctx, httpClient, fx)
}

func TestDPIControlPlaneActiveProbeBeforeVsAfter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	fx := newDPIControlFixture(t, "dpi-ctrl-probe")
	defer fx.cleanup()

	// Before baseline: plain TCP ConnectRPC ControlServer listener.
	plainLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("plain TCP listen: %v", err)
	}
	plainSrv := &http.Server{Handler: fx.ctrl.Handler()}
	plainErrCh := make(chan error, 1)
	go func() {
		plainErrCh <- plainSrv.Serve(plainLn)
	}()
	defer func() {
		_ = plainSrv.Close()
		_ = plainLn.Close()
		<-plainErrCh
	}()

	// After: Veil-only ControlServer.ServeIVNP listener on loopback VTLS port.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srvBind := reserveTCP(t)
	cliBind := reserveTCP(t)
	srvID, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(server): %v", err)
	}
	defer srvID.ReleaseSensitive()
	cliID, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(client): %v", err)
	}
	defer cliID.ReleaseSensitive()

	const (
		meshID = "dpi-ctrl-probe"
		netID  = uint32(121)
	)
	partSecret := []byte("dpi-ctrl-probe-partition-secret")

	baseOpts := engine.IVNPOptions{
		MeshID:          meshID,
		NetID:           netID,
		PartitionSecret: partSecret,
		Mode:            engine.ModeDirectZeroHop,
		Profile:         engine.ProfileDesktop,
		IsRelay:         true,
		EnableVTLS:      true,
		DisableVQUIC:    true,
		VTLSSNIs:        []string{"fonts.gstatic.com"},
		Logger:          logger,
	}
	srvOpts := baseOpts
	srvOpts.Identity = srvID
	srvOpts.VTLSBind = srvBind
	srvOpts.VTLSAdvertised = srvBind
	srvRouter, srvDest, stopSrv := startDPIVeilNode(t, ctx, srvOpts)
	defer stopSrv()

	ivnpCtx, ivnpCancel := context.WithCancel(ctx)
	ivnpErrCh := make(chan error, 1)
	go func() {
		ivnpErrCh <- fx.ctrl.ServeIVNP(ivnpCtx, srvDest)
	}()
	defer func() {
		ivnpCancel()
		if serr := <-ivnpErrCh; serr != nil {
			t.Errorf("ServeIVNP exited with error: %v", serr)
		}
	}()

	// Give ServeIVNP a brief moment to register its listener on port 443.
	time.Sleep(50 * time.Millisecond)

	runDPIActiveProbeComparison(t, plainLn.Addr().String(), srvBind.String())

	// Authenticated Veil client completes Cat-5 Handshake + live SyncStream over IVNP.
	cliOpts := baseOpts
	cliOpts.Identity = cliID
	cliOpts.VTLSBind = cliBind
	cliOpts.VTLSAdvertised = cliBind
	verifyDPIVeilClientControlSession(t, ctx, srvRouter, srvDest, fx, cliOpts)
	t.Log("Authenticated Veil client completed Cat-5 ControlAuthService.Handshake and live SyncStream")
}

type dpiWireMetrics struct {
	packets        int
	totalBytes     int
	min            int
	p25            int
	p50            int
	p75            int
	p95            int
	max            int
	uniqueLengths  int
	shannonEntropy float64
}

type dpiUDPTap struct {
	tapA      *net.UDPConn
	tapB      *net.UDPConn
	addrA     netip.AddrPort
	addrB     netip.AddrPort
	bindA     *net.UDPAddr
	bindB     *net.UDPAddr
	recording atomic.Bool

	mu         sync.Mutex
	lengths    []int
	dirALens   []int
	dirBLens   []int
	initials   [][]byte
	byteCounts [256]uint64
	totalBytes uint64

	wg sync.WaitGroup
}

func newDPIUDPTap(t *testing.T, bindA, bindB netip.AddrPort) *dpiUDPTap {
	t.Helper()
	tapA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen tapA: %v", err)
	}
	tapB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = tapA.Close()
		t.Fatalf("listen tapB: %v", err)
	}
	tap := &dpiUDPTap{
		tapA:  tapA,
		tapB:  tapB,
		addrA: tapA.LocalAddr().(*net.UDPAddr).AddrPort(),
		addrB: tapB.LocalAddr().(*net.UDPAddr).AddrPort(),
		bindA: net.UDPAddrFromAddrPort(bindA),
		bindB: net.UDPAddrFromAddrPort(bindB),
	}
	tap.wg.Add(2)
	// tapA is A's advertised address: packets arriving here are B -> A,
	// forwarded from tapB so A observes B's address as tapB.
	go tap.pump(tapA, tapB, tap.bindA, false)
	// tapB is B's advertised address: packets arriving here are A -> B,
	// forwarded from tapA so B observes A's address as tapA.
	go tap.pump(tapB, tapA, tap.bindB, true)
	return tap
}

func (tap *dpiUDPTap) recordPacket(pkt []byte, isAtoB bool) {
	// Capture client QUIC v1 Long Header Initial packets (Fixed Bit=1, type=0x00,
	// 8 B DCID, 0 B SCID) regardless of which peer dialed first.
	if len(pkt) >= 15 && pkt[0]&0xc0 == 0xc0 && (pkt[0]&0x30)>>4 == 0x00 && pkt[5] == 8 && pkt[14] == 0 {
		tap.mu.Lock()
		if len(tap.initials) < 8 {
			tap.initials = append(tap.initials, append([]byte(nil), pkt...))
		}
		tap.mu.Unlock()
	}
	if !tap.recording.Load() {
		return
	}
	tap.mu.Lock()
	tap.lengths = append(tap.lengths, len(pkt))
	if isAtoB {
		tap.dirALens = append(tap.dirALens, len(pkt))
	} else {
		tap.dirBLens = append(tap.dirBLens, len(pkt))
	}
	tap.totalBytes += uint64(len(pkt))
	for _, b := range pkt {
		tap.byteCounts[b]++
	}
	tap.mu.Unlock()
}

func (tap *dpiUDPTap) pump(in, out *net.UDPConn, dst *net.UDPAddr, isAtoB bool) {
	defer tap.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, _, err := in.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n > 0 {
			tap.recordPacket(buf[:n], isAtoB)
			_, _ = out.WriteToUDP(buf[:n], dst)
		}
	}
}

func (tap *dpiUDPTap) setRecording(on bool) {
	tap.recording.Store(on)
}

func (tap *dpiUDPTap) close() {
	tap.recording.Store(false)
	_ = tap.tapA.Close()
	_ = tap.tapB.Close()
	tap.wg.Wait()
}

func dpiPercentile(sorted []int, pct float64) int {
	if len(sorted) == 0 {
		return 0
	}
	idx := max(int(math.Ceil(pct/100.0*float64(len(sorted))))-1, 0)
	idx = min(idx, len(sorted)-1)
	return sorted[idx]
}

func (tap *dpiUDPTap) metrics() dpiWireMetrics {
	tap.mu.Lock()
	lens := append([]int(nil), tap.lengths...)
	counts := tap.byteCounts
	total := tap.totalBytes
	tap.mu.Unlock()

	if len(lens) == 0 || total == 0 {
		return dpiWireMetrics{}
	}
	slices.Sort(lens)
	uniq := make(map[int]struct{}, len(lens))
	for _, l := range lens {
		uniq[l] = struct{}{}
	}
	var entropy float64
	inv := 1.0 / float64(total)
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		entropy -= p * math.Log2(p)
	}
	return dpiWireMetrics{
		packets:        len(lens),
		totalBytes:     int(total),
		min:            lens[0],
		p25:            dpiPercentile(lens, 25),
		p50:            dpiPercentile(lens, 50),
		p75:            dpiPercentile(lens, 75),
		p95:            dpiPercentile(lens, 95),
		max:            lens[len(lens)-1],
		uniqueLengths:  len(uniq),
		shannonEntropy: entropy,
	}
}

type dpiWireNodeSpec struct {
	meshID         string
	netID          uint32
	partSecret     []byte
	disablePadding bool
	vquicFallback  string
	id             *ivnp.Identity
	bind           netip.AddrPort
	advertised     netip.AddrPort
	dev            *device.ChannelPacketDevice
	nodeCert       *cert.NodeCert
	nodePriv       []byte
	trustBundle    *cert.ReplicaTrustBundle
	policy         *acl.CompiledPolicy
	mountedCIDRs   []netip.Prefix
	logger         *slog.Logger
}

func startDPIWireEngine(t *testing.T, ctx context.Context, spec dpiWireNodeSpec) *engine.Engine {
	t.Helper()
	eng, err := engine.New(ctx, engine.EngineConfig{
		IVNP: engine.IVNPOptions{
			MeshID:               spec.meshID,
			NetID:                spec.netID,
			PartitionSecret:      spec.partSecret,
			Mode:                 engine.ModeDirectZeroHop,
			Profile:              engine.ProfileDesktop,
			IsRelay:              true,
			Identity:             spec.id,
			EnableVQUIC:          true,
			DisableVTLS:          true,
			DisableRecordPadding: spec.disablePadding,
			VQUICBind:            spec.bind,
			VQUICAdvertised:      spec.advertised,
			VQUICSNIs:            []string{"fonts.gstatic.com"},
			VQUICFallbackAddr:    spec.vquicFallback,
			Logger:               spec.logger,
		},
		Device: spec.dev,
		Handshake: handshake.Config{
			MeshID:         spec.meshID,
			KEMSuiteID:     kem.SuiteP521MLKEM1024,
			OfferedAEADs:   []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305},
			PreferredAEADs: []uint16{aead.SuiteAES256GCM},
			LocalCert:      spec.nodeCert,
			LocalPrivKey:   spec.nodePriv,
			TrustBundle:    spec.trustBundle,
		},
		Policy:       spec.policy,
		LocalContext: cryptokey.LocalContext{MountedMeshCIDRs: spec.mountedCIDRs},
		Logger:       spec.logger,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng
}

type dpiWireCaptureEndpoints struct {
	devA *device.ChannelPacketDevice
	devB *device.ChannelPacketDevice
	ipA4 netip.Addr
	ipB4 netip.Addr
	tap  *dpiUDPTap
}

func runDPIWireWarmupAndCapture(t *testing.T, ctx context.Context, ep dpiWireCaptureEndpoints) {
	t.Helper()
	sendOne := func(src, dst *device.ChannelPacketDevice, pkt []byte, timeout time.Duration, label string) {
		if err := src.InjectOutbound(ctx, pkt); err != nil {
			t.Fatalf("%s InjectOutbound: %v", label, err)
		}
		rCtx, rCancel := context.WithTimeout(ctx, timeout)
		got, err := dst.ReceiveInbound(rCtx)
		rCancel()
		if err != nil || !bytes.Equal(got, pkt) {
			t.Fatalf("%s ReceiveInbound: err=%v len=%d", label, err, len(got))
		}
	}

	sendOne(ep.devA, ep.devB, buildPerfIPv4UDP(ep.ipA4, ep.ipB4, 41000, 9100, bytes.Repeat([]byte{0x11}, 64)), 15*time.Second, "warmup A->B")
	sendOne(ep.devB, ep.devA, buildPerfIPv4UDP(ep.ipB4, ep.ipA4, 9100, 41000, bytes.Repeat([]byte{0x22}, 64)), 10*time.Second, "warmup B->A")

	const rounds = 64
	pktA := buildPerfIPv4UDP(ep.ipA4, ep.ipB4, 42000, 9100, bytes.Repeat([]byte{0x5a}, 320))
	pktB := buildPerfIPv4UDP(ep.ipB4, ep.ipA4, 9100, 42000, bytes.Repeat([]byte{0xa5}, 320))

	ep.tap.setRecording(true)
	for i := range rounds {
		sendOne(ep.devA, ep.devB, pktA, 5*time.Second, fmt.Sprintf("round %d A->B", i))
		sendOne(ep.devB, ep.devA, pktB, 5*time.Second, fmt.Sprintf("round %d B->A", i))
	}
	ep.tap.setRecording(false)
}

func captureDPILiveVeilWire(t *testing.T, ctx context.Context, meshID string, netID uint32, disablePadding bool) dpiWireMetrics {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := newPerfTestCA(t, meshID)

	idA, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(A): %v", err)
	}
	defer idA.ReleaseSensitive()
	idB, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity(B): %v", err)
	}
	defer idB.ReleaseSensitive()

	nodeIDA := [16]byte{0x21, 0x22, 0x23, 0x24}
	nodeIDB := [16]byte{0x31, 0x32, 0x33, 0x34}
	ipA4 := netip.MustParseAddr("10.242.0.10")
	ipB4 := netip.MustParseAddr("10.242.0.20")
	ipA6 := netip.MustParseAddr("fd22:3344:5566::10")
	ipB6 := netip.MustParseAddr("fd22:3344:5566::20")

	certA, privA := ca.issueNodeCert(t, perfNodeCertSpec{
		nodeID: nodeIDA, destHash: ivnp.Hash(idA.Hash()),
		ipv4: ipA4.String(), ipv6: ipA6.String(), tags: []string{"tag:node"}, serial: 10,
	})
	certB, privB := ca.issueNodeCert(t, perfNodeCertSpec{
		nodeID: nodeIDB, destHash: ivnp.Hash(idB.Hash()),
		ipv4: ipB4.String(), ipv6: ipB6.String(), tags: []string{"tag:node"}, serial: 20,
	})

	policy, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{{
			ID:     "allow-nodes",
			Src:    []string{"tag:node"},
			Dst:    []string{"tag:node"},
			Proto:  "any",
			Action: acl.ActionAllow,
		}},
	})
	if err != nil {
		t.Fatalf("acl.Compile: %v", err)
	}

	bindA := reservePerfLoopbackUDP(t)
	bindB := reservePerfLoopbackUDP(t)
	tap := newDPIUDPTap(t, bindA, bindB)
	defer tap.close()

	devA := device.NewChannelPacketDevice("dpi-a", l3.DefaultTUNMTU, 128, 16)
	devB := device.NewChannelPacketDevice("dpi-b", l3.DefaultTUNMTU, 128, 16)
	defer devA.Close()
	defer devB.Close()

	base := dpiWireNodeSpec{
		meshID:         meshID,
		netID:          netID,
		partSecret:     []byte("dpi-wire-tap-partition-secret"),
		disablePadding: disablePadding,
		trustBundle:    ca.trustBundle,
		policy:         policy,
		mountedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.242.0.0/16"),
			netip.MustParsePrefix("fd22:3344:5566::/48"),
		},
		logger: logger,
	}
	specA := base
	specA.id, specA.bind, specA.advertised, specA.dev, specA.nodeCert, specA.nodePriv = idA, bindA, tap.addrA, devA, certA, privA
	engA := startDPIWireEngine(t, ctx, specA)
	defer engA.Close()

	specB := base
	specB.id, specB.bind, specB.advertised, specB.dev, specB.nodeCert, specB.nodePriv = idB, bindB, tap.addrB, devB, certB, privB
	engB := startDPIWireEngine(t, ctx, specB)
	defer engB.Close()

	epA := signPerfEndpoints(t, meshID, nodeIDA, engA, privA)
	epB := signPerfEndpoints(t, meshID, nodeIDB, engB, privB)
	if err := engA.UpsertPeer(ctx, engine.PeerConfig{Cert: certB, Endpoints: epB}); err != nil {
		t.Fatalf("engA.UpsertPeer(B): %v", err)
	}
	if err := engB.UpsertPeer(ctx, engine.PeerConfig{Cert: certA, Endpoints: epA}); err != nil {
		t.Fatalf("engB.UpsertPeer(A): %v", err)
	}
	if err := engA.WaitReady(ctx); err != nil {
		t.Fatalf("engA.WaitReady: %v", err)
	}
	if err := engB.WaitReady(ctx); err != nil {
		t.Fatalf("engB.WaitReady: %v", err)
	}

	runDPIWireWarmupAndCapture(t, ctx, dpiWireCaptureEndpoints{
		devA: devA, devB: devB, ipA4: ipA4, ipB4: ipB4, tap: tap,
	})
	return tap.metrics()
}

func TestDPILiveVeilWireFingerprintPaddingOnVsOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	off := captureDPILiveVeilWire(t, ctx, "dpi-wire-pad-off", 122, true)
	on := captureDPILiveVeilWire(t, ctx, "dpi-wire-pad-on", 123, false)

	t.Log("Live Veil VQUIC wire metrics (fixed 320 B UDP payload, 64 ping-pong rounds):")
	t.Logf("  DisableRecordPadding=true  : packets=%d totalBytes=%d min=%d p25=%d p50=%d p75=%d p95=%d max=%d uniqueLengths=%d entropy=%.4f bits/byte",
		off.packets, off.totalBytes, off.min, off.p25, off.p50, off.p75, off.p95, off.max, off.uniqueLengths, off.shannonEntropy)
	t.Logf("  DisableRecordPadding=false : packets=%d totalBytes=%d min=%d p25=%d p50=%d p75=%d p95=%d max=%d uniqueLengths=%d entropy=%.4f bits/byte",
		on.packets, on.totalBytes, on.min, on.p25, on.p50, on.p75, on.p95, on.max, on.uniqueLengths, on.shannonEntropy)

	const minWireBytes = 16 * 1024
	if off.totalBytes < minWireBytes {
		t.Fatalf("unpadded capture too small: totalBytes=%d < %d", off.totalBytes, minWireBytes)
	}
	if on.totalBytes < minWireBytes {
		t.Fatalf("padded capture too small: totalBytes=%d < %d", on.totalBytes, minWireBytes)
	}
	if off.shannonEntropy < 7.8 {
		t.Fatalf("unpadded wire entropy too low: %.4f < 7.8 bits/byte", off.shannonEntropy)
	}
	if on.shannonEntropy < 7.8 {
		t.Fatalf("padded wire entropy too low: %.4f < 7.8 bits/byte", on.shannonEntropy)
	}
	if on.uniqueLengths <= off.uniqueLengths {
		t.Fatalf("expected record padding to increase unique wire lengths: on=%d <= off=%d", on.uniqueLengths, off.uniqueLengths)
	}
}

func verifyDPISoftRekeyJitter(t *testing.T) {
	t.Helper()
	const rekeySamples = 256
	key := bytes.Repeat([]byte{0x33}, 32)
	iv := bytes.Repeat([]byte{0x44}, 12)
	distinctRekey := make(map[time.Duration]struct{}, rekeySamples)
	var minRekey, maxRekey time.Duration
	var sumSec float64
	valsSec := make([]float64, rekeySamples)

	for i := range rekeySamples {
		sc, err := envelope.NewSessionCipher(envelope.SessionKeys{
			SuiteID:       aead.SuiteAES256GCM,
			LocalRxIndex:  1,
			RemoteRxIndex: 2,
			TxKey:         key,
			TxIV:          iv,
			RxKey:         key,
			RxIV:          iv,
		})
		if err != nil {
			t.Fatalf("NewSessionCipher[%d]: %v", i, err)
		}
		d := sc.SoftRekeyAfter()
		sc.Close()

		if i == 0 || d < minRekey {
			minRekey = d
		}
		if i == 0 || d > maxRekey {
			maxRekey = d
		}
		distinctRekey[d] = struct{}{}
		s := d.Seconds()
		valsSec[i] = s
		sumSec += s
	}

	meanSec := sumSec / float64(rekeySamples)
	var variance float64
	for _, s := range valsSec {
		diff := s - meanSec
		variance += diff * diff
	}
	stddevSec := math.Sqrt(variance / float64(rekeySamples))

	t.Logf("Soft-rekey Before (fixed): min=105.000s max=105.000s stddev=0.000s distinct=1/%d", rekeySamples)
	t.Logf("Soft-rekey After (jitter): min=%.3fs max=%.3fs mean=%.3fs stddev=%.3fs distinct=%d/%d",
		minRekey.Seconds(), maxRekey.Seconds(), meanSec, stddevSec, len(distinctRekey), rekeySamples)

	if minRekey < envelope.SoftRekeyMin || maxRekey > envelope.SoftRekeyMax {
		t.Fatalf("soft-rekey out of bounds [%v, %v]: got min=%v max=%v",
			envelope.SoftRekeyMin, envelope.SoftRekeyMax, minRekey, maxRekey)
	}
	if stddevSec < 5.0 {
		t.Fatalf("soft-rekey stddev too low: %.3fs < 5.000s", stddevSec)
	}
	if len(distinctRekey) < 200 {
		t.Fatalf("soft-rekey distinct sample count too low: %d < 200", len(distinctRekey))
	}
}

func verifyDPIPort1CRLSyncPadding(t *testing.T) {
	t.Helper()
	const frameSamples = 64
	req := handshake.CRLSyncReq{
		MeshID:    "dpi-audit-mesh",
		HaveEpoch: 7,
	}
	distinctFrameLens := make(map[int]struct{}, frameSamples)
	var minFrameLen, maxFrameLen int
	var buf bytes.Buffer

	for i := range frameSamples {
		buf.Reset()
		if err := handshake.WriteCRLSyncReq(&buf, req); err != nil {
			t.Fatalf("WriteCRLSyncReq[%d]: %v", i, err)
		}
		wireLen := buf.Len()
		if wireLen > handshake.MaxFrameSize {
			t.Fatalf("CRLSyncReq[%d] exceeded MaxFrameSize: %d > %d", i, wireLen, handshake.MaxFrameSize)
		}
		got, err := handshake.ReadCRLSyncReq(&buf)
		if err != nil {
			t.Fatalf("ReadCRLSyncReq[%d]: %v", i, err)
		}
		if got != req {
			t.Fatalf("CRLSyncReq[%d] round-trip mismatch: got %+v want %+v", i, got, req)
		}
		if i == 0 || wireLen < minFrameLen {
			minFrameLen = wireLen
		}
		if i == 0 || wireLen > maxFrameLen {
			maxFrameLen = wireLen
		}
		distinctFrameLens[wireLen] = struct{}{}
	}

	t.Logf("Port-1 CRLSyncReq Before (unpadded): distinct=1/%d (fixed length)", frameSamples)
	t.Logf("Port-1 CRLSyncReq After  (padded)  : min=%dB max=%dB distinct=%d/%d",
		minFrameLen, maxFrameLen, len(distinctFrameLens), frameSamples)

	if len(distinctFrameLens) < 16 {
		t.Fatalf("CRLSyncReq distinct wire lengths too low: %d < 16", len(distinctFrameLens))
	}
}

func TestDPISoftRekeyJitterAndPort1PaddingSummary(t *testing.T) {
	verifyDPISoftRekeyJitter(t)
	verifyDPIPort1CRLSyncPadding(t)
}

func assertVQUICClientInitialInvariants(t *testing.T, tap *dpiUDPTap) {
	t.Helper()
	tap.mu.Lock()
	initials := append([][]byte(nil), tap.initials...)
	tap.mu.Unlock()
	if len(initials) < 2 {
		t.Fatalf("expected >= 2 captured client VQUIC Initial packets on the wire, got %d", len(initials))
	}
	for idx, initPkt := range initials {
		if len(initPkt) != 1250 {
			t.Fatalf("VQUIC Client Initial[%d] len = %d, want 1250", idx, len(initPkt))
		}
		if initPkt[0]&0x40 == 0 {
			t.Fatalf("VQUIC Client Initial[%d] missing RFC 9000 Fixed Bit: 0x%02x", idx, initPkt[0])
		}
		if ver := binary.BigEndian.Uint32(initPkt[1:5]); ver != 0x00000001 {
			t.Fatalf("VQUIC Client Initial[%d] version = 0x%08x, want 0x00000001", idx, ver)
		}
		dcidLen := int(initPkt[5])
		if dcidLen != 8 {
			t.Fatalf("VQUIC Client Initial[%d] DCIDLen = %d, want 8", idx, dcidLen)
		}
		if scidLen := int(initPkt[6+dcidLen]); scidLen != 0 {
			t.Fatalf("VQUIC Client Initial[%d] SCIDLen = %d, want 0", idx, scidLen)
		}
	}
}

func pumpShapedBulkBurstWave(t *testing.T, ctx context.Context, src, dst *device.ChannelPacketDevice, flows [4][]byte, label string) {
	t.Helper()
	const burstN = 32
	for i := range burstN {
		if err := src.InjectOutbound(ctx, flows[i%4]); err != nil {
			t.Fatalf("%s burst[%d] inject: %v", label, i, err)
		}
	}
	for i := range burstN {
		rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := dst.ReceiveInbound(rCtx)
		rCancel()
		if err != nil {
			t.Fatalf("%s burst[%d] receive: %v", label, i, err)
		}
	}
}

func pumpShapedBulkRound(t *testing.T, ctx context.Context, ep dpiWireCaptureEndpoints, round int, flowsAB, flowsBA [4][]byte) {
	t.Helper()
	for f := range 4 {
		if err := ep.devA.InjectOutbound(ctx, flowsAB[f]); err != nil {
			t.Fatalf("round %d flow %d A->B inject: %v", round, f, err)
		}
		if err := ep.devB.InjectOutbound(ctx, flowsBA[f]); err != nil {
			t.Fatalf("round %d flow %d B->A inject: %v", round, f, err)
		}
	}
	for range 4 {
		rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := ep.devB.ReceiveInbound(rCtx)
		rCancel()
		if err != nil {
			t.Fatalf("round %d devB receive: %v", round, err)
		}
		rCtx2, rCancel2 := context.WithTimeout(ctx, 5*time.Second)
		_, err2 := ep.devA.ReceiveInbound(rCtx2)
		rCancel2()
		if err2 != nil {
			t.Fatalf("round %d devA receive: %v", round, err2)
		}
	}
}

func driveAndVerifyShapedBulk4Flows(t *testing.T, ctx context.Context, ep dpiWireCaptureEndpoints) {
	t.Helper()
	const bulkPayloadLen = l3.ShapedVQUICBudget - 28
	var flowsAB, flowsBA [4][]byte
	for f := range 4 {
		flowsAB[f] = buildPerfIPv4UDP(ep.ipA4, ep.ipB4, uint16(43000+f), uint16(9200+f), bytes.Repeat([]byte{byte(0x31 + f)}, bulkPayloadLen))
		flowsBA[f] = buildPerfIPv4UDP(ep.ipB4, ep.ipA4, uint16(9200+f), uint16(43000+f), bytes.Repeat([]byte{byte(0x71 + f)}, bulkPayloadLen))
	}

	ep.tap.setRecording(true)
	for r := range 48 {
		pumpShapedBulkRound(t, ctx, ep, r, flowsAB, flowsBA)
	}
	// Pipelined 32-packet bursts exercise the <= 16 shaped burst cap on live wire.
	pumpShapedBulkBurstWave(t, ctx, ep.devA, ep.devB, flowsAB, "A->B")
	pumpShapedBulkBurstWave(t, ctx, ep.devB, ep.devA, flowsBA, "B->A")
	ep.tap.setRecording(false)

	m := ep.tap.metrics()
	ep.tap.mu.Lock()
	dirA := append([]int(nil), ep.tap.dirALens...)
	dirB := append([]int(nil), ep.tap.dirBLens...)
	ep.tap.mu.Unlock()

	t.Logf("Shaped VQUIC 4-flow bulk: packets=%d max=%d entropy=%.4f dirA=%d dirB=%d",
		m.packets, m.max, m.shannonEntropy, len(dirA), len(dirB))
	if m.max > 1250 {
		t.Fatalf("Shaped VQUIC bulk maxWireLen = %d > 1250", m.max)
	}
	if m.shannonEntropy < 7.8 {
		t.Fatalf("Shaped VQUIC bulk Shannon entropy = %.4f < 7.8", m.shannonEntropy)
	}
	assertExact1250BulkDir(t, "A->B", dirA)
	assertExact1250BulkDir(t, "B->A", dirB)
}

func assertExact1250BulkDir(t *testing.T, label string, lens []int) {
	t.Helper()
	bulkCount := 0
	for _, l := range lens {
		if l >= 1200 {
			bulkCount++
			if l != 1250 {
				t.Fatalf("%s Shaped bulk wire length = %d, want exact 1250", label, l)
			}
		}
	}
	if bulkCount < 100 {
		t.Fatalf("%s expected >= 100 bulk wire packets, got %d", label, bulkCount)
	}
}

func TestDPIShapedVQUICBulkUniform1250BAndInitialWire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const meshID = "dpi-vquic-bulk-1250"
	const netID uint32 = 124
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := newPerfTestCA(t, meshID)

	idA, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer idA.ReleaseSensitive()
	idB, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer idB.ReleaseSensitive()

	nodeIDA := [16]byte{0x41, 0x42, 0x43, 0x44}
	nodeIDB := [16]byte{0x51, 0x52, 0x53, 0x54}
	ipA4 := netip.MustParseAddr("10.242.1.10")
	ipB4 := netip.MustParseAddr("10.242.1.20")
	certA, privA := ca.issueNodeCert(t, perfNodeCertSpec{
		nodeID: nodeIDA, destHash: ivnp.Hash(idA.Hash()),
		ipv4: ipA4.String(), ipv6: "fd22:3344:5567::10", tags: []string{"tag:node"}, serial: 101,
	})
	certB, privB := ca.issueNodeCert(t, perfNodeCertSpec{
		nodeID: nodeIDB, destHash: ivnp.Hash(idB.Hash()),
		ipv4: ipB4.String(), ipv6: "fd22:3344:5567::20", tags: []string{"tag:node"}, serial: 102,
	})
	policy, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{{
			ID: "allow-nodes", Src: []string{"tag:node"}, Dst: []string{"tag:node"}, Proto: "any", Action: acl.ActionAllow,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	bindA := reservePerfLoopbackUDP(t)
	bindB := reservePerfLoopbackUDP(t)
	tap := newDPIUDPTap(t, bindA, bindB)
	defer tap.close()

	devA := device.NewChannelPacketDevice("dpi-bulk-a", l3.DefaultTUNMTU, 512, 32)
	devB := device.NewChannelPacketDevice("dpi-bulk-b", l3.DefaultTUNMTU, 512, 32)
	defer devA.Close()
	defer devB.Close()

	base := dpiWireNodeSpec{
		meshID:         meshID,
		netID:          netID,
		partSecret:     []byte("dpi-vquic-bulk-1250-secret"),
		disablePadding: false,
		trustBundle:    ca.trustBundle,
		policy:         policy,
		mountedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.242.1.0/24"),
			netip.MustParsePrefix("fd22:3344:5567::/48"),
		},
		logger: logger,
	}
	specA := base
	specA.id, specA.bind, specA.advertised, specA.dev, specA.nodeCert, specA.nodePriv = idA, bindA, tap.addrA, devA, certA, privA
	engA := startDPIWireEngine(t, ctx, specA)
	defer engA.Close()

	specB := base
	specB.id, specB.bind, specB.advertised, specB.dev, specB.nodeCert, specB.nodePriv = idB, bindB, tap.addrB, devB, certB, privB
	engB := startDPIWireEngine(t, ctx, specB)
	defer engB.Close()

	epA := signPerfEndpoints(t, meshID, nodeIDA, engA, privA)
	epB := signPerfEndpoints(t, meshID, nodeIDB, engB, privB)
	if err := engA.UpsertPeer(ctx, engine.PeerConfig{Cert: certB, Endpoints: epB}); err != nil {
		t.Fatal(err)
	}
	if err := engB.UpsertPeer(ctx, engine.PeerConfig{Cert: certA, Endpoints: epA}); err != nil {
		t.Fatal(err)
	}
	if err := engA.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := engB.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := engA.InitiateHandshake(ctx, nodeIDB); err != nil {
		t.Fatalf("InitiateHandshake: %v", err)
	}

	assertVQUICClientInitialInvariants(t, tap)
	driveAndVerifyShapedBulk4Flows(t, ctx, dpiWireCaptureEndpoints{
		devA: devA, devB: devB, ipA4: ipA4, ipB4: ipB4, tap: tap,
	})
}

func isTestGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func parseTestClientHelloCiphersAndExts(hs []byte) (ciphers []string, exts []byte, err error) {
	if len(hs) < 4 || hs[0] != 0x01 {
		return nil, nil, errors.New("not a TLS ClientHello")
	}
	bodyLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+bodyLen != len(hs) {
		return nil, nil, fmt.Errorf("ClientHello length mismatch: body=%d total=%d", bodyLen, len(hs))
	}
	pos := 4 + 2 + 32 // handshake hdr + legacy_version + random
	if pos >= len(hs) {
		return nil, nil, errors.New("truncated ClientHello session id")
	}
	pos += 1 + int(hs[pos])
	if pos+2 > len(hs) {
		return nil, nil, errors.New("truncated cipher suites length")
	}
	cipherLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if cipherLen == 0 || cipherLen%2 != 0 || pos+cipherLen > len(hs) {
		return nil, nil, errors.New("invalid cipher suites")
	}
	for i := 0; i < cipherLen; i += 2 {
		cs := binary.BigEndian.Uint16(hs[pos+i : pos+i+2])
		if !isTestGREASE(cs) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", cs))
		}
	}
	pos += cipherLen
	if pos >= len(hs) {
		return nil, nil, errors.New("truncated compression methods")
	}
	pos += 1 + int(hs[pos])
	if pos+2 > len(hs) {
		return nil, nil, errors.New("truncated extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(hs) {
		return nil, nil, errors.New("truncated extensions")
	}
	return ciphers, hs[pos : pos+extTotal], nil
}

type testJA4Meta struct {
	maxVer     string
	hasSNI     bool
	firstALPN  string
	extCount   int
	sortedExts []string
	sigAlgs    []string
}

func parseTestSupportedVersions(data []byte, m *testJA4Meta) {
	if len(data) < 3 {
		return
	}
	limit := min(1+int(data[0]), len(data))
	for i := 1; i+1 < limit; i += 2 {
		if binary.BigEndian.Uint16(data[i:i+2]) == 0x0304 {
			m.maxVer = "13"
		}
	}
}

func parseTestSigAlgs(data []byte, m *testJA4Meta) {
	if len(data) < 2 {
		return
	}
	limit := min(2+int(binary.BigEndian.Uint16(data[:2])), len(data))
	for i := 2; i+1 < limit; i += 2 {
		sa := binary.BigEndian.Uint16(data[i : i+2])
		if !isTestGREASE(sa) {
			m.sigAlgs = append(m.sigAlgs, fmt.Sprintf("%04x", sa))
		}
	}
}

func applyTestJA4Extension(extType uint16, data []byte, m *testJA4Meta) {
	switch extType {
	case 0x0000: // SNI
		if len(data) >= 5 && data[2] == 0x00 && binary.BigEndian.Uint16(data[3:5]) > 0 {
			m.hasSNI = true
		}
	case 0x0010: // ALPN
		if len(data) >= 3 && m.firstALPN == "" {
			l := int(data[2])
			if 3+l <= len(data) {
				m.firstALPN = string(data[3 : 3+l])
			}
		}
	case 0x002b: // supported_versions
		parseTestSupportedVersions(data, m)
	case 0x000d: // signature_algorithms
		parseTestSigAlgs(data, m)
	}
}

func parseTestJA4Extensions(exts []byte) (testJA4Meta, error) {
	m := testJA4Meta{maxVer: "12"}
	for pos := 0; pos < len(exts); {
		if pos+4 > len(exts) {
			return m, errors.New("truncated extension header")
		}
		extType := binary.BigEndian.Uint16(exts[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(exts[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > len(exts) {
			return m, errors.New("truncated extension body")
		}
		data := exts[pos : pos+extLen]
		pos += extLen
		if isTestGREASE(extType) {
			continue
		}
		m.extCount++
		if extType != 0x0000 && extType != 0x0010 {
			m.sortedExts = append(m.sortedExts, fmt.Sprintf("%04x", extType))
		}
		applyTestJA4Extension(extType, data, &m)
	}
	return m, nil
}

// computeTestClientHelloJA4 computes the FoxIO JA4 fingerprint for a raw TLS
// ClientHello handshake message (including the 4-byte handshake header).
func computeTestClientHelloJA4(proto byte, hs []byte) (string, error) {
	ciphers, exts, err := parseTestClientHelloCiphersAndExts(hs)
	if err != nil {
		return "", err
	}
	m, err := parseTestJA4Extensions(exts)
	if err != nil {
		return "", err
	}

	slices.Sort(ciphers)
	slices.Sort(m.sortedExts)
	sniChar := byte('i')
	if m.hasSNI {
		sniChar = 'd'
	}
	alpnCode := "00"
	if len(m.firstALPN) > 0 {
		alpnCode = string([]byte{m.firstALPN[0], m.firstALPN[len(m.firstALPN)-1]})
	}
	ja4a := fmt.Sprintf("%c%s%c%02d%02d%s", proto, m.maxVer, sniChar, min(len(ciphers), 99), min(m.extCount, 99), alpnCode)
	cipherStr := strings.Join(ciphers, ",")
	extStr := strings.Join(m.sortedExts, ",")
	if len(m.sigAlgs) > 0 {
		extStr += "_" + strings.Join(m.sigAlgs, ",")
	}
	ch := sha256.Sum256([]byte(cipherStr))
	eh := sha256.Sum256([]byte(extStr))
	return fmt.Sprintf("%s_%s_%s", ja4a, hex.EncodeToString(ch[:])[:12], hex.EncodeToString(eh[:])[:12]), nil
}

type dpiTCPTap struct {
	lnA       net.Listener
	lnB       net.Listener
	addrA     netip.AddrPort
	addrB     netip.AddrPort
	targetA   string
	targetB   string
	recording atomic.Bool

	mu          sync.Mutex
	clientHello []byte
	appRecLens  []int
	byteCounts  [256]uint64
	totalBytes  uint64
	conns       []net.Conn
	closed      bool

	wg sync.WaitGroup
}

func newDPITCPTap(t *testing.T, bindA, bindB netip.AddrPort) *dpiTCPTap {
	t.Helper()
	lnA, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp tapA: %v", err)
	}
	lnB, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = lnA.Close()
		t.Fatalf("listen tcp tapB: %v", err)
	}
	tap := &dpiTCPTap{
		lnA:     lnA,
		lnB:     lnB,
		addrA:   lnA.Addr().(*net.TCPAddr).AddrPort(),
		addrB:   lnB.Addr().(*net.TCPAddr).AddrPort(),
		targetA: bindA.String(),
		targetB: bindB.String(),
	}
	tap.wg.Add(2)
	go tap.acceptLoop(lnA, tap.targetA)
	go tap.acceptLoop(lnB, tap.targetB)
	return tap
}

func (tap *dpiTCPTap) trackConn(c net.Conn) {
	tap.mu.Lock()
	if tap.closed {
		tap.mu.Unlock()
		_ = c.Close()
		return
	}
	tap.conns = append(tap.conns, c)
	tap.mu.Unlock()
}

func (tap *dpiTCPTap) acceptLoop(ln net.Listener, target string) {
	defer tap.wg.Done()
	for {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		out, err := net.DialTimeout("tcp4", target, 3*time.Second)
		if err != nil {
			_ = in.Close()
			continue
		}
		tap.trackConn(in)
		tap.trackConn(out)
		tap.wg.Add(2)
		go tap.relayTLSRecords(in, out, true)
		go tap.relayTLSRecords(out, in, false)
	}
}

func (tap *dpiTCPTap) recordTLSRecord(hdr [5]byte, body []byte, clientToServer bool) {
	if clientToServer && hdr[0] == 0x16 && len(body) >= 4 && body[0] == 0x01 {
		tap.mu.Lock()
		if len(tap.clientHello) == 0 {
			tap.clientHello = append([]byte(nil), body...)
		}
		tap.mu.Unlock()
	}
	if !tap.recording.Load() || hdr[0] != 0x17 {
		return
	}
	tap.mu.Lock()
	tap.appRecLens = append(tap.appRecLens, 5+len(body))
	tap.totalBytes += uint64(5 + len(body))
	for _, b := range hdr[:] {
		tap.byteCounts[b]++
	}
	for _, b := range body {
		tap.byteCounts[b]++
	}
	tap.mu.Unlock()
}

func (tap *dpiTCPTap) relayTLSRecords(src, dst net.Conn, clientToServer bool) {
	defer tap.wg.Done()
	defer dst.Close()
	defer src.Close()

	var hdr [5]byte
	for {
		if _, err := io.ReadFull(src, hdr[:]); err != nil {
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 65535 {
			return
		}
		body := make([]byte, recLen)
		if _, err := io.ReadFull(src, body); err != nil {
			return
		}
		tap.recordTLSRecord(hdr, body, clientToServer)
		if _, err := dst.Write(hdr[:]); err != nil {
			return
		}
		if _, err := dst.Write(body); err != nil {
			return
		}
	}
}

func (tap *dpiTCPTap) close() {
	tap.recording.Store(false)
	tap.mu.Lock()
	tap.closed = true
	conns := tap.conns
	tap.conns = nil
	tap.mu.Unlock()
	_ = tap.lnA.Close()
	_ = tap.lnB.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	tap.wg.Wait()
}

func (tap *dpiTCPTap) metrics() (dpiWireMetrics, []byte) {
	tap.mu.Lock()
	lens := append([]int(nil), tap.appRecLens...)
	counts := tap.byteCounts
	total := tap.totalBytes
	ch := append([]byte(nil), tap.clientHello...)
	tap.mu.Unlock()
	if len(lens) == 0 || total == 0 {
		return dpiWireMetrics{}, ch
	}
	slices.Sort(lens)
	uniq := make(map[int]struct{}, len(lens))
	for _, l := range lens {
		uniq[l] = struct{}{}
	}
	var entropy float64
	inv := 1.0 / float64(total)
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		entropy -= p * math.Log2(p)
	}
	return dpiWireMetrics{
		packets:        len(lens),
		totalBytes:     int(total),
		min:            lens[0],
		p50:            dpiPercentile(lens, 50),
		max:            lens[len(lens)-1],
		uniqueLengths:  len(uniq),
		shannonEntropy: entropy,
	}, ch
}

func captureDPILiveVTLSWire(t *testing.T, ctx context.Context, meshID string, netID uint32, disablePadding bool) (dpiWireMetrics, []byte) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := newPerfTestCA(t, meshID)

	idA, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer idA.ReleaseSensitive()
	idB, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer idB.ReleaseSensitive()

	nodeIDA := [16]byte{0x61, 0x62, 0x63, 0x64}
	nodeIDB := [16]byte{0x71, 0x72, 0x73, 0x74}
	ipA4 := netip.MustParseAddr("10.242.2.10")
	ipB4 := netip.MustParseAddr("10.242.2.20")
	certA, privA := ca.issueNodeCert(t, perfNodeCertSpec{
		nodeID: nodeIDA, destHash: ivnp.Hash(idA.Hash()),
		ipv4: ipA4.String(), ipv6: "fd22:3344:5568::10", tags: []string{"tag:node"}, serial: 201,
	})
	certB, privB := ca.issueNodeCert(t, perfNodeCertSpec{
		nodeID: nodeIDB, destHash: ivnp.Hash(idB.Hash()),
		ipv4: ipB4.String(), ipv6: "fd22:3344:5568::20", tags: []string{"tag:node"}, serial: 202,
	})
	policy, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{{
			ID: "allow-nodes", Src: []string{"tag:node"}, Dst: []string{"tag:node"}, Proto: "any", Action: acl.ActionAllow,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	bindA := reserveTCP(t)
	bindB := reserveTCP(t)
	tap := newDPITCPTap(t, bindA, bindB)
	defer tap.close()

	devA := device.NewChannelPacketDevice("dpi-vtls-a", l3.DefaultTUNMTU, 128, 16)
	devB := device.NewChannelPacketDevice("dpi-vtls-b", l3.DefaultTUNMTU, 128, 16)
	defer devA.Close()
	defer devB.Close()

	startNode := func(id *ivnp.Identity, bind, adv netip.AddrPort, dev device.PacketDevice, nc *cert.NodeCert, priv []byte) *engine.Engine {
		eng, eerr := engine.New(ctx, engine.EngineConfig{
			IVNP: engine.IVNPOptions{
				MeshID:               meshID,
				NetID:                netID,
				PartitionSecret:      []byte("dpi-vtls-wire-partition-secret"),
				Mode:                 engine.ModeDirectZeroHop,
				Profile:              engine.ProfileDesktop,
				IsRelay:              true,
				Identity:             id,
				EnableVTLS:           true,
				DisableVQUIC:         true,
				DisableRecordPadding: disablePadding,
				VTLSBind:             bind,
				VTLSAdvertised:       adv,
				VTLSSNIs:             []string{"fonts.gstatic.com"},
				Logger:               logger,
			},
			Device: dev,
			Handshake: handshake.Config{
				MeshID:         meshID,
				KEMSuiteID:     kem.SuiteP521MLKEM1024,
				OfferedAEADs:   []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305},
				PreferredAEADs: []uint16{aead.SuiteAES256GCM},
				LocalCert:      nc,
				LocalPrivKey:   priv,
				TrustBundle:    ca.trustBundle,
			},
			Policy: policy,
			LocalContext: cryptokey.LocalContext{
				MountedMeshCIDRs: []netip.Prefix{
					netip.MustParsePrefix("10.242.2.0/24"),
					netip.MustParsePrefix("fd22:3344:5568::/48"),
				},
			},
			Logger: logger,
		})
		if eerr != nil {
			t.Fatalf("engine.New(VTLS): %v", eerr)
		}
		return eng
	}

	engA := startNode(idA, bindA, tap.addrA, devA, certA, privA)
	defer engA.Close()
	engB := startNode(idB, bindB, tap.addrB, devB, certB, privB)
	defer engB.Close()

	epA := signPerfEndpoints(t, meshID, nodeIDA, engA, privA)
	epB := signPerfEndpoints(t, meshID, nodeIDB, engB, privB)
	if err := engA.UpsertPeer(ctx, engine.PeerConfig{Cert: certB, Endpoints: epB}); err != nil {
		t.Fatal(err)
	}
	if err := engB.UpsertPeer(ctx, engine.PeerConfig{Cert: certA, Endpoints: epA}); err != nil {
		t.Fatal(err)
	}
	if err := engA.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := engB.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}

	sendOne := func(src, dst *device.ChannelPacketDevice, pkt []byte, timeout time.Duration, label string) {
		if err := src.InjectOutbound(ctx, pkt); err != nil {
			t.Fatalf("%s InjectOutbound: %v", label, err)
		}
		rCtx, rCancel := context.WithTimeout(ctx, timeout)
		got, err := dst.ReceiveInbound(rCtx)
		rCancel()
		if err != nil || !bytes.Equal(got, pkt) {
			t.Fatalf("%s ReceiveInbound: err=%v len=%d", label, err, len(got))
		}
	}
	sendOne(devA, devB, buildPerfIPv4UDP(ipA4, ipB4, 41000, 9300, bytes.Repeat([]byte{0x11}, 64)), 15*time.Second, "vtls warmup A->B")
	sendOne(devB, devA, buildPerfIPv4UDP(ipB4, ipA4, 9300, 41000, bytes.Repeat([]byte{0x22}, 64)), 10*time.Second, "vtls warmup B->A")

	pktA := buildPerfIPv4UDP(ipA4, ipB4, 42000, 9300, bytes.Repeat([]byte{0x5a}, 320))
	pktB := buildPerfIPv4UDP(ipB4, ipA4, 9300, 42000, bytes.Repeat([]byte{0xa5}, 320))
	burstPkt := buildPerfIPv4UDP(ipA4, ipB4, 42001, 9301, bytes.Repeat([]byte{0x7c}, l3.ShapedVQUICBudget-28))
	tap.recording.Store(true)
	for i := range 64 {
		sendOne(devA, devB, pktA, 5*time.Second, fmt.Sprintf("vtls round %d A->B", i))
		sendOne(devB, devA, pktB, 5*time.Second, fmt.Sprintf("vtls round %d B->A", i))
	}
	// Pipelined ~25 KiB burst stresses the single-record <= 16405 B flush ceiling.
	const vtlsBurstN = 24
	for i := range vtlsBurstN {
		if err := devA.InjectOutbound(ctx, burstPkt); err != nil {
			t.Fatalf("vtls burst[%d] inject: %v", i, err)
		}
	}
	for i := range vtlsBurstN {
		rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
		got, err := devB.ReceiveInbound(rCtx)
		rCancel()
		if err != nil || !bytes.Equal(got, burstPkt) {
			t.Fatalf("vtls burst[%d] receive: err=%v len=%d", i, err, len(got))
		}
	}
	tap.recording.Store(false)
	return tap.metrics()
}

func TestDPIVTLSRecordPaddingAndChrome158JA4(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const goldenChrome158TCPJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"

	off, chOff := captureDPILiveVTLSWire(t, ctx, "dpi-vtls-off", 125, true)
	on, chOn := captureDPILiveVTLSWire(t, ctx, "dpi-vtls-on", 126, false)

	t.Logf("VTLS wire metrics: off=(recs=%d max=%d uniq=%d entropy=%.4f) on=(recs=%d max=%d uniq=%d entropy=%.4f)",
		off.packets, off.max, off.uniqueLengths, off.shannonEntropy,
		on.packets, on.max, on.uniqueLengths, on.shannonEntropy)

	for _, tc := range []struct {
		name string
		ch   []byte
	}{{"pad-off", chOff}, {"pad-on", chOn}} {
		ja4, err := computeTestClientHelloJA4('t', tc.ch)
		if err != nil {
			t.Fatalf("computeTestClientHelloJA4(%s): %v", tc.name, err)
		}
		if ja4 != goldenChrome158TCPJA4 {
			t.Fatalf("VTLS(%s) wire ClientHello JA4 = %q, want Chrome 158 %q", tc.name, ja4, goldenChrome158TCPJA4)
		}
	}
	if on.packets < 64 || off.packets < 64 {
		t.Fatalf("insufficient VTLS records captured: on=%d off=%d", on.packets, off.packets)
	}
	if on.max > 16405 || off.max > 16405 {
		t.Fatalf("VTLS ApplicationData record exceeded 16405 B ceiling: on=%d off=%d", on.max, off.max)
	}
	if on.uniqueLengths <= off.uniqueLengths {
		t.Fatalf("expected VTLS record padding to increase unique record lengths: on=%d <= off=%d", on.uniqueLengths, off.uniqueLengths)
	}
	if on.shannonEntropy < 7.8 || off.shannonEntropy < 7.8 {
		t.Fatalf("VTLS wire entropy too low: on=%.4f off=%.4f", on.shannonEntropy, off.shannonEntropy)
	}
}

func startAmplifyingUDPFallback(t *testing.T) (string, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock UDP fallback: %v", err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			// Reply with 5x amplification (5 datagrams of size n) to test RFC 9000 <= 3x clamping.
			reply := bytes.Repeat([]byte{0x9a}, max(64, n))
			for range 5 {
				_, _ = conn.WriteToUDP(reply, addr)
			}
		}
	})
	return conn.LocalAddr().String(), func() {
		_ = conn.Close()
		wg.Wait()
	}
}

type vquicProbeCase struct {
	name          string
	payload       []byte
	expectZero    bool
	expectNonZero bool
	maxMultiplier int
}

func runSingleVQUICProbe(t *testing.T, target *net.UDPAddr, p vquicProbeCase) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.WriteToUDP(p.payload, target); err != nil {
		t.Fatalf("send probe %s: %v", p.name, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	var respAll []byte
	buf := make([]byte, 4096)
	for {
		n, _, rerr := conn.ReadFromUDP(buf)
		if n > 0 {
			respAll = append(respAll, buf[:n]...)
		}
		if rerr != nil {
			break
		}
	}
	if token, leaked := dpiFindLeakBanner(respAll); leaked {
		t.Fatalf("VQUIC probe %s leaked banner %q", p.name, token)
	}
	if p.expectZero && len(respAll) != 0 {
		t.Fatalf("VQUIC dark probe %s received %d B, want strictly 0 B", p.name, len(respAll))
	}
	if p.expectNonZero && len(respAll) == 0 {
		t.Fatalf("VQUIC fallback probe %s received 0 B from local amplifying fallback origin (vacuous check)", p.name)
	}
	if p.maxMultiplier > 0 && len(respAll) > p.maxMultiplier*len(p.payload) {
		t.Fatalf("VQUIC probe %s exceeded %dx anti-amplification cap: sent=%d recv=%d",
			p.name, p.maxMultiplier, len(p.payload), len(respAll))
	}
	t.Logf("VQUIC active probe %-26s sent=%4dB recv=%4dB (leak=false)", p.name, len(p.payload), len(respAll))
}

func TestDPIVQUICActiveProbeAndAntiReflection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fallbackAddr, closeFallback := startAmplifyingUDPFallback(t)
	defer closeFallback()

	const meshID = "dpi-vquic-probe"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := newPerfTestCA(t, meshID)
	id, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.ReleaseSensitive()
	nodeID := [16]byte{0x81, 0x82, 0x83, 0x84}
	nc, priv := ca.issueNodeCert(t, perfNodeCertSpec{
		nodeID: nodeID, destHash: ivnp.Hash(id.Hash()),
		ipv4: "10.242.3.10", ipv6: "fd22:3344:5569::10", tags: []string{"tag:node"}, serial: 301,
	})
	bind := reservePerfLoopbackUDP(t)
	dev := device.NewChannelPacketDevice("dpi-probe-vquic", l3.DefaultTUNMTU, 32, 16)
	defer dev.Close()

	eng := startDPIWireEngine(t, ctx, dpiWireNodeSpec{
		meshID:         meshID,
		netID:          127,
		partSecret:     []byte("dpi-vquic-probe-secret"),
		disablePadding: false,
		vquicFallback:  fallbackAddr,
		id:             id,
		bind:           bind,
		advertised:     bind,
		dev:            dev,
		nodeCert:       nc,
		nodePriv:       priv,
		trustBundle:    ca.trustBundle,
		policy:         acl.DefaultDenyPolicy(),
		mountedCIDRs:   []netip.Prefix{netip.MustParsePrefix("10.242.3.0/24")},
		logger:         logger,
	})
	defer eng.Close()

	unauthInitial := make([]byte, 1250)
	_, _ = rand.Read(unauthInitial)
	unauthInitial[0] = 0xc0 // Long Header Initial
	binary.BigEndian.PutUint32(unauthInitial[1:5], 0x00000001)
	unauthInitial[5] = 8
	unauthInitial[14] = 0

	longRand64 := make([]byte, 64)
	_, _ = rand.Read(longRand64)
	longRand64[0] |= 0x80 // Deterministic Long Header (non-v1 version)

	forgedShort := make([]byte, 64)
	_, _ = rand.Read(forgedShort)
	forgedShort[0] = 0x40 | (forgedShort[0] & 0x3f) // 1-RTT Short Header

	target := net.UDPAddrFromAddrPort(bind)
	for _, p := range []vquicProbeCase{
		{name: "forged-1rtt-short-64B", payload: forgedShort, expectZero: true},
		{name: "unauth-quic-initial-1250B", payload: unauthInitial, expectNonZero: true, maxMultiplier: 3},
		{name: "long-header-random-64B", payload: longRand64, expectNonZero: true, maxMultiplier: 3},
	} {
		runSingleVQUICProbe(t, target, p)
	}
}
