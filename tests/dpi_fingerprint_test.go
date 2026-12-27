package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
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
	for i := 0; i < 3; i++ {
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
	for i := 0; i < 2; i++ {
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
		StateMachine:       sm,
		Submit:             submitFn,
		Freshness:          freshness,
		ReplicaSnapshot:    func() replication.ReplicaSnapshot { return replication.ReplicaSnapshot{Status: replication.StatusNormal} },
		ReplicaMetrics:     func() replication.ReplicaMetricSnapshot { return replication.ReplicaMetricSnapshot{FaultDetectorLevel: 0} },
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

func dpiHandshakeAndSyncStream(
	t *testing.T,
	ctx context.Context,
	httpClient *http.Client,
	fx *dpiControlFixture,
) {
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
	ms := simDeriveCtrlMasterSecret(fx.meshID, sid, k.ID(), uint16(hsResp.Msg.SelectedAead), nonce, ssC, ssPQ)
	sess, err := controlcrypto.NewSession(sid, uint16(hsResp.Msg.SelectedAead), ms, controlcrypto.AuthModeNode, false)
	if err != nil {
		t.Fatalf("controlcrypto.NewSession: %v", err)
	}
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

	srvRouter, srvDest, stopSrv := startDPIVeilNode(t, ctx, engine.IVNPOptions{
		MeshID:          meshID,
		NetID:           netID,
		PartitionSecret: partSecret,
		Mode:            engine.ModeDirectZeroHop,
		Profile:         engine.ProfileDesktop,
		IsRelay:         true,
		Identity:        srvID,
		EnableVTLS:      true,
		DisableVQUIC:    true,
		VTLSBind:        srvBind,
		VTLSAdvertised:  srvBind,
		VTLSSNIs:        []string{"fonts.gstatic.com"},
		Logger:          logger,
	})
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

	probes := dpiActiveProbes(t)
	const probeReadWindow = 500 * time.Millisecond
	plainHTTPBanners := 0
	veilLeakBanners := 0

	t.Log("Active probe Before (plain TCP) vs After (Veil VTLS TCP bind port):")
	for _, p := range probes {
		plainResp, plainErr := dpiSendTCPProbe(plainLn.Addr().String(), p.payload, probeReadWindow)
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

		veilResp, veilErr := dpiSendTCPProbe(srvBind.String(), p.payload, probeReadWindow)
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

	// Authenticated Veil client completes Cat-5 Handshake + live SyncStream over IVNP.
	srvRI, err := srvRouter.ExportLocalRouterInfo(engine.IVNPNetworkHandle)
	if err != nil {
		t.Fatalf("srvRouter.ExportLocalRouterInfo: %v", err)
	}
	cliRouter, cliDest, stopCli := startDPIVeilNode(t, ctx, engine.IVNPOptions{
		MeshID:               meshID,
		NetID:                netID,
		PartitionSecret:      partSecret,
		Mode:                 engine.ModeDirectZeroHop,
		Profile:              engine.ProfileDesktop,
		IsRelay:              true,
		Identity:             cliID,
		EnableVTLS:           true,
		DisableVQUIC:         true,
		VTLSBind:             cliBind,
		VTLSAdvertised:       cliBind,
		VTLSSNIs:             []string{"fonts.gstatic.com"},
		BootstrapRouterInfos: [][]byte{srvRI},
		Logger:               logger,
	})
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
	go tap.pump(tapA, tapB, tap.bindA)
	// tapB is B's advertised address: packets arriving here are A -> B,
	// forwarded from tapA so B observes A's address as tapA.
	go tap.pump(tapB, tapA, tap.bindB)
	return tap
}

func (tap *dpiUDPTap) pump(in, out *net.UDPConn, dst *net.UDPAddr) {
	defer tap.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, _, err := in.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n > 0 {
			if tap.recording.Load() {
				tap.mu.Lock()
				tap.lengths = append(tap.lengths, n)
				tap.totalBytes += uint64(n)
				for _, b := range buf[:n] {
					tap.byteCounts[b]++
				}
				tap.mu.Unlock()
			}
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
	idx := int(math.Ceil(pct/100.0*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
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

	certA, privA := ca.issueNodeCert(t, nodeIDA, ivnp.Hash(idA.Hash()), ipA4.String(), ipA6.String(), []string{"tag:node"}, 10)
	certB, privB := ca.issueNodeCert(t, nodeIDB, ivnp.Hash(idB.Hash()), ipB4.String(), ipB6.String(), []string{"tag:node"}, 20)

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

	partSecret := []byte("dpi-wire-tap-partition-secret")
	mountedCIDRs := []netip.Prefix{
		netip.MustParsePrefix("10.242.0.0/16"),
		netip.MustParsePrefix("fd22:3344:5566::/48"),
	}

	engA, err := engine.New(ctx, engine.EngineConfig{
		IVNP: engine.IVNPOptions{
			MeshID:               meshID,
			NetID:                netID,
			PartitionSecret:      partSecret,
			Mode:                 engine.ModeDirectZeroHop,
			Profile:              engine.ProfileDesktop,
			IsRelay:              true,
			Identity:             idA,
			EnableVQUIC:          true,
			DisableVTLS:          true,
			DisableRecordPadding: disablePadding,
			VQUICBind:            bindA,
			VQUICAdvertised:      tap.addrA,
			VQUICSNIs:            []string{"fonts.gstatic.com"},
			Logger:               logger,
		},
		Device: devA,
		Handshake: handshake.Config{
			MeshID:         meshID,
			KEMSuiteID:     kem.SuiteP521MLKEM1024,
			OfferedAEADs:   []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305},
			PreferredAEADs: []uint16{aead.SuiteAES256GCM},
			LocalCert:      certA,
			LocalPrivKey:   privA,
			TrustBundle:    ca.trustBundle,
		},
		Policy:       policy,
		LocalContext: cryptokey.LocalContext{MountedMeshCIDRs: mountedCIDRs},
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("engine.New(A): %v", err)
	}
	defer engA.Close()

	engB, err := engine.New(ctx, engine.EngineConfig{
		IVNP: engine.IVNPOptions{
			MeshID:               meshID,
			NetID:                netID,
			PartitionSecret:      partSecret,
			Mode:                 engine.ModeDirectZeroHop,
			Profile:              engine.ProfileDesktop,
			IsRelay:              true,
			Identity:             idB,
			EnableVQUIC:          true,
			DisableVTLS:          true,
			DisableRecordPadding: disablePadding,
			VQUICBind:            bindB,
			VQUICAdvertised:      tap.addrB,
			VQUICSNIs:            []string{"fonts.gstatic.com"},
			Logger:               logger,
		},
		Device: devB,
		Handshake: handshake.Config{
			MeshID:         meshID,
			KEMSuiteID:     kem.SuiteP521MLKEM1024,
			OfferedAEADs:   []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305},
			PreferredAEADs: []uint16{aead.SuiteAES256GCM},
			LocalCert:      certB,
			LocalPrivKey:   privB,
			TrustBundle:    ca.trustBundle,
		},
		Policy:       policy,
		LocalContext: cryptokey.LocalContext{MountedMeshCIDRs: mountedCIDRs},
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("engine.New(B): %v", err)
	}
	defer engB.Close()

	riA, err := engA.ExportLocalRouterInfo()
	if err != nil {
		t.Fatalf("engA.ExportLocalRouterInfo: %v", err)
	}
	riB, err := engB.ExportLocalRouterInfo()
	if err != nil {
		t.Fatalf("engB.ExportLocalRouterInfo: %v", err)
	}
	epA := &cert.NodeEndpoints{
		MeshID:             meshID,
		NodeID:             nodeIDA,
		Seq:                1,
		ExpiresAt:          time.Now().Unix() + 3600,
		IVNPRouterHash:     [32]byte(engA.Router().Hash()),
		IVNPDestB32:        engA.Destination().B32(),
		IVNPRouterInfoWire: riA,
	}
	if err := cert.SignNodeEndpoints(rand.Reader, epA, sign.SuiteMLDSA87Ed448, privA); err != nil {
		t.Fatalf("SignNodeEndpoints(A): %v", err)
	}
	epB := &cert.NodeEndpoints{
		MeshID:             meshID,
		NodeID:             nodeIDB,
		Seq:                1,
		ExpiresAt:          time.Now().Unix() + 3600,
		IVNPRouterHash:     [32]byte(engB.Router().Hash()),
		IVNPDestB32:        engB.Destination().B32(),
		IVNPRouterInfoWire: riB,
	}
	if err := cert.SignNodeEndpoints(rand.Reader, epB, sign.SuiteMLDSA87Ed448, privB); err != nil {
		t.Fatalf("SignNodeEndpoints(B): %v", err)
	}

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

	// Complete Cat-5 handshake and warm bidirectional VQUIC flow before capture.
	warmupA := buildPerfIPv4UDP(ipA4, ipB4, 41000, 9100, bytes.Repeat([]byte{0x11}, 64))
	if err := devA.InjectOutbound(ctx, warmupA); err != nil {
		t.Fatalf("warmup InjectOutbound A->B: %v", err)
	}
	wCtx, wCancel := context.WithTimeout(ctx, 15*time.Second)
	gotWarmA, err := devB.ReceiveInbound(wCtx)
	wCancel()
	if err != nil || !bytes.Equal(gotWarmA, warmupA) {
		t.Fatalf("warmup A->B failed: err=%v len=%d", err, len(gotWarmA))
	}

	warmupB := buildPerfIPv4UDP(ipB4, ipA4, 9100, 41000, bytes.Repeat([]byte{0x22}, 64))
	if err := devB.InjectOutbound(ctx, warmupB); err != nil {
		t.Fatalf("warmup InjectOutbound B->A: %v", err)
	}
	wCtx2, wCancel2 := context.WithTimeout(ctx, 10*time.Second)
	gotWarmB, err := devA.ReceiveInbound(wCtx2)
	wCancel2()
	if err != nil || !bytes.Equal(gotWarmB, warmupB) {
		t.Fatalf("warmup B->A failed: err=%v len=%d", err, len(gotWarmB))
	}

	// Capture fixed-size L3 payloads (64 rounds x 2 directions x 348 B IPv4 > 44 KiB L3).
	const rounds = 64
	fixedPayloadA := bytes.Repeat([]byte{0x5a}, 320)
	fixedPayloadB := bytes.Repeat([]byte{0xa5}, 320)
	pktA := buildPerfIPv4UDP(ipA4, ipB4, 42000, 9100, fixedPayloadA)
	pktB := buildPerfIPv4UDP(ipB4, ipA4, 9100, 42000, fixedPayloadB)

	tap.setRecording(true)
	for i := 0; i < rounds; i++ {
		if err := devA.InjectOutbound(ctx, pktA); err != nil {
			t.Fatalf("round %d InjectOutbound A->B: %v", i, err)
		}
		rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
		gotA, rerr := devB.ReceiveInbound(rCtx)
		rCancel()
		if rerr != nil || !bytes.Equal(gotA, pktA) {
			t.Fatalf("round %d ReceiveInbound A->B: err=%v len=%d", i, rerr, len(gotA))
		}

		if err := devB.InjectOutbound(ctx, pktB); err != nil {
			t.Fatalf("round %d InjectOutbound B->A: %v", i, err)
		}
		rCtx2, rCancel2 := context.WithTimeout(ctx, 5*time.Second)
		gotB, rerr := devA.ReceiveInbound(rCtx2)
		rCancel2()
		if rerr != nil || !bytes.Equal(gotB, pktB) {
			t.Fatalf("round %d ReceiveInbound B->A: err=%v len=%d", i, rerr, len(gotB))
		}
	}
	tap.setRecording(false)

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

func TestDPISoftRekeyJitterAndPort1PaddingSummary(t *testing.T) {
	// Part 1: Soft-rekey jitter distribution across 256 sessions vs fixed 105s.
	const rekeySamples = 256
	key := bytes.Repeat([]byte{0x33}, 32)
	iv := bytes.Repeat([]byte{0x44}, 12)
	distinctRekey := make(map[time.Duration]struct{}, rekeySamples)
	var minRekey, maxRekey time.Duration
	var sumSec float64
	valsSec := make([]float64, rekeySamples)

	for i := 0; i < rekeySamples; i++ {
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

	// Part 2: Port-1 CRLSyncReq frame length randomization across 64 identical requests.
	const frameSamples = 64
	req := handshake.CRLSyncReq{
		MeshID:    "dpi-audit-mesh",
		HaveEpoch: 7,
	}
	distinctFrameLens := make(map[int]struct{}, frameSamples)
	var minFrameLen, maxFrameLen int
	var buf bytes.Buffer

	for i := 0; i < frameSamples; i++ {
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
