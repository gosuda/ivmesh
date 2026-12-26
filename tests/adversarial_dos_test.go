package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"gosuda.org/ivnp"
	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	ctrlserver "gosuda.org/ivmesh/internal/control/server"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
	"z.gfire.dev/supervsr/replication/sim"
)

func dosEnrollHandshake(t *testing.T, baseURL, meshID string) *controlcrypto.Session {
	t.Helper()
	k := kem.Default()
	eKP, err := k.GenerateKeySplit(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeySplit: %v", err)
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	hsClient := connect.NewClient[v1alpha1.ControlHandshakeRequest, v1alpha1.ControlHandshakeResponse](
		http.DefaultClient,
		baseURL+v1alpha1.ProcedureControlAuthHandshake,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)
	resp, err := hsClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL,
		MeshId:            meshID,
		KemSuiteId:        uint32(k.ID()),
		OfferedAeads:      []uint32{uint32(v1alpha1.AEADSuiteAES256GCM)},
		EphemPubClassical: eKP.PubClassical,
		EphemPubPq:        eKP.PubPQ,
		ClientNonce:       nonce,
	}))
	if err != nil {
		t.Fatalf("enroll handshake: %v", err)
	}
	ssC, ssPQ, err := k.DecapsulateSplit(eKP.PrivClassical, eKP.PrivPQ, resp.Msg.CiphertextClassical, resp.Msg.CiphertextPq)
	if err != nil {
		t.Fatalf("DecapsulateSplit: %v", err)
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], resp.Msg.SessionId)
	ms := simDeriveCtrlMasterSecret(meshID, sid, k.ID(), uint16(resp.Msg.SelectedAead), nonce, ssC, ssPQ)
	sess, err := controlcrypto.NewSession(sid, uint16(resp.Msg.SelectedAead), ms, controlcrypto.AuthModeEnroll, false)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return sess
}

func dosSendEnrollRPC(ctx context.Context, baseURL string, sess *controlcrypto.Session, meshID string, nodeID, pakHash []byte, hostname string) (*v1alpha1.ControlCommandBatchReply, error) {
	batchBytes, err := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: nodeID,
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:          nodeID,
						Hostname:        hostname,
						PreAuthKeyHash:  pakHash,
						LeaseTtlSeconds: 3600,
					},
				},
			},
		},
	}).MarshalVT()
	if err != nil {
		return nil, err
	}
	ef, err := sess.SealC2S(v1alpha1.ProcedureControlEnroll, batchBytes)
	if err != nil {
		return nil, err
	}
	client := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		baseURL+v1alpha1.ProcedureControlEnroll,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)
	resp, err := client.CallUnary(ctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId:  ef.SessionID[:],
		Seq:        ef.Seq,
		Ciphertext: ef.Ciphertext,
	}))
	if err != nil {
		return nil, err
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], resp.Msg.SessionId)
	pt, err := sess.OpenS2CUnary(v1alpha1.ProcedureControlEnroll, ef.Seq, controlcrypto.EncryptedFrame{
		SessionID:  sid,
		Seq:        resp.Msg.Seq,
		Ciphertext: resp.Msg.Ciphertext,
	})
	if err != nil {
		return nil, err
	}
	var reply v1alpha1.ControlCommandBatchReply
	if err := reply.UnmarshalVT(pt); err != nil {
		return nil, err
	}
	return &reply, nil
}

func dosBuildControlHeader(msgType uint8, payloadLen uint32) [5]byte {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], payloadLen)
	hdr[4] = msgType
	return hdr
}

func dosWaitGoroutinesStable(t *testing.T, baseline, maxDelta int, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var cur int
	for {
		cur = runtime.NumGoroutine()
		if cur <= baseline+maxDelta {
			return cur
		}
		if time.Now().After(deadline) {
			return cur
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// TestAdversarialHandshakeFloodAndRateLimit floods an engine's port-1 control
// listener with 200 invalid/unauthenticated Cat-5 handshake attempts while a
// legitimate peer connects and exchanges encrypted L3 packets.
func TestAdversarialHandshakeFloodAndRateLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	meshID := "mesh-dos-hs"
	ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448, sign.SuiteMLDSA87Ed448)
	policy := simAllowAllPolicy(t)
	opts := simEngineOpts{
		meshID:               meshID,
		netID:                211,
		partSecret:           []byte("dos-hs-partition-secret"),
		mode:                 engine.ModeDirectZeroHop,
		isRelay:              true,
		enableVQUIC:          true,
		enableVTLS:           true,
		disableRecordPadding: true,
		mountedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.241.0.0/16"),
			netip.MustParsePrefix("fd21::/16"),
		},
		policy: policy,
		ca:     ca,
	}

	nodeA := simCreateNodeIdentity(t, ca, [16]byte{0xA1}, netip.MustParseAddr("10.241.0.10"), netip.MustParseAddr("fd21::10"), []string{"tag:mesh"}, 1)
	nodeB := simCreateNodeIdentity(t, ca, [16]byte{0xA2}, netip.MustParseAddr("10.241.0.20"), netip.MustParseAddr("fd21::20"), []string{"tag:mesh"}, 2)
	nodeAttacker := simCreateNodeIdentity(t, ca, [16]byte{0xAE}, netip.MustParseAddr("10.241.0.99"), netip.MustParseAddr("fd21::99"), []string{"tag:mesh"}, 3)
	nodeRogue := simCreateNodeIdentity(t, ca, [16]byte{0xAF}, netip.MustParseAddr("10.241.0.100"), netip.MustParseAddr("fd21::100"), []string{"tag:mesh"}, 4)

	simStartNodeEngine(t, ctx, nodeA, opts, 1)
	defer nodeA.eng.Close()
	peerOpts := opts
	peerOpts.pinnedRelays = []ivnp.Hash{nodeA.ep.IVNPRouterHash}
	simStartNodeEngine(t, ctx, nodeB, peerOpts, 1)
	defer nodeB.eng.Close()
	simStartNodeEngine(t, ctx, nodeAttacker, peerOpts, 1)
	defer nodeAttacker.eng.Close()
	simStartNodeEngine(t, ctx, nodeRogue, peerOpts, 1)
	defer nodeRogue.eng.Close()

	// Link A <-> B (legitimate). Register nodeAttacker on A (valid peer sending garbage handshakes)
	// and deliberately do NOT register nodeRogue on A (unauthenticated peer).
	simLinkPeers(t, ctx, nodeA, nodeB)
	if err := nodeA.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: nodeAttacker.cert, Endpoints: nodeAttacker.ep}); err != nil {
		t.Fatal(err)
	}
	if err := nodeAttacker.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: nodeA.cert, Endpoints: nodeA.ep}); err != nil {
		t.Fatal(err)
	}
	if err := nodeRogue.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: nodeA.cert, Endpoints: nodeA.ep}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []*simPeerNode{nodeA, nodeB, nodeAttacker} {
		if err := n.eng.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// Do not block on WaitReady for nodeRogue: nodeA rejects unauthenticated routers
	// at the IVNP peer-admission gate. Give nodeRogue a brief window to bind locally.
	{
		rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
		_ = nodeRogue.eng.WaitReady(rctx)
		rcancel()
	}

	baseGoroutines := runtime.NumGoroutine()
	addrA := (ivnp.Addr{Hash: nodeA.destID.Hash(), Port: engine.IVNPControlPort}).String()

	const totalAttempts = 200
	var wg sync.WaitGroup
	sem := make(chan struct{}, 24)
	var attempted atomic.Int64
	var peakGoroutines atomic.Int64
	peakGoroutines.Store(int64(baseGoroutines))

	for i := 0; i < totalAttempts; i++ {
		wg.Add(1)
		sem <- struct{}{}
		attacker := nodeAttacker
		if i%2 == 1 {
			attacker = nodeRogue
		}
		go func(idx int, src *simPeerNode) {
			defer wg.Done()
			defer func() { <-sem }()
			attempted.Add(1)
			if g := int64(runtime.NumGoroutine()); g > peakGoroutines.Load() {
				peakGoroutines.Store(g)
			}
			dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
			defer dcancel()
			conn, err := src.eng.Destination().DialContext(dctx, engine.IVNPNetworkHandle, addrA)
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
			// Send malformed Cat-5 HandshakeInit header + garbage payload.
			hdr := dosBuildControlHeader(handshake.MsgHandshakeInit, 32)
			garbage := make([]byte, len(hdr)+32)
			copy(garbage[:5], hdr[:])
			for j := 5; j < len(garbage); j++ {
				garbage[j] = byte(idx ^ j)
			}
			_, _ = conn.Write(garbage)
			var buf [16]byte
			_, _ = conn.Read(buf[:])
		}(i, attacker)
	}

	// While the flood runs, legitimate peer B must connect and exchange encrypted L3 packets.
	if err := nodeB.eng.InitiateHandshake(ctx, nodeA.id); err != nil {
		t.Fatalf("legitimate InitiateHandshake failed during flood: %v", err)
	}
	simWaitPeerSession(t, nodeA.eng, nodeB.id, 8*time.Second)
	simWaitPeerSession(t, nodeB.eng, nodeA.id, 8*time.Second)

	pkt := simBuildIPv4UDPDF(nodeB.ip4, nodeA.ip4, 41000, 42000, []byte("legit-during-hs-flood"), false)
	simSendUntilDelivered(t, ctx, nodeB, nodeA, pkt, 5*time.Second, "B->A during handshake flood")

	wg.Wait()

	statsA := nodeA.eng.Stats()
	if statsA.HandshakesOK == 0 {
		t.Fatal("expected legitimate handshake to succeed on nodeA")
	}
	if attempted.Load() != totalAttempts {
		t.Fatalf("attempted = %d, want %d", attempted.Load(), totalAttempts)
	}
	// Verify no unbounded goroutine explosion during or after the flood.
	if peak := peakGoroutines.Load(); peak > int64(baseGoroutines+128) {
		t.Fatalf("goroutine explosion during flood: base=%d peak=%d", baseGoroutines, peak)
	}
	after := dosWaitGoroutinesStable(t, baseGoroutines, 24, 3*time.Second)
	t.Logf("hs flood complete: attempts=%d hs_ok=%d hs_fail=%d goroutines base=%d peak=%d after=%d",
		attempted.Load(), statsA.HandshakesOK, statsA.HandshakesFail, baseGoroutines, peakGoroutines.Load(), after)
	if after > baseGoroutines+24 {
		t.Fatalf("goroutines leaked after handshake flood: base=%d after=%d", baseGoroutines, after)
	}
}

// TestAdversarialPort1SlowlorisCaps opens 60+ idle partial-header port-1 control
// streams from misbehaving peers and verifies per-peer/global caps keep a
// legitimate peer healthy without goroutine leaks.
func TestAdversarialPort1SlowlorisCaps(t *testing.T) {
	if engine.ControlStreamIdleTimeout <= 0 || engine.MaxControlStreamsPerPeer <= 0 || engine.MaxGlobalControlStreams <= 0 {
		t.Fatalf("invalid control stream caps: idle=%v perPeer=%d global=%d",
			engine.ControlStreamIdleTimeout, engine.MaxControlStreamsPerPeer, engine.MaxGlobalControlStreams)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	meshID := "mesh-dos-slowloris"
	ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448, sign.SuiteMLDSA87Ed448)
	policy := simAllowAllPolicy(t)
	opts := simEngineOpts{
		meshID:               meshID,
		netID:                212,
		partSecret:           []byte("dos-slowloris-partition-secret"),
		mode:                 engine.ModeDirectZeroHop,
		isRelay:              true,
		enableVQUIC:          true,
		enableVTLS:           true,
		disableRecordPadding: true,
		mountedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.242.0.0/16"),
			netip.MustParsePrefix("fd22::/16"),
		},
		policy: policy,
		ca:     ca,
	}

	nodeA := simCreateNodeIdentity(t, ca, [16]byte{0xB1}, netip.MustParseAddr("10.242.0.10"), netip.MustParseAddr("fd22::10"), []string{"tag:mesh"}, 1)
	nodeB := simCreateNodeIdentity(t, ca, [16]byte{0xB2}, netip.MustParseAddr("10.242.0.20"), netip.MustParseAddr("fd22::20"), []string{"tag:mesh"}, 2)
	const badPeers = 4
	badNodes := make([]*simPeerNode, badPeers)
	for i := range badPeers {
		badNodes[i] = simCreateNodeIdentity(
			t, ca,
			[16]byte{0xBA, byte(i + 1)},
			netip.MustParseAddr(fmt.Sprintf("10.242.0.%d", 50+i)),
			netip.MustParseAddr(fmt.Sprintf("fd22::%x", 50+i)),
			[]string{"tag:mesh"},
			uint64(10+i),
		)
	}

	simStartNodeEngine(t, ctx, nodeA, opts, 1)
	defer nodeA.eng.Close()
	peerOpts := opts
	peerOpts.pinnedRelays = []ivnp.Hash{nodeA.ep.IVNPRouterHash}
	simStartNodeEngine(t, ctx, nodeB, peerOpts, 1)
	defer nodeB.eng.Close()
	simLinkPeers(t, ctx, nodeA, nodeB)
	for _, m := range badNodes {
		simStartNodeEngine(t, ctx, m, peerOpts, 1)
		defer m.eng.Close()
		simLinkPeers(t, ctx, nodeA, m)
	}
	for _, n := range append([]*simPeerNode{nodeA, nodeB}, badNodes...) {
		if err := n.eng.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}
	}

	baseGoroutines := runtime.NumGoroutine()
	addrA := (ivnp.Addr{Hash: nodeA.destID.Hash(), Port: engine.IVNPControlPort}).String()

	// Open 64 idle partial-header control streams (16 per misbehaving peer).
	// Each writes only 2 bytes of the 5-byte frame header and holds the stream open.
	const streamsPerPeer = 16
	const totalSlowloris = badPeers * streamsPerPeer
	type heldStream struct {
		conn interface {
			Close() error
			Read([]byte) (int, error)
			SetReadDeadline(time.Time) error
		}
	}
	var mu sync.Mutex
	held := make([]heldStream, 0, totalSlowloris)
	var wg sync.WaitGroup
	for _, m := range badNodes {
		for j := 0; j < streamsPerPeer; j++ {
			wg.Add(1)
			go func(src *simPeerNode) {
				defer wg.Done()
				dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
				defer dcancel()
				c, err := src.eng.Destination().DialContext(dctx, engine.IVNPNetworkHandle, addrA)
				if err != nil {
					return
				}
				// Partial 2-byte header (slowloris stall).
				_, _ = c.Write([]byte{0x00, 0x01})
				mu.Lock()
				held = append(held, heldStream{conn: c})
				mu.Unlock()
			}(m)
		}
	}
	wg.Wait()

	if len(held) < 40 {
		t.Fatalf("expected at least 40 slowloris streams attempted/opened, got %d", len(held))
	}

	// Wait briefly for per-peer cap (MaxControlStreamsPerPeer=2) eviction to close oldest streams.
	time.Sleep(250 * time.Millisecond)
	var evicted int
	for _, hs := range held {
		_ = hs.conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
		var b [1]byte
		if _, err := hs.conn.Read(b[:]); err != nil {
			// Check whether evicted (EOF/closed) rather than still stalled (timeout).
			if ne, ok := err.(interface{ Timeout() bool }); !ok || !ne.Timeout() {
				evicted++
			}
		}
	}
	if evicted == 0 {
		t.Fatalf("expected MaxControlStreamsPerPeer=%d to evict excess slowloris streams (held=%d, evicted=0)",
			engine.MaxControlStreamsPerPeer, len(held))
	}

	// Legitimate peer B must still handshake and exchange encrypted L3 packets without starvation.
	if err := nodeB.eng.InitiateHandshake(ctx, nodeA.id); err != nil {
		t.Fatalf("legitimate InitiateHandshake starved by slowloris: %v", err)
	}
	simWaitPeerSession(t, nodeA.eng, nodeB.id, 8*time.Second)
	simWaitPeerSession(t, nodeB.eng, nodeA.id, 8*time.Second)
	pkt := simBuildIPv4UDPDF(nodeB.ip4, nodeA.ip4, 43000, 44000, []byte("legit-during-slowloris"), false)
	simSendUntilDelivered(t, ctx, nodeB, nodeA, pkt, 5*time.Second, "B->A during slowloris")

	// Close all remaining slowloris streams and confirm goroutines settle cleanly.
	for _, hs := range held {
		_ = hs.conn.Close()
	}
	after := dosWaitGoroutinesStable(t, baseGoroutines, 24, 3*time.Second)
	t.Logf("slowloris complete: opened=%d evicted=%d goroutines base=%d after=%d", len(held), evicted, baseGoroutines, after)
	if after > baseGoroutines+24 {
		t.Fatalf("goroutines leaked after slowloris cleanup: base=%d after=%d", baseGoroutines, after)
	}
}

// TestAdversarialSlowSyncStreamAndMassCRLRevocation attaches a stalled SyncStream
// subscriber alongside a healthy subscriber on ControlServer, submits 520 node
// revocations in batches, and verifies the healthy subscriber receives all
// revocations promptly without blocking.
func TestAdversarialSlowSyncStreamAndMassCRLRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	meshID := "mesh-dos-sync"
	trust := newSimControlTrust(t, meshID)
	s := sign.Default()

	nodeFast := newSimPeerNodeForControl(t, meshID, trust, 1, "fast-sub")
	nodeSlow := newSimPeerNodeForControl(t, meshID, trust, 2, "slow-sub")

	sm, err := statemachine.New(statemachine.Config{
		Cluster:  replication.DefaultClusterConfig(),
		SyncMode: true,
	})
	if err != nil {
		t.Fatalf("statemachine.New: %v", err)
	}
	defer sm.Close()
	var opMu sync.Mutex
	var opCounter uint64
	replyBuf := make([]byte, sm.Capacities().ReplyBytes)
	submitFn := func(_ context.Context, op protocol.Operation, body []byte) ([]byte, error) {
		opMu.Lock()
		defer opMu.Unlock()
		opCounter++
		n, err := sm.Commit(replication.CommitInput{
			Operation: op,
			Body:      body,
			Timestamp: uint64(time.Now().UnixNano()),
			Op:        protocol.Op(opCounter),
		}, 0, replyBuf)
		if err != nil {
			return nil, err
		}
		out := make([]byte, n)
		copy(out, replyBuf[:n])
		return out, nil
	}
	createBatch, err := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: bytes.Repeat([]byte{0x01}, 16),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
						TrustBundle: trust.tb.CloneVT(),
						InitialPolicy: &v1alpha1.MeshPolicySpec{
							DefaultAction: "deny",
							Rules: []*v1alpha1.PolicyRule{
								{Id: "allow-all", Src: []string{"*"}, Dst: []string{"*"}, Action: "allow"},
							},
						},
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{0x02}, 16),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              nodeFast.id,
						Hostname:            "fast-sub",
						RequestedTags:       []string{"tag:node"},
						IdentitySignSuiteId: uint32(s.ID()),
						IdentityPubKey:      nodeFast.pub,
						LeaseTtlSeconds:     3600,
					},
				},
			},
		},
	}).MarshalVT()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := submitFn(ctx, statemachine.OpControlBatch, createBatch); err != nil {
		t.Fatalf("seed control SM: %v", err)
	}

	// Enroll slow subscriber + 520 target nodes to revoke.
	const revokeCount = 520
	enrollCmds := []*v1alpha1.ControlCommand{
		{
			ClientRequestId: ctlNodeID(50000),
			MeshId:          meshID,
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:              nodeSlow.id,
					Hostname:            "slow-sub",
					RequestedTags:       []string{"tag:node"},
					IdentitySignSuiteId: uint32(s.ID()),
					IdentityPubKey:      nodeSlow.pub,
					LeaseTtlSeconds:     3600,
				},
			},
		},
	}
	targetIDs := make([][]byte, revokeCount)
	for i := range revokeCount {
		nid := ctlNodeID(uint64(1000 + i))
		targetIDs[i] = nid
		enrollCmds = append(enrollCmds, &v1alpha1.ControlCommand{
			ClientRequestId: ctlNodeID(uint64(60000 + i)),
			MeshId:          meshID,
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          nid,
					Hostname:        fmt.Sprintf("victim-%d", i),
					RequestedTags:   []string{"tag:node"},
					LeaseTtlSeconds: 3600,
				},
			},
		})
	}
	// Submit enrollment in batches of 40 so each stays within command batch limits.
	for start := 0; start < len(enrollCmds); start += 40 {
		end := start + 40
		if end > len(enrollCmds) {
			end = len(enrollCmds)
		}
		raw, err := (&v1alpha1.ControlCommandBatch{Commands: enrollCmds[start:end]}).MarshalVT()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := submitFn(ctx, statemachine.OpControlBatch, raw); err != nil {
			t.Fatalf("enroll batch [%d:%d]: %v", start, end, err)
		}
	}

	ctrl, err := ctrlserver.NewControlServer(ctrlserver.Config{
		StateMachine:       sm,
		Submit:             submitFn,
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: trust.repPrivs[0],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.CloseSessions()
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// Helper to open SyncStream and return stream + cipher.
	openStream := func(sctx context.Context, n simCtrlNode) (*connect.ServerStreamForClient[v1alpha1.EncryptedEnvelope], *controlcrypto.StreamCipher) {
		certMsg := trust.signProtoNodeCert(t, meshID, n.id, n.pub, n.serial)
		sess := simControlHandshakeNode(t, sctx, ts.URL, meshID, certMsg, n.priv, trust.repPubs[0])
		subReqBytes, err := (&v1alpha1.SyncStreamRequest{MeshId: meshID, NodeId: n.id}).MarshalVT()
		if err != nil {
			t.Fatal(err)
		}
		efSub, err := sess.SealC2S(v1alpha1.ProcedureControlSyncStream, subReqBytes)
		if err != nil {
			t.Fatal(err)
		}
		sc, err := sess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, efSub.Seq)
		if err != nil {
			t.Fatal(err)
		}
		client := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
			http.DefaultClient,
			ts.URL+v1alpha1.ProcedureControlSyncStream,
			connect.WithCodec(v1alpha1.VTProtoCodec{}),
		)
		stream, err := client.CallServerStream(sctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
			SessionId:  efSub.SessionID[:],
			Seq:        efSub.Seq,
			Ciphertext: efSub.Ciphertext,
		}))
		if err != nil {
			sc.Close()
			t.Fatalf("CallServerStream: %v", err)
		}
		return stream, sc
	}

	readDelta := func(stream *connect.ServerStreamForClient[v1alpha1.EncryptedEnvelope], sc *controlcrypto.StreamCipher) (*v1alpha1.MeshDelta, error) {
		if !stream.Receive() {
			if err := stream.Err(); err != nil {
				return nil, err
			}
			return nil, context.Canceled
		}
		msg := stream.Msg()
		var sid [controlcrypto.SessionIDSize]byte
		copy(sid[:], msg.SessionId)
		pt, err := sc.Open(controlcrypto.EncryptedFrame{
			SessionID:  sid,
			Seq:        msg.Seq,
			Ciphertext: msg.Ciphertext,
		})
		if err != nil {
			return nil, err
		}
		var delta v1alpha1.MeshDelta
		if err := delta.UnmarshalVT(pt); err != nil {
			return nil, err
		}
		return &delta, nil
	}

	// Open stalled slow subscriber: read initial full resync and then stop reading completely.
	slowCtx, slowCancel := context.WithCancel(ctx)
	slowStream, slowSC := openStream(slowCtx, nodeSlow)
	defer slowSC.Close()
	defer slowStream.Close()
	defer slowCancel()
	if d, err := readDelta(slowStream, slowSC); err != nil || !d.FullResync {
		t.Fatalf("slow subscriber initial sync failed: err=%v full=%v", err, d != nil && d.FullResync)
	}

	// Open healthy fast subscriber.
	fastCtx, fastCancel := context.WithCancel(ctx)
	fastStream, fastSC := openStream(fastCtx, nodeFast)
	defer fastSC.Close()
	defer fastStream.Close()
	defer fastCancel()
	initFast, err := readDelta(fastStream, fastSC)
	if err != nil || !initFast.FullResync {
		t.Fatalf("fast subscriber initial sync failed: err=%v", err)
	}

	// Consume fast subscriber deltas in background, tracking revoked nodes.
	revokedSeen := make(map[string]struct{}, revokeCount)
	allRevokedCh := make(chan struct{})
	fastErrCh := make(chan error, 1)
	go func() {
		defer close(allRevokedCh)
		for len(revokedSeen) < revokeCount {
			d, err := readDelta(fastStream, fastSC)
			if err != nil {
				fastErrCh <- err
				return
			}
			for _, rem := range d.NodesRemoved {
				revokedSeen[string(rem)] = struct{}{}
			}
			// Handle FullResync eviction recovery if DeltaChain rotated.
			if d.FullResync {
				present := make(map[string]struct{}, len(d.NodesAdded))
				for _, p := range d.NodesAdded {
					present[string(p.NodeId)] = struct{}{}
				}
				for _, tid := range targetIDs {
					if _, ok := present[string(tid)]; !ok {
						revokedSeen[string(tid)] = struct{}{}
					}
				}
			}
		}
	}()

	// Submit mass revocation batch (520 revocations in batches of 25).
	startRevoke := time.Now()
	for start := 0; start < revokeCount; start += 25 {
		end := start + 25
		if end > revokeCount {
			end = revokeCount
		}
		cmds := make([]*v1alpha1.ControlCommand, 0, end-start)
		for i := start; i < end; i++ {
			cmds = append(cmds, &v1alpha1.ControlCommand{
				ClientRequestId: ctlNodeID(uint64(80000 + i)),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_RevokeNode{
					RevokeNode: &v1alpha1.RevokeNodeCmd{
						NodeId: targetIDs[i],
						Reason: "mass-revocation-dos-test",
					},
				},
			})
		}
		raw, err := (&v1alpha1.ControlCommandBatch{Commands: cmds}).MarshalVT()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := submitFn(ctx, statemachine.OpControlBatch, raw); err != nil {
			t.Fatalf("revoke batch [%d:%d]: %v", start, end, err)
		}
	}

	select {
	case err := <-fastErrCh:
		t.Fatalf("fast subscriber failed during mass revocation: %v", err)
	case <-allRevokedCh:
		t.Logf("fast subscriber received all %d revocations in %v with stalled slow subscriber attached",
			revokeCount, time.Since(startRevoke))
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for fast subscriber to receive %d revocations", revokeCount)
	}
}

type simCtrlNode struct {
	id     []byte
	pub    []byte
	priv   []byte
	serial uint64
}

func newSimPeerNodeForControl(t *testing.T, _ string, _ *simControlTrust, idx uint64, _ string) simCtrlNode {
	t.Helper()
	pub, priv, err := sign.Default().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return simCtrlNode{
		id:     ctlNodeID(idx),
		pub:    pub,
		priv:   priv,
		serial: 100 + idx,
	}
}

// TestAdversarialStorageBitFlipAndVSRRecovery verifies fail-closed checksum/format
// rejection on corrupted blocks and clean VSR cluster recovery after injecting a
// durable storage bit-flip into one replica of a 3-node quorum.
func TestAdversarialStorageBitFlipAndVSRRecovery(t *testing.T) {
	ctx := context.Background()
	cfg := ctlSimConfig(3, 0)
	cfg.Cluster.PipelineMax = 2
	cfg.Cluster.ViewChangeHeadersSuffixMax = 3
	cfg.Cluster.CompactionOps = 4
	cfg.Cluster.JournalSlots = 32
	validator := statemachine.NewBlockValidator(cfg.Cluster.BlockSize, statemachine.WithNoPrune(true))
	cfg.BlockValidator = validator

	// 1. Direct fail-closed block validation check on single-bit flips.
	meta := statemachine.EncodeBlockIndexMetadata(1, 0, statemachine.BlockFormatVersion)
	var sampleSum [16]byte
	for i := range sampleSum {
		sampleSum[i] = byte(i + 1)
	}
	body, err := statemachine.EncodeBlockIndexBody([]statemachine.DirectoryEntry{
		{
			FirstShardKey:     statemachine.ShardKey{0x01},
			ChildType:         protocol.BlockValue,
			ChildAddress:      1,
			ChildChecksum:     protocol.Checksum(sampleSum),
			CreatedSnapshotOp: 1,
			ChildBodySize:     64,
			SubtreeBlockCount: 1,
			RecordCount:       1,
		},
	})
	if err != nil {
		t.Fatalf("EncodeBlockIndexBody: %v", err)
	}
	input := replication.BlockValidationInput{
		Reference:          replication.BlockReference{Address: 1, Checksum: protocol.Checksum(sampleSum)},
		Type:               protocol.BlockIndex,
		Metadata:           meta,
		Body:               body,
		Snapshot:           1,
		NeededAtCheckpoint: 1,
	}
	var out [16]replication.BlockRequirement
	if _, err := validator.ValidateBlock(input, out[:]); err != nil {
		t.Fatalf("ValidateBlock rejected valid block: %v", err)
	}
	badMeta := input
	badMeta.Metadata[0] ^= 0x01
	if _, err := validator.ValidateBlock(badMeta, out[:]); err == nil {
		t.Fatal("ValidateBlock accepted bit-flipped metadata")
	}
	badBody := input
	badBody.Body = append([]byte(nil), body...)
	badBody.Body[0] ^= 0x80
	if _, err := validator.ValidateBlock(badBody, out[:]); err == nil {
		t.Fatal("ValidateBlock accepted bit-flipped body")
	}

	// 2. 3-node VSR cluster durable storage bit-flip injection and recovery.
	machines := make([]*statemachine.StateMachine, 3)
	cluster, err := sim.NewCluster(ctx, cfg, func(idx protocol.ReplicaIndex) replication.StateMachine {
		sm, serr := statemachine.New(statemachine.Config{
			Cluster:   cfg.Cluster,
			GroupID:   "dos-bitflip-vsr",
			SyncMode:  true,
			Validator: validator,
		})
		if serr != nil {
			panic(serr)
		}
		machines[idx] = sm
		return sm
	})
	if err != nil {
		t.Fatalf("sim.NewCluster: %v", err)
	}
	defer cluster.Close(ctx)
	for i := range 3 {
		machines[i].SetClock(cluster.MemberClock(protocol.ReplicaIndex(i)))
	}
	cluster.SetAllClocksSynchronized(true)

	ev := &ctlSimClientEvents{}
	client, err := cluster.AddClient(protocol.ClientID{7, 7, 1}, ev)
	if err != nil {
		t.Fatal(err)
	}
	ctlRegister(t, cluster, client, ev)

	tb, _, _ := ctlTrustBundle(t, "bitflip")
	createRep := ctlReply(t, ctlSubmit(t, cluster, client, ev, statemachine.OpControlBatch, ctlBatch(t, false, &v1alpha1.ControlCommand{
		ClientRequestId: ctlNodeID(10),
		MeshId:          "bitflip",
		Body: &v1alpha1.ControlCommand_CreateMesh{
			CreateMesh: &v1alpha1.CreateMeshCmd{
				Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.243.0.0/16"},
				TrustBundle: tb,
			},
		},
	})).Body)
	if createRep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("CreateMesh failed: %+v", createRep.Results[0])
	}

	var lastOp uint64
	for i := uint64(1); i <= 40; i++ {
		rep := ctlReply(t, ctlSubmit(t, cluster, client, ev, statemachine.OpControlBatch, ctlBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: ctlNodeID(100 + i),
			MeshId:          "bitflip",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          ctlNodeID(i),
					Hostname:        fmt.Sprintf("bf-%d", i),
					LeaseTtlSeconds: 3600,
				},
			},
		})).Body)
		if rep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("EnrollNode %d failed: %+v", i, rep.Results[0])
		}
		lastOp = rep.ClusterOp
	}
	ctlWaitOp(t, cluster, machines, lastOp)

	// Flip a bit inside replica 2's durable storage (scan past superblock header
	// for a non-zero durable byte in the data/checkpoint/journal region).
	st2 := cluster.Storage(2)
	durable := st2.DurableBytes()
	var flipOffset uint64
	searchStart := len(durable) / 2
	for i := searchStart; i < len(durable); i++ {
		if durable[i] != 0 {
			flipOffset = uint64(i)
			break
		}
	}
	if flipOffset == 0 {
		for i := 0; i < len(durable); i++ {
			if durable[i] != 0 {
				flipOffset = uint64(i)
				break
			}
		}
	}
	if flipOffset == 0 {
		t.Fatal("replica 2 durable storage unexpectedly all zero")
	}
	if err := st2.CorruptDurable(flipOffset, 0x01); err != nil {
		t.Fatalf("CorruptDurable(%d): %v", flipOffset, err)
	}

	// Crash and restart replica 2 so it reloads and detects/repairs corrupted storage from quorum.
	if err := cluster.Crash(ctx, 2); err != nil {
		t.Fatalf("Crash(2): %v", err)
	}
	if err := cluster.Restart(ctx, 2); err != nil {
		t.Fatalf("Restart(2): %v", err)
	}
	machines[2].SetClock(cluster.MemberClock(2))

	// Submit additional enrollments across quorum and verify convergence to identical digest.
	for i := uint64(41); i <= 55; i++ {
		rep := ctlReply(t, ctlSubmit(t, cluster, client, ev, statemachine.OpControlBatch, ctlBatch(t, false, &v1alpha1.ControlCommand{
			ClientRequestId: ctlNodeID(100 + i),
			MeshId:          "bitflip",
			Body: &v1alpha1.ControlCommand_EnrollNode{
				EnrollNode: &v1alpha1.EnrollNodeCmd{
					NodeId:          ctlNodeID(i),
					Hostname:        fmt.Sprintf("bf-%d", i),
					LeaseTtlSeconds: 3600,
				},
			},
		})).Body)
		if rep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("post-corrupt EnrollNode %d failed: %+v", i, rep.Results[0])
		}
		lastOp = rep.ClusterOp
	}
	ctlWaitOp(t, cluster, machines, lastOp)

	wantDigest := machines[0].StateDigest()
	for i := 1; i < 3; i++ {
		if machines[i].StateDigest() != wantDigest {
			t.Fatalf("replica %d digest mismatch after bit-flip recovery (offset=%d)", i, flipOffset)
		}
	}
	if err := cluster.CheckInvariants(); err != nil {
		t.Fatalf("cluster.CheckInvariants: %v", err)
	}
	t.Logf("bit-flip recovery verified: offset=%d lastOp=%d durableBytes=%d", flipOffset, lastOp, len(durable))
}

// TestAdversarialPreAuthKeyBruteForceAndReplay verifies random PreAuthKey hashes
// fail closed and concurrent replay of a single-use PreAuthKey from 32 goroutines
// allows exactly 1 enrollment and rejects 31 with zero double-use or panic.
func TestAdversarialPreAuthKeyBruteForceAndReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	meshID := "mesh-dos-pak"
	trust := newSimControlTrust(t, meshID)
	s := sign.Default()

	adminNode := newSimPeerNodeForControl(t, meshID, trust, 1, "admin")
	sm, submitFn := simSeedControlSM(t, meshID, trust, adminNode.id, adminNode.pub)
	defer sm.Close()

	// Create a single-use PreAuthKey.
	pakSecret := []byte("ivmesh-single-use-secret-key-v1")
	pakHashArr := sha256.Sum256(pakSecret)
	pakHash := pakHashArr[:]
	createPakRaw, err := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: ctlNodeID(9001),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
					CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
						KeyHash:       pakHash,
						CreatedBy:     "admin",
						Tags:          []string{"tag:node"},
						Reusable:      false,
						ExpiresAtNano: time.Now().Add(time.Hour).UnixNano(),
					},
				},
			},
		},
	}).MarshalVT()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := submitFn(ctx, statemachine.OpControlBatch, createPakRaw); err != nil {
		t.Fatalf("CreatePreAuthKey: %v", err)
	}

	ctrl, err := ctrlserver.NewControlServer(ctrlserver.Config{
		StateMachine:       sm,
		Submit:             submitFn,
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: trust.repPrivs[0],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.CloseSessions()
	ts := httptest.NewServer(ctrl.Handler())
	defer ts.Close()

	// 1. Brute-force wrong hashes must all fail.
	bfSess := dosEnrollHandshake(t, ts.URL, meshID)
	for i := range 16 {
		wrong := sha256.Sum256([]byte(fmt.Sprintf("wrong-guess-%d", i)))
		rep, err := dosSendEnrollRPC(ctx, ts.URL, bfSess, meshID, ctlNodeID(uint64(2000+i)), wrong[:], fmt.Sprintf("bf-%d", i))
		if err == nil && len(rep.Results) > 0 && rep.Results[0].Status == v1alpha1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("brute-force attempt %d unexpectedly succeeded", i)
		}
	}

	// 2. Concurrent replay of the valid single-use PreAuthKey from 32 goroutines.
	const contenders = 32
	sessions := make([]*controlcrypto.Session, contenders)
	for i := range contenders {
		sessions[i] = dosEnrollHandshake(t, ts.URL, meshID)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var okCount, failCount atomic.Int32
	for i := range contenders {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			nid := ctlNodeID(uint64(3000 + idx))
			rep, err := dosSendEnrollRPC(ctx, ts.URL, sessions[idx], meshID, nid, pakHash, fmt.Sprintf("replay-%d", idx))
			if err == nil && len(rep.Results) == 1 && rep.Results[0].Status == v1alpha1.CommandStatus_COMMAND_STATUS_OK {
				okCount.Add(1)
				return
			}
			failCount.Add(1)
		}(i)
	}
	close(start)
	wg.Wait()

	if okCount.Load() != 1 || failCount.Load() != contenders-1 {
		t.Fatalf("single-use PreAuthKey replay violated invariant: ok=%d fail=%d (want 1/%d)",
			okCount.Load(), failCount.Load(), contenders-1)
	}
	// Verify post-use replay also fails.
	postSess := dosEnrollHandshake(t, ts.URL, meshID)
	repPost, err := dosSendEnrollRPC(ctx, ts.URL, postSess, meshID, ctlNodeID(9999), pakHash, "post-replay")
	if err == nil && len(repPost.Results) == 1 && repPost.Results[0].Status == v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatal("post-consumption replay of single-use PreAuthKey succeeded")
	}
}
