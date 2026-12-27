package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

func makeTestSessionState(t *testing.T, localIdx, remoteIdx uint32, createdAt time.Time, localCert, peerCert *cert.NodeCert, epoch uint64) *handshake.SessionState {
	t.Helper()
	txKey := bytes.Repeat([]byte{0x11}, 32)
	rxKey := bytes.Repeat([]byte{0x22}, 32)
	txIV := bytes.Repeat([]byte{0x33}, 12)
	rxIV := bytes.Repeat([]byte{0x44}, 12)
	sc, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID:       aead.SuiteAES256GCM,
		LocalRxIndex:  localIdx,
		RemoteRxIndex: remoteIdx,
		TxKey:         txKey,
		TxIV:          txIV,
		RxKey:         rxKey,
		RxIV:          rxIV,
		CreatedAt:     createdAt,
	})
	if err != nil {
		t.Fatalf("NewSessionCipher: %v", err)
	}
	return &handshake.SessionState{
		Cipher:       sc,
		LocalCert:    localCert,
		PeerCert:     peerCert,
		SelectedAEAD: aead.SuiteAES256GCM,
		KEMSuiteID:   kem.SuiteP521MLKEM1024,
		RekeyEpoch:   epoch,
	}
}

type singleEngineFixture struct {
	ca       *testCA
	eng      *Engine
	dev      *device.ChannelPacketDevice
	id       *ivnp.Identity
	nodeID   [16]byte
	cert     *cert.NodeCert
	priv     []byte
	nowMu    sync.Mutex
	curTime  time.Time
}

func newSingleEngineFixture(t *testing.T, meshID string, netID uint32, nodeID [16]byte, ipv4, ipv6 string, ca *testCA) *singleEngineFixture {
	t.Helper()
	if ca == nil {
		ca = newTestCA(t, meshID)
	}
	id, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.ReleaseSensitive)

	nc, priv := ca.issueNodeCert(t, nodeID, ivnp.Hash(id.Hash()), ipv4, ipv6, []string{"tag:node"}, uint64(nodeID[0])+100)
	policy, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{
			{
				ID:     "allow-nodes",
				Src:    []string{"tag:node"},
				Dst:    []string{"tag:node"},
				Proto:  "any",
				Action: acl.ActionAllow,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	fx := &singleEngineFixture{
		ca:      ca,
		id:      id,
		nodeID:  nodeID,
		cert:    nc,
		priv:    priv,
		curTime: time.Now(),
	}
	nowFn := func() time.Time {
		fx.nowMu.Lock()
		defer fx.nowMu.Unlock()
		return fx.curTime
	}

	bind := reserveLoopbackUDP(t)
	dev := device.NewChannelPacketDevice("sim-unit", l3.DefaultTUNMTU, 64, 16)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := New(t.Context(), EngineConfig{
		IVNP: IVNPOptions{
			MeshID:          meshID,
			NetID:           netID,
			PartitionSecret: []byte("unit-audit-partition-secret"),
			Mode:            ModeDirectZeroHop,
			Profile:         ProfileDesktop,
			IsRelay:         true,
			Identity:        id,
			EnableVQUIC:     true,
			DisableVTLS:     true,
			VQUICBind:       bind,
			VQUICAdvertised: bind,
			VQUICSNIs:       []string{"fonts.gstatic.com"},
			Logger:          logger,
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
			Now:            nowFn,
		},
		Policy: policy,
		LocalContext: cryptokey.LocalContext{
			MountedMeshCIDRs: []netip.Prefix{
				netip.MustParsePrefix("10.240.0.0/16"),
				netip.MustParsePrefix("fd11:2233:4455::/48"),
			},
		},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("New engine: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	fx.eng = eng
	fx.dev = dev
	return fx
}

func (fx *singleEngineFixture) advance(d time.Duration) {
	fx.nowMu.Lock()
	fx.curTime = fx.curTime.Add(d)
	fx.nowMu.Unlock()
}

func (fx *singleEngineFixture) now() time.Time {
	fx.nowMu.Lock()
	defer fx.nowMu.Unlock()
	return fx.curTime
}

func (fx *singleEngineFixture) makeSignedEndpoints(t *testing.T, seq uint64, routerInfoOverride []byte) *cert.NodeEndpoints {
	t.Helper()
	ri := routerInfoOverride
	if ri == nil {
		var err error
		ri, err = fx.eng.ExportLocalRouterInfo()
		if err != nil {
			t.Fatal(err)
		}
	}
	ep := &cert.NodeEndpoints{
		MeshID:             fx.ca.meshID,
		NodeID:             fx.nodeID,
		Seq:                seq,
		ExpiresAt:          time.Now().Unix() + 3600,
		IVNPRouterHash:     [32]byte(fx.eng.Router().Hash()),
		IVNPDestB32:        fx.eng.Destination().B32(),
		IVNPRouterInfoWire: ri,
	}
	if err := cert.SignNodeEndpoints(rand.Reader, ep, sign.SuiteMLDSA87Ed448, fx.priv); err != nil {
		t.Fatal(err)
	}
	return ep
}

func TestEngineHardExpiryRetiresSessionAndIdleReaperWipesKeys(t *testing.T) {
	fxA := newSingleEngineFixture(t, "mesh-expiry", 110, [16]byte{0x01}, "10.240.0.10", "fd11:2233:4455::10", nil)
	fxB := newSingleEngineFixture(t, "mesh-expiry", 110, [16]byte{0x02}, "10.240.0.20", "fd11:2233:4455::20", fxA.ca)

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}

	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[fxB.nodeID]
	fxA.eng.peersMu.RUnlock()

	// 1. Install active + prev sessions and verify idle reaper does not wipe before 180s.
	t0 := fxA.now()
	prevState := makeTestSessionState(t, 100, 101, t0, fxA.cert, fxB.cert, 0)
	activeState := makeTestSessionState(t, 200, 201, t0, fxA.cert, fxB.cert, 1)
	if !fxA.eng.installSession(peerB, prevState, nil, false, nil) {
		t.Fatal("installSession(prevState) failed")
	}
	if !fxA.eng.installSession(peerB, activeState, nil, true, prevState) {
		t.Fatal("installSession(activeState) failed")
	}

	fxA.advance(170 * time.Second)
	fxA.eng.reapIdleSessions(fxA.now())
	peerB.mu.Lock()
	stillActive := peerB.active == activeState
	peerB.mu.Unlock()
	if !stillActive {
		t.Fatal("session wiped prematurely before IdleWipeTime (180s)")
	}

	// Advance past 180s idle timeout: idle reaper must wipe both active and prev keys.
	fxA.advance(20 * time.Second)
	fxA.eng.reapIdleSessions(fxA.now())

	peerB.mu.Lock()
	gotActive := peerB.active
	gotPrev := peerB.prev
	peerB.mu.Unlock()
	if gotActive != nil || gotPrev != nil {
		t.Fatalf("expected active and prev nil after idle reap, got active=%v prev=%v", gotActive, gotPrev)
	}
	fxA.eng.rxMu.RLock()
	_, activeInRx := fxA.eng.rxSessions[200]
	_, prevInRx := fxA.eng.rxSessions[100]
	fxA.eng.rxMu.RUnlock()
	if activeInRx || prevInRx {
		t.Fatalf("reaped sessions still present in rxSessions: active=%v prev=%v", activeInRx, prevInRx)
	}
	if _, _, err := activeState.Cipher.SealFrame(nil, envelope.FrameKeepalive, nil); !errors.Is(err, envelope.ErrSessionClosed) {
		t.Fatalf("active cipher after idle reap err = %v, want ErrSessionClosed", err)
	}
	if _, _, err := prevState.Cipher.SealFrame(nil, envelope.FrameKeepalive, nil); !errors.Is(err, envelope.ErrSessionClosed) {
		t.Fatalf("prev cipher after idle reap err = %v, want ErrSessionClosed", err)
	}

	// 2. Hard-expired active session: maybeStartHandshake must allow fresh handshake
	// and retire/clear the expired active session.
	hardExpired := makeTestSessionState(t, 300, 301, fxA.now().Add(-envelope.HardRekeyTime-time.Second), fxA.cert, fxB.cert, 2)
	if !fxA.eng.installSession(peerB, hardExpired, nil, false, nil) {
		t.Fatal("installSession(hardExpired) failed")
	}
	peerB.dialLimiter.Reset()
	fxA.eng.maybeStartHandshake(peerB)

	peerB.mu.Lock()
	retired := peerB.active != hardExpired
	peerB.mu.Unlock()
	if !retired {
		t.Fatal("maybeStartHandshake did not retire hard-expired active session")
	}
	if _, _, err := hardExpired.Cipher.SealFrame(nil, envelope.FrameKeepalive, nil); !errors.Is(err, envelope.ErrSessionClosed) {
		t.Fatalf("hard-expired cipher err = %v, want ErrSessionClosed", err)
	}
}

func TestEngineSoftRekeyGlareResolutionAndStalePrevGuard(t *testing.T) {
	// Node A has smaller NodeID (0x01), Node B has greater NodeID (0x09).
	fxA := newSingleEngineFixture(t, "mesh-glare", 111, [16]byte{0x01}, "10.240.0.10", "fd11:2233:4455::10", nil)
	fxB := newSingleEngineFixture(t, "mesh-glare", 111, [16]byte{0x09}, "10.240.0.20", "fd11:2233:4455::20", fxA.ca)

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := fxB.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxA.cert, Endpoints: fxA.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}

	// 1. Unit-test glare direction in handleInboundRekey:
	// On B (localID > peerID): reject inbound RekeyInit and do NOT cancel local rekey.
	fxB.eng.peersMu.RLock()
	peerAOnB := fxB.eng.peersByID[fxA.nodeID]
	fxB.eng.peersMu.RUnlock()

	sB := makeTestSessionState(t, 400, 401, fxB.now(), fxB.cert, fxA.cert, 0)
	if !fxB.eng.installSession(peerAOnB, sB, nil, false, nil) {
		t.Fatal("installSession on B failed")
	}
	var bCanceled atomic.Bool
	peerAOnB.mu.Lock()
	peerAOnB.rekeying = true
	peerAOnB.rekeyCancel = func() { bCanceled.Store(true) }
	peerAOnB.mu.Unlock()

	c1, c2 := net.Pipe()
	err := fxB.eng.handleInboundRekey(c1, peerAOnB)
	_ = c1.Close()
	_ = c2.Close()
	if err == nil {
		t.Fatal("expected Node B (greater NodeID) to reject inbound RekeyInit during glare")
	}
	if bCanceled.Load() {
		t.Fatal("Node B (greater NodeID) must not cancel its own outbound rekey")
	}
	peerAOnB.mu.Lock()
	peerAOnB.rekeying = false
	peerAOnB.rekeyCancel = nil
	peerAOnB.mu.Unlock()

	// On A (localID < peerID): abort local outbound rekey when inbound RekeyInit arrives.
	fxA.eng.peersMu.RLock()
	peerBOnA := fxA.eng.peersByID[fxB.nodeID]
	fxA.eng.peersMu.RUnlock()

	sA := makeTestSessionState(t, 500, 501, fxA.now(), fxA.cert, fxB.cert, 0)
	if !fxA.eng.installSession(peerBOnA, sA, nil, false, nil) {
		t.Fatal("installSession on A failed")
	}
	var aCanceled atomic.Bool
	peerBOnA.mu.Lock()
	peerBOnA.rekeying = true
	peerBOnA.rekeyCancel = func() { aCanceled.Store(true) }
	peerBOnA.mu.Unlock()

	p1, p2 := net.Pipe()
	_ = p2.Close() // cause RespondRekey to fail immediately after glare abort check
	_ = fxA.eng.handleInboundRekey(p1, peerBOnA)
	_ = p1.Close()
	if !aCanceled.Load() {
		t.Fatal("Node A (smaller NodeID) must abort its outbound rekey on inbound RekeyInit glare")
	}
	peerBOnA.mu.Lock()
	peerBOnA.rekeying = false
	peerBOnA.rekeyAborted = false
	peerBOnA.rekeyCancel = nil
	peerBOnA.mu.Unlock()

	// 2. Verify installSession rejects stale rekey when expectedPrev != peer.active.
	stalePrev := makeTestSessionState(t, 600, 601, fxA.now(), fxA.cert, fxB.cert, 0)
	defer stalePrev.Clear()
	staleNext := makeTestSessionState(t, 602, 603, fxA.now(), fxA.cert, fxB.cert, 1)
	if fxA.eng.installSession(peerBOnA, staleNext, nil, true, stalePrev) {
		t.Fatal("installSession should reject rekey when expectedPrev != peer.active")
	}
	if _, _, err := staleNext.Cipher.SealFrame(nil, envelope.FrameKeepalive, nil); !errors.Is(err, envelope.ErrSessionClosed) {
		t.Fatalf("rejected stale rekey cipher err = %v, want ErrSessionClosed", err)
	}
	peerBOnA.mu.Lock()
	preserved := peerBOnA.active == sA
	peerBOnA.mu.Unlock()
	if !preserved {
		t.Fatal("active session was overwritten by stale rekey")
	}
}

func TestEngineDroppedRekeyCommitPromotesOnFirstNewSessionPacket(t *testing.T) {
	fxA := newSingleEngineFixture(t, "mesh-drop-commit", 112, [16]byte{0x03}, "10.240.0.10", "fd11:2233:4455::10", nil)
	fxB := newSingleEngineFixture(t, "mesh-drop-commit", 112, [16]byte{0x04}, "10.240.0.20", "fd11:2233:4455::20", fxA.ca)

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := fxB.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxA.cert, Endpoints: fxA.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}

	// Establish initial real Cat-5 session pair over net.Pipe.
	cA, cB := net.Pipe()
	var initSess, respSess *handshake.SessionState
	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		initSess, errA = handshake.Initiate(cA, fxA.eng.snapshotHandshakeConfig(ivnp.Hash(fxB.id.Hash())), 1111)
	}()
	go func() {
		defer wg.Done()
		respSess, errB = handshake.Respond(cB, fxB.eng.snapshotHandshakeConfig(ivnp.Hash(fxA.id.Hash())), 2222)
	}()
	wg.Wait()
	_ = cA.Close()
	_ = cB.Close()
	if errA != nil || errB != nil {
		t.Fatalf("initial handshake failed: errA=%v errB=%v", errA, errB)
	}
	defer initSess.Clear()

	fxB.eng.peersMu.RLock()
	peerAOnB := fxB.eng.peersByID[fxA.nodeID]
	fxB.eng.peersMu.RUnlock()
	if !fxB.eng.installSession(peerAOnB, respSess, nil, false, nil) {
		t.Fatal("installSession on B failed")
	}

	// Now run soft rekey where MsgRekeyCommit is DROPPED before reaching responder B!
	initConn, respConn := net.Pipe()
	dropCommitConn := &dropThirdFlightConn{Conn: initConn}

	var rekeyErrB error
	var newInitSess *handshake.SessionState
	var rekeyErrA error
	wg.Add(2)
	go func() {
		defer wg.Done()
		newInitSess, rekeyErrA = handshake.InitiateRekey(dropCommitConn, fxA.eng.snapshotHandshakeConfig(ivnp.Hash(fxB.id.Hash())), initSess, 3333, nil)
	}()
	go func() {
		defer wg.Done()
		rekeyErrB = fxB.eng.handleInboundRekey(respConn, peerAOnB)
	}()
	wg.Wait()
	_ = initConn.Close()
	_ = respConn.Close()

	if rekeyErrA != nil {
		t.Fatalf("InitiateRekey failed: %v", rekeyErrA)
	}
	defer newInitSess.Clear()
	if !errors.Is(rekeyErrB, handshake.ErrRekeyCommitDropped) {
		t.Fatalf("handleInboundRekey err = %v, want ErrRekeyCommitDropped", rekeyErrB)
	}

	// Responder B must still have old active session AND a live provisional pendingRekey!
	peerAOnB.mu.Lock()
	hasPending := peerAOnB.pendingRekey != nil
	stillOldActive := peerAOnB.active == respSess
	pendingSess := peerAOnB.pendingRekey
	peerAOnB.mu.Unlock()
	if !hasPending || !stillOldActive {
		t.Fatalf("expected pendingRekey live and old active intact before first packet: pending=%v oldActive=%v", hasPending, stillOldActive)
	}

	// Initiator A seals the FIRST data packet under NewSessionID_R and sends it to B.
	ipA4 := netip.MustParseAddr("10.240.0.10")
	ipB4 := netip.MustParseAddr("10.240.0.20")
	pkt := buildTestIPv4UDP(ipA4, ipB4, 41000, 9000, []byte("first-packet-promotes-provisional"), true)
	sealed, _, err := newInitSess.Cipher.SealFrameAt(nil, envelope.FrameData, pkt, fxB.now())
	if err != nil {
		t.Fatalf("SealFrameAt: %v", err)
	}

	ptBuf := make([]byte, 4096)
	outBuf := make([]byte, device.Headroom+4096+device.Tailroom)
	fxB.eng.processInboundRaw(peerAOnB.destHash, sealed, ptBuf, outBuf)

	// Verify packet was delivered to devB AND provisional session was promoted to active!
	gotPkt, ok := fxB.dev.TryReceiveInbound()
	if !ok || !bytes.Equal(gotPkt, pkt) {
		t.Fatalf("first new-session packet not delivered to devB: ok=%v len=%d", ok, len(gotPkt))
	}

	peerAOnB.mu.Lock()
	promotedActive := peerAOnB.active == pendingSess
	movedToPrev := peerAOnB.prev == respSess
	pendingCleared := peerAOnB.pendingRekey == nil
	peerAOnB.mu.Unlock()
	if !promotedActive || !movedToPrev || !pendingCleared {
		t.Fatalf("provisional promotion state mismatch: promotedActive=%v movedToPrev=%v pendingCleared=%v", promotedActive, movedToPrev, pendingCleared)
	}

	// Verify responder B's newly promoted TxKey encrypts replies readable by initiator A!
	replyPkt := buildTestIPv4UDP(ipB4, ipA4, 9000, 41000, []byte("reply-from-promoted-txkey"), true)
	sealedReply, _, err := pendingSess.Cipher.SealFrameAt(nil, envelope.FrameData, replyPkt, fxA.now())
	if err != nil {
		t.Fatalf("SealFrameAt(reply): %v", err)
	}
	ft, openedReply, _, err := newInitSess.Cipher.OpenFrameAt(nil, sealedReply, fxA.now())
	if err != nil || ft != envelope.FrameData || !bytes.Equal(openedReply, replyPkt) {
		t.Fatalf("initiator failed to open reply from promoted responder TxKey: err=%v ft=%v", err, ft)
	}
}

// dropThirdFlightConn intercepts the initiator's MsgRekeyCommit write and closes
// the connection instead of forwarding it, simulating a dropped RekeyCommit.
type dropThirdFlightConn struct {
	net.Conn
	writeCount int
	dropNext   bool
}

func (c *dropThirdFlightConn) Write(p []byte) (int, error) {
	// WriteFrame performs 2 writes per frame (5-byte header + payload).
	// After Read() has returned MsgRekeyResp, drop the subsequent MsgRekeyCommit writes.
	if c.dropNext {
		_ = c.Conn.Close()
		return len(p), nil
	}
	c.writeCount++
	return c.Conn.Write(p)
}

func (c *dropThirdFlightConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.dropNext = true
	}
	return n, err
}

func TestEngineOutboundWriteLoopSkipsUnpreparedPeerRoute(t *testing.T) {
	fxA := newSingleEngineFixture(t, "mesh-route-check", 113, [16]byte{0x05}, "10.240.0.10", "fd11:2233:4455::10", nil)

	// Register an unreachable peer B (never imported RouterInfo, no IVNP route exists).
	idB, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer idB.ReleaseSensitive()
	nodeIDB := [16]byte{0x06}
	certB, _ := fxA.ca.issueNodeCert(t, nodeIDB, ivnp.Hash(idB.Hash()), "10.240.0.20", "fd11:2233:4455::20", []string{"tag:node"}, 500)
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: certB}); err != nil {
		t.Fatal(err)
	}

	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[nodeIDB]
	fxA.eng.peersMu.RUnlock()

	// Install an active session even though PeerRouteInfo returns !ok.
	sess := makeTestSessionState(t, 700, 701, fxA.now(), fxA.cert, certB, 0)
	if !fxA.eng.installSession(peerB, sess, nil, false, nil) {
		t.Fatal("installSession failed")
	}
	if _, ok := fxA.eng.dest.PeerRouteInfo(IVNPNetworkHandle, peerB.destHash); ok {
		t.Skip("PeerRouteInfo unexpectedly returned ok for unimported peer")
	}

	pkt := buildTestIPv4UDP(netip.MustParseAddr("10.240.0.10"), netip.MustParseAddr("10.240.0.20"), 41000, 9000, []byte("no-route-yet"), true)
	peerB.egress.Enqueue(pkt)
	fxA.eng.signalShard(peerB.shardIdx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && peerB.staging.Len() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if peerB.staging.Len() == 0 {
		t.Fatal("expected outboundWriteLoop to re-stage packet when PeerRouteInfo returns !ok")
	}
	if peerB.txPackets.Load() != 0 {
		t.Fatalf("expected 0 txPackets when PeerRouteInfo is !ok, got %d", peerB.txPackets.Load())
	}
}

func TestEngineControlStreamIdleTimeoutAndCaps(t *testing.T) {
	fxA := newSingleEngineFixture(t, "mesh-ctrl-cap", 114, [16]byte{0x07}, "10.240.0.10", "fd11:2233:4455::10", nil)
	fxA.eng.controlIdleTimeout = 60 * time.Millisecond
	fxA.eng.maxPeerCtrlStreams = 2

	idB, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer idB.ReleaseSensitive()
	nodeIDB := [16]byte{0x08}
	certB, _ := fxA.ca.issueNodeCert(t, nodeIDB, ivnp.Hash(idB.Hash()), "10.240.0.20", "fd11:2233:4455::20", []string{"tag:node"}, 600)
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: certB}); err != nil {
		t.Fatal(err)
	}
	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[nodeIDB]
	fxA.eng.peersMu.RUnlock()

	// 1. Idle read deadline closes silent control stream promptly.
	srvIdle, cliIdle := net.Pipe()
	defer cliIdle.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fxA.eng.serveControlStream(srvIdle, peerB)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveControlStream did not close idle connection on read deadline")
	}

	// 2. Per-peer stream cap (2) closes superseded oldest stream when 3rd stream registers.
	s1, p1 := net.Pipe()
	s2, p2 := net.Pipe()
	s3, p3 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	defer s3.Close()
	defer p1.Close()
	defer p2.Close()
	defer p3.Close()

	if !fxA.eng.registerPeerControlStream(peerB, s1) {
		t.Fatal("register s1 failed")
	}
	if !fxA.eng.registerPeerControlStream(peerB, s2) {
		t.Fatal("register s2 failed")
	}
	if !fxA.eng.registerPeerControlStream(peerB, s3) {
		t.Fatal("register s3 failed")
	}

	// s1 must have been closed when s3 superseded it.
	_ = p1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var b [1]byte
	if _, err := p1.Read(b[:]); err == nil {
		t.Fatal("expected superseded control stream s1 to be closed")
	}
	peerB.mu.Lock()
	streamCount := len(peerB.ctrlStreams)
	peerB.mu.Unlock()
	if streamCount != 2 {
		t.Fatalf("peer ctrlStreams len = %d, want 2", streamCount)
	}
}

func TestEngineUpsertPeerRollsBackOnImportErrorAndHashMismatch(t *testing.T) {
	fxA := newSingleEngineFixture(t, "mesh-upsert-rb", 115, [16]byte{0x11}, "10.240.0.10", "fd11:2233:4455::10", nil)
	fxB := newSingleEngineFixture(t, "mesh-upsert-rb", 115, [16]byte{0x12}, "10.240.0.20", "fd11:2233:4455::20", fxA.ca)
	fxC := newSingleEngineFixture(t, "mesh-upsert-rb", 115, [16]byte{0x13}, "10.240.0.30", "fd11:2233:4455::30", fxA.ca)

	// 1. Corrupt RouterInfoWire on new peer -> UpsertPeer fails and rolls back maps/shard/routes.
	badEP := fxB.makeSignedEndpoints(t, 1, []byte("not-a-valid-router-info"))
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: badEP}); err == nil {
		t.Fatal("expected UpsertPeer to fail on corrupt RouterInfoWire")
	}
	if _, ok := fxA.eng.PeerStats(fxB.nodeID); ok {
		t.Fatal("failed UpsertPeer leaked peer into peersByID")
	}
	if peer, _, _ := fxA.eng.lookupDestination(netip.MustParseAddr("10.240.0.20")); peer != nil {
		t.Fatal("failed UpsertPeer leaked peer into route table")
	}
	for _, sh := range fxA.eng.shards {
		sh.mu.Lock()
		for _, sp := range sh.peers {
			if sp.nodeID == fxB.nodeID {
				sh.mu.Unlock()
				t.Fatal("failed UpsertPeer leaked peer into outbound shard")
			}
		}
		sh.mu.Unlock()
	}

	// 2. Valid RouterInfoWire belonging to router C while claiming router B's hash -> hash mismatch rollback.
	riC, err := fxC.eng.ExportLocalRouterInfo()
	if err != nil {
		t.Fatal(err)
	}
	mismatchEP := fxB.makeSignedEndpoints(t, 2, riC)
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: mismatchEP}); err == nil {
		t.Fatal("expected UpsertPeer to fail on imported router hash mismatch")
	}
	if _, ok := fxA.eng.PeerStats(fxB.nodeID); ok {
		t.Fatal("hash-mismatch UpsertPeer leaked peer into peersByID")
	}
	if peer, _, _ := fxA.eng.lookupDestination(netip.MustParseAddr("10.240.0.20")); peer != nil {
		t.Fatal("hash-mismatch UpsertPeer leaked peer into route table")
	}
}

func TestEngineCloseRejectsInstallSessionAndInstallClosesReplacedStream(t *testing.T) {
	fxA := newSingleEngineFixture(t, "mesh-close-install", 116, [16]byte{0x21}, "10.240.0.10", "fd11:2233:4455::10", nil)
	fxB := newSingleEngineFixture(t, "mesh-close-install", 116, [16]byte{0x22}, "10.240.0.20", "fd11:2233:4455::20", fxA.ca)

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[fxB.nodeID]
	fxA.eng.peersMu.RUnlock()

	// Item 10: installing a new ctrlStream closes the replaced old ctrlStream.
	c1Srv, c1Cli := net.Pipe()
	c2Srv, c2Cli := net.Pipe()
	defer c1Cli.Close()
	defer c2Srv.Close()
	defer c2Cli.Close()

	s1 := makeTestSessionState(t, 800, 801, fxA.now(), fxA.cert, fxB.cert, 0)
	s2 := makeTestSessionState(t, 802, 803, fxA.now(), fxA.cert, fxB.cert, 1)
	if !fxA.eng.installSession(peerB, s1, c1Srv, false, nil) {
		t.Fatal("installSession s1 failed")
	}
	if !fxA.eng.installSession(peerB, s2, c2Srv, false, nil) {
		t.Fatal("installSession s2 failed")
	}

	_ = c1Cli.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var b [1]byte
	if _, err := c1Cli.Read(b[:]); err == nil {
		t.Fatal("expected replaced ctrlStream c1Srv to be closed")
	}

	// Item 8: after Engine.Close(), installSession rejects new session and wipes keys.
	if err := fxA.eng.Close(); err != nil {
		t.Fatalf("Engine.Close: %v", err)
	}
	postCloseSess := makeTestSessionState(t, 804, 805, fxA.now(), fxA.cert, fxB.cert, 2)
	c3Srv, c3Cli := net.Pipe()
	defer c3Cli.Close()
	if fxA.eng.installSession(peerB, postCloseSess, c3Srv, false, nil) {
		t.Fatal("installSession must return false after Engine.Close()")
	}
	if _, _, err := postCloseSess.Cipher.SealFrame(nil, envelope.FrameKeepalive, nil); !errors.Is(err, envelope.ErrSessionClosed) {
		t.Fatalf("post-close session cipher err = %v, want ErrSessionClosed", err)
	}
	_ = c3Cli.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := c3Cli.Read(b[:]); err == nil {
		t.Fatal("expected ctrlStream passed to post-close installSession to be closed")
	}
}

func TestEngineImportPeerEndpointsRoutePriorityNoRace(t *testing.T) {
	fxA := newSingleEngineFixture(t, "mesh-prio-race", 117, [16]byte{0x31}, "10.240.0.10", "fd11:2233:4455::10", nil)
	fxB := newSingleEngineFixture(t, "mesh-prio-race", 117, [16]byte{0x32}, "10.240.0.20", "fd11:2233:4455::20", fxA.ca)

	ep := fxB.makeSignedEndpoints(t, 1, nil)
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: ep, RoutePriority: 10}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 20 {
			_ = fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, RoutePriority: uint32(i)})
		}
	}()
	go func() {
		defer wg.Done()
		for range 20 {
			_ = fxA.eng.ImportPeerEndpoints(t.Context(), ep)
		}
	}()
	wg.Wait()
}

func TestEngineNotifyNetworkChangeAndConcurrentPingsCloseWithoutDeadlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	fxA := newSingleEngineFixture(t, "mesh-roam-close", 118, [16]byte{0x41}, "10.240.0.10", "fd11:2233:4455::10", nil)
	fxB := newSingleEngineFixture(t, "mesh-roam-close", 118, [16]byte{0x42}, "10.240.0.20", "fd11:2233:4455::20", fxA.ca)

	if err := fxA.eng.UpsertPeer(ctx, PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := fxB.eng.UpsertPeer(ctx, PeerConfig{Cert: fxA.cert, Endpoints: fxA.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := fxA.eng.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := fxB.eng.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := fxA.eng.InitiateHandshake(ctx, fxB.nodeID); err != nil {
		t.Fatalf("InitiateHandshake: %v", err)
	}

	// Item 3: concurrent PingPeer calls alongside outbound data traffic (single shard writer).
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pCtx, pCancel := context.WithTimeout(ctx, 5*time.Second)
			defer pCancel()
			_, _ = fxA.eng.PingPeer(pCtx, fxB.nodeID)
		}()
	}
	for i := range 8 {
		pkt := buildTestIPv4UDP(netip.MustParseAddr("10.240.0.10"), netip.MustParseAddr("10.240.0.20"), uint16(45000+i), 9000, []byte("concurrent-ping-data"), true)
		_ = fxA.dev.InjectOutbound(ctx, pkt)
	}
	wg.Wait()

	// Regression for NotifyNetworkChange spawning serveControlStream without e.wg.Done().
	if err := fxA.eng.NotifyNetworkChange(ctx, ivnp.NetworkChangeTopology); err != nil {
		t.Fatalf("NotifyNetworkChange: %v", err)
	}
	// Give the post-roam control stream dial goroutine time to open and enter serveControlStream.
	time.Sleep(150 * time.Millisecond)

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- fxA.eng.Close()
	}()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Engine.Close after NotifyNetworkChange: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Engine.Close deadlocked after NotifyNetworkChange")
	}
}

func isRaceEnabled() bool {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "-race" && s.Value == "true" {
				return true
			}
		}
	}
	return false
}

func TestCoDelQueueConfinedPoolBatchOversizedAndZeroAlloc(t *testing.T) {
	q := NewCoDelQueue(16)
	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	now := base
	q.now = func() time.Time { return now }

	// 1. EnqueueCopy isolates caller mutation and handles oversized >2048 packets.
	normalSrc := bytes.Repeat([]byte{0x41}, 512)
	oversizedSrc := bytes.Repeat([]byte{0x9b}, codelSlabSize+512)
	if !q.EnqueueCopy(normalSrc) {
		t.Fatal("EnqueueCopy(normal) failed")
	}
	if !q.EnqueueCopy(oversizedSrc) {
		t.Fatal("EnqueueCopy(oversized) failed")
	}
	// Mutate caller buffers immediately after EnqueueCopy.
	normalSrc[0] ^= 0xff
	oversizedSrc[0] ^= 0xff

	var storage [8][codelSlabSize]byte
	var dst [8][]byte
	for i := range dst {
		dst[i] = storage[i][:]
	}

	got := q.DequeueBatchInto(dst[:])
	if got != 2 {
		t.Fatalf("DequeueBatchInto = %d, want 2", got)
	}
	if !bytes.Equal(dst[0], bytes.Repeat([]byte{0x41}, 512)) {
		t.Fatal("normal packet corrupted or aliased to caller buffer")
	}
	if !bytes.Equal(dst[1], bytes.Repeat([]byte{0x9b}, codelSlabSize+512)) {
		t.Fatal("oversized packet corrupted or truncated")
	}
	if cap(dst[1]) == codelSlabSize {
		t.Fatal("expected oversized packet slice cap to exceed codelSlabSize")
	}
	// Reset oversized slot capacity like outboundWriteLoop does.
	dst[1] = storage[1][:]

	// 2. Exported Dequeue() on EnqueueCopy item returns a safe non-pooled copy.
	if !q.EnqueueCopy([]byte("standalone-copy")) {
		t.Fatal("EnqueueCopy failed")
	}
	deq, ok := q.Dequeue()
	if !ok || string(deq) != "standalone-copy" {
		t.Fatalf("Dequeue = (%q, %v), want standalone-copy", deq, ok)
	}
	// Enqueue and drain more packets to recycle slabs; deq must stay untouched.
	for i := range 8 {
		q.EnqueueCopy(bytes.Repeat([]byte{byte(i + 1)}, 128))
	}
	if drained := q.Drain(); drained != 8 {
		t.Fatalf("Drain = %d, want 8", drained)
	}
	if q.Len() != 0 {
		t.Fatalf("Len after Drain = %d, want 0", q.Len())
	}
	if string(deq) != "standalone-copy" {
		t.Fatalf("Dequeue slice mutated after slab reuse: %q", deq)
	}

	// 3. CoDel sojourn drops and overflow drops release pooled slabs cleanly.
	qDrop := NewCoDelQueue(4)
	dropNow := base
	qDrop.now = func() time.Time { return dropNow }
	for i := range 6 {
		qDrop.EnqueueCopy([]byte{byte(i), 0xaa, 0xbb})
	}
	if qDrop.OverflowDrops() != 2 || qDrop.Len() != 4 {
		t.Fatalf("overflow check: drops=%d len=%d", qDrop.OverflowDrops(), qDrop.Len())
	}
	dropNow = dropNow.Add(20 * time.Millisecond)
	_ = qDrop.DequeueBatchInto(dst[:1])
	dropNow = dropNow.Add(150 * time.Millisecond)
	_ = qDrop.DequeueBatchInto(dst[:1])
	if qDrop.CoDelDrops() == 0 {
		t.Fatal("expected CoDelDrops > 0 on standing queue with EnqueueCopy/DequeueBatchInto")
	}
	qDrop.Drain()

	// 4. Zero-allocation check on EnqueueCopy + DequeueBatchInto (strict without -race,
	// since Go's sync.Pool deliberately drops 25% of Puts under the race detector).
	qZero := NewCoDelQueue(16)
	qZero.now = func() time.Time { return base }
	pkt := bytes.Repeat([]byte{0x55}, 1024)
	// Warm up pool slabs before measuring.
	for range 8 {
		qZero.EnqueueCopy(pkt)
	}
	_ = qZero.DequeueBatchInto(dst[:])

	allocs := testing.AllocsPerRun(100, func() {
		for range 8 {
			if !qZero.EnqueueCopy(pkt) {
				t.Fatal("EnqueueCopy failed")
			}
		}
		if n := qZero.DequeueBatchInto(dst[:]); n != 8 {
			t.Fatalf("DequeueBatchInto = %d, want 8", n)
		}
	})
	if allocs != 0 {
		if isRaceEnabled() {
			t.Logf("CoDelQueue EnqueueCopy+DequeueBatchInto allocs/op=%.1f under -race", allocs)
		} else {
			t.Fatalf("CoDelQueue EnqueueCopy+DequeueBatchInto allocs/op=%.1f, want 0", allocs)
		}
	}
}

type stallingShardConn struct {
	mu             sync.Mutex
	deadline       time.Time
	tripCh         chan struct{}
	stallNext      atomic.Bool
	deadlineTrips  atomic.Int32
	deadlineResets atomic.Int32
}

func newStallingShardConn() *stallingShardConn {
	return &stallingShardConn{
		tripCh: make(chan struct{}),
	}
}

func (c *stallingShardConn) ReadFromAddr([]byte) (int, ivnp.Addr, error) {
	return 0, ivnp.Addr{}, net.ErrClosed
}

func (c *stallingShardConn) Close() error { return nil }

func (c *stallingShardConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	if t.IsZero() {
		c.deadlineResets.Add(1)
		c.tripCh = make(chan struct{})
		return nil
	}
	if !t.After(time.Now()) {
		c.deadlineTrips.Add(1)
		select {
		case <-c.tripCh:
		default:
			close(c.tripCh)
		}
	}
	return nil
}

func (c *stallingShardConn) WriteToAddr(p []byte, _ ivnp.Addr) (int, error) {
	if c.stallNext.CompareAndSwap(true, false) {
		c.mu.Lock()
		ch := c.tripCh
		c.mu.Unlock()
		select {
		case <-ch:
			return 0, os.ErrDeadlineExceeded
		case <-time.After(time.Second):
			return 0, errors.New("watchdog failed to abort stalled write within 1s")
		}
	}
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	if !dl.IsZero() && !dl.After(time.Now()) {
		return 0, errors.New("stale write deadline was not reset before next write")
	}
	return len(p), nil
}

func TestEngineWatchdogStallAbortResetAndIdlePark(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	conn := newStallingShardConn()
	sh := &outboundShard{
		idx:    0,
		conn:   conn,
		notify: make(chan struct{}, 1),
		ctrlQ:  make(chan shardDatagram, 4),
	}
	e := &Engine{
		bootTime:     time.Now(),
		watchdogWake: make(chan struct{}, 1),
		shards:       []*outboundShard{sh},
		ctx:          ctx,
		cancel:       cancel,
	}
	e.wg.Add(1)
	go e.outboundWatchdogLoop()
	defer func() {
		cancel()
		e.wg.Wait()
	}()

	// 1. Watchdog parks immediately when idle.
	parkDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(parkDeadline) && !e.watchdogParked.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if !e.watchdogParked.Load() {
		t.Fatal("expected watchdog to park while idle")
	}

	// 2. Stalled write wakes watchdog and aborts within ~100ms (750ms CI margin, below 1s fallback).
	conn.stallNext.Store(true)
	start := time.Now()
	_, err := e.writeShardDatagram(sh, []byte("stalled-packet"), ivnp.Addr{})
	elapsed := time.Since(start)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("stalled write err = %v, want os.ErrDeadlineExceeded", err)
	}
	if elapsed > 750*time.Millisecond {
		t.Fatalf("stalled write took %v to abort, want <= 750ms", elapsed)
	}
	if conn.deadlineTrips.Load() != 1 || conn.deadlineResets.Load() != 1 {
		t.Fatalf("expected 1 trip + 1 reset, got trips=%d resets=%d", conn.deadlineTrips.Load(), conn.deadlineResets.Load())
	}
	if sh.writeState.Load() != 0 {
		t.Fatalf("expected writeState=0 after abort reset, got %d", sh.writeState.Load())
	}

	// 3. Subsequent fast write succeeds with clean deadline and zero extra SetWriteDeadline calls.
	n, err := e.writeShardDatagram(sh, []byte("fast-next-packet"), ivnp.Addr{})
	if err != nil || n != len("fast-next-packet") {
		t.Fatalf("post-abort write failed: n=%d err=%v", n, err)
	}
	if conn.deadlineTrips.Load() != 1 || conn.deadlineResets.Load() != 1 {
		t.Fatalf("fast write should not touch SetWriteDeadline: trips=%d resets=%d", conn.deadlineTrips.Load(), conn.deadlineResets.Load())
	}

	// 4. Watchdog returns to parked state after idle scans.
	reparkDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(reparkDeadline) && !e.watchdogParked.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if !e.watchdogParked.Load() {
		t.Fatal("expected watchdog to re-park when idle after write")
	}
}
