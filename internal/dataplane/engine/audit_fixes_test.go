package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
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

type testSessionSpec struct {
	localIdx  uint32
	remoteIdx uint32
	createdAt time.Time
	localCert *cert.NodeCert
	peerCert  *cert.NodeCert
	epoch     uint64
}

func makeTestSessionState(t *testing.T, spec testSessionSpec) *handshake.SessionState {
	t.Helper()
	txKey := bytes.Repeat([]byte{0x11}, 32)
	rxKey := bytes.Repeat([]byte{0x22}, 32)
	txIV := bytes.Repeat([]byte{0x33}, 12)
	rxIV := bytes.Repeat([]byte{0x44}, 12)
	sc, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID:       aead.SuiteAES256GCM,
		LocalRxIndex:  spec.localIdx,
		RemoteRxIndex: spec.remoteIdx,
		TxKey:         txKey,
		TxIV:          txIV,
		RxKey:         rxKey,
		RxIV:          rxIV,
		CreatedAt:     spec.createdAt,
	})
	if err != nil {
		t.Fatalf("NewSessionCipher: %v", err)
	}
	return &handshake.SessionState{
		Cipher:       sc,
		LocalCert:    spec.localCert,
		PeerCert:     spec.peerCert,
		SelectedAEAD: aead.SuiteAES256GCM,
		KEMSuiteID:   kem.SuiteP521MLKEM1024,
		RekeyEpoch:   spec.epoch,
	}
}

type singleEngineFixture struct {
	ca      *testCA
	eng     *Engine
	dev     *device.ChannelPacketDevice
	id      *ivnp.Identity
	nodeID  [16]byte
	cert    *cert.NodeCert
	priv    []byte
	nowMu   sync.Mutex
	curTime time.Time
}

type singleEngineSpec struct {
	meshID      string
	netID       uint32
	nodeID      [16]byte
	ipv4        string
	ipv6        string
	ca          *testCA
	devOverride device.PacketDevice
}

func newSingleEngineFixture(t *testing.T, spec singleEngineSpec) *singleEngineFixture {
	t.Helper()
	ca := spec.ca
	if ca == nil {
		ca = newTestCA(t, spec.meshID)
	}
	id, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.ReleaseSensitive)

	nc, priv := ca.issueNodeCert(t, testNodeCertSpec{
		nodeID:   spec.nodeID,
		destHash: ivnp.Hash(id.Hash()),
		ipv4:     spec.ipv4,
		ipv6:     spec.ipv6,
		tags:     []string{"tag:node"},
		serial:   uint64(spec.nodeID[0]) + 100,
	})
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
		nodeID:  spec.nodeID,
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
	var chanDev *device.ChannelPacketDevice
	var dev device.PacketDevice
	if spec.devOverride != nil {
		dev = spec.devOverride
	} else {
		chanDev = device.NewChannelPacketDevice("sim-unit", l3.DefaultTUNMTU, 64, 16)
		dev = chanDev
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := New(t.Context(), EngineConfig{
		IVNP: IVNPOptions{
			MeshID:          spec.meshID,
			NetID:           spec.netID,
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
			MeshID:         spec.meshID,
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
	fx.dev = chanDev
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
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-expiry", netID: 110, nodeID: [16]byte{0x01}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-expiry", netID: 110, nodeID: [16]byte{0x02}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}

	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[fxB.nodeID]
	fxA.eng.peersMu.RUnlock()

	// Install active + prev sessions and verify idle reaper does not wipe before 180s.
	t0 := fxA.now()
	prevState := makeTestSessionState(t, testSessionSpec{localIdx: 100, remoteIdx: 101, createdAt: t0, localCert: fxA.cert, peerCert: fxB.cert, epoch: 0})
	activeState := makeTestSessionState(t, testSessionSpec{localIdx: 200, remoteIdx: 201, createdAt: t0, localCert: fxA.cert, peerCert: fxB.cert, epoch: 1})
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

	// Hard-expired active session: maybeStartHandshake must allow fresh handshake
	// and retire/clear the expired active session.
	hardExpired := makeTestSessionState(t, testSessionSpec{localIdx: 300, remoteIdx: 301, createdAt: fxA.now().Add(-envelope.HardRekeyTime - time.Second), localCert: fxA.cert, peerCert: fxB.cert, epoch: 2})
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
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-glare", netID: 111, nodeID: [16]byte{0x01}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-glare", netID: 111, nodeID: [16]byte{0x09}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := fxB.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxA.cert, Endpoints: fxA.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}

	// Unit-test glare direction in handleInboundRekey:
	// On B (localID > peerID): reject inbound RekeyInit and do NOT cancel local rekey.
	fxB.eng.peersMu.RLock()
	peerAOnB := fxB.eng.peersByID[fxA.nodeID]
	fxB.eng.peersMu.RUnlock()

	sB := makeTestSessionState(t, testSessionSpec{localIdx: 400, remoteIdx: 401, createdAt: fxB.now(), localCert: fxB.cert, peerCert: fxA.cert, epoch: 0})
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

	sA := makeTestSessionState(t, testSessionSpec{localIdx: 500, remoteIdx: 501, createdAt: fxA.now(), localCert: fxA.cert, peerCert: fxB.cert, epoch: 0})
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

	// Verify installSession rejects stale rekey when expectedPrev != peer.active.
	stalePrev := makeTestSessionState(t, testSessionSpec{localIdx: 600, remoteIdx: 601, createdAt: fxA.now(), localCert: fxA.cert, peerCert: fxB.cert, epoch: 0})
	defer stalePrev.Clear()
	staleNext := makeTestSessionState(t, testSessionSpec{localIdx: 602, remoteIdx: 603, createdAt: fxA.now(), localCert: fxA.cert, peerCert: fxB.cert, epoch: 1})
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

func establishPipeSessionPair(t *testing.T, fxA, fxB *singleEngineFixture) (*handshake.SessionState, *handshake.SessionState) {
	t.Helper()
	cA, cB := net.Pipe()
	var initSess, respSess *handshake.SessionState
	var errA, errB error
	var wg sync.WaitGroup
	wg.Go(func() {
		initSess, errA = handshake.Initiate(cA, fxA.eng.snapshotHandshakeConfig(ivnp.Hash(fxB.id.Hash())), 1111)
	})
	wg.Go(func() {
		respSess, errB = handshake.Respond(cB, fxB.eng.snapshotHandshakeConfig(ivnp.Hash(fxA.id.Hash())), 2222)
	})
	wg.Wait()
	_ = cA.Close()
	_ = cB.Close()
	if errA != nil || errB != nil {
		t.Fatalf("initial handshake failed: errA=%v errB=%v", errA, errB)
	}
	return initSess, respSess
}

func runDroppedCommitRekey(t *testing.T, fxA, fxB *singleEngineFixture, initSess *handshake.SessionState, peerAOnB *peerEntry) *handshake.SessionState {
	t.Helper()
	initConn, respConn := net.Pipe()
	dropCommitConn := &dropThirdFlightConn{Conn: initConn}

	var rekeyErrB error
	var newInitSess *handshake.SessionState
	var rekeyErrA error
	var wg sync.WaitGroup
	wg.Go(func() {
		newInitSess, rekeyErrA = handshake.InitiateRekey(dropCommitConn, fxA.eng.snapshotHandshakeConfig(ivnp.Hash(fxB.id.Hash())), initSess, 3333, nil)
	})
	wg.Go(func() {
		rekeyErrB = fxB.eng.handleInboundRekey(respConn, peerAOnB)
	})
	wg.Wait()
	_ = initConn.Close()
	_ = respConn.Close()

	if rekeyErrA != nil {
		t.Fatalf("InitiateRekey failed: %v", rekeyErrA)
	}
	if !errors.Is(rekeyErrB, handshake.ErrRekeyCommitDropped) {
		t.Fatalf("handleInboundRekey err = %v, want ErrRekeyCommitDropped", rekeyErrB)
	}
	return newInitSess
}

func TestEngineDroppedRekeyCommitPromotesOnFirstNewSessionPacket(t *testing.T) {
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-drop-commit", netID: 112, nodeID: [16]byte{0x03}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-drop-commit", netID: 112, nodeID: [16]byte{0x04}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := fxB.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxA.cert, Endpoints: fxA.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}

	initSess, respSess := establishPipeSessionPair(t, fxA, fxB)
	defer initSess.Clear()

	fxB.eng.peersMu.RLock()
	peerAOnB := fxB.eng.peersByID[fxA.nodeID]
	fxB.eng.peersMu.RUnlock()
	if !fxB.eng.installSession(peerAOnB, respSess, nil, false, nil) {
		t.Fatal("installSession on B failed")
	}

	newInitSess := runDroppedCommitRekey(t, fxA, fxB, initSess, peerAOnB)
	defer newInitSess.Clear()

	// Responder B must still have old active session AND a live provisional pendingRekey.
	peerAOnB.mu.Lock()
	hasPending := peerAOnB.pendingRekey != nil
	stillOldActive := peerAOnB.active == respSess
	pendingSess := peerAOnB.pendingRekey
	peerAOnB.mu.Unlock()
	if !hasPending || !stillOldActive {
		t.Fatalf("expected pendingRekey live and old active intact before first packet: pending=%v oldActive=%v", hasPending, stillOldActive)
	}

	assertProvisionalPromotesOnDataPacket(t, provisionalPromoteCheck{
		fxA:         fxA,
		fxB:         fxB,
		peerAOnB:    peerAOnB,
		respSess:    respSess,
		pendingSess: pendingSess,
		newInitSess: newInitSess,
	})
}

type provisionalPromoteCheck struct {
	fxA         *singleEngineFixture
	fxB         *singleEngineFixture
	peerAOnB    *peerEntry
	respSess    *handshake.SessionState
	pendingSess *handshake.SessionState
	newInitSess *handshake.SessionState
}

func assertProvisionalPromotesOnDataPacket(t *testing.T, c provisionalPromoteCheck) {
	t.Helper()
	ipA4 := netip.MustParseAddr("10.240.0.10")
	ipB4 := netip.MustParseAddr("10.240.0.20")
	pkt := buildTestIPv4UDP(ipA4, ipB4, 41000, 9000, []byte("first-packet-promotes-provisional"))
	sealed, _, err := c.newInitSess.Cipher.SealFrameAt(nil, envelope.FrameData, pkt, c.fxB.now())
	if err != nil {
		t.Fatalf("SealFrameAt: %v", err)
	}

	ptBuf := make([]byte, 4096)
	outBuf := make([]byte, device.Headroom+4096+device.Tailroom)
	c.fxB.eng.processInboundRaw(c.peerAOnB.destHash, sealed, ptBuf, outBuf)

	gotPkt, ok := c.fxB.dev.TryReceiveInbound()
	if !ok || !bytes.Equal(gotPkt, pkt) {
		t.Fatalf("first new-session packet not delivered to devB: ok=%v len=%d", ok, len(gotPkt))
	}

	c.peerAOnB.mu.Lock()
	promotedActive := c.peerAOnB.active == c.pendingSess
	movedToPrev := c.peerAOnB.prev == c.respSess
	pendingCleared := c.peerAOnB.pendingRekey == nil
	c.peerAOnB.mu.Unlock()
	if !promotedActive || !movedToPrev || !pendingCleared {
		t.Fatalf("provisional promotion state mismatch: promotedActive=%v movedToPrev=%v pendingCleared=%v", promotedActive, movedToPrev, pendingCleared)
	}

	replyPkt := buildTestIPv4UDP(ipB4, ipA4, 9000, 41000, []byte("reply-from-promoted-txkey"))
	sealedReply, _, err := c.pendingSess.Cipher.SealFrameAt(nil, envelope.FrameData, replyPkt, c.fxA.now())
	if err != nil {
		t.Fatalf("SealFrameAt(reply): %v", err)
	}
	ft, openedReply, _, err := c.newInitSess.Cipher.OpenFrameAt(nil, sealedReply, c.fxA.now())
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
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-route-check", netID: 113, nodeID: [16]byte{0x05}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})

	// Register an unreachable peer B (never imported RouterInfo, no IVNP route exists).
	idB, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer idB.ReleaseSensitive()
	nodeIDB := [16]byte{0x06}
	certB, _ := fxA.ca.issueNodeCert(t, testNodeCertSpec{
		nodeID: nodeIDB, destHash: ivnp.Hash(idB.Hash()),
		ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", tags: []string{"tag:node"}, serial: 500,
	})
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: certB}); err != nil {
		t.Fatal(err)
	}

	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[nodeIDB]
	fxA.eng.peersMu.RUnlock()

	// Install an active session even though PeerRouteInfo returns !ok.
	sess := makeTestSessionState(t, testSessionSpec{localIdx: 700, remoteIdx: 701, createdAt: fxA.now(), localCert: fxA.cert, peerCert: certB, epoch: 0})
	if !fxA.eng.installSession(peerB, sess, nil, false, nil) {
		t.Fatal("installSession failed")
	}
	if _, ok := fxA.eng.dest.PeerRouteInfo(IVNPNetworkHandle, peerB.destHash); ok {
		t.Skip("PeerRouteInfo unexpectedly returned ok for unimported peer")
	}

	pkt := buildTestIPv4UDP(netip.MustParseAddr("10.240.0.10"), netip.MustParseAddr("10.240.0.20"), 41000, 9000, []byte("no-route-yet"))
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
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-ctrl-cap", netID: 114, nodeID: [16]byte{0x07}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxA.eng.controlIdleTimeout = 60 * time.Millisecond
	fxA.eng.maxPeerCtrlStreams = 2

	idB, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer idB.ReleaseSensitive()
	nodeIDB := [16]byte{0x08}
	certB, _ := fxA.ca.issueNodeCert(t, testNodeCertSpec{
		nodeID: nodeIDB, destHash: ivnp.Hash(idB.Hash()),
		ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", tags: []string{"tag:node"}, serial: 600,
	})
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
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-upsert-rb", netID: 115, nodeID: [16]byte{0x11}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-upsert-rb", netID: 115, nodeID: [16]byte{0x12}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})
	fxC := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-upsert-rb", netID: 115, nodeID: [16]byte{0x13}, ipv4: "10.240.0.30", ipv6: "fd11:2233:4455::30", ca: fxA.ca})

	// 1. Corrupt RouterInfoWire on new peer -> UpsertPeer fails and rolls back maps/shard/routes.
	badEP := fxB.makeSignedEndpoints(t, 1, []byte("not-a-valid-router-info"))
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: badEP}); err == nil {
		t.Fatal("expected UpsertPeer to fail on corrupt RouterInfoWire")
	}
	if _, ok := fxA.eng.PeerStats(fxB.nodeID); ok {
		t.Fatal("failed UpsertPeer leaked peer into peersByID")
	}
	if peer, _, _, _ := fxA.eng.lookupDestination(netip.MustParseAddr("10.240.0.20")); peer != nil {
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
	if peer, _, _, _ := fxA.eng.lookupDestination(netip.MustParseAddr("10.240.0.20")); peer != nil {
		t.Fatal("hash-mismatch UpsertPeer leaked peer into route table")
	}
}

func TestEngineCloseRejectsInstallSessionAndInstallClosesReplacedStream(t *testing.T) {
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-close-install", netID: 116, nodeID: [16]byte{0x21}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-close-install", netID: 116, nodeID: [16]byte{0x22}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[fxB.nodeID]
	fxA.eng.peersMu.RUnlock()

	// Installing a new ctrlStream closes the replaced old ctrlStream.
	c1Srv, c1Cli := net.Pipe()
	c2Srv, c2Cli := net.Pipe()
	defer c1Cli.Close()
	defer c2Srv.Close()
	defer c2Cli.Close()

	s1 := makeTestSessionState(t, testSessionSpec{localIdx: 800, remoteIdx: 801, createdAt: fxA.now(), localCert: fxA.cert, peerCert: fxB.cert, epoch: 0})
	s2 := makeTestSessionState(t, testSessionSpec{localIdx: 802, remoteIdx: 803, createdAt: fxA.now(), localCert: fxA.cert, peerCert: fxB.cert, epoch: 1})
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

	// After Engine.Close(), installSession rejects new session and wipes keys.
	if err := fxA.eng.Close(); err != nil {
		t.Fatalf("Engine.Close: %v", err)
	}
	postCloseSess := makeTestSessionState(t, testSessionSpec{localIdx: 804, remoteIdx: 805, createdAt: fxA.now(), localCert: fxA.cert, peerCert: fxB.cert, epoch: 2})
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
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-prio-race", netID: 117, nodeID: [16]byte{0x31}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-prio-race", netID: 117, nodeID: [16]byte{0x32}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	ep := fxB.makeSignedEndpoints(t, 1, nil)
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: ep, RoutePriority: 10}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 20 {
			_ = fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, RoutePriority: uint32(i)})
		}
	})
	wg.Go(func() {
		for range 20 {
			_ = fxA.eng.ImportPeerEndpoints(t.Context(), ep)
		}
	})
	wg.Wait()
}

func TestEngineNotifyNetworkChangeAndConcurrentPingsCloseWithoutDeadlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-roam-close", netID: 118, nodeID: [16]byte{0x41}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-roam-close", netID: 118, nodeID: [16]byte{0x42}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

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

	// Concurrent PingPeer calls alongside outbound data traffic (single shard writer).
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			pCtx, pCancel := context.WithTimeout(ctx, 5*time.Second)
			defer pCancel()
			_, _ = fxA.eng.PingPeer(pCtx, fxB.nodeID)
		})
	}
	for i := range 8 {
		pkt := buildTestIPv4UDP(netip.MustParseAddr("10.240.0.10"), netip.MustParseAddr("10.240.0.20"), uint16(45000+i), 9000, []byte("concurrent-ping-data"))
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
	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	var storage [8][codelSlabSize]byte
	var dst [8][]byte
	for i := range dst {
		dst[i] = storage[i][:]
	}

	assertCoDelEnqueueCopyAndDequeue(t, base, &storage, &dst)
	assertCoDelSojournAndOverflowDrops(t, base, dst[:])
	assertCoDelZeroAlloc(t, base, dst[:])
}

func assertCoDelEnqueueCopyAndDequeue(t *testing.T, base time.Time, storage *[8][codelSlabSize]byte, dst *[8][]byte) {
	t.Helper()
	q := NewCoDelQueue(16)
	now := base
	q.now = func() time.Time { return now }

	// EnqueueCopy isolates caller mutation and handles oversized >2048 packets.
	normalSrc := bytes.Repeat([]byte{0x41}, 512)
	oversizedSrc := bytes.Repeat([]byte{0x9b}, codelSlabSize+512)
	if !q.EnqueueCopy(normalSrc) || !q.EnqueueCopy(oversizedSrc) {
		t.Fatal("EnqueueCopy failed")
	}
	normalSrc[0] ^= 0xff
	oversizedSrc[0] ^= 0xff

	if got := q.DequeueBatchInto(dst[:]); got != 2 {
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
	dst[1] = storage[1][:]

	// Exported Dequeue() on EnqueueCopy item returns a safe non-pooled copy.
	if !q.EnqueueCopy([]byte("standalone-copy")) {
		t.Fatal("EnqueueCopy failed")
	}
	deq, ok := q.Dequeue()
	if !ok || string(deq) != "standalone-copy" {
		t.Fatalf("Dequeue = (%q, %v), want standalone-copy", deq, ok)
	}
	for i := range 8 {
		q.EnqueueCopy(bytes.Repeat([]byte{byte(i + 1)}, 128))
	}
	if drained := q.Drain(); drained != 8 || q.Len() != 0 {
		t.Fatalf("Drain = %d, len = %d, want 8, 0", drained, q.Len())
	}
	if string(deq) != "standalone-copy" {
		t.Fatalf("Dequeue slice mutated after slab reuse: %q", deq)
	}
}

func assertCoDelSojournAndOverflowDrops(t *testing.T, base time.Time, dst [][]byte) {
	t.Helper()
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
}

func assertCoDelZeroAlloc(t *testing.T, base time.Time, dst [][]byte) {
	t.Helper()
	qZero := NewCoDelQueue(16)
	qZero.now = func() time.Time { return base }
	pkt := bytes.Repeat([]byte{0x55}, 1024)
	for range 8 {
		qZero.EnqueueCopy(pkt)
	}
	_ = qZero.DequeueBatchInto(dst)

	allocs := testing.AllocsPerRun(100, func() {
		for range 8 {
			if !qZero.EnqueueCopy(pkt) {
				t.Fatal("EnqueueCopy failed")
			}
		}
		if n := qZero.DequeueBatchInto(dst); n != 8 {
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

func waitForWatchdogParked(t *testing.T, e *Engine, msg string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !e.watchdogParked.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if !e.watchdogParked.Load() {
		t.Fatal(msg)
	}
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
	e.wg.Go(e.outboundWatchdogLoop)
	defer func() {
		cancel()
		e.wg.Wait()
	}()

	waitForWatchdogParked(t, e, "expected watchdog to park while idle")

	// Stalled write wakes watchdog and aborts within ~100ms (750ms CI margin, below 1s fallback).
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
	if conn.deadlineTrips.Load() != 1 || conn.deadlineResets.Load() != 1 || sh.writeState.Load() != 0 {
		t.Fatalf("post-abort state mismatch: trips=%d resets=%d writeState=%d", conn.deadlineTrips.Load(), conn.deadlineResets.Load(), sh.writeState.Load())
	}

	// Subsequent fast write succeeds with clean deadline and zero extra SetWriteDeadline calls.
	n, err := e.writeShardDatagram(sh, []byte("fast-next-packet"), ivnp.Addr{})
	if err != nil || n != len("fast-next-packet") {
		t.Fatalf("post-abort write failed: n=%d err=%v", n, err)
	}
	if conn.deadlineTrips.Load() != 1 || conn.deadlineResets.Load() != 1 {
		t.Fatalf("fast write should not touch SetWriteDeadline: trips=%d resets=%d", conn.deadlineTrips.Load(), conn.deadlineResets.Load())
	}

	waitForWatchdogParked(t, e, "expected watchdog to re-park when idle after write")
}

func TestEngineHighThroughputConfigGating(t *testing.T) {
	// Desktop enables HighThroughput ONLY on VQUIC, never on VTLS.
	deskCfg, err := BuildIVNPRouterConfig(IVNPOptions{
		MeshID:          "ht-desk",
		NetID:           107,
		PartitionSecret: []byte("ht-secret"),
		Mode:            ModeDirectZeroHop,
		Profile:         ProfileDesktop,
		EnableVQUIC:     true,
		EnableVTLS:      true,
	})
	if err != nil {
		t.Fatalf("BuildIVNPRouterConfig(desktop): %v", err)
	}
	if !deskCfg.Networks[0].VQUIC.HighThroughput {
		t.Fatal("expected ProfileDesktop VQUIC.HighThroughput = true")
	}
	if deskCfg.Networks[0].VTLS.HighThroughput {
		t.Fatal("expected ProfileDesktop VTLS.HighThroughput = false")
	}

	// Mobile keeps HighThroughput disabled across every NetworkMode.
	for _, mode := range []NetworkMode{ModeDedicatedDirectFirst, ModeClientOutboundOnly, ModeDirectZeroHop} {
		mobCfg, err := BuildIVNPRouterConfig(IVNPOptions{
			MeshID:          "ht-mob",
			NetID:           107,
			PartitionSecret: []byte("ht-secret"),
			Mode:            mode,
			Profile:         ProfileMobile,
			EnableVQUIC:     true,
			EnableVTLS:      true,
		})
		if err != nil {
			t.Fatalf("BuildIVNPRouterConfig(mobile mode=%d): %v", mode, err)
		}
		if mobCfg.Networks[0].VQUIC.HighThroughput || mobCfg.Networks[0].VTLS.HighThroughput {
			t.Fatalf("ProfileMobile mode=%d unexpectedly enabled HighThroughput (vquic=%t vtls=%t)",
				mode, mobCfg.Networks[0].VQUIC.HighThroughput, mobCfg.Networks[0].VTLS.HighThroughput)
		}
	}
}

type mockGRODevice struct {
	groSize    int
	mu         sync.Mutex
	onWrite    func(bufs [][]byte, offset int) (int, error)
	writeCalls int
}

func (m *mockGRODevice) ReadBatch([][]byte, []int, int) (int, error) { return 0, device.ErrClosed }
func (m *mockGRODevice) WriteBatch(bufs [][]byte, offset int) (int, error) {
	m.mu.Lock()
	m.writeCalls++
	fn := m.onWrite
	m.mu.Unlock()
	if fn != nil {
		return fn(bufs, offset)
	}
	return len(bufs), nil
}

func (m *mockGRODevice) setOnWrite(fn func(bufs [][]byte, offset int) (int, error)) {
	m.mu.Lock()
	m.onWrite = fn
	m.mu.Unlock()
}
func (m *mockGRODevice) MTU() int           { return l3.DefaultTUNMTU }
func (m *mockGRODevice) Name() string       { return "mock-gro0" }
func (m *mockGRODevice) BatchSize() int     { return 64 }
func (m *mockGRODevice) Close() error       { return nil }
func (m *mockGRODevice) GROBufferSize() int { return m.groSize }

func TestInboundGROBufferSizingAndTwoPassZeroing(t *testing.T) {
	const groSize = device.Headroom + 65536 + device.Tailroom
	mockDev := &mockGRODevice{groSize: groSize}
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-gro-zero", netID: 120, nodeID: [16]byte{0x51}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10", devOverride: mockDev})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-gro-zero", netID: 120, nodeID: [16]byte{0x52}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[fxB.nodeID]
	fxA.eng.peersMu.RUnlock()

	t0 := fxA.now()
	txKey := bytes.Repeat([]byte{0x21}, 32)
	rxKey := bytes.Repeat([]byte{0x22}, 32)
	txIV := bytes.Repeat([]byte{0x23}, 12)
	rxIV := bytes.Repeat([]byte{0x24}, 12)
	rxCipher, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID: aead.SuiteAES256GCM, LocalRxIndex: 910, RemoteRxIndex: 911,
		TxKey: txKey, TxIV: txIV, RxKey: rxKey, RxIV: rxIV, CreatedAt: t0,
	})
	if err != nil {
		t.Fatal(err)
	}
	txCipher, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID: aead.SuiteAES256GCM, LocalRxIndex: 911, RemoteRxIndex: 910,
		TxKey: rxKey, TxIV: rxIV, RxKey: txKey, RxIV: txIV, CreatedAt: t0,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer txCipher.Close()

	sess := &handshake.SessionState{
		Cipher: rxCipher, LocalCert: fxA.cert, PeerCert: fxB.cert,
		SelectedAEAD: aead.SuiteAES256GCM, KEMSuiteID: kem.SuiteP521MLKEM1024,
	}
	if !fxA.eng.installSession(peerB, sess, nil, false, nil) {
		t.Fatal("installSession failed")
	}

	if got := fxA.eng.inboundBufferSize(); got != groSize {
		t.Fatalf("desktop GRO inboundBufferSize = %d, want %d", got, groSize)
	}
	// Mobile profile must never allocate 64 KiB GRO buffers even on a GROCapableDevice.
	mobStub := &Engine{dev: mockDev, cfg: EngineConfig{IVNP: IVNPOptions{Profile: ProfileMobile}}}
	if got := mobStub.inboundBufferSize(); got != device.Headroom+4096+device.Tailroom {
		t.Fatalf("mobile inboundBufferSize = %d, want %d", got, device.Headroom+4096+device.Tailroom)
	}

	ipB4 := netip.MustParseAddr("10.240.0.20")
	ipA4 := netip.MustParseAddr("10.240.0.10")
	runCase := func(name string, onWrite func(bufs [][]byte, offset int) (int, error)) {
		t.Helper()
		mockDev.setOnWrite(onWrite)
		scratch := newInboundBatchScratch(3, groSize)
		scratch.addrs[0] = ivnp.Addr{Hash: peerB.destHash}
		scratch.addrs[1] = ivnp.Addr{Hash: peerB.destHash}
		scratch.addrs[2] = ivnp.Addr{Hash: peerB.destHash}

		for i := range 2 {
			pkt := buildTestIPv4UDP(ipB4, ipA4, uint16(50000+i), 9000, bytes.Repeat([]byte{byte(0xa1 + i)}, 1000))
			sealed, _, err := txCipher.SealFrameAt(nil, envelope.FrameData, pkt, fxA.now())
			if err != nil {
				t.Fatalf("%s: SealFrameAt: %v", name, err)
			}
			copy(scratch.rxBufs[i][inboundReadStart:], sealed)
			scratch.sizes[i] = len(sealed)
		}
		// Simulate truncated 3rd slot filled with non-zero bytes.
		for j := inboundReadStart; j < device.Headroom+4096; j++ {
			scratch.rxBufs[2][j] = 0xee
		}
		scratch.sizes[2] = device.Headroom + 4096 - inboundReadStart

		fxA.eng.processInboundBatch(scratch, 3, true)
		for idx, buf := range scratch.rxBufs {
			for pos, b := range buf {
				if b != 0 {
					t.Fatalf("%s: non-zero residue 0x%02x in rxBufs[%d][%d]", name, b, idx, pos)
				}
			}
		}
	}

	// Case 1: in-place IPv4 GRO coalescing expanding leader slice past origEnd + writing virtio_net_hdr + swapping slices.
	runCase("ipv4-gro-coalesce-and-swap", func(bufs [][]byte, offset int) (int, error) {
		// Write virtio_net_hdr bytes before offset.
		for i := offset - 10; i < offset; i++ {
			bufs[0][i] = 0x77
		}
		// Coalesce payload into bufs[0] up to 16000 bytes and update IPv4 TotalLength.
		mergedTotal := 16000
		full := bufs[0][:offset+mergedTotal]
		for i := len(bufs[0]); i < len(full); i++ {
			full[i] = 0xcc
		}
		binary.BigEndian.PutUint16(full[offset+2:offset+4], uint16(mergedTotal))
		bufs[0] = full
		// Swap slots 0 and 1.
		bufs[0], bufs[1] = bufs[1], bufs[0]
		return len(bufs), nil
	})

	// Case 2: partial write + nil'd slot + error must conservatively clear all touched slots.
	runCase("partial-write-error-and-nil-slot", func(bufs [][]byte, offset int) (int, error) {
		extra := bufs[0][:offset+1800]
		for i := len(bufs[0]); i < len(extra); i++ {
			extra[i] = 0xdd
		}
		bufs[0] = nil
		return 0, errors.New("simulated EAGAIN")
	})
}

func makeEarlyFrameTestSessionPair(
	t *testing.T,
	fxA, fxB *singleEngineFixture,
	localIdx, remoteIdx uint32,
) (*handshake.SessionState, *envelope.SessionCipher) {
	t.Helper()
	t0 := fxA.now()
	k1 := bytes.Repeat([]byte{0x31}, 32)
	k2 := bytes.Repeat([]byte{0x32}, 32)
	iv1 := bytes.Repeat([]byte{0x33}, 12)
	iv2 := bytes.Repeat([]byte{0x34}, 12)
	rxC, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID: aead.SuiteAES256GCM, LocalRxIndex: localIdx, RemoteRxIndex: remoteIdx,
		TxKey: k1, TxIV: iv1, RxKey: k2, RxIV: iv2, CreatedAt: t0,
	})
	if err != nil {
		t.Fatal(err)
	}
	txC, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID: aead.SuiteAES256GCM, LocalRxIndex: remoteIdx, RemoteRxIndex: localIdx,
		TxKey: k2, TxIV: iv2, RxKey: k1, RxIV: iv1, CreatedAt: t0,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &handshake.SessionState{
		Cipher: rxC, LocalCert: fxA.cert, PeerCert: fxB.cert,
		SelectedAEAD: aead.SuiteAES256GCM, KEMSuiteID: kem.SuiteP521MLKEM1024,
	}, txC
}

func assertDeletePendingRxZeroesFrames(t *testing.T, fxA *singleEngineFixture, peerB *peerEntry) {
	t.Helper()
	secretFrame := bytes.Repeat([]byte{0xab}, 64)
	fxA.eng.rxMu.Lock()
	fxA.eng.pendingRx[777] = &pendingRxBuffer{fromHash: peerB.destHash, frames: [][]byte{secretFrame}}
	fxA.eng.deletePendingRxLocked(777)
	_, stillPending := fxA.eng.pendingRx[777]
	fxA.eng.rxMu.Unlock()
	if stillPending {
		t.Fatal("deletePendingRxLocked did not delete entry")
	}
	for i, b := range secretFrame {
		if b != 0 {
			t.Fatalf("deletePendingRxLocked did not zero frame byte %d: 0x%02x", i, b)
		}
	}
}

func assertEarlyFramesRevokeBlocksZombie(t *testing.T, fxA, fxB *singleEngineFixture, peerB *peerEntry) {
	t.Helper()
	if err := fxA.eng.RevokePeer(fxB.nodeID); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	if !peerB.revokedFlag.Load() || peerB.activePtr.Load() != nil {
		t.Fatal("RevokePeer did not update atomic peer revocation/active pointers")
	}
	if snap := fxA.eng.rxSessionsSnap.Load(); snap != nil {
		if _, exists := (*snap)[930]; exists {
			t.Fatal("RevokePeer left session 930 in rxSessionsSnap")
		}
	}

	revokedSess, txRev := makeEarlyFrameTestSessionPair(t, fxA, fxB, 940, 941)
	defer txRev.Close()
	fxA.eng.rxMu.Lock()
	fxA.eng.pendingRx[940] = &pendingRxBuffer{fromHash: peerB.destHash, frames: [][]byte{bytes.Repeat([]byte{0x99}, 32)}}
	fxA.eng.rxMu.Unlock()
	if fxA.eng.installSession(peerB, revokedSess, nil, false, nil) {
		t.Fatal("installSession succeeded for revoked peer")
	}
	if snap := fxA.eng.rxSessionsSnap.Load(); snap != nil {
		if _, exists := (*snap)[940]; exists {
			t.Fatal("zombie session 940 leaked into rxSessionsSnap for revoked peer")
		}
	}
}

func TestInstallSessionEarlyFramesOrderAndConcurrentRevoke(t *testing.T) {
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-early-order", netID: 121, nodeID: [16]byte{0x61}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-early-order", netID: 121, nodeID: [16]byte{0x62}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[fxB.nodeID]
	fxA.eng.peersMu.RUnlock()

	assertDeletePendingRxZeroesFrames(t, fxA, peerB)

	// Early frames replay in exact FIFO order and rxSessionsSnap exposes the session afterward.
	sess1, tx1 := makeEarlyFrameTestSessionPair(t, fxA, fxB, 920, 921)
	defer tx1.Close()
	ipB4 := netip.MustParseAddr("10.240.0.20")
	ipA4 := netip.MustParseAddr("10.240.0.10")
	var early [][]byte
	for i := range 3 {
		pkt := buildTestIPv4UDP(ipB4, ipA4, uint16(51000+i), 9000, []byte{byte('A' + i)})
		wire, _, err := tx1.SealFrameAt(nil, envelope.FrameData, pkt, fxA.now())
		if err != nil {
			t.Fatal(err)
		}
		early = append(early, wire)
	}
	fxA.eng.rxMu.Lock()
	fxA.eng.pendingRx[920] = &pendingRxBuffer{fromHash: peerB.destHash, frames: early}
	fxA.eng.rxMu.Unlock()

	if !fxA.eng.installSession(peerB, sess1, nil, false, nil) {
		t.Fatal("installSession(sess1) failed")
	}
	for i := range 3 {
		got, ok := fxA.dev.TryReceiveInbound()
		if !ok || got[len(got)-1] != byte('A'+i) {
			t.Fatalf("early frame %d mismatch: ok=%t", i, ok)
		}
	}
	if snap := fxA.eng.rxSessionsSnap.Load(); snap == nil || (*snap)[920].state != sess1 {
		t.Fatal("rxSessionsSnap does not contain installed session 920")
	}

	// Provisional rekey promoted during Step 2 earlyFrames replay publishes provisional=false.
	provSess, txProv := makeEarlyFrameTestSessionPair(t, fxA, fxB, 930, 931)
	defer txProv.Close()
	provPkt := buildTestIPv4UDP(ipB4, ipA4, 52000, 9000, []byte("promote-in-step2"))
	provWire, _, err := txProv.SealFrameAt(nil, envelope.FrameData, provPkt, fxA.now())
	if err != nil {
		t.Fatal(err)
	}
	fxA.eng.rxMu.Lock()
	fxA.eng.pendingRx[930] = &pendingRxBuffer{fromHash: peerB.destHash, frames: [][]byte{provWire}}
	fxA.eng.rxMu.Unlock()

	fxA.eng.installProvisionalRekey(peerB, sess1, provSess)
	if snap := fxA.eng.rxSessionsSnap.Load(); snap == nil {
		t.Fatal("nil rxSessionsSnap after provisional install")
	} else if b, ok := (*snap)[930]; !ok || b.state != provSess || b.provisional {
		t.Fatalf("expected promoted provisional binding with provisional=false, got ok=%t binding=%+v", ok, b)
	}

	assertEarlyFramesRevokeBlocksZombie(t, fxA, fxB, peerB)
}

func TestEngineLookupDestinationZeroAlloc(t *testing.T) {
	if isRaceEnabled() {
		t.Skip("skip strict zero-alloc assertion under -race")
	}
	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-lookup-0alloc", netID: 122, nodeID: [16]byte{0x71}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: "mesh-lookup-0alloc", netID: 122, nodeID: [16]byte{0x72}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	fxA.eng.peersMu.Lock()
	peerB := fxA.eng.peersByID[fxB.nodeID]
	subPfx := netip.MustParsePrefix("10.55.0.0/24")
	zonePfx := netip.MustParsePrefix("10.66.0.0/24")
	cv := *peerB.certView.Load()
	cv.ApprovedSubnetRoutes = []cryptokey.SubnetRoute{{Prefix: subPfx, PrefixStr: subPfx.String(), NoSNAT: true}}
	cv.ApprovedInteropZones = []cryptokey.InteropZoneRoute{{Name: "corp", ZoneSelector: "zone:corp", Prefix: zonePfx}}
	peerB.certView.Store(&cv)
	fxA.eng.rebuildRouteTableLocked()
	fxA.eng.peersMu.Unlock()

	for _, tc := range []struct {
		name string
		ip   netip.Addr
	}{
		{name: "MeshIP", ip: netip.MustParseAddr("10.240.0.20")},
		{name: "Subnet", ip: netip.MustParseAddr("10.55.0.42")},
		{name: "Interop", ip: netip.MustParseAddr("10.66.0.42")},
	} {
		allocs := testing.AllocsPerRun(200, func() {
			p, _, _, _ := fxA.eng.lookupDestination(tc.ip)
			if p != peerB {
				t.Fatalf("%s: unexpected peer %v", tc.name, p)
			}
		})
		if allocs != 0 {
			t.Fatalf("lookupDestination(%s) allocs/op = %.1f, want 0", tc.name, allocs)
		}
	}
}

type zeroAllocSinkDevice struct {
	written atomic.Uint64
}

func (*zeroAllocSinkDevice) ReadBatch([][]byte, []int, int) (int, error) { return 0, io.EOF }
func (d *zeroAllocSinkDevice) WriteBatch(bufs [][]byte, _ int) (int, error) {
	d.written.Add(uint64(len(bufs)))
	return len(bufs), nil
}
func (*zeroAllocSinkDevice) MTU() int       { return l3.DefaultTUNMTU }
func (*zeroAllocSinkDevice) Name() string   { return "sink0" }
func (*zeroAllocSinkDevice) BatchSize() int { return device.DesktopBatchSize }
func (*zeroAllocSinkDevice) Close() error   { return nil }

func TestEngineProcessInboundBatchZeroAlloc(t *testing.T) {
	if isRaceEnabled() {
		t.Skip("skip strict zero-alloc assertion under -race")
	}
	sink := &zeroAllocSinkDevice{}
	fxA := newSingleEngineFixture(t, singleEngineSpec{
		meshID: "mesh-rxbatch-0alloc", netID: 123, nodeID: [16]byte{0x73},
		ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10", devOverride: sink,
	})
	fxB := newSingleEngineFixture(t, singleEngineSpec{
		meshID: "mesh-rxbatch-0alloc", netID: 123, nodeID: [16]byte{0x74},
		ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca,
	})
	if err := fxA.eng.UpsertPeer(t.Context(), PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatal(err)
	}
	fxA.eng.peersMu.RLock()
	peerB := fxA.eng.peersByID[fxB.nodeID]
	fxA.eng.peersMu.RUnlock()

	rxSess, txCipher := makeEarlyFrameTestSessionPair(t, fxA, fxB, 950, 951)
	defer txCipher.Close()
	if !fxA.eng.installSession(peerB, rxSess, nil, false, nil) {
		t.Fatal("installSession failed")
	}

	const batchN = 16
	const totalBatches = 110 // 1 warmup + 100 measured runs = 1616 packets (< ReplayWindowSize=8192)
	plainPkt := buildTestIPv4UDP(netip.MustParseAddr("10.240.0.20"), netip.MustParseAddr("10.240.0.10"), 41000, 9000, bytes.Repeat([]byte{0x3c}, 256))
	sealed := make([][]byte, totalBatches*batchN)
	for i := range sealed {
		w, _, err := txCipher.SealFrameAt(nil, envelope.FrameData, plainPkt, fxA.now())
		if err != nil {
			t.Fatalf("seal %d: %v", i, err)
		}
		sealed[i] = w
	}

	scratch := newInboundBatchScratch(batchN, fxA.eng.inboundBufferSize())
	for i := range batchN {
		scratch.addrs[i] = ivnp.Addr{Hash: peerB.destHash, Port: IVNPDataPort}
	}
	cursor := 0
	runBatch := func() {
		for i := range batchN {
			w := sealed[cursor]
			cursor++
			copy(scratch.rxBufs[i][inboundReadStart:], w)
			scratch.sizes[i] = len(w)
		}
		fxA.eng.processInboundBatch(scratch, batchN, false)
	}

	// Warmup outside measurement so ConnTrack forward entry is populated.
	runBatch()
	if sink.written.Load() != batchN {
		t.Fatalf("warmup written = %d, want %d", sink.written.Load(), batchN)
	}
	allocs := testing.AllocsPerRun(100, runBatch)
	if allocs != 0 {
		t.Fatalf("processInboundBatch(16 pkts) allocs/op = %.1f, want 0", allocs)
	}
}
