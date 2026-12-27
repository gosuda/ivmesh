package tests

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
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"gosuda.org/ivnp"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	ctrlserver "gosuda.org/ivmesh/internal/control/server"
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
	"gosuda.org/ivmesh/internal/overlay/ipam"
)

// --- Shared simulator helpers ---

type simPeerNode struct {
	id       [16]byte
	ip4      netip.Addr
	ip6      netip.Addr
	pub      []byte
	priv     []byte
	destID   *ivnp.Identity
	cert     *cert.NodeCert
	ep       *cert.NodeEndpoints
	dev      *device.ChannelPacketDevice
	eng      *engine.Engine
	bindUDP  netip.AddrPort
	advUDP   netip.AddrPort
	bindTCP  netip.AddrPort
	advTCP   netip.AddrPort
	stateDir string
}

func simAllowAllPolicy(t *testing.T) *acl.CompiledPolicy {
	t.Helper()
	p, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{{
			ID:     "sim-allow-all",
			Src:    []string{"tag:mesh", "tag:relay"},
			Dst:    []string{"tag:mesh", "tag:relay"},
			Proto:  "any",
			Action: acl.ActionAllow,
		}},
	})
	if err != nil {
		t.Fatalf("compile sim policy: %v", err)
	}
	return p
}

func simBuildIPv4UDPDF(src, dst netip.Addr, sport, dport uint16, payload []byte, df bool) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	if df {
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	}
	pkt[8] = 64
	pkt[9] = l3.ProtoUDP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], l3.ComputeChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	if info, err := l3.Parse(pkt); err == nil {
		binary.BigEndian.PutUint16(pkt[26:28], l3.ComputeUDPChecksum(pkt, info))
	}
	return pkt
}

func simExtractTCPMSS(t *testing.T, pkt []byte) (uint16, bool) {
	t.Helper()
	info, err := l3.Parse(pkt)
	if err != nil {
		t.Fatalf("l3.Parse: %v", err)
	}
	optStart := info.IPHeaderLen + 20
	optEnd := info.IPHeaderLen + info.L4HeaderLen
	for i := optStart; i < optEnd; {
		kind := pkt[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= optEnd {
			break
		}
		optLen := int(pkt[i+1])
		if optLen < 2 || i+optLen > optEnd {
			break
		}
		if kind == 2 && optLen == 4 {
			return binary.BigEndian.Uint16(pkt[i+2 : i+4]), true
		}
		i += optLen
	}
	return 0, false
}

type simNodeSpec struct {
	nodeID [16]byte
	ip4    netip.Addr
	ip6    netip.Addr
	tags   []string
	serial uint64
}

func simCreateNodeIdentity(t *testing.T, ca *simCA, spec simNodeSpec) *simPeerNode {
	t.Helper()
	sigSuite, err := sign.Lookup(sign.SuiteMLDSA87Ed448)
	if err != nil {
		t.Fatalf("sign.Lookup: %v", err)
	}
	pub, priv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	destID, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatalf("ivnp.GenerateIdentity: %v", err)
	}
	ip4Str, ip6Str := "", ""
	if spec.ip4.IsValid() {
		ip4Str = spec.ip4.String()
	}
	if spec.ip6.IsValid() {
		ip6Str = spec.ip6.String()
	}
	nc := ca.issueNodeCert(t, simNodeCertSpec{
		nodeID: spec.nodeID, identitySuite: sign.SuiteMLDSA87Ed448, identityPub: pub,
		destHash: destID.Hash(), ip4: ip4Str, ip6: ip6Str, tags: spec.tags, serial: spec.serial, epoch: 1,
	})
	u := reserveUDP(t)
	tc := reserveTCP(t)
	return &simPeerNode{
		id:      spec.nodeID,
		ip4:     spec.ip4,
		ip6:     spec.ip6,
		pub:     pub,
		priv:    priv,
		destID:  destID,
		cert:    nc,
		bindUDP: u,
		advUDP:  u,
		bindTCP: tc,
		advTCP:  tc,
	}
}

type simEngineOpts struct {
	meshID               string
	netID                uint32
	partSecret           []byte
	mode                 engine.NetworkMode
	isRelay              bool
	enableVQUIC          bool
	enableVTLS           bool
	disableRecordPadding bool
	pinnedRelays         []ivnp.Hash
	mountedCIDRs         []netip.Prefix
	policy               *acl.CompiledPolicy
	ca                   *simCA
	stateDir             string
	queueDepth           int
}

func simStartNodeEngine(t *testing.T, ctx context.Context, n *simPeerNode, opts simEngineOpts, epSeq uint64) {
	t.Helper()
	qDepth := opts.queueDepth
	if qDepth <= 0 {
		qDepth = 128
	}
	n.dev = device.NewChannelPacketDevice("sim-dev", l3.DefaultTUNMTU, qDepth, 16)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ivnpOpts := engine.IVNPOptions{
		MeshID:               opts.meshID,
		NetID:                opts.netID,
		PartitionSecret:      opts.partSecret,
		Mode:                 opts.mode,
		IsRelay:              opts.isRelay,
		StateDir:             opts.stateDir,
		Identity:             n.destID,
		EnableVQUIC:          opts.enableVQUIC,
		DisableVQUIC:         !opts.enableVQUIC,
		EnableVTLS:           opts.enableVTLS,
		DisableVTLS:          !opts.enableVTLS,
		DisableRecordPadding: opts.disableRecordPadding,
		Logger:               logger,
	}
	if opts.enableVQUIC {
		ivnpOpts.VQUICBind = n.bindUDP
		ivnpOpts.VQUICAdvertised = n.advUDP
		ivnpOpts.VQUICSNIs = []string{"fonts.gstatic.com"}
	}
	if opts.enableVTLS {
		ivnpOpts.VTLSBind = n.bindTCP
		ivnpOpts.VTLSAdvertised = n.advTCP
		ivnpOpts.VTLSSNIs = []string{"fonts.gstatic.com"}
	}
	eng, err := engine.New(ctx, engine.EngineConfig{
		IVNP:         ivnpOpts,
		Device:       n.dev,
		PinnedRelays: opts.pinnedRelays,
		Handshake: handshake.Config{
			MeshID:         opts.meshID,
			KEMSuiteID:     kem.SuiteP521MLKEM1024,
			OfferedAEADs:   []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305},
			PreferredAEADs: []uint16{aead.SuiteAES256GCM},
			LocalCert:      n.cert,
			LocalPrivKey:   n.priv,
			TrustBundle:    opts.ca.trustBundle,
		},
		Policy:       opts.policy,
		LocalContext: cryptokey.LocalContext{MountedMeshCIDRs: opts.mountedCIDRs},
		Logger:       logger,
	})
	if err != nil {
		t.Fatalf("engine.New(%x): %v", n.id[:4], err)
	}
	n.eng = eng
	n.ep = signNodeEndpoints(t, eng, simEndpointSignSpec{
		meshID: opts.meshID, nodeID: n.id, suiteID: sign.SuiteMLDSA87Ed448, priv: n.priv, seq: epSeq,
	})
}

func simLinkPeers(t *testing.T, ctx context.Context, a, b *simPeerNode) {
	t.Helper()
	if err := a.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: b.cert, Endpoints: b.ep}); err != nil {
		t.Fatalf("UpsertPeer %x->%x: %v", a.id[:4], b.id[:4], err)
	}
	if err := b.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: a.cert, Endpoints: a.ep}); err != nil {
		t.Fatalf("UpsertPeer %x->%x: %v", b.id[:4], a.id[:4], err)
	}
}

func simDrainInbound(n *simPeerNode, quiet time.Duration) {
	deadline := time.Now().Add(quiet)
	for time.Now().Before(deadline) {
		if _, ok := n.dev.TryReceiveInbound(); ok {
			deadline = time.Now().Add(quiet)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type simPacketCheck struct {
	src     *simPeerNode
	dst     *simPeerNode
	pkt     []byte
	timeout time.Duration
	label   string
}

func simSendAndVerifyPacket(t *testing.T, ctx context.Context, chk simPacketCheck) {
	t.Helper()
	if err := chk.src.dev.InjectOutbound(ctx, chk.pkt); err != nil {
		t.Fatalf("%s: InjectOutbound: %v", chk.label, err)
	}
	end := time.Now().Add(chk.timeout)
	var lastGot []byte
	for time.Now().Before(end) {
		rctx, rcancel := context.WithDeadline(ctx, end)
		got, err := chk.dst.dev.ReceiveInbound(rctx)
		rcancel()
		if err != nil {
			if lastGot != nil {
				t.Fatalf("%s: payload mismatch before timeout (last got %d bytes, want %d bytes): %v", chk.label, len(lastGot), len(chk.pkt), err)
			}
			t.Fatalf("%s: ReceiveInbound: %v", chk.label, err)
		}
		if bytes.Equal(got, chk.pkt) {
			return
		}
		lastGot = got
	}
	t.Fatalf("%s: timed out waiting for matching packet (last got %d bytes, want %d bytes)", chk.label, len(lastGot), len(chk.pkt))
}

func simSendUntilDelivered(t *testing.T, ctx context.Context, chk simPacketCheck) {
	t.Helper()
	end := time.Now().Add(chk.timeout)
	for time.Now().Before(end) {
		if err := chk.src.dev.InjectOutbound(ctx, chk.pkt); err != nil {
			t.Fatalf("%s: InjectOutbound: %v", chk.label, err)
		}
		stepEnd := time.Now().Add(750 * time.Millisecond)
		if stepEnd.After(end) {
			stepEnd = end
		}
		for time.Now().Before(stepEnd) {
			rctx, rcancel := context.WithDeadline(ctx, stepEnd)
			got, err := chk.dst.dev.ReceiveInbound(rctx)
			rcancel()
			if err != nil {
				break
			}
			if bytes.Equal(got, chk.pkt) {
				return
			}
		}
	}
	stSrc, _ := chk.src.eng.PeerStats(chk.dst.id)
	stDst, _ := chk.dst.eng.PeerStats(chk.src.id)
	t.Fatalf("%s: timed out waiting for packet delivery after %v (srcStats=%+v dstStats=%+v)", chk.label, chk.timeout, stSrc, stDst)
}

func simWaitPeerSession(t *testing.T, eng *engine.Engine, peerID [16]byte, timeout time.Duration) {
	t.Helper()
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		st, ok := eng.PeerStats(peerID)
		if ok && st.HasSession {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, _ := eng.PeerStats(peerID)
	t.Fatalf("timed out waiting for peer %x session: %+v", peerID[:4], st)
}

func simWaitPeerRekeyEpoch(t *testing.T, eng *engine.Engine, peerID [16]byte, wantEpoch uint64, timeout time.Duration) engine.PeerStats {
	t.Helper()
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		st, ok := eng.PeerStats(peerID)
		if ok && st.RekeyEpoch == wantEpoch {
			return st
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, _ := eng.PeerStats(peerID)
	t.Fatalf("timed out waiting for peer %x RekeyEpoch=%d, got %d", peerID[:4], wantEpoch, st.RekeyEpoch)
	return st
}

// simBlackholeProxy sits in front of a peer's UDP (VQUIC) and TCP (VTLS) ports
// to inject real packet blackholing and recovery without changing peer identity.
type simBlackholeProxy struct {
	blackhole atomic.Bool
	dropped   atomic.Uint64

	udpFront   *net.UDPConn
	udpBackend *net.UDPAddr
	tcpFront   net.Listener
	tcpBackend string

	mu         sync.Mutex
	udpClients map[string]*net.UDPConn
	tcpConns   map[net.Conn]struct{}
	closed     chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

func newSimBlackholeProxy(t *testing.T, backendUDP, backendTCP netip.AddrPort) *simBlackholeProxy {
	t.Helper()
	uFront, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("proxy ListenUDP: %v", err)
	}
	tFront, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = uFront.Close()
		t.Fatalf("proxy ListenTCP: %v", err)
	}
	p := &simBlackholeProxy{
		udpFront:   uFront,
		udpBackend: net.UDPAddrFromAddrPort(backendUDP),
		tcpFront:   tFront,
		tcpBackend: backendTCP.String(),
		udpClients: make(map[string]*net.UDPConn),
		tcpConns:   make(map[net.Conn]struct{}),
		closed:     make(chan struct{}),
	}
	p.wg.Add(2)
	go p.serveUDP()
	go p.serveTCP()
	return p
}

func (p *simBlackholeProxy) UDPAddr() netip.AddrPort {
	return p.udpFront.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (p *simBlackholeProxy) TCPAddr() netip.AddrPort {
	return p.tcpFront.Addr().(*net.TCPAddr).AddrPort()
}

func (p *simBlackholeProxy) SetBlackhole(on bool) {
	p.blackhole.Store(on)
	if on {
		// Drop active TCP proxy connections so VTLS cannot silently bypass a link outage.
		p.mu.Lock()
		for c := range p.tcpConns {
			_ = c.Close()
			p.dropped.Add(1)
		}
		p.mu.Unlock()
	}
}

func (p *simBlackholeProxy) DroppedPackets() uint64 { return p.dropped.Load() }

func (p *simBlackholeProxy) serveUDP() {
	defer p.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := p.udpFront.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if p.blackhole.Load() {
			p.dropped.Add(1)
			continue
		}
		key := clientAddr.String()
		p.mu.Lock()
		backConn, ok := p.udpClients[key]
		if !ok {
			select {
			case <-p.closed:
				p.mu.Unlock()
				return
			default:
			}
			var derr error
			backConn, derr = net.DialUDP("udp4", nil, p.udpBackend)
			if derr != nil {
				p.mu.Unlock()
				continue
			}
			p.udpClients[key] = backConn
			cAddrCopy := *clientAddr
			p.wg.Add(1)
			go func(bc *net.UDPConn, dst *net.UDPAddr) {
				defer p.wg.Done()
				rbuf := make([]byte, 4096)
				for {
					rn, rerr := bc.Read(rbuf)
					if rerr != nil {
						return
					}
					if p.blackhole.Load() {
						p.dropped.Add(1)
						continue
					}
					_, _ = p.udpFront.WriteToUDP(rbuf[:rn], dst)
				}
			}(backConn, &cAddrCopy)
		}
		p.mu.Unlock()
		_, _ = backConn.Write(buf[:n])
	}
}

func (p *simBlackholeProxy) serveTCP() {
	defer p.wg.Done()
	for {
		c, err := p.tcpFront.Accept()
		if err != nil {
			return
		}
		if p.blackhole.Load() {
			p.dropped.Add(1)
			_ = c.Close()
			continue
		}
		back, err := net.DialTimeout("tcp4", p.tcpBackend, 2*time.Second)
		if err != nil {
			_ = c.Close()
			continue
		}
		p.mu.Lock()
		p.tcpConns[c] = struct{}{}
		p.tcpConns[back] = struct{}{}
		p.mu.Unlock()

		p.wg.Add(2)
		go func() {
			defer p.wg.Done()
			defer c.Close()
			defer back.Close()
			_, _ = io.Copy(back, c)
		}()
		go func() {
			defer p.wg.Done()
			defer c.Close()
			defer back.Close()
			_, _ = io.Copy(c, back)
			p.mu.Lock()
			delete(p.tcpConns, c)
			delete(p.tcpConns, back)
			p.mu.Unlock()
		}()
	}
}

func (p *simBlackholeProxy) Close() {
	p.closeOnce.Do(func() {
		close(p.closed)
		_ = p.udpFront.Close()
		_ = p.tcpFront.Close()
		p.mu.Lock()
		for _, bc := range p.udpClients {
			_ = bc.Close()
		}
		for c := range p.tcpConns {
			_ = c.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
}

// --- Scenario 1: Live Roaming & Post-Roam Rekey ---

func verifyPreRoamTrafficBaseline(t *testing.T, ctx context.Context, nodeA, nodeB *simPeerNode, quicInit []byte) {
	t.Helper()
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, 41001, 51001, []byte("pre-roam-ipv4"), true),
		timeout: 10 * time.Second, label: "pre-roam IPv4",
	})
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: buildTestIPv6UDP(nodeA.ip6, nodeB.ip6, 41002, 51002, []byte("pre-roam-ipv6")),
		timeout: 10 * time.Second, label: "pre-roam IPv6",
	})
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, 44301, 443, quicInit, false),
		timeout: 10 * time.Second, label: "pre-roam 1200B Nested QUIC IPv4",
	})
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: buildTestIPv6UDP(nodeA.ip6, nodeB.ip6, 44302, 443, quicInit),
		timeout: 10 * time.Second, label: "pre-roam 1200B Nested QUIC IPv6",
	})
	if rtt, err := nodeA.eng.PingPeer(ctx, nodeB.id); err != nil || rtt < 0 {
		t.Fatalf("pre-roam PingPeer: rtt=%v err=%v", rtt, err)
	}
}

func verifyPostRoamContinuityAndPing(t *testing.T, ctx context.Context, nodeA, nodeB *simPeerNode, quicInit []byte, hsBefore uint64) time.Duration {
	t.Helper()
	simSendUntilDelivered(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, 42001, 52001, []byte("post-roam-same-session-v4"), true),
		timeout: 15 * time.Second, label: "post-roam IPv4 A->B",
	})
	simSendUntilDelivered(t, ctx, simPacketCheck{
		src: nodeB, dst: nodeA, pkt: simBuildIPv4UDPDF(nodeB.ip4, nodeA.ip4, 52001, 42001, []byte("post-roam-same-session-v4-rev"), true),
		timeout: 10 * time.Second, label: "post-roam IPv4 B->A",
	})
	simSendUntilDelivered(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: buildTestIPv6UDP(nodeA.ip6, nodeB.ip6, 42002, 52002, []byte("post-roam-same-session-v6")),
		timeout: 10 * time.Second, label: "post-roam IPv6 A->B",
	})
	simSendUntilDelivered(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: buildTestIPv6UDP(nodeA.ip6, nodeB.ip6, 44312, 443, quicInit),
		timeout: 10 * time.Second, label: "post-roam 1200B Nested QUIC IPv6",
	})

	stMid, ok := nodeA.eng.PeerStats(nodeB.id)
	if !ok || !stMid.HasSession || stMid.RekeyEpoch != 0 {
		t.Fatalf("expected existing Cat-5 session to continue across roaming, got %+v", stMid)
	}
	if nodeA.eng.Stats().HandshakesOK != hsBefore {
		t.Fatalf("unexpected full re-handshake during roaming: before=%d after=%d", hsBefore, nodeA.eng.Stats().HandshakesOK)
	}

	var pingErr error
	var postRoamRTT time.Duration
	pingDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(pingDeadline) {
		pctx, pcancel := context.WithTimeout(ctx, 2*time.Second)
		postRoamRTT, pingErr = nodeA.eng.PingPeer(pctx, nodeB.id)
		pcancel()
		if pingErr == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if pingErr != nil || postRoamRTT < 0 {
		t.Fatalf("post-roam PingPeer failed: rtt=%v err=%v", postRoamRTT, pingErr)
	}
	return postRoamRTT
}

func TestSimLiveRoamingAndPostRoamRekey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	const meshID = "sim-roam-mesh"
	const netID uint32 = 141
	ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448)
	policy := simAllowAllPolicy(t)
	partSecret := []byte("sim-roam-partition-secret")

	ulaPrefix, err := ipam.DeriveULAPrefix(ca.rootPub, []byte(meshID))
	if err != nil {
		t.Fatal(err)
	}
	ipA6 := netip.AddrFrom16(ulaPrefix.Addr().As16()).Next()
	mountedCIDRs := []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16"), ulaPrefix}

	var idR, idA, idB [16]byte
	idR[15], idA[15], idB[15] = 0x01, 0x10, 0x20
	relay := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idR, ip4: netip.MustParseAddr("10.240.1.1"), tags: []string{"tag:relay"}, serial: 1})
	nodeA := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idA, ip4: netip.MustParseAddr("10.240.1.10"), ip6: ipA6, tags: []string{"tag:mesh"}, serial: 10})
	nodeB := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idB, ip4: netip.MustParseAddr("10.240.1.20"), ip6: ipA6.Next(), tags: []string{"tag:mesh"}, serial: 20})
	defer relay.destID.ReleaseSensitive()
	defer nodeA.destID.ReleaseSensitive()
	defer nodeB.destID.ReleaseSensitive()

	baseOpts := simEngineOpts{
		meshID: meshID, netID: netID, partSecret: partSecret,
		mode: engine.ModeDirectZeroHop, isRelay: true,
		enableVQUIC: true, enableVTLS: true,
		mountedCIDRs: mountedCIDRs, policy: policy, ca: ca,
	}
	simStartNodeEngine(t, ctx, relay, baseOpts, 1)
	defer relay.eng.Close()

	peerOpts := baseOpts
	peerOpts.pinnedRelays = []ivnp.Hash{relay.ep.IVNPRouterHash}
	simStartNodeEngine(t, ctx, nodeA, peerOpts, 1)
	defer nodeA.eng.Close()
	simStartNodeEngine(t, ctx, nodeB, peerOpts, 1)
	defer nodeB.eng.Close()

	simLinkPeers(t, ctx, relay, nodeA)
	simLinkPeers(t, ctx, relay, nodeB)
	simLinkPeers(t, ctx, nodeA, nodeB)
	for _, n := range []*simPeerNode{relay, nodeA, nodeB} {
		if err := n.eng.WaitReady(ctx); err != nil {
			t.Fatalf("WaitReady(%x): %v", n.id[:4], err)
		}
	}

	if err := nodeA.eng.InitiateHandshake(ctx, nodeB.id); err != nil {
		t.Fatalf("InitiateHandshake A->B: %v", err)
	}
	simWaitPeerSession(t, nodeB.eng, nodeA.id, 3*time.Second)

	quicInit := bytes.Repeat([]byte{0xC3, 0x00, 0x00, 0x00, 0x01}, 240) // 1200 B
	verifyPreRoamTrafficBaseline(t, ctx, nodeA, nodeB, quicInit)

	hsBefore := nodeA.eng.Stats().HandshakesOK
	stBefore, ok := nodeA.eng.PeerStats(nodeB.id)
	if !ok || !stBefore.HasSession || stBefore.RekeyEpoch != 0 {
		t.Fatalf("unexpected pre-roam peer stats: ok=%v st=%+v", ok, stBefore)
	}

	// Trigger live roaming (Wi-Fi <-> LTE/Ethernet transition with ResetConnections: true).
	if err := nodeA.eng.NotifyNetworkChange(ctx, ivnp.NetworkChangeTopology); err != nil {
		t.Fatalf("NotifyNetworkChange(A): %v", err)
	}
	postRoamRTT := verifyPostRoamContinuityAndPing(t, ctx, nodeA, nodeB, quicInit, hsBefore)

	// Verify post-roaming hitless soft rekeying with cert renewal over re-opened control stream.
	renewedA := ca.issueNodeCert(t, simNodeCertSpec{
		nodeID: nodeA.id, identitySuite: sign.SuiteMLDSA87Ed448, identityPub: nodeA.pub,
		destHash: nodeA.destID.Hash(), ip4: nodeA.ip4.String(), ip6: nodeA.ip6.String(),
		tags: []string{"tag:mesh"}, serial: 11, epoch: 2,
	})
	rekeyCtx, rekeyCancel := context.WithTimeout(ctx, 15*time.Second)
	if err := nodeA.eng.TriggerSoftRekey(rekeyCtx, nodeB.id, renewedA); err != nil {
		rekeyCancel()
		t.Fatalf("post-roam TriggerSoftRekey failed: %v", err)
	}
	rekeyCancel()

	stA := simWaitPeerRekeyEpoch(t, nodeA.eng, nodeB.id, 1, 3*time.Second)
	stB := simWaitPeerRekeyEpoch(t, nodeB.eng, nodeA.id, 1, 3*time.Second)
	simDrainInbound(nodeA, 40*time.Millisecond)
	simDrainInbound(nodeB, 40*time.Millisecond)

	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, 43001, 53001, []byte("post-roam-rekey-v4"), true),
		timeout: 10 * time.Second, label: "post-roam-rekey IPv4",
	})
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeB, dst: nodeA, pkt: buildTestIPv6UDP(nodeB.ip6, nodeA.ip6, 44399, 443, quicInit),
		timeout: 10 * time.Second, label: "post-roam-rekey 1200B Nested QUIC IPv6 B->A",
	})
	if rtt, err := nodeB.eng.PingPeer(ctx, nodeA.id); err != nil || rtt < 0 {
		t.Fatalf("post-roam-rekey PingPeer B->A failed: rtt=%v err=%v", rtt, err)
	}
	t.Logf("Scenario 1 PASS: roam continuity intact (same session), post-roam RTT=%v, soft rekey epoch A=%d B=%d", postRoamRTT, stA.RekeyEpoch, stB.RekeyEpoch)
}

// --- Scenario 2: Transient P2P Failure, Recovery & No-HOL-Blocking ---

func runHealthyRoundTripsDuringOutage(t *testing.T, ctx context.Context, nodeA, nodeB, nodeC, nodeD *simPeerNode) (time.Duration, time.Duration) {
	t.Helper()
	var blastWG sync.WaitGroup
	blastWG.Add(2)
	go func() {
		defer blastWG.Done()
		for i := range 48 {
			pkt := simBuildIPv4UDPDF(nodeA.ip4, nodeC.ip4, uint16(31000+i), 41000, fmt.Appendf(nil, "blackhole-c-%03d", i), true)
			_ = nodeA.dev.InjectOutbound(ctx, pkt)
		}
	}()
	go func() {
		defer blastWG.Done()
		for i := range 40 {
			pkt := simBuildIPv4UDPDF(nodeA.ip4, nodeD.ip4, uint16(32000+i), 42000, fmt.Appendf(nil, "cold-d-%03d", i), true)
			_ = nodeA.dev.InjectOutbound(ctx, pkt)
		}
	}()

	const roundTrips = 40
	rtStart := time.Now()
	var maxRTT time.Duration
	for i := range roundTrips {
		stepStart := time.Now()
		simSendAndVerifyPacket(t, ctx, simPacketCheck{
			src: nodeA, dst: nodeB,
			pkt:     simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, uint16(35000+i), 45000, fmt.Appendf(nil, "healthy-req-%03d", i), true),
			timeout: 5 * time.Second, label: fmt.Sprintf("A->B healthy #%d during C blackhole", i),
		})
		simSendAndVerifyPacket(t, ctx, simPacketCheck{
			src: nodeB, dst: nodeA,
			pkt:     simBuildIPv4UDPDF(nodeB.ip4, nodeA.ip4, 45000, uint16(35000+i), fmt.Appendf(nil, "healthy-rep-%03d", i), true),
			timeout: 5 * time.Second, label: fmt.Sprintf("B->A healthy #%d during C blackhole", i),
		})
		if d := time.Since(stepStart); d > maxRTT {
			maxRTT = d
		}
	}
	rtTotal := time.Since(rtStart)
	blastWG.Wait()
	return rtTotal, maxRTT
}

func verifyOutageBoundsAndDrops(t *testing.T, nodeA, nodeC, nodeD *simPeerNode, proxyC *simBlackholeProxy, hsFailBefore uint64) (uint64, uint64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stD, _ := nodeA.eng.PeerStats(nodeD.id)
		if stD.StagingDrops >= 20 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stD, okD := nodeA.eng.PeerStats(nodeD.id)
	if !okD || stD.StagingDrops < 20 {
		t.Fatalf("expected Peer D 16-packet staging queue to drop excess packets (>=20), got %+v", stD)
	}
	hsFailDelta := nodeA.eng.Stats().HandshakesFail - hsFailBefore
	if hsFailDelta > 5 {
		t.Fatalf("handshake rate limiter failed to cap dials to offline Peer D: delta=%d", hsFailDelta)
	}
	stC, okC := nodeA.eng.PeerStats(nodeC.id)
	if !okC || stC.QueueLen > engine.CoDelCapacity(engine.ProfileDesktop) {
		t.Fatalf("Peer C CoDel queue exceeded bound: %+v", stC)
	}
	dropDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(dropDeadline) && proxyC.DroppedPackets() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if proxyC.DroppedPackets() == 0 {
		t.Fatal("expected blackhole proxy to drop Peer C packets during outage")
	}
	return stD.StagingDrops, hsFailDelta
}

func verifyTransientPeerRecoveries(t *testing.T, ctx context.Context, nodeA, nodeC, nodeD *simPeerNode, dOpts simEngineOpts) {
	t.Helper()
	for {
		if _, ok := nodeC.dev.TryReceiveInbound(); !ok {
			break
		}
	}
	simSendUntilDelivered(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeC, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeC.ip4, 36001, 46001, []byte("peer-c-recovered-a-to-c"), true),
		timeout: 15 * time.Second, label: "A->C recovery after blackhole heal",
	})
	simSendUntilDelivered(t, ctx, simPacketCheck{
		src: nodeC, dst: nodeA, pkt: simBuildIPv4UDPDF(nodeC.ip4, nodeA.ip4, 46001, 36001, []byte("peer-c-recovered-c-to-a"), true),
		timeout: 10 * time.Second, label: "C->A recovery after blackhole heal",
	})
	if rtt, err := nodeA.eng.PingPeer(ctx, nodeC.id); err != nil || rtt < 0 {
		t.Fatalf("PingPeer A->C after blackhole heal failed: rtt=%v err=%v", rtt, err)
	}

	simStartNodeEngine(t, ctx, nodeD, dOpts, 2)
	t.Cleanup(func() {
		if nodeD.eng != nil {
			_ = nodeD.eng.Close()
		}
	})
	if err := nodeD.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: nodeA.cert, Endpoints: nodeA.ep}); err != nil {
		t.Fatalf("nodeD.UpsertPeer(A): %v", err)
	}
	if err := nodeD.eng.WaitReady(ctx); err != nil {
		t.Fatalf("nodeD.WaitReady: %v", err)
	}
	simSendUntilDelivered(t, ctx, simPacketCheck{
		src: nodeD, dst: nodeA, pkt: simBuildIPv4UDPDF(nodeD.ip4, nodeA.ip4, 47001, 37001, []byte("peer-d-came-online-auto-hs"), true),
		timeout: 15 * time.Second, label: "D->A auto handshake on boot",
	})
	simSendUntilDelivered(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeD, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeD.ip4, 37001, 47001, []byte("peer-a-to-d-resumed"), true),
		timeout: 10 * time.Second, label: "A->D resumed L3 traffic",
	})
}

func TestSimTransientP2PFailureAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	const meshID = "sim-fail-mesh"
	const netID uint32 = 142
	ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448)
	policy := simAllowAllPolicy(t)
	partSecret := []byte("sim-fail-partition-secret")
	mountedCIDRs := []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")}

	makeID := func(shard uint32, suffix byte) [16]byte {
		var id [16]byte
		binary.BigEndian.PutUint32(id[:4], shard)
		id[15] = suffix
		return id
	}
	nodeA := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: makeID(0, 0x0A), ip4: netip.MustParseAddr("10.240.2.10"), tags: []string{"tag:mesh"}, serial: 10})
	nodeB := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: makeID(1, 0x0B), ip4: netip.MustParseAddr("10.240.2.20"), tags: []string{"tag:mesh"}, serial: 20})
	nodeC := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: makeID(2, 0x0C), ip4: netip.MustParseAddr("10.240.2.30"), tags: []string{"tag:mesh"}, serial: 30})
	nodeD := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: makeID(3, 0x0D), ip4: netip.MustParseAddr("10.240.2.40"), tags: []string{"tag:mesh"}, serial: 40})
	defer nodeA.destID.ReleaseSensitive()
	defer nodeB.destID.ReleaseSensitive()
	defer nodeC.destID.ReleaseSensitive()
	defer nodeD.destID.ReleaseSensitive()

	proxyC := newSimBlackholeProxy(t, nodeC.bindUDP, nodeC.bindTCP)
	defer proxyC.Close()
	nodeC.advUDP, nodeC.advTCP = proxyC.UDPAddr(), proxyC.TCPAddr()
	nodeD.stateDir = t.TempDir()

	baseOpts := simEngineOpts{
		meshID: meshID, netID: netID, partSecret: partSecret,
		mode: engine.ModeDirectZeroHop, isRelay: true,
		enableVQUIC: true, enableVTLS: true,
		mountedCIDRs: mountedCIDRs, policy: policy, ca: ca, queueDepth: 512,
	}
	simStartNodeEngine(t, ctx, nodeA, baseOpts, 1)
	defer nodeA.eng.Close()
	simStartNodeEngine(t, ctx, nodeB, baseOpts, 1)
	defer nodeB.eng.Close()
	simStartNodeEngine(t, ctx, nodeC, baseOpts, 1)
	defer nodeC.eng.Close()

	dOpts := baseOpts
	dOpts.stateDir = nodeD.stateDir
	simStartNodeEngine(t, ctx, nodeD, dOpts, 1)
	nodeDEp := nodeD.ep
	_ = nodeD.eng.Close()
	nodeD.eng = nil

	simLinkPeers(t, ctx, nodeA, nodeB)
	if err := nodeA.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: nodeC.cert, Endpoints: nodeC.ep}); err != nil {
		t.Fatalf("UpsertPeer A->C: %v", err)
	}
	if err := nodeC.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: nodeA.cert}); err != nil {
		t.Fatalf("UpsertPeer C->A: %v", err)
	}
	if err := nodeA.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: nodeD.cert, Endpoints: nodeDEp}); err != nil {
		t.Fatalf("UpsertPeer A->D: %v", err)
	}
	for _, n := range []*simPeerNode{nodeA, nodeB, nodeC} {
		if err := n.eng.WaitReady(ctx); err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
	}

	if err := nodeA.eng.InitiateHandshake(ctx, nodeB.id); err != nil {
		t.Fatalf("InitiateHandshake A->B: %v", err)
	}
	if err := nodeA.eng.InitiateHandshake(ctx, nodeC.id); err != nil {
		t.Fatalf("InitiateHandshake A->C: %v", err)
	}
	simWaitPeerSession(t, nodeB.eng, nodeA.id, 3*time.Second)
	simWaitPeerSession(t, nodeC.eng, nodeA.id, 3*time.Second)

	simSendAndVerifyPacket(t, ctx, simPacketCheck{src: nodeA, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, 30001, 40001, []byte("base-ab"), true), timeout: 10 * time.Second, label: "baseline A->B"})
	simSendAndVerifyPacket(t, ctx, simPacketCheck{src: nodeA, dst: nodeC, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeC.ip4, 30002, 40002, []byte("base-ac"), true), timeout: 10 * time.Second, label: "baseline A->C"})

	proxyC.SetBlackhole(true)
	hsFailBefore := nodeA.eng.Stats().HandshakesFail
	rtTotal, maxRTT := runHealthyRoundTripsDuringOutage(t, ctx, nodeA, nodeB, nodeC, nodeD)
	stagingDrops, hsFailDelta := verifyOutageBoundsAndDrops(t, nodeA, nodeC, nodeD, proxyC, hsFailBefore)

	proxyC.SetBlackhole(false)
	verifyTransientPeerRecoveries(t, ctx, nodeA, nodeC, nodeD, dOpts)

	desktopCap := engine.CoDelCapacity(engine.ProfileDesktop)
	codelQ := engine.NewCoDelQueue(desktopCap)
	for i := range desktopCap + 64 {
		codelQ.Enqueue([]byte{byte(i)})
	}
	if codelQ.Len() != desktopCap || codelQ.OverflowDrops() != 64 {
		t.Fatalf("CoDelQueue cap/overflow mismatch: len=%d overflow=%d", codelQ.Len(), codelQ.OverflowDrops())
	}

	simSendAndVerifyPacket(t, ctx, simPacketCheck{src: nodeA, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, 39999, 49999, []byte("b-still-healthy"), true), timeout: 5 * time.Second, label: "A->B post-recovery"})
	t.Logf("Scenario 2 PASS: 40/40 healthy A<->B RTTs during C blackhole in %v (max=%v), proxyDropped=%d, D stagingDrops=%d hsFailDelta=%d, both C and D recovered",
		rtTotal, maxRTT, proxyC.DroppedPackets(), stagingDrops, hsFailDelta)
}

// --- Scenario 3: Path Shrink & Relayed-to-Direct Promotion ---

func verifyDeterministicPathBudgetMatrix(t *testing.T) {
	t.Helper()
	vquicEnabledCfg := l3.PathBudgetConfig{VQUICEnabled: true, TUNMTU: l3.DefaultTUNMTU}
	vtlsOnlyCfg := l3.PathBudgetConfig{VQUICEnabled: false, TUNMTU: l3.DefaultTUNMTU}

	if b := l3.EffectiveL3Budget(l3.UnshapedRecommended, false, vquicEnabledCfg); b != l3.UnshapedVQUICBudget {
		t.Fatalf("Relayed/VTLS (VQUIC enabled) budget=%d want %d", b, l3.UnshapedVQUICBudget)
	}
	if b := l3.EffectiveL3Budget(l3.UnshapedRecommended, true, vquicEnabledCfg); b != l3.UnshapedVQUICBudget {
		t.Fatalf("Unshaped VQUIC budget=%d want %d", b, l3.UnshapedVQUICBudget)
	}
	if b := l3.EffectiveL3Budget(l3.ShapedVQUICRecommended, true, vquicEnabledCfg); b != l3.ShapedVQUICBudget {
		t.Fatalf("Shaped VQUIC budget=%d want %d", b, l3.ShapedVQUICBudget)
	}
	if b := l3.EffectiveL3Budget(l3.UnshapedRecommended, false, vtlsOnlyCfg); b != l3.DefaultTUNMTU {
		t.Fatalf("VTLS-only budget=%d want %d", b, l3.DefaultTUNMTU)
	}

	promotedIPv6Seg := 40 + 20 + int(l3.UnshapedMSSIPv6)
	if promotedIPv6Seg > l3.UnreliableVQUICL3Ceiling || promotedIPv6Seg+l3.EnvelopeOverhead+l3.IVNPProtocol241Overhead > l3.VQUICMaxDatagram {
		t.Fatalf("promoted IPv6 segment %d B would trigger TCP-over-TCP trap", promotedIPv6Seg)
	}
}

func simWaitPathBudget(t *testing.T, eng *engine.Engine, peerID [16]byte, wantBudget int, wantUnreliable bool, wantRec int) engine.PeerStats {
	t.Helper()
	dl := time.Now().Add(5 * time.Second)
	for time.Now().Before(dl) {
		st, ok := eng.PeerStats(peerID)
		if ok && st.Path.EffectiveBudget == wantBudget &&
			st.Path.Route.UnreliableDatagrams == wantUnreliable &&
			st.Path.Route.RecommendedPayload == wantRec {
			return st
		}
		time.Sleep(25 * time.Millisecond)
	}
	st, _ := eng.PeerStats(peerID)
	t.Fatalf("PeerStats mismatch: got budget=%d unreliable=%v rec=%d, want budget=%d unreliable=%v rec=%d",
		st.Path.EffectiveBudget, st.Path.Route.UnreliableDatagrams, st.Path.Route.RecommendedPayload,
		wantBudget, wantUnreliable, wantRec)
	return st
}

func verifyTCPSYNClampedMSS(t *testing.T, ctx context.Context, src, dst *simPeerNode, syn []byte, wantMSS uint16) {
	t.Helper()
	if err := src.dev.InjectOutbound(ctx, syn); err != nil {
		t.Fatal(err)
	}
	got, err := dst.dev.ReceiveInbound(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if mss, ok := simExtractTCPMSS(t, got); !ok || mss != wantMSS {
		t.Fatalf("clamped MSS = (%d, %v), want (%d, true)", mss, ok, wantMSS)
	}
}

func verifyRelayedAndUnshapedPhases(
	t *testing.T,
	ctx context.Context,
	ca *simCA,
	policy *acl.CompiledPolicy,
	mountedCIDRs []netip.Prefix,
	ipA6 netip.Addr,
) (engine.PeerStats, engine.PeerStats) {
	t.Helper()
	const meshID = "sim-path-mesh"
	const netID uint32 = 143
	partSecret := []byte("sim-path-partition-secret")

	var idA, idBRel, idBDir [16]byte
	idA[15], idBRel[15], idBDir[15] = 0x11, 0x21, 0x22
	nodeA := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idA, ip4: netip.MustParseAddr("10.240.3.10"), ip6: ipA6, tags: []string{"tag:mesh"}, serial: 10})
	nodeBRel := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idBRel, ip4: netip.MustParseAddr("10.240.3.20"), ip6: ipA6.Next(), tags: []string{"tag:mesh"}, serial: 20})
	nodeBDir := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idBDir, ip4: netip.MustParseAddr("10.240.3.21"), ip6: ipA6.Next().Next(), tags: []string{"tag:mesh"}, serial: 21})
	defer nodeA.destID.ReleaseSensitive()
	defer nodeBRel.destID.ReleaseSensitive()
	defer nodeBDir.destID.ReleaseSensitive()

	base := simEngineOpts{
		meshID: meshID, netID: netID, partSecret: partSecret,
		mode: engine.ModeDirectZeroHop, isRelay: true,
		mountedCIDRs: mountedCIDRs, policy: policy, ca: ca,
	}
	optsA := base
	optsA.enableVQUIC, optsA.enableVTLS, optsA.disableRecordPadding = true, true, true
	simStartNodeEngine(t, ctx, nodeA, optsA, 1)
	defer nodeA.eng.Close()

	optsRel := base
	optsRel.enableVTLS = true
	simStartNodeEngine(t, ctx, nodeBRel, optsRel, 1)
	defer nodeBRel.eng.Close()

	optsDir := base
	optsDir.enableVQUIC, optsDir.disableRecordPadding = true, true
	simStartNodeEngine(t, ctx, nodeBDir, optsDir, 1)
	defer nodeBDir.eng.Close()

	simLinkPeers(t, ctx, nodeA, nodeBRel)
	simLinkPeers(t, ctx, nodeA, nodeBDir)
	for _, n := range []*simPeerNode{nodeA, nodeBRel, nodeBDir} {
		if err := n.eng.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// Phase A: Relayed/VTLS path -> promoted-safe E=1252, MSS 1212/1192.
	if err := nodeA.eng.InitiateHandshake(ctx, nodeBRel.id); err != nil {
		t.Fatalf("Phase A handshake: %v", err)
	}
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeBRel, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeBRel.ip4, 50001, 50001, []byte("phase-a"), true),
		timeout: 10 * time.Second, label: "Phase A warmup",
	})
	stPhaseA := simWaitPathBudget(t, nodeA.eng, nodeBRel.id, l3.UnshapedVQUICBudget, false, l3.UnshapedRecommended)
	verifyTCPSYNClampedMSS(t, ctx, nodeA, nodeBRel, buildTestTCPSYN(testTCPSYNSpec{ipv6: false, src: nodeA.ip4, dst: nodeBRel.ip4, sport: 51001, mss: 1460, includeMSS: true}), l3.UnshapedMSSIPv4)
	verifyTCPSYNClampedMSS(t, ctx, nodeA, nodeBRel, buildTestTCPSYN(testTCPSYNSpec{ipv6: true, src: nodeA.ip6, dst: nodeBRel.ip6, sport: 51002, mss: 0, includeMSS: false}), l3.UnshapedMSSIPv6)

	// Phase B: Direct Unshaped VQUIC (E=1252, 1252B IPv6 segment passes cleanly).
	if err := nodeA.eng.InitiateHandshake(ctx, nodeBDir.id); err != nil {
		t.Fatalf("Phase B handshake: %v", err)
	}
	promotedV6Pkt := buildTestIPv6UDP(nodeA.ip6, nodeBDir.ip6, 52001, 443, bytes.Repeat([]byte{0xAB}, l3.UnshapedVQUICBudget-40-8))
	if len(promotedV6Pkt) != l3.UnshapedVQUICBudget {
		t.Fatalf("promoted IPv6 packet len=%d want %d", len(promotedV6Pkt), l3.UnshapedVQUICBudget)
	}
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeBDir, pkt: promotedV6Pkt,
		timeout: 10 * time.Second, label: "Phase B promoted 1252B IPv6 over Unshaped VQUIC",
	})
	stPhaseB := simWaitPathBudget(t, nodeA.eng, nodeBDir.id, l3.UnshapedVQUICBudget, true, l3.UnshapedRecommended)
	verifyTCPSYNClampedMSS(t, ctx, nodeA, nodeBDir, buildTestTCPSYN(testTCPSYNSpec{ipv6: false, src: nodeA.ip4, dst: nodeBDir.ip4, sport: 52101, mss: 1460, includeMSS: true}), l3.UnshapedMSSIPv4)

	return stPhaseA, stPhaseB
}

func verifyShapedVQUICPathPhase(
	t *testing.T,
	ctx context.Context,
	ca *simCA,
	policy *acl.CompiledPolicy,
	mountedCIDRs []netip.Prefix,
	ipAShp6 netip.Addr,
) engine.PeerStats {
	t.Helper()
	const meshID = "sim-path-mesh"
	const netID uint32 = 144
	partSecret := []byte("sim-path-partition-secret")

	var idAShp, idCShp [16]byte
	idAShp[15], idCShp[15] = 0x31, 0x32
	nodeAShp := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idAShp, ip4: netip.MustParseAddr("10.240.3.30"), ip6: ipAShp6, tags: []string{"tag:mesh"}, serial: 30})
	nodeCShp := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idCShp, ip4: netip.MustParseAddr("10.240.3.31"), ip6: ipAShp6.Next(), tags: []string{"tag:mesh"}, serial: 31})
	defer nodeAShp.destID.ReleaseSensitive()
	defer nodeCShp.destID.ReleaseSensitive()

	shpOpts := simEngineOpts{
		meshID: meshID, netID: netID, partSecret: partSecret,
		mode: engine.ModeDirectZeroHop, isRelay: true,
		enableVQUIC: true, enableVTLS: false, disableRecordPadding: false,
		mountedCIDRs: mountedCIDRs, policy: policy, ca: ca,
	}
	simStartNodeEngine(t, ctx, nodeAShp, shpOpts, 1)
	defer nodeAShp.eng.Close()
	simStartNodeEngine(t, ctx, nodeCShp, shpOpts, 1)
	defer nodeCShp.eng.Close()

	simLinkPeers(t, ctx, nodeAShp, nodeCShp)
	for _, n := range []*simPeerNode{nodeAShp, nodeCShp} {
		if err := n.eng.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := nodeAShp.eng.InitiateHandshake(ctx, nodeCShp.id); err != nil {
		t.Fatalf("Phase C handshake: %v", err)
	}
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeAShp, dst: nodeCShp, pkt: simBuildIPv4UDPDF(nodeAShp.ip4, nodeCShp.ip4, 53001, 53001, []byte("phase-c"), true),
		timeout: 10 * time.Second, label: "Phase C warmup",
	})
	stPhaseC := simWaitPathBudget(t, nodeAShp.eng, nodeCShp.id, l3.ShapedVQUICBudget, true, l3.ShapedVQUICRecommended)
	verifyTCPSYNClampedMSS(t, ctx, nodeAShp, nodeCShp, buildTestTCPSYN(testTCPSYNSpec{ipv6: false, src: nodeAShp.ip4, dst: nodeCShp.ip4, sport: 53101, mss: 1460, includeMSS: true}), l3.ShapedMSSIPv4)
	verifyTCPSYNClampedMSS(t, ctx, nodeAShp, nodeCShp, buildTestTCPSYN(testTCPSYNSpec{ipv6: true, src: nodeAShp.ip6, dst: nodeCShp.ip6, sport: 53102, mss: 0, includeMSS: false}), l3.ShapedMSSIPv6)

	// Mid-flow shrink (1252 -> 1046): 1200 B DF IPv4 triggers local ICMPv4 Frag Needed MTU=1046.
	oversizedDF := simBuildIPv4UDPDF(nodeAShp.ip4, nodeCShp.ip4, 53200, 9000, bytes.Repeat([]byte{0x77}, 1172), true)
	if err := nodeAShp.dev.InjectOutbound(ctx, oversizedDF); err != nil {
		t.Fatal(err)
	}
	icmpCtx, icmpCancel := context.WithTimeout(ctx, 5*time.Second)
	gotICMP, err := nodeAShp.dev.ReceiveInbound(icmpCtx)
	icmpCancel()
	if err != nil {
		t.Fatalf("expected synthesized ICMPv4 Fragmentation Needed: %v", err)
	}
	icmpInfo, err := l3.Parse(gotICMP)
	if err != nil || icmpInfo.Proto != l3.ProtoICMP || icmpInfo.ICMPType != 3 || icmpInfo.ICMPCode != 4 {
		t.Fatalf("unexpected ICMP packet: info=%+v err=%v", icmpInfo, err)
	}
	if mtu := binary.BigEndian.Uint16(gotICMP[26:28]); mtu != l3.ShapedVQUICBudget {
		t.Fatalf("synthesized ICMPv4 Next-Hop MTU = %d, want %d", mtu, l3.ShapedVQUICBudget)
	}
	if nodeAShp.eng.Stats().ICMPFragSynth == 0 {
		t.Fatal("expected ICMPFragSynth > 0")
	}

	quicV6 := buildTestIPv6UDP(nodeAShp.ip6, nodeCShp.ip6, 53300, 443, bytes.Repeat([]byte{0xC3}, 1200))
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeAShp, dst: nodeCShp, pkt: quicV6,
		timeout: 10 * time.Second, label: "Phase C 1200B Nested QUIC IPv6 over Shaped VQUIC",
	})
	return stPhaseC
}

func TestSimPathShrinkAndRelayedToDirectPromotion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	verifyDeterministicPathBudgetMatrix(t)

	const meshID = "sim-path-mesh"
	ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448)
	policy := simAllowAllPolicy(t)
	ulaPrefix, err := ipam.DeriveULAPrefix(ca.rootPub, []byte(meshID))
	if err != nil {
		t.Fatal(err)
	}
	ipA6 := netip.AddrFrom16(ulaPrefix.Addr().As16()).Next()
	ipAShp6 := ipA6.Next().Next().Next()
	mountedCIDRs := []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16"), ulaPrefix}

	stPhaseA, stPhaseB := verifyRelayedAndUnshapedPhases(t, ctx, ca, policy, mountedCIDRs, ipA6)
	stPhaseC := verifyShapedVQUICPathPhase(t, ctx, ca, policy, mountedCIDRs, ipAShp6)

	t.Logf("Scenario 3 PASS: Relayed(unrel=%v,E=%d)->UnshapedVQUIC(unrel=%v,E=%d)->ShapedVQUIC(unrel=%v,E=%d), MSS 1212/1192->1006/986, ICMPv4 FragNeeded MTU=%d",
		stPhaseA.Path.Route.UnreliableDatagrams, stPhaseA.Path.EffectiveBudget,
		stPhaseB.Path.Route.UnreliableDatagrams, stPhaseB.Path.EffectiveBudget,
		stPhaseC.Path.Route.UnreliableDatagrams, stPhaseC.Path.EffectiveBudget,
		l3.ShapedVQUICBudget)
}

// --- Scenario 4: Transient Control-Plane Outage, Multi-Homing Failover & Out-of-Band CRL Gossip ---

type simCtrlSecretInput struct {
	meshID      string
	sessionID   [controlcrypto.SessionIDSize]byte
	kemSuiteID  uint16
	aeadSuiteID uint16
	clientNonce []byte
	ssC         []byte
	ssPQ        []byte
}

func simDeriveCtrlMasterSecret(in simCtrlSecretInput) []byte {
	writeLen := func(w io.Writer, b []byte) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
		_, _ = w.Write(lb[:])
		_, _ = w.Write(b)
	}
	h := sha512.New()
	h.Write([]byte("ivmesh-ctrl-chain-v1"))
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(in.meshID)))
	h.Write(b[:])
	h.Write([]byte(in.meshID))
	h.Write(in.sessionID[:])
	binary.BigEndian.PutUint16(b[:2], in.kemSuiteID)
	h.Write(b[:2])
	binary.BigEndian.PutUint16(b[:2], in.aeadSuiteID)
	h.Write(b[:2])
	h.Write(in.clientNonce)
	writeLen(h, in.ssC)
	writeLen(h, in.ssPQ)
	return h.Sum(nil)
}

func simCtrlClientSignBytes(meshID string, nonce, epkC, epkPQ []byte) []byte {
	writeLen := func(w io.Writer, b []byte) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
		_, _ = w.Write(lb[:])
		_, _ = w.Write(b)
	}
	h := sha512.New()
	h.Write([]byte("ivmesh-ctrl-client-sig-v1"))
	writeLen(h, []byte(meshID))
	writeLen(h, nonce)
	writeLen(h, epkC)
	writeLen(h, epkPQ)
	return h.Sum(nil)
}

func simCtrlReplicaSignBytes(meshID string, sid [controlcrypto.SessionIDSize]byte, nonce, ctC, ctPQ []byte) []byte {
	writeLen := func(w io.Writer, b []byte) {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
		_, _ = w.Write(lb[:])
		_, _ = w.Write(b)
	}
	h := sha512.New()
	h.Write([]byte("ivmesh-ctrl-replica-sig-v1"))
	writeLen(h, []byte(meshID))
	h.Write(sid[:])
	writeLen(h, nonce)
	writeLen(h, ctC)
	writeLen(h, ctPQ)
	return h.Sum(nil)
}

type simControlTrust struct {
	tb       *v1alpha1.SignedReplicaTrustBundle
	repIDs   [][]byte
	repPubs  [][]byte
	repPrivs [][]byte
}

func newSimControlTrust(t *testing.T, meshID string) *simControlTrust {
	t.Helper()
	s := sign.Default()
	_, rootPriv, err := s.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	voting := make([]*v1alpha1.SignedReplicaCert, 2)
	repIDs := make([][]byte, 2)
	repPubs := make([][]byte, 2)
	repPrivs := make([][]byte, 2)
	for i := range 2 {
		pub, priv, err := s.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rid := []byte(fmt.Sprintf("ctrl-rep-%d", i+1))
		cb, err := (&v1alpha1.ReplicaCertBody{
			MeshId:        meshID,
			ReplicaId:     rid,
			SignSuiteId:   uint32(s.ID()),
			PublicKey:     pub,
			CanSignCa:     true,
			NotBeforeUnix: now - 60,
			NotAfterUnix:  now + 86400,
			Serial:        uint64(i + 1),
		}).MarshalVT()
		if err != nil {
			t.Fatal(err)
		}
		rcDigest := sha512.Sum512(cb)
		rcSig, err := s.Sign(rand.Reader, rootPriv, rcDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		voting[i] = &v1alpha1.SignedReplicaCert{BodyBytes: cb, RootSignature: rcSig}
		repIDs[i] = rid
		repPubs[i] = pub
		repPrivs[i] = priv
	}
	tbBody, err := (&v1alpha1.ReplicaTrustBundleBody{
		MeshId:                   meshID,
		RootEpoch:                1,
		RequiredQuorum:           2,
		RootSignSuiteId:          uint32(s.ID()),
		ActiveVotingReplicaCerts: voting,
	}).MarshalVT()
	if err != nil {
		t.Fatal(err)
	}
	tbDigest := sha512.Sum512(tbBody)
	tbSig, err := s.Sign(rand.Reader, rootPriv, tbDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	return &simControlTrust{
		tb:       &v1alpha1.SignedReplicaTrustBundle{BodyBytes: tbBody, RootSignature: tbSig},
		repIDs:   repIDs,
		repPubs:  repPubs,
		repPrivs: repPrivs,
	}
}

func (ct *simControlTrust) signProtoNodeCert(t *testing.T, meshID string, nodeID, nodePub []byte, serial uint64) *v1alpha1.SignedNodeCert {
	t.Helper()
	s := sign.Default()
	now := time.Now().Unix()
	body, err := (&v1alpha1.NodeCertBody{
		MeshId:              meshID,
		NodeId:              nodeID,
		IdentitySignSuiteId: uint32(s.ID()),
		IdentityPubKey:      nodePub,
		MeshIpv4:            "10.240.4.10",
		NotBeforeUnix:       now - 60,
		NotAfterUnix:        now + 86400,
		Serial:              serial,
	}).MarshalVT()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha512.Sum512(body)
	sigs := make([]*v1alpha1.QuorumSignature, len(ct.repPrivs))
	for i := range ct.repPrivs {
		sig, err := s.Sign(rand.Reader, ct.repPrivs[i], digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sigs[i] = &v1alpha1.QuorumSignature{
			SignerReplicaId: ct.repIDs[i],
			SignSuiteId:     uint32(s.ID()),
			Signature:       sig,
		}
	}
	return &v1alpha1.SignedNodeCert{
		BodyBytes:        body,
		QuorumSignatures: sigs,
	}
}

type simCtrlHandshakeInput struct {
	baseURL        string
	meshID         string
	signedNodeCert *v1alpha1.SignedNodeCert
	nodePriv       []byte
	repPub         []byte
}

func simControlHandshakeNode(t *testing.T, ctx context.Context, in simCtrlHandshakeInput) *controlcrypto.Session {
	t.Helper()
	k := kem.Default()
	s := sign.Default()
	eKP, err := k.GenerateKeySplit(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeySplit: %v", err)
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	cSig, err := s.Sign(rand.Reader, in.nodePriv, simCtrlClientSignBytes(in.meshID, nonce, eKP.PubClassical, eKP.PubPQ))
	if err != nil {
		t.Fatal(err)
	}

	codecOpt := connect.WithCodec(v1alpha1.VTProtoCodec{})
	hsClient := connect.NewClient[v1alpha1.ControlHandshakeRequest, v1alpha1.ControlHandshakeResponse](
		http.DefaultClient,
		in.baseURL+v1alpha1.ProcedureControlAuthHandshake,
		codecOpt,
	)
	resp, err := hsClient.CallUnary(ctx, connect.NewRequest(&v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_NODE,
		MeshId:            in.meshID,
		KemSuiteId:        uint32(k.ID()),
		OfferedAeads:      []uint32{uint32(v1alpha1.AEADSuiteAES256GCM)},
		EphemPubClassical: eKP.PubClassical,
		EphemPubPq:        eKP.PubPQ,
		ClientNonce:       nonce,
		NodeCert:          in.signedNodeCert.CloneVT(),
		ClientSignature:   cSig,
	}))
	if err != nil {
		t.Fatalf("ControlAuthService.Handshake(%s): %v", in.baseURL, err)
	}

	ssC, ssPQ, err := k.DecapsulateSplit(eKP.PrivClassical, eKP.PrivPQ, resp.Msg.CiphertextClassical, resp.Msg.CiphertextPq)
	if err != nil {
		t.Fatal(err)
	}
	var sid [controlcrypto.SessionIDSize]byte
	copy(sid[:], resp.Msg.SessionId)
	ms := simDeriveCtrlMasterSecret(simCtrlSecretInput{
		meshID:      in.meshID,
		sessionID:   sid,
		kemSuiteID:  k.ID(),
		aeadSuiteID: uint16(resp.Msg.SelectedAead),
		clientNonce: nonce,
		ssC:         ssC,
		ssPQ:        ssPQ,
	})

	mac := hmac.New(sha512.New, ms)
	mac.Write([]byte("ivmesh-ctrl-confirm-v1"))
	mac.Write(sid[:])
	mac.Write(nonce)
	if !bytes.Equal(mac.Sum(nil)[:32], resp.Msg.Confirm) {
		t.Fatal("control handshake confirm MAC mismatch")
	}
	if !s.Verify(in.repPub, simCtrlReplicaSignBytes(in.meshID, sid, nonce, resp.Msg.CiphertextClassical, resp.Msg.CiphertextPq), resp.Msg.ReplicaSignature) {
		t.Fatal("control replica signature verify failed")
	}

	sess, err := controlcrypto.NewSession(sid, uint16(resp.Msg.SelectedAead), ms, controlcrypto.AuthModeNode, false)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func simSeedControlSM(t *testing.T, meshID string, trust *simControlTrust, nodeID []byte, nodePub []byte) (*statemachine.StateMachine, ctrlserver.SubmitFunc) {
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
	createBatch, _ := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{
			{
				ClientRequestId: bytes.Repeat([]byte{0x01}, 16),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_CreateMesh{
					CreateMesh: &v1alpha1.CreateMeshCmd{
						Profile:     &v1alpha1.MeshProfileSpec{Ipv4Cidr: "10.240.0.0/16"},
						TrustBundle: trust.tb.CloneVT(),
					},
				},
			},
			{
				ClientRequestId: bytes.Repeat([]byte{0x02}, 16),
				MeshId:          meshID,
				Body: &v1alpha1.ControlCommand_EnrollNode{
					EnrollNode: &v1alpha1.EnrollNodeCmd{
						NodeId:              nodeID,
						Hostname:            "sim-node-a",
						IdentitySignSuiteId: uint32(sign.Default().ID()),
						IdentityPubKey:      nodePub,
						LeaseTtlSeconds:     3600,
					},
				},
			},
		},
	}).MarshalVT()
	if _, err := submitFn(context.Background(), statemachine.OpControlBatch, createBatch); err != nil {
		t.Fatalf("seed control SM: %v", err)
	}
	return sm, submitFn
}

const simCtrlMeshID = "sim-ctrl-mesh"

func simOpenSyncStreamFirstDelta(
	ctx context.Context,
	baseURL string,
	sess *controlcrypto.Session,
	nodeID []byte,
) (*v1alpha1.MeshDelta, error) {
	codecOpt := connect.WithCodec(v1alpha1.VTProtoCodec{})
	streamClient := connect.NewClient[v1alpha1.EncryptedEnvelope, v1alpha1.EncryptedEnvelope](
		http.DefaultClient,
		baseURL+v1alpha1.ProcedureControlSyncStream,
		codecOpt,
	)
	subReqBytes, err := (&v1alpha1.SyncStreamRequest{MeshId: simCtrlMeshID, NodeId: nodeID}).MarshalVT()
	if err != nil {
		return nil, err
	}
	efSub, err := sess.SealC2S(v1alpha1.ProcedureControlSyncStream, subReqBytes)
	if err != nil {
		return nil, err
	}
	sc, err := sess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, efSub.Seq)
	if err != nil {
		return nil, err
	}
	defer sc.Close()

	stream, err := streamClient.CallServerStream(ctx, connect.NewRequest(&v1alpha1.EncryptedEnvelope{
		SessionId:  efSub.SessionID[:],
		Seq:        efSub.Seq,
		Ciphertext: efSub.Ciphertext,
	}))
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	if !stream.Receive() {
		if err := stream.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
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

type simCtrlPair struct {
	trust             *simControlTrust
	signedProtoCertA  *v1alpha1.SignedNodeCert
	ctrl1             *ctrlserver.ControlServer
	ctrl2             *ctrlserver.ControlServer
	ts1               *httptest.Server
	ts2               *httptest.Server
	freshStandby      *statemachine.StandbyFreshness
	standbyCommitGap  atomic.Uint64
	standbyFaultLevel atomic.Uint64
}

func newSimCtrlPair(t *testing.T, nodeA *simPeerNode) *simCtrlPair {
	t.Helper()
	p := &simCtrlPair{}
	p.trust = newSimControlTrust(t, simCtrlMeshID)
	p.signedProtoCertA = p.trust.signProtoNodeCert(t, simCtrlMeshID, nodeA.id[:], nodeA.pub, 10)
	s := sign.Default()

	sm1, submit1 := simSeedControlSM(t, simCtrlMeshID, p.trust, nodeA.id[:], nodeA.pub)
	t.Cleanup(func() { sm1.Close() })
	sm2, submit2 := simSeedControlSM(t, simCtrlMeshID, p.trust, nodeA.id[:], nodeA.pub)
	t.Cleanup(func() { sm2.Close() })

	freshPrimary := statemachine.NewStandbyFreshness(5*time.Second, 64)
	freshPrimary.ObservePrimaryFrame()
	var err error
	p.ctrl1, err = ctrlserver.NewControlServer(ctrlserver.Config{
		StateMachine: sm1,
		Submit:       submit1,
		Freshness:    freshPrimary,
		ReplicaSnapshot: func() replication.ReplicaSnapshot {
			return replication.ReplicaSnapshot{Status: replication.StatusNormal}
		},
		ReplicaMetrics: func() replication.ReplicaMetricSnapshot {
			return replication.ReplicaMetricSnapshot{FaultDetectorLevel: 0}
		},
		IsPrimary:          func() bool { return true },
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: p.trust.repPrivs[0],
		SessionTTL:         2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.ctrl1.CloseSessions() })

	p.freshStandby = statemachine.NewStandbyFreshness(150*time.Millisecond, 16)
	p.freshStandby.ObservePrimaryFrame()
	p.ctrl2, err = ctrlserver.NewControlServer(ctrlserver.Config{
		StateMachine: sm2,
		Submit:       submit2,
		Freshness:    p.freshStandby,
		ReplicaSnapshot: func() replication.ReplicaSnapshot {
			return replication.ReplicaSnapshot{
				Status:    replication.StatusNormal,
				CommitMin: 10,
				CommitMax: protocol.Op(10 + p.standbyCommitGap.Load()),
			}
		},
		ReplicaMetrics: func() replication.ReplicaMetricSnapshot {
			return replication.ReplicaMetricSnapshot{FaultDetectorLevel: p.standbyFaultLevel.Load()}
		},
		IsPrimary:          func() bool { return false },
		ReplicaSignSuiteID: s.ID(),
		ReplicaSignPrivKey: p.trust.repPrivs[1],
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.ctrl2.CloseSessions() })

	p.ts1 = httptest.NewServer(p.ctrl1.Handler())
	p.ts2 = httptest.NewServer(p.ctrl2.Handler())
	t.Cleanup(func() {
		p.ts1.Close()
		p.ts2.Close()
	})
	return p
}

func verifyControlFailoverAndFreshness(t *testing.T, ctx context.Context, cp *simCtrlPair, nodeA, nodeB, nodeC *simPeerNode) {
	t.Helper()
	// 1. Connect to Primary ctrl1 and receive encrypted MeshDelta.
	hsStart := time.Now()
	sess1 := simControlHandshakeNode(t, ctx, simCtrlHandshakeInput{
		baseURL: cp.ts1.URL, meshID: simCtrlMeshID, signedNodeCert: cp.signedProtoCertA,
		nodePriv: nodeA.priv, repPub: cp.trust.repPubs[0],
	})
	sctx1, scancel1 := context.WithTimeout(ctx, 3*time.Second)
	delta1, err := simOpenSyncStreamFirstDelta(sctx1, cp.ts1.URL, sess1, nodeA.id[:])
	scancel1()
	if err != nil || !delta1.FullResync || len(delta1.NodesAdded) != 1 {
		t.Fatalf("primary SyncStream failed: err=%v delta=%+v", err, delta1)
	}

	if rem := time.Until(hsStart.Add(2200 * time.Millisecond)); rem > 0 {
		time.Sleep(rem)
	}
	sctxExp, scancelExp := context.WithTimeout(ctx, 2*time.Second)
	_, expErr := simOpenSyncStreamFirstDelta(sctxExp, cp.ts1.URL, sess1, nodeA.id[:])
	scancelExp()
	if expErr == nil || connect.CodeOf(expErr) != connect.CodeUnauthenticated || !bytes.Contains([]byte(expErr.Error()), []byte(controlcrypto.ErrControlSessionExpired.Error())) {
		t.Fatalf("expected ErrControlSessionExpired on expired session, got: %v", expErr)
	}

	// 2. Kill Primary control endpoint completely and verify data-plane continuity.
	cp.ts1.Close()
	cp.ctrl1.CloseSessions()
	simSendAndVerifyPacket(t, ctx, simPacketCheck{src: nodeA, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, 40001, 50001, []byte("during-primary-outage-ab"), true), timeout: 5 * time.Second, label: "A->B during control outage"})
	simSendAndVerifyPacket(t, ctx, simPacketCheck{src: nodeB, dst: nodeC, pkt: simBuildIPv4UDPDF(nodeB.ip4, nodeC.ip4, 40002, 50002, []byte("during-primary-outage-bc"), true), timeout: 5 * time.Second, label: "B->C during control outage"})

	// 3. Multi-homing failover to Secondary (ctrl2).
	cp.freshStandby.ObservePrimaryFrame()
	sctxOld, scancelOld := context.WithTimeout(ctx, 2*time.Second)
	_, oldSessErr := simOpenSyncStreamFirstDelta(sctxOld, cp.ts2.URL, sess1, nodeA.id[:])
	scancelOld()
	if oldSessErr == nil || connect.CodeOf(oldSessErr) != connect.CodeUnauthenticated {
		t.Fatalf("expected secondary to reject primary session ID with Unauthenticated, got: %v", oldSessErr)
	}
	sess1.Close()

	sess2 := simControlHandshakeNode(t, ctx, simCtrlHandshakeInput{
		baseURL: cp.ts2.URL, meshID: simCtrlMeshID, signedNodeCert: cp.signedProtoCertA,
		nodePriv: nodeA.priv, repPub: cp.trust.repPubs[1],
	})
	defer sess2.Close()
	cp.freshStandby.ObservePrimaryFrame()
	sctx2, scancel2 := context.WithTimeout(ctx, 3*time.Second)
	delta2, err := simOpenSyncStreamFirstDelta(sctx2, cp.ts2.URL, sess2, nodeA.id[:])
	scancel2()
	if err != nil || !delta2.FullResync || len(delta2.NodesAdded) != 1 {
		t.Fatalf("secondary failover SyncStream failed: err=%v delta=%+v", err, delta2)
	}

	verifyStandbyFreshnessSignals(t, ctx, cp, sess2, nodeA.id[:])
}

func verifyStandbyFreshnessSignals(t *testing.T, ctx context.Context, cp *simCtrlPair, sess2 *controlcrypto.Session, nodeID []byte) {
	t.Helper()
	// (a) CommitGap > maxCommitGap (16)
	cp.standbyCommitGap.Store(32)
	cp.freshStandby.ObservePrimaryFrame()
	sctx1, scancel1 := context.WithTimeout(ctx, 2*time.Second)
	_, errGap := simOpenSyncStreamFirstDelta(sctx1, cp.ts2.URL, sess2, nodeID)
	scancel1()
	if errGap == nil || connect.CodeOf(errGap) != connect.CodeUnavailable {
		t.Fatalf("expected CodeUnavailable (ErrStaleStandby) on commit gap > 16, got: %v", errGap)
	}
	cp.standbyCommitGap.Store(0)

	// (b) FaultDetectorLevel != 0
	cp.standbyFaultLevel.Store(2)
	cp.freshStandby.ObservePrimaryFrame()
	sctx2, scancel2 := context.WithTimeout(ctx, 2*time.Second)
	_, errFault := simOpenSyncStreamFirstDelta(sctx2, cp.ts2.URL, sess2, nodeID)
	scancel2()
	if errFault == nil || connect.CodeOf(errFault) != connect.CodeUnavailable {
		t.Fatalf("expected CodeUnavailable (ErrStaleStandby) on FaultDetectorLevel > 0, got: %v", errFault)
	}
	cp.standbyFaultLevel.Store(0)

	// (c) Monotonic lag > 150ms without primary heartbeat
	time.Sleep(200 * time.Millisecond)
	sctx3, scancel3 := context.WithTimeout(ctx, 2*time.Second)
	_, errLag := simOpenSyncStreamFirstDelta(sctx3, cp.ts2.URL, sess2, nodeID)
	scancel3()
	if errLag == nil || connect.CodeOf(errLag) != connect.CodeUnavailable {
		t.Fatalf("expected CodeUnavailable (ErrStaleStandby) on partitioned stale lag, got: %v", errLag)
	}
}

func verifyOfflineP2PCRLGossip(t *testing.T, ctx context.Context, ca *simCA, nodeA, nodeB, nodeC *simPeerNode) {
	t.Helper()
	revCRL := ca.signCRL(t, 2, []uint64{nodeC.cert.Serial}, [][16]byte{nodeC.id})
	if err := nodeA.eng.ApplyCRL(revCRL); err != nil {
		t.Fatalf("nodeA.ApplyCRL: %v", err)
	}
	if _, ok := nodeA.eng.PeerStats(nodeC.id); ok {
		t.Fatal("revoked peer C still present on nodeA")
	}
	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeC, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeC.ip4, nodeB.ip4, 41111, 51111, []byte("before-crl-gossip"), true),
		timeout: 5 * time.Second, label: "C->B before CRL gossip",
	})

	crlConn, err := nodeB.eng.Destination().DialContext(ctx, engine.IVNPNetworkHandle, fmt.Sprintf("%s:%d", nodeA.ep.IVNPDestB32, engine.IVNPControlPort))
	if err != nil {
		t.Fatalf("DialContext B->A for CRLSync: %v", err)
	}
	defer crlConn.Close()
	if err := handshake.WriteCRLSyncReq(crlConn, handshake.CRLSyncReq{MeshID: simCtrlMeshID, HaveEpoch: 0}); err != nil {
		t.Fatalf("WriteCRLSyncReq: %v", err)
	}
	crlResp, err := handshake.ReadCRLSyncResp(crlConn)
	if err != nil || crlResp.CRL == nil || crlResp.CRL.CRLEpoch != 2 {
		t.Fatalf("ReadCRLSyncResp: err=%v crl=%+v", err, crlResp.CRL)
	}
	if err := nodeB.eng.ApplyCRL(crlResp.CRL); err != nil {
		t.Fatalf("nodeB.ApplyCRL(gossiped): %v", err)
	}

	if _, ok := nodeB.eng.PeerStats(nodeC.id); ok {
		t.Fatal("revoked peer C still present on nodeB after P2P CRL gossip")
	}
	if err := nodeC.dev.InjectOutbound(ctx, simBuildIPv4UDPDF(nodeC.ip4, nodeB.ip4, 41112, 51112, []byte("after-crl-gossip-drop"), true)); err != nil {
		t.Fatal(err)
	}
	dropCtx, dropCancel := context.WithTimeout(ctx, 400*time.Millisecond)
	if leaked, err := nodeB.dev.ReceiveInbound(dropCtx); err == nil {
		dropCancel()
		t.Fatalf("revoked peer C packet leaked to nodeB after P2P CRL gossip (%d B)", len(leaked))
	}
	dropCancel()

	simSendAndVerifyPacket(t, ctx, simPacketCheck{
		src: nodeA, dst: nodeB, pkt: simBuildIPv4UDPDF(nodeA.ip4, nodeB.ip4, 49901, 59901, []byte("ab-alive-no-control"), true),
		timeout: 5 * time.Second, label: "A->B during total control outage",
	})
}

func TestSimControlOutageMultiHomingAndCRLGossip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	const netID uint32 = 144
	ca := newSimCA(t, simCtrlMeshID, sign.SuiteMLDSA87Ed448)
	policy := simAllowAllPolicy(t)
	partSecret := []byte("sim-ctrl-partition-secret")
	mountedCIDRs := []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")}

	var idA, idB, idC [16]byte
	idA[15], idB[15], idC[15] = 0x0A, 0x0B, 0x0C
	nodeA := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idA, ip4: netip.MustParseAddr("10.240.4.10"), tags: []string{"tag:mesh"}, serial: 10})
	nodeB := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idB, ip4: netip.MustParseAddr("10.240.4.20"), tags: []string{"tag:mesh"}, serial: 20})
	nodeC := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idC, ip4: netip.MustParseAddr("10.240.4.30"), tags: []string{"tag:mesh"}, serial: 30})
	defer nodeA.destID.ReleaseSensitive()
	defer nodeB.destID.ReleaseSensitive()
	defer nodeC.destID.ReleaseSensitive()

	dpOpts := simEngineOpts{
		meshID: simCtrlMeshID, netID: netID, partSecret: partSecret,
		mode: engine.ModeDirectZeroHop, isRelay: true,
		enableVQUIC: true, enableVTLS: true,
		mountedCIDRs: mountedCIDRs, policy: policy, ca: ca,
	}
	simStartNodeEngine(t, ctx, nodeA, dpOpts, 1)
	defer nodeA.eng.Close()
	simStartNodeEngine(t, ctx, nodeB, dpOpts, 1)
	defer nodeB.eng.Close()
	simStartNodeEngine(t, ctx, nodeC, dpOpts, 1)
	defer nodeC.eng.Close()

	simLinkPeers(t, ctx, nodeA, nodeB)
	simLinkPeers(t, ctx, nodeA, nodeC)
	simLinkPeers(t, ctx, nodeB, nodeC)
	for _, n := range []*simPeerNode{nodeA, nodeB, nodeC} {
		if err := n.eng.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range [][2]*simPeerNode{{nodeA, nodeB}, {nodeA, nodeC}, {nodeB, nodeC}} {
		if err := p[0].eng.InitiateHandshake(ctx, p[1].id); err != nil {
			t.Fatal(err)
		}
		simWaitPeerSession(t, p[1].eng, p[0].id, 3*time.Second)
	}

	cp := newSimCtrlPair(t, nodeA)
	verifyControlFailoverAndFreshness(t, ctx, cp, nodeA, nodeB, nodeC)

	// Kill Secondary too (total control outage) and verify peer-to-peer CRLSyncReq/CRLSyncResp gossip.
	cp.ts2.Close()
	cp.ctrl2.CloseSessions()
	verifyOfflineP2PCRLGossip(t, ctx, ca, nodeA, nodeB, nodeC)
	t.Logf("Scenario 4 PASS: primary outage data continuity, ErrControlSessionExpired->failover, StandbyFreshness tripped on gap/fault/lag, P2P CRLSyncReq/Resp evicted C offline")
}

// --- Scenario 5: Simultaneous-Dial Glare, Mid-Rekey Dropped Commit & 128-Packet Burst Reordering ---

type dropCommitProxy struct {
	initSide net.Conn
	respSide net.Conn
	dropped  atomic.Bool
}

func newDropCommitProxy() (*dropCommitProxy, net.Conn, net.Conn) {
	iClient, iProxy := net.Pipe()
	rProxy, rClient := net.Pipe()
	p := &dropCommitProxy{initSide: iProxy, respSide: rProxy}

	// Responder -> Initiator: forward everything verbatim (RekeyResp).
	go func() {
		defer iProxy.Close()
		defer rProxy.Close()
		_, _ = io.Copy(iProxy, rProxy)
	}()

	// Initiator -> Responder: forward frames except MsgRekeyCommit (dropped!).
	go func() {
		defer rProxy.Close()
		for {
			msgType, payload, err := handshake.ReadFrame(iProxy)
			if err != nil {
				return
			}
			if msgType == handshake.MsgRekeyCommit {
				p.dropped.Store(true)
				return
			}
			if err := handshake.WriteFrame(rProxy, msgType, payload); err != nil {
				return
			}
		}
	}()

	return p, iClient, rClient
}

func verifyPrePromotionOldSessionOverlap(t *testing.T, sessA, sessB *handshake.SessionState, inFlightOld []byte) {
	t.Helper()
	if envelope.RekeyOverlapTime != 15*time.Second {
		t.Fatalf("RekeyOverlapTime=%v want 15s", envelope.RekeyOverlapTime)
	}
	if idx, ok := envelope.PeekReceiverIndex(inFlightOld); !ok || idx != 200 {
		t.Fatalf("expected old SessionID=200, got %d", idx)
	}
	if _, oldPT, _, err := sessB.Cipher.OpenFrame(nil, inFlightOld); err != nil || !bytes.Equal(oldPT, []byte("in-flight-old-session-pkt")) {
		t.Fatalf("in-flight old-SessionID packet rejected during overlap window: err=%v", err)
	}
	prePromoteReply, _, err := sessB.Cipher.SealFrame(nil, envelope.FrameData, []byte("responder-pre-promote-old-tx"))
	if err != nil {
		t.Fatal(err)
	}
	if idx, _ := envelope.PeekReceiverIndex(prePromoteReply); idx != 100 {
		t.Fatalf("expected pre-promotion reply on old SessionID=100, got %d", idx)
	}
	if _, pt, _, err := sessA.Cipher.OpenFrame(nil, prePromoteReply); err != nil || !bytes.Equal(pt, []byte("responder-pre-promote-old-tx")) {
		t.Fatalf("Initiator failed to accept old-SessionID packet during 15s overlap: err=%v", err)
	}
}

func verifyDroppedRekeyOverlapAndPromotion(
	t *testing.T,
	sessA, sessB, nextA, prov *handshake.SessionState,
	inFlightOld []byte,
) {
	t.Helper()
	verifyPrePromotionOldSessionOverlap(t, sessA, sessB, inFlightOld)

	// 2. First authenticated packet from Initiator under NewSessionID_R (201) promotes Responder TxKey.
	firstNew, _, err := nextA.Cipher.SealFrame(nil, envelope.FrameData, []byte("first-new-session-packet"))
	if err != nil {
		t.Fatal(err)
	}
	if idx, ok := envelope.PeekReceiverIndex(firstNew); !ok || idx != 201 {
		t.Fatalf("expected NewSessionID_R=201 on first new packet, got %d", idx)
	}
	if _, newPT, _, err := prov.Cipher.OpenFrame(nil, firstNew); err != nil || !bytes.Equal(newPT, []byte("first-new-session-packet")) {
		t.Fatalf("Responder failed to open first packet under NewSessionID_R: err=%v", err)
	}
	prov.ConfirmProvisional()

	replyNew, _, err := prov.Cipher.SealFrame(nil, envelope.FrameData, []byte("responder-promoted-tx-reply"))
	if err != nil {
		t.Fatal(err)
	}
	if idx, _ := envelope.PeekReceiverIndex(replyNew); idx != 101 {
		t.Fatalf("expected promoted TxKey reply on NewSessionID_I=101, got %d", idx)
	}
	if _, repPT, _, err := nextA.Cipher.OpenFrame(nil, replyNew); err != nil || !bytes.Equal(repPT, []byte("responder-promoted-tx-reply")) {
		t.Fatalf("Initiator failed to open Responder promoted-TxKey reply: err=%v", err)
	}

	// 3. Delayed in-flight packet under old SessionID (200) still opens during 15s overlap.
	inFlightOld2, _, err := sessA.Cipher.SealFrame(nil, envelope.FrameData, []byte("second-in-flight-old-pkt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, oldPT2, _, err := sessB.Cipher.OpenFrame(nil, inFlightOld2); err != nil || !bytes.Equal(oldPT2, []byte("second-in-flight-old-pkt")) {
		t.Fatalf("delayed old-SessionID packet rejected during 15s overlap: err=%v", err)
	}
}

func runDroppedRekeyCommitSubtest(t *testing.T) {
	t.Helper()
	const meshID = "sim-rekey-drop-mesh"
	ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448)
	var idA, idB [16]byte
	idA[15], idB[15] = 0xAA, 0xBB

	nodeA := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idA, ip4: netip.MustParseAddr("10.240.6.10"), tags: []string{"tag:mesh"}, serial: 10})
	nodeB := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idB, ip4: netip.MustParseAddr("10.240.6.20"), tags: []string{"tag:mesh"}, serial: 20})
	defer nodeA.destID.ReleaseSensitive()
	defer nodeB.destID.ReleaseSensitive()

	cfgA := handshake.Config{
		MeshID: meshID, KEMSuiteID: kem.SuiteP521MLKEM1024,
		OfferedAEADs: []uint16{aead.SuiteAES256GCM}, PreferredAEADs: []uint16{aead.SuiteAES256GCM},
		LocalCert: nodeA.cert, LocalPrivKey: nodeA.priv, TrustBundle: ca.trustBundle,
	}
	var provMu sync.Mutex
	var provisionalB *handshake.SessionState
	cfgB := handshake.Config{
		MeshID: meshID, KEMSuiteID: kem.SuiteP521MLKEM1024,
		OfferedAEADs: []uint16{aead.SuiteAES256GCM}, PreferredAEADs: []uint16{aead.SuiteAES256GCM},
		LocalCert: nodeB.cert, LocalPrivKey: nodeB.priv, TrustBundle: ca.trustBundle,
		OnProvisionalRekey: func(prov *handshake.SessionState) {
			provMu.Lock()
			provisionalB = prov
			provMu.Unlock()
		},
	}

	c1, c2 := net.Pipe()
	var sessA, sessB *handshake.SessionState
	var errA, errB error
	done := make(chan struct{})
	go func() {
		defer close(done)
		sessB, errB = handshake.Respond(c2, cfgB, 200)
	}()
	sessA, errA = handshake.Initiate(c1, cfgA, 100)
	<-done
	_ = c1.Close()
	_ = c2.Close()
	if errA != nil || errB != nil {
		t.Fatalf("initial handshake failed: A=%v B=%v", errA, errB)
	}
	defer sessA.Clear()
	defer sessB.Clear()

	inFlightOld, _, err := sessA.Cipher.SealFrame(nil, envelope.FrameData, []byte("in-flight-old-session-pkt"))
	if err != nil {
		t.Fatal(err)
	}

	proxy, initConn, respConn := newDropCommitProxy()
	var nextA, nextB *handshake.SessionState
	var rkErrA, rkErrB error
	rkDone := make(chan struct{})
	go func() {
		defer close(rkDone)
		nextB, rkErrB = handshake.RespondRekey(respConn, cfgB, sessB, 201, nil)
	}()
	nextA, rkErrA = handshake.InitiateRekey(initConn, cfgA, sessA, 101, nil)
	<-rkDone
	_ = initConn.Close()
	_ = respConn.Close()

	if !proxy.dropped.Load() {
		t.Fatal("test bug: dropCommitProxy did not intercept MsgRekeyCommit")
	}
	if rkErrA != nil || nextA == nil {
		t.Fatalf("Initiator rekey should succeed after sending RekeyCommit: err=%v", rkErrA)
	}
	defer nextA.Clear()
	if !errors.Is(rkErrB, handshake.ErrRekeyCommitDropped) || nextB != nil {
		t.Fatalf("expected ErrRekeyCommitDropped with nil committed state, got state=%v err=%v", nextB, rkErrB)
	}
	provMu.Lock()
	prov := provisionalB
	provMu.Unlock()
	if prov == nil || prov.Cipher == nil || prov.Cipher.LocalRxIndex() != 201 {
		t.Fatalf("expected provisional session on NewSessionID_R=201, got %+v", prov)
	}
	defer prov.Clear()

	verifyDroppedRekeyOverlapAndPromotion(t, sessA, sessB, nextA, prov, inFlightOld)
	t.Logf("DroppedRekeyCommit subtest PASS: OnProvisionalRekey promoted TxKey on first NewSessionID_R packet while preserving 15s old-SessionID overlap")
}

func newSimBurstCipherPair(t *testing.T) (*envelope.SessionCipher, *envelope.SessionCipher) {
	t.Helper()
	var txKey, rxKey [32]byte
	var txIV, rxIV [12]byte
	_, _ = rand.Read(txKey[:])
	_, _ = rand.Read(rxKey[:])
	_, _ = rand.Read(txIV[:])
	_, _ = rand.Read(rxIV[:])

	sender, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID: aead.SuiteAES256GCM, LocalRxIndex: 1001, RemoteRxIndex: 2002,
		TxKey: txKey[:], TxIV: txIV[:], RxKey: rxKey[:], RxIV: rxIV[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := envelope.NewSessionCipher(envelope.SessionKeys{
		SuiteID: aead.SuiteAES256GCM, LocalRxIndex: 2002, RemoteRxIndex: 1001,
		TxKey: rxKey[:], TxIV: rxIV[:], RxKey: txKey[:], RxIV: txIV[:],
	})
	if err != nil {
		sender.Close()
		t.Fatal(err)
	}
	return sender, receiver
}

func verifyReplayWindowBoundary(t *testing.T, sender, receiver *envelope.SessionCipher, startCtr int) {
	t.Helper()
	const (
		tooOldCtr = 200
		edgeCtr   = tooOldCtr + 1
	)
	jumpCtr := tooOldCtr + envelope.ReplayWindowSize
	var pktTooOld, pktAtEdge, pktJump []byte
	for c := startCtr; c <= jumpCtr; c++ {
		wire, ctr, err := sender.SealFrame(nil, envelope.FrameData, fmt.Appendf(nil, "advance-%d", c))
		if err != nil {
			t.Fatal(err)
		}
		switch ctr {
		case tooOldCtr:
			pktTooOld = wire
		case edgeCtr:
			pktAtEdge = wire
		case uint64(jumpCtr):
			pktJump = wire
		}
	}
	if _, _, _, err := receiver.OpenFrame(nil, pktJump); err != nil {
		t.Fatalf("window advance ctr=%d failed: %v", jumpCtr, err)
	}
	if _, _, _, err := receiver.OpenFrame(nil, pktTooOld); !errors.Is(err, envelope.ErrReplayDetected) {
		t.Fatalf("ctr=%d (%d behind %d) must be rejected as ErrReplayDetected, got %v", tooOldCtr, envelope.ReplayWindowSize, jumpCtr, err)
	}
	if _, _, ctr, err := receiver.OpenFrame(nil, pktAtEdge); err != nil || ctr != edgeCtr {
		t.Fatalf("ctr=%d (window edge) must be accepted, got ctr=%d err=%v", edgeCtr, ctr, err)
	}
	if _, _, _, err := receiver.OpenFrame(nil, pktAtEdge); !errors.Is(err, envelope.ErrReplayDetected) {
		t.Fatalf("replayed window-edge ctr=%d must be rejected, got %v", edgeCtr, err)
	}
}

func runBurst128AntiReplaySubtest(t *testing.T) {
	t.Helper()
	sender, receiver := newSimBurstCipherPair(t)
	defer sender.Close()
	defer receiver.Close()

	const burstN = 128
	type sealedItem struct {
		ctr     uint64
		payload []byte
		wire    []byte
	}
	burst := make([]sealedItem, burstN)
	for i := range burstN {
		pl := fmt.Appendf(nil, "burst-packet-seq-%04d", i)
		wire, ctr, err := sender.SealFrame(nil, envelope.FrameData, pl)
		if err != nil {
			t.Fatalf("SealFrame(%d): %v", i, err)
		}
		burst[i] = sealedItem{ctr: ctr, payload: pl, wire: wire}
	}

	rng := mathrand.New(mathrand.NewPCG(20261226, 128))
	order := rng.Perm(burstN)

	for _, idx := range order {
		item := burst[idx]
		ft, pt, ctr, err := receiver.OpenFrame(nil, item.wire)
		if err != nil {
			t.Fatalf("out-of-order burst packet ctr=%d falsely rejected: %v", item.ctr, err)
		}
		if ft != envelope.FrameData || ctr != item.ctr || !bytes.Equal(pt, item.payload) {
			t.Fatalf("burst packet ctr=%d payload/meta mismatch", item.ctr)
		}
	}
	for _, idx := range order {
		if _, _, _, err := receiver.OpenFrame(nil, burst[idx].wire); !errors.Is(err, envelope.ErrReplayDetected) {
			t.Fatalf("duplicate packet ctr=%d not rejected as ErrReplayDetected: got %v", burst[idx].ctr, err)
		}
	}

	verifyReplayWindowBoundary(t, sender, receiver, burstN)
	t.Logf("Burst128 subtest PASS: 128/128 shuffled packets delivered, 128/128 duplicates rejected, >%d-old rejected, edge accepted", envelope.ReplayWindowSize)
}

func TestSimGlareDroppedRekeyCommitAndBurstReorder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// --- Subtest 1: Concurrent Bilateral Dial Glare ---
	t.Run("ConcurrentBilateralDialGlare", func(t *testing.T) {
		const meshID = "sim-glare-mesh"
		const netID uint32 = 145
		ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448)
		policy := simAllowAllPolicy(t)
		partSecret := []byte("sim-glare-partition-secret")
		mountedCIDRs := []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")}

		var idLow, idHigh [16]byte
		idLow[0] = 0x10
		idHigh[0] = 0xF0
		if !handshake.ShouldKeepDial(idHigh, idLow) || handshake.ShouldKeepDial(idLow, idHigh) {
			t.Fatal("ShouldKeepDial violated lexicographically greater NodeID rule")
		}

		nodeLow := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idLow, ip4: netip.MustParseAddr("10.240.5.10"), tags: []string{"tag:mesh"}, serial: 10})
		nodeHigh := simCreateNodeIdentity(t, ca, simNodeSpec{nodeID: idHigh, ip4: netip.MustParseAddr("10.240.5.20"), tags: []string{"tag:mesh"}, serial: 20})
		defer nodeLow.destID.ReleaseSensitive()
		defer nodeHigh.destID.ReleaseSensitive()

		opts := simEngineOpts{
			meshID:       meshID,
			netID:        netID,
			partSecret:   partSecret,
			mode:         engine.ModeDirectZeroHop,
			isRelay:      true,
			enableVQUIC:  true,
			enableVTLS:   true,
			mountedCIDRs: mountedCIDRs,
			policy:       policy,
			ca:           ca,
		}
		simStartNodeEngine(t, ctx, nodeLow, opts, 1)
		defer nodeLow.eng.Close()
		simStartNodeEngine(t, ctx, nodeHigh, opts, 1)
		defer nodeHigh.eng.Close()

		simLinkPeers(t, ctx, nodeLow, nodeHigh)
		if err := nodeLow.eng.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}
		if err := nodeHigh.eng.WaitReady(ctx); err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var errLow, errHigh error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			errLow = nodeLow.eng.InitiateHandshake(ctx, nodeHigh.id)
		}()
		go func() {
			defer wg.Done()
			<-start
			errHigh = nodeHigh.eng.InitiateHandshake(ctx, nodeLow.id)
		}()
		close(start)
		wg.Wait()

		if errHigh != nil {
			t.Fatalf("glare winner (high NodeID) handshake failed: %v (lowErr=%v)", errHigh, errLow)
		}

		simWaitPeerSession(t, nodeHigh.eng, nodeLow.id, 3*time.Second)
		simWaitPeerSession(t, nodeLow.eng, nodeHigh.id, 3*time.Second)

		simSendAndVerifyPacket(t, ctx, simPacketCheck{src: nodeLow, dst: nodeHigh, pkt: simBuildIPv4UDPDF(nodeLow.ip4, nodeHigh.ip4, 51001, 61001, []byte("post-glare-low-to-high"), true), timeout: 10 * time.Second, label: "post-glare low->high"})
		simSendAndVerifyPacket(t, ctx, simPacketCheck{src: nodeHigh, dst: nodeLow, pkt: simBuildIPv4UDPDF(nodeHigh.ip4, nodeLow.ip4, 61001, 51001, []byte("post-glare-high-to-low"), true), timeout: 10 * time.Second, label: "post-glare high->low"})
		if rtt, err := nodeHigh.eng.PingPeer(ctx, nodeLow.id); err != nil || rtt < 0 {
			t.Fatalf("post-glare PingPeer failed: rtt=%v err=%v", rtt, err)
		}
		t.Logf("Glare subtest PASS: high NodeID won (highErr=%v, lowErr=%v)", errHigh, errLow)
	})

	// --- Subtest 2: Mid-Rekey Dropped RekeyCommit Frame ---
	t.Run("DroppedRekeyCommitPromotesOnFirstNewSessionPacket", runDroppedRekeyCommitSubtest)

	// --- Subtest 3: 128-Packet Burst Reordering & RFC 6479 Anti-Replay Window ---
	t.Run("Burst128OutOfOrderAndAntiReplay", runBurst128AntiReplaySubtest)
}
