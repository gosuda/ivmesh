package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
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
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/dataplane/l3"
	"gosuda.org/ivmesh/pkg/mobile"
)

func isRaceDetectorEnabled() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}

func reservePerfLoopbackUDP(tb testing.TB) netip.AddrPort {
	tb.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("reserve UDP port: %v", err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = pc.Close()
	return addr
}

type perfTestCA struct {
	meshID      string
	rep1ID      string
	rep2ID      string
	rep1Priv    []byte
	rep2Priv    []byte
	trustBundle *cert.ReplicaTrustBundle
}

func newPerfTestCA(tb testing.TB, meshID string) *perfTestCA {
	tb.Helper()
	sigSuite := sign.Default()
	_, rootPriv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	rep1Pub, rep1Priv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	rep2Pub, rep2Priv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}

	now := time.Now().Unix()
	rc1 := cert.ReplicaCert{
		MeshID:    meshID,
		ReplicaID: "rep-1",
		SuiteID:   sign.SuiteMLDSA87Ed448,
		PubKey:    rep1Pub,
		CanSignCA: true,
		NotBefore: now - 60,
		NotAfter:  now + 86400,
		Serial:    1,
	}
	if err := cert.SignReplicaCert(rand.Reader, &rc1, sign.SuiteMLDSA87Ed448, rootPriv); err != nil {
		tb.Fatal(err)
	}
	rc2 := cert.ReplicaCert{
		MeshID:    meshID,
		ReplicaID: "rep-2",
		SuiteID:   sign.SuiteMLDSA87Ed448,
		PubKey:    rep2Pub,
		CanSignCA: true,
		NotBefore: now - 60,
		NotAfter:  now + 86400,
		Serial:    2,
	}
	if err := cert.SignReplicaCert(rand.Reader, &rc2, sign.SuiteMLDSA87Ed448, rootPriv); err != nil {
		tb.Fatal(err)
	}

	tbBundle := &cert.ReplicaTrustBundle{
		RootEpoch:                1,
		MeshID:                   meshID,
		RequiredQuorum:           2,
		ActiveVotingReplicaCerts: []cert.ReplicaCert{rc1, rc2},
		NotBefore:                now - 60,
		NotAfter:                 now + 86400,
	}
	if err := cert.SignTrustBundle(rand.Reader, tbBundle, sign.SuiteMLDSA87Ed448, rootPriv); err != nil {
		tb.Fatal(err)
	}

	return &perfTestCA{
		meshID:      meshID,
		rep1ID:      "rep-1",
		rep2ID:      "rep-2",
		rep1Priv:    rep1Priv,
		rep2Priv:    rep2Priv,
		trustBundle: tbBundle,
	}
}

func (ca *perfTestCA) issueNodeCert(tb testing.TB, nodeID [16]byte, destHash ivnp.Hash, ipv4, ipv6 string, tags []string, serial uint64) (*cert.NodeCert, []byte) {
	tb.Helper()
	sigSuite := sign.Default()
	pub, priv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Now().Unix()
	nc := &cert.NodeCert{
		MeshID:          ca.meshID,
		NodeID:          nodeID,
		IdentitySuiteID: sign.SuiteMLDSA87Ed448,
		IdentityPubKey:  pub,
		IVNPDestHash:    [32]byte(destHash),
		MeshIPv4:        ipv4,
		MeshIPv6:        ipv6,
		Tags:            tags,
		NotBefore:       now - 60,
		NotAfter:        now + 86400,
		Serial:          serial,
		KeyEpoch:        1,
	}
	s1, err := cert.SignNodeCert(rand.Reader, nc, ca.rep1ID, sign.SuiteMLDSA87Ed448, ca.rep1Priv)
	if err != nil {
		tb.Fatal(err)
	}
	s2, err := cert.SignNodeCert(rand.Reader, nc, ca.rep2ID, sign.SuiteMLDSA87Ed448, ca.rep2Priv)
	if err != nil {
		tb.Fatal(err)
	}
	nc.QuorumSigs = []cert.QuorumSignature{s1, s2}
	return nc, priv
}

func buildPerfIPv4UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF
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
	info, err := l3.Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(pkt[26:28], l3.ComputeUDPChecksum(pkt, info))
	return pkt
}

type liveEnginePair struct {
	engA    *engine.Engine
	engB    *engine.Engine
	devA    *device.ChannelPacketDevice
	devB    *device.ChannelPacketDevice
	nodeIDA [16]byte
	nodeIDB [16]byte
	ipA4    netip.Addr
	ipB4    netip.Addr
	cleanup func()
}

func startLiveEnginePair(tb testing.TB, ctx context.Context, meshID string, netID uint32, profile engine.ResourceProfile) *liveEnginePair {
	tb.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := newPerfTestCA(tb, meshID)

	idA, err := ivnp.GenerateIdentity()
	if err != nil {
		tb.Fatal(err)
	}
	idB, err := ivnp.GenerateIdentity()
	if err != nil {
		idA.ReleaseSensitive()
		tb.Fatal(err)
	}

	nodeIDA := [16]byte{0x11, 0x22, 0x33, 0x44}
	nodeIDB := [16]byte{0x55, 0x66, 0x77, 0x88}
	ipA4 := netip.MustParseAddr("10.240.0.10")
	ipB4 := netip.MustParseAddr("10.240.0.20")
	ipA6 := netip.MustParseAddr("fd11:2233:4455::10")
	ipB6 := netip.MustParseAddr("fd11:2233:4455::20")

	certA, privA := ca.issueNodeCert(tb, nodeIDA, ivnp.Hash(idA.Hash()), ipA4.String(), ipA6.String(), []string{"tag:node"}, 100)
	certB, privB := ca.issueNodeCert(tb, nodeIDB, ivnp.Hash(idB.Hash()), ipB4.String(), ipB6.String(), []string{"tag:node"}, 200)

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
		tb.Fatal(err)
	}

	bindA := reservePerfLoopbackUDP(tb)
	bindB := reservePerfLoopbackUDP(tb)
	batchSize := 64
	if profile == engine.ProfileMobile {
		batchSize = device.MobileBatchSize
	}
	devA := device.NewChannelPacketDevice("perf-a", l3.DefaultTUNMTU, 128, batchSize)
	devB := device.NewChannelPacketDevice("perf-b", l3.DefaultTUNMTU, 128, batchSize)

	partSecret := []byte("perf-loopback-partition-secret")
	mountedCIDRs := []netip.Prefix{
		netip.MustParsePrefix("10.240.0.0/16"),
		netip.MustParsePrefix("fd11:2233:4455::/48"),
	}

	engA, err := engine.New(ctx, engine.EngineConfig{
		IVNP: engine.IVNPOptions{
			MeshID:          meshID,
			NetID:           netID,
			PartitionSecret: partSecret,
			Mode:            engine.ModeDirectZeroHop,
			Profile:         profile,
			IsRelay:         true,
			Identity:        idA,
			EnableVQUIC:     true,
			DisableVTLS:     true,
			VQUICBind:       bindA,
			VQUICAdvertised: bindA,
			VQUICSNIs:       []string{"fonts.gstatic.com"},
			Logger:          logger,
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
		Policy: policy,
		LocalContext: cryptokey.LocalContext{
			MountedMeshCIDRs: mountedCIDRs,
		},
		Logger: logger,
	})
	if err != nil {
		idA.ReleaseSensitive()
		idB.ReleaseSensitive()
		tb.Fatalf("engine.New(A): %v", err)
	}

	engB, err := engine.New(ctx, engine.EngineConfig{
		IVNP: engine.IVNPOptions{
			MeshID:          meshID,
			NetID:           netID,
			PartitionSecret: partSecret,
			Mode:            engine.ModeDirectZeroHop,
			Profile:         profile,
			IsRelay:         true,
			Identity:        idB,
			EnableVQUIC:     true,
			DisableVTLS:     true,
			VQUICBind:       bindB,
			VQUICAdvertised: bindB,
			VQUICSNIs:       []string{"fonts.gstatic.com"},
			Logger:          logger,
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
		Policy: policy,
		LocalContext: cryptokey.LocalContext{
			MountedMeshCIDRs: mountedCIDRs,
		},
		Logger: logger,
	})
	if err != nil {
		_ = engA.Close()
		idA.ReleaseSensitive()
		idB.ReleaseSensitive()
		tb.Fatalf("engine.New(B): %v", err)
	}

	riA, err := engA.ExportLocalRouterInfo()
	if err != nil {
		tb.Fatal(err)
	}
	riB, err := engB.ExportLocalRouterInfo()
	if err != nil {
		tb.Fatal(err)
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
		tb.Fatal(err)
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
		tb.Fatal(err)
	}

	if err := engA.UpsertPeer(ctx, engine.PeerConfig{Cert: certB, Endpoints: epB}); err != nil {
		tb.Fatalf("engA.UpsertPeer(B): %v", err)
	}
	if err := engB.UpsertPeer(ctx, engine.PeerConfig{Cert: certA, Endpoints: epA}); err != nil {
		tb.Fatalf("engB.UpsertPeer(A): %v", err)
	}
	if err := engA.WaitReady(ctx); err != nil {
		tb.Fatalf("engA.WaitReady: %v", err)
	}
	if err := engB.WaitReady(ctx); err != nil {
		tb.Fatalf("engB.WaitReady: %v", err)
	}

	// Warm up Cat-5 handshake and bidirectional path before returning.
	warmupA := buildPerfIPv4UDP(ipA4, ipB4, 41000, 9000, []byte("warmup-a-to-b"))
	if err := devA.InjectOutbound(ctx, warmupA); err != nil {
		tb.Fatal(err)
	}
	wCtx, wCancel := context.WithTimeout(ctx, 15*time.Second)
	gotWarmup, err := devB.ReceiveInbound(wCtx)
	wCancel()
	if err != nil || !bytes.Equal(gotWarmup, warmupA) {
		tb.Fatalf("warmup A->B failed: err=%v len=%d", err, len(gotWarmup))
	}

	warmupB := buildPerfIPv4UDP(ipB4, ipA4, 9000, 41000, []byte("warmup-b-to-a"))
	if err := devB.InjectOutbound(ctx, warmupB); err != nil {
		tb.Fatal(err)
	}
	wCtx2, wCancel2 := context.WithTimeout(ctx, 10*time.Second)
	gotWarmupB, err := devA.ReceiveInbound(wCtx2)
	wCancel2()
	if err != nil || !bytes.Equal(gotWarmupB, warmupB) {
		tb.Fatalf("warmup B->A failed: err=%v len=%d", err, len(gotWarmupB))
	}

	cleanup := func() {
		_ = engA.Close()
		_ = engB.Close()
		_ = devA.Close()
		_ = devB.Close()
		idA.ReleaseSensitive()
		idB.ReleaseSensitive()
	}

	return &liveEnginePair{
		engA:    engA,
		engB:    engB,
		devA:    devA,
		devB:    devB,
		nodeIDA: nodeIDA,
		nodeIDB: nodeIDB,
		ipA4:    ipA4,
		ipB4:    ipB4,
		cleanup: cleanup,
	}
}

func BenchmarkDataplaneEngineThroughput(b *testing.B) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pair := startLiveEnginePair(b, ctx, "bench-throughput", 111, engine.ProfileDesktop)
	defer pair.cleanup()

	// Stay strictly below ShapedVQUICBudget (1046 B) so no local ICMP Frag Needed fires.
	// Pipeline a burst of 8 encrypted packets per direction per iteration to measure
	// sustained L3 engine throughput rather than stop-and-wait RTT.
	const burst = 8
	pktA := buildPerfIPv4UDP(pair.ipA4, pair.ipB4, 42000, 9000, bytes.Repeat([]byte{0x5a}, 960))
	pktB := buildPerfIPv4UDP(pair.ipB4, pair.ipA4, 9000, 42000, bytes.Repeat([]byte{0xa5}, 960))
	roundTripBytes := int64(burst * (len(pktA) + len(pktB)))

	b.ReportAllocs()
	b.SetBytes(roundTripBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < burst; j++ {
			if err := pair.devA.InjectOutbound(ctx, pktA); err != nil {
				b.Fatalf("InjectOutbound A->B: %v", err)
			}
		}
		for j := 0; j < burst; j++ {
			gotB, err := pair.devB.ReceiveInbound(ctx)
			if err != nil || len(gotB) != len(pktA) {
				b.Fatalf("ReceiveInbound B: len=%d err=%v", len(gotB), err)
			}
		}
		for j := 0; j < burst; j++ {
			if err := pair.devB.InjectOutbound(ctx, pktB); err != nil {
				b.Fatalf("InjectOutbound B->A: %v", err)
			}
		}
		for j := 0; j < burst; j++ {
			gotA, err := pair.devA.ReceiveInbound(ctx)
			if err != nil || len(gotA) != len(pktB) {
				b.Fatalf("ReceiveInbound A: len=%d err=%v", len(gotA), err)
			}
		}
	}
	b.StopTimer()
}

func TestHotPathAllocations(t *testing.T) {
	raceEnabled := isRaceDetectorEnabled()
	assertZeroAllocs := func(name string, got float64) {
		t.Helper()
		if got == 0 {
			return
		}
		if raceEnabled {
			t.Logf("%s: allocs/op=%.1f under -race (strict 0-alloc check enforced without -race)", name, got)
			return
		}
		t.Errorf("%s: got %.1f allocs/op, want 0", name, got)
	}

	// 1. l3.Parse (IPv4 + IPv6)
	ipA4 := netip.MustParseAddr("10.240.0.10")
	ipB4 := netip.MustParseAddr("10.240.0.20")
	pktV4 := buildPerfIPv4UDP(ipA4, ipB4, 41000, 443, bytes.Repeat([]byte{0x11}, 128))
	assertZeroAllocs("l3.Parse(IPv4)", testing.AllocsPerRun(200, func() {
		info, err := l3.Parse(pktV4)
		if err != nil || info.DstPort != 443 {
			t.Fatal("l3.Parse failed")
		}
	}))

	// 2. envelope.ReplayWindow.Accept
	var rw envelope.ReplayWindow
	var seq uint64
	assertZeroAllocs("envelope.ReplayWindow.Accept", testing.AllocsPerRun(200, func() {
		seq++
		if !rw.Accept(seq) {
			t.Fatal("ReplayWindow.Accept rejected sequential counter")
		}
	}))

	// 3. envelope.SealFrameAt / OpenFrameAt with caller buffers
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := t0.Add(time.Second)
	for _, suiteID := range []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305} {
		suite, err := aead.Lookup(suiteID)
		if err != nil {
			t.Fatalf("aead.Lookup: %v", err)
		}
		k1 := bytes.Repeat([]byte{0x11}, suite.KeySize())
		k2 := bytes.Repeat([]byte{0x22}, suite.KeySize())
		iv1 := bytes.Repeat([]byte{0x33}, suite.NonceSize())
		iv2 := bytes.Repeat([]byte{0x44}, suite.NonceSize())
		sender, err := envelope.NewSessionCipher(envelope.SessionKeys{
			SuiteID: suiteID, LocalRxIndex: 1, RemoteRxIndex: 2,
			TxKey: k1, TxIV: iv1, RxKey: k2, RxIV: iv2, CreatedAt: t0,
		})
		if err != nil {
			t.Fatal(err)
		}
		receiver, err := envelope.NewSessionCipher(envelope.SessionKeys{
			SuiteID: suiteID, LocalRxIndex: 2, RemoteRxIndex: 1,
			TxKey: k2, TxIV: iv2, RxKey: k1, RxIV: iv1, CreatedAt: t0,
		})
		if err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte{0x77}, 1024)
		sealedBuf := make([]byte, 0, len(payload)+envelope.Overhead)
		openedBuf := make([]byte, 0, len(payload))

		assertZeroAllocs("envelope.SealOpen("+suite.Name()+")", testing.AllocsPerRun(200, func() {
			wire, _, err := sender.SealFrameAt(sealedBuf[:0], envelope.FrameData, payload, now)
			if err != nil {
				t.Fatalf("SealFrameAt: %v", err)
			}
			ft, pt, _, err := receiver.OpenFrameAt(openedBuf[:0], wire, now)
			if err != nil || ft != envelope.FrameData || len(pt) != len(payload) {
				t.Fatalf("OpenFrameAt: ft=%v len=%d err=%v", ft, len(pt), err)
			}
		}))
		sender.Close()
		receiver.Close()
	}

	// 4. acl.CompiledPolicy.Evaluate
	policy, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{
			{
				ID:     "deny-bad",
				Src:    []string{"tag:blocked"},
				Dst:    []string{"tag:pg"},
				Proto:  "tcp",
				Ports:  []string{"5432"},
				Action: acl.ActionDeny,
			},
			{
				ID:     "allow-api-pg",
				Src:    []string{"tag:api"},
				Dst:    []string{"tag:pg"},
				Proto:  "tcp",
				Ports:  []string{"5432"},
				Action: acl.ActionAllow,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srcP := acl.Principal{NodeID: "node-api", IP: ipA4, Tags: []string{"tag:api"}}
	dstP := acl.Principal{NodeID: "node-pg", IP: ipB4, Tags: []string{"tag:pg"}}
	assertZeroAllocs("acl.CompiledPolicy.Evaluate", testing.AllocsPerRun(200, func() {
		dec := policy.Evaluate(srcP, dstP, l3.ProtoTCP, 5432)
		if !dec.Allowed {
			t.Fatal("expected allow")
		}
	}))

	// 5. cryptokey.Router.ClassifyIngress on steady-state allowed packet
	router := cryptokey.NewRouter()
	ct := acl.NewConnTrack(64)
	peer := &cryptokey.PeerCertView{
		NodeID:   [16]byte{0xaa, 0xbb},
		MeshIPv4: ipA4,
		Tags:     []string{"tag:api"},
	}
	local := &cryptokey.LocalContext{
		LocalNodeID:      [16]byte{0xcc, 0xdd},
		LocalMeshIPv4:    ipB4,
		LocalTags:        []string{"tag:pg"},
		MountedMeshCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
	}
	pktInfo, err := l3.Parse(pktV4)
	if err != nil {
		t.Fatal(err)
	}
	// Warm up one call so Router's NodeID hex cache is populated for steady-state measurement.
	if v := router.ClassifyIngress(peer, local, ct, pktV4, pktInfo); !v.Allowed {
		t.Fatalf("warmup ClassifyIngress denied: %+v", v)
	}
	assertZeroAllocs("cryptokey.Router.ClassifyIngress", testing.AllocsPerRun(200, func() {
		v := router.ClassifyIngress(peer, local, ct, pktV4, pktInfo)
		if !v.Allowed || v.SourceClass != cryptokey.ClassMeshPeer {
			t.Fatal("ClassifyIngress unexpectedly denied")
		}
	}))
}

func waitForGoroutinesNear(t *testing.T, baseline, tolerance int, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var cur int
	for time.Now().Before(deadline) {
		runtime.GC()
		cur = runtime.NumGoroutine()
		if cur <= baseline+tolerance {
			return cur
		}
		time.Sleep(25 * time.Millisecond)
	}
	return cur
}

func TestMobileMemoryCeilingAndGoroutineStability(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Record clean goroutine and heap baseline.
	runtime.GC()
	runtime.GC()
	baselineGoroutines := runtime.NumGoroutine()
	var baseMem runtime.MemStats
	runtime.ReadMemStats(&baseMem)

	// 1. Exercise pkg/mobile.Controller with a real ProfileMobile EngineConfig.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := newPerfTestCA(t, "mobile-ctrl-mesh")
	mobID, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer mobID.ReleaseSensitive()
	mobNodeID := [16]byte{0x44, 0x55, 0x66, 0x77}
	mobCert, mobPriv := ca.issueNodeCert(t, mobNodeID, ivnp.Hash(mobID.Hash()), "10.240.0.50", "fd11:2233:4455::50", []string{"tag:mobile"}, 50)
	mobDev := device.NewChannelPacketDevice("utun-mobile-test", mobile.DefaultMobileMTU, 32, device.MobileBatchSize)
	ctrl := mobile.NewController()
	if err := ctrl.Start(ctx, mobile.TunnelConfig{
		MeshID:         "mobile-ctrl-mesh",
		MTU:            mobile.DefaultMobileMTU,
		DeviceOverride: mobDev,
		EngineConfig: &engine.EngineConfig{
			IVNP: engine.IVNPOptions{
				MeshID:          "mobile-ctrl-mesh",
				NetID:           112,
				PartitionSecret: []byte("mobile-ctrl-secret"),
				Identity:        mobID,
				EnableVQUIC:     true,
				DisableVTLS:     true,
				VQUICSNIs:       []string{"fonts.gstatic.com"},
				Logger:          logger,
			},
			Handshake: handshake.Config{
				MeshID:         "mobile-ctrl-mesh",
				KEMSuiteID:     kem.SuiteP521MLKEM1024,
				OfferedAEADs:   []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305},
				PreferredAEADs: []uint16{aead.SuiteAES256GCM},
				LocalCert:      mobCert,
				LocalPrivKey:   mobPriv,
				TrustBundle:    ca.trustBundle,
			},
			Policy: acl.DefaultDenyPolicy(),
			Logger: logger,
		},
	}); err != nil {
		t.Fatalf("mobile.Controller.Start: %v", err)
	}
	if err := ctrl.NotifyNetworkChange(ctx); err != nil {
		t.Fatalf("mobile.Controller.NotifyNetworkChange: %v", err)
	}
	if _, err := ctrl.StatusJSON(); err != nil {
		t.Fatalf("mobile.Controller.StatusJSON: %v", err)
	}
	if err := ctrl.Stop(); err != nil {
		t.Fatalf("mobile.Controller.Stop: %v", err)
	}

	// 2. Run a live ProfileMobile dataplane pair with burst encrypted traffic + repeated soft rekeys.
	pair := startLiveEnginePair(t, ctx, "mobile-dp-mesh", 113, engine.ProfileMobile)

	// Measure steady-state heap right after mobile engine initialization and warmup
	// (excluding one-time global crypto tables and IVNP router baseline structures).
	runtime.GC()
	runtime.GC()
	var steadyBaseMem runtime.MemStats
	runtime.ReadMemStats(&steadyBaseMem)

	pkt := buildPerfIPv4UDP(pair.ipA4, pair.ipB4, 44000, 9000, bytes.Repeat([]byte{0x3c}, 900))
	const rounds = 2
	const pktsPerRound = 32
	for round := 0; round < rounds; round++ {
		for i := 0; i < pktsPerRound; i++ {
			if err := pair.devA.InjectOutbound(ctx, pkt); err != nil {
				t.Fatalf("round %d pkt %d InjectOutbound: %v", round, i, err)
			}
			rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
			got, err := pair.devB.ReceiveInbound(rCtx)
			rCancel()
			if err != nil || len(got) != len(pkt) {
				t.Fatalf("round %d pkt %d ReceiveInbound: len=%d err=%v", round, i, len(got), err)
			}
		}
		rkCtx, rkCancel := context.WithTimeout(ctx, 10*time.Second)
		if err := pair.engA.TriggerSoftRekey(rkCtx, pair.nodeIDB, nil); err != nil {
			rkCancel()
			t.Fatalf("round %d TriggerSoftRekey: %v", round, err)
		}
		rkCancel()
	}

	// Verify:
	// (a) Traffic + soft-rekey dataplane heap growth stays well below the 4 MiB dataplane budget.
	// (b) Total live process heap stays well below mobile.DefaultMemoryLimitBytes (35 MiB, iOS 50 MiB ceiling).
	runtime.GC()
	runtime.GC()
	var activeMem runtime.MemStats
	runtime.ReadMemStats(&activeMem)

	var dataplaneGrowth uint64
	if activeMem.HeapAlloc > steadyBaseMem.HeapAlloc {
		dataplaneGrowth = activeMem.HeapAlloc - steadyBaseMem.HeapAlloc
	}
	var netMobileHeap uint64
	if activeMem.HeapAlloc > baseMem.HeapAlloc {
		netMobileHeap = activeMem.HeapAlloc - baseMem.HeapAlloc
	}
	const dataplaneBudgetBytes = 4 << 20
	dpBudget := uint64(dataplaneBudgetBytes)
	totalCeiling := uint64(mobile.DefaultMemoryLimitBytes)
	if isRaceDetectorEnabled() {
		dpBudget *= 2
		totalCeiling *= 2
	}
	t.Logf("mobile heap: base=%d KiB steady=%d KiB active=%d KiB net=%d KiB dataplane-growth=%d KiB (dp-budget=%d KiB, total-ceiling=%d KiB)",
		baseMem.HeapAlloc/1024, steadyBaseMem.HeapAlloc/1024, activeMem.HeapAlloc/1024,
		netMobileHeap/1024, dataplaneGrowth/1024, dpBudget/1024, totalCeiling/1024)
	if dataplaneGrowth > dpBudget {
		t.Fatalf("mobile dataplane heap growth %d bytes exceeds %d-byte budget", dataplaneGrowth, dpBudget)
	}
	if netMobileHeap > totalCeiling {
		t.Fatalf("mobile net HeapAlloc %d bytes exceeds %d-byte mobile ceiling", netMobileHeap, totalCeiling)
	}

	// Teardown and verify goroutines return to baseline (zero goroutine leaks).
	pair.cleanup()
	afterGoroutines := waitForGoroutinesNear(t, baselineGoroutines, 2, 3*time.Second)
	t.Logf("goroutines: baseline=%d after-close=%d", baselineGoroutines, afterGoroutines)
	if afterGoroutines > baselineGoroutines+2 {
		t.Fatalf("goroutine leak detected: baseline=%d after-close=%d", baselineGoroutines, afterGoroutines)
	}
}
