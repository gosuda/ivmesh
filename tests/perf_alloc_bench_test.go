package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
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
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/dataplane/l3"
	"gosuda.org/ivmesh/internal/overlay/dns"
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

type perfNodeCertSpec struct {
	nodeID   [16]byte
	destHash ivnp.Hash
	ipv4     string
	ipv6     string
	tags     []string
	serial   uint64
}

func (ca *perfTestCA) issueNodeCert(tb testing.TB, spec perfNodeCertSpec) (*cert.NodeCert, []byte) {
	tb.Helper()
	sigSuite := sign.Default()
	pub, priv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Now().Unix()
	nc := &cert.NodeCert{
		MeshID:          ca.meshID,
		NodeID:          spec.nodeID,
		IdentitySuiteID: sign.SuiteMLDSA87Ed448,
		IdentityPubKey:  pub,
		IVNPDestHash:    [32]byte(spec.destHash),
		MeshIPv4:        spec.ipv4,
		MeshIPv6:        spec.ipv6,
		Tags:            spec.tags,
		NotBefore:       now - 60,
		NotAfter:        now + 86400,
		Serial:          spec.serial,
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

type perfEngineSpec struct {
	meshID               string
	netID                uint32
	partSecret           []byte
	profile              engine.ResourceProfile
	disableRecordPadding bool
	id                   *ivnp.Identity
	bind                 netip.AddrPort
	dev                  device.PacketDevice
	nodeCert             *cert.NodeCert
	nodePriv             []byte
	trustBundle          *cert.ReplicaTrustBundle
	policy               *acl.CompiledPolicy
	mountedCIDRs         []netip.Prefix
	logger               *slog.Logger
}

func newPerfEngine(ctx context.Context, spec perfEngineSpec) (*engine.Engine, error) {
	return engine.New(ctx, engine.EngineConfig{
		IVNP: engine.IVNPOptions{
			MeshID:               spec.meshID,
			NetID:                spec.netID,
			PartitionSecret:      spec.partSecret,
			Mode:                 engine.ModeDirectZeroHop,
			Profile:              spec.profile,
			IsRelay:              true,
			Identity:             spec.id,
			EnableVQUIC:          true,
			DisableVTLS:          true,
			DisableRecordPadding: spec.disableRecordPadding,
			VQUICBind:            spec.bind,
			VQUICAdvertised:      spec.bind,
			VQUICSNIs:            []string{"fonts.gstatic.com"},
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
}

func signPerfEndpoints(tb testing.TB, meshID string, nodeID [16]byte, eng *engine.Engine, priv []byte) *cert.NodeEndpoints {
	tb.Helper()
	ri, err := eng.ExportLocalRouterInfo()
	if err != nil {
		tb.Fatal(err)
	}
	ep := &cert.NodeEndpoints{
		MeshID:             meshID,
		NodeID:             nodeID,
		Seq:                1,
		ExpiresAt:          time.Now().Unix() + 3600,
		IVNPRouterHash:     [32]byte(eng.Router().Hash()),
		IVNPDestB32:        eng.Destination().B32(),
		IVNPRouterInfoWire: ri,
	}
	if err := cert.SignNodeEndpoints(rand.Reader, ep, sign.SuiteMLDSA87Ed448, priv); err != nil {
		tb.Fatal(err)
	}
	return ep
}

func warmupLiveEnginePair(tb testing.TB, ctx context.Context, pair *liveEnginePair) {
	tb.Helper()
	warmupA := buildPerfIPv4UDP(pair.ipA4, pair.ipB4, 41000, 9000, []byte("warmup-a-to-b"))
	if err := pair.devA.InjectOutbound(ctx, warmupA); err != nil {
		tb.Fatal(err)
	}
	wCtx, wCancel := context.WithTimeout(ctx, 15*time.Second)
	gotWarmup, err := pair.devB.ReceiveInbound(wCtx)
	wCancel()
	if err != nil || !bytes.Equal(gotWarmup, warmupA) {
		tb.Fatalf("warmup A->B failed: err=%v len=%d", err, len(gotWarmup))
	}

	warmupB := buildPerfIPv4UDP(pair.ipB4, pair.ipA4, 9000, 41000, []byte("warmup-b-to-a"))
	if err := pair.devB.InjectOutbound(ctx, warmupB); err != nil {
		tb.Fatal(err)
	}
	wCtx2, wCancel2 := context.WithTimeout(ctx, 10*time.Second)
	gotWarmupB, err := pair.devA.ReceiveInbound(wCtx2)
	wCancel2()
	if err != nil || !bytes.Equal(gotWarmupB, warmupB) {
		tb.Fatalf("warmup B->A failed: err=%v len=%d", err, len(gotWarmupB))
	}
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

	certA, privA := ca.issueNodeCert(tb, perfNodeCertSpec{
		nodeID: nodeIDA, destHash: ivnp.Hash(idA.Hash()),
		ipv4: ipA4.String(), ipv6: ipA6.String(), tags: []string{"tag:node"}, serial: 100,
	})
	certB, privB := ca.issueNodeCert(tb, perfNodeCertSpec{
		nodeID: nodeIDB, destHash: ivnp.Hash(idB.Hash()),
		ipv4: ipB4.String(), ipv6: ipB6.String(), tags: []string{"tag:node"}, serial: 200,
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
		tb.Fatal(err)
	}

	batchSize := 64
	if profile == engine.ProfileMobile {
		batchSize = device.MobileBatchSize
	}
	devA := device.NewChannelPacketDevice("perf-a", l3.DefaultTUNMTU, 128, batchSize)
	devB := device.NewChannelPacketDevice("perf-b", l3.DefaultTUNMTU, 128, batchSize)

	baseSpec := perfEngineSpec{
		meshID:      meshID,
		netID:       netID,
		partSecret:  []byte("perf-loopback-partition-secret"),
		profile:     profile,
		trustBundle: ca.trustBundle,
		policy:      policy,
		mountedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.240.0.0/16"),
			netip.MustParsePrefix("fd11:2233:4455::/48"),
		},
		logger: logger,
	}

	specA := baseSpec
	specA.id, specA.bind, specA.dev, specA.nodeCert, specA.nodePriv = idA, reservePerfLoopbackUDP(tb), devA, certA, privA
	engA, err := newPerfEngine(ctx, specA)
	if err != nil {
		idA.ReleaseSensitive()
		idB.ReleaseSensitive()
		tb.Fatalf("engine.New(A): %v", err)
	}

	specB := baseSpec
	specB.id, specB.bind, specB.dev, specB.nodeCert, specB.nodePriv = idB, reservePerfLoopbackUDP(tb), devB, certB, privB
	engB, err := newPerfEngine(ctx, specB)
	if err != nil {
		_ = engA.Close()
		idA.ReleaseSensitive()
		idB.ReleaseSensitive()
		tb.Fatalf("engine.New(B): %v", err)
	}

	epA := signPerfEndpoints(tb, meshID, nodeIDA, engA, privA)
	epB := signPerfEndpoints(tb, meshID, nodeIDB, engB, privB)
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

	pair := &liveEnginePair{
		engA:    engA,
		engB:    engB,
		devA:    devA,
		devB:    devB,
		nodeIDA: nodeIDA,
		nodeIDB: nodeIDB,
		ipA4:    ipA4,
		ipB4:    ipB4,
		cleanup: func() {
			_ = engA.Close()
			_ = engB.Close()
			_ = devA.Close()
			_ = devB.Close()
			idA.ReleaseSensitive()
			idB.ReleaseSensitive()
		},
	}
	warmupLiveEnginePair(tb, ctx, pair)
	return pair
}

func runPerfBurstRoundTrip(b *testing.B, ctx context.Context, pair *liveEnginePair, pktA, pktB []byte, burst int) {
	b.Helper()
	for range burst {
		if err := pair.devA.InjectOutbound(ctx, pktA); err != nil {
			b.Fatalf("InjectOutbound A->B: %v", err)
		}
	}
	for range burst {
		gotB, err := pair.devB.ReceiveInbound(ctx)
		if err != nil || len(gotB) != len(pktA) {
			b.Fatalf("ReceiveInbound B: len=%d err=%v", len(gotB), err)
		}
	}
	for range burst {
		if err := pair.devB.InjectOutbound(ctx, pktB); err != nil {
			b.Fatalf("InjectOutbound B->A: %v", err)
		}
	}
	for range burst {
		gotA, err := pair.devA.ReceiveInbound(ctx)
		if err != nil || len(gotA) != len(pktB) {
			b.Fatalf("ReceiveInbound A: len=%d err=%v", len(gotA), err)
		}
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
		runPerfBurstRoundTrip(b, ctx, pair, pktA, pktB, burst)
	}
	b.StopTimer()
}

const zeroAllocRingSlotSize = 2048

// ZeroAllocBenchDevice is a fixed-pool ring-buffer PacketDevice for sustained
// streaming benchmarks without per-packet heap allocations.
type ZeroAllocBenchDevice struct {
	name      string
	mtu       int
	batchSize int

	txMu      sync.Mutex
	txRing    [][zeroAllocRingSlotSize]byte
	txLens    []int
	txHead    int
	txTail    int
	txCount   int
	txMask    int
	txNotify  chan struct{}
	txSpaceCh chan struct{}

	rxMu     sync.Mutex
	rxRing   [][zeroAllocRingSlotSize]byte
	rxLens   []int
	rxHead   int
	rxTail   int
	rxCount  int
	rxMask   int
	rxNotify chan struct{}

	sinkMode     atomic.Bool
	rxPackets    atomic.Uint64
	rxBytes      atomic.Uint64
	writeBatches atomic.Uint64

	closeOnce sync.Once
	closed    chan struct{}
}

func newZeroAllocBenchDevice(name string, mtu, ringCap, batchSize int) *ZeroAllocBenchDevice {
	if mtu <= 0 {
		mtu = l3.DefaultTUNMTU
	}
	if batchSize <= 0 {
		batchSize = device.DesktopBatchSize
	}
	// Round ringCap up to power of two (minimum 64).
	capPow2 := 64
	for capPow2 < ringCap {
		capPow2 <<= 1
	}
	return &ZeroAllocBenchDevice{
		name:      name,
		mtu:       mtu,
		batchSize: batchSize,
		txRing:    make([][zeroAllocRingSlotSize]byte, capPow2),
		txLens:    make([]int, capPow2),
		txMask:    capPow2 - 1,
		txNotify:  make(chan struct{}, 1),
		txSpaceCh: make(chan struct{}, 1),
		rxRing:    make([][zeroAllocRingSlotSize]byte, capPow2),
		rxLens:    make([]int, capPow2),
		rxMask:    capPow2 - 1,
		rxNotify:  make(chan struct{}, 1),
		closed:    make(chan struct{}),
	}
}

func signalNonBlocking(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (d *ZeroAllocBenchDevice) SetSinkMode(enabled bool) {
	d.sinkMode.Store(enabled)
}

func (d *ZeroAllocBenchDevice) ResetStats() {
	d.rxPackets.Store(0)
	d.rxBytes.Store(0)
	d.writeBatches.Store(0)
}

func (d *ZeroAllocBenchDevice) Stats() (packets, bytesCount, batches uint64) {
	return d.rxPackets.Load(), d.rxBytes.Load(), d.writeBatches.Load()
}

func (d *ZeroAllocBenchDevice) InjectOutbound(ctx context.Context, pkt []byte) error {
	if len(pkt) > zeroAllocRingSlotSize {
		return device.ErrBufferTooSmall
	}
	for {
		select {
		case <-d.closed:
			return device.ErrClosed
		default:
		}
		d.txMu.Lock()
		if d.txCount < len(d.txRing) {
			copy(d.txRing[d.txTail][:len(pkt)], pkt)
			d.txLens[d.txTail] = len(pkt)
			d.txTail = (d.txTail + 1) & d.txMask
			d.txCount++
			d.txMu.Unlock()
			signalNonBlocking(d.txNotify)
			return nil
		}
		d.txMu.Unlock()
		select {
		case <-d.closed:
			return device.ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		case <-d.txSpaceCh:
		}
	}
}

func (d *ZeroAllocBenchDevice) ReceiveInbound(ctx context.Context, dst []byte) ([]byte, error) {
	for {
		d.rxMu.Lock()
		if d.rxCount > 0 {
			n := d.rxLens[d.rxHead]
			if n > len(dst) {
				dst = make([]byte, n)
			}
			copy(dst[:n], d.rxRing[d.rxHead][:n])
			d.rxHead = (d.rxHead + 1) & d.rxMask
			d.rxCount--
			d.rxMu.Unlock()
			return dst[:n], nil
		}
		d.rxMu.Unlock()
		select {
		case <-d.closed:
			return nil, device.ErrClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-d.rxNotify:
		}
	}
}

func (d *ZeroAllocBenchDevice) ReadBatch(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < 0 {
		return 0, device.ErrInvalidOffset
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	if len(sizes) < len(bufs) {
		return 0, device.ErrBufferTooSmall
	}
	for {
		d.txMu.Lock()
		if d.txCount > 0 {
			limit := min(len(bufs), d.txCount)
			for i := range limit {
				n := d.txLens[d.txHead]
				if offset+n > len(bufs[i]) {
					d.txMu.Unlock()
					return i, device.ErrBufferTooSmall
				}
				copy(bufs[i][offset:offset+n], d.txRing[d.txHead][:n])
				sizes[i] = n
				d.txHead = (d.txHead + 1) & d.txMask
				d.txCount--
			}
			d.txMu.Unlock()
			signalNonBlocking(d.txSpaceCh)
			return limit, nil
		}
		d.txMu.Unlock()
		select {
		case <-d.closed:
			return 0, device.ErrClosed
		case <-d.txNotify:
		}
	}
}

func (d *ZeroAllocBenchDevice) WriteBatch(bufs [][]byte, offset int) (int, error) {
	if offset < 0 {
		return 0, device.ErrInvalidOffset
	}
	select {
	case <-d.closed:
		return 0, device.ErrClosed
	default:
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	d.writeBatches.Add(1)
	if d.sinkMode.Load() {
		var totalBytes uint64
		for _, b := range bufs {
			if len(b) > offset {
				totalBytes += uint64(len(b) - offset)
			}
		}
		d.rxPackets.Add(uint64(len(bufs)))
		d.rxBytes.Add(totalBytes)
		return len(bufs), nil
	}
	written := 0
	var totalBytes uint64
	d.rxMu.Lock()
	for _, b := range bufs {
		if len(b) < offset {
			continue
		}
		pkt := b[offset:]
		if len(pkt) > zeroAllocRingSlotSize {
			continue
		}
		if d.rxCount < len(d.rxRing) {
			copy(d.rxRing[d.rxTail][:len(pkt)], pkt)
			d.rxLens[d.rxTail] = len(pkt)
			d.rxTail = (d.rxTail + 1) & d.rxMask
			d.rxCount++
		}
		written++
		totalBytes += uint64(len(pkt))
	}
	d.rxMu.Unlock()
	d.rxPackets.Add(uint64(written))
	d.rxBytes.Add(totalBytes)
	signalNonBlocking(d.rxNotify)
	return written, nil
}

func (d *ZeroAllocBenchDevice) MTU() int       { return d.mtu }
func (d *ZeroAllocBenchDevice) Name() string   { return d.name }
func (d *ZeroAllocBenchDevice) BatchSize() int { return d.batchSize }
func (d *ZeroAllocBenchDevice) Close() error {
	d.closeOnce.Do(func() { close(d.closed) })
	return nil
}

type zeroAllocBenchPeer struct {
	eng    *engine.Engine
	dev    *ZeroAllocBenchDevice
	id     *ivnp.Identity
	nodeID [16]byte
	ip4    netip.Addr
	cert   *cert.NodeCert
	ep     *cert.NodeEndpoints
}

type zeroAllocBenchMesh struct {
	hub     *zeroAllocBenchPeer
	peers   []*zeroAllocBenchPeer
	cleanup func()
}

func startZeroAllocBenchMesh(tb testing.TB, ctx context.Context, meshID string, netID uint32, peerCount int, disablePadding bool) *zeroAllocBenchMesh {
	tb.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := newPerfTestCA(tb, meshID)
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
		tb.Fatal(err)
	}
	mounted := []netip.Prefix{
		netip.MustParsePrefix("10.240.0.0/16"),
		netip.MustParsePrefix("fd11:2233:4455::/48"),
	}
	baseSpec := perfEngineSpec{
		meshID:               meshID,
		netID:                netID,
		partSecret:           []byte("perf-zeroalloc-partition-secret"),
		profile:              engine.ProfileDesktop,
		disableRecordPadding: disablePadding,
		trustBundle:          ca.trustBundle,
		policy:               policy,
		mountedCIDRs:         mounted,
		logger:               logger,
	}

	makeNode := func(idx int) *zeroAllocBenchPeer {
		id, gerr := ivnp.GenerateIdentity()
		if gerr != nil {
			tb.Fatal(gerr)
		}
		nodeID := [16]byte{0x20, byte(idx + 1), 0x33, 0x44}
		ip4 := netip.AddrFrom4([4]byte{10, 240, 0, byte(10 + idx)})
		ip6 := netip.MustParseAddr(fmt.Sprintf("fd11:2233:4455::%x", 0x10+idx))
		nc, priv := ca.issueNodeCert(tb, perfNodeCertSpec{
			nodeID: nodeID, destHash: ivnp.Hash(id.Hash()),
			ipv4: ip4.String(), ipv6: ip6.String(), tags: []string{"tag:node"}, serial: uint64(100 + idx),
		})
		dev := newZeroAllocBenchDevice("zbench", l3.DefaultTUNMTU, 2048, device.DesktopBatchSize)
		spec := baseSpec
		spec.id, spec.bind, spec.dev, spec.nodeCert, spec.nodePriv = id, reservePerfLoopbackUDP(tb), dev, nc, priv
		eng, eerr := newPerfEngine(ctx, spec)
		if eerr != nil {
			id.ReleaseSensitive()
			tb.Fatalf("engine.New(%d): %v", idx, eerr)
		}
		ep := signPerfEndpoints(tb, meshID, nodeID, eng, priv)
		return &zeroAllocBenchPeer{eng: eng, dev: dev, id: id, nodeID: nodeID, ip4: ip4, cert: nc, ep: ep}
	}

	hub := makeNode(0)
	peers := make([]*zeroAllocBenchPeer, 0, peerCount)
	for i := range peerCount {
		p := makeNode(i + 1)
		if err := hub.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: p.cert, Endpoints: p.ep}); err != nil {
			tb.Fatalf("hub.UpsertPeer(%d): %v", i, err)
		}
		if err := p.eng.UpsertPeer(ctx, engine.PeerConfig{Cert: hub.cert, Endpoints: hub.ep}); err != nil {
			tb.Fatalf("peer[%d].UpsertPeer(hub): %v", i, err)
		}
		peers = append(peers, p)
	}
	if err := hub.eng.WaitReady(ctx); err != nil {
		tb.Fatalf("hub.WaitReady: %v", err)
	}
	rxScratch := make([]byte, zeroAllocRingSlotSize)
	for i, p := range peers {
		if err := p.eng.WaitReady(ctx); err != nil {
			tb.Fatalf("peer[%d].WaitReady: %v", i, err)
		}
		warm := buildPerfIPv4UDP(hub.ip4, p.ip4, uint16(41000+i), 9000, []byte("warm-hub-to-peer"))
		if err := hub.dev.InjectOutbound(ctx, warm); err != nil {
			tb.Fatal(err)
		}
		wCtx, wCancel := context.WithTimeout(ctx, 15*time.Second)
		got, err := p.dev.ReceiveInbound(wCtx, rxScratch)
		wCancel()
		if err != nil || !bytes.Equal(got, warm) {
			tb.Fatalf("warmup peer[%d] failed: err=%v len=%d", i, err, len(got))
		}
		p.dev.SetSinkMode(true)
		p.dev.ResetStats()
	}
	hub.dev.SetSinkMode(true)
	hub.dev.ResetStats()

	return &zeroAllocBenchMesh{
		hub:   hub,
		peers: peers,
		cleanup: func() {
			_ = hub.eng.Close()
			_ = hub.dev.Close()
			hub.id.ReleaseSensitive()
			for _, p := range peers {
				_ = p.eng.Close()
				_ = p.dev.Close()
				p.id.ReleaseSensitive()
			}
		},
	}
}

func collectMeshRxStats(peers []*zeroAllocBenchPeer) (pkts, totalBytes, batches uint64) {
	for _, p := range peers {
		n, nb, wb := p.dev.Stats()
		pkts += n
		totalBytes += nb
		batches += wb
	}
	return pkts, totalBytes, batches
}

func waitMeshQuiesce(peers []*zeroAllocBenchPeer, idleFor, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	lastCount, _, _ := collectMeshRxStats(peers)
	lastChange := time.Now()
	for time.Now().Before(deadline) {
		cur, _, _ := collectMeshRxStats(peers)
		if cur != lastCount {
			lastCount = cur
			lastChange = time.Now()
		} else if time.Since(lastChange) >= idleFor {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func paceSustainedInFlight(peers []*zeroAllocBenchPeer, injected, maxInFlight uint64, droppedFloor *uint64) {
	delivered, _, _ := collectMeshRxStats(peers)
	if injected <= delivered+*droppedFloor+maxInFlight {
		return
	}
	stallStart := time.Now()
	prevDelivered := delivered
	for {
		delivered, _, _ = collectMeshRxStats(peers)
		if injected <= delivered+*droppedFloor+maxInFlight {
			return
		}
		if delivered != prevDelivered {
			prevDelivered = delivered
			stallStart = time.Now()
		} else if time.Since(stallStart) >= 2*time.Millisecond {
			// Fold unrecoverable unreliable drops so pacing never stalls.
			*droppedFloor = injected - delivered - maxInFlight/2
			return
		}
		runtime.Gosched()
	}
}

func runSustainedPipelineBench(b *testing.B, peerCount, flowsPerPeer int) {
	b.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	mesh := startZeroAllocBenchMesh(b, ctx, "bench-sustained", uint32(115+peerCount+flowsPerPeer), peerCount, false)
	defer mesh.cleanup()

	pkts := make([][]byte, 0, peerCount*flowsPerPeer)
	for pi, p := range mesh.peers {
		for fi := range flowsPerPeer {
			pkt := buildPerfIPv4UDP(mesh.hub.ip4, p.ip4, uint16(42000+pi*16+fi), uint16(9000+fi), bytes.Repeat([]byte{byte(0x41 + pi + fi)}, 960))
			pkts = append(pkts, pkt)
		}
	}
	const (
		batchPerIter = 64
		maxInFlight  = 256
	)

	b.ReportAllocs()
	b.ResetTimer()
	idx := 0
	var injected, droppedFloor uint64
	for range b.N {
		for range batchPerIter {
			paceSustainedInFlight(mesh.peers, injected, maxInFlight, &droppedFloor)
			if err := mesh.hub.dev.InjectOutbound(ctx, pkts[idx]); err != nil {
				b.Fatalf("InjectOutbound: %v", err)
			}
			injected++
			idx = (idx + 1) % len(pkts)
		}
	}
	b.StopTimer()
	waitMeshQuiesce(mesh.peers, 5*time.Millisecond, 100*time.Millisecond)

	totalPkts, totalBytes, totalBatches := collectMeshRxStats(mesh.peers)
	if b.Elapsed() > 0 {
		elapsedSec := b.Elapsed().Seconds()
		b.ReportMetric((float64(totalBytes)*8.0)/(elapsedSec*1e6), "rx-L3-Mbps")
		b.ReportMetric((float64(injected*uint64(len(pkts[0])))*8.0)/(elapsedSec*1e6), "tx-L3-Mbps")
		if injected > 0 {
			dropPct := 0.0
			if injected > totalPkts {
				dropPct = (float64(injected-totalPkts) / float64(injected)) * 100.0
			}
			b.ReportMetric(dropPct, "drop-pct")
		}
		if totalBatches > 0 {
			b.ReportMetric(float64(totalPkts)/float64(totalBatches), "pkts/WriteBatch")
		}
	}
}

func BenchmarkDataplaneEngineSustained1Flow(b *testing.B) {
	runSustainedPipelineBench(b, 1, 1)
}

func BenchmarkDataplaneEngineSustained4Flow(b *testing.B) {
	runSustainedPipelineBench(b, 1, 4)
}

func BenchmarkDataplaneEngineSustained4Peer(b *testing.B) {
	runSustainedPipelineBench(b, 4, 1)
}

func assertEnvelopeZeroAllocs(t *testing.T, assertZeroAllocs func(string, float64), t0, now time.Time) {
	t.Helper()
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

		inPlaceBuf := make([]byte, device.Headroom+1024+device.Tailroom)
		assertZeroAllocs("envelope.InPlace("+suite.Name()+")", testing.AllocsPerRun(200, func() {
			copy(inPlaceBuf[device.Headroom:device.Headroom+len(payload)], payload)
			wire, _, err := sender.SealFrameInPlace(inPlaceBuf, device.Headroom, len(payload), envelope.FrameData, now)
			if err != nil {
				t.Fatalf("SealFrameInPlace: %v", err)
			}
			ft, pt, _, err := receiver.OpenFrameInPlace(wire, now)
			if err != nil || ft != envelope.FrameData || len(pt) != len(payload) {
				t.Fatalf("OpenFrameInPlace: ft=%v len=%d err=%v", ft, len(pt), err)
			}
		}))
		sender.Close()
		receiver.Close()
	}
}

func assertACLAndCryptoKeyZeroAllocs(t *testing.T, assertZeroAllocs func(string, float64), ipA4, ipB4 netip.Addr, pktV4 []byte) {
	t.Helper()
	policy, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{
			{ID: "deny-bad", Src: []string{"tag:blocked"}, Dst: []string{"tag:pg"}, Proto: "tcp", Ports: []string{"5432"}, Action: acl.ActionDeny},
			{ID: "allow-api-pg", Src: []string{"tag:api"}, Dst: []string{"tag:pg"}, Proto: "tcp", Ports: []string{"5432"}, Action: acl.ActionAllow},
			{ID: "allow-api-pg-udp", Src: []string{"tag:api"}, Dst: []string{"tag:pg"}, Proto: "udp", Ports: []string{"443"}, Action: acl.ActionAllow},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srcP := acl.Principal{NodeID: "node-api", IP: ipA4, Tags: []string{"tag:api"}}
	dstP := acl.Principal{NodeID: "node-pg", IP: ipB4, Tags: []string{"tag:pg"}}
	assertZeroAllocs("acl.CompiledPolicy.Evaluate", testing.AllocsPerRun(200, func() {
		if dec := policy.Evaluate(srcP, dstP, l3.ProtoTCP, 5432); !dec.Allowed {
			t.Fatal("expected allow")
		}
	}))

	pktInfo, err := l3.Parse(pktV4)
	if err != nil {
		t.Fatal(err)
	}
	fwdCheck := acl.PacketCheck{
		Owner: acl.OwnerBinding{PeerNodeID: [16]byte{0xaa, 0xbb}},
		Src:   srcP, Dst: dstP, Pkt: pktV4, Info: pktInfo,
		PolicyEpoch: 1, LocalCtxGen: 1, CertOrRouteGen: 1,
	}
	ctFwd := acl.NewConnTrack(64)
	if dec := acl.CheckOutboundPreFilter(policy, ctFwd, fwdCheck); !dec.Allowed {
		t.Fatalf("CheckOutboundPreFilter prime denied: %+v", dec)
	}
	assertZeroAllocs("acl.CheckOutboundPreFilter(ForwardFastPath)", testing.AllocsPerRun(200, func() {
		if dec := acl.CheckOutboundPreFilter(policy, ctFwd, fwdCheck); !dec.Allowed {
			t.Fatal("CheckOutboundPreFilter forward fast path denied")
		}
	}))
	ctIn := acl.NewConnTrack(64)
	if dec := acl.CheckInbound(policy, ctIn, fwdCheck); !dec.Allowed {
		t.Fatalf("CheckInbound prime denied: %+v", dec)
	}
	assertZeroAllocs("acl.CheckInbound(ForwardFastPath)", testing.AllocsPerRun(200, func() {
		if dec := acl.CheckInbound(policy, ctIn, fwdCheck); !dec.Allowed {
			t.Fatal("CheckInbound forward fast path denied")
		}
	}))

	router := cryptokey.NewRouter()
	ct := acl.NewConnTrack(64)
	subPfx := netip.MustParsePrefix("10.55.0.0/24")
	interopPfx := netip.MustParsePrefix("10.66.0.0/24")
	peer := &cryptokey.PeerCertView{
		NodeID: [16]byte{0xaa, 0xbb}, MeshIPv4: ipA4, Tags: []string{"tag:api"},
		ApprovedSubnetRoutes: []cryptokey.SubnetRoute{{Prefix: subPfx, PrefixStr: subPfx.String(), NoSNAT: true}},
		ApprovedInteropZones: []cryptokey.InteropZoneRoute{{Name: "corp", ZoneSelector: "zone:corp", Prefix: interopPfx}},
	}
	local := cryptokey.PrepareLocalContext(cryptokey.LocalContext{
		LocalNodeID:               [16]byte{0xcc, 0xdd},
		LocalMeshIPv4:             ipB4,
		LocalTags:                 []string{"tag:pg"},
		MountedMeshCIDRs:          []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		LocalApprovedSubnetRoutes: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
		LocalApprovedInteropZones: []cryptokey.InteropZoneRoute{{Name: "localz", Prefix: netip.MustParsePrefix("10.88.0.0/24")}},
	})
	clfEnv := classifyAllocFixture{
		assertZeroAllocs: assertZeroAllocs,
		router:           router,
		peer:             peer,
		local:            &local,
		ct:               ct,
	}
	assertClassifyZeroAlloc(t, clfEnv, "MeshPeer", pktV4, cryptokey.ClassMeshPeer)
	assertClassifyZeroAlloc(t, clfEnv, "Subnet",
		buildPerfIPv4UDP(netip.MustParseAddr("10.55.0.5"), netip.MustParseAddr("10.77.0.9"), 40000, 5432, []byte("sub")),
		cryptokey.ClassSubnetRouteNoSNAT)
	assertClassifyZeroAlloc(t, clfEnv, "Interop",
		buildPerfIPv4UDP(netip.MustParseAddr("10.66.0.5"), netip.MustParseAddr("10.88.0.9"), 40001, 5432, []byte("zone")),
		cryptokey.ClassInteropZone)
}

type classifyAllocFixture struct {
	assertZeroAllocs func(string, float64)
	router           *cryptokey.Router
	peer             *cryptokey.PeerCertView
	local            *cryptokey.LocalContext
	ct               *acl.ConnTrack
}

func assertClassifyZeroAlloc(
	t *testing.T,
	fx classifyAllocFixture,
	name string,
	pkt []byte,
	wantClass cryptokey.SourceClass,
) {
	t.Helper()
	info, err := l3.Parse(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if v := fx.router.ClassifyIngress(fx.peer, fx.local, fx.ct, pkt, info); !v.Allowed {
		t.Fatalf("warmup %s ClassifyIngress denied: %+v", name, v)
	}
	fx.assertZeroAllocs("cryptokey.Router.ClassifyIngress("+name+")", testing.AllocsPerRun(200, func() {
		v := fx.router.ClassifyIngress(fx.peer, fx.local, fx.ct, pkt, info)
		if !v.Allowed || v.SourceClass != wantClass {
			t.Fatalf("%s ClassifyIngress unexpectedly denied", name)
		}
	}))
}

func assertCoDelBatchZeroAllocs(t *testing.T, assertZeroAllocs func(string, float64)) {
	t.Helper()
	codelQ := engine.NewCoDelQueue(engine.CoDelCapacity(engine.ProfileDesktop))
	var batchSlots [16][device.Headroom + 2048 + device.Tailroom]byte
	batchDst := make([][]byte, 16)
	for i := range batchDst {
		batchDst[i] = batchSlots[i][device.Headroom : device.Headroom+2048 : device.Headroom+2048]
	}
	codelPkt := bytes.Repeat([]byte{0x42}, 1024)
	for range 16 {
		codelQ.EnqueueCopy(codelPkt)
	}
	_ = codelQ.DequeueBatchInto(batchDst)
	assertZeroAllocs("engine.CoDelQueue(Batch16)", testing.AllocsPerRun(200, func() {
		for range 16 {
			if !codelQ.EnqueueCopy(codelPkt) {
				t.Fatal("CoDelQueue.EnqueueCopy failed")
			}
		}
		if n := codelQ.DequeueBatchInto(batchDst); n != 16 {
			t.Fatalf("CoDelQueue.DequeueBatchInto = %d, want 16", n)
		}
		for i := range 16 {
			batchDst[i] = batchSlots[i][device.Headroom : device.Headroom+2048 : device.Headroom+2048]
		}
	}))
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

	ipA4 := netip.MustParseAddr("10.240.0.10")
	ipB4 := netip.MustParseAddr("10.240.0.20")
	pktV4 := buildPerfIPv4UDP(ipA4, ipB4, 41000, 443, bytes.Repeat([]byte{0x11}, 128))
	assertZeroAllocs("l3.Parse(IPv4)", testing.AllocsPerRun(200, func() {
		info, err := l3.Parse(pktV4)
		if err != nil || info.DstPort != 443 {
			t.Fatal("l3.Parse failed")
		}
	}))

	var rw envelope.ReplayWindow
	var seq uint64
	assertZeroAllocs("envelope.ReplayWindow.Accept", testing.AllocsPerRun(200, func() {
		seq++
		if !rw.Accept(seq) {
			t.Fatal("ReplayWindow.Accept rejected sequential counter")
		}
	}))

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	assertEnvelopeZeroAllocs(t, assertZeroAllocs, t0, t0.Add(time.Second))
	assertACLAndCryptoKeyZeroAllocs(t, assertZeroAllocs, ipA4, ipB4, pktV4)
	assertCoDelBatchZeroAllocs(t, assertZeroAllocs)
	assertDNSFastRejectZeroAllocs(t, assertZeroAllocs, ipA4, pktV4)
}

func assertDNSFastRejectZeroAllocs(t *testing.T, assertZeroAllocs func(string, float64), localV4 netip.Addr, pktV4 []byte) {
	t.Helper()
	resp := dns.NewResponder(dns.Config{
		MeshSlug:    "ops",
		ServiceIPv4: netip.MustParseAddr("10.240.0.1"),
		Detector:    dns.StaticDetector{},
	})
	ai := dns.NewAsyncPacketInterceptor(dns.InterceptorConfig{
		Responder: resp,
		LocalIPv4: localV4,
		MTU:       1280,
	})
	defer ai.Close()
	info, err := l3.Parse(pktV4)
	if err != nil {
		t.Fatalf("l3.Parse: %v", err)
	}
	assertZeroAllocs("dns.AsyncPacketInterceptor.Intercept(FastReject)", testing.AllocsPerRun(200, func() {
		if ai.Intercept(pktV4, info) {
			t.Fatal("non-DNS packet unexpectedly intercepted")
		}
	}))

	// Also exercise the full fast-reject chain with UDP/53 to a non-service peer IP.
	udp53Peer := make([]byte, 32)
	udp53Peer[0] = 0x45
	binary.BigEndian.PutUint16(udp53Peer[2:4], 32)
	udp53Peer[9] = l3.ProtoUDP
	copy(udp53Peer[12:16], localV4.AsSlice())
	copy(udp53Peer[16:20], netip.MustParseAddr("10.240.0.42").AsSlice())
	binary.BigEndian.PutUint16(udp53Peer[20:22], 51234)
	binary.BigEndian.PutUint16(udp53Peer[22:24], 53)
	binary.BigEndian.PutUint16(udp53Peer[24:26], 12)
	udp53Info, err := l3.Parse(udp53Peer)
	if err != nil {
		t.Fatalf("l3.Parse udp53Peer: %v", err)
	}
	assertZeroAllocs("dns.AsyncPacketInterceptor.Intercept(UDP53NonServiceIP)", testing.AllocsPerRun(200, func() {
		if ai.Intercept(udp53Peer, udp53Info) {
			t.Fatal("UDP/53 to non-service IP unexpectedly intercepted")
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

func exerciseMobileController(t *testing.T, ctx context.Context) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ca := newPerfTestCA(t, "mobile-ctrl-mesh")
	mobID, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer mobID.ReleaseSensitive()
	mobNodeID := [16]byte{0x44, 0x55, 0x66, 0x77}
	mobCert, mobPriv := ca.issueNodeCert(t, perfNodeCertSpec{
		nodeID: mobNodeID, destHash: ivnp.Hash(mobID.Hash()),
		ipv4: "10.240.0.50", ipv6: "fd11:2233:4455::50", tags: []string{"tag:mobile"}, serial: 50,
	})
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
}

func runMobileTrafficAndRekeyRounds(t *testing.T, ctx context.Context, pair *liveEnginePair) {
	t.Helper()
	pkt := buildPerfIPv4UDP(pair.ipA4, pair.ipB4, 44000, 9000, bytes.Repeat([]byte{0x3c}, 900))
	const rounds = 2
	const pktsPerRound = 32
	for round := range rounds {
		for i := range pktsPerRound {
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
	exerciseMobileController(t, ctx)

	// 2. Run a live ProfileMobile dataplane pair with burst encrypted traffic + repeated soft rekeys.
	pair := startLiveEnginePair(t, ctx, "mobile-dp-mesh", 113, engine.ProfileMobile)

	// Measure steady-state heap right after mobile engine initialization and warmup
	// (excluding one-time global crypto tables and IVNP router baseline structures).
	runtime.GC()
	runtime.GC()
	var steadyBaseMem runtime.MemStats
	runtime.ReadMemStats(&steadyBaseMem)

	runMobileTrafficAndRekeyRounds(t, ctx, pair)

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
