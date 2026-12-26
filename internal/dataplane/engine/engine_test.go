package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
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

func reserveLoopbackUDP(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve UDP port: %v", err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = pc.Close()
	return addr
}

type testCA struct {
	meshID      string
	rootSuite   uint16
	rootPub     []byte
	rootPriv    []byte
	rep1ID      string
	rep2ID      string
	repSuite    uint16
	rep1Priv    []byte
	rep2Priv    []byte
	trustBundle *cert.ReplicaTrustBundle
}

func newTestCA(t *testing.T, meshID string) *testCA {
	t.Helper()
	sigSuite, err := sign.Lookup(sign.SuiteMLDSA87Ed448)
	if err != nil {
		t.Fatalf("sign.Lookup: %v", err)
	}
	rootPub, rootPriv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rep1Pub, rep1Priv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rep2Pub, rep2Priv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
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
		t.Fatal(err)
	}

	tb := &cert.ReplicaTrustBundle{
		RootEpoch:                1,
		MeshID:                   meshID,
		RequiredQuorum:           2,
		ActiveVotingReplicaCerts: []cert.ReplicaCert{rc1, rc2},
		NotBefore:                now - 60,
		NotAfter:                 now + 86400,
	}
	if err := cert.SignTrustBundle(rand.Reader, tb, sign.SuiteMLDSA87Ed448, rootPriv); err != nil {
		t.Fatal(err)
	}

	return &testCA{
		meshID:      meshID,
		rootSuite:   sign.SuiteMLDSA87Ed448,
		rootPub:     rootPub,
		rootPriv:    rootPriv,
		rep1ID:      "rep-1",
		rep2ID:      "rep-2",
		repSuite:    sign.SuiteMLDSA87Ed448,
		rep1Priv:    rep1Priv,
		rep2Priv:    rep2Priv,
		trustBundle: tb,
	}
}

func (ca *testCA) issueNodeCert(t *testing.T, nodeID [16]byte, destHash ivnp.Hash, ipv4, ipv6 string, tags []string, serial uint64) (*cert.NodeCert, []byte) {
	t.Helper()
	sigSuite, err := sign.Lookup(sign.SuiteMLDSA87Ed448)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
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
	s1, err := cert.SignNodeCert(rand.Reader, nc, ca.rep1ID, ca.repSuite, ca.rep1Priv)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := cert.SignNodeCert(rand.Reader, nc, ca.rep2ID, ca.repSuite, ca.rep2Priv)
	if err != nil {
		t.Fatal(err)
	}
	nc.QuorumSigs = []cert.QuorumSignature{s1, s2}
	return nc, priv
}

func (ca *testCA) issueCRL(t *testing.T, epoch uint64, serials []uint64, nodeIDs [][16]byte) *cert.CRL {
	t.Helper()
	now := time.Now().Unix()
	c := &cert.CRL{
		MeshID:         ca.meshID,
		CRLEpoch:       epoch,
		IssuedAt:       now,
		ExpiresAt:      now + 86400,
		RevokedSerials: serials,
		RevokedNodeIDs: nodeIDs,
	}
	s1, err := cert.SignCRL(rand.Reader, c, ca.rep1ID, ca.repSuite, ca.rep1Priv)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := cert.SignCRL(rand.Reader, c, ca.rep2ID, ca.repSuite, ca.rep2Priv)
	if err != nil {
		t.Fatal(err)
	}
	c.QuorumSigs = []cert.QuorumSignature{s1, s2}
	return c
}

func buildTestIPv4UDP(src, dst netip.Addr, sport, dport uint16, payload []byte, df bool) []byte {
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
	info, err := l3.Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(pkt[26:28], l3.ComputeUDPChecksum(pkt, info))
	return pkt
}

func buildTestIPv6UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 40 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = l3.ProtoUDP
	pkt[7] = 64
	s6 := src.As16()
	d6 := dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	binary.BigEndian.PutUint16(pkt[40:42], sport)
	binary.BigEndian.PutUint16(pkt[42:44], dport)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(udpLen))
	copy(pkt[48:], payload)
	info, err := l3.Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(pkt[46:48], l3.ComputeUDPChecksum(pkt, info))
	return pkt
}

func buildTestIPv4TCPSYN(src, dst netip.Addr, sport, dport uint16, mss uint16) []byte {
	opts := []byte{2, 4, byte(mss >> 8), byte(mss)}
	tcpLen := 20 + len(opts)
	totalLen := 20 + tcpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = l3.ProtoTCP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], l3.ComputeChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	pkt[32] = uint8((tcpLen / 4) << 4)
	pkt[33] = l3.TCPFlagSYN
	binary.BigEndian.PutUint16(pkt[34:36], 65535)
	copy(pkt[40:], opts)
	info, err := l3.Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(pkt[36:38], l3.ComputeTCPChecksum(pkt, info))
	return pkt
}

func buildTestIPv6TCPSYNNoMSS(src, dst netip.Addr, sport, dport uint16) []byte {
	tcpLen := 20
	totalLen := 40 + tcpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = l3.ProtoTCP
	pkt[7] = 64
	s6 := src.As16()
	d6 := dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	binary.BigEndian.PutUint16(pkt[40:42], sport)
	binary.BigEndian.PutUint16(pkt[42:44], dport)
	pkt[52] = 0x50 // DataOffset = 5 (no options)
	pkt[53] = l3.TCPFlagSYN
	binary.BigEndian.PutUint16(pkt[54:56], 65535)
	info, err := l3.Parse(pkt)
	if err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint16(pkt[56:58], l3.ComputeTCPChecksum(pkt, info))
	return pkt
}

func extractTCPMSS(t *testing.T, pkt []byte) (uint16, bool) {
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

func TestIVNPConfigPresetsAndCoDelQueues(t *testing.T) {
	// Verify desktop dedicated + direct-first preset.
	deskCfg, err := BuildIVNPRouterConfig(IVNPOptions{
		MeshID:          "ops-mesh",
		NetID:           107,
		PartitionSecret: []byte("secret-material"),
		Mode:            ModeDedicatedDirectFirst,
		Profile:         ProfileDesktop,
		RelayCount:      2,
	})
	if err != nil {
		t.Fatalf("BuildIVNPRouterConfig(desktop): %v", err)
	}
	if len(deskCfg.Networks) != 1 || deskCfg.Networks[0].Name != IVNPNetworkHandle {
		t.Fatalf("unexpected network handle: %+v", deskCfg.Networks)
	}
	nc := deskCfg.Networks[0]
	if nc.NTCP2.Enabled || nc.SSU2.Enabled || !nc.VTLS.Enabled || !nc.VQUIC.Enabled {
		t.Fatalf("expected Veil-only transports: ntcp2=%v ssu2=%v vtls=%v vquic=%v", nc.NTCP2.Enabled, nc.SSU2.Enabled, nc.VTLS.Enabled, nc.VQUIC.Enabled)
	}
	if !nc.NetDB.DisableBucketSubnetQuota || nc.NetDB.MinRouters != 2 || nc.NetDB.RouterInfoFloodfillK != 2 {
		t.Fatalf("unexpected NetDBConfig: %+v", nc.NetDB)
	}
	if nc.PartitionKey == ([32]byte{}) {
		t.Fatal("expected non-zero PartitionKey")
	}
	if deskCfg.Limits != DesktopRouterLimits() {
		t.Fatalf("desktop limits mismatch: %+v", deskCfg.Limits)
	}

	// Verify mobile outbound-only client preset (WithOutboundOnly placed after WithVTLS/WithVQUIC, MaxSessions=16).
	mobCfg, err := BuildIVNPRouterConfig(IVNPOptions{
		MeshID:          "ops-mesh",
		NetID:           108,
		PartitionSecret: []byte("secret-material"),
		Mode:            ModeClientOutboundOnly,
		Profile:         ProfileMobile,
	})
	if err != nil {
		t.Fatalf("BuildIVNPRouterConfig(mobile): %v", err)
	}
	mnc := mobCfg.Networks[0]
	if !mnc.VTLS.OutboundOnly || !mnc.VQUIC.OutboundOnly || mnc.VQUIC.MaxSessions != 16 || mnc.Participation != ivnp.ParticipationClient {
		t.Fatalf("unexpected mobile client config: vtls=%+v vquic=%+v part=%v", mnc.VTLS, mnc.VQUIC, mnc.Participation)
	}
	if mobCfg.Limits != MobileRouterLimits() {
		t.Fatalf("mobile limits mismatch: %+v", mobCfg.Limits)
	}
	mobDest := BuildIVNPDestinationConfig(IVNPOptions{Mode: ModeClientOutboundOnly, Profile: ProfileMobile}, nil)
	if mobDest.Tunnels.Path.Mode != ivnp.PathDirectOutbound || mobDest.PacketQueue != MobilePacketQueue() {
		t.Fatalf("mobile dest config mismatch: path=%v pq=%+v", mobDest.Tunnels.Path, mobDest.PacketQueue)
	}

	// CoDel queue bounded capacity + sojourn dropping + 16-packet staging + 1/s rate limiter.
	q := NewCoDelQueue(4)
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := baseTime
	q.now = func() time.Time { return now }
	for i := range 6 {
		q.Enqueue([]byte{byte(i)})
	}
	if q.Len() != 4 || q.OverflowDrops() != 2 {
		t.Fatalf("CoDel bounded cap: len=%d overflow=%d", q.Len(), q.OverflowDrops())
	}
	// Advance beyond interval + target so standing queue triggers CoDel drop.
	now = now.Add(20 * time.Millisecond)
	_, _ = q.Dequeue() // sets firstAboveTime = now + 100ms
	now = now.Add(150 * time.Millisecond)
	_, _ = q.Dequeue() // triggers CoDel drop
	if q.CoDelDrops() == 0 {
		t.Fatal("expected CoDel sojourn drop under sustained standing queue")
	}

	sq := NewStagingQueue(16)
	for i := range 20 {
		sq.Push([]byte{byte(i)})
	}
	if sq.Len() != 16 || sq.Drops() != 4 {
		t.Fatalf("StagingQueue len=%d drops=%d, want 16, 4", sq.Len(), sq.Drops())
	}
	flushed := sq.FlushAll()
	if len(flushed) != 16 || flushed[0][0] != 4 || flushed[15][0] != 19 {
		t.Fatalf("StagingQueue FIFO order unexpected: first=%v last=%v", flushed[0], flushed[len(flushed)-1])
	}

	rl := NewHandshakeRateLimiter(time.Second)
	rl.now = func() time.Time { return now }
	if !rl.Allow() {
		t.Fatal("first Allow should succeed")
	}
	if rl.Allow() {
		t.Fatal("second Allow within 1s should be rate-limited")
	}
	now = now.Add(time.Second)
	if !rl.Allow() {
		t.Fatal("Allow after 1s should succeed")
	}
}

func TestLiveLoopbackTwoNodeIVNPTunnelEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	const meshID = "mesh-live-test"
	const netID uint32 = 109
	ca := newTestCA(t, meshID)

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

	nodeIDA := [16]byte{0x01, 0x02, 0x03, 0x04}
	nodeIDB := [16]byte{0x09, 0x0a, 0x0b, 0x0c}
	ipA4 := netip.MustParseAddr("10.240.0.10")
	ipB4 := netip.MustParseAddr("10.240.0.20")
	ipA6 := netip.MustParseAddr("fd11:2233:4455::10")
	ipB6 := netip.MustParseAddr("fd11:2233:4455::20")

	destHashA := ivnp.Hash(idA.Hash())
	destHashB := ivnp.Hash(idB.Hash())
	certA, privA := ca.issueNodeCert(t, nodeIDA, destHashA, ipA4.String(), ipA6.String(), []string{"tag:node"}, 100)
	certB, privB := ca.issueNodeCert(t, nodeIDB, destHashB, ipB4.String(), ipB6.String(), []string{"tag:node"}, 200)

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

	bindA := reserveLoopbackUDP(t)
	bindB := reserveLoopbackUDP(t)
	devA := device.NewChannelPacketDevice("sim-a", l3.DefaultTUNMTU, 64, 16)
	devB := device.NewChannelPacketDevice("sim-b", l3.DefaultTUNMTU, 64, 16)

	partSecret := []byte("loopback-mesh-partition-secret")
	mountedCIDRs := []netip.Prefix{
		netip.MustParsePrefix("10.240.0.0/16"),
		netip.MustParsePrefix("fd11:2233:4455::/48"),
	}

	engA, err := New(ctx, EngineConfig{
		IVNP: IVNPOptions{
			MeshID:          meshID,
			NetID:           netID,
			PartitionSecret: partSecret,
			Mode:            ModeDirectZeroHop,
			Profile:         ProfileDesktop,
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
		t.Fatalf("New engine A: %v", err)
	}
	defer engA.Close()

	engB, err := New(ctx, EngineConfig{
		IVNP: IVNPOptions{
			MeshID:          meshID,
			NetID:           netID,
			PartitionSecret: partSecret,
			Mode:            ModeDirectZeroHop,
			Profile:         ProfileDesktop,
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
		t.Fatalf("New engine B: %v", err)
	}
	defer engB.Close()

	// Exchange self-signed SignedNodeEndpoints (including RouterInfo wire bytes).
	riA, err := engA.ExportLocalRouterInfo()
	if err != nil {
		t.Fatal(err)
	}
	riB, err := engB.ExportLocalRouterInfo()
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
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
		t.Fatal(err)
	}

	if err := engA.UpsertPeer(ctx, PeerConfig{Cert: certB, Endpoints: epB}); err != nil {
		t.Fatalf("engA.UpsertPeer(B): %v", err)
	}
	if err := engB.UpsertPeer(ctx, PeerConfig{Cert: certA, Endpoints: epA}); err != nil {
		t.Fatalf("engB.UpsertPeer(A): %v", err)
	}
	if err := engA.WaitReady(ctx); err != nil {
		t.Fatalf("engA.WaitReady: %v", err)
	}
	if err := engB.WaitReady(ctx); err != nil {
		t.Fatalf("engB.WaitReady: %v", err)
	}

	// 1. Cat-5 encrypted L3 IPv4 packet triggers automatic port-1 handshake + staging flush!
	helloPayload := []byte("cat5-encrypted-ipv4-tunnel-payload")
	pktV4 := buildTestIPv4UDP(ipA4, ipB4, 41000, 9000, helloPayload, true)
	if err := devA.InjectOutbound(ctx, pktV4); err != nil {
		t.Fatal(err)
	}
	recvCtx, recvCancel := context.WithTimeout(ctx, 20*time.Second)
	gotV4, err := devB.ReceiveInbound(recvCtx)
	recvCancel()
	if err != nil {
		stA, _ := engA.PeerStats(nodeIDB)
		stB, _ := engB.PeerStats(nodeIDA)
		t.Fatalf("devB.ReceiveInbound(v4): %v\nengA.Stats=%+v engB.Stats=%+v\nstA=%+v\nstB=%+v",
			err, engA.Stats(), engB.Stats(), stA, stB)
	}
	if !bytes.Equal(gotV4, pktV4) {
		t.Fatalf("IPv4 tunnel payload mismatch: got %d bytes, want %d", len(gotV4), len(pktV4))
	}

	// Verify WithOnPeerPathChanged populated shaped VQUIC budget (E = 1046).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, ok := engA.PeerStats(nodeIDB)
		if ok && st.Path.EffectiveBudget == l3.ShapedVQUICBudget {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	stA, _ := engA.PeerStats(nodeIDB)
	if stA.Path.EffectiveBudget != l3.ShapedVQUICBudget {
		t.Fatalf("expected shaped VQUIC EffectiveBudget=%d, got %+v", l3.ShapedVQUICBudget, stA.Path)
	}

	// 2. 1200-byte Nested QUIC Initial (1248 B IPv6 UDP + 28 B Cat-5 + 131 B IVNP = 1407 B <= 1420 B)
	// must pass through end-to-end over shaped VQUIC!
	quicInitial := bytes.Repeat([]byte{0xc3, 0x00, 0x00, 0x00, 0x01}, 240) // 1200 bytes
	pktQuicV6 := buildTestIPv6UDP(ipA6, ipB6, 51000, 443, quicInitial)
	if len(pktQuicV6) != 1248 {
		t.Fatalf("expected 1248 B IPv6 Nested QUIC packet, got %d", len(pktQuicV6))
	}
	if err := devA.InjectOutbound(ctx, pktQuicV6); err != nil {
		t.Fatal(err)
	}
	recvCtx2, recvCancel2 := context.WithTimeout(ctx, 10*time.Second)
	gotQuicV6, err := devB.ReceiveInbound(recvCtx2)
	recvCancel2()
	if err != nil {
		t.Fatalf("devB.ReceiveInbound(Nested QUIC 1200B): %v", err)
	}
	if !bytes.Equal(gotQuicV6, pktQuicV6) {
		t.Fatalf("Nested QUIC 1200B payload mismatch: got %d bytes, want %d", len(gotQuicV6), len(pktQuicV6))
	}

	// 3. Dynamic TCP MSS clamping on shaped VQUIC (E = 1046 -> IPv4 MSS 1006, IPv6 MSS 986 inserted!).
	synV4 := buildTestIPv4TCPSYN(ipA4, ipB4, 42000, 443, 1460)
	if err := devA.InjectOutbound(ctx, synV4); err != nil {
		t.Fatal(err)
	}
	recvCtx3, recvCancel3 := context.WithTimeout(ctx, 10*time.Second)
	gotSynV4, err := devB.ReceiveInbound(recvCtx3)
	recvCancel3()
	if err != nil {
		t.Fatalf("devB.ReceiveInbound(SYN v4): %v", err)
	}
	if mss4, ok := extractTCPMSS(t, gotSynV4); !ok || mss4 != l3.ShapedMSSIPv4 {
		t.Fatalf("IPv4 SYN clamped MSS = (%d, %v), want (%d, true)", mss4, ok, l3.ShapedMSSIPv4)
	}

	synV6NoMSS := buildTestIPv6TCPSYNNoMSS(ipA6, ipB6, 42001, 443)
	if err := devA.InjectOutbound(ctx, synV6NoMSS); err != nil {
		t.Fatal(err)
	}
	recvCtx4, recvCancel4 := context.WithTimeout(ctx, 10*time.Second)
	gotSynV6, err := devB.ReceiveInbound(recvCtx4)
	recvCancel4()
	if err != nil {
		t.Fatalf("devB.ReceiveInbound(SYN v6): %v", err)
	}
	if mss6, ok := extractTCPMSS(t, gotSynV6); !ok || mss6 != l3.ShapedMSSIPv6 {
		t.Fatalf("IPv6 SYN inserted MSS = (%d, %v), want (%d, true)", mss6, ok, l3.ShapedMSSIPv6)
	}

	// 4. Local ICMPv4 Fragmentation Needed (MTU = 1046) synthesis for oversized DF IPv4 packet.
	oversizedV4 := buildTestIPv4UDP(ipA4, ipB4, 43000, 9000, bytes.Repeat([]byte{0x55}, 1150), true)
	if err := devA.InjectOutbound(ctx, oversizedV4); err != nil {
		t.Fatal(err)
	}
	icmpCtx, icmpCancel := context.WithTimeout(ctx, 5*time.Second)
	gotICMP, err := devA.ReceiveInbound(icmpCtx)
	icmpCancel()
	if err != nil {
		t.Fatalf("expected local ICMPv4 Frag Needed on devA: %v", err)
	}
	icmpInfo, err := l3.Parse(gotICMP)
	if err != nil || icmpInfo.Proto != l3.ProtoICMP || icmpInfo.ICMPType != 3 || icmpInfo.ICMPCode != 4 {
		t.Fatalf("unexpected synthesized ICMPv4: info=%+v err=%v", icmpInfo, err)
	}
	if gotMTU := binary.BigEndian.Uint16(gotICMP[26:28]); gotMTU != l3.ShapedVQUICBudget {
		t.Fatalf("synthesized ICMPv4 Next-Hop MTU = %d, want %d", gotMTU, l3.ShapedVQUICBudget)
	}

	// 5. Direct PingProbe (0x02) over live Cat-5 session.
	pingCtx, pingCancel := context.WithTimeout(ctx, 5*time.Second)
	rtt, err := engA.PingPeer(pingCtx, nodeIDB)
	pingCancel()
	if err != nil {
		t.Fatalf("PingPeer: %v", err)
	}
	if rtt < 0 || rtt > 5*time.Second {
		t.Fatalf("unexpected PingPeer RTT: %v", rtt)
	}

	// 6. Ingress Cryptokey Routing anti-spoofing over live encrypted Cat-5 session:
	// Craft a packet with forged srcIP (10.240.0.99 != A's MeshIP) sealed under A's real Cat-5 session.
	spoofedInner := buildTestIPv4UDP(netip.MustParseAddr("10.240.0.99"), ipB4, 55555, 9000, []byte("spoofed"), true)
	engA.peersMu.RLock()
	peerBEntry := engA.peersByID[nodeIDB]
	engA.peersMu.RUnlock()
	peerBEntry.mu.Lock()
	activeCipher := peerBEntry.active.Cipher
	peerBEntry.mu.Unlock()
	sealedSpoof, _, err := activeCipher.SealFrame(nil, envelope.FrameData, spoofedInner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engA.shards[0].conn.WriteToAddr(sealedSpoof, ivnp.Addr{Hash: destHashB, Port: IVNPDataPort}); err != nil {
		t.Fatal(err)
	}
	spoofDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(spoofDeadline) && engB.Stats().SpoofDrops == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if engB.Stats().SpoofDrops == 0 {
		t.Fatal("expected engB SpoofDrops > 0 for forged peer srcIP")
	}
	if leaked, ok := devB.TryReceiveInbound(); ok {
		t.Fatalf("spoofed packet leaked into devB: %x", leaked)
	}

	// 7. Hitless soft rekeying over port-1 control stream!
	rekeyCtx, rekeyCancel := context.WithTimeout(ctx, 10*time.Second)
	if err := engA.TriggerSoftRekey(rekeyCtx, nodeIDB, nil); err != nil {
		rekeyCancel()
		t.Fatalf("TriggerSoftRekey: %v", err)
	}
	rekeyCancel()
	stAfterRekey, _ := engA.PeerStats(nodeIDB)
	if stAfterRekey.RekeyEpoch != 1 {
		t.Fatalf("RekeyEpoch after soft rekey = %d, want 1", stAfterRekey.RekeyEpoch)
	}
	postRekeyPkt := buildTestIPv4UDP(ipA4, ipB4, 44000, 9000, []byte("post-rekey-ok"), true)
	if err := devA.InjectOutbound(ctx, postRekeyPkt); err != nil {
		t.Fatal(err)
	}
	prCtx, prCancel := context.WithTimeout(ctx, 10*time.Second)
	gotPostRekey, err := devB.ReceiveInbound(prCtx)
	prCancel()
	if err != nil || !bytes.Equal(gotPostRekey, postRekeyPkt) {
		t.Fatalf("post-rekey packet delivery failed: err=%v len=%d", err, len(gotPostRekey))
	}

	// 8. Immediate CRL revocation eviction on engB: UpdatePeerAdmission before
	// DisconnectPeer + wipe Cat-5 keys + evict ConnTrack.
	revCRL := ca.issueCRL(t, 2, []uint64{certA.Serial}, [][16]byte{nodeIDA})
	if err := engB.ApplyCRL(revCRL); err != nil {
		t.Fatalf("engB.ApplyCRL: %v", err)
	}
	if _, exists := engB.PeerStats(nodeIDA); exists {
		t.Fatal("revoked peer A should be evicted from engB peer table")
	}
	if engB.ConnTrack().Len() != 0 {
		t.Fatalf("revoked peer A ConnTrack entries not evicted: len=%d", engB.ConnTrack().Len())
	}

	// Packets sent by revoked peer A must be dropped immediately by engB.
	postRevPkt := buildTestIPv4UDP(ipA4, ipB4, 45000, 9000, []byte("after-revoke-must-drop"), true)
	if err := devA.InjectOutbound(ctx, postRevPkt); err != nil {
		t.Fatal(err)
	}
	dropCtx, dropCancel := context.WithTimeout(ctx, 600*time.Millisecond)
	if leaked, err := devB.ReceiveInbound(dropCtx); err == nil {
		dropCancel()
		t.Fatalf("revoked peer A delivered packet to engB: %x", leaked)
	}
	dropCancel()
}
