package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"gosuda.org/ivnp"
	"gosuda.org/ivnp/veil"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/sign"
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

type testNodeCertSpec struct {
	nodeID   [16]byte
	destHash ivnp.Hash
	ipv4     string
	ipv6     string
	tags     []string
	serial   uint64
}

func (ca *testCA) issueNodeCert(t *testing.T, spec testNodeCertSpec) (*cert.NodeCert, []byte) {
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

func buildTestIPv4UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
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
	assertDesktopIVNPPreset(t)
	assertMobileIVNPPreset(t)
	assertCoDelStagingAndRateLimiter(t)
}

func assertDesktopIVNPPreset(t *testing.T) {
	t.Helper()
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
	if !nc.NetDB.DisableBucketSubnetQuota || nc.NetDB.MinRouters != 2 || nc.NetDB.RouterInfoFloodfillK != 2 || nc.PartitionKey == ([32]byte{}) {
		t.Fatalf("unexpected NetDBConfig or zero PartitionKey: %+v", nc.NetDB)
	}
	if deskCfg.Limits != DesktopRouterLimits() {
		t.Fatalf("desktop limits mismatch: %+v", deskCfg.Limits)
	}
}

func assertMobileIVNPPreset(t *testing.T) {
	t.Helper()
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
	mobDest := BuildIVNPDestinationConfig(IVNPOptions{Mode: ModeClientOutboundOnly, Profile: ProfileMobile}, nil)
	if mobCfg.Limits != MobileRouterLimits() || mobDest.Tunnels.Path.Mode != ivnp.PathDirectOutbound || mobDest.PacketQueue != MobilePacketQueue() {
		t.Fatalf("mobile limits/dest config mismatch: limits=%+v path=%v pq=%+v", mobCfg.Limits, mobDest.Tunnels.Path, mobDest.PacketQueue)
	}
}

func assertCoDelStagingAndRateLimiter(t *testing.T) {
	t.Helper()
	q := NewCoDelQueue(4)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	q.now = func() time.Time { return now }
	for i := range 6 {
		q.Enqueue([]byte{byte(i)})
	}
	if q.Len() != 4 || q.OverflowDrops() != 2 {
		t.Fatalf("CoDel bounded cap: len=%d overflow=%d", q.Len(), q.OverflowDrops())
	}
	now = now.Add(20 * time.Millisecond)
	_, _ = q.Dequeue()
	now = now.Add(150 * time.Millisecond)
	_, _ = q.Dequeue()
	if q.CoDelDrops() == 0 {
		t.Fatal("expected CoDel sojourn drop under sustained standing queue")
	}

	sq := NewStagingQueue(16)
	for i := range 20 {
		sq.Push([]byte{byte(i)})
	}
	flushed := sq.FlushAll()
	if sq.Drops() != 4 || len(flushed) != 16 || flushed[0][0] != 4 || flushed[15][0] != 19 {
		t.Fatalf("StagingQueue unexpected state: drops=%d len=%d", sq.Drops(), len(flushed))
	}

	rl := NewHandshakeRateLimiter(time.Second)
	rl.now = func() time.Time { return now }
	if !rl.Allow() || rl.Allow() {
		t.Fatal("rate limiter should allow first and reject immediate second")
	}
	now = now.Add(time.Second)
	if !rl.Allow() {
		t.Fatal("Allow after 1s should succeed")
	}
}

func TestIVNPOptionsFromMeshProfileAndControlSpec(t *testing.T) {
	assertIVNPOptionsFromMeshProfile(t)
	assertIVNPOptionsFromMeshProfileErrors(t)
	assertIVNPOptionsFromControlSpec(t)
	assertIVNPOptionsFromControlIPv6Binds(t)
}

func assertIVNPOptionsFromMeshProfile(t *testing.T) {
	t.Helper()
	prof := &v1alpha1.MeshProfileSpec{
		MeshId:          "prod-mesh",
		IvnpNetId:       112,
		PartitionSecret: []byte("mesh-secret"),
		BootstrapRelays: []*v1alpha1.BootstrapPeer{
			{Name: "relay-1", RouterInfoWire: []byte{0x01, 0x02}},
			{Name: "relay-2", RouterInfoWire: []byte{0x03, 0x04}},
		},
		Veil: &v1alpha1.VeilTransportSpec{
			VtlsBindAddr:        "0.0.0.0:443",
			VquicBindAddr:       "0.0.0.0:8443",
			VtlsAdvertisedAddr:  "203.0.113.10:443",
			VquicAdvertisedAddr: "203.0.113.10:8443",
			VtlsSnis:            []string{"cdn.example.net"},
			VquicSnis:           []string{"quic.example.net"},
			VtlsFallbackAddr:    "example.com:443",
			VquicFallbackAddr:   "example.org:443",
			DisableAutoPin:      true,
			AllowMitmBypass:     true,
			ShortId:             "a1b2c3d4",
			SniClasses:          []string{"update-apple", "web-assets"},
			DeniedProviders:     []string{"apple", "microsoft", "google", "cloudflare", "fastly", "aws-vendor", "oss"},
			SharePort:           true,
		},
	}

	opts, err := IVNPOptionsFromMeshProfile(prof)
	if err != nil {
		t.Fatalf("IVNPOptionsFromMeshProfile: %v", err)
	}
	wantClasses := veil.SNIClassUpdateApple | veil.SNIClassWebAssets
	wantDenied := veil.SNIProviderApple | veil.SNIProviderMicrosoft | veil.SNIProviderGoogle |
		veil.SNIProviderCloudflare | veil.SNIProviderFastly | veil.SNIProviderAWSVendor | veil.SNIProviderOSS
	if opts.MeshID != "prod-mesh" || opts.NetID != 112 || opts.RelayCount != 2 || len(opts.BootstrapRouterInfos) != 2 {
		t.Fatalf("unexpected base mesh opts: %+v", opts)
	}
	if opts.SNIClasses != wantClasses || opts.DeniedProviders != wantDenied {
		t.Fatalf("SNI masks mismatch: classes=%v want %v; denied=%v want %v", opts.SNIClasses, wantClasses, opts.DeniedProviders, wantDenied)
	}
	if opts.VTLSFallbackAddr != "example.com:443" || opts.VQUICFallbackAddr != "example.org:443" || opts.ShortID != "a1b2c3d4" || !opts.DisableAutoPin || !opts.AllowMITMBypass || !opts.SharePort {
		t.Fatalf("Veil knobs mismatch: %+v", opts)
	}
	assertRouterConfigVeilPropagation(t, opts, wantClasses, wantDenied)
}

func assertRouterConfigVeilPropagation(t *testing.T, opts IVNPOptions, wantClasses veil.SNIClassMask, wantDenied veil.SNIProviderMask) {
	t.Helper()
	rcfg, err := BuildIVNPRouterConfig(opts)
	if err != nil {
		t.Fatalf("BuildIVNPRouterConfig: %v", err)
	}
	nc := rcfg.Networks[0]
	if nc.VTLS.FallbackAddr != "example.com:443" || nc.VQUIC.FallbackAddr != "example.org:443" {
		t.Fatalf("fallback addrs not wired: vtls=%q vquic=%q", nc.VTLS.FallbackAddr, nc.VQUIC.FallbackAddr)
	}
	if !nc.VTLS.AllowMITMBypass || !nc.VQUIC.AllowMITMBypass || !nc.VTLS.DisableAutoPin || !nc.VQUIC.DisableAutoPin {
		t.Fatalf("AllowMITMBypass/DisableAutoPin not wired: vtls=%+v vquic=%+v", nc.VTLS, nc.VQUIC)
	}
	if nc.VTLS.ShortID != "a1b2c3d4" || nc.VQUIC.ShortID != "a1b2c3d4" {
		t.Fatalf("ShortID not wired: vtls=%q vquic=%q", nc.VTLS.ShortID, nc.VQUIC.ShortID)
	}
	if nc.VTLS.SNIClasses != wantClasses || nc.VQUIC.SNIClasses != wantClasses || nc.VTLS.DeniedProviders != wantDenied || nc.VQUIC.DeniedProviders != wantDenied {
		t.Fatalf("SNIClasses/DeniedProviders not wired onto both transports")
	}
}

func assertIVNPOptionsFromMeshProfileErrors(t *testing.T) {
	t.Helper()
	orTop, err := IVNPOptionsFromMeshProfile(&v1alpha1.MeshProfileSpec{
		MeshId: "or-top", DisableVquic: true, DisableRecordPadding: true, Veil: &v1alpha1.VeilTransportSpec{},
	})
	if err != nil || !orTop.DisableVQUIC || !orTop.DisableRecordPadding {
		t.Fatalf("logical-OR top-level flags failed: opts=%+v err=%v", orTop, err)
	}
	orNested, err := IVNPOptionsFromMeshProfile(&v1alpha1.MeshProfileSpec{
		MeshId: "or-nested", Veil: &v1alpha1.VeilTransportSpec{DisableVquic: true, DisableRecordPadding: true},
	})
	if err != nil || !orNested.DisableVQUIC || !orNested.DisableRecordPadding {
		t.Fatalf("logical-OR nested Veil flags failed: opts=%+v err=%v", orNested, err)
	}

	invalidSpecs := []*v1alpha1.MeshProfileSpec{
		nil,
		{MeshId: "both-off", DisableVquic: true, Veil: &v1alpha1.VeilTransportSpec{DisableVtls: true}},
		{MeshId: "bad-class", Veil: &v1alpha1.VeilTransportSpec{SniClasses: []string{" "}}},
		{MeshId: "bad-provider", Veil: &v1alpha1.VeilTransportSpec{DeniedProviders: []string{"unknown-cdn"}}},
	}
	for i, spec := range invalidSpecs {
		if _, err := IVNPOptionsFromMeshProfile(spec); err == nil {
			t.Fatalf("invalid MeshProfileSpec case %d unexpectedly succeeded", i)
		}
	}
}

func assertIVNPOptionsFromControlSpec(t *testing.T) {
	t.Helper()
	assertControlPartialBindOptions(t)
	assertControlSingleTransportOptions(t)
}

func assertControlPartialBindOptions(t *testing.T) {
	t.Helper()
	ctrlBase := &v1alpha1.ControlServerSpec{
		ClusterId:           42,
		DataDir:             filepath.Join("var", "lib", "ivmesh-ctrl"),
		IvnpPartitionSecret: []byte("ctrl-secret"),
		IvnpBootstrapPeers:  []*v1alpha1.BootstrapPeer{{Name: "seed-1", RouterInfoWire: []byte{0xaa, 0xbb}}},
		Veil: &v1alpha1.VeilTransportSpec{
			VtlsBindAddr: "127.0.0.1:4443", VtlsFallbackAddr: "127.0.0.1:8443",
			SniClasses: []string{"default"}, DeniedProviders: []string{"cloudflare"},
		},
	}
	ctrlOpts, err := IVNPOptionsFromControlSpec(ctrlBase)
	if err != nil {
		t.Fatalf("IVNPOptionsFromControlSpec(partial bind): %v", err)
	}
	wantStateDir := filepath.Join("var", "lib", "ivmesh-ctrl", "ivnp")
	if ctrlOpts.MeshID != "cluster-42" || ctrlOpts.StateDir != wantStateDir {
		t.Fatalf("control mesh/stateDir mismatch: mesh=%q stateDir=%q", ctrlOpts.MeshID, ctrlOpts.StateDir)
	}
	if ctrlOpts.VTLSBind != netip.MustParseAddrPort("127.0.0.1:4443") || ctrlOpts.VQUICBind != netip.MustParseAddrPort("0.0.0.0:0") {
		t.Fatalf("unexpected partial binds: vtls=%v vquic=%v", ctrlOpts.VTLSBind, ctrlOpts.VQUICBind)
	}
	if ctrlOpts.Mode != ModeDedicatedDirectFirst || ctrlOpts.IsRelay || len(ctrlOpts.BootstrapRouterInfos) != 1 {
		t.Fatalf("unexpected control mode/bootstrap: %+v", ctrlOpts)
	}
	if _, err := BuildIVNPRouterConfig(ctrlOpts); err != nil {
		t.Fatalf("BuildIVNPRouterConfig(ctrlOpts): %v", err)
	}
}

func assertControlSingleTransportOptions(t *testing.T) {
	t.Helper()
	ctrlQuicOnlyBind, err := IVNPOptionsFromControlSpec(&v1alpha1.ControlServerSpec{
		ClusterId: 7, IvnpMeshId: "custom-ctrl-mesh", IvnpPartitionSecret: []byte("ctrl-secret"),
		Veil: &v1alpha1.VeilTransportSpec{VquicBindAddr: "127.0.0.1:5555"},
	})
	if err != nil || ctrlQuicOnlyBind.MeshID != "custom-ctrl-mesh" || ctrlQuicOnlyBind.StateDir != "" ||
		ctrlQuicOnlyBind.VTLSBind != netip.MustParseAddrPort("0.0.0.0:0") || ctrlQuicOnlyBind.VQUICBind != netip.MustParseAddrPort("127.0.0.1:5555") {
		t.Fatalf("quic-explicit control opts mismatch: opts=%+v err=%v", ctrlQuicOnlyBind, err)
	}

	ctrlVTLSOnly, err := IVNPOptionsFromControlSpec(&v1alpha1.ControlServerSpec{
		ClusterId: 8, IvnpPartitionSecret: []byte("ctrl-secret"),
		Veil: &v1alpha1.VeilTransportSpec{DisableVquic: true},
	})
	if err != nil || ctrlVTLSOnly.VTLSBind != netip.MustParseAddrPort("0.0.0.0:0") || ctrlVTLSOnly.VQUICBind.IsValid() {
		t.Fatalf("vtls-only binds unexpected: opts=%+v err=%v", ctrlVTLSOnly, err)
	}
}

func assertIVNPOptionsFromControlIPv6Binds(t *testing.T) {
	t.Helper()
	ctrlIPv6Adv, err := IVNPOptionsFromControlSpec(&v1alpha1.ControlServerSpec{
		ClusterId: 9, IvnpPartitionSecret: []byte("ctrl-secret"),
		Veil: &v1alpha1.VeilTransportSpec{
			VtlsAdvertisedAddr: "[2001:db8::10]:443", VquicAdvertisedAddr: "203.0.113.20:8443",
		},
	})
	if err != nil {
		t.Fatalf("IVNPOptionsFromControlSpec(ipv6 advertised): %v", err)
	}
	if ctrlIPv6Adv.VTLSBind != netip.MustParseAddrPort("[::]:0") || ctrlIPv6Adv.VQUICBind != netip.MustParseAddrPort("0.0.0.0:0") {
		t.Fatalf("default binds mismatch: vtls=%v vquic=%v", ctrlIPv6Adv.VTLSBind, ctrlIPv6Adv.VQUICBind)
	}

	rcfgIPv6, err := BuildIVNPRouterConfig(IVNPOptions{
		MeshID: "ipv6-default-bind", NetID: 114, PartitionSecret: []byte("secret"), Mode: ModeDedicatedDirectFirst,
		VTLSAdvertised: netip.MustParseAddrPort("[2001:db8::1]:443"), VQUICAdvertised: netip.MustParseAddrPort("[::1]:8443"),
	})
	if err != nil {
		t.Fatalf("BuildIVNPRouterConfig(ipv6 advertised): %v", err)
	}
	ncIPv6 := rcfgIPv6.Networks[0]
	if ncIPv6.VTLS.Bind != netip.MustParseAddrPort("[::]:0") || ncIPv6.VQUIC.Bind != netip.MustParseAddrPort("[::]:0") {
		t.Fatalf("BuildIVNPRouterConfig IPv6 default binds mismatch: vtls=%v vquic=%v", ncIPv6.VTLS.Bind, ncIPv6.VQUIC.Bind)
	}

	if _, err := IVNPOptionsFromControlSpec(nil); err == nil {
		t.Fatal("expected error for nil ControlServerSpec")
	}
	if _, err := IVNPOptionsFromControlSpec(&v1alpha1.ControlServerSpec{ClusterId: 1}); err == nil {
		t.Fatal("expected error for empty ivnp_partition_secret")
	}
}

type twoNodeLoopbackEnv struct {
	ca        *testCA
	engA      *Engine
	engB      *Engine
	devA      *device.ChannelPacketDevice
	devB      *device.ChannelPacketDevice
	nodeIDA   [16]byte
	nodeIDB   [16]byte
	certA     *cert.NodeCert
	destHashB ivnp.Hash
	ipA4      netip.Addr
	ipB4      netip.Addr
	ipA6      netip.Addr
	ipB6      netip.Addr
}

func setupTwoNodeLoopbackEnv(t *testing.T, ctx context.Context) *twoNodeLoopbackEnv {
	t.Helper()
	const meshID = "mesh-live-test"
	const netID uint32 = 109

	fxA := newSingleEngineFixture(t, singleEngineSpec{meshID: meshID, netID: netID, nodeID: [16]byte{0x01, 0x02, 0x03, 0x04}, ipv4: "10.240.0.10", ipv6: "fd11:2233:4455::10"})
	fxB := newSingleEngineFixture(t, singleEngineSpec{meshID: meshID, netID: netID, nodeID: [16]byte{0x09, 0x0a, 0x0b, 0x0c}, ipv4: "10.240.0.20", ipv6: "fd11:2233:4455::20", ca: fxA.ca})

	if err := fxA.eng.UpsertPeer(ctx, PeerConfig{Cert: fxB.cert, Endpoints: fxB.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatalf("engA.UpsertPeer(B): %v", err)
	}
	if err := fxB.eng.UpsertPeer(ctx, PeerConfig{Cert: fxA.cert, Endpoints: fxA.makeSignedEndpoints(t, 1, nil)}); err != nil {
		t.Fatalf("engB.UpsertPeer(A): %v", err)
	}
	if err := fxA.eng.WaitReady(ctx); err != nil {
		t.Fatalf("engA.WaitReady: %v", err)
	}
	if err := fxB.eng.WaitReady(ctx); err != nil {
		t.Fatalf("engB.WaitReady: %v", err)
	}

	return &twoNodeLoopbackEnv{
		ca:        fxA.ca,
		engA:      fxA.eng,
		engB:      fxB.eng,
		devA:      fxA.dev,
		devB:      fxB.dev,
		nodeIDA:   fxA.nodeID,
		nodeIDB:   fxB.nodeID,
		certA:     fxA.cert,
		destHashB: ivnp.Hash(fxB.id.Hash()),
		ipA4:      netip.MustParseAddr("10.240.0.10"),
		ipB4:      netip.MustParseAddr("10.240.0.20"),
		ipA6:      netip.MustParseAddr("fd11:2233:4455::10"),
		ipB6:      netip.MustParseAddr("fd11:2233:4455::20"),
	}
}

func TestLiveLoopbackTwoNodeIVNPTunnelEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	env := setupTwoNodeLoopbackEnv(t, ctx)
	assertTwoNodeIPv4AndNestedQUIC(t, ctx, env)
	assertTwoNodeMSSAndICMPFrag(t, ctx, env)
	assertTwoNodePingAndSpoofDrop(t, ctx, env)
	assertTwoNodeSoftRekeyAndRevocation(t, ctx, env)
}

func assertTwoNodeIPv4AndNestedQUIC(t *testing.T, ctx context.Context, env *twoNodeLoopbackEnv) {
	t.Helper()
	pktV4 := buildTestIPv4UDP(env.ipA4, env.ipB4, 41000, 9000, []byte("cat5-encrypted-ipv4-tunnel-payload"))
	if err := env.devA.InjectOutbound(ctx, pktV4); err != nil {
		t.Fatal(err)
	}
	recvCtx, recvCancel := context.WithTimeout(ctx, 20*time.Second)
	gotV4, err := env.devB.ReceiveInbound(recvCtx)
	recvCancel()
	if err != nil || !bytes.Equal(gotV4, pktV4) {
		stA, _ := env.engA.PeerStats(env.nodeIDB)
		stB, _ := env.engB.PeerStats(env.nodeIDA)
		t.Fatalf("devB.ReceiveInbound(v4): err=%v len=%d/%d\nengA.Stats=%+v engB.Stats=%+v\nstA=%+v\nstB=%+v",
			err, len(gotV4), len(pktV4), env.engA.Stats(), env.engB.Stats(), stA, stB)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := env.engA.PeerStats(env.nodeIDB); ok && st.Path.EffectiveBudget == l3.ShapedVQUICBudget {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if stA, _ := env.engA.PeerStats(env.nodeIDB); stA.Path.EffectiveBudget != l3.ShapedVQUICBudget {
		t.Fatalf("expected shaped VQUIC EffectiveBudget=%d, got %+v", l3.ShapedVQUICBudget, stA.Path)
	}

	quicInitial := bytes.Repeat([]byte{0xc3, 0x00, 0x00, 0x00, 0x01}, 240)
	pktQuicV6 := buildTestIPv6UDP(env.ipA6, env.ipB6, 51000, 443, quicInitial)
	if len(pktQuicV6) != 1248 {
		t.Fatalf("expected 1248 B IPv6 Nested QUIC packet, got %d", len(pktQuicV6))
	}
	if err := env.devA.InjectOutbound(ctx, pktQuicV6); err != nil {
		t.Fatal(err)
	}
	recvCtx2, recvCancel2 := context.WithTimeout(ctx, 10*time.Second)
	gotQuicV6, err := env.devB.ReceiveInbound(recvCtx2)
	recvCancel2()
	if err != nil || !bytes.Equal(gotQuicV6, pktQuicV6) {
		t.Fatalf("Nested QUIC 1200B delivery failed: err=%v len=%d/%d", err, len(gotQuicV6), len(pktQuicV6))
	}
}

func assertTwoNodeMSSAndICMPFrag(t *testing.T, ctx context.Context, env *twoNodeLoopbackEnv) {
	t.Helper()
	assertTwoNodeTCPMSSClamping(t, ctx, env)
	assertTwoNodeICMPv4FragNeeded(t, ctx, env)
}

func assertTwoNodeTCPMSSClamping(t *testing.T, ctx context.Context, env *twoNodeLoopbackEnv) {
	t.Helper()
	synV4 := buildTestIPv4TCPSYN(env.ipA4, env.ipB4, 42000, 443, 1460)
	if err := env.devA.InjectOutbound(ctx, synV4); err != nil {
		t.Fatal(err)
	}
	recvCtx3, recvCancel3 := context.WithTimeout(ctx, 10*time.Second)
	gotSynV4, err := env.devB.ReceiveInbound(recvCtx3)
	recvCancel3()
	if err != nil {
		t.Fatalf("devB.ReceiveInbound(SYN v4): %v", err)
	}
	if mss4, ok := extractTCPMSS(t, gotSynV4); !ok || mss4 != l3.ShapedMSSIPv4 {
		t.Fatalf("IPv4 SYN clamped MSS = (%d, %v), want (%d, true)", mss4, ok, l3.ShapedMSSIPv4)
	}

	synV6NoMSS := buildTestIPv6TCPSYNNoMSS(env.ipA6, env.ipB6, 42001, 443)
	if err := env.devA.InjectOutbound(ctx, synV6NoMSS); err != nil {
		t.Fatal(err)
	}
	recvCtx4, recvCancel4 := context.WithTimeout(ctx, 10*time.Second)
	gotSynV6, err := env.devB.ReceiveInbound(recvCtx4)
	recvCancel4()
	if err != nil {
		t.Fatalf("devB.ReceiveInbound(SYN v6): %v", err)
	}
	if mss6, ok := extractTCPMSS(t, gotSynV6); !ok || mss6 != l3.ShapedMSSIPv6 {
		t.Fatalf("IPv6 SYN inserted MSS = (%d, %v), want (%d, true)", mss6, ok, l3.ShapedMSSIPv6)
	}
}

func assertTwoNodeICMPv4FragNeeded(t *testing.T, ctx context.Context, env *twoNodeLoopbackEnv) {
	t.Helper()
	oversizedV4 := buildTestIPv4UDP(env.ipA4, env.ipB4, 43000, 9000, bytes.Repeat([]byte{0x55}, 1150))
	if err := env.devA.InjectOutbound(ctx, oversizedV4); err != nil {
		t.Fatal(err)
	}
	icmpCtx, icmpCancel := context.WithTimeout(ctx, 5*time.Second)
	gotICMP, err := env.devA.ReceiveInbound(icmpCtx)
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
}

func assertTwoNodePingAndSpoofDrop(t *testing.T, ctx context.Context, env *twoNodeLoopbackEnv) {
	t.Helper()
	pingCtx, pingCancel := context.WithTimeout(ctx, 5*time.Second)
	rtt, err := env.engA.PingPeer(pingCtx, env.nodeIDB)
	pingCancel()
	if err != nil || rtt < 0 || rtt > 5*time.Second {
		t.Fatalf("PingPeer failed or invalid RTT: rtt=%v err=%v", rtt, err)
	}

	spoofedInner := buildTestIPv4UDP(netip.MustParseAddr("10.240.0.99"), env.ipB4, 55555, 9000, []byte("spoofed"))
	env.engA.peersMu.RLock()
	peerBEntry := env.engA.peersByID[env.nodeIDB]
	env.engA.peersMu.RUnlock()
	peerBEntry.mu.Lock()
	activeCipher := peerBEntry.active.Cipher
	peerBEntry.mu.Unlock()
	sealedSpoof, _, err := activeCipher.SealFrame(nil, envelope.FrameData, spoofedInner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.engA.shards[0].conn.WriteToAddr(sealedSpoof, ivnp.Addr{Hash: env.destHashB, Port: IVNPDataPort}); err != nil {
		t.Fatal(err)
	}
	spoofDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(spoofDeadline) && env.engB.Stats().SpoofDrops == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if env.engB.Stats().SpoofDrops == 0 {
		t.Fatal("expected engB SpoofDrops > 0 for forged peer srcIP")
	}
	if leaked, ok := env.devB.TryReceiveInbound(); ok {
		t.Fatalf("spoofed packet leaked into devB: %x", leaked)
	}
}

func assertTwoNodeSoftRekeyAndRevocation(t *testing.T, ctx context.Context, env *twoNodeLoopbackEnv) {
	t.Helper()
	rekeyCtx, rekeyCancel := context.WithTimeout(ctx, 10*time.Second)
	if err := env.engA.TriggerSoftRekey(rekeyCtx, env.nodeIDB, nil); err != nil {
		rekeyCancel()
		t.Fatalf("TriggerSoftRekey: %v", err)
	}
	rekeyCancel()
	if stAfterRekey, _ := env.engA.PeerStats(env.nodeIDB); stAfterRekey.RekeyEpoch != 1 {
		t.Fatalf("RekeyEpoch after soft rekey = %d, want 1", stAfterRekey.RekeyEpoch)
	}
	postRekeyPkt := buildTestIPv4UDP(env.ipA4, env.ipB4, 44000, 9000, []byte("post-rekey-ok"))
	if err := env.devA.InjectOutbound(ctx, postRekeyPkt); err != nil {
		t.Fatal(err)
	}
	prCtx, prCancel := context.WithTimeout(ctx, 10*time.Second)
	gotPostRekey, err := env.devB.ReceiveInbound(prCtx)
	prCancel()
	if err != nil || !bytes.Equal(gotPostRekey, postRekeyPkt) {
		t.Fatalf("post-rekey packet delivery failed: err=%v len=%d", err, len(gotPostRekey))
	}

	revCRL := env.ca.issueCRL(t, 2, []uint64{env.certA.Serial}, [][16]byte{env.nodeIDA})
	if err := env.engB.ApplyCRL(revCRL); err != nil {
		t.Fatalf("engB.ApplyCRL: %v", err)
	}
	if _, exists := env.engB.PeerStats(env.nodeIDA); exists || env.engB.ConnTrack().Len() != 0 {
		t.Fatalf("revoked peer A not fully evicted: exists=%v ctLen=%d", exists, env.engB.ConnTrack().Len())
	}

	postRevPkt := buildTestIPv4UDP(env.ipA4, env.ipB4, 45000, 9000, []byte("after-revoke-must-drop"))
	if err := env.devA.InjectOutbound(ctx, postRevPkt); err != nil {
		t.Fatal(err)
	}
	dropCtx, dropCancel := context.WithTimeout(ctx, 600*time.Millisecond)
	if leaked, err := env.devB.ReceiveInbound(dropCtx); err == nil {
		dropCancel()
		t.Fatalf("revoked peer A delivered packet to engB: %x", leaked)
	}
	dropCancel()
}
