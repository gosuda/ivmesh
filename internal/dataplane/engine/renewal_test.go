package engine

import (
	"context"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	"gosuda.org/ivnp"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/device"
)

func newTestExternalIVNP(t *testing.T, ctx context.Context) (IVNPOptions, *ivnp.Router, *ivnp.Destination, *atomic.Pointer[func(ivnp.PeerRouteInfo)]) {
	t.Helper()
	idA, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idA.ReleaseSensitive)

	bindA := reserveLoopbackUDP(t)
	ivnpOpts := IVNPOptions{
		MeshID:          "mesh-renew",
		NetID:           117,
		PartitionSecret: []byte("renew-secret"),
		Mode:            ModeDirectZeroHop,
		Profile:         ProfileDesktop,
		IsRelay:         true,
		Identity:        idA,
		EnableVQUIC:     true,
		DisableVTLS:     true,
		VQUICBind:       bindA,
		VQUICAdvertised: bindA,
		VQUICSNIs:       []string{"fonts.gstatic.com"},
		PeerAddressPol:  ivnp.PeerAddressPolicyAny,
	}
	routerCfg, err := BuildIVNPRouterConfig(ivnpOpts)
	if err != nil {
		t.Fatalf("BuildIVNPRouterConfig: %v", err)
	}
	router, err := ivnp.NewRouter(ctx, routerCfg)
	if err != nil {
		t.Fatalf("ivnp.NewRouter: %v", err)
	}
	t.Cleanup(func() { _ = router.Close() })

	var pathSwap atomic.Pointer[func(ivnp.PeerRouteInfo)]
	destCfg := BuildIVNPDestinationConfig(ivnpOpts, func(info ivnp.PeerRouteInfo) {
		if fn := pathSwap.Load(); fn != nil {
			(*fn)(info)
		}
	})
	dest, err := router.NewDestination(ctx, destCfg)
	if err != nil {
		t.Fatalf("NewDestination: %v", err)
	}
	t.Cleanup(func() { _ = dest.Close() })
	return ivnpOpts, router, dest, &pathSwap
}

func assertPeerRenewalGuards(t *testing.T, ctx context.Context, eng *Engine, signCert func([16]byte, []byte, [32]byte, string, uint64, int64) *cert.NodeCert, pubB []byte, now int64) {
	t.Helper()
	var idBytesB [16]byte
	idBytesB[0] = 0x22
	var destHashB [32]byte
	destHashB[0] = 0xBB

	certB1 := signCert(idBytesB, pubB, destHashB, "10.240.0.2", 20, now+3600)
	certBRollback := signCert(idBytesB, pubB, destHashB, "10.240.0.2", 19, now+7200)
	certB2 := signCert(idBytesB, pubB, destHashB, "10.240.0.2", 21, now+7200)

	if err := eng.UpsertPeer(ctx, PeerConfig{Cert: certB1}); err != nil {
		t.Fatalf("UpsertPeer initial: %v", err)
	}
	if err := eng.UpsertPeer(ctx, PeerConfig{Cert: certB1}); err != nil {
		t.Fatalf("UpsertPeer idempotent: %v", err)
	}
	if err := eng.UpsertPeer(ctx, PeerConfig{Cert: certBRollback}); err == nil {
		t.Fatal("expected UpsertPeer to reject peer cert serial rollback")
	}
	if err := eng.UpsertPeer(ctx, PeerConfig{Cert: certB2}); err != nil {
		t.Fatalf("UpsertPeer valid renewal: %v", err)
	}
}

func TestEngineExternalIVNPOwnershipAndCertRenewalGuards(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ca := newTestCA(t, "mesh-renew")
	ivnpOpts, router, dest, pathSwap := newTestExternalIVNP(t, ctx)

	s := sign.Default()
	pubA, privA, _ := s.GenerateKey(rand.Reader)
	pubB, _, _ := s.GenerateKey(rand.Reader)
	var idBytesA [16]byte
	idBytesA[0] = 0x11

	now := time.Now().Unix()
	signCert := func(id [16]byte, pub []byte, dh [32]byte, ip string, serial uint64, notAfter int64) *cert.NodeCert {
		nc := &cert.NodeCert{
			MeshID:          "mesh-renew",
			NodeID:          id,
			IdentitySuiteID: s.ID(),
			IdentityPubKey:  pub,
			IVNPDestHash:    dh,
			MeshIPv4:        ip,
			NotBefore:       now - 60,
			NotAfter:        notAfter,
			Serial:          serial,
			KeyEpoch:        1,
		}
		s1, _ := cert.SignNodeCert(rand.Reader, nc, ca.rep1ID, ca.repSuite, ca.rep1Priv)
		s2, _ := cert.SignNodeCert(rand.Reader, nc, ca.rep2ID, ca.repSuite, ca.rep2Priv)
		nc.QuorumSigs = []cert.QuorumSignature{s1, s2}
		return nc
	}

	certA1 := signCert(idBytesA, pubA, [32]byte(dest.Hash()), "10.240.0.1", 10, now+3600)
	certA2 := signCert(idBytesA, pubA, [32]byte(dest.Hash()), "10.240.0.1", 11, now+7200)
	certARollback := signCert(idBytesA, pubA, [32]byte(dest.Hash()), "10.240.0.1", 9, now+7200)

	dev := device.NewChannelPacketDevice("ivm-renew", 1280, 32, device.DesktopBatchSize)
	eng, err := New(ctx, EngineConfig{
		IVNP:           ivnpOpts,
		Router:         router,
		Destination:    dest,
		PathChangeSwap: pathSwap,
		Device:         dev,
		Handshake: handshake.Config{
			MeshID:         "mesh-renew",
			KEMSuiteID:     kem.SuiteP521MLKEM1024,
			PreferredAEADs: []uint16{aead.SuiteAES256GCM},
			LocalCert:      certA1,
			LocalPrivKey:   privA,
			TrustBundle:    ca.trustBundle,
		},
		Policy: acl.DefaultDenyPolicy(),
	})
	if err != nil {
		t.Fatalf("engine.New external IVNP: %v", err)
	}
	if pathSwap.Load() == nil {
		t.Fatal("expected PathChangeSwap to be populated by engine.New")
	}

	if err := eng.UpdateLocalCert(certARollback); err == nil {
		t.Fatal("expected UpdateLocalCert to reject rolled-back serial")
	}
	if err := eng.UpdateLocalCert(certA2); err != nil {
		t.Fatalf("UpdateLocalCert valid renewal: %v", err)
	}
	if eng.LocalCert().Serial != 11 {
		t.Fatalf("LocalCert.Serial = %d, want 11", eng.LocalCert().Serial)
	}

	assertPeerRenewalGuards(t, ctx, eng, signCert, pubB, now)

	if err := eng.Close(); err != nil {
		t.Fatalf("eng.Close: %v", err)
	}
	if pathSwap.Load() != nil {
		t.Fatal("expected PathChangeSwap cleared on Engine.Close")
	}
	if _, err := router.ExportLocalRouterInfo(IVNPNetworkHandle); err != nil {
		t.Fatalf("external router unexpectedly closed by Engine.Close: %v", err)
	}
}

func TestPeerAddressPolicyAnyTrigger(t *testing.T) {
	// Public advertised address with private bind MUST keep PeerAddressPolicyDefault.
	pubProf := &v1alpha1.MeshProfileSpec{
		MeshId: "m-pub",
		Veil: &v1alpha1.VeilTransportSpec{
			VtlsBindAddr:       "10.0.1.5:443",
			VtlsAdvertisedAddr: "203.0.113.10:443",
		},
	}
	optsPub, err := IVNPOptionsFromMeshProfile(pubProf)
	if err != nil {
		t.Fatalf("IVNPOptionsFromMeshProfile pub: %v", err)
	}
	if optsPub.PeerAddressPol != ivnp.PeerAddressPolicyDefault {
		t.Fatalf("public advertised addr should keep PeerAddressPolicyDefault, got %v", optsPub.PeerAddressPol)
	}

	// Loopback advertised address MUST enable PeerAddressPolicyAny.
	locProf := &v1alpha1.MeshProfileSpec{
		MeshId: "m-loc",
		Veil: &v1alpha1.VeilTransportSpec{
			VtlsBindAddr:       "127.0.0.1:0",
			VtlsAdvertisedAddr: "127.0.0.1:4443",
		},
	}
	optsLoc, err := IVNPOptionsFromMeshProfile(locProf)
	if err != nil {
		t.Fatalf("IVNPOptionsFromMeshProfile loc: %v", err)
	}
	if optsLoc.PeerAddressPol != ivnp.PeerAddressPolicyAny {
		t.Fatalf("loopback advertised addr should enable PeerAddressPolicyAny, got %v", optsLoc.PeerAddressPol)
	}

	// Unspecified 0.0.0.0 bind without private advertised addr MUST keep PeerAddressPolicyDefault.
	unspecProf := &v1alpha1.MeshProfileSpec{
		MeshId: "m-unspec",
		Veil: &v1alpha1.VeilTransportSpec{
			VtlsBindAddr: "0.0.0.0:443",
		},
	}
	optsUnspec, err := IVNPOptionsFromMeshProfile(unspecProf)
	if err != nil {
		t.Fatalf("IVNPOptionsFromMeshProfile unspec: %v", err)
	}
	if optsUnspec.PeerAddressPol != ivnp.PeerAddressPolicyDefault {
		t.Fatalf("0.0.0.0 bind without private adv should keep PeerAddressPolicyDefault, got %v", optsUnspec.PeerAddressPol)
	}
}
