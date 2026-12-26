package main

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/localapi"
	"gosuda.org/ivmesh/internal/overlay/ipam"
)

func mustTestTrustBundle(t *testing.T, meshID string, rootPub []byte) *v1alpha1.SignedReplicaTrustBundle {
	t.Helper()
	body, err := proto.Marshal(&v1alpha1.ReplicaTrustBundleBody{
		MeshId:        meshID,
		RootPublicKey: rootPub,
	})
	if err != nil {
		t.Fatalf("marshal trust bundle body: %v", err)
	}
	return &v1alpha1.SignedReplicaTrustBundle{BodyBytes: body}
}

func TestDaemonMultiMeshLocalAPIAndMetrics(t *testing.T) {
	opsRootPub := []byte("real-ops-root-ca-public-key-material-0123456789")
	corpRootPub := []byte("real-corp-root-ca-public-key-material-9876543210")

	cfg := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Metadata:   &v1alpha1.ObjectMeta{Name: "test-node"},
		Spec: &v1alpha1.NodeConfigSpec{
			UserspaceMode:     true,
			StrictCoexistence: true,
			AllowLanAccess:    true,
			LinuxRoutingTable: v1alpha1.DefaultLinuxRoutingTable,
			LinuxFwmark:       v1alpha1.DefaultLinuxFWMark,
			MetricsListenAddr: "127.0.0.1:0",
			Meshes: []*v1alpha1.MeshMount{
				{
					Name:    "ops",
					TunName: "ivm0",
					InlineProfile: &v1alpha1.MeshProfileSpec{
						MeshId:           "mesh-ops",
						IvnpNetId:        107,
						Ipv4Cidr:         "10.240.0.0/16",
						Ipv6Enabled:      true,
						TunMtu:           1280,
						KemSuiteId:       uint32(v1alpha1.KEMSuiteP521MLKEM1024),
						SignSuiteId:      uint32(v1alpha1.SignSuiteMLDSA87Ed448),
						ControlEndpoints: []string{"https://ctrl-1.example.invalid"},
						TrustBundle:      mustTestTrustBundle(t, "mesh-ops", opsRootPub),
					},
				},
				{
					Name:    "corp",
					TunName: "ivm1",
					InlineProfile: &v1alpha1.MeshProfileSpec{
						MeshId:      "mesh-corp",
						IvnpNetId:   108,
						Ipv4Cidr:    "10.241.0.0/16",
						Ipv6Enabled: true,
						TunMtu:      1280,
						KemSuiteId:  uint32(v1alpha1.KEMSuiteX448SNTRUP1277),
						SignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
						TrustBundle: mustTestTrustBundle(t, "mesh-corp", corpRootPub),
					},
				},
			},
		},
	}

	d, err := NewDaemon(cfg, nil)
	if err != nil {
		t.Fatalf("NewDaemon failed: %v", err)
	}

	// Verify real Root CA key derived the expected ULA prefix.
	wantULA, err := ipam.DeriveULAPrefix(opsRootPub, []byte("mesh-ops"))
	if err != nil {
		t.Fatalf("DeriveULAPrefix: %v", err)
	}
	if gotULA := d.meshes["ops"].pool.IPv6Prefix(); gotULA != wantULA {
		t.Fatalf("ops ULA prefix = %s, want %s", gotULA, wantULA)
	}

	tmpDir, err := os.MkdirTemp("", "ivmd-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "d.sock")

	if err := d.Start(sockPath); err != nil {
		t.Fatalf("Daemon.Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = d.Shutdown(ctx)
	}()

	cli := localapi.NewClient(sockPath, "")
	ctx := context.Background()

	st, err := cli.Status(ctx, &v1alpha1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status RPC failed: %v", err)
	}
	if len(st.Meshes) != 2 {
		t.Fatalf("expected 2 mounted meshes, got %d", len(st.Meshes))
	}

	if _, err := cli.Up(ctx, &v1alpha1.UpRequest{Mesh: "ops", ExitNode: "exit-1"}); err != nil {
		t.Fatalf("Up ops with exit node failed: %v", err)
	}
	// Enabling a second global Exit Node on corp must fail via multi-mesh guard!
	if _, err := cli.Up(ctx, &v1alpha1.UpRequest{Mesh: "corp", ExitNode: "exit-2"}); err == nil {
		t.Fatalf("expected second global exit node to be rejected")
	}

	pingResp, err := cli.Ping(ctx, &v1alpha1.PingRequest{Mesh: "ops", Target: "10.240.0.5", Count: 2})
	if err != nil || len(pingResp.Samples) != 2 {
		t.Fatalf("Ping RPC failed: resp=%+v err=%v", pingResp, err)
	}

	ncResp, err := cli.Netcheck(ctx, &v1alpha1.NetcheckRequest{Mesh: "ops"})
	if err != nil || !ncResp.VquicReachable || len(ncResp.ControlEndpoints) != 1 {
		t.Fatalf("Netcheck RPC failed: resp=%+v err=%v", ncResp, err)
	}

	pairResp, err := cli.Pair(ctx, &v1alpha1.PairRequest{Mesh: "ops", LanMdns: true})
	if err != nil || len(pairResp.PairSessionId) != 32 {
		t.Fatalf("Pair RPC failed or session ID < 128 bits: resp=%+v err=%v", pairResp, err)
	}
	confResp, err := cli.PairConfirm(ctx, &v1alpha1.PairConfirmRequest{PairSessionId: pairResp.PairSessionId, Accept: true})
	if err != nil || !confResp.Ok {
		t.Fatalf("PairConfirm RPC failed: resp=%+v err=%v", confResp, err)
	}
	// Confirmed session must be deleted (cannot replay).
	if _, err := cli.PairConfirm(ctx, &v1alpha1.PairConfirmRequest{PairSessionId: pairResp.PairSessionId, Accept: true}); err == nil {
		t.Fatalf("expected confirmed pair session to be deleted and reject replay")
	}

	// Verify loopback Prometheus /metrics endpoint.
	mResp, err := http.Get("http://" + d.MetricsAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	body, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if !strings.Contains(string(body), "ivmesh_meshes_mounted 2") {
		t.Fatalf("unexpected /metrics output:\n%s", string(body))
	}
}

func TestDaemonSecurityHardening(t *testing.T) {
	// 1. Missing TrustBundle root key when IPv6 is enabled without explicit ULA prefix must fail.
	missingRoot := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Spec: &v1alpha1.NodeConfigSpec{
			Meshes: []*v1alpha1.MeshMount{{
				Name:    "ops",
				TunName: "ivm0",
				InlineProfile: &v1alpha1.MeshProfileSpec{
					MeshId:      "mesh-ops",
					Ipv4Cidr:    "10.240.0.0/16",
					Ipv6Enabled: true,
				},
			}},
		},
	}
	if _, err := NewDaemon(missingRoot, nil); err == nil {
		t.Fatal("expected NewDaemon to reject IPv6 mesh missing TrustBundle rootPublicKey and ipv6UlaPrefix")
	}

	// 2. Non-loopback MetricsListenAddr must be rejected.
	badMetrics := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Spec: &v1alpha1.NodeConfigSpec{
			MetricsListenAddr: "0.0.0.0:9090",
		},
	}
	if _, err := NewDaemon(badMetrics, nil); err == nil {
		t.Fatal("expected non-loopback MetricsListenAddr to be rejected")
	}

	// 3. Existing host route overlap detection via hostRoutesFn.
	overlapCfg := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Spec: &v1alpha1.NodeConfigSpec{
			StrictCoexistence: true,
			Meshes: []*v1alpha1.MeshMount{{
				Name:    "ops",
				TunName: "ivm0",
				InlineProfile: &v1alpha1.MeshProfileSpec{
					MeshId:      "mesh-ops",
					Ipv4Cidr:    "10.240.0.0/16",
					Ipv6Enabled: false,
				},
			}},
		},
	}
	_, err := newDaemonWithDeps(overlapCfg, nil, func() ([]ipam.RouteEntry, error) {
		return []ipam.RouteEntry{{
			Interface: "eth0",
			Prefix:    netip.MustParsePrefix("10.240.0.0/16"),
			Source:    "interface",
		}}, nil
	}, time.Now)
	if err == nil {
		t.Fatal("expected coexistence overlap failure against host route 10.240.0.0/16")
	}

	// 4. RoutePriority > MaxInt32 rejected; explicit RoutePriority == 0 vs RoutePriority == 100 succeeds.
	overflowCfg := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Spec: &v1alpha1.NodeConfigSpec{
			Meshes: []*v1alpha1.MeshMount{{
				Name:            "ops",
				TunName:         "ivm0",
				AdvertiseRoutes: []string{"10.42.0.0/16"},
				RoutePriority:   uint32(math.MaxInt32) + 1,
				InlineProfile: &v1alpha1.MeshProfileSpec{
					MeshId:      "mesh-ops",
					Ipv4Cidr:    "10.240.0.0/16",
					Ipv6Enabled: false,
				},
			}},
		},
	}
	if _, err := NewDaemon(overflowCfg, nil); err == nil {
		t.Fatal("expected error for RoutePriority exceeding math.MaxInt32")
	}

	prioZeroVsPos := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Spec: &v1alpha1.NodeConfigSpec{
			Meshes: []*v1alpha1.MeshMount{
				{
					Name:            "ops",
					TunName:         "ivm0",
					AdvertiseRoutes: []string{"10.42.0.0/16"},
					RoutePriority:   0,
					InlineProfile:   &v1alpha1.MeshProfileSpec{MeshId: "m1", Ipv4Cidr: "10.240.0.0/16", Ipv6Enabled: false},
				},
				{
					Name:            "corp",
					TunName:         "ivm1",
					AdvertiseRoutes: []string{"10.42.0.0/16"},
					RoutePriority:   100,
					InlineProfile:   &v1alpha1.MeshProfileSpec{MeshId: "m2", Ipv4Cidr: "10.241.0.0/16", Ipv6Enabled: false},
				},
			},
		},
	}
	if _, err := newDaemonWithDeps(prioZeroVsPos, nil, func() ([]ipam.RouteEntry, error) { return nil, nil }, time.Now); err != nil {
		t.Fatalf("expected explicit RoutePriority=0 vs 100 to succeed, got %v", err)
	}

	// 5. MeshScopes enforcement on empty req.Mesh (Status filtering, Up/Down/Netcheck/Pair denial)
	// and PairConfirm cross-mesh denial.
	now := time.Now()
	scopedCfg := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Spec: &v1alpha1.NodeConfigSpec{
			Meshes: []*v1alpha1.MeshMount{
				{
					Name:          "alpha-secret",
					TunName:       "ivm0",
					AllowedUids:   []uint32{99999},
					InlineProfile: &v1alpha1.MeshProfileSpec{MeshId: "m-alpha", Ipv4Cidr: "10.240.0.0/16", Ipv6Enabled: false, ControlEndpoints: []string{"https://secret.invalid"}},
				},
				{
					Name:          "ops",
					TunName:       "ivm1",
					InlineProfile: &v1alpha1.MeshProfileSpec{MeshId: "m-ops", Ipv4Cidr: "10.241.0.0/16", Ipv6Enabled: false},
				},
			},
		},
	}
	d, err := newDaemonWithDeps(scopedCfg, nil, func() ([]ipam.RouteEntry, error) { return nil, nil }, func() time.Time { return now })
	if err != nil {
		t.Fatalf("newDaemonWithDeps scoped: %v", err)
	}
	// Configure an admin token authorized only for "ops", NOT "alpha-secret".
	d.authPolicy.AllowSameUID = false
	d.authPolicy.AdminTokens = []string{"ops-admin", "alpha-admin"}
	d.authPolicy.MeshScopes["alpha-secret"] = localapi.MeshScope{AllowedTokens: []string{"alpha-admin"}}
	d.authPolicy.MeshScopes["ops"] = localapi.MeshScope{AllowedTokens: []string{"ops-admin"}}

	opsCtx := localapi.WithPeerCred(context.Background(), localapi.PeerCred{Token: "ops-admin"})
	alphaCtx := localapi.WithPeerCred(context.Background(), localapi.PeerCred{Token: "alpha-admin"})

	// Status with empty mesh must filter out alpha-secret for ops-admin.
	st, err := d.Status(opsCtx, &v1alpha1.StatusRequest{})
	if err != nil {
		t.Fatalf("Status for ops-admin: %v", err)
	}
	if len(st.Meshes) != 1 || st.Meshes[0].Mesh != "ops" {
		t.Fatalf("expected Status to return only ops mesh for ops-admin, got %+v", st.Meshes)
	}

	// Empty mesh Up/Down/Netcheck resolves to firstMeshNameLocked ("alpha-secret") and must deny ops-admin.
	if _, err := d.Up(opsCtx, &v1alpha1.UpRequest{}); !localapi.IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for empty-mesh Up targeting alpha-secret, got %v", err)
	}
	if _, err := d.Down(opsCtx, &v1alpha1.DownRequest{}); !localapi.IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for empty-mesh Down targeting alpha-secret, got %v", err)
	}
	if _, err := d.Netcheck(opsCtx, &v1alpha1.NetcheckRequest{}); !localapi.IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for empty-mesh Netcheck targeting alpha-secret, got %v", err)
	}

	// PairConfirm on alpha-secret session must deny ops-admin.
	pResp, err := d.Pair(alphaCtx, &v1alpha1.PairRequest{Mesh: "alpha-secret"})
	if err != nil {
		t.Fatalf("Pair on alpha-secret by alpha-admin: %v", err)
	}
	if _, err := d.PairConfirm(opsCtx, &v1alpha1.PairConfirmRequest{PairSessionId: pResp.PairSessionId, Accept: true}); !localapi.IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for cross-mesh PairConfirm, got %v", err)
	}

	// Pair session expiration and capacity cap.
	now = now.Add(pairSessionTTL + time.Second)
	if _, err := d.PairConfirm(alphaCtx, &v1alpha1.PairConfirmRequest{PairSessionId: pResp.PairSessionId, Accept: true}); err == nil {
		t.Fatal("expected expired pair session to be rejected")
	}
	for i := 0; i < maxPairSessions; i++ {
		if _, err := d.Pair(opsCtx, &v1alpha1.PairRequest{Mesh: "ops"}); err != nil {
			t.Fatalf("Pair %d failed: %v", i, err)
		}
	}
	if _, err := d.Pair(opsCtx, &v1alpha1.PairRequest{Mesh: "ops"}); err == nil {
		t.Fatal("expected error when pairSessions cap is exceeded")
	}
}
