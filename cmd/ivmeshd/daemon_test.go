package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"math"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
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

func testMultiMeshNodeConfig(t *testing.T, opsRootPub, corpRootPub []byte) *v1alpha1.NodeConfig {
	t.Helper()
	return &v1alpha1.NodeConfig{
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
}

func assertDaemonPairAndMetrics(t *testing.T, cli *localapi.Client, metricsAddr string) {
	t.Helper()
	ctx := context.Background()

	pairResp, err := cli.Pair(ctx, &v1alpha1.PairRequest{Mesh: "ops", LanMdns: true})
	if err != nil || len(pairResp.PairSessionId) != 32 {
		t.Fatalf("Pair RPC failed or session ID < 128 bits: resp=%+v err=%v", pairResp, err)
	}
	confResp, err := cli.PairConfirm(ctx, &v1alpha1.PairConfirmRequest{PairSessionId: pairResp.PairSessionId, Accept: true})
	if err != nil || !confResp.Ok {
		t.Fatalf("PairConfirm RPC failed: resp=%+v err=%v", confResp, err)
	}
	if _, err := cli.PairConfirm(ctx, &v1alpha1.PairConfirmRequest{PairSessionId: pairResp.PairSessionId, Accept: true}); err == nil {
		t.Fatalf("expected confirmed pair session to be deleted and reject replay")
	}

	mResp, err := http.Get("http://" + metricsAddr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	body, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if !strings.Contains(string(body), "ivmesh_meshes_mounted 2") {
		t.Fatalf("unexpected /metrics output:\n%s", string(body))
	}
}

func assertDaemonRPCsAndMetrics(t *testing.T, cli *localapi.Client, metricsAddr string) {
	t.Helper()
	ctx := context.Background()

	st, err := cli.Status(ctx, &v1alpha1.StatusRequest{})
	if err != nil || len(st.Meshes) != 2 {
		t.Fatalf("Status RPC failed: meshes=%d err=%v", len(st.GetMeshes()), err)
	}
	if _, err := cli.Up(ctx, &v1alpha1.UpRequest{Mesh: "ops", ExitNode: "exit-1"}); err != nil {
		t.Fatalf("Up ops with exit node failed: %v", err)
	}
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
	assertDaemonPairAndMetrics(t, cli, metricsAddr)
}

func TestDaemonMultiMeshLocalAPIAndMetrics(t *testing.T) {
	opsRootPub := []byte("real-ops-root-ca-public-key-material-0123456789")
	corpRootPub := []byte("real-corp-root-ca-public-key-material-9876543210")

	d, err := NewDaemon(testMultiMeshNodeConfig(t, opsRootPub, corpRootPub), nil)
	if err != nil {
		t.Fatalf("NewDaemon failed: %v", err)
	}

	wantULA, err := ipam.DeriveULAPrefix(opsRootPub, []byte("mesh-ops"))
	if err != nil {
		t.Fatalf("DeriveULAPrefix: %v", err)
	}
	if gotULA := d.meshes["ops"].pool.IPv6Prefix(); gotULA != wantULA {
		t.Fatalf("ops ULA prefix = %s, want %s", gotULA, wantULA)
	}

	sockPath := testLocalAPISocketPath(t)

	if err := d.Start(sockPath); err != nil {
		t.Fatalf("Daemon.Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = d.Shutdown(ctx)
	}()

	assertDaemonRPCsAndMetrics(t, localapi.NewClient(sockPath, ""), d.MetricsAddr())
}

func testLocalAPISocketPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		return `\\.\pipe\ivmeshd-test-` + hex.EncodeToString(b[:])
	}
	tmpDir, err := os.MkdirTemp("", "ivmd-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	return filepath.Join(tmpDir, "d.sock")
}

func TestDaemonSecurityHardening(t *testing.T) {
	t.Run("config-and-route-guards", func(t *testing.T) {
		testDaemonConfigAndRouteGuards(t)
	})
	t.Run("mesh-scopes-and-pair-bounds", func(t *testing.T) {
		testDaemonMeshScopesAndPairBounds(t)
	})
}

func testDaemonConfigAndRouteGuards(t *testing.T) {
	t.Helper()
	// Missing TrustBundle root key when IPv6 is enabled without explicit ULA prefix must fail.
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

	badMetrics := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Spec:       &v1alpha1.NodeConfigSpec{MetricsListenAddr: "0.0.0.0:9090"},
	}
	if _, err := NewDaemon(badMetrics, nil); err == nil {
		t.Fatal("expected non-loopback MetricsListenAddr to be rejected")
	}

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
}

func testDaemonMeshScopesAndPairBounds(t *testing.T) {
	t.Helper()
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
	d.authPolicy.AllowSameUID = false
	d.authPolicy.AdminTokens = []string{"ops-admin", "alpha-admin"}
	d.authPolicy.MeshScopes["alpha-secret"] = localapi.MeshScope{AllowedTokens: []string{"alpha-admin"}}
	d.authPolicy.MeshScopes["ops"] = localapi.MeshScope{AllowedTokens: []string{"ops-admin"}}

	opsCtx := localapi.WithPeerCred(context.Background(), localapi.PeerCred{Token: "ops-admin"})
	alphaCtx := localapi.WithPeerCred(context.Background(), localapi.PeerCred{Token: "alpha-admin"})

	st, err := d.Status(opsCtx, &v1alpha1.StatusRequest{})
	if err != nil || len(st.Meshes) != 1 || st.Meshes[0].Mesh != "ops" {
		t.Fatalf("expected Status to return only ops mesh for ops-admin, got %+v err=%v", st.GetMeshes(), err)
	}

	if _, err := d.Up(opsCtx, &v1alpha1.UpRequest{}); !localapi.IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for empty-mesh Up targeting alpha-secret, got %v", err)
	}
	if _, err := d.Down(opsCtx, &v1alpha1.DownRequest{}); !localapi.IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for empty-mesh Down targeting alpha-secret, got %v", err)
	}
	if _, err := d.Netcheck(opsCtx, &v1alpha1.NetcheckRequest{}); !localapi.IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for empty-mesh Netcheck targeting alpha-secret, got %v", err)
	}

	pResp, err := d.Pair(alphaCtx, &v1alpha1.PairRequest{Mesh: "alpha-secret"})
	if err != nil {
		t.Fatalf("Pair on alpha-secret by alpha-admin: %v", err)
	}
	if _, err := d.PairConfirm(opsCtx, &v1alpha1.PairConfirmRequest{PairSessionId: pResp.PairSessionId, Accept: true}); !localapi.IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for cross-mesh PairConfirm, got %v", err)
	}

	now = now.Add(pairSessionTTL + time.Second)
	if _, err := d.PairConfirm(alphaCtx, &v1alpha1.PairConfirmRequest{PairSessionId: pResp.PairSessionId, Accept: true}); err == nil {
		t.Fatal("expected expired pair session to be rejected")
	}
	for i := range maxPairSessions {
		if _, err := d.Pair(opsCtx, &v1alpha1.PairRequest{Mesh: "ops"}); err != nil {
			t.Fatalf("Pair %d failed: %v", i, err)
		}
	}
	if _, err := d.Pair(opsCtx, &v1alpha1.PairRequest{Mesh: "ops"}); err == nil {
		t.Fatal("expected error when pairSessions cap is exceeded")
	}
}
