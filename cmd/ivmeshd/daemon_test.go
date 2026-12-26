package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/localapi"
)

func TestDaemonMultiMeshLocalAPIAndMetrics(t *testing.T) {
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
					},
				},
			},
		},
	}

	d, err := NewDaemon(cfg, nil)
	if err != nil {
		t.Fatalf("NewDaemon failed: %v", err)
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
	if err != nil || pairResp.PairSessionId == "" {
		t.Fatalf("Pair RPC failed: resp=%+v err=%v", pairResp, err)
	}
	confResp, err := cli.PairConfirm(ctx, &v1alpha1.PairConfirmRequest{PairSessionId: pairResp.PairSessionId, Accept: true})
	if err != nil || !confResp.Ok {
		t.Fatalf("PairConfirm RPC failed: resp=%+v err=%v", confResp, err)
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
