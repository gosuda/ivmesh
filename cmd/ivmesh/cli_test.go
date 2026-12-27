package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/localapi"
)

type mockLocalService struct{}

func (mockLocalService) Status(_ context.Context, _ *v1alpha1.StatusRequest) (*v1alpha1.StatusResponse, error) {
	return &v1alpha1.StatusResponse{
		DaemonVersion: "0.1.0",
		UserspaceMode: true,
		Meshes: []*v1alpha1.MeshStatus{
			{Mesh: "ops", TunName: "ivm0", TunMtu: 1280, SelfIpv4: "10.240.0.2", KemSuiteId: 0x0001, ControlConnected: true},
		},
	}, nil
}

func (mockLocalService) Up(_ context.Context, req *v1alpha1.UpRequest) (*v1alpha1.UpResponse, error) {
	return &v1alpha1.UpResponse{Ok: true, Message: "mesh " + req.GetMesh() + " up"}, nil
}

func (mockLocalService) Down(_ context.Context, _ *v1alpha1.DownRequest) (*v1alpha1.DownResponse, error) {
	return &v1alpha1.DownResponse{Ok: true}, nil
}

func (mockLocalService) Ping(_ context.Context, req *v1alpha1.PingRequest) (*v1alpha1.PingResponse, error) {
	return &v1alpha1.PingResponse{
		TargetIp: req.GetTarget(),
		Samples:  []*v1alpha1.PingSample{{Seq: 1, RttMicros: 750, Direct: true}},
	}, nil
}

func (mockLocalService) Netcheck(_ context.Context, _ *v1alpha1.NetcheckRequest) (*v1alpha1.NetcheckResponse, error) {
	return &v1alpha1.NetcheckResponse{VquicReachable: true, VtlsReachable: true, Ipv4Reachable: true, NatType: "cone"}, nil
}

func (mockLocalService) Pair(_ context.Context, _ *v1alpha1.PairRequest) (*v1alpha1.PairResponse, error) {
	return &v1alpha1.PairResponse{PairSessionId: "p1", SasCode: "DEAD1234"}, nil
}

func (mockLocalService) PairConfirm(_ context.Context, _ *v1alpha1.PairConfirmRequest) (*v1alpha1.PairConfirmResponse, error) {
	return &v1alpha1.PairConfirmResponse{Ok: true, PskEpoch: 1}, nil
}

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	opts := &cliOptions{stdout: &outBuf, stderr: &errBuf}
	cmd := newRootCmd(opts)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return outBuf.String(), err
}

func TestCLIPolicyTestAndMigrateCommands(t *testing.T) {
	dir := t.TempDir()

	// 1. `ivmesh policy test` passing policy.
	policyYAML := `apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshPolicy
metadata:
  name: prod-access
  mesh: ops
spec:
  defaultAction: deny
  rules:
    - id: db-read
      src: ["tag:api"]
      dst: ["tag:pg"]
      proto: tcp
      ports: ["5432"]
      action: allow
    - id: corp-bridge
      src: ["tag:ops-admin"]
      dst: ["zone:interop-ts"]
      proto: tcp
      ports: ["22", "443"]
      action: allow
      allowInteropDowngrade: true
  assertions:
    - src: "tag:api"
      dst: "tag:pg:5432"
      proto: tcp
      expect: allow
    - src: "tag:api"
      dst: "zone:interop-ts:22"
      proto: tcp
      expect: deny
`
	polFile := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(polFile, []byte(policyYAML), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	out, err := runCLI(t, "policy", "test", polFile)
	if err != nil {
		t.Fatalf("policy test failed: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(out, "2/2 assertions passed") {
		t.Fatalf("unexpected policy test output:\n%s", out)
	}

	// Migrate Tailscale and NetBird policies.
	tsFile := filepath.Join(dir, "ts.hujson")
	if err := os.WriteFile(tsFile, []byte(`{"acls": [{"action": "accept", "src": ["tag:api"], "dst": ["tag:pg:5432"],}],}`), 0o600); err != nil {
		t.Fatalf("write ts: %v", err)
	}
	outPol := filepath.Join(dir, "migrated-ts-policy.yaml")
	outNode := filepath.Join(dir, "migrated-ts-node.yaml")
	if _, err := runCLI(t, "migrate", "tailscale", tsFile, "--mesh", "ops", "--out-policy", outPol, "--out-node", outNode); err != nil {
		t.Fatalf("migrate tailscale failed: %v", err)
	}
	// Run `ivmesh policy test` directly on the migrated policy file.
	migOut, err := runCLI(t, "policy", "test", outPol)
	if err != nil || !strings.Contains(migOut, "1/1 assertions passed") {
		t.Fatalf("migrated tailscale policy test failed: err=%v out=%s", err, migOut)
	}

	nbFile := filepath.Join(dir, "nb.json")
	if err := os.WriteFile(nbFile, []byte(`{"policies":[{"name":"p","enabled":true,"rules":[{"name":"r1","action":"accept","protocol":"tcp","ports":["443"],"sources":["web"],"destinations":["api"]}]}]}`), 0o600); err != nil {
		t.Fatalf("write nb: %v", err)
	}
	nbOut, err := runCLI(t, "migrate", "netbird", nbFile, "--mesh", "corp")
	if err != nil || !strings.Contains(nbOut, "apiVersion: ivmesh.gosuda.org/v1alpha1") {
		t.Fatalf("migrate netbird failed: err=%v out=%s", err, nbOut)
	}
}

func TestCLILocalAPICommandsEndToEnd(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "ivmcli-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sock := filepath.Join(tmpDir, "d.sock")

	ln, err := localapi.ListenIPC(sock)
	if err != nil {
		t.Fatalf("ListenIPC: %v", err)
	}
	defer ln.Close()
	srv := localapi.NewServer(mockLocalService{}, &localapi.AuthPolicy{
		AllowSameUID: true,
		DaemonUID:    uint32(os.Getuid()),
	}).NewHTTPServer()
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"status", []string{"status"}, "mesh=ops"},
		{"status-json", []string{"status", "--json"}, `"daemonVersion"`},
		{"status-yaml", []string{"status", "--yaml"}, "daemonVersion:"},
		{"up", []string{"up", "--mesh", "ops"}, "mesh ops up"},
		{"ping", []string{"ping", "10.240.0.5", "--mesh", "ops", "--count", "1"}, "path=direct"},
		{"netcheck", []string{"netcheck", "--mesh", "ops"}, "VQUIC=true"},
		{"pair", []string{"pair", "--lan", "--mesh", "ops", "--confirm"}, "pskEpoch=1"},
		{"down", []string{"down", "--mesh", "ops"}, "down"},
	}
	for _, tc := range cases {
		cmdArgs := append([]string{"--socket", sock}, tc.args...)
		out, err := runCLI(t, cmdArgs...)
		if err != nil || !strings.Contains(out, tc.want) {
			t.Fatalf("%s failed: err=%v out=%s", tc.name, err, out)
		}
	}
}
