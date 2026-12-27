package localapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

type stubService struct {
	lastCred PeerCred
}

func (s *stubService) Status(ctx context.Context, req *v1alpha1.StatusRequest) (*v1alpha1.StatusResponse, error) {
	s.lastCred, _ = PeerCredFromContext(ctx)
	return &v1alpha1.StatusResponse{
		DaemonVersion: "test-1.0",
		Meshes: []*v1alpha1.MeshStatus{
			{Mesh: req.GetMesh(), TunName: "ivm0", TunMtu: 1280},
		},
	}, nil
}

func (s *stubService) Up(_ context.Context, req *v1alpha1.UpRequest) (*v1alpha1.UpResponse, error) {
	return &v1alpha1.UpResponse{Ok: true, Message: "up:" + req.GetMesh()}, nil
}

func (s *stubService) Down(_ context.Context, _ *v1alpha1.DownRequest) (*v1alpha1.DownResponse, error) {
	return &v1alpha1.DownResponse{Ok: true}, nil
}

func (s *stubService) Ping(_ context.Context, req *v1alpha1.PingRequest) (*v1alpha1.PingResponse, error) {
	return &v1alpha1.PingResponse{
		TargetIp: req.GetTarget(),
		Samples:  []*v1alpha1.PingSample{{Seq: 1, RttMicros: 1200, Direct: true}},
	}, nil
}

func (s *stubService) Netcheck(_ context.Context, _ *v1alpha1.NetcheckRequest) (*v1alpha1.NetcheckResponse, error) {
	return &v1alpha1.NetcheckResponse{VquicReachable: true, VtlsReachable: true, Ipv4Reachable: true, NatType: "cone"}, nil
}

func (s *stubService) Pair(_ context.Context, _ *v1alpha1.PairRequest) (*v1alpha1.PairResponse, error) {
	return &v1alpha1.PairResponse{PairSessionId: "sess-1", SasCode: "ABCD1234"}, nil
}

func (s *stubService) PairConfirm(_ context.Context, _ *v1alpha1.PairConfirmRequest) (*v1alpha1.PairConfirmResponse, error) {
	return &v1alpha1.PairConfirmResponse{Ok: true, PskEpoch: 1}, nil
}

func (s *stubService) ResolvePairSessionMesh(sessionID string) (string, bool) {
	if sessionID == "sess-secret" {
		return "secret-mesh", true
	}
	if sessionID == "sess-1" {
		return "ops", true
	}
	return "", false
}

func testWindowsPipePath(t *testing.T, prefix string) string {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return `\\.\pipe\` + prefix + "-" + hex.EncodeToString(b[:])
}

func testLocalAPIWindowsNamedPipe(t *testing.T) {
	t.Helper()
	pipePath := testWindowsPipePath(t, "ivmesh-localapi")
	ln, err := ListenIPC(pipePath)
	if err != nil {
		t.Fatalf("ListenIPC(%s): %v", pipePath, err)
	}
	defer ln.Close()

	svc := &stubService{}
	policy := &AuthPolicy{
		AdminTokens: []string{"admin-tok"},
		MeshScopes: map[string]MeshScope{
			"ops": {AllowedTokens: []string{"admin-tok"}},
		},
	}
	httpSrv := NewServer(svc, policy).NewHTTPServer()
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	ctx := context.Background()
	cli := NewClient(pipePath, "admin-tok")
	st, err := cli.Status(ctx, &v1alpha1.StatusRequest{Mesh: "ops"})
	if err != nil || st.DaemonVersion != "test-1.0" || !svc.lastCred.HasOSCred {
		t.Fatalf("expected Windows Named Pipe OS cred, got status=%+v cred=%+v err=%v", st, svc.lastCred, err)
	}
	assertAdminBasicRPCs(t, cli)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, ok := extractPeerCred(c1); ok {
		t.Fatal("expected extractPeerCred to reject non-NamedPipe net.Conn on Windows")
	}
}

func assertAdminBasicRPCs(t *testing.T, cli *Client) {
	t.Helper()
	ctx := context.Background()
	if upResp, err := cli.Up(ctx, &v1alpha1.UpRequest{Mesh: "ops"}); err != nil || !upResp.Ok {
		t.Fatalf("Up failed: resp=%+v err=%v", upResp, err)
	}
	if _, err := cli.Ping(ctx, &v1alpha1.PingRequest{Mesh: "ops", Target: "10.240.0.5"}); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	if _, err := cli.Netcheck(ctx, &v1alpha1.NetcheckRequest{Mesh: "ops"}); err != nil {
		t.Fatalf("Netcheck failed: %v", err)
	}
	if _, err := cli.Down(ctx, &v1alpha1.DownRequest{Mesh: "ops"}); err != nil {
		t.Fatalf("Down failed: %v", err)
	}
}

func TestLocalAPIConnectRPCUnixSocketPeerCredRBACAndPerMeshScoping(t *testing.T) {
	if runtime.GOOS == "windows" {
		testLocalAPIWindowsNamedPipe(t)
		return
	}

	uid := uint32(os.Getuid())
	tmpDir, err := os.MkdirTemp("", "ivm-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockPath := filepath.Join(tmpDir, "d.sock")
	ln, err := ListenIPC(sockPath)
	if err != nil {
		t.Fatalf("ListenIPC: %v", err)
	}
	defer ln.Close()

	svc := &stubService{}
	policy := &AuthPolicy{
		ReadUIDs:    map[uint32]bool{uid: true},
		AdminTokens: []string{"admin-tok"},
		MeshScopes: map[string]MeshScope{
			"ops": {
				AllowedUIDs:   map[uint32]bool{uid: true},
				AllowedTokens: []string{"admin-tok"},
			},
			"secret-mesh": {
				AllowedTokens: []string{"secret-tok"},
			},
		},
	}

	httpSrv := NewServer(svc, policy).NewHTTPServer()
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	ctx := context.Background()
	roCli := NewClient(sockPath, "")
	st, err := roCli.Status(ctx, &v1alpha1.StatusRequest{Mesh: "ops"})
	if err != nil || st.DaemonVersion != "test-1.0" || !svc.lastCred.HasOSCred || svc.lastCred.UID != uid {
		t.Fatalf("expected OS peer cred UID %d, got status=%+v cred=%+v err=%v", uid, st, svc.lastCred, err)
	}
	if _, err := roCli.Up(ctx, &v1alpha1.UpRequest{Mesh: "ops"}); !IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for read-only Up, got %v", err)
	}
	if _, err := roCli.Status(ctx, &v1alpha1.StatusRequest{Mesh: "secret-mesh"}); !IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for unscoped secret-mesh, got %v", err)
	}

	adminCli := NewClient(sockPath, "admin-tok")
	assertAdminBasicRPCs(t, adminCli)
	if _, err := adminCli.Pair(ctx, &v1alpha1.PairRequest{Mesh: "ops", LanMdns: true}); err != nil {
		t.Fatalf("admin Pair failed: %v", err)
	}
	if _, err := adminCli.PairConfirm(ctx, &v1alpha1.PairConfirmRequest{PairSessionId: "sess-1", Accept: true}); err != nil {
		t.Fatalf("admin PairConfirm failed: %v", err)
	}
	if _, err := adminCli.PairConfirm(ctx, &v1alpha1.PairConfirmRequest{PairSessionId: "sess-secret", Accept: true}); !IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for PairConfirm on secret-mesh session, got %v", err)
	}
}

func testWindowsIPCHardening(t *testing.T) {
	t.Helper()
	if !strings.HasPrefix(DefaultSocketPath(), `\\.\pipe\`) {
		t.Fatalf("unexpected Windows DefaultSocketPath: %q", DefaultSocketPath())
	}
	pipePath := testWindowsPipePath(t, "ivmesh-sec")
	ln, err := ListenIPC(pipePath)
	if err != nil {
		t.Fatalf("ListenIPC(%s): %v", pipePath, err)
	}
	_ = ln.Close()
	if badLn, err := ListenIPC(filepath.Join(t.TempDir(), "not-a-pipe.sock")); err == nil {
		_ = badLn.Close()
		t.Fatal("expected ListenIPC on Windows to reject filesystem path")
	}
}

func testUnixIPCHardening(t *testing.T) {
	t.Helper()
	baseDir, err := os.MkdirTemp("", "ivm-sec-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(baseDir) })

	subDir := filepath.Join(baseDir, "sub")
	sockPath := filepath.Join(subDir, "d.sock")
	ln, err := ListenIPC(sockPath)
	if err != nil {
		t.Fatalf("ListenIPC: %v", err)
	}
	defer ln.Close()

	if dirInfo, err := os.Stat(subDir); err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("parent dir perm check failed: info=%v err=%v", dirInfo, err)
	}
	if sockInfo, err := os.Lstat(sockPath); err != nil || sockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("socket perm check failed: info=%v err=%v", sockInfo, err)
	}

	victim := filepath.Join(baseDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symPath := filepath.Join(subDir, "sym.sock")
	if err := os.Symlink(victim, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if badLn, err := ListenIPC(symPath); err == nil {
		_ = badLn.Close()
		t.Fatal("expected ListenIPC to refuse symlink target")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("symlink victim file must remain intact: %v", err)
	}
}

func TestLocalAPIFailClosedPolicySocketHardeningAndTimeouts(t *testing.T) {
	var nilPolicy *AuthPolicy
	if err := nilPolicy.Authorize(PeerCred{HasOSCred: true, UID: 1000}, RoleReadOnly, "ops"); !IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for nil AuthPolicy, got %v", err)
	}

	p := &AuthPolicy{
		AdminTokens: []string{"tok"},
		MeshScopes:  map[string]MeshScope{"locked": {}},
	}
	if err := p.Authorize(PeerCred{Token: "tok"}, RoleReadOnly, "locked"); !IsPermissionDenied(err) {
		t.Fatalf("expected PermissionDenied for empty MeshScope, got %v", err)
	}

	hs := NewServer(&stubService{}, p).NewHTTPServer()
	if hs.ReadTimeout <= 0 || hs.WriteTimeout <= 0 || hs.IdleTimeout <= 0 || hs.ReadHeaderTimeout <= 0 {
		t.Fatalf("expected explicit HTTP server timeouts, got read=%v write=%v idle=%v hdr=%v",
			hs.ReadTimeout, hs.WriteTimeout, hs.IdleTimeout, hs.ReadHeaderTimeout)
	}

	if runtime.GOOS == "windows" {
		testWindowsIPCHardening(t)
		return
	}
	testUnixIPCHardening(t)
}
