//go:build unix

package tests

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	_ "modernc.org/sqlite"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/kem"
)

func buildE2EBinaries(t *testing.T, names ...string) map[string]string {
	t.Helper()
	root := repoRoot(t)
	binDir := t.TempDir()
	out := make(map[string]string, len(names))
	for _, name := range names {
		binPath := filepath.Join(binDir, name)
		cmd := exec.Command("go", "build", "-o", binPath, "./cmd/"+name)
		cmd.Dir = root
		if combined, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build ./cmd/%s failed: %v\n%s", name, err, string(combined))
		}
		out[name] = binPath
	}
	return out
}

type managedProcess struct {
	name   string
	cmd    *exec.Cmd
	lines  chan string
	done   chan error
	mu     sync.Mutex
	logs   bytes.Buffer
	exited bool
	exitEr error
}

func startManagedProcess(t *testing.T, name, binPath string, args []string, extraEnv []string) *managedProcess {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	cmd.Env = append(os.Environ(), extraEnv...)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("%s stdout pipe: %v", name, err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("%s stderr pipe: %v", name, err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}

	mp := &managedProcess{
		name:  name,
		cmd:   cmd,
		lines: make(chan string, 256),
		done:  make(chan error, 1),
	}

	var readWG sync.WaitGroup
	readStream := func(r io.Reader) {
		defer readWG.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			mp.mu.Lock()
			mp.logs.WriteString(line)
			mp.logs.WriteByte('\n')
			mp.mu.Unlock()
			select {
			case mp.lines <- line:
			default:
			}
		}
		if err := sc.Err(); err != nil {
			mp.mu.Lock()
			fmt.Fprintf(&mp.logs, "scanner error: %v\n", err)
			mp.mu.Unlock()
		}
	}
	readWG.Add(2)
	go readStream(stdoutPipe)
	go readStream(stderrPipe)

	go func() {
		readWG.Wait()
		err := cmd.Wait()
		mp.mu.Lock()
		mp.exited = true
		mp.exitEr = err
		mp.mu.Unlock()
		mp.done <- err
		close(mp.done)
	}()

	t.Cleanup(func() {
		mp.mu.Lock()
		already := mp.exited
		mp.mu.Unlock()
		if !already && mp.cmd.Process != nil {
			_ = mp.cmd.Process.Signal(syscall.SIGKILL)
			select {
			case <-mp.done:
			case <-time.After(3 * time.Second):
			}
		}
	})

	return mp
}

func (mp *managedProcess) logSnapshot() string {
	mp.mu.Lock()
	defer mp.mu.Unlock()
	return mp.logs.String()
}

func (mp *managedProcess) sigkillAndWait(t *testing.T, timeout time.Duration) {
	t.Helper()
	if err := mp.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL %s: %v", mp.name, err)
	}
	select {
	case err := <-mp.done:
		if err == nil {
			t.Fatalf("%s exited 0 after SIGKILL, expected signal termination", mp.name)
		}
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for %s after SIGKILL\nlogs:\n%s", mp.name, mp.logSnapshot())
	}
}

func (mp *managedProcess) sigtermAndWait(t *testing.T) {
	t.Helper()
	if err := mp.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM %s: %v", mp.name, err)
	}
	select {
	case err := <-mp.done:
		if err != nil {
			t.Fatalf("%s did not exit cleanly on SIGTERM: %v\nlogs:\n%s", mp.name, err, mp.logSnapshot())
		}
	case <-time.After(10 * time.Second):
		_ = mp.cmd.Process.Signal(syscall.SIGKILL)
		t.Fatalf("timed out waiting for %s clean SIGTERM exit\nlogs:\n%s", mp.name, mp.logSnapshot())
	}
}

type controlReplicaEndpoints struct {
	nodeAddr  string
	adminAddr string
}

const e2eClusterAdminSecret = "e2e-cluster-admin-secret-cat5"

func parseControlListenerLine(line string, ep *controlReplicaEndpoints) {
	var rec struct {
		Msg  string `json:"msg"`
		Addr string `json:"addr"`
	}
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return
	}
	switch rec.Msg {
	case "starting node control listener":
		ep.nodeAddr = rec.Addr
	case "starting admin webui listener":
		ep.adminAddr = rec.Addr
	}
}

func waitControlReplicaReady(t *testing.T, mp *managedProcess, timeout time.Duration) controlReplicaEndpoints {
	t.Helper()
	deadline := time.After(timeout)
	var ep controlReplicaEndpoints
	for ep.nodeAddr == "" || ep.adminAddr == "" {
		select {
		case line := <-mp.lines:
			parseControlListenerLine(line, &ep)
		case err := <-mp.done:
			t.Fatalf("%s exited before listeners were ready: %v\nlogs:\n%s", mp.name, err, mp.logSnapshot())
		case <-deadline:
			t.Fatalf("timed out waiting for %s listeners (node=%q admin=%q)\nlogs:\n%s",
				mp.name, ep.nodeAddr, ep.adminAddr, mp.logSnapshot())
		}
	}
	return ep
}

func verifyControlReplicaAdminPublicHTTP(t *testing.T, label string, client *http.Client, baseURL string) {
	t.Helper()
	resp, err := client.Get(baseURL + "/api/v1/health")
	if err != nil {
		t.Fatalf("%s GET /api/v1/health: %v", label, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("%s /api/v1/health = %d %q", label, resp.StatusCode, string(body))
	}

	rootResp, err := client.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("%s GET /: %v", label, err)
	}
	rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusOK {
		t.Fatalf("%s GET / = %d, want 200", label, rootResp.StatusCode)
	}
	if !strings.Contains(rootResp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("%s missing strict CSP header: %q", label, rootResp.Header.Get("Content-Security-Policy"))
	}
	if rootResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("%s X-Frame-Options = %q, want DENY", label, rootResp.Header.Get("X-Frame-Options"))
	}

	favResp, err := client.Get(baseURL + "/favicon.ico")
	if err != nil {
		t.Fatalf("%s GET /favicon.ico: %v", label, err)
	}
	favResp.Body.Close()
	if favResp.StatusCode != http.StatusNoContent {
		t.Fatalf("%s GET /favicon.ico = %d, want 204", label, favResp.StatusCode)
	}
}

func verifyControlReplicaUnauthAndBadLogin(t *testing.T, label string, client *http.Client, baseURL string) {
	t.Helper()
	for _, tc := range []struct {
		name string
		path string
	}{
		{"unauthenticated /api/v1/overview", "/api/v1/overview"},
		{"invalid /auth/nonce", "/auth/nonce?nonce=invalid-test-nonce"},
	} {
		r, err := client.Get(baseURL + tc.path)
		if err != nil {
			t.Fatalf("%s GET %s: %v", label, tc.path, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s = %d, want 401", label, tc.name, r.StatusCode)
		}
	}

	badLoginReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/login", strings.NewReader("wrong-secret"))
	badLoginReq.Header.Set("Origin", baseURL)
	badLoginResp, err := client.Do(badLoginReq)
	if err != nil {
		t.Fatalf("%s POST /api/v1/login (wrong): %v", label, err)
	}
	badLoginResp.Body.Close()
	if badLoginResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%s wrong secret login = %d, want 401", label, badLoginResp.StatusCode)
	}
}

func verifyControlReplicaAdminAuthHTTP(t *testing.T, label string, client *http.Client, baseURL string) {
	t.Helper()
	verifyControlReplicaUnauthAndBadLogin(t, label, client, baseURL)

	loginReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/login", strings.NewReader(e2eClusterAdminSecret))
	loginReq.Header.Set("Origin", baseURL)
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatalf("%s POST /api/v1/login: %v", label, err)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("%s login failed: %d %q", label, loginResp.StatusCode, string(loginBody))
	}
	var gotSessionCookie bool
	for _, c := range loginResp.Cookies() {
		if c.Name == "ivmesh_admin_session" && c.HttpOnly && c.SameSite == http.SameSiteStrictMode {
			gotSessionCookie = true
		}
	}
	if !gotSessionCookie {
		t.Fatalf("%s login did not set HttpOnly SameSite=Strict ivmesh_admin_session cookie", label)
	}

	ovResp, err := client.Get(baseURL + "/api/v1/overview")
	if err != nil {
		t.Fatalf("%s GET /api/v1/overview (auth): %v", label, err)
	}
	ovBody, _ := io.ReadAll(ovResp.Body)
	ovResp.Body.Close()
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("%s authenticated /api/v1/overview = %d %q", label, ovResp.StatusCode, string(ovBody))
	}
	var ov struct {
		Cluster struct {
			Status string `json:"status"`
		} `json:"cluster"`
	}
	if err := json.Unmarshal(ovBody, &ov); err != nil || ov.Cluster.Status == "" {
		t.Fatalf("%s invalid overview JSON: err=%v body=%s", label, err, string(ovBody))
	}
}

func verifyControlReplicaHandshakeRPC(t *testing.T, label, nodeAddr string) {
	t.Helper()
	suite, err := kem.Lookup(kem.SuiteP521MLKEM1024, false)
	if err != nil {
		t.Fatalf("kem.Lookup: %v", err)
	}
	kp, err := suite.GenerateKeySplit(rand.Reader)
	if err != nil {
		t.Fatalf("kem.GenerateKeySplit: %v", err)
	}
	defer kp.Clear()
	var clientNonce [32]byte
	if _, err := rand.Read(clientNonce[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	rpcClient := connect.NewClient[v1alpha1.ControlHandshakeRequest, v1alpha1.ControlHandshakeResponse](
		&http.Client{Timeout: 5 * time.Second},
		"http://"+nodeAddr+v1alpha1.ProcedureControlAuthHandshake,
		connect.WithCodec(v1alpha1.VTProtoCodec{}),
	)
	hsResp, err := rpcClient.CallUnary(context.Background(), connect.NewRequest(&v1alpha1.ControlHandshakeRequest{
		ProtocolVersion:   v1alpha1.ProtocolVersion,
		AuthMode:          v1alpha1.ControlAuthMode_CONTROL_AUTH_MODE_ENROLL,
		MeshId:            "mesh-e2e",
		KemSuiteId:        uint32(kem.SuiteP521MLKEM1024),
		OfferedAeads:      []uint32{uint32(aead.SuiteAES256GCM), uint32(aead.SuiteXChaCha20Poly1305)},
		EphemPubClassical: kp.PubClassical,
		EphemPubPq:        kp.PubPQ,
		ClientNonce:       clientNonce[:],
	}))
	if err != nil {
		t.Fatalf("%s ControlAuthService.Handshake: %v", label, err)
	}
	if len(hsResp.Msg.GetSessionId()) == 0 || len(hsResp.Msg.GetCiphertextClassical()) == 0 || len(hsResp.Msg.GetCiphertextPq()) == 0 {
		t.Fatalf("%s ControlAuthService.Handshake returned empty session or KEM ciphertexts", label)
	}
	ssC, ssPQ, err := suite.DecapsulateSplit(kp.PrivClassical, kp.PrivPQ, hsResp.Msg.GetCiphertextClassical(), hsResp.Msg.GetCiphertextPq())
	if err != nil {
		t.Fatalf("%s DecapsulateSplit server KEM ciphertext: %v", label, err)
	}
	clear(ssC)
	clear(ssPQ)
}

func verifyControlReplicaHTTPAndRPC(t *testing.T, label string, ep controlReplicaEndpoints) {
	t.Helper()
	baseURL := "http://" + ep.adminAddr
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("%s cookiejar: %v", label, err)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	verifyControlReplicaAdminPublicHTTP(t, label, client, baseURL)
	verifyControlReplicaAdminAuthHTTP(t, label, client, baseURL)
	verifyControlReplicaHandshakeRPC(t, label, ep.nodeAddr)
}

func verifySQLiteAuditIntegrity(t *testing.T, dbPath string) {
	t.Helper()
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat audit db %s: %v", dbPath, err)
	}
	if info.Size() == 0 {
		t.Fatalf("audit db %s is empty", dbPath)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite %s: %v", dbPath, err)
	}
	defer db.Close()

	var integrity string
	if err := db.QueryRow(`PRAGMA integrity_check;`).Scan(&integrity); err != nil {
		t.Fatalf("PRAGMA integrity_check on %s: %v", dbPath, err)
	}
	if integrity != "ok" {
		t.Fatalf("PRAGMA integrity_check on %s = %q, want ok", dbPath, integrity)
	}

	for _, table := range []string{"control_audit_events", "interop_flow_telemetry"} {
		var name string
		err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err != nil || name != table {
			t.Fatalf("sqlite %s missing table %s: err=%v", dbPath, table, err)
		}
	}
}

func keygenControlClusterReplicas(t *testing.T, ctrlBin, workDir string, count int) ([]string, []string, []*v1alpha1.ReplicaPeerConfig) {
	t.Helper()
	busAddrs := make([]string, count)
	repDirs := make([]string, count)
	replicaPeers := make([]*v1alpha1.ReplicaPeerConfig, count)
	for i := range count {
		busAddrs[i] = reserveTCP(t).String()
		repDirs[i] = filepath.Join(workDir, fmt.Sprintf("replica-%d", i))
		if err := os.MkdirAll(repDirs[i], 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", repDirs[i], err)
		}
		repID := fmt.Sprintf("ctrl-replica-%d", i)
		if out, err := exec.Command(ctrlBin, "keygen", "--data-dir", repDirs[i], "--replica-id", repID).CombinedOutput(); err != nil {
			t.Fatalf("ivmesh-control keygen replica-%d: %v\n%s", i, err, string(out))
		}
		pubRaw, err := os.ReadFile(filepath.Join(repDirs[i], "replica.pub.json"))
		if err != nil {
			t.Fatalf("read replica.pub.json %d: %v", i, err)
		}
		var pubRec struct {
			SignSuiteID  uint32 `json:"signSuiteId"`
			PublicKeyHex string `json:"publicKeyHex"`
		}
		if err := json.Unmarshal(pubRaw, &pubRec); err != nil {
			t.Fatalf("parse replica.pub.json %d: %v", i, err)
		}
		pubBytes, err := hex.DecodeString(pubRec.PublicKeyHex)
		if err != nil {
			t.Fatalf("decode pubkey hex %d: %v", i, err)
		}
		replicaPeers[i] = &v1alpha1.ReplicaPeerConfig{
			ReplicaIndex: uint32(i),
			ReplicaId:    []byte(repID),
			VsrBusAddr:   busAddrs[i],
			SignSuiteId:  pubRec.SignSuiteID,
			PublicKey:    pubBytes,
		}
	}
	return busAddrs, repDirs, replicaPeers
}

func writeControlClusterReplicaConfig(
	t *testing.T,
	idx int,
	repDir, busAddr, auditDBPath string,
	replicaPeers []*v1alpha1.ReplicaPeerConfig,
) string {
	t.Helper()
	cfgObj := &v1alpha1.ControlServerConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindControlServerConfig,
		Metadata:   &v1alpha1.ObjectMeta{Name: fmt.Sprintf("replica-%d", idx)},
		Spec: &v1alpha1.ControlServerSpec{
			ClusterId:         77,
			ReplicaIndex:      uint32(idx),
			ReplicaId:         []byte(fmt.Sprintf("ctrl-replica-%d", idx)),
			DataDir:           repDir,
			VsrFilePath:       filepath.Join(repDir, "vsr.dat"),
			NodeRpcListenAddr: "127.0.0.1:0",
			AdminUiListenAddr: "127.0.0.1:0",
			VsrBusListenAddr:  busAddr,
			IvnpNetId:         v1alpha1.DefaultIVNPNetID,
			KemSuiteId:        uint32(v1alpha1.KEMSuiteP521MLKEM1024),
			SignSuiteId:       uint32(v1alpha1.SignSuiteMLDSA87Ed448),
			PreferredAeads: []uint32{
				uint32(v1alpha1.AEADSuiteAES256GCM),
				uint32(v1alpha1.AEADSuiteXChaCha20Poly1305),
			},
			Replicas: replicaPeers,
			Vsr: &v1alpha1.VsrTuningConfig{
				ActiveCount:            3,
				ReplicationQuorumMax:   3,
				PipelineMax:            4,
				ClientsMax:             32,
				JournalSlots:           128,
				CompactionOps:          16,
				MessageSizeMax:         65536,
				BlockSize:              65536,
				CheckpointMax:          1024,
				PrimaryRequestQueueMax: 64,
				RepairRequestsMax:      64,
				ScrubReadConcurrency:   1,
			},
			Audit: &v1alpha1.AuditSinkConfig{
				Mode:       "sqlite",
				Path:       auditDBPath,
				BufferSize: 1024,
			},
		},
	}
	rawYAML, err := config.MarshalYAML(cfgObj)
	if err != nil {
		t.Fatalf("MarshalYAML replica-%d: %v", idx, err)
	}
	cfgPath := filepath.Join(repDir, "control.yaml")
	if err := os.WriteFile(cfgPath, rawYAML, 0o600); err != nil {
		t.Fatalf("write config replica-%d: %v", idx, err)
	}
	return cfgPath
}

func TestE2EMultiProcessControlClusterCrashRecovery(t *testing.T) {
	bins := buildE2EBinaries(t, "ivmesh-control")
	ctrlBin := bins["ivmesh-control"]

	verOut, err := exec.Command(ctrlBin, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("ivmesh-control version: %v\n%s", err, string(verOut))
	}
	if got := strings.TrimSpace(string(verOut)); got != v1alpha1.APIVersion {
		t.Fatalf("ivmesh-control version = %q, want %q", got, v1alpha1.APIVersion)
	}

	busAddrs, repDirs, replicaPeers := keygenControlClusterReplicas(t, ctrlBin, t.TempDir(), 3)

	cfgPaths := make([]string, 3)
	auditDBPaths := make([]string, 3)
	procs := make([]*managedProcess, 3)
	eps := make([]controlReplicaEndpoints, 3)

	for i := range 3 {
		auditDBPaths[i] = filepath.Join(repDirs[i], "audit.db")
		cfgPaths[i] = writeControlClusterReplicaConfig(t, i, repDirs[i], busAddrs[i], auditDBPaths[i], replicaPeers)
		procs[i] = startManagedProcess(
			t,
			fmt.Sprintf("ivmesh-control-%d", i),
			ctrlBin,
			[]string{"serve", "--config", cfgPaths[i]},
			[]string{"IVMESH_ADMIN_SECRET=" + e2eClusterAdminSecret},
		)
		eps[i] = waitControlReplicaReady(t, procs[i], 10*time.Second)
	}

	for i := range 3 {
		verifyControlReplicaHTTPAndRPC(t, fmt.Sprintf("replica-%d-initial", i), eps[i])
	}

	// Crash replica 1 with SIGKILL.
	procs[1].sigkillAndWait(t, 5*time.Second)

	// Surviving replicas 0 and 2 continue serving cleanly.
	verifyControlReplicaHTTPAndRPC(t, "replica-0-during-outage", eps[0])
	verifyControlReplicaHTTPAndRPC(t, "replica-2-during-outage", eps[2])

	// Restart replica 1 against its existing on-disk config and SQLite audit DB.
	procs[1] = startManagedProcess(
		t,
		"ivmesh-control-1-restarted",
		ctrlBin,
		[]string{"serve", "--config", cfgPaths[1]},
		[]string{"IVMESH_ADMIN_SECRET=" + e2eClusterAdminSecret},
	)
	eps[1] = waitControlReplicaReady(t, procs[1], 10*time.Second)
	verifyControlReplicaHTTPAndRPC(t, "replica-1-restarted", eps[1])

	// Gracefully shut down all 3 processes on SIGTERM (zero orphans).
	for i := range 3 {
		procs[i].sigtermAndWait(t)
	}

	// Verify on-disk SQLite audit DB integrity across all 3 replicas (including crashed & restarted replica 1).
	for i := range 3 {
		verifySQLiteAuditIntegrity(t, auditDBPaths[i])
	}
}

func makeShortSocketDir(t *testing.T) string {
	t.Helper()
	candidate := filepath.Join(t.TempDir(), "ipc")
	if len(filepath.Join(candidate, "ivmeshd.sock")) <= 92 {
		if err := os.MkdirAll(candidate, 0o700); err != nil {
			t.Fatalf("mkdir socket dir: %v", err)
		}
		if err := os.Chmod(candidate, 0o700); err != nil {
			t.Fatalf("chmod socket dir: %v", err)
		}
		return candidate
	}
	dir, err := os.MkdirTemp("", "ivm-e2e-*")
	if err != nil {
		t.Fatalf("MkdirTemp socket dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod short socket dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func waitUnixSocketReady(t *testing.T, sockPath string, mp *managedProcess, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-mp.done:
			t.Fatalf("%s exited before Unix socket %s was ready: %v\nlogs:\n%s",
				mp.name, sockPath, err, mp.logSnapshot())
		default:
		}
		c, err := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Unix socket %s\nlogs:\n%s", sockPath, mp.logSnapshot())
}

func waitTrayLaunchURL(t *testing.T, mp *managedProcess, timeout time.Duration) string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case line := <-mp.lines:
			idx := strings.Index(line, "http://")
			if idx >= 0 {
				raw := strings.TrimSpace(line[idx:])
				if u, err := url.Parse(raw); err == nil && u.Host != "" && u.Query().Get("nonce") != "" {
					return raw
				}
			}
		case err := <-mp.done:
			t.Fatalf("%s exited before printing launch URL: %v\nlogs:\n%s", mp.name, err, mp.logSnapshot())
		case <-deadline:
			t.Fatalf("timed out waiting for %s launch URL\nlogs:\n%s", mp.name, mp.logSnapshot())
		}
	}
}

func writeE2ENodeConfig(t *testing.T, sockPath string) string {
	t.Helper()
	nodeCfg := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Metadata:   &v1alpha1.ObjectMeta{Name: "e2e-node"},
		Spec: &v1alpha1.NodeConfigSpec{
			LocalApiSocket:    sockPath,
			UserspaceMode:     true,
			StrictCoexistence: true,
			AllowLanAccess:    true,
			LinuxRoutingTable: v1alpha1.DefaultLinuxRoutingTable,
			LinuxFwmark:       v1alpha1.DefaultLinuxFWMark,
			Meshes: []*v1alpha1.MeshMount{
				{
					Name:    "e2e",
					TunName: "ivm0",
					InlineProfile: &v1alpha1.MeshProfileSpec{
						MeshId:           "mesh-e2e",
						IvnpNetId:        v1alpha1.DefaultIVNPNetID,
						Ipv4Cidr:         "10.241.0.0/16",
						Ipv6Enabled:      true,
						Ipv6UlaPrefix:    "fd42:1020:3040::/48",
						TunMtu:           v1alpha1.DefaultTUNMTU,
						KemSuiteId:       uint32(v1alpha1.KEMSuiteP521MLKEM1024),
						SignSuiteId:      uint32(v1alpha1.SignSuiteMLDSA87Ed448),
						PreferredAeads:   []uint32{uint32(v1alpha1.AEADSuiteAES256GCM), uint32(v1alpha1.AEADSuiteXChaCha20Poly1305)},
						ControlEndpoints: []string{"https://127.0.0.1:443"},
					},
				},
			},
		},
	}
	nodeYAML, err := config.MarshalYAML(nodeCfg)
	if err != nil {
		t.Fatalf("MarshalYAML NodeConfig: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "node.yaml")
	if err := os.WriteFile(cfgPath, nodeYAML, 0o600); err != nil {
		t.Fatalf("write NodeConfig: %v", err)
	}
	return cfgPath
}

func verifyUnixSocketPerms(t *testing.T, sockDir, sockPath string) {
	t.Helper()
	dirInfo, err := os.Stat(sockDir)
	if err != nil {
		t.Fatalf("stat socket dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("socket dir perm = %#o, want 0700", perm)
	}
	sockInfo, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("lstat socket: %v", err)
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is not a Unix domain socket (mode=%v)", sockPath, sockInfo.Mode())
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket perm = %#o, want 0600", perm)
	}
}

func verifyE2ECLIStatus(t *testing.T, runCLI func(...string) string) {
	t.Helper()
	statusText := runCLI("status")
	if !strings.Contains(statusText, "ivmeshd 0.1.0 (userspace=true)") || !strings.Contains(statusText, "mesh=e2e") {
		t.Fatalf("unexpected ivmesh status output:\n%s", statusText)
	}

	statusJSONRaw := runCLI("status", "--json")
	var statusJSON struct {
		DaemonVersion string `json:"daemonVersion"`
		UserspaceMode bool   `json:"userspaceMode"`
		Meshes        []struct {
			Mesh     string `json:"mesh"`
			TunName  string `json:"tunName"`
			SelfIPv4 string `json:"selfIpv4"`
			SelfIPv6 string `json:"selfIpv6"`
		} `json:"meshes"`
	}
	if err := json.Unmarshal([]byte(statusJSONRaw), &statusJSON); err != nil {
		t.Fatalf("parse status --json: %v\n%s", err, statusJSONRaw)
	}
	if statusJSON.DaemonVersion != "0.1.0" || !statusJSON.UserspaceMode || len(statusJSON.Meshes) != 1 {
		t.Fatalf("unexpected status --json payload: %+v", statusJSON)
	}
	m0 := statusJSON.Meshes[0]
	v4Prefix := netip.MustParsePrefix("10.241.0.0/16")
	v6Prefix := netip.MustParsePrefix("fd42:1020:3040::/48")
	v4Addr, err4 := netip.ParseAddr(m0.SelfIPv4)
	v6Addr, err6 := netip.ParseAddr(m0.SelfIPv6)
	if m0.Mesh != "e2e" || err4 != nil || !v4Prefix.Contains(v4Addr) || err6 != nil || !v6Prefix.Contains(v6Addr) {
		t.Fatalf("unexpected mesh allocation in status --json: %+v", m0)
	}
}

func verifyE2ECLICommands(t *testing.T, cliBin, sockPath string, daemonProc *managedProcess) {
	t.Helper()
	runCLI := func(args ...string) string {
		t.Helper()
		full := append([]string{"--socket", sockPath}, args...)
		out, err := exec.Command(cliBin, full...).CombinedOutput()
		if err != nil {
			t.Fatalf("ivmesh %v failed: %v\noutput:\n%s\ndaemon logs:\n%s",
				args, err, string(out), daemonProc.logSnapshot())
		}
		return string(out)
	}

	verifyE2ECLIStatus(t, runCLI)

	netcheckText := runCLI("netcheck")
	if !strings.Contains(netcheckText, "VQUIC=true VTLS=true") {
		t.Fatalf("unexpected ivmesh netcheck output:\n%s", netcheckText)
	}
	netcheckJSONRaw := runCLI("netcheck", "--json")
	var ncJSON struct {
		VquicReachable   bool `json:"vquicReachable"`
		VtlsReachable    bool `json:"vtlsReachable"`
		ControlEndpoints []struct {
			Endpoint  string `json:"endpoint"`
			Reachable bool   `json:"reachable"`
		} `json:"controlEndpoints"`
	}
	if err := json.Unmarshal([]byte(netcheckJSONRaw), &ncJSON); err != nil {
		t.Fatalf("parse netcheck --json: %v\n%s", err, netcheckJSONRaw)
	}
	if !ncJSON.VquicReachable || !ncJSON.VtlsReachable || len(ncJSON.ControlEndpoints) != 1 {
		t.Fatalf("unexpected netcheck --json payload: %+v", ncJSON)
	}

	pingOut := runCLI("ping", "10.241.0.2", "--count", "2")
	if !strings.Contains(pingOut, "seq=1") || !strings.Contains(pingOut, "seq=2") {
		t.Fatalf("unexpected ivmesh ping output:\n%s", pingOut)
	}
}

func verifyE2ETrayLaunchNonce(t *testing.T, client *http.Client, launchURL string, noRedirect func(*http.Request, []*http.Request) error) {
	t.Helper()
	launchResp, err := client.Get(launchURL)
	if err != nil {
		t.Fatalf("tray GET launchURL: %v", err)
	}
	launchResp.Body.Close()
	if launchResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("tray GET launchURL = %d, want 303", launchResp.StatusCode)
	}
	var gotTrayCookie bool
	for _, c := range launchResp.Cookies() {
		if c.Name == "ivmesh_session" && c.HttpOnly && c.SameSite == http.SameSiteStrictMode {
			gotTrayCookie = true
		}
	}
	if !gotTrayCookie {
		t.Fatal("tray launch nonce did not set HttpOnly SameSite=Strict ivmesh_session cookie")
	}

	replayClient := &http.Client{Timeout: 5 * time.Second, CheckRedirect: noRedirect}
	defer replayClient.CloseIdleConnections()
	replayResp, err := replayClient.Get(launchURL)
	if err != nil {
		t.Fatalf("tray replay GET launchURL: %v", err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tray replay GET launchURL = %d, want 401", replayResp.StatusCode)
	}
}

func verifyE2ETrayAuthAndStatus(t *testing.T, launchURL string) {
	t.Helper()
	parsedLaunch, err := url.Parse(launchURL)
	if err != nil {
		t.Fatalf("parse tray launchURL %q: %v", launchURL, err)
	}
	trayBase := fmt.Sprintf("%s://%s", parsedLaunch.Scheme, parsedLaunch.Host)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second, CheckRedirect: noRedirect}
	defer client.CloseIdleConnections()

	favResp, err := client.Get(trayBase + "/favicon.ico")
	if err != nil {
		t.Fatalf("tray GET /favicon.ico: %v", err)
	}
	favResp.Body.Close()
	if favResp.StatusCode != http.StatusNoContent {
		t.Fatalf("tray GET /favicon.ico = %d, want 204", favResp.StatusCode)
	}

	for _, p := range []string{"/", "/api/status"} {
		r, err := client.Get(trayBase + p)
		if err != nil {
			t.Fatalf("tray unauth GET %s: %v", p, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("tray unauth GET %s = %d, want 401", p, r.StatusCode)
		}
	}

	verifyE2ETrayLaunchNonce(t, client, launchURL, noRedirect)
	verifyE2ETrayAuthenticatedEndpoints(t, client, trayBase)
}

func verifyE2ETrayAuthenticatedEndpoints(t *testing.T, client *http.Client, trayBase string) {
	t.Helper()
	idxResp, err := client.Get(trayBase + "/")
	if err != nil {
		t.Fatalf("tray auth GET /: %v", err)
	}
	idxBody, _ := io.ReadAll(idxResp.Body)
	idxResp.Body.Close()
	if idxResp.StatusCode != http.StatusOK || len(idxBody) == 0 {
		t.Fatalf("tray auth GET / = %d len=%d", idxResp.StatusCode, len(idxBody))
	}
	if idxResp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(idxResp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("tray missing strict security headers: CSP=%q XFO=%q",
			idxResp.Header.Get("Content-Security-Policy"), idxResp.Header.Get("X-Frame-Options"))
	}

	stResp, err := client.Get(trayBase + "/api/status")
	if err != nil {
		t.Fatalf("tray auth GET /api/status: %v", err)
	}
	stBody, _ := io.ReadAll(stResp.Body)
	stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK {
		t.Fatalf("tray auth GET /api/status = %d %q", stResp.StatusCode, string(stBody))
	}
	var trayStatus struct {
		Connected     bool   `json:"connected"`
		DaemonVersion string `json:"daemonVersion"`
		MeshCount     int    `json:"meshCount"`
	}
	if err := json.Unmarshal(stBody, &trayStatus); err != nil {
		t.Fatalf("parse tray /api/status: %v %q", err, string(stBody))
	}
	if !trayStatus.Connected || trayStatus.DaemonVersion != "0.1.0" || trayStatus.MeshCount != 1 {
		t.Fatalf("unexpected tray /api/status payload: %+v", trayStatus)
	}
}

func TestE2EMultiProcessDaemonCLIAndTray(t *testing.T) {
	bins := buildE2EBinaries(t, "ivmeshd", "ivmesh", "ivmesh-tray")
	daemonBin := bins["ivmeshd"]
	cliBin := bins["ivmesh"]
	trayBin := bins["ivmesh-tray"]

	sockDir := makeShortSocketDir(t)
	sockPath := filepath.Join(sockDir, "ivmeshd.sock")
	cfgPath := writeE2ENodeConfig(t, sockPath)

	// 1. Spawn real ivmeshd in userspace mode on a temp Unix socket inside a 0700 dir.
	daemonProc := startManagedProcess(
		t,
		"ivmeshd",
		daemonBin,
		[]string{"-config", cfgPath, "-socket", sockPath, "-userspace"},
		nil,
	)
	waitUnixSocketReady(t, sockPath, daemonProc, 10*time.Second)
	verifyUnixSocketPerms(t, sockDir, sockPath)

	// 2. Run real ivmesh CLI commands against ivmeshd over peercred.
	verifyE2ECLICommands(t, cliBin, sockPath, daemonProc)

	// 3. Spawn real ivmesh-tray with -no-browser wired to ivmeshd's Unix socket.
	trayProc := startManagedProcess(
		t,
		"ivmesh-tray",
		trayBin,
		[]string{"-listen", "127.0.0.1:0", "-socket", sockPath, "-no-browser"},
		nil,
	)
	launchURL := waitTrayLaunchURL(t, trayProc, 10*time.Second)
	verifyE2ETrayAuthAndStatus(t, launchURL)

	// 4. Clean SIGTERM shutdown of ivmesh-tray and ivmeshd (zero orphan processes).
	trayProc.sigtermAndWait(t)
	daemonProc.sigtermAndWait(t)

	// Confirm the LocalAPI listener is down after SIGTERM.
	if c, err := net.DialTimeout("unix", sockPath, 150*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("ivmeshd Unix socket still accepting connections after SIGTERM")
	} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ECONNREFUSED) {
		_ = err
	}
}
