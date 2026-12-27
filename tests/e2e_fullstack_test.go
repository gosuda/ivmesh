//go:build unix

package tests

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
)

const fullStackPreAuthSecret = "fullstack-e2e-preauth-secret-cat5"

func reserveUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveUDPAddr: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func waitControlIVNPReady(t *testing.T, mp *managedProcess, timeout time.Duration) string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case line := <-mp.lines:
			var rec struct {
				Msg string `json:"msg"`
				B32 string `json:"b32"`
			}
			if err := json.Unmarshal([]byte(line), &rec); err == nil &&
				rec.Msg == "starting ivnp node control listener" && rec.B32 != "" {
				return rec.B32
			}
		case err := <-mp.done:
			t.Fatalf("%s exited before IVNP listener was ready: %v\nlogs:\n%s", mp.name, err, mp.logSnapshot())
		case <-deadline:
			t.Fatalf("timed out waiting for %s IVNP control listener\nlogs:\n%s", mp.name, mp.logSnapshot())
		}
	}
}

type cliStatusPayload struct {
	DaemonVersion string `json:"daemonVersion"`
	UserspaceMode bool   `json:"userspaceMode"`
	Meshes        []struct {
		Mesh             string `json:"mesh"`
		MeshID           string `json:"meshId"`
		SelfIPv4         string `json:"selfIpv4"`
		SelfNodeID       string `json:"selfNodeId"`
		IvnpDestB32      string `json:"ivnpDestB32"`
		PolicyEpoch      string `json:"policyEpoch"`
		ControlConnected bool   `json:"controlConnected"`
		Peers            []struct {
			Hostname string `json:"hostname"`
			MeshIPv4 string `json:"meshIpv4"`
			Direct   bool   `json:"direct"`
		} `json:"peers"`
	} `json:"meshes"`
}

func runCLIForTest(t *testing.T, cliBin, sockPath string, daemonProc *managedProcess, args ...string) string {
	t.Helper()
	full := append([]string{"--socket", sockPath}, args...)
	out, err := exec.Command(cliBin, full...).CombinedOutput()
	if err != nil {
		t.Fatalf("ivmesh %v failed: %v\noutput:\n%s\ndaemon logs:\n%s",
			args, err, string(out), daemonProc.logSnapshot())
	}
	return string(out)
}

func waitPeerVisibleInStatus(
	t *testing.T,
	cliBin, sockPath string,
	daemonProc *managedProcess,
	wantPeerHostname string,
	timeout time.Duration,
) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastRaw string
	for time.Now().Before(deadline) {
		raw := runCLIForTest(t, cliBin, sockPath, daemonProc, "status", "--json")
		lastRaw = raw
		var st cliStatusPayload
		if err := json.Unmarshal([]byte(raw), &st); err == nil && len(st.Meshes) == 1 {
			m := st.Meshes[0]
			if m.ControlConnected && m.SelfNodeID != "" && m.IvnpDestB32 != "" {
				for _, p := range m.Peers {
					if p.Hostname == wantPeerHostname && p.MeshIPv4 != "" {
						return
					}
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for peer %q in status:\nlast status:\n%s\ndaemon logs:\n%s",
		wantPeerHostname, lastRaw, daemonProc.logSnapshot())
}

func writeFullStackNodeConfig(
	t *testing.T,
	nodeName, stateDir, sockPath string,
	prof *v1alpha1.MeshProfileSpec,
) string {
	t.Helper()
	cloned := prof.CloneVT()
	vtlsAddr := reserveTCP(t).String()
	vquicAddr := reserveUDPAddr(t)
	cloned.Veil = &v1alpha1.VeilTransportSpec{
		VtlsBindAddr:        vtlsAddr,
		VtlsAdvertisedAddr:  vtlsAddr,
		VquicBindAddr:       vquicAddr,
		VquicAdvertisedAddr: vquicAddr,
		VtlsSnis:            []string{"fonts.gstatic.com"},
		VquicSnis:           []string{"fonts.gstatic.com"},
		DisableAutoPin:      true,
	}
	cfg := &v1alpha1.NodeConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindNodeConfig,
		Metadata:   &v1alpha1.ObjectMeta{Name: nodeName},
		Spec: &v1alpha1.NodeConfigSpec{
			StateDir:          stateDir,
			LocalApiSocket:    sockPath,
			UserspaceMode:     true,
			StrictCoexistence: true,
			AllowLanAccess:    true,
			LinuxRoutingTable: v1alpha1.DefaultLinuxRoutingTable,
			LinuxFwmark:       v1alpha1.DefaultLinuxFWMark,
			Meshes: []*v1alpha1.MeshMount{{
				Name:          "ops",
				TunName:       "ivm0",
				InlineProfile: cloned,
			}},
		},
	}
	raw, err := config.MarshalYAML(cfg)
	if err != nil {
		t.Fatalf("MarshalYAML %s: %v", nodeName, err)
	}
	p := filepath.Join(stateDir, "node.yaml")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func verifyAdminOverviewHasNodes(t *testing.T, adminAddr string, wantNodes ...string) {
	t.Helper()
	baseURL := "http://" + adminAddr
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	cli := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	loginReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/login", strings.NewReader(e2eClusterAdminSecret))
	loginReq.Header.Set("Origin", baseURL)
	loginResp, err := cli.Do(loginReq)
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("admin login status = %d, want 200", loginResp.StatusCode)
	}

	ovResp, err := cli.Get(baseURL + "/api/v1/overview")
	if err != nil {
		t.Fatalf("GET /api/v1/overview: %v", err)
	}
	body, _ := io.ReadAll(ovResp.Body)
	ovResp.Body.Close()
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/overview = %d %s", ovResp.StatusCode, string(body))
	}
	text := string(body)
	for _, want := range wantNodes {
		if !strings.Contains(text, want) {
			t.Fatalf("admin overview missing node %q:\n%s", want, text)
		}
	}
}

func TestE2EMultiProcessFullStack(t *testing.T) {
	bins := buildE2EBinaries(t, "ivmesh-control", "ivmeshd", "ivmesh")
	t.Run("LoopbackH2C", func(t *testing.T) {
		runFullStackLoopbackH2C(t, bins)
	})
	t.Run("PureVeilStrictCamouflage", func(t *testing.T) {
		runFullStackPureVeilStrictCamouflage(t, bins)
	})
}

func runFullStackLoopbackH2C(t *testing.T, bins map[string]string) {
	t.Helper()
	ctrlBin := bins["ivmesh-control"]
	daemonBin := bins["ivmeshd"]
	cliBin := bins["ivmesh"]

	workDir := t.TempDir()
	ctrlDir := filepath.Join(workDir, "ctrl")
	if err := os.MkdirAll(ctrlDir, 0o700); err != nil {
		t.Fatalf("mkdir ctrlDir: %v", err)
	}

	// 1. keygen + bootstrap.
	if out, err := exec.Command(ctrlBin, "keygen", "--data-dir", ctrlDir, "--replica-id", "ctrl-0").CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, string(out))
	}
	nodeAddr := reserveTCP(t).String()
	adminAddr := reserveTCP(t).String()
	bootstrapPath := filepath.Join(workDir, "bootstrap.json")
	profilePath := filepath.Join(workDir, "mesh-profile.yaml")

	bootCmd := exec.Command(ctrlBin, "bootstrap",
		"--out", bootstrapPath,
		"--profile-out", profilePath,
		"--mesh-id", "ops",
		"--ipv4-cidr", "10.240.0.0/16",
		"--control-endpoint", "http://"+nodeAddr,
		"--default-allow",
		"--preauth-reusable",
		"--replica-pub", filepath.Join(ctrlDir, "replica.pub.json"),
	)
	bootCmd.Env = append(os.Environ(), "IVMESH_BOOTSTRAP_PREAUTH="+fullStackPreAuthSecret)
	if out, err := bootCmd.CombinedOutput(); err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, string(out))
	}

	ctrlCfg := &v1alpha1.ControlServerConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindControlServerConfig,
		Metadata:   &v1alpha1.ObjectMeta{Name: "ctrl-0"},
		Spec: &v1alpha1.ControlServerSpec{
			ClusterId:         101,
			ReplicaIndex:      0,
			ReplicaId:         []byte("ctrl-0"),
			DataDir:           ctrlDir,
			NodeRpcListenAddr: nodeAddr,
			AdminUiListenAddr: adminAddr,
			IvnpNetId:         v1alpha1.DefaultIVNPNetID,
			KemSuiteId:        uint32(v1alpha1.KEMSuiteP521MLKEM1024),
			SignSuiteId:       uint32(v1alpha1.SignSuiteMLDSA87Ed448),
			PreferredAeads:    []uint32{uint32(v1alpha1.AEADSuiteAES256GCM)},
			Audit:             &v1alpha1.AuditSinkConfig{Mode: "noop"},
		},
	}
	ctrlYAML, err := config.MarshalYAML(ctrlCfg)
	if err != nil {
		t.Fatalf("MarshalYAML ctrl: %v", err)
	}
	ctrlCfgPath := filepath.Join(ctrlDir, "control.yaml")
	if err := os.WriteFile(ctrlCfgPath, ctrlYAML, 0o600); err != nil {
		t.Fatalf("write control.yaml: %v", err)
	}

	ctrlProc := startManagedProcess(
		t,
		"ivmesh-control",
		ctrlBin,
		[]string{"serve", "--config", ctrlCfgPath, "--bootstrap", bootstrapPath},
		[]string{"IVMESH_ADMIN_SECRET=" + e2eClusterAdminSecret},
	)
	ep := waitControlReplicaReady(t, ctrlProc, 20*time.Second)

	profObj, err := config.LoadMeshProfileFile(profilePath)
	if err != nil {
		t.Fatalf("LoadMeshProfileFile: %v", err)
	}
	profObj.Spec.ControlEndpoints = []string{"http://" + ep.nodeAddr}

	// 2. Boot two real ivmeshd -userspace daemons.
	sockDirA := makeShortSocketDir(t)
	sockDirB := makeShortSocketDir(t)
	sockA := filepath.Join(sockDirA, "a.sock")
	sockB := filepath.Join(sockDirB, "b.sock")
	stateA := filepath.Join(workDir, "node-a")
	stateB := filepath.Join(workDir, "node-b")
	_ = os.MkdirAll(stateA, 0o700)
	_ = os.MkdirAll(stateB, 0o700)

	cfgA := writeFullStackNodeConfig(t, "node-a", stateA, sockA, profObj.Spec)
	cfgB := writeFullStackNodeConfig(t, "node-b", stateB, sockB, profObj.Spec)

	daemonA := startManagedProcess(t, "ivmeshd-a", daemonBin, []string{"-config", cfgA, "-socket", sockA, "-userspace"}, nil)
	daemonB := startManagedProcess(t, "ivmeshd-b", daemonBin, []string{"-config", cfgB, "-socket", sockB, "-userspace"}, nil)
	waitUnixSocketReady(t, sockA, daemonA, 15*time.Second)
	waitUnixSocketReady(t, sockB, daemonB, 15*time.Second)

	// 3. Enroll & activate both nodes via ivmesh up --pre-auth-key.
	runCLIForTest(t, cliBin, sockA, daemonA, "up", "--pre-auth-key", fullStackPreAuthSecret)
	runCLIForTest(t, cliBin, sockB, daemonB, "up", "--pre-auth-key", fullStackPreAuthSecret)

	// 4. Wait for SyncStream convergence so node-a sees node-b and vice versa.
	waitPeerVisibleInStatus(t, cliBin, sockA, daemonA, "node-b", 20*time.Second)
	waitPeerVisibleInStatus(t, cliBin, sockB, daemonB, "node-a", 20*time.Second)

	// 5. Real encrypted Cat-5 Ping over IVNP Veil resolving MagicDNS FQDN.
	pingOut := runCLIForTest(t, cliBin, sockA, daemonA, "ping", "node-b.ops.ivmesh.internal", "--count", "2")
	if !strings.Contains(pingOut, "seq=1") || !strings.Contains(pingOut, "seq=2") || strings.Contains(pingOut, "err=") {
		t.Fatalf("unexpected real Cat-5 ping output:\n%s\ndaemonA logs:\n%s\ndaemonB logs:\n%s",
			pingOut, daemonA.logSnapshot(), daemonB.logSnapshot())
	}

	// 6. Verify Admin WebUI live overview reflects both enrolled nodes.
	verifyAdminOverviewHasNodes(t, ep.adminAddr, "node-a", "node-b")

	// 7. Clean SIGTERM shutdown of all three processes.
	daemonA.sigtermAndWait(t)
	daemonB.sigtermAndWait(t)
	ctrlProc.sigtermAndWait(t)
}

func startPureVeilControlForFullStack(
	t *testing.T,
	ctrlBin, workDir string,
) (*managedProcess, *v1alpha1.MeshProfileSpec) {
	t.Helper()
	const meshID = "ops-veil"
	const partSecret = "pure-veil-partition-secret-cat5"

	ctrlDir := filepath.Join(workDir, "ctrl-veil")
	if err := os.MkdirAll(ctrlDir, 0o700); err != nil {
		t.Fatalf("mkdir ctrlDir: %v", err)
	}
	if out, err := exec.Command(ctrlBin, "keygen", "--data-dir", ctrlDir, "--replica-id", "ctrl-veil-0").CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, string(out))
	}

	bootstrapPath := filepath.Join(workDir, "bootstrap.json")
	profilePath := filepath.Join(workDir, "mesh-profile.yaml")
	bootCmd := exec.Command(ctrlBin, "bootstrap",
		"--out", bootstrapPath,
		"--profile-out", profilePath,
		"--mesh-id", meshID,
		"--ipv4-cidr", "10.242.0.0/16",
		"--strict-camouflage",
		"--default-allow",
		"--preauth-reusable",
		"--ivnp-partition-secret", partSecret,
		"--replica-pub", filepath.Join(ctrlDir, "replica.pub.json"),
	)
	bootCmd.Env = append(os.Environ(), "IVMESH_BOOTSTRAP_PREAUTH="+fullStackPreAuthSecret)
	if out, err := bootCmd.CombinedOutput(); err != nil {
		t.Fatalf("bootstrap strict: %v\n%s", err, string(out))
	}

	ctrlVTLS := reserveTCP(t).String()
	ctrlVQUIC := reserveUDPAddr(t)
	ctrlCfg := &v1alpha1.ControlServerConfig{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindControlServerConfig,
		Metadata:   &v1alpha1.ObjectMeta{Name: "ctrl-veil-0"},
		Spec: &v1alpha1.ControlServerSpec{
			ClusterId:           202,
			ReplicaIndex:        0,
			ReplicaId:           []byte("ctrl-veil-0"),
			DataDir:             ctrlDir,
			NodeRpcListenAddr:   "",
			AdminUiListenAddr:   "",
			EnableIvnpListener:  true,
			IvnpMeshId:          meshID,
			IvnpNetId:           v1alpha1.DefaultIVNPNetID,
			IvnpPartitionSecret: []byte(partSecret),
			Veil: &v1alpha1.VeilTransportSpec{
				VtlsBindAddr:        ctrlVTLS,
				VtlsAdvertisedAddr:  ctrlVTLS,
				VquicBindAddr:       ctrlVQUIC,
				VquicAdvertisedAddr: ctrlVQUIC,
				VtlsSnis:            []string{"fonts.gstatic.com"},
				VquicSnis:           []string{"fonts.gstatic.com"},
				DisableAutoPin:      true,
			},
			KemSuiteId:     uint32(v1alpha1.KEMSuiteP521MLKEM1024),
			SignSuiteId:    uint32(v1alpha1.SignSuiteMLDSA87Ed448),
			PreferredAeads: []uint32{uint32(v1alpha1.AEADSuiteAES256GCM)},
			Audit:          &v1alpha1.AuditSinkConfig{Mode: "noop"},
		},
	}
	ctrlYAML, err := config.MarshalYAML(ctrlCfg)
	if err != nil {
		t.Fatalf("MarshalYAML ctrl veil: %v", err)
	}
	ctrlCfgPath := filepath.Join(ctrlDir, "control.yaml")
	if err := os.WriteFile(ctrlCfgPath, ctrlYAML, 0o600); err != nil {
		t.Fatalf("write control.yaml: %v", err)
	}

	ctrlProc := startManagedProcess(
		t,
		"ivmesh-control-veil",
		ctrlBin,
		[]string{"serve", "--config", ctrlCfgPath, "--bootstrap", bootstrapPath},
		nil,
	)
	ctrlB32 := waitControlIVNPReady(t, ctrlProc, 25*time.Second)

	ctrlRIPath := filepath.Join(ctrlDir, "ivnp", "routerinfo.bin")
	ctrlRI, err := os.ReadFile(ctrlRIPath)
	if err != nil || len(ctrlRI) == 0 {
		t.Fatalf("read control RouterInfo %s: err=%v len=%d", ctrlRIPath, err, len(ctrlRI))
	}

	profObj, err := config.LoadMeshProfileFile(profilePath)
	if err != nil {
		t.Fatalf("LoadMeshProfileFile strict: %v", err)
	}
	profObj.Spec.StrictCamouflage = true
	profObj.Spec.Ipv6Enabled = false
	profObj.Spec.TunMtu = v1alpha1.StrictCamouflageMTU
	profObj.Spec.ControlEndpoints = []string{"ivnp://" + ctrlB32}
	profObj.Spec.BootstrapRelays = []*v1alpha1.BootstrapPeer{{
		Name:             "ctrl-veil-0",
		IvnpDestB32:      ctrlB32,
		RouterInfoWire:   ctrlRI,
		IsControlReplica: true,
	}}
	return ctrlProc, profObj.Spec
}

func assertStrictCamouflageNetcheck(t *testing.T, cliBin, sockA string, daemonA *managedProcess) {
	t.Helper()
	ncRaw := runCLIForTest(t, cliBin, sockA, daemonA, "netcheck", "--json")
	var nc struct {
		IPv6Reachable    bool `json:"ipv6Reachable"`
		ControlEndpoints []struct {
			Endpoint  string `json:"endpoint"`
			Reachable bool   `json:"reachable"`
		} `json:"controlEndpoints"`
	}
	if err := json.Unmarshal([]byte(ncRaw), &nc); err != nil {
		t.Fatalf("parse netcheck --json: %v\n%s", err, ncRaw)
	}
	if nc.IPv6Reachable {
		t.Fatalf("StrictCamouflage Netcheck reported ipv6Reachable=true:\n%s", ncRaw)
	}
	if len(nc.ControlEndpoints) != 1 || !strings.HasPrefix(nc.ControlEndpoints[0].Endpoint, "ivnp://") || !nc.ControlEndpoints[0].Reachable {
		t.Fatalf("expected reachable ivnp:// control endpoint in StrictCamouflage netcheck:\n%s", ncRaw)
	}
}

func runFullStackPureVeilStrictCamouflage(t *testing.T, bins map[string]string) {
	t.Helper()
	workDir := t.TempDir()
	ctrlProc, profSpec := startPureVeilControlForFullStack(t, bins["ivmesh-control"], workDir)

	sockA := filepath.Join(makeShortSocketDir(t), "a.sock")
	sockB := filepath.Join(makeShortSocketDir(t), "b.sock")
	stateA := filepath.Join(workDir, "veil-a")
	stateB := filepath.Join(workDir, "veil-b")
	_ = os.MkdirAll(stateA, 0o700)
	_ = os.MkdirAll(stateB, 0o700)

	cfgA := writeFullStackNodeConfig(t, "veil-a", stateA, sockA, profSpec)
	cfgB := writeFullStackNodeConfig(t, "veil-b", stateB, sockB, profSpec)

	daemonBin := bins["ivmeshd"]
	cliBin := bins["ivmesh"]
	daemonA := startManagedProcess(t, "ivmeshd-veil-a", daemonBin, []string{"-config", cfgA, "-socket", sockA, "-userspace"}, nil)
	daemonB := startManagedProcess(t, "ivmeshd-veil-b", daemonBin, []string{"-config", cfgB, "-socket", sockB, "-userspace"}, nil)
	waitUnixSocketReady(t, sockA, daemonA, 15*time.Second)
	waitUnixSocketReady(t, sockB, daemonB, 15*time.Second)

	runCLIForTest(t, cliBin, sockA, daemonA, "up", "--pre-auth-key", fullStackPreAuthSecret)
	runCLIForTest(t, cliBin, sockB, daemonB, "up", "--pre-auth-key", fullStackPreAuthSecret)

	waitPeerVisibleInStatus(t, cliBin, sockA, daemonA, "veil-b", 25*time.Second)
	waitPeerVisibleInStatus(t, cliBin, sockB, daemonB, "veil-a", 25*time.Second)

	pingOut := runCLIForTest(t, cliBin, sockA, daemonA, "ping", "veil-b.ops.ivmesh.internal", "--count", "2")
	if !strings.Contains(pingOut, "seq=1") || !strings.Contains(pingOut, "seq=2") || strings.Contains(pingOut, "err=") {
		t.Fatalf("unexpected Pure-Veil strict camouflage ping output:\n%s\ndaemonA logs:\n%s\ndaemonB logs:\n%s",
			pingOut, daemonA.logSnapshot(), daemonB.logSnapshot())
	}

	assertStrictCamouflageNetcheck(t, cliBin, sockA, daemonA)

	daemonA.sigtermAndWait(t)
	daemonB.sigtermAndWait(t)
	ctrlProc.sigtermAndWait(t)
}
