//go:build linux

package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/dataplane/l3"
	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

func hasCapNetAdmin() bool {
	if os.Geteuid() == 0 {
		return true
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false
		}
		mask, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil {
			return false
		}
		const capNetAdminBit = 12
		return (mask & (1 << capNetAdminBit)) != 0
	}
	return false
}

func runIPCmd(args ...string) (string, error) {
	cmd := exec.Command("ip", args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestLinuxNftablesIsolationSyntax(t *testing.T) {
	nftBin, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft binary not installed")
	}

	plan, err := multimesh.BuildIsolationNftables(
		[]string{"tailscale0", "wt0"},
		[]multimesh.BridgeRuleSpec{
			{
				LegacyInterface: "tailscale0",
				MeshInterface:   "ivm0",
				InteropCIDR:     netip.MustParsePrefix("100.64.0.0/10"),
				MeshCIDR:        netip.MustParsePrefix("10.240.0.0/16"),
				NonSNATOutbound: false,
			},
			{
				LegacyInterface: "wt0",
				MeshInterface:   "ivm1",
				InteropCIDR:     netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
				MeshCIDR:        netip.MustParsePrefix("fd11:2233:4455::/48"),
				NonSNATOutbound: true,
			},
		},
	)
	if err != nil {
		t.Fatalf("BuildIsolationNftables: %v", err)
	}
	rendered := plan.Render()
	if !strings.Contains(rendered, "table inet ivmesh") {
		t.Fatalf("unexpected nftables output:\n%s", rendered)
	}

	runCheck := func(name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		cmd.Stdin = strings.NewReader(rendered)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	out, runErr := runCheck(nftBin, "-c", "-f", "-")
	if runErr == nil {
		return
	}
	verifyNftCheckFailure(t, nftBin, rendered, out, runErr, runCheck)
}

func verifyNftCheckFailure(
	t *testing.T,
	nftBin, rendered, out string,
	runErr error,
	runCheck func(string, ...string) (string, error),
) {
	t.Helper()
	low := strings.ToLower(out)
	if !strings.Contains(low, "operation not permitted") && !strings.Contains(low, "permission denied") {
		t.Fatalf("nft -c -f - syntax check failed: %v\noutput:\n%s\nruleset:\n%s", runErr, out, rendered)
	}
	sudoBin, serr := exec.LookPath("sudo")
	if serr != nil {
		t.Skipf("nft -c requires CAP_NET_ADMIN: %s", strings.TrimSpace(out))
	}
	out2, runErr2 := runCheck(sudoBin, "-n", nftBin, "-c", "-f", "-")
	if runErr2 == nil {
		return
	}
	low2 := strings.ToLower(out2)
	if strings.Contains(low2, "password") || strings.Contains(low2, "operation not permitted") || strings.Contains(low2, "permission denied") {
		t.Skipf("nft -c requires CAP_NET_ADMIN: %s", strings.TrimSpace(out))
	}
	t.Fatalf("sudo nft -c -f - failed: %v\noutput:\n%s\nruleset:\n%s", runErr2, out2, rendered)
}

type netnsWorkerConfig struct {
	Role            string                  `json:"role"` // "client" or "server"
	SharedDir       string                  `json:"shared_dir"`
	MeshID          string                  `json:"mesh_id"`
	NetID           uint32                  `json:"net_id"`
	PartitionSecret []byte                  `json:"partition_secret"`
	NodeID          [16]byte                `json:"node_id"`
	Serial          uint64                  `json:"serial"`
	BindAddr        string                  `json:"bind_addr"`
	MeshIPv4        string                  `json:"mesh_ipv4"`
	MeshIPv4Prefix  string                  `json:"mesh_ipv4_prefix"`
	MeshIPv6        string                  `json:"mesh_ipv6"`
	MeshIPv6Prefix  string                  `json:"mesh_ipv6_prefix"`
	PeerMeshIPv4    string                  `json:"peer_mesh_ipv4"`
	PeerMeshIPv6    string                  `json:"peer_mesh_ipv6"`
	TrustBundle     cert.ReplicaTrustBundle `json:"trust_bundle"`
	Rep1ID          string                  `json:"rep1_id"`
	Rep2ID          string                  `json:"rep2_id"`
	RepSuite        uint16                  `json:"rep_suite"`
	Rep1Priv        []byte                  `json:"rep1_priv"`
	Rep2Priv        []byte                  `json:"rep2_priv"`
}

type netnsPeerRecord struct {
	Cert      cert.NodeCert      `json:"cert"`
	Endpoints cert.NodeEndpoints `json:"endpoints"`
}

func writeJSONAtomic(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func waitForFile(ctx context.Context, path string) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for %s: %w", path, ctx.Err())
		case <-ticker.C:
		}
	}
}

func setupNetnsVethTopology(t *testing.T) (nsA, nsB, vethA string) {
	t.Helper()
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(rnd[:])
	nsA = "ivm-a-" + suffix
	nsB = "ivm-b-" + suffix
	vethA = "va" + suffix
	vethB := "vb" + suffix

	if out, err := runIPCmd("netns", "add", nsA); err != nil {
		t.Skipf("skipping Linux kernel netns/TUN test: ip netns add failed: %v (%s)", err, strings.TrimSpace(out))
	}
	t.Cleanup(func() { _, _ = runIPCmd("netns", "del", nsA) })
	if out, err := runIPCmd("netns", "add", nsB); err != nil {
		t.Fatalf("ip netns add %s: %v (%s)", nsB, err, strings.TrimSpace(out))
	}
	t.Cleanup(func() { _, _ = runIPCmd("netns", "del", nsB) })

	setupSteps := [][]string{
		{"link", "add", vethA, "type", "veth", "peer", "name", vethB},
		{"link", "set", vethA, "netns", nsA},
		{"link", "set", vethB, "netns", nsB},
		{"netns", "exec", nsA, "ip", "link", "set", "lo", "up"},
		{"netns", "exec", nsA, "ip", "link", "set", vethA, "up"},
		{"netns", "exec", nsA, "ip", "addr", "add", "172.31.250.1/24", "dev", vethA},
		{"netns", "exec", nsB, "ip", "link", "set", "lo", "up"},
		{"netns", "exec", nsB, "ip", "link", "set", vethB, "up"},
		{"netns", "exec", nsB, "ip", "addr", "add", "172.31.250.2/24", "dev", vethB},
	}
	for _, step := range setupSteps {
		if out, err := runIPCmd(step...); err != nil {
			t.Fatalf("ip %v failed: %v (%s)", step, err, strings.TrimSpace(out))
		}
	}
	return nsA, nsB, vethA
}

func startNetnsWorkerProc(t *testing.T, exe, ns, role, cfgPath string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("ip", "netns", "exec", ns, exe, "-test.run=^TestLinuxKernelNetnsWorkerHelper$", "-test.v")
	cmd.Env = append(os.Environ(),
		"IVMESH_NETNS_WORKER=1",
		"IVMESH_NETNS_CFG="+cfgPath,
	)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start netns worker %s (%s): %v", role, ns, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGKILL)
			_ = cmd.Wait()
		}
		if t.Failed() && buf.Len() > 0 {
			t.Logf("worker %s (%s) output:\n%s", role, ns, buf.String())
		}
	})
	return cmd
}

func maybeEnableNetnsNetem(t *testing.T, nsA, vethA string) bool {
	t.Helper()
	tcBin, err := exec.LookPath("tc")
	if err != nil {
		return false
	}
	tcCmd := exec.Command("ip", "netns", "exec", nsA, tcBin, "qdisc", "add", "dev", vethA, "root", "netem", "delay", "12ms", "4ms", "loss", "2%")
	if out, tcErr := tcCmd.CombinedOutput(); tcErr != nil {
		t.Logf("tc netem unavailable on host kernel (continuing without netem): %v (%s)", tcErr, strings.TrimSpace(string(out)))
		return false
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "exec", nsA, tcBin, "qdisc", "del", "dev", vethA, "root").Run()
	})
	return true
}

func writeNetnsWorkerConfigs(t *testing.T, sharedDir string) (cfgAPath, cfgBPath string) {
	t.Helper()
	const meshID = "mesh-kernel-netns"
	const netID uint32 = 113
	ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448)
	partSecret := []byte("linux-netns-kernel-tun-partition-secret")

	base := netnsWorkerConfig{
		SharedDir:       sharedDir,
		MeshID:          meshID,
		NetID:           netID,
		PartitionSecret: partSecret,
		TrustBundle:     *ca.trustBundle,
		Rep1ID:          ca.repIDs[0],
		Rep2ID:          ca.repIDs[1],
		RepSuite:        ca.repSuite,
		Rep1Priv:        ca.repPrivs[0],
		Rep2Priv:        ca.repPrivs[1],
	}
	cfgA := base
	cfgA.Role = "client"
	cfgA.NodeID = [16]byte{0xa1, 0x01, 0x02, 0x03}
	cfgA.Serial = 1001
	cfgA.BindAddr = "172.31.250.1:41001"
	cfgA.MeshIPv4 = "10.242.0.10"
	cfgA.MeshIPv4Prefix = "10.242.0.10/24"
	cfgA.MeshIPv6 = "fd42:9988:7766::10"
	cfgA.MeshIPv6Prefix = "fd42:9988:7766::10/64"
	cfgA.PeerMeshIPv4 = "10.242.0.20"
	cfgA.PeerMeshIPv6 = "fd42:9988:7766::20"

	cfgB := base
	cfgB.Role = "server"
	cfgB.NodeID = [16]byte{0xb2, 0x04, 0x05, 0x06}
	cfgB.Serial = 1002
	cfgB.BindAddr = "172.31.250.2:41002"
	cfgB.MeshIPv4 = "10.242.0.20"
	cfgB.MeshIPv4Prefix = "10.242.0.20/24"
	cfgB.MeshIPv6 = "fd42:9988:7766::20"
	cfgB.MeshIPv6Prefix = "fd42:9988:7766::20/64"
	cfgB.PeerMeshIPv4 = "10.242.0.10"
	cfgB.PeerMeshIPv6 = "fd42:9988:7766::10"

	cfgAPath = filepath.Join(sharedDir, "worker_a.json")
	cfgBPath = filepath.Join(sharedDir, "worker_b.json")
	if err := writeJSONAtomic(cfgAPath, cfgA); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(cfgBPath, cfgB); err != nil {
		t.Fatal(err)
	}
	return cfgAPath, cfgBPath
}

func TestLinuxKernelTUNNetnsEncryptedTraffic(t *testing.T) {
	if !hasCapNetAdmin() {
		t.Skip("skipping Linux kernel netns/TUN test: requires root or CAP_NET_ADMIN")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("skipping Linux kernel netns/TUN test: /dev/net/tun unavailable: %v", err)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("skipping Linux kernel netns/TUN test: iproute2 ip command not installed")
	}

	nsA, nsB, vethA := setupNetnsVethTopology(t)
	sharedDir := t.TempDir()
	cfgAPath, cfgBPath := writeNetnsWorkerConfigs(t, sharedDir)

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cmdB := startNetnsWorkerProc(t, exe, nsB, "server", cfgBPath)
	cmdA := startNetnsWorkerProc(t, exe, nsA, "client", cfgAPath)

	waitCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Wait for round 1 (clean veth IPv4/IPv6 UDP + TCP over encrypted kernel TUN).
	if err := waitForFile(waitCtx, filepath.Join(sharedDir, "round1.done")); err != nil {
		t.Fatalf("round 1 did not complete: %v", err)
	}

	netemActive := maybeEnableNetnsNetem(t, nsA, vethA)
	if err := os.WriteFile(filepath.Join(sharedDir, "round2.go"), []byte(strconv.FormatBool(netemActive)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Wait for round 2 completion (client exits 0 right after).
	if err := waitForFile(waitCtx, filepath.Join(sharedDir, "round2.done")); err != nil {
		t.Fatalf("round 2 (netem=%v) did not complete: %v", netemActive, err)
	}

	if err := cmdA.Wait(); err != nil {
		t.Fatalf("client worker exited with error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sharedDir, "shutdown.go"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = cmdB.Process.Signal(syscall.SIGTERM)
	if err := cmdB.Wait(); err != nil {
		t.Fatalf("server worker exited with error: %v", err)
	}
}

func verifyKernelSOMark(t *testing.T, ctx context.Context, sockCtrl func(string, string, syscall.RawConn) error) {
	t.Helper()
	lc := net.ListenConfig{Control: sockCtrl}
	probePC, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("SO_MARK probe ListenPacket: %v", err)
	}
	defer probePC.Close()
	udpConn, ok := probePC.(*net.UDPConn)
	if !ok {
		t.Fatal("probe socket is not *net.UDPConn")
	}
	rawConn, err := udpConn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var gotMark int
	var markErr error
	if err := rawConn.Control(func(fd uintptr) {
		gotMark, markErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}); err != nil {
		t.Fatalf("rawConn.Control: %v", err)
	}
	if markErr != nil {
		t.Fatalf("getsockopt(SO_MARK): %v", markErr)
	}
	if uint32(gotMark) != routing.DefaultLinuxFwMark {
		t.Fatalf("kernel SO_MARK = %#x, want %#x", gotMark, routing.DefaultLinuxFwMark)
	}
}

func setupNetnsKernelTUN(t *testing.T, cfg netnsWorkerConfig) *device.KernelTUN {
	t.Helper()
	ktun, err := device.NewKernelTUN("ivm0", l3.DefaultTUNMTU)
	if err != nil {
		t.Fatalf("NewKernelTUN: %v", err)
	}
	tunSetup := [][]string{
		{"addr", "add", cfg.MeshIPv4Prefix, "dev", ktun.Name()},
		{"-6", "addr", "add", cfg.MeshIPv6Prefix, "dev", ktun.Name(), "nodad"},
		{"link", "set", ktun.Name(), "mtu", strconv.Itoa(l3.DefaultTUNMTU), "up"},
	}
	for _, step := range tunSetup {
		if out, err := runIPCmd(step...); err != nil {
			_ = ktun.Close()
			t.Fatalf("ip %v failed: %v (%s)", step, err, strings.TrimSpace(out))
		}
	}
	return ktun
}

func buildNetnsNodeIdentityAndCert(t *testing.T, cfg netnsWorkerConfig) (*ivnp.Identity, *cert.NodeCert, []byte) {
	t.Helper()
	id, err := ivnp.GenerateIdentity()
	if err != nil {
		t.Fatalf("ivnp.GenerateIdentity: %v", err)
	}
	sigSuite, err := sign.Lookup(sign.SuiteMLDSA87Ed448)
	if err != nil {
		id.ReleaseSensitive()
		t.Fatalf("sign.Lookup: %v", err)
	}
	nodePub, nodePriv, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		id.ReleaseSensitive()
		t.Fatalf("sign.GenerateKey: %v", err)
	}
	now := time.Now().Unix()
	nodeCert := &cert.NodeCert{
		MeshID:          cfg.MeshID,
		NodeID:          cfg.NodeID,
		IdentitySuiteID: sign.SuiteMLDSA87Ed448,
		IdentityPubKey:  nodePub,
		IVNPDestHash:    [32]byte(id.Hash()),
		MeshIPv4:        cfg.MeshIPv4,
		MeshIPv6:        cfg.MeshIPv6,
		Tags:            []string{"tag:netns"},
		NotBefore:       now - 60,
		NotAfter:        now + 86400,
		Serial:          cfg.Serial,
		KeyEpoch:        1,
	}
	s1, err := cert.SignNodeCert(rand.Reader, nodeCert, cfg.Rep1ID, cfg.RepSuite, cfg.Rep1Priv)
	if err != nil {
		id.ReleaseSensitive()
		t.Fatalf("SignNodeCert 1: %v", err)
	}
	s2, err := cert.SignNodeCert(rand.Reader, nodeCert, cfg.Rep2ID, cfg.RepSuite, cfg.Rep2Priv)
	if err != nil {
		id.ReleaseSensitive()
		t.Fatalf("SignNodeCert 2: %v", err)
	}
	nodeCert.QuorumSigs = []cert.QuorumSignature{s1, s2}
	return id, nodeCert, nodePriv
}

func exchangeNetnsPeerRecord(t *testing.T, ctx context.Context, cfg netnsWorkerConfig, eng *engine.Engine, nodeCert *cert.NodeCert, nodePriv []byte) netnsPeerRecord {
	t.Helper()
	ri, err := eng.ExportLocalRouterInfo()
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo: %v", err)
	}
	ep := &cert.NodeEndpoints{
		MeshID:             cfg.MeshID,
		NodeID:             cfg.NodeID,
		Seq:                1,
		ExpiresAt:          time.Now().Unix() + 3600,
		IVNPRouterHash:     [32]byte(eng.Router().Hash()),
		IVNPDestB32:        eng.Destination().B32(),
		IVNPRouterInfoWire: ri,
	}
	if err := cert.SignNodeEndpoints(rand.Reader, ep, sign.SuiteMLDSA87Ed448, nodePriv); err != nil {
		t.Fatalf("SignNodeEndpoints: %v", err)
	}

	myFile := filepath.Join(cfg.SharedDir, "peer_"+cfg.Role+".json")
	peerRole := "server"
	if cfg.Role == "server" {
		peerRole = "client"
	}
	peerFile := filepath.Join(cfg.SharedDir, "peer_"+peerRole+".json")
	if err := writeJSONAtomic(myFile, netnsPeerRecord{Cert: *nodeCert, Endpoints: *ep}); err != nil {
		t.Fatalf("write peer record: %v", err)
	}
	if err := waitForFile(ctx, peerFile); err != nil {
		t.Fatal(err)
	}
	rawPeer, err := os.ReadFile(peerFile)
	if err != nil {
		t.Fatalf("read peer record: %v", err)
	}
	var peerRec netnsPeerRecord
	if err := json.Unmarshal(rawPeer, &peerRec); err != nil {
		t.Fatalf("unmarshal peer record: %v", err)
	}
	return peerRec
}

func TestLinuxKernelNetnsWorkerHelper(t *testing.T) {
	if os.Getenv("IVMESH_NETNS_WORKER") != "1" {
		t.Skip("helper process for TestLinuxKernelTUNNetnsEncryptedTraffic")
	}

	rawCfg, err := os.ReadFile(os.Getenv("IVMESH_NETNS_CFG"))
	if err != nil {
		t.Fatalf("read worker config: %v", err)
	}
	var cfg netnsWorkerConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		t.Fatalf("unmarshal worker config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()

	// 1. Verify SO_MARK loop-prevention socket control applies DefaultLinuxFwMark on a real kernel socket.
	sockCtrl := routing.SocketControlFunc(routing.SocketControlConfig{
		LinuxFwMark: routing.DefaultLinuxFwMark,
	})
	verifyKernelSOMark(t, ctx, sockCtrl)

	// 2. Create a real Linux kernel TUN interface via device.NewKernelTUN.
	ktun := setupNetnsKernelTUN(t, cfg)
	defer ktun.Close()

	// 3. Generate IVNP identity + Cat-5 node certificate inside this netns.
	id, nodeCert, nodePriv := buildNetnsNodeIdentityAndCert(t, cfg)
	defer id.ReleaseSensitive()

	policy, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{
			{
				ID:     "allow-netns-nodes",
				Src:    []string{"tag:netns"},
				Dst:    []string{"tag:netns"},
				Proto:  "any",
				Action: acl.ActionAllow,
			},
		},
	})
	if err != nil {
		t.Fatalf("acl.Compile: %v", err)
	}

	bindAP := netip.MustParseAddrPort(cfg.BindAddr)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := engine.New(ctx, engine.EngineConfig{
		IVNP: engine.IVNPOptions{
			MeshID:          cfg.MeshID,
			NetID:           cfg.NetID,
			PartitionSecret: cfg.PartitionSecret,
			Mode:            engine.ModeDirectZeroHop,
			Profile:         engine.ProfileDesktop,
			IsRelay:         true,
			Identity:        id,
			SocketControl:   sockCtrl,
			PeerAddressPol:  ivnp.PeerAddressPolicyAny,
			EnableVQUIC:     true,
			DisableVTLS:     true,
			VQUICBind:       bindAP,
			VQUICAdvertised: bindAP,
			VQUICSNIs:       []string{"fonts.gstatic.com"},
			Logger:          logger,
		},
		Device: ktun,
		Handshake: handshake.Config{
			MeshID:         cfg.MeshID,
			KEMSuiteID:     kem.SuiteP521MLKEM1024,
			OfferedAEADs:   []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305},
			PreferredAEADs: []uint16{aead.SuiteAES256GCM},
			LocalCert:      nodeCert,
			LocalPrivKey:   nodePriv,
			TrustBundle:    &cfg.TrustBundle,
		},
		Policy: policy,
		LocalContext: cryptokey.LocalContext{
			MountedMeshCIDRs: []netip.Prefix{
				netip.MustParsePrefix("10.242.0.0/24"),
				netip.MustParsePrefix("fd42:9988:7766::/64"),
			},
		},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	peerRec := exchangeNetnsPeerRecord(t, ctx, cfg, eng, nodeCert, nodePriv)
	if err := eng.UpsertPeer(ctx, engine.PeerConfig{Cert: &peerRec.Cert, Endpoints: &peerRec.Endpoints}); err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}
	if err := eng.WaitReady(ctx); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	if cfg.Role == "server" {
		runNetnsEchoServer(t, ctx, cfg)
		return
	}
	runNetnsEchoClient(t, ctx, cfg)
}

func runNetnsEchoServer(t *testing.T, ctx context.Context, cfg netnsWorkerConfig) {
	t.Helper()
	udp4, err := net.ListenPacket("udp4", net.JoinHostPort(cfg.MeshIPv4, "19001"))
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer udp4.Close()

	udp6, err := net.ListenPacket("udp6", net.JoinHostPort(cfg.MeshIPv6, "19002"))
	if err != nil {
		t.Fatalf("listen udp6: %v", err)
	}
	defer udp6.Close()

	tcp4, err := net.Listen("tcp4", net.JoinHostPort(cfg.MeshIPv4, "19003"))
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer tcp4.Close()

	tcp6, err := net.Listen("tcp6", net.JoinHostPort(cfg.MeshIPv6, "19004"))
	if err != nil {
		t.Fatalf("listen tcp6: %v", err)
	}
	defer tcp6.Close()

	serveUDP := func(pc net.PacketConn) {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}
	serveTCP := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}

	go serveUDP(udp4)
	go serveUDP(udp6)
	go serveTCP(tcp4)
	go serveTCP(tcp6)

	if err := os.WriteFile(filepath.Join(cfg.SharedDir, "server.ready"), []byte("1"), 0o600); err != nil {
		t.Fatalf("write server.ready: %v", err)
	}

	shutdownMarker := filepath.Join(cfg.SharedDir, "shutdown.go")
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := os.Stat(shutdownMarker); err == nil {
				return
			}
		}
	}
}

func verifyNetnsUDPEcho(t *testing.T, tag, network, addr string) {
	t.Helper()
	want := []byte(fmt.Sprintf("ivmesh-netns-%s-%s", tag, network))
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatalf("%s %s dial %s: %v", tag, network, addr, err)
	}
	defer c.Close()
	buf := make([]byte, 512)
	for attempt := range 12 {
		_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		if _, err := c.Write(want); err != nil {
			t.Fatalf("%s %s write: %v", tag, network, err)
		}
		n, err := c.Read(buf)
		if err == nil && bytes.Equal(buf[:n], want) {
			return
		}
		if attempt == 11 {
			t.Fatalf("%s %s echo failed after retries: err=%v", tag, network, err)
		}
	}
}

func verifyNetnsTCPEcho(t *testing.T, ctx context.Context, tag, network, addr string) {
	t.Helper()
	dialer := net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		t.Fatalf("%s %s dial %s: %v", tag, network, addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	payload := bytes.Repeat([]byte(fmt.Sprintf("ivmesh-tcp-%s-%s|", tag, network)), 160) // ~4 KiB multi-segment
	errCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
		errCh <- wErr
	}()
	got, rErr := io.ReadAll(conn)
	wErr := <-errCh
	if wErr != nil && !errors.Is(wErr, io.EOF) {
		t.Fatalf("%s %s write: %v", tag, network, wErr)
	}
	if rErr != nil {
		t.Fatalf("%s %s read: %v", tag, network, rErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("%s %s echo mismatch: got %d bytes, want %d", tag, network, len(got), len(payload))
	}
}

func runNetnsEchoClient(t *testing.T, ctx context.Context, cfg netnsWorkerConfig) {
	t.Helper()
	if err := waitForFile(ctx, filepath.Join(cfg.SharedDir, "server.ready")); err != nil {
		t.Fatal(err)
	}

	verifyTrafficRound := func(tag string) {
		t.Helper()
		verifyNetnsUDPEcho(t, tag, "udp4", net.JoinHostPort(cfg.PeerMeshIPv4, "19001"))
		verifyNetnsUDPEcho(t, tag, "udp6", net.JoinHostPort(cfg.PeerMeshIPv6, "19002"))
		verifyNetnsTCPEcho(t, ctx, tag, "tcp4", net.JoinHostPort(cfg.PeerMeshIPv4, "19003"))
		verifyNetnsTCPEcho(t, ctx, tag, "tcp6", net.JoinHostPort(cfg.PeerMeshIPv6, "19004"))
	}

	verifyTrafficRound("clean")
	if err := os.WriteFile(filepath.Join(cfg.SharedDir, "round1.done"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := waitForFile(ctx, filepath.Join(cfg.SharedDir, "round2.go")); err != nil {
		t.Fatal(err)
	}
	verifyTrafficRound("netem")
	if err := os.WriteFile(filepath.Join(cfg.SharedDir, "round2.done"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
}
