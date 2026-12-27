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
	"sync/atomic"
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
	"gosuda.org/ivmesh/internal/overlay/osnet"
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
	Role                 string                  `json:"role"` // "client" or "server"
	SharedDir            string                  `json:"shared_dir"`
	MeshID               string                  `json:"mesh_id"`
	NetID                uint32                  `json:"net_id"`
	PartitionSecret      []byte                  `json:"partition_secret"`
	NodeID               [16]byte                `json:"node_id"`
	Serial               uint64                  `json:"serial"`
	BindAddr             string                  `json:"bind_addr"`
	MeshIPv4             string                  `json:"mesh_ipv4"`
	MeshIPv4Prefix       string                  `json:"mesh_ipv4_prefix"`
	MeshIPv6             string                  `json:"mesh_ipv6"`
	MeshIPv6Prefix       string                  `json:"mesh_ipv6_prefix"`
	PeerMeshIPv4         string                  `json:"peer_mesh_ipv4"`
	PeerMeshIPv6         string                  `json:"peer_mesh_ipv6"`
	DisableRecordPadding bool                    `json:"disable_record_padding,omitempty"`
	BulkMode             bool                    `json:"bulk_mode,omitempty"`
	BulkDurationMS       int                     `json:"bulk_duration_ms,omitempty"`
	BulkFlows            int                     `json:"bulk_flows,omitempty"`
	SoakRekeyIntervalMS  int                     `json:"soak_rekey_interval_ms,omitempty"`
	SoakRevokeAtEnd      bool                    `json:"soak_revoke_at_end,omitempty"`
	TrustBundle          cert.ReplicaTrustBundle `json:"trust_bundle"`
	Rep1ID               string                  `json:"rep1_id"`
	Rep2ID               string                  `json:"rep2_id"`
	RepSuite             uint16                  `json:"rep_suite"`
	Rep1Priv             []byte                  `json:"rep1_priv"`
	Rep2Priv             []byte                  `json:"rep2_priv"`
}

type netnsBulkReport struct {
	Bytes             uint64  `json:"bytes"`
	DurationMS        int64   `json:"duration_ms"`
	L3GoodputMbps     float64 `json:"l3_goodput_mbps"`
	WriteBatches      uint64  `json:"write_batches"`
	WritePackets      uint64  `json:"write_packets"`
	TCPRetrans        uint32  `json:"tcp_retrans"`
	TCPReordering     uint32  `json:"tcp_reordering"`
	HandshakesOK      uint64  `json:"handshakes_ok"`
	RekeysOK          uint64  `json:"rekeys_ok"`
	AuthDrops         uint64  `json:"auth_drops"`
	PostRevokeBlocked bool    `json:"post_revoke_blocked"`
}

type countingKernelTUN struct {
	*device.KernelTUN
	writeBatches atomic.Uint64
	writePackets atomic.Uint64
}

func (c *countingKernelTUN) WriteBatch(bufs [][]byte, offset int) (int, error) {
	n, err := c.KernelTUN.WriteBatch(bufs, offset)
	if n > 0 {
		c.writeBatches.Add(1)
		c.writePackets.Add(uint64(n))
	}
	return n, err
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

func setupNetnsVethTopology(t *testing.T) (nsA, nsB, vethA, vethB string) {
	t.Helper()
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(rnd[:])
	nsA = "ivm-a-" + suffix
	nsB = "ivm-b-" + suffix
	vethA = "va" + suffix
	vethB = "vb" + suffix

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
	return nsA, nsB, vethA, vethB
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

	nsA, nsB, vethA, _ := setupNetnsVethTopology(t)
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
	workerTimeout := max(40*time.Second, time.Duration(cfg.BulkDurationMS)*time.Millisecond+45*time.Second)
	ctx, cancel := context.WithTimeout(ctx, workerTimeout)
	defer cancel()

	// 1. Verify SO_MARK loop-prevention socket control applies DefaultLinuxFwMark on a real kernel socket.
	sockCtrl := routing.SocketControlFunc(routing.SocketControlConfig{
		LinuxFwMark: routing.DefaultLinuxFwMark,
	})
	verifyKernelSOMark(t, ctx, sockCtrl)

	// 2. Create a real Linux kernel TUN interface via device.NewKernelTUN.
	ktun := setupNetnsKernelTUN(t, cfg)
	defer ktun.Close()
	countedTUN := &countingKernelTUN{KernelTUN: ktun}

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
			MeshID:               cfg.MeshID,
			NetID:                cfg.NetID,
			PartitionSecret:      cfg.PartitionSecret,
			Mode:                 engine.ModeDirectZeroHop,
			Profile:              engine.ProfileDesktop,
			IsRelay:              true,
			Identity:             id,
			SocketControl:        sockCtrl,
			PeerAddressPol:       ivnp.PeerAddressPolicyAny,
			EnableVQUIC:          true,
			DisableVTLS:          true,
			DisableRecordPadding: cfg.DisableRecordPadding,
			VQUICBind:            bindAP,
			VQUICAdvertised:      bindAP,
			VQUICSNIs:            []string{"fonts.gstatic.com"},
			Logger:               logger,
		},
		Device: countedTUN,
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

	if cfg.BulkMode {
		if cfg.Role == "server" {
			runNetnsBulkServer(t, ctx, cfg, eng, countedTUN)
			return
		}
		runNetnsBulkClient(t, ctx, cfg, eng, countedTUN, peerRec.Cert.NodeID)
		return
	}

	if cfg.Role == "server" {
		runNetnsEchoServer(t, ctx, cfg)
		return
	}
	runNetnsEchoClient(t, ctx, cfg)
}

func readLinuxTCPInfo(conn net.Conn) (retrans, reordering uint32) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, 0
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, 0
	}
	var info *unix.TCPInfo
	_ = raw.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	})
	if info == nil {
		return 0, 0
	}
	return info.Total_retrans, info.Reordering
}

func runNetnsBulkServer(t *testing.T, ctx context.Context, cfg netnsWorkerConfig, eng *engine.Engine, countedTUN *countingKernelTUN) {
	t.Helper()
	ln, err := net.Listen("tcp4", net.JoinHostPort(cfg.MeshIPv4, "19010"))
	if err != nil {
		t.Fatalf("bulk listen tcp4: %v", err)
	}
	defer ln.Close()

	var totalBytes atomic.Uint64
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64*1024)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						totalBytes.Add(uint64(n))
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	if err := os.WriteFile(filepath.Join(cfg.SharedDir, "server.ready"), []byte("1"), 0o600); err != nil {
		t.Fatalf("write server.ready: %v", err)
	}
	writeServerReport := func() {
		stats := eng.Stats()
		rep := netnsBulkReport{
			Bytes:        totalBytes.Load(),
			WriteBatches: countedTUN.writeBatches.Load(),
			WritePackets: countedTUN.writePackets.Load(),
			HandshakesOK: stats.HandshakesOK,
			AuthDrops:    stats.AuthDrops,
		}
		_ = writeJSONAtomic(filepath.Join(cfg.SharedDir, "server_bulk_report.json"), rep)
	}
	shutdownMarker := filepath.Join(cfg.SharedDir, "shutdown.go")
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			writeServerReport()
			return
		case <-ticker.C:
			if _, err := os.Stat(shutdownMarker); err == nil {
				writeServerReport()
				return
			}
		}
	}
}

type netnsSoakControlSpec struct {
	cfg        netnsWorkerConfig
	eng        *engine.Engine
	peerNodeID [16]byte
	dur        time.Duration
	revoked    *atomic.Bool
	stopCh     <-chan struct{}
}

func startNetnsSoakControllers(ctx context.Context, spec netnsSoakControlSpec) (<-chan struct{}, <-chan error) {
	rekeyDone := make(chan struct{})
	if spec.cfg.SoakRekeyIntervalMS > 0 {
		go func() {
			defer close(rekeyDone)
			ticker := time.NewTicker(time.Duration(spec.cfg.SoakRekeyIntervalMS) * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-spec.stopCh:
					return
				case <-ticker.C:
					if spec.revoked.Load() {
						return
					}
					rkCtx, rkCancel := context.WithTimeout(ctx, 5*time.Second)
					_ = spec.eng.TriggerSoftRekey(rkCtx, spec.peerNodeID, nil)
					rkCancel()
				}
			}
		}()
	} else {
		close(rekeyDone)
	}

	revokeErrCh := make(chan error, 1)
	if spec.cfg.SoakRevokeAtEnd {
		go func() {
			wait := max(spec.dur*3/4, time.Second)
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				revokeErrCh <- nil
			case <-spec.stopCh:
				revokeErrCh <- nil
			case <-timer.C:
				spec.revoked.Store(true)
				revokeErrCh <- spec.eng.RevokePeer(spec.peerNodeID)
			}
		}()
	} else {
		revokeErrCh <- nil
	}
	return rekeyDone, revokeErrCh
}

func dialNetnsBulkFlows(t *testing.T, ctx context.Context, peerIP string, flows int) []net.Conn {
	t.Helper()
	dialer := net.Dialer{Timeout: 8 * time.Second}
	conns := make([]net.Conn, 0, flows)
	for range flows {
		c, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(peerIP, "19010"))
		if err != nil {
			for _, prev := range conns {
				_ = prev.Close()
			}
			t.Fatalf("bulk dial tcp4: %v", err)
		}
		conns = append(conns, c)
	}
	return conns
}

func runNetnsBulkWriters(conns []net.Conn, deadline time.Time, revoked *atomic.Bool, sentBytes *atomic.Uint64) error {
	chunk := bytes.Repeat([]byte{0x6b}, 32*1024)
	errCh := make(chan error, len(conns))
	for _, c := range conns {
		go func(conn net.Conn) {
			errCh <- pumpNetnsBulkConn(conn, chunk, deadline, revoked, sentBytes)
		}(c)
	}
	var firstErr error
	for range conns {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func pumpNetnsBulkConn(conn net.Conn, chunk []byte, deadline time.Time, revoked *atomic.Bool, sentBytes *atomic.Uint64) error {
	_ = conn.SetWriteDeadline(deadline)
	for time.Now().Before(deadline) {
		n, werr := conn.Write(chunk)
		if n > 0 {
			sentBytes.Add(uint64(n))
		}
		if werr == nil {
			continue
		}
		if ne, ok := werr.(net.Error); ok && ne.Timeout() {
			return nil
		}
		if revoked.Load() {
			return nil
		}
		return werr
	}
	return nil
}

func collectNetnsTCPStats(conns []net.Conn) (totalRetrans, maxReorder uint32) {
	for _, c := range conns {
		rt, ro := readLinuxTCPInfo(c)
		totalRetrans += rt
		if ro > maxReorder {
			maxReorder = ro
		}
	}
	return totalRetrans, maxReorder
}

func verifyNetnsPostRevokeBlocked(t *testing.T, ctx context.Context, eng *engine.Engine, peerNodeID [16]byte, peerIP string, revoked *atomic.Bool) bool {
	t.Helper()
	if !revoked.Load() {
		if err := eng.RevokePeer(peerNodeID); err != nil {
			t.Fatalf("RevokePeer fallback: %v", err)
		}
	}
	probeDialer := net.Dialer{Timeout: 800 * time.Millisecond}
	probeConn, probeErr := probeDialer.DialContext(ctx, "tcp4", net.JoinHostPort(peerIP, "19010"))
	if probeErr != nil {
		return true
	}
	_ = probeConn.Close()
	return false
}

func runNetnsBulkClient(t *testing.T, ctx context.Context, cfg netnsWorkerConfig, eng *engine.Engine, countedTUN *countingKernelTUN, peerNodeID [16]byte) {
	t.Helper()
	if err := waitForFile(ctx, filepath.Join(cfg.SharedDir, "server.ready")); err != nil {
		t.Fatal(err)
	}
	dur := max(time.Duration(cfg.BulkDurationMS)*time.Millisecond, time.Second)
	flows := max(cfg.BulkFlows, 1)

	conns := dialNetnsBulkFlows(t, ctx, cfg.PeerMeshIPv4, flows)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	start := time.Now()
	var sentBytes atomic.Uint64
	var revoked atomic.Bool
	ctrlStop := make(chan struct{})
	rekeyDone, revokeErrCh := startNetnsSoakControllers(ctx, netnsSoakControlSpec{
		cfg: cfg, eng: eng, peerNodeID: peerNodeID, dur: dur, revoked: &revoked, stopCh: ctrlStop,
	})

	writeErr := runNetnsBulkWriters(conns, start.Add(dur), &revoked, &sentBytes)
	close(ctrlStop)
	<-rekeyDone
	if writeErr != nil {
		t.Fatalf("bulk write error: %v", writeErr)
	}
	if rerr := <-revokeErrCh; rerr != nil {
		t.Fatalf("RevokePeer mid-soak: %v", rerr)
	}
	elapsed := time.Since(start)
	totalRetrans, maxReorder := collectNetnsTCPStats(conns)

	postRevokeBlocked := false
	if cfg.SoakRevokeAtEnd {
		postRevokeBlocked = verifyNetnsPostRevokeBlocked(t, ctx, eng, peerNodeID, cfg.PeerMeshIPv4, &revoked)
	}

	stats := eng.Stats()
	rep := netnsBulkReport{
		Bytes:             sentBytes.Load(),
		DurationMS:        elapsed.Milliseconds(),
		L3GoodputMbps:     (float64(sentBytes.Load()) * 8.0) / (elapsed.Seconds() * 1e6),
		WriteBatches:      countedTUN.writeBatches.Load(),
		WritePackets:      countedTUN.writePackets.Load(),
		TCPRetrans:        totalRetrans,
		TCPReordering:     maxReorder,
		HandshakesOK:      stats.HandshakesOK,
		RekeysOK:          stats.RekeysOK,
		AuthDrops:         stats.AuthDrops,
		PostRevokeBlocked: postRevokeBlocked,
	}
	if err := writeJSONAtomic(filepath.Join(cfg.SharedDir, "client_bulk_report.json"), rep); err != nil {
		t.Fatalf("write client bulk report: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfg.SharedDir, "bulk.done"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
}

type netnsBulkScenario struct {
	name            string
	disablePadding  bool
	netemArgsA      []string
	netemArgsB      []string
	durationMS      int
	rekeyIntervalMS int
	revokeAtEnd     bool
}

func applyNetnsNetem(t *testing.T, ns, dev string, args []string) {
	t.Helper()
	if len(args) == 0 {
		return
	}
	tcBin, err := exec.LookPath("tc")
	if err != nil {
		if os.Getenv("IVMESH_REQUIRE_NETEM") == "1" {
			t.Fatalf("tc required (IVMESH_REQUIRE_NETEM=1) but unavailable: %v", err)
		}
		t.Skip("tc unavailable for netem scenario")
	}
	cmdArgs := append([]string{"netns", "exec", ns, tcBin, "qdisc", "add", "dev", dev, "root", "netem"}, args...)
	if out, err := exec.Command("ip", cmdArgs...).CombinedOutput(); err != nil {
		if os.Getenv("IVMESH_REQUIRE_NETEM") == "1" {
			t.Fatalf("tc netem on %s required (IVMESH_REQUIRE_NETEM=1) but failed: %v (%s)", dev, err, strings.TrimSpace(string(out)))
		}
		t.Skipf("tc netem on %s unavailable: %v (%s)", dev, err, strings.TrimSpace(string(out)))
	}
}

func configureNetnsBulkWorkers(t *testing.T, sharedDir string, tcCase netnsBulkScenario) (string, string) {
	t.Helper()
	cfgAPath, cfgBPath := writeNetnsWorkerConfigs(t, sharedDir)
	for _, p := range []string{cfgAPath, cfgBPath} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var c netnsWorkerConfig
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		c.BulkMode = true
		c.BulkDurationMS = tcCase.durationMS
		c.BulkFlows = 4
		c.DisableRecordPadding = tcCase.disablePadding
		c.SoakRekeyIntervalMS = tcCase.rekeyIntervalMS
		c.SoakRevokeAtEnd = tcCase.revokeAtEnd
		if err := writeJSONAtomic(p, c); err != nil {
			t.Fatal(err)
		}
	}
	return cfgAPath, cfgBPath
}

func runNetnsBulkScenario(t *testing.T, tcCase netnsBulkScenario) {
	t.Helper()
	nsA, nsB, vethA, vethB := setupNetnsVethTopology(t)
	applyNetnsNetem(t, nsA, vethA, tcCase.netemArgsA)
	applyNetnsNetem(t, nsB, vethB, tcCase.netemArgsB)

	sharedDir := t.TempDir()
	cfgAPath, cfgBPath := configureNetnsBulkWorkers(t, sharedDir, tcCase)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmdB := startNetnsWorkerProc(t, exe, nsB, "server", cfgBPath)
	cmdA := startNetnsWorkerProc(t, exe, nsA, "client", cfgAPath)

	waitTimeout := time.Duration(tcCase.durationMS)*time.Millisecond + 45*time.Second
	waitCtx, cancel := context.WithTimeout(context.Background(), waitTimeout)
	defer cancel()
	if err := waitForFile(waitCtx, filepath.Join(sharedDir, "bulk.done")); err != nil {
		t.Fatalf("bulk scenario did not finish: %v", err)
	}
	if err := cmdA.Wait(); err != nil {
		t.Fatalf("client bulk worker failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sharedDir, "shutdown.go"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	srvWaitCtx, srvWaitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	srvWaitErr := waitForFile(srvWaitCtx, filepath.Join(sharedDir, "server_bulk_report.json"))
	srvWaitCancel()
	if srvWaitErr != nil {
		_ = cmdB.Process.Signal(syscall.SIGTERM)
	}
	if err := cmdB.Wait(); err != nil {
		t.Fatalf("server bulk worker failed: %v", err)
	}
	verifyNetnsBulkReports(t, tcCase.name, sharedDir, tcCase.rekeyIntervalMS > 0, tcCase.revokeAtEnd)
}

func TestLinuxKernelTUNNetnsBulkGoodput(t *testing.T) {
	if !hasCapNetAdmin() {
		t.Skip("skipping Linux kernel netns bulk test: requires root or CAP_NET_ADMIN")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("skipping Linux kernel netns bulk test: /dev/net/tun unavailable: %v", err)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("skipping Linux kernel netns bulk test: ip command not installed")
	}

	bulkDurMS := 5000
	if raw := strings.TrimSpace(os.Getenv("IVMESH_BULK_DURATION")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil {
			d = min(max(d, time.Second), 60*time.Second)
			bulkDurMS = int(d.Milliseconds())
		}
	}

	soakDurMS := 10000
	if raw := strings.TrimSpace(os.Getenv("IVMESH_SOAK_DURATION")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			d = min(max(d, 3*time.Second), 10*time.Minute)
			soakDurMS = int(d.Milliseconds())
		}
	}
	rekeyIntervalMS := min(2000, max(1000, soakDurMS/5))

	cases := []netnsBulkScenario{
		{name: "LAN_Shaped", disablePadding: false, durationMS: bulkDurMS},
		{name: "LAN_Unshaped", disablePadding: true, durationMS: bulkDurMS},
		{
			name:           "WAN_50ms_Lossless_Shaped",
			disablePadding: false,
			netemArgsA:     []string{"delay", "25ms"},
			netemArgsB:     []string{"delay", "25ms"},
			durationMS:     bulkDurMS,
		},
		{
			name:           "WAN_50ms_Loss0_1pct_Shaped",
			disablePadding: false,
			netemArgsA:     []string{"delay", "25ms", "loss", "0.1%"},
			netemArgsB:     []string{"delay", "25ms"},
			durationMS:     bulkDurMS,
		},
		{
			name:            "Soak_Rekey_And_RevokePeer",
			disablePadding:  false,
			durationMS:      soakDurMS,
			rekeyIntervalMS: rekeyIntervalMS,
			revokeAtEnd:     true,
		},
	}
	for _, tcCase := range cases {
		t.Run(tcCase.name, func(t *testing.T) {
			runNetnsBulkScenario(t, tcCase)
		})
	}
}

// TestLinuxOSNetKernelIntegration exercises osnet.LinuxConfigurator against a
// real Linux kernel TUN, routing tables, ip rules, and nftables inside an
// isolated network namespace.
func TestLinuxOSNetKernelIntegration(t *testing.T) {
	if os.Getenv("IVMESH_OSNET_WORKER") == "1" {
		runLinuxOSNetWorker(t)
		return
	}
	if !hasCapNetAdmin() {
		t.Skip("skipping Linux osnet kernel integration test: requires root or CAP_NET_ADMIN")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("skipping Linux osnet kernel integration test: /dev/net/tun unavailable: %v", err)
	}
	for _, bin := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("skipping Linux osnet kernel integration test: %s unavailable", bin)
		}
	}

	nsName := fmt.Sprintf("ivm-osnet-%d", os.Getpid())
	_, _ = runIPCmd("netns", "del", nsName)
	if out, err := runIPCmd("netns", "add", nsName); err != nil {
		t.Fatalf("ip netns add %s: %v (%s)", nsName, err, strings.TrimSpace(out))
	}
	t.Cleanup(func() { _, _ = runIPCmd("netns", "del", nsName) })
	_, _ = runIPCmd("netns", "exec", nsName, "ip", "link", "set", "lo", "up")

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", nsName, exe, "-test.run=^TestLinuxOSNetKernelIntegration$", "-test.v")
	cmd.Env = append(os.Environ(), "IVMESH_OSNET_WORKER=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("osnet netns worker failed: %v\n%s", err, string(out))
	}
}

func runLinuxOSNetWorker(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ktun, err := device.NewKernelTUN("ivm0", 1280)
	if err != nil {
		t.Fatalf("NewKernelTUN: %v", err)
	}
	defer ktun.Close()

	cfg := osnet.NewLinuxConfigurator(osnet.Options{StateDir: t.TempDir()})
	defer func() { _ = cfg.Close(ctx) }()

	if err := cfg.ConfigureLink(ctx, osnet.LinkConfig{
		TUNName: ktun.Name(),
		IPv4:    netip.MustParsePrefix("10.240.0.5/16"),
		MTU:     1280,
	}); err != nil {
		t.Fatalf("ConfigureLink: %v", err)
	}
	if out, err := runIPCmd("addr", "show", "dev", ktun.Name()); err != nil || !strings.Contains(out, "10.240.0.5/16") {
		t.Fatalf("ip addr show missing 10.240.0.5/16: err=%v out=%s", err, out)
	}

	if err := cfg.SyncRoutes(ctx, ktun.Name(), []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}); err != nil {
		t.Fatalf("SyncRoutes: %v", err)
	}
	if out, err := runIPCmd("route", "show", "dev", ktun.Name()); err != nil || !strings.Contains(out, "10.42.0.0/16") {
		t.Fatalf("ip route show missing 10.42.0.0/16: err=%v out=%s", err, out)
	}

	verifyLinuxOSNetExitAndIsolation(t, ctx, cfg, ktun.Name())
}

func verifyLinuxOSNetExitAndIsolation(t *testing.T, ctx context.Context, cfg *osnet.LinuxConfigurator, tunName string) {
	t.Helper()
	if err := cfg.ApplyExitNode(ctx, routing.ExitNodeConfig{
		TUNName:        tunName,
		HasIPv4:        true,
		HasIPv6:        false,
		AllowLANAccess: true,
	}, true); err != nil {
		t.Fatalf("ApplyExitNode: %v", err)
	}
	if out6Rule, err := runIPCmd("-6", "rule", "show"); err != nil || strings.Contains(out6Rule, "5230:") {
		t.Fatalf("expected IPv6 pref 5230 omitted on IPv4-only exit node: err=%v out=%s", err, out6Rule)
	}
	if out6Tbl, err := runIPCmd("-6", "route", "show", "table", strconv.Itoa(routing.DefaultLinuxRouteTable)); err != nil || !strings.Contains(out6Tbl, "blackhole default") {
		t.Fatalf("expected IPv6 blackhole default in table %d: err=%v out=%s", routing.DefaultLinuxRouteTable, err, out6Tbl)
	}

	if err := cfg.SyncIsolation(ctx, &osnet.IsolationConfig{
		LegacyInterfaces: []string{"tailscale0"},
		LeakGuard: &multimesh.OutputLeakGuardSpec{
			ExitTUN:           tunName,
			GlobalDNSOverride: true,
			BlockIPv6:         true,
		},
	}); err != nil {
		t.Fatalf("SyncIsolation apply: %v", err)
	}
	nftOut, err := exec.Command("nft", "list", "table", "inet", "ivmesh").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list table inet ivmesh: %v (%s)", err, string(nftOut))
	}
	nftText := string(nftOut)
	for _, want := range []string{"chain forward", "chain output", `oifname != "lo"`, "meta nfproto ipv6 drop"} {
		if !strings.Contains(nftText, want) {
			t.Fatalf("nft list table inet ivmesh missing %q:\n%s", want, nftText)
		}
	}

	if err := cfg.ClearExitNode(ctx, tunName, routing.DefaultLinuxRouteTable); err != nil {
		t.Fatalf("ClearExitNode: %v", err)
	}
	if err := cfg.SyncIsolation(ctx, nil); err != nil {
		t.Fatalf("SyncIsolation clear: %v", err)
	}
	if out, err := exec.Command("nft", "list", "table", "inet", "ivmesh").CombinedOutput(); err == nil {
		t.Fatalf("expected table inet ivmesh deleted after SyncIsolation(nil), still got:\n%s", string(out))
	}
}

func readNetnsBulkReport(t *testing.T, path string) netnsBulkReport {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Base(path), err)
	}
	var rep netnsBulkReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("unmarshal %s: %v", filepath.Base(path), err)
	}
	return rep
}

func verifyNetnsBulkReports(t *testing.T, caseName, sharedDir string, expectRekey, expectRevoke bool) {
	t.Helper()
	rep := readNetnsBulkReport(t, filepath.Join(sharedDir, "client_bulk_report.json"))
	srvRep := readNetnsBulkReport(t, filepath.Join(sharedDir, "server_bulk_report.json"))
	rxPktsPerBatch := 0.0
	if srvRep.WriteBatches > 0 {
		rxPktsPerBatch = float64(srvRep.WritePackets) / float64(srvRep.WriteBatches)
	}
	rxMbps := 0.0
	if rep.DurationMS > 0 {
		rxMbps = (float64(srvRep.Bytes) * 8.0) / (float64(rep.DurationMS) * 1e3)
	}
	t.Logf("%s: tx=%.1f Mbps rx=%.1f Mbps rxBytes=%d rxPkts/WriteBatch=%.2f retrans=%d reorder=%d hs=(%d,%d) rekeys=%d authDrops=(%d,%d) postRevokeBlocked=%v",
		caseName, rep.L3GoodputMbps, rxMbps, srvRep.Bytes, rxPktsPerBatch,
		rep.TCPRetrans, rep.TCPReordering, rep.HandshakesOK, srvRep.HandshakesOK,
		rep.RekeysOK, rep.AuthDrops, srvRep.AuthDrops, rep.PostRevokeBlocked)

	assertLANMinGoodput(t, caseName, rxMbps)
	assertNetnsBulkInvariants(t, rep, srvRep, expectRekey, expectRevoke)
}

func assertLANMinGoodput(t *testing.T, caseName string, goodputMbps float64) {
	t.Helper()
	if !strings.HasPrefix(caseName, "LAN_") {
		return
	}
	rawMin := strings.TrimSpace(os.Getenv("IVMESH_MIN_LAN_MBPS"))
	if rawMin == "" {
		return
	}
	if minMbps, err := strconv.ParseFloat(rawMin, 64); err == nil && minMbps > 0 && goodputMbps < minMbps {
		t.Fatalf("%s goodput %.2f Mbps below IVMESH_MIN_LAN_MBPS=%.2f", caseName, goodputMbps, minMbps)
	}
}

func assertNetnsBulkInvariants(t *testing.T, rep, srvRep netnsBulkReport, expectRekey, expectRevoke bool) {
	t.Helper()
	if rep.Bytes == 0 || srvRep.Bytes == 0 {
		t.Fatalf("expected non-zero transferred bytes: client=%d server=%d", rep.Bytes, srvRep.Bytes)
	}
	if srvRep.WriteBatches == 0 || srvRep.WritePackets == 0 {
		t.Fatalf("expected non-zero server TUN WriteBatch counters: batches=%d packets=%d", srvRep.WriteBatches, srvRep.WritePackets)
	}
	if rep.HandshakesOK > 2 || srvRep.HandshakesOK > 2 {
		t.Fatalf("unexpected session resets during bulk transfer: client=%d server=%d", rep.HandshakesOK, srvRep.HandshakesOK)
	}
	if !expectRevoke && (rep.AuthDrops != 0 || srvRep.AuthDrops != 0) {
		t.Fatalf("unexpected auth drops on clean bulk run: client=%d server=%d", rep.AuthDrops, srvRep.AuthDrops)
	}
	if expectRekey && rep.RekeysOK == 0 {
		t.Fatalf("expected at least one successful soft rekey during soak")
	}
	if expectRevoke && !rep.PostRevokeBlocked {
		t.Fatalf("expected RevokePeer to immediately block subsequent traffic")
	}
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
