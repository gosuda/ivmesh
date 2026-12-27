package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/dataplane/engine"
)

func TestOpenDaemonKeyStoreKEKProvidersAndPersistence(t *testing.T) {
	// 1. Unregistered hardware KEK provider MUST fail closed.
	for _, provider := range []string{"tpm2", "keychain", "dpapi", "pkcs11"} {
		_, _, err := openDaemonKeyStore(&v1alpha1.NodeConfigSpec{
			StateDir:            t.TempDir(),
			KeystoreKekProvider: provider,
		})
		if err == nil {
			t.Fatalf("expected unregistered keystore_kek_provider=%q to fail closed", provider)
		}
	}

	// 2. Passphrase-derived Argon2id KEK persists across reopen using kek.salt (0600).
	stateDir := t.TempDir()
	t.Setenv(keystorePassphraseEnv, "test-passphrase-for-argon2id-kek-cat5")

	ks1, close1, err := openDaemonKeyStore(&v1alpha1.NodeConfigSpec{StateDir: stateDir})
	if err != nil {
		t.Fatalf("openDaemonKeyStore (argon2 create): %v", err)
	}
	if err := ks1.Put("test-key", []byte("secret-value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := close1(); err != nil {
		t.Fatalf("close1: %v", err)
	}

	saltInfo, err := os.Lstat(filepath.Join(stateDir, "kek.salt"))
	if err != nil || (runtime.GOOS != "windows" && saltInfo.Mode().Perm() != 0o600) {
		t.Fatalf("kek.salt missing or bad perms: info=%v err=%v", saltInfo, err)
	}

	ks2, close2, err := openDaemonKeyStore(&v1alpha1.NodeConfigSpec{StateDir: stateDir})
	if err != nil {
		t.Fatalf("openDaemonKeyStore (argon2 reopen): %v", err)
	}
	defer close2()
	got, err := ks2.Get("test-key")
	if err != nil || !bytes.Equal(got, []byte("secret-value")) {
		t.Fatalf("Get after reopen = (%q, %v)", string(got), err)
	}

	// Wrong passphrase must fail to open persisted keystore.
	t.Setenv(keystorePassphraseEnv, "wrong-passphrase")
	if _, _, err := openDaemonKeyStore(&v1alpha1.NodeConfigSpec{StateDir: stateDir}); err == nil {
		t.Fatal("expected wrong passphrase to fail opening persisted FileKeyStore")
	}

	// 3. Symlinked kek.key must be rejected fail-closed.
	assertSymlinkKEKRejected(t)
}

func assertSymlinkKEKRejected(t *testing.T) {
	t.Helper()
	t.Setenv(keystorePassphraseEnv, "")
	symDir := t.TempDir()
	target := filepath.Join(symDir, "real.key")
	_ = os.WriteFile(target, bytes.Repeat([]byte{0xaa}, 32), 0o600)
	if err := os.Symlink(target, filepath.Join(symDir, "kek.key")); err != nil {
		if runtime.GOOS == "windows" {
			t.Logf("skipping symlink kek.key sub-check without Windows symlink privilege: %v", err)
			return
		}
		t.Fatalf("Symlink: %v", err)
	}
	if _, _, err := openDaemonKeyStore(&v1alpha1.NodeConfigSpec{StateDir: symDir}); err == nil {
		t.Fatal("expected symlinked kek.key to be rejected")
	}
}

func TestDaemonIVNPOverridesMultiMeshIsolationAndSafeDNSUpstream(t *testing.T) {
	d := &Daemon{
		cfg: &v1alpha1.NodeConfig{
			Spec: &v1alpha1.NodeConfigSpec{
				MobileProfile: true,
				UserspaceMode: true,
			},
		},
	}
	opts := engine.IVNPOptions{Mode: engine.ModeDedicatedDirectFirst, Profile: engine.ProfileDesktop}
	d.applyDaemonIVNPOverrides(&opts, &meshRuntime{name: "ops", outboundOnly: true})
	if opts.Profile != engine.ProfileMobile {
		t.Fatalf("expected ProfileMobile when mobile_profile=true, got %v", opts.Profile)
	}
	if opts.Mode != engine.ModeClientOutboundOnly {
		t.Fatalf("expected ModeClientOutboundOnly when outbound_only=true, got %v", opts.Mode)
	}

	// Multi-mesh isolation aggregation must preserve Exit Node TUN and BlockIPv6
	// even when another active mesh has OverrideLocalDns=true without an Exit Node.
	dummyEng := &engine.Engine{}
	meshExit := &meshRuntime{
		name:           "a-exit",
		tunName:        "ivm0",
		up:             true,
		eng:            dummyEng,
		activeExitNode: "gw",
		profile:        &v1alpha1.MeshProfileSpec{StrictCamouflage: true, Ipv6Enabled: false},
	}
	meshDNS := &meshRuntime{
		name:    "z-dns",
		tunName: "ivm1",
		up:      true,
		eng:     dummyEng,
		profile: &v1alpha1.MeshProfileSpec{
			Ipv6Enabled: true,
			Dns:         &v1alpha1.DnsConfig{OverrideLocalDns: true},
		},
	}
	iso := buildKernelIsolationConfig([]*meshRuntime{meshDNS, meshExit}, 0x40000)
	if iso == nil || iso.LeakGuard == nil {
		t.Fatalf("expected non-nil LeakGuard, got %+v", iso)
	}
	if iso.LeakGuard.ExitTUN != "ivm0" || !iso.LeakGuard.BlockIPv6 || !iso.LeakGuard.GlobalDNSOverride {
		t.Fatalf("unexpected aggregated LeakGuard: %+v", iso.LeakGuard)
	}

	// Verify DNS upstream IP safety rejects loopback, IMDS/link-local, multicast, and IPv6-when-IPv4Only.
	for _, bad := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "224.0.0.251", "0.0.0.0"} {
		if isSafeDNSUpstreamIP(netip.MustParseAddr(bad), false) {
			t.Fatalf("expected %s to be rejected as unsafe DNS upstream", bad)
		}
	}
	if isSafeDNSUpstreamIP(netip.MustParseAddr("2606:4700:4700::1111"), true) {
		t.Fatal("expected IPv6 upstream rejected when ipv4Only=true")
	}
	if !isSafeDNSUpstreamIP(netip.MustParseAddr("1.1.1.1"), true) {
		t.Fatal("expected public IPv4 upstream allowed when ipv4Only=true")
	}
}

func TestDaemonResolvePeerNodeIDAndAcquireOpMu(t *testing.T) {
	// Verify resolvePeerNodeID requires hex NodeIDs to exist in peerMeta.
	var knownID, unknownID [cert.NodeIDSize]byte
	knownID[0] = 0xAB
	unknownID[0] = 0xCD
	m := &meshRuntime{
		peerMeta: map[[cert.NodeIDSize]byte]peerDirectoryEntry{
			knownID: {nodeID: knownID, hostname: "gw"},
		},
	}
	if _, ok := m.resolvePeerNodeID(hex.EncodeToString(unknownID[:])); ok {
		t.Fatal("expected unknown 32-hex NodeID to be rejected by resolvePeerNodeID")
	}
	if gotID, ok := m.resolvePeerNodeID(hex.EncodeToString(knownID[:])); !ok || gotID != knownID {
		t.Fatalf("expected known 32-hex NodeID to resolve, got (%x, %v)", gotID, ok)
	}

	// Verify acquireOpMuWithContext retries across brief lock hold and aborts on ctx cancel.
	var mu sync.Mutex
	mu.Lock()
	cancelCtx, cancel := context.WithTimeout(context.Background(), 35*time.Millisecond)
	defer cancel()
	if acquireOpMuWithContext(cancelCtx, &mu) {
		mu.Unlock()
		t.Fatal("expected acquireOpMuWithContext to abort when ctx expires")
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		mu.Unlock()
	}()
	okCtx, okCancel := context.WithTimeout(context.Background(), time.Second)
	defer okCancel()
	if !acquireOpMuWithContext(okCtx, &mu) {
		t.Fatal("expected acquireOpMuWithContext to acquire after brief hold")
	}
	mu.Unlock()
}
