package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

func TestVersionCmd(t *testing.T) {
	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got := strings.TrimSpace(buf.String()); got != v1alpha1.APIVersion {
		t.Fatalf("version=%q want %q", got, v1alpha1.APIVersion)
	}
}

func TestBuildAdminWebUIConfigFailClosedAndLoopback(t *testing.T) {
	// Empty secret must fail closed.
	cfg, err := buildAdminWebUIConfig("127.0.0.1:8443", nil, false)
	if err != nil {
		t.Fatalf("buildAdminWebUIConfig loopback: %v", err)
	}
	if cfg.LoginCheck == nil {
		t.Fatal("expected explicit non-nil LoginCheck")
	}
	if cfg.LoginCheck([]byte("")) || cfg.LoginCheck([]byte("anything")) {
		t.Fatal("expected LoginCheck to fail closed when admin secret is unset")
	}
	if len(cfg.AllowedHosts) == 0 {
		t.Fatal("expected explicit loopback AllowedHosts")
	}
	if cfg.SecureCookie {
		t.Fatal("expected SecureCookie=false when TLS is inactive")
	}

	// Non-empty secret + TLS active enables SecureCookie and verifies secret.
	cfgTLS, err := buildAdminWebUIConfig("127.0.0.1:8443", []byte("top-secret"), true)
	if err != nil {
		t.Fatalf("buildAdminWebUIConfig tls: %v", err)
	}
	if !cfgTLS.SecureCookie {
		t.Fatal("expected SecureCookie=true when TLS is active")
	}
	if !cfgTLS.LoginCheck([]byte("top-secret")) || cfgTLS.LoginCheck([]byte("wrong")) {
		t.Fatal("unexpected LoginCheck verification result")
	}

	// Non-loopback bind address must be rejected.
	for _, bad := range []string{"0.0.0.0:8443", "[::]:8443", "192.168.1.5:8443"} {
		if _, err := buildAdminWebUIConfig(bad, []byte("secret"), false); err == nil {
			t.Fatalf("expected non-loopback adminUiListenAddr %q to be rejected", bad)
		}
	}
}

func TestRunServeRejectsUnknownAuditModeAndCleansUpOnListenerError(t *testing.T) {
	// Missing both node RPC and IVNP listeners fails closed.
	noListeners := &v1alpha1.ControlServerConfig{
		Spec: &v1alpha1.ControlServerSpec{
			ClusterId: 1,
		},
	}
	if err := runServeWithOptions(context.Background(), noListeners, serveOptions{}); err == nil {
		t.Fatal("expected error when neither node_rpc_listen_addr nor enable_ivnp_listener is set")
	}

	// Unknown audit.mode fails closed.
	badAudit := &v1alpha1.ControlServerConfig{
		Spec: &v1alpha1.ControlServerSpec{
			ClusterId:         1,
			NodeRpcListenAddr: "127.0.0.1:0",
			Audit:             &v1alpha1.AuditSinkConfig{Mode: "bogus"},
		},
	}
	if err := runServeWithOptions(context.Background(), badAudit, serveOptions{}); err == nil {
		t.Fatal("expected error on unknown audit.mode")
	}

	// EnableIvnpListener without partition secret fails closed.
	missingSecret := &v1alpha1.ControlServerConfig{
		Spec: &v1alpha1.ControlServerSpec{
			ClusterId:          1,
			EnableIvnpListener: true,
		},
	}
	if err := runServeWithOptions(context.Background(), missingSecret, serveOptions{}); err == nil {
		t.Fatal("expected error when enable_ivnp_listener is true without ivnp_partition_secret")
	}

	// If admin listener fails (non-loopback) after node RPC listener started, defer shuts down node listener.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cfg := &v1alpha1.ControlServerConfig{
		Spec: &v1alpha1.ControlServerSpec{
			ClusterId:         1,
			NodeRpcListenAddr: "127.0.0.1:0",
			AdminUiListenAddr: "0.0.0.0:8443",
		},
	}
	if err := runServeWithOptions(ctx, cfg, serveOptions{}); err == nil {
		t.Fatal("expected error for non-loopback admin listener")
	}
}

func TestRunServePureVeilAndDualMode(t *testing.T) {
	cases := []struct {
		name           string
		nodeListenAddr string
		netID          uint32
	}{
		{
			name:           "pure-veil",
			nodeListenAddr: "",
			netID:          127,
		},
		{
			name:           "dual-tcp-and-veil",
			nodeListenAddr: "127.0.0.1:0",
			netID:          128,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := t.TempDir()
			runOnce := func() string {
				t.Helper()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				cfg := &v1alpha1.ControlServerConfig{
					Spec: &v1alpha1.ControlServerSpec{
						ClusterId:           1,
						DataDir:             dataDir,
						NodeRpcListenAddr:   tc.nodeListenAddr,
						EnableIvnpListener:  true,
						IvnpNetId:           tc.netID,
						IvnpMeshId:          "ctrl-" + tc.name,
						IvnpPartitionSecret: []byte("test-control-partition-secret-32b"),
						Veil: &v1alpha1.VeilTransportSpec{
							VtlsBindAddr: "127.0.0.1:0",
							DisableVquic: true,
							VtlsSnis:     []string{"fonts.gstatic.com"},
						},
					},
				}

				readyCh := make(chan string, 1)
				errCh := make(chan error, 1)
				go func() {
					errCh <- runServeWithOptions(ctx, cfg, serveOptions{
						onIVNPReady: func(b32 string) {
							readyCh <- b32
						},
					})
				}()

				readyTimer := time.NewTimer(10 * time.Second)
				defer readyTimer.Stop()
				var b32 string
				select {
				case err := <-errCh:
					t.Fatalf("runServeWithOptions exited prematurely: %v", err)
				case b32 = <-readyCh:
					if b32 == "" {
						t.Fatal("expected non-empty IVNP b32 address")
					}
				case <-readyTimer.C:
					t.Fatal("timed out waiting for IVNP destination readiness")
				}

				cancel()
				shutdownTimer := time.NewTimer(10 * time.Second)
				defer shutdownTimer.Stop()
				select {
				case err := <-errCh:
					if err != nil {
						t.Fatalf("runServeWithOptions shutdown error: %v", err)
					}
				case <-shutdownTimer.C:
					t.Fatal("runServeWithOptions did not shut down within 10s")
				}
				return b32
			}

			firstB32 := runOnce()
			idPath := filepath.Join(dataDir, "ivnp", "dest.identity")
			info, err := os.Stat(idPath)
			if err != nil {
				t.Fatalf("expected persisted identity file at %s: %v", idPath, err)
			}
			if info.Size() == 0 {
				t.Fatalf("expected non-empty identity file at %s", idPath)
			}
			secondB32 := runOnce()
			if secondB32 != firstB32 {
				t.Fatalf("IVNP b32 changed across restart: first=%q second=%q", firstB32, secondB32)
			}
		})
	}
}
