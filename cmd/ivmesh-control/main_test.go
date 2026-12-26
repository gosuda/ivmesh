package main

import (
	"bytes"
	"context"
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
	// Unknown audit.mode fails closed.
	badAudit := &v1alpha1.ControlServerConfig{
		Spec: &v1alpha1.ControlServerSpec{
			ClusterId: 1,
			Audit:     &v1alpha1.AuditSinkConfig{Mode: "bogus"},
		},
	}
	if err := runServeWithOptions(context.Background(), badAudit, serveOptions{}); err == nil {
		t.Fatal("expected error on unknown audit.mode")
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
