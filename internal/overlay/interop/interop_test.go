package interop

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/l3"
	"gosuda.org/ivmesh/internal/overlay/ipam"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

func TestLevel1CoexistenceGuards(t *testing.T) {
	// Clean coexistence alongside tailscaled & netbird succeeds.
	okRep := CheckLevel1Coexistence(CoexistenceCheckInput{
		MeshTUNName:       "ivm0",
		MeshPrefixes:      []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		LinuxRoutingTable: 5300,
		LinuxFwMark:       0x40000,
		StrictCoexistence: true,
		TailscaleActive:   true,
		NetBirdActive:     true,
		ExistingHostRoutes: []ipam.RouteEntry{
			{Interface: "tailscale0", Prefix: netip.MustParsePrefix("100.64.0.0/10"), Source: "tailscale"},
			{Interface: "wt0", Prefix: netip.MustParsePrefix("100.88.0.0/16"), Source: "netbird"},
		},
		DomainSuffix: "ivmesh.internal",
	})
	if !okRep.OK() {
		t.Fatalf("expected clean coexistence, got errors: %v", okRep.Errors)
	}

	// Conflicting table 52, mark 0x80000, tailscale0 TUN, CGNAT CIDR, and active Tailscale exit node must fail.
	badRep := CheckLevel1Coexistence(CoexistenceCheckInput{
		MeshTUNName:          "tailscale0",
		MeshPrefixes:         []netip.Prefix{netip.MustParsePrefix("100.100.0.0/16")},
		LinuxRoutingTable:    52,
		LinuxFwMark:          0x80000,
		StrictCoexistence:    true,
		IVMeshExitNodeActive: true,
		TailscaleExitNode:    true,
		DomainSuffix:         "ts.net",
	})
	if badRep.OK() || len(badRep.Errors) < 5 {
		t.Fatalf("expected >=5 coexistence errors, got %v", badRep.Errors)
	}
}

func TestLevel2AdaptersAndBridgeEnforcement(t *testing.T) {
	tsJSON := `{
		"BackendState": "Running",
		"ExitNodeStatus": {"ID": "exit-1"},
		"Peer": {
			"k1": {"HostName": "db-ts", "DNSName": "db-ts.tail123.ts.net.", "TailscaleIPs": ["100.100.10.20", "fd7a:115c:a1e0::20"], "Online": true}
		}
	}`
	tsPeers, tsExit, err := ParseTailscaleStatusJSON([]byte(tsJSON))
	if err != nil || !tsExit || len(tsPeers) != 1 || tsPeers[0].Hostname != "db-ts" || tsPeers[0].IPv4.String() != "100.100.10.20" {
		t.Fatalf("ParseTailscaleStatusJSON unexpected: peers=%+v exit=%v err=%v", tsPeers, tsExit, err)
	}

	nbJSON := `{
		"peers": {"details": [{"fqdn": "app.netbird.cloud", "netbirdIp": "100.88.1.5/16", "status": "Connected"}]},
		"routes": [{"network": "10.99.0.0/16"}]
	}`
	nbPeers, nbExit, err := ParseNetBirdStatusJSON([]byte(nbJSON))
	if err != nil || nbExit || len(nbPeers) != 1 || nbPeers[0].Hostname != "app" || nbPeers[0].IPv4.String() != "100.88.1.5" {
		t.Fatalf("ParseNetBirdStatusJSON unexpected: peers=%+v exit=%v err=%v", nbPeers, nbExit, err)
	}

	// Build compiled ACL policy allowing ops-admin -> zone:interop-ts:443 WITH allowInteropDowngrade,
	// and denying tag:api -> zone:interop-ts:443 (rule missing allowInteropDowngrade).
	pol, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{
			{
				ID:                    "ops-to-ts",
				Src:                   []string{"tag:ops-admin"},
				Dst:                   []string{"zone:interop-ts"},
				Proto:                 "tcp",
				Ports:                 []string{"443"},
				Action:                acl.ActionAllow,
				AllowInteropDowngrade: true,
			},
			{
				ID:                    "ts-to-api",
				Src:                   []string{"zone:interop-ts"},
				Dst:                   []string{"tag:api"},
				Proto:                 "tcp",
				Ports:                 []string{"8080"},
				Action:                acl.ActionAllow,
				AllowInteropDowngrade: true,
			},
			{
				ID:                    "api-missing-downgrade",
				Src:                   []string{"tag:api"},
				Dst:                   []string{"zone:interop-ts"},
				Proto:                 "tcp",
				Ports:                 []string{"443"},
				Action:                acl.ActionAllow,
				AllowInteropDowngrade: false,
			},
		},
	})
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}

	bridge, err := NewGatewayBridge(BridgeConfig{
		ZoneName:         "zone:interop-ts",
		LegacyInterface:  "tailscale0",
		MeshInterface:    "ivm0",
		InteropZoneCIDRs: []netip.Prefix{netip.MustParsePrefix("100.100.10.0/24")},
		MeshCIDRs:        []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		Policy:           pol,
		DialLegacy: func(_ context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayBridge: %v", err)
	}

	// Outbound allowed when allowInteropDowngrade=true and inside InteropZoneCIDR.
	conn, err := bridge.DialOutbound(context.Background(), acl.Principal{Tags: []string{"tag:ops-admin"}}, routing.EgressProtoTCP, netip.MustParseAddrPort("100.100.10.20:443"))
	if err != nil {
		t.Fatalf("expected outbound bridge dial allowed, got %v", err)
	}
	_ = conn.Close()

	// Outbound denied when rule lacks allowInteropDowngrade=true.
	if _, err := bridge.DialOutbound(context.Background(), acl.Principal{Tags: []string{"tag:api"}}, routing.EgressProtoTCP, netip.MustParseAddrPort("100.100.10.20:443")); !errors.Is(err, ErrInteropDowngradeDenied) {
		t.Fatalf("expected ErrInteropDowngradeDenied, got %v", err)
	}

	// Outbound denied when IP is outside InteropZoneCIDR (even for ops-admin).
	if _, err := bridge.DialOutbound(context.Background(), acl.Principal{Tags: []string{"tag:ops-admin"}}, routing.EgressProtoTCP, netip.MustParseAddrPort("169.254.169.254:443")); !errors.Is(err, routing.ErrEgressDenied) {
		t.Fatalf("expected routing.ErrEgressDenied, got %v", err)
	}

	// Inbound authorized when RemoteAddr inside InteropZoneCIDR and ACL permits zone:interop-ts -> tag:api:8080.
	if err := bridge.AuthorizeInbound(netip.MustParseAddr("100.100.10.20"), acl.Principal{Tags: []string{"tag:api"}}, l3.ProtoTCP, 8080); err != nil {
		t.Fatalf("expected inbound bridge authorized, got %v", err)
	}
	// Inbound rejected when RemoteAddr outside InteropZoneCIDR.
	if err := bridge.AuthorizeInbound(netip.MustParseAddr("10.240.0.5"), acl.Principal{Tags: []string{"tag:api"}}, l3.ProtoTCP, 8080); !errors.Is(err, ErrSourceOutsideInteropCIDR) {
		t.Fatalf("expected ErrSourceOutsideInteropCIDR, got %v", err)
	}

	// Verify Linux paired stateful return rules.
	nftPlan, err := bridge.BuildLinuxBridgeNftables()
	if err != nil {
		t.Fatalf("BuildLinuxBridgeNftables: %v", err)
	}
	nft := nftPlan.Render()
	if !strings.Contains(nft, `iifname "tailscale0" ip saddr 100.100.10.0/24 oifname "ivm0" ip daddr 10.240.0.0/16 accept`) ||
		!strings.Contains(nft, `iifname "ivm0" ip saddr 10.240.0.0/16 oifname "tailscale0" ip daddr 100.100.10.0/24 ct state established,related accept`) {
		t.Fatalf("missing paired Linux bridge nftables rules:\n%s", nft)
	}
}

func TestLevel3MigrateTailscaleHuJSONAndNetBird(t *testing.T) {
	hujson := `
	{
		// Tailscale HuJSON comment
		"groups": {
			"group:ops": ["alice@example.com"],
		},
		"tagOwners": {
			"tag:api": ["group:ops"],
			"tag:pg": ["group:ops"],
		},
		"autoApprovers": {
			"routes": {
				"10.42.0.0/16": ["tag:gw"],
			},
			"exitNode": ["tag:exit"],
		},
		"acls": [
			/* block comment */
			{"action": "accept", "src": ["tag:api"], "dst": ["tag:pg:5432"],},
		],
		"tests": [
			{"src": "tag:api", "accept": ["tag:pg:5432"], "deny": ["tag:pg:22"],},
		],
	}`

	res, err := MigrateTailscale("ops", []byte(hujson))
	if err != nil {
		t.Fatalf("MigrateTailscale failed: %v", err)
	}
	// Round-trip policy YAML strictly through internal/config.LoadMeshPolicy!
	loadedPol, err := config.LoadMeshPolicy(res.PolicyYAML)
	if err != nil {
		t.Fatalf("LoadMeshPolicy roundtrip failed: %v\nYAML:\n%s", err, string(res.PolicyYAML))
	}
	if len(loadedPol.Spec.Assertions) != 2 {
		t.Fatalf("expected 2 assertions, got %d", len(loadedPol.Spec.Assertions))
	}
	// Round-trip NodeConfig YAML strictly through internal/config.LoadNodeConfig!
	if _, err := config.LoadNodeConfig(res.NodeYAML); err != nil {
		t.Fatalf("LoadNodeConfig roundtrip failed: %v\nYAML:\n%s", err, string(res.NodeYAML))
	}

	// NetBird migration test.
	nbJSON := `{
		"policies": [
			{
				"name": "API to DB",
				"enabled": true,
				"rules": [
					{"name": "pg-access", "action": "accept", "protocol": "tcp", "ports": ["5432"], "sources": ["api"], "destinations": ["pg"]}
				]
			}
		],
		"routes": [
			{"network": "10.50.0.0/16", "groups": ["gw"], "masquerade": true}
		]
	}`
	nbRes, err := MigrateNetBird("corp", []byte(nbJSON))
	if err != nil {
		t.Fatalf("MigrateNetBird failed: %v", err)
	}
	if _, err := config.LoadMeshPolicy(nbRes.PolicyYAML); err != nil {
		t.Fatalf("LoadMeshPolicy netbird roundtrip failed: %v", err)
	}
	if len(nbRes.Policy.Spec.Assertions) != 1 {
		t.Fatalf("expected 1 generated netbird assertion, got %d", len(nbRes.Policy.Spec.Assertions))
	}
}

func TestLevel3AuthenticatedProxyCarrierHTTPConnectAndSOCKS5(t *testing.T) {
	// Echo backend simulating a tunneled DERP / Headscale TCP server over IVNP Veil.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	carrier, err := NewProxyCarrier(ProxyCarrierConfig{
		AuthToken:    "cat5-proxy-secret",
		AllowedHosts: map[string]bool{"93.184.216.34": true},
		DialCarrier: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, backendLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewProxyCarrier: %v", err)
	}

	// 1. HTTP CONNECT rejects unauthenticated requests with 407.
	httpSrv := httptest.NewServer(carrier)
	defer httpSrv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(httpSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial http proxy: %v", err)
	}
	_, _ = io.WriteString(conn, "CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 Proxy Auth Required, got resp=%v err=%v", resp, err)
	}
	_ = conn.Close()

	// 2. Authenticated HTTP CONNECT tunnels traffic.
	conn2, err := net.Dial("tcp", strings.TrimPrefix(httpSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial http proxy 2: %v", err)
	}
	defer conn2.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("user:cat5-proxy-secret"))
	_, _ = io.WriteString(conn2, "CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
	br2 := bufio.NewReader(conn2)
	resp2, err := http.ReadResponse(br2, nil)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 Connection Established, got %v err=%v", resp2, err)
	}
	_, _ = conn2.Write([]byte("ping-veil"))
	buf := make([]byte, 9)
	if _, err := io.ReadFull(br2, buf); err != nil || string(buf) != "ping-veil" {
		t.Fatalf("HTTP CONNECT echo mismatch: %q err=%v", string(buf), err)
	}

	// 3. Authenticated SOCKS5 CONNECT tunnels traffic.
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = carrier.ServeSOCKS5(ctx, socksLn) }()

	sc, err := net.Dial("tcp", socksLn.Addr().String())
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer sc.Close()
	// Greeting offering method 0x02 (username/password).
	_, _ = sc.Write([]byte{0x05, 0x01, 0x02})
	sel := make([]byte, 2)
	if _, err := io.ReadFull(sc, sel); err != nil || sel[1] != 0x02 {
		t.Fatalf("socks5 method selection failed: %x err=%v", sel, err)
	}
	// RFC 1929 auth.
	tok := "cat5-proxy-secret"
	authMsg := append([]byte{0x01, 0x01, 'u', byte(len(tok))}, []byte(tok)...)
	_, _ = sc.Write(authMsg)
	authResp := make([]byte, 2)
	if _, err := io.ReadFull(sc, authResp); err != nil || authResp[1] != 0x00 {
		t.Fatalf("socks5 auth failed: %x err=%v", authResp, err)
	}
	// CONNECT 93.184.216.34:443
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sc, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 connect failed: %x err=%v", rep, err)
	}
	_, _ = sc.Write([]byte("socks-ok"))
	sbuf := make([]byte, 8)
	if _, err := io.ReadFull(sc, sbuf); err != nil || string(sbuf) != "socks-ok" {
		t.Fatalf("socks5 echo mismatch: %q err=%v", string(sbuf), err)
	}
}

func TestInteropSecurityRegressions(t *testing.T) {
	// 1. GatewayBridge.DialOutbound fails closed when Policy == nil and rejects EgressProtoICMP.
	bridge, err := NewGatewayBridge(BridgeConfig{
		ZoneName:         "zone:interop-ts",
		LegacyInterface:  "tailscale0",
		MeshInterface:    "ivm0",
		InteropZoneCIDRs: []netip.Prefix{netip.MustParsePrefix("100.100.10.0/24")},
		Policy:           nil,
		DialLegacy: func(_ context.Context, _, _ string) (net.Conn, error) {
			t.Fatal("DialLegacy must not be called when policy is nil or proto is ICMP")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayBridge: %v", err)
	}
	if _, err := bridge.DialOutbound(context.Background(), acl.Principal{Tags: []string{"tag:ops"}}, routing.EgressProtoTCP, netip.MustParseAddrPort("100.100.10.20:443")); !errors.Is(err, ErrInteropDowngradeDenied) {
		t.Fatalf("expected ErrInteropDowngradeDenied for nil policy, got %v", err)
	}
	if _, err := bridge.DialOutbound(context.Background(), acl.Principal{Tags: []string{"tag:ops"}}, routing.EgressProtoICMP, netip.MustParseAddrPort("100.100.10.20:0")); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("expected ErrUnsupportedProtocol for ICMP, got %v", err)
	}

	// 2. ProxyCarrier requires non-empty AuthToken, fails closed when Policy & AllowedHosts are empty,
	// and blocks DNS-rebinding SSRF via EgressFilter.
	if _, err := NewProxyCarrier(ProxyCarrierConfig{
		AuthToken: "",
		DialCarrier: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, nil
		},
	}); err == nil {
		t.Fatal("expected NewProxyCarrier to reject empty AuthToken")
	}
	closedProxy, err := NewProxyCarrier(ProxyCarrierConfig{
		AuthToken: "secret",
		DialCarrier: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("NewProxyCarrier: %v", err)
	}
	if err := closedProxy.AuthorizeTarget("93.184.216.34", 443); !errors.Is(err, ErrProxyACLDenied) {
		t.Fatalf("expected fail-closed ErrProxyACLDenied when both Policy and AllowedHosts are empty, got %v", err)
	}

	// DNS rebinding SSRF test: allowlisted hostname resolves to cloud IMDS 169.254.169.254.
	var dialed bool
	rebindProxy, err := NewProxyCarrier(ProxyCarrierConfig{
		AuthToken:    "secret",
		AllowedHosts: map[string]bool{"rebind.example": true},
		Resolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		},
		DialCarrier: func(_ context.Context, _, _ string) (net.Conn, error) {
			dialed = true
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("NewProxyCarrier rebind: %v", err)
	}
	httpSrv := httptest.NewServer(rebindProxy)
	defer httpSrv.Close()
	c, err := net.Dial("tcp", strings.TrimPrefix(httpSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial rebind proxy: %v", err)
	}
	auth := base64.StdEncoding.EncodeToString([]byte("u:secret"))
	_, _ = io.WriteString(c, "CONNECT rebind.example:443 HTTP/1.1\r\nHost: rebind.example:443\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	_ = c.Close()
	if err != nil || resp.StatusCode != http.StatusForbidden || dialed {
		t.Fatalf("expected 403 and no dial for DNS-rebind SSRF, got resp=%v err=%v dialed=%v", resp, err, dialed)
	}

	// 3. MigrateTailscale / MigrateNetBird reject unterminated block comment, oversized input,
	// unknown action, and preserve IPv6 literals.
	if _, err := MigrateTailscale("ops", []byte(`{ /* unterminated comment`)); err == nil {
		t.Fatal("expected error on unterminated block comment")
	}
	oversized := make([]byte, MaxMigrationInputBytes+1)
	if _, err := MigrateTailscale("ops", oversized); err == nil {
		t.Fatal("expected error on oversized input")
	}
	if _, err := MigrateTailscale("ops", []byte(`{"acls":[{"action":"bogus","src":["tag:a"],"dst":["tag:b:443"]}]}`)); err == nil {
		t.Fatal("expected error on unknown tailscale action")
	}
	if _, err := MigrateNetBird("corp", []byte(`{"policies":[{"name":"p","enabled":true,"rules":[{"name":"r","action":"","protocol":"tcp","sources":["a"],"destinations":["b"]}]}]}`)); err == nil {
		t.Fatal("expected error on empty netbird action")
	}
	tgt, port := splitTailscaleDstPort("fd00::1")
	if tgt != "fd00::1" || port != "*" {
		t.Fatalf("splitTailscaleDstPort(fd00::1) = (%q, %q), want (fd00::1, *)", tgt, port)
	}
	tgt, port = splitTailscaleDstPort("[fd00::1]:443")
	if tgt != "fd00::1" || port != "443" {
		t.Fatalf("splitTailscaleDstPort([fd00::1]:443) = (%q, %q), want (fd00::1, 443)", tgt, port)
	}

	// 4. NetBirdAdapter bounds oversized status output.
	nb := &NetBirdAdapter{
		RunFunc: func(_ context.Context) ([]byte, error) {
			return make([]byte, maxAdapterStatusBytes+1), nil
		},
	}
	if _, _, err := nb.DiscoverPeers(context.Background()); err == nil {
		t.Fatal("expected error on oversized netbird status output")
	}

	// 5. ServeInboundForwarder enforces connection cap semaphore and idle deadlines.
	pol, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{{
			ID:                    "allow-loopback-test",
			Src:                   []string{"zone:interop-ts"},
			Dst:                   []string{"tag:api"},
			Proto:                 "tcp",
			Ports:                 []string{"8080"},
			Action:                acl.ActionAllow,
			AllowInteropDowngrade: true,
		}},
	})
	if err != nil {
		t.Fatalf("compile inbound policy: %v", err)
	}
	held := make(chan struct{})
	inBridge, err := NewGatewayBridge(BridgeConfig{
		ZoneName:         "zone:interop-ts",
		LegacyInterface:  "tailscale0",
		MeshInterface:    "ivm0",
		InteropZoneCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Policy:           pol,
		MaxInboundConns:  1,
		DialTimeout:      200 * time.Millisecond,
		IdleTimeout:      150 * time.Millisecond,
		DialMesh: func(_ context.Context, _ netip.Addr, _ netip.AddrPort) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				<-held
				_ = c2.Close()
			}()
			return c1, nil
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayBridge inbound: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen inbound: %v", err)
	}
	fctx, fcancel := context.WithCancel(context.Background())
	defer fcancel()
	go func() {
		_ = inBridge.ServeInboundForwarder(fctx, ln, acl.Principal{Tags: []string{"tag:api"}}, netip.MustParseAddrPort("10.240.0.5:8080"))
	}()

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial first inbound conn: %v", err)
	}
	defer c1.Close()
	// Give server a moment to occupy the single semaphore slot.
	time.Sleep(25 * time.Millisecond)

	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial second inbound conn: %v", err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	one := make([]byte, 1)
	if _, err := c2.Read(one); err == nil {
		t.Fatal("expected second connection over MaxInboundConns=1 to be closed")
	}

	// First idle connection should close after IdleTimeout without closing held manually.
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(one); err == nil {
		t.Fatal("expected idle connection to be closed by IdleTimeout")
	}
	close(held)
}
