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
	nft := bridge.BuildLinuxBridgeNftables().Render()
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
		AllowedHosts: map[string]bool{"127.0.0.1": true},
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
	_, _ = io.WriteString(conn, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 Proxy Auth Required, got resp=%v err=%v", resp, err)
	}
	_ = conn.Close()

	// 2. Authenticated HTTP CONNECT tunnels traffic cleanly.
	conn2, err := net.Dial("tcp", strings.TrimPrefix(httpSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial http proxy 2: %v", err)
	}
	defer conn2.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("user:cat5-proxy-secret"))
	_, _ = io.WriteString(conn2, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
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

	// 3. Authenticated SOCKS5 CONNECT tunnels traffic cleanly.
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
	// CONNECT 127.0.0.1:443
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb})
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
