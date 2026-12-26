package interop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

type fuzzMemAddr string

func (a fuzzMemAddr) Network() string { return "tcp" }
func (a fuzzMemAddr) String() string  { return string(a) }

type fuzzMemConn struct {
	r      *bytes.Reader
	w      bytes.Buffer
	closed bool
}

func newFuzzMemConn(data []byte) *fuzzMemConn {
	return &fuzzMemConn{r: bytes.NewReader(data)}
}

func (c *fuzzMemConn) Read(p []byte) (int, error) {
	if c.closed {
		return 0, io.EOF
	}
	return c.r.Read(p)
}

func (c *fuzzMemConn) Write(p []byte) (int, error) {
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	return c.w.Write(p)
}

func (c *fuzzMemConn) Close() error {
	c.closed = true
	return nil
}

func (c *fuzzMemConn) LocalAddr() net.Addr                { return fuzzMemAddr("127.0.0.1:1080") }
func (c *fuzzMemConn) RemoteAddr() net.Addr               { return fuzzMemAddr("127.0.0.1:50000") }
func (c *fuzzMemConn) SetDeadline(_ time.Time) error      { return nil }
func (c *fuzzMemConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *fuzzMemConn) SetWriteDeadline(_ time.Time) error { return nil }

func FuzzMigrateHuJSONAndProxyParser(f *testing.F) {
	const authToken = "fuzz-cat5-token"
	basicAuth := base64.StdEncoding.EncodeToString([]byte("user:" + authToken))

	validTS := []byte(`{
		// Tailscale HuJSON comment
		"groups": {"group:ops": ["alice@example.com"],},
		"tagOwners": {"tag:api": ["group:ops"], "tag:pg": ["group:ops"],},
		"autoApprovers": {"routes": {"10.42.0.0/16": ["tag:gw"],}, "exitNode": ["tag:exit"],},
		"acls": [
			/* block comment */
			{"action": "accept", "src": ["tag:api"], "dst": ["tag:pg:5432", "[fd00::1]:443"],},
		],
		"tests": [{"src": "tag:api", "accept": ["tag:pg:5432"], "deny": ["tag:pg:22"],},],
	}`)

	validNB := []byte(`{
		"policies": [
			{
				"name": "API to DB",
				"enabled": true,
				"rules": [
					{"name": "pg-access", "action": "accept", "protocol": "tcp", "ports": ["5432"], "sources": ["api"], "destinations": ["pg"], "bidirectional": true}
				]
			}
		],
		"routes": [{"network": "10.50.0.0/16", "groups": ["gw"], "masquerade": true}]
	}`)

	unterminatedComment := []byte(`{ /* unterminated block comment`)
	invalidActionTS := []byte(`{"acls":[{"action":"bogus","src":["tag:a"],"dst":["tag:b:443"]}]}`)
	invalidActionNB := []byte(`{"policies":[{"name":"p","enabled":true,"rules":[{"name":"r","action":"unknown","protocol":"tcp","sources":["a"],"destinations":["b"]}]}]}`)

	httpConnectAuth := []byte("CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\nProxy-Authorization: Basic " + basicAuth + "\r\n\r\n")
	httpConnectNoAuth := []byte("CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")
	httpConnectSSRF := []byte("CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\nProxy-Authorization: Bearer " + authToken + "\r\n\r\n")
	httpGetBadMethod := []byte("GET / HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n")

	socksValidAuth := append([]byte{0x05, 0x01, 0x02, 0x01, 0x01, 'u', byte(len(authToken))}, []byte(authToken)...)
	socksValidAuth = append(socksValidAuth, 0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb)
	socksNoAuth := []byte{0x05, 0x01, 0x00}
	socksWrongPass := []byte{0x05, 0x01, 0x02, 0x01, 0x01, 'u', 0x03, 'b', 'a', 'd'}
	socksBadCmd := append([]byte{0x05, 0x01, 0x02, 0x01, 0x01, 'u', byte(len(authToken))}, []byte(authToken)...)
	socksBadCmd = append(socksBadCmd, 0x05, 0x03, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb)

	f.Add(validTS, httpConnectAuth, socksValidAuth)
	f.Add(validNB, httpConnectNoAuth, socksNoAuth)
	f.Add(unterminatedComment, httpConnectSSRF, socksWrongPass)
	f.Add(invalidActionTS, httpGetBadMethod, socksBadCmd)
	f.Add(invalidActionNB, []byte("CONNECT badhost HTTP/1.1\r\nHost: badhost\r\n\r\n"), []byte{0x05, 0xff})
	f.Add([]byte{}, []byte{}, []byte{})

	sharedEgressFilter := routing.NewEgressFilter(routing.EgressFilterConfig{
		Mode: routing.EgressModeExitNode,
	})

	f.Fuzz(func(t *testing.T, hujson []byte, httpReq []byte, socksStream []byte) {
		// 1. HuJSON comment/comma stripper and Tailscale/NetBird migrations must never panic
		// and must fail closed on invalid actions, malformed syntax, or invalid manifests.
		_, _ = StripHuJSON(hujson)

		if res, err := MigrateTailscale("ops", hujson); err == nil {
			if res == nil || res.Policy == nil || res.NodeConfig == nil {
				t.Fatalf("MigrateTailscale returned nil result without error")
			}
			if err := config.ValidateMeshPolicy(res.Policy); err != nil {
				t.Fatalf("MigrateTailscale produced invalid MeshPolicy: %v", err)
			}
		}

		if res, err := MigrateNetBird("corp", hujson); err == nil {
			if res == nil || res.Policy == nil || res.NodeConfig == nil {
				t.Fatalf("MigrateNetBird returned nil result without error")
			}
			if err := config.ValidateMeshPolicy(res.Policy); err != nil {
				t.Fatalf("MigrateNetBird produced invalid MeshPolicy: %v", err)
			}
		}

		// Also fuzz legacy status JSON parsers.
		_, _, _ = ParseTailscaleStatusJSON(hujson)
		_, _, _ = ParseNetBirdStatusJSON(hujson)

		// 2. HTTP CONNECT parser and auth/ACL enforcement (fail-closed).
		dialedHTTP := false
		carrierHTTP, err := NewProxyCarrier(ProxyCarrierConfig{
			AuthToken:    authToken,
			AllowedHosts: map[string]bool{"93.184.216.34": true},
			EgressFilter: sharedEgressFilter,
			Resolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
				// Always resolve non-literal hostnames to cloud IMDS to verify SSRF rejection.
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			},
			DialCarrier: func(_ context.Context, _, _ string) (net.Conn, error) {
				dialedHTTP = true
				return nil, errors.New("fuzz-stub-dial")
			},
		})
		if err != nil {
			t.Fatalf("NewProxyCarrier: %v", err)
		}

		_ = carrierHTTP.checkHTTPProxyAuth(string(httpReq))
		if req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(httpReq))); err == nil {
			rec := httptest.NewRecorder()
			carrierHTTP.ServeHTTP(rec, req)
			if dialedHTTP {
				// DialCarrier may only be reached for authenticated CONNECT to allowlisted public IP.
				if req.Method != http.MethodConnect {
					t.Fatalf("HTTP proxy dialed on non-CONNECT method %q", req.Method)
				}
				if !carrierHTTP.checkHTTPProxyAuth(req.Header.Get("Proxy-Authorization")) {
					t.Fatalf("HTTP proxy dialed without valid Proxy-Authorization")
				}
			}
		}

		// 3. SOCKS5 byte-stream parser (fail-closed).
		dialedSOCKS := false
		carrierSOCKS, err := NewProxyCarrier(ProxyCarrierConfig{
			AuthToken:    authToken,
			AllowedHosts: map[string]bool{"93.184.216.34": true},
			EgressFilter: sharedEgressFilter,
			Resolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			},
			DialCarrier: func(_ context.Context, _, _ string) (net.Conn, error) {
				dialedSOCKS = true
				return nil, errors.New("fuzz-stub-dial")
			},
		})
		if err != nil {
			t.Fatalf("NewProxyCarrier(socks): %v", err)
		}

		mc := newFuzzMemConn(socksStream)
		carrierSOCKS.handleSOCKS5Conn(context.Background(), mc)
		if dialedSOCKS && !bytes.Contains(socksStream, []byte(authToken)) {
			t.Fatalf("SOCKS5 proxy dialed without auth token present in stream")
		}

		// 4. Empty Policy + empty AllowedHosts must ALWAYS fail closed (never dial).
		dialedClosed := false
		closedCarrier, err := NewProxyCarrier(ProxyCarrierConfig{
			AuthToken:    authToken,
			EgressFilter: sharedEgressFilter,
			Resolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			},
			DialCarrier: func(_ context.Context, _, _ string) (net.Conn, error) {
				dialedClosed = true
				return nil, errors.New("must-not-dial")
			},
		})
		if err != nil {
			t.Fatalf("NewProxyCarrier(closed): %v", err)
		}
		closedCarrier.handleSOCKS5Conn(context.Background(), newFuzzMemConn(socksStream))
		if dialedClosed {
			t.Fatalf("fail-closed ProxyCarrier dialed with neither Policy nor AllowedHosts")
		}
	})
}
