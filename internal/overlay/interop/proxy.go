package interop

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/l3"
)

var (
	ErrProxyAuthFailed  = errors.New("interop/proxy: authentication failed")
	ErrProxyACLDenied   = errors.New("interop/proxy: destination denied by MeshPolicy ACL")
	ErrProxyUnsupported = errors.New("interop/proxy: unsupported protocol or command")
)

// ProxyCarrierConfig configures Level 3 authenticated gvisor TCP/HTTPS proxy carrier
// (SOCKS5 + HTTP CONNECT) used to tunnel blocked Tailscale DERP TCP relays or
// self-hosted Headscale/NetBird HTTPS control servers over an ivmesh IVNP Veil channel.
type ProxyCarrierConfig struct {
	// AuthToken requires Proxy-Authorization Basic/Bearer (HTTP CONNECT) or username/password (SOCKS5)
	// when non-empty. Must be set for loopback TCP listeners to block browser SSRF pivots.
	AuthToken string
	// Principal is the local ivmesh source principal checked against Policy.
	Principal acl.Principal
	// Policy enforces MeshPolicy ACLs on proxied destinations (optional when nil).
	Policy *acl.CompiledPolicy
	// AllowedHosts optionally restricts CONNECT/SOCKS5 targets to explicit host/IP allowlists.
	AllowedHosts map[string]bool
	// DialCarrier dials the remote TCP/HTTPS destination through the ivmesh IVNP Veil channel.
	DialCarrier func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProxyCarrier serves authenticated HTTP CONNECT and SOCKS5 TCP tunneling over ivmesh.
type ProxyCarrier struct {
	cfg ProxyCarrierConfig
}

// NewProxyCarrier constructs a Level 3 authenticated ProxyCarrier.
func NewProxyCarrier(cfg ProxyCarrierConfig) (*ProxyCarrier, error) {
	if cfg.DialCarrier == nil {
		return nil, fmt.Errorf("interop/proxy: DialCarrier is required")
	}
	return &ProxyCarrier{cfg: cfg}, nil
}

// AuthorizeTarget checks AllowedHosts and MeshPolicy ACLs before opening a carrier tunnel.
func (p *ProxyCarrier) AuthorizeTarget(host string, port uint16) error {
	cleanHost := strings.ToLower(strings.TrimSpace(host))
	if len(p.cfg.AllowedHosts) > 0 && !p.cfg.AllowedHosts[cleanHost] {
		return fmt.Errorf("%w: host %q not in allowlist", ErrProxyACLDenied, cleanHost)
	}
	if p.cfg.Policy != nil {
		var dst acl.Principal
		if ip, err := netip.ParseAddr(cleanHost); err == nil {
			dst.IP = ip.Unmap()
		} else {
			dst.NodeID = cleanHost
		}
		dec := p.cfg.Policy.Evaluate(p.cfg.Principal, dst, l3.ProtoTCP, port)
		if !dec.Allowed {
			return fmt.Errorf("%w: rule=%s", ErrProxyACLDenied, dec.MatchedRuleID)
		}
	}
	return nil
}

// ServeHTTPConnect serves authenticated HTTP CONNECT requests over an http.Handler.
func (p *ProxyCarrier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "only CONNECT supported", http.StatusMethodNotAllowed)
		return
	}
	if !p.checkHTTPProxyAuth(r.Header.Get("Proxy-Authorization")) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="ivmesh-proxy"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	host, portStr, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		http.Error(w, "invalid target port", http.StatusBadRequest)
		return
	}
	if err := p.AuthorizeTarget(host, uint16(portNum)); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	upstream, err := p.cfg.DialCarrier(r.Context(), "tcp", net.JoinHostPort(host, portStr))
	if err != nil {
		http.Error(w, "carrier dial failed", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	defer clientConn.Close()
	defer upstream.Close()

	_, _ = bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = bufRW.Flush()
	relayBidirectional(clientConn, upstream)
}

func (p *ProxyCarrier) checkHTTPProxyAuth(hdr string) bool {
	if p.cfg.AuthToken == "" {
		return true
	}
	hdr = strings.TrimSpace(hdr)
	if strings.HasPrefix(hdr, "Bearer ") {
		tok := strings.TrimPrefix(hdr, "Bearer ")
		return subtle.ConstantTimeCompare([]byte(tok), []byte(p.cfg.AuthToken)) == 1
	}
	if strings.HasPrefix(hdr, "Basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hdr, "Basic "))
		if err != nil {
			return false
		}
		_, pass, ok := strings.Cut(string(raw), ":")
		if !ok {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(pass), []byte(p.cfg.AuthToken)) == 1
	}
	return false
}

// ServeSOCKS5 accepts and handles SOCKS5 CONNECT streams on ln until ctx is cancelled.
func (p *ProxyCarrier) ServeSOCKS5(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go p.handleSOCKS5Conn(ctx, conn)
	}
}

func (p *ProxyCarrier) handleSOCKS5Conn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)

	// 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	requireAuth := p.cfg.AuthToken != ""
	wantMethod := byte(0x00)
	if requireAuth {
		wantMethod = 0x02 // RFC 1929 username/password
	}
	supported := false
	for _, m := range methods {
		if m == wantMethod {
			supported = true
			break
		}
	}
	if !supported {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := conn.Write([]byte{0x05, wantMethod}); err != nil {
		return
	}

	// 2. Optional RFC 1929 username/password authentication.
	if requireAuth {
		ver, err := br.ReadByte()
		if err != nil || ver != 0x01 {
			return
		}
		ulen, err := br.ReadByte()
		if err != nil {
			return
		}
		ubuf := make([]byte, int(ulen))
		if _, err := io.ReadFull(br, ubuf); err != nil {
			return
		}
		plen, err := br.ReadByte()
		if err != nil {
			return
		}
		pbuf := make([]byte, int(plen))
		if _, err := io.ReadFull(br, pbuf); err != nil {
			return
		}
		defer clear(pbuf)
		if subtle.ConstantTimeCompare(pbuf, []byte(p.cfg.AuthToken)) != 1 {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	// 3. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // Only TCP CONNECT supported (UDP WireGuard/TURN out of scope).
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(b).String()
	case 0x03: // Domain
		dlen, err := br.ReadByte()
		if err != nil {
			return
		}
		dbuf := make([]byte, int(dlen))
		if _, err := io.ReadFull(br, dbuf); err != nil {
			return
		}
		host = string(dbuf)
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(b).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	if err := p.AuthorizeTarget(host, port); err != nil {
		_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // connection not allowed by ruleset
		return
	}

	upstream, err := p.cfg.DialCarrier(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	_ = conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relayBidirectional(conn, upstream)
}
