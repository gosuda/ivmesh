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
	"slices"
	"strconv"
	"strings"
	"time"

	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/l3"
	"gosuda.org/ivmesh/internal/overlay/routing"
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
	// AuthToken requires Proxy-Authorization Basic/Bearer (HTTP CONNECT) or username/password (SOCKS5).
	// Must be non-empty; empty tokens fail closed to prevent browser SSRF pivots.
	AuthToken string
	// Principal is the local ivmesh source principal checked against Policy.
	Principal acl.Principal
	// Policy enforces MeshPolicy ACLs on proxied destinations.
	Policy *acl.CompiledPolicy
	// AllowedHosts optionally restricts CONNECT/SOCKS5 targets to explicit host/IP allowlists.
	AllowedHosts map[string]bool
	// EgressFilter validates resolved target IPs right before dialing to prevent DNS-rebinding SSRF.
	// Defaults to an ExitNode-mode EgressFilter when nil.
	EgressFilter *routing.EgressFilter
	// Resolver resolves hostnames prior to EgressFilter validation (defaults to net.DefaultResolver).
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	// DialCarrier dials the remote TCP/HTTPS destination through the ivmesh IVNP Veil channel.
	DialCarrier func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProxyCarrier serves authenticated HTTP CONNECT and SOCKS5 TCP tunneling over ivmesh.
type ProxyCarrier struct {
	cfg          ProxyCarrierConfig
	egressFilter *routing.EgressFilter
	resolver     func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewProxyCarrier constructs a Level 3 authenticated ProxyCarrier.
func NewProxyCarrier(cfg ProxyCarrierConfig) (*ProxyCarrier, error) {
	if strings.TrimSpace(cfg.AuthToken) == "" {
		return nil, fmt.Errorf("interop/proxy: non-empty AuthToken is required")
	}
	if cfg.DialCarrier == nil {
		return nil, fmt.Errorf("interop/proxy: DialCarrier is required")
	}
	ef := cfg.EgressFilter
	if ef == nil {
		hostIPs, _ := routing.CollectHostLocalIPs()
		ef = routing.NewEgressFilter(routing.EgressFilterConfig{
			Mode:         routing.EgressModeExitNode,
			HostLocalIPs: hostIPs,
		})
	}
	res := cfg.Resolver
	if res == nil {
		res = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return &ProxyCarrier{
		cfg:          cfg,
		egressFilter: ef,
		resolver:     res,
	}, nil
}

// AuthorizeTarget checks AllowedHosts and MeshPolicy ACLs before opening a carrier tunnel.
// It fails closed when neither Policy nor AllowedHosts is configured.
func (p *ProxyCarrier) AuthorizeTarget(host string, port uint16) error {
	cleanHost := strings.ToLower(strings.TrimSpace(host))
	if cleanHost == "" || port == 0 {
		return fmt.Errorf("%w: invalid target host or port", ErrProxyACLDenied)
	}
	if p.cfg.Policy == nil && len(p.cfg.AllowedHosts) == 0 {
		return fmt.Errorf("%w: no proxy ACL policy or host allowlist configured", ErrProxyACLDenied)
	}
	if len(p.cfg.AllowedHosts) > 0 && !p.cfg.AllowedHosts[cleanHost] {
		return fmt.Errorf("%w: host %q not in allowlist", ErrProxyACLDenied, cleanHost)
	}
	if p.cfg.Policy != nil {
		var dst acl.Principal
		if ip, err := netip.ParseAddr(cleanHost); err == nil {
			if ip.Zone() != "" {
				return fmt.Errorf("%w: zoned IP %q disallowed", ErrProxyACLDenied, cleanHost)
			}
			dst.IP = ip.WithZone("").Unmap()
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

// resolveAndFilterTarget resolves host (if not an IP literal) and validates every
// resolved IP against EgressFilter right before dialing, returning the validated
// IP:port literal to eliminate DNS-rebinding TOCTOU windows.
func (p *ProxyCarrier) resolveAndFilterTarget(ctx context.Context, host string, port uint16) (string, error) {
	cleanHost := strings.ToLower(strings.TrimSpace(host))
	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		if err := p.egressFilter.Check(routing.EgressProtoTCP, ip); err != nil {
			return "", fmt.Errorf("%w: %w", ErrProxyACLDenied, err)
		}
		return netip.AddrPortFrom(ip.WithZone("").Unmap(), port).String(), nil
	}

	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := p.resolver(resolveCtx, cleanHost)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("%w: resolve %q failed", ErrProxyACLDenied, cleanHost)
	}
	var selected netip.Addr
	for _, ip := range addrs {
		if err := p.egressFilter.Check(routing.EgressProtoTCP, ip); err != nil {
			return "", fmt.Errorf("%w: resolved IP for %q blocked: %w", ErrProxyACLDenied, cleanHost, err)
		}
		if !selected.IsValid() {
			selected = ip.WithZone("").Unmap()
		}
	}
	return netip.AddrPortFrom(selected, port).String(), nil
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
	dialAddr, err := p.resolveAndFilterTarget(r.Context(), host, uint16(portNum))
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	upstream, err := p.cfg.DialCarrier(r.Context(), "tcp", dialAddr)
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
	if strings.TrimSpace(p.cfg.AuthToken) == "" {
		return false
	}
	hdr = strings.TrimSpace(hdr)
	if tok, ok := strings.CutPrefix(hdr, "Bearer "); ok {
		return subtle.ConstantTimeCompare([]byte(tok), []byte(p.cfg.AuthToken)) == 1
	}
	if b64, ok := strings.CutPrefix(hdr, "Basic "); ok {
		raw, err := base64.StdEncoding.DecodeString(b64)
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
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			return err
		}
		go p.handleSOCKS5Conn(ctx, conn)
	}
}

func (p *ProxyCarrier) socks5Greeting(conn net.Conn, br *bufio.Reader) bool {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return false
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return false
	}
	const wantMethod = byte(0x02) // RFC 1929 username/password (fail closed; no 0x00 no-auth)
	if strings.TrimSpace(p.cfg.AuthToken) == "" || !slices.Contains(methods, wantMethod) {
		_, _ = conn.Write([]byte{0x05, 0xff})
		return false
	}
	_, err := conn.Write([]byte{0x05, wantMethod})
	return err == nil
}

func (p *ProxyCarrier) socks5Authenticate(conn net.Conn, br *bufio.Reader) bool {
	ver, err := br.ReadByte()
	if err != nil || ver != 0x01 {
		return false
	}
	ulen, err := br.ReadByte()
	if err != nil {
		return false
	}
	ubuf := make([]byte, int(ulen))
	if _, err := io.ReadFull(br, ubuf); err != nil {
		return false
	}
	plen, err := br.ReadByte()
	if err != nil {
		return false
	}
	pbuf := make([]byte, int(plen))
	if _, err := io.ReadFull(br, pbuf); err != nil {
		return false
	}
	defer clear(pbuf)
	if subtle.ConstantTimeCompare(pbuf, []byte(p.cfg.AuthToken)) != 1 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	_, err = conn.Write([]byte{0x01, 0x00})
	return err == nil
}

func readSOCKS5Target(conn net.Conn, br *bufio.Reader) (string, uint16, bool) {
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return "", 0, false
	}
	if reqHdr[1] != 0x01 { // Only TCP CONNECT supported (UDP WireGuard/TURN out of scope).
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", 0, false
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", 0, false
		}
		host = netip.AddrFrom4(b).String()
	case 0x03: // Domain
		dlen, err := br.ReadByte()
		if err != nil {
			return "", 0, false
		}
		dbuf := make([]byte, int(dlen))
		if _, err := io.ReadFull(br, dbuf); err != nil {
			return "", 0, false
		}
		host = string(dbuf)
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", 0, false
		}
		host = netip.AddrFrom16(b).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", 0, false
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return "", 0, false
	}
	return host, binary.BigEndian.Uint16(portBuf[:]), true
}

func (p *ProxyCarrier) handleSOCKS5Conn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)

	if !p.socks5Greeting(conn, br) || !p.socks5Authenticate(conn, br) {
		return
	}
	host, port, ok := readSOCKS5Target(conn, br)
	if !ok {
		return
	}

	if err := p.AuthorizeTarget(host, port); err != nil {
		_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	dialAddr, err := p.resolveAndFilterTarget(ctx, host, port)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	upstream, err := p.cfg.DialCarrier(ctx, "tcp", dialAddr)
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
