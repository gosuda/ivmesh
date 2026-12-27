package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

const (
	// IVNPControlPort is the dedicated IVNP stream port for ivmesh-control h2c.
	IVNPControlPort uint16 = 443
	ivnpSynthetic   string = "http://ivmesh-control.internal"
)

var (
	// ErrNoEndpoints indicates no usable control endpoints remain after validation.
	ErrNoEndpoints = errors.New("client: no valid control endpoints configured")
	// ErrStrictCamouflageEndpoint indicates a non-ivnp endpoint was configured under StrictCamouflage.
	ErrStrictCamouflageEndpoint = errors.New("client: strict camouflage permits ivnp:// control endpoints only")
	// ErrCleartextEndpoint indicates an http:// endpoint targeting a non-loopback address.
	ErrCleartextEndpoint = errors.New("client: http:// control endpoints are restricted to literal loopback IPs")
	// ErrIVNPDestRequired indicates an ivnp:// endpoint was configured without an IVNPDest.
	ErrIVNPDestRequired = errors.New("client: ivnp destination is required for ivnp:// endpoints")
	// ErrIVNPRemoteHashMismatch indicates the dialed IVNP peer hash did not match the configured b32 target.
	ErrIVNPRemoteHashMismatch = errors.New("client: dialed IVNP destination hash mismatch")
)

type preparedEndpoint struct {
	raw       string
	baseURL   string
	isIVNP    bool
	httpCli   *http.Client
	transport *http.Transport
}

func (e *preparedEndpoint) closeIdle() {
	if e != nil && e.transport != nil {
		e.transport.CloseIdleConnections()
	}
}

func prepareEndpoints(cfg Config) ([]*preparedEndpoint, error) {
	if len(cfg.Endpoints) == 0 {
		return nil, ErrNoEndpoints
	}
	var ivnpList []*preparedEndpoint
	var httpList []*preparedEndpoint
	for _, raw := range cfg.Endpoints {
		ep, err := buildPreparedEndpoint(raw, cfg)
		if err != nil {
			closePreparedEndpoints(ivnpList)
			closePreparedEndpoints(httpList)
			return nil, err
		}
		if ep.isIVNP {
			ivnpList = append(ivnpList, ep)
		} else {
			httpList = append(httpList, ep)
		}
	}
	// Always prefer Pure-Veil ivnp:// control endpoints ahead of direct HTTPS/loopback.
	out := make([]*preparedEndpoint, 0, len(ivnpList)+len(httpList))
	out = append(out, ivnpList...)
	out = append(out, httpList...)
	if len(out) == 0 {
		return nil, ErrNoEndpoints
	}
	return out, nil
}

func closePreparedEndpoints(eps []*preparedEndpoint) {
	for _, ep := range eps {
		ep.closeIdle()
	}
}

func buildPreparedEndpoint(raw string, cfg Config) (*preparedEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty endpoint", ErrNoEndpoints)
	}
	if cfg.HTTPClientFactory != nil {
		hc, baseURL, err := cfg.HTTPClientFactory(trimmed)
		if err != nil {
			return nil, err
		}
		var tr *http.Transport
		if t, ok := hc.Transport.(*http.Transport); ok {
			tr = t
		}
		return &preparedEndpoint{
			raw:       trimmed,
			baseURL:   strings.TrimRight(baseURL, "/"),
			isIVNP:    strings.HasPrefix(strings.ToLower(trimmed), "ivnp://"),
			httpCli:   hc,
			transport: tr,
		}, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("client: invalid control endpoint %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if cfg.StrictCamouflage && scheme != "ivnp" {
		return nil, fmt.Errorf("%w: %q", ErrStrictCamouflageEndpoint, raw)
	}
	switch scheme {
	case "ivnp":
		return buildIVNPEndpoint(trimmed, u.Host, cfg.IVNPDest)
	case "https":
		return buildHTTPSEndpoint(trimmed, cfg)
	case "http":
		return buildLoopbackHTTPEndpoint(trimmed, u, cfg)
	default:
		return nil, fmt.Errorf("client: unsupported control endpoint scheme %q", u.Scheme)
	}
}

func buildIVNPEndpoint(raw, hostPort string, dest *ivnp.Destination) (*preparedEndpoint, error) {
	if dest == nil {
		return nil, fmt.Errorf("%w: %q", ErrIVNPDestRequired, raw)
	}
	dialAddr, expectedHash, err := parseIVNPTarget(hostPort)
	if err != nil {
		return nil, err
	}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{
		Protocols: &protocols,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			backoff := 250 * time.Millisecond
			var lastErr error
			for attempt := range 5 {
				conn, derr := dest.DialContext(ctx, "mesh", dialAddr)
				if derr == nil {
					info, ok := ivnp.ConnInfo(conn)
					if !ok || info.RemoteAddr.Hash != expectedHash {
						_ = conn.Close()
						return nil, ErrIVNPRemoteHashMismatch
					}
					return conn, nil
				}
				lastErr = derr
				if ctx.Err() != nil || attempt == 4 {
					break
				}
				// Allow newly booted Pure-Veil control replicas to finish LeaseSet
				// publication right after the first peer establishes a Veil session.
				t := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					t.Stop()
					return nil, ctx.Err()
				case <-t.C:
				}
				backoff = min(backoff*2, time.Second)
			}
			return nil, lastErr
		},
		IdleConnTimeout: 90 * time.Second,
	}
	return &preparedEndpoint{
		raw:       raw,
		baseURL:   ivnpSynthetic,
		isIVNP:    true,
		httpCli:   &http.Client{Transport: tr},
		transport: tr,
	}, nil
}

func parseIVNPTarget(target string) (string, ivnp.Hash, error) {
	clean := strings.TrimSpace(target)
	if clean == "" {
		return "", ivnp.Hash{}, errors.New("client: empty ivnp endpoint target")
	}
	for _, r := range clean {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "", ivnp.Hash{}, errors.New("client: ivnp endpoint contains whitespace or control character")
		}
	}
	var dialAddr string
	if !strings.Contains(clean, ":") {
		dialAddr = net.JoinHostPort(clean, strconv.Itoa(int(IVNPControlPort)))
	} else {
		host, portStr, err := net.SplitHostPort(clean)
		if err != nil || host == "" || portStr == "" {
			return "", ivnp.Hash{}, fmt.Errorf("client: invalid ivnp target %q", target)
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", ivnp.Hash{}, fmt.Errorf("client: invalid ivnp port %q", portStr)
		}
		dialAddr = net.JoinHostPort(host, portStr)
	}
	parsed, err := ivnp.ParseAddr(dialAddr)
	if err != nil {
		return "", ivnp.Hash{}, fmt.Errorf("client: invalid ivnp address %q: %w", target, err)
	}
	return dialAddr, parsed.Hash, nil
}

func buildHTTPSEndpoint(raw string, cfg Config) (*preparedEndpoint, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS13 {
			tlsCfg.MinVersion = tls.VersionTLS13
		}
	}
	tr := &http.Transport{
		DialContext:           dynamicDialContext(cfg.SocketControl),
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &preparedEndpoint{
		raw:       raw,
		baseURL:   strings.TrimRight(raw, "/"),
		httpCli:   &http.Client{Transport: tr},
		transport: tr,
	}, nil
}

func buildLoopbackHTTPEndpoint(raw string, u *url.URL, cfg Config) (*preparedEndpoint, error) {
	host := u.Hostname()
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || !ip.Unmap().IsLoopback() {
		return nil, fmt.Errorf("%w: %q", ErrCleartextEndpoint, raw)
	}
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	tr := &http.Transport{
		Protocols:       &protocols,
		DialContext:     dynamicDialContext(cfg.SocketControl),
		MaxIdleConns:    8,
		IdleConnTimeout: 90 * time.Second,
	}
	return &preparedEndpoint{
		raw:       raw,
		baseURL:   strings.TrimRight(raw, "/"),
		httpCli:   &http.Client{Transport: tr},
		transport: tr,
	}, nil
}

func dynamicDialContext(provider func() routing.SocketControlConfig) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if provider == nil {
			d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
			return d.DialContext(ctx, network, addr)
		}
		d := routing.NewProtectedDialer(provider(), 15*time.Second)
		return d.DialContext(ctx, network, addr)
	}
}
