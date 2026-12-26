package interop

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"gosuda.org/ivmesh/internal/overlay/dns"
)

const maxAdapterStatusBytes = 8 << 20

// LegacyPeer represents a discovered Tailscale or NetBird peer from read-only status adapters.
type LegacyPeer struct {
	Provider string // "ts" or "nb"
	Hostname string
	DNSName  string
	IPv4     netip.Addr
	IPv6     netip.Addr
	Online   bool
	ExitNode bool
}

// ToBridgedDNSRecords converts discovered LegacyPeers into DNS bridged records.
func ToBridgedDNSRecords(peers []LegacyPeer) []dns.BridgedRecord {
	out := make([]dns.BridgedRecord, 0, len(peers))
	for _, p := range peers {
		if p.Hostname == "" {
			continue
		}
		out = append(out, dns.BridgedRecord{
			Provider: p.Provider,
			Hostname: p.Hostname,
			IPv4:     p.IPv4,
			IPv6:     p.IPv6,
		})
	}
	return out
}

// TailscaleAdapter is a thin read-only adapter querying Tailscale LocalAPI
// (Host: local-tailscaled.sock, GET /localapi/v0/status) without importing Tailscale monoliths.
type TailscaleAdapter struct {
	SocketPath string
	HTTPClient *http.Client
}

// NewTailscaleAdapter creates a read-only Tailscale LocalAPI adapter bound to socketPath.
func NewTailscaleAdapter(socketPath string) *TailscaleAdapter {
	if socketPath == "" {
		socketPath = "/var/run/tailscale/tailscaled.sock"
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &TailscaleAdapter{
		SocketPath: socketPath,
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   5 * time.Second,
		},
	}
}

type tailscaleLocalStatus struct {
	BackendState string                       `json:"BackendState"`
	Self         *tailscalePeerJSON           `json:"Self"`
	Peer         map[string]tailscalePeerJSON `json:"Peer"`
	ExitNode     *tailscaleExitNodeStatus     `json:"ExitNodeStatus"`
}

type tailscaleExitNodeStatus struct {
	ID string `json:"ID"`
}

type tailscalePeerJSON struct {
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	Online       bool     `json:"Online"`
	ExitNode     bool     `json:"ExitNode"`
}

// DiscoverPeers queries /localapi/v0/status and returns discovered peers and whether
// an exit node is active on tailscaled.
func (a *TailscaleAdapter) DiscoverPeers(ctx context.Context) ([]LegacyPeer, bool, error) {
	client := a.HTTPClient
	if client == nil {
		client = NewTailscaleAdapter(a.SocketPath).HTTPClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/status", nil)
	if err != nil {
		return nil, false, err
	}
	req.Host = "local-tailscaled.sock"

	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("interop/tailscale: localapi status: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("interop/tailscale: unexpected status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAdapterStatusBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > maxAdapterStatusBytes {
		return nil, false, fmt.Errorf("interop/tailscale: status output exceeds %d bytes", maxAdapterStatusBytes)
	}
	return ParseTailscaleStatusJSON(raw)
}

// ParseTailscaleStatusJSON parses the JSON response of Tailscale LocalAPI /localapi/v0/status.
func ParseTailscaleStatusJSON(raw []byte) ([]LegacyPeer, bool, error) {
	var st tailscaleLocalStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, false, fmt.Errorf("interop/tailscale: decode status: %w", err)
	}
	exitActive := st.ExitNode != nil && st.ExitNode.ID != ""
	peers := make([]LegacyPeer, 0, len(st.Peer))
	for _, p := range st.Peer {
		if p.ExitNode {
			exitActive = true
		}
		lp := LegacyPeer{
			Provider: "ts",
			Hostname: sanitizeShortHostname(p.HostName, p.DNSName),
			DNSName:  strings.TrimSuffix(p.DNSName, "."),
			Online:   p.Online,
			ExitNode: p.ExitNode,
		}
		for _, ipStr := range p.TailscaleIPs {
			addr, err := netip.ParseAddr(ipStr)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if addr.Is4() && !lp.IPv4.IsValid() {
				lp.IPv4 = addr
			} else if addr.Is6() && !lp.IPv6.IsValid() {
				lp.IPv6 = addr
			}
		}
		peers = append(peers, lp)
	}
	return peers, exitActive, nil
}

// NetBirdAdapter is a thin read-only adapter invoking `netbird status --json`
// without importing NetBird monolith packages.
type NetBirdAdapter struct {
	BinaryPath string
	RunFunc    func(ctx context.Context) ([]byte, error)
}

// NewNetBirdAdapter creates a read-only NetBird status adapter.
func NewNetBirdAdapter(binaryPath string) *NetBirdAdapter {
	if binaryPath == "" {
		binaryPath = "netbird"
	}
	return &NetBirdAdapter{BinaryPath: binaryPath}
}

type netbirdStatusJSON struct {
	Peers struct {
		Details []struct {
			FQDN      string `json:"fqdn"`
			NetBirdIP string `json:"netbirdIp"`
			Status    string `json:"status"`
		} `json:"details"`
	} `json:"peers"`
	Routes []struct {
		Network string `json:"network"`
	} `json:"routes"`
}

// DiscoverPeers executes `netbird status --json` (or RunFunc) and parses discovered peers.
func (a *NetBirdAdapter) DiscoverPeers(ctx context.Context) ([]LegacyPeer, bool, error) {
	var raw []byte
	var err error
	if a.RunFunc != nil {
		raw, err = a.RunFunc(ctx)
		if err != nil {
			return nil, false, fmt.Errorf("interop/netbird: status: %w", err)
		}
		if len(raw) > maxAdapterStatusBytes {
			return nil, false, fmt.Errorf("interop/netbird: status output exceeds %d bytes", maxAdapterStatusBytes)
		}
	} else {
		bin := a.BinaryPath
		if bin == "" {
			bin = "netbird"
		}
		cmd := exec.CommandContext(ctx, bin, "status", "--json")
		stdout, pipeErr := cmd.StdoutPipe()
		if pipeErr != nil {
			return nil, false, fmt.Errorf("interop/netbird: stdout pipe: %w", pipeErr)
		}
		if startErr := cmd.Start(); startErr != nil {
			return nil, false, fmt.Errorf("interop/netbird: start: %w", startErr)
		}
		var readErr error
		raw, readErr = io.ReadAll(io.LimitReader(stdout, maxAdapterStatusBytes+1))
		if len(raw) > maxAdapterStatusBytes {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
			return nil, false, fmt.Errorf("interop/netbird: status output exceeds %d bytes", maxAdapterStatusBytes)
		}
		waitErr := cmd.Wait()
		if readErr != nil {
			return nil, false, fmt.Errorf("interop/netbird: read status: %w", readErr)
		}
		if waitErr != nil {
			return nil, false, fmt.Errorf("interop/netbird: status: %w", waitErr)
		}
	}
	return ParseNetBirdStatusJSON(raw)
}

// ParseNetBirdStatusJSON parses the output of `netbird status --json`.
func ParseNetBirdStatusJSON(raw []byte) ([]LegacyPeer, bool, error) {
	var st netbirdStatusJSON
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, false, fmt.Errorf("interop/netbird: decode status: %w", err)
	}
	exitActive := false
	for _, r := range st.Routes {
		if r.Network == "0.0.0.0/0" || r.Network == "::/0" {
			exitActive = true
		}
	}
	peers := make([]LegacyPeer, 0, len(st.Peers.Details))
	for _, d := range st.Peers.Details {
		ipStr := d.NetBirdIP
		if idx := strings.IndexByte(ipStr, '/'); idx > 0 {
			ipStr = ipStr[:idx]
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		lp := LegacyPeer{
			Provider: "nb",
			Hostname: sanitizeShortHostname("", d.FQDN),
			DNSName:  strings.TrimSuffix(d.FQDN, "."),
			Online:   strings.EqualFold(d.Status, "Connected"),
		}
		if addr.Is4() {
			lp.IPv4 = addr
		} else {
			lp.IPv6 = addr
		}
		peers = append(peers, lp)
	}
	return peers, exitActive, nil
}

func sanitizeShortHostname(host, fqdn string) string {
	s := strings.TrimSpace(host)
	if s == "" {
		s = strings.TrimSpace(fqdn)
	}
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	return strings.ToLower(s)
}
