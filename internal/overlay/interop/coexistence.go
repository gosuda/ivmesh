package interop

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"gosuda.org/ivmesh/internal/overlay/ipam"
	"gosuda.org/ivmesh/internal/overlay/routing"
)

var ErrCoexistenceConflict = errors.New("interop: level-1 coexistence conflict detected")

// CoexistenceCheckInput describes the host environment and desired ivmesh mount settings.
type CoexistenceCheckInput struct {
	MeshTUNName          string
	MeshPrefixes         []netip.Prefix
	LinuxRoutingTable    int
	LinuxFwMark          uint32
	StrictCoexistence    bool
	IVMeshExitNodeActive bool
	TailscaleActive      bool
	TailscaleExitNode    bool
	NetBirdActive        bool
	NetBirdExitNode      bool
	ExistingHostRoutes   []ipam.RouteEntry
	DomainSuffix         string
}

// CoexistenceReport details Level 1 coexistence check results (blocking errors and non-fatal advisories).
type CoexistenceReport struct {
	Errors   []string
	Warnings []string
}

// OK reports whether there are zero blocking Level 1 coexistence conflicts.
func (r CoexistenceReport) OK() bool { return len(r.Errors) == 0 }

// Err returns a combined error wrapping ErrCoexistenceConflict if any blocking error exists.
func (r CoexistenceReport) Err() error {
	if r.OK() {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrCoexistenceConflict, strings.Join(r.Errors, "; "))
}

func isLegacyDNSSuffix(raw string) bool {
	suffix := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	return suffix == "ts.net" || strings.HasSuffix(suffix, ".ts.net") ||
		suffix == "netbird.cloud" || strings.HasSuffix(suffix, ".netbird.cloud")
}

func checkExitNodeCoexistence(in CoexistenceCheckInput, rep *CoexistenceReport) {
	if !in.IVMeshExitNodeActive {
		return
	}
	if in.TailscaleExitNode {
		rep.Errors = append(rep.Errors, "ivmesh exit node conflicts with active Tailscale exit node")
	}
	if in.NetBirdExitNode {
		rep.Errors = append(rep.Errors, "ivmesh exit node conflicts with active NetBird exit node")
	}
	if in.TailscaleActive && !in.TailscaleExitNode {
		rep.Warnings = append(rep.Warnings, "tailscaled is active on this host; verify global DNS ownership when enabling ivmesh exit node")
	}
	if in.NetBirdActive && !in.NetBirdExitNode {
		rep.Warnings = append(rep.Warnings, "netbird is active on this host; verify global DNS ownership when enabling ivmesh exit node")
	}
}

// CheckLevel1Coexistence enforces Level 1 host coexistence guards alongside
// tailscaled and netbird.
func CheckLevel1Coexistence(in CoexistenceCheckInput) CoexistenceReport {
	var rep CoexistenceReport

	// TUN interface name must stay disjoint from tailscale0 / wt0.
	if ipam.IsLegacyVPNInterface(in.MeshTUNName) {
		rep.Errors = append(rep.Errors, fmt.Sprintf("TUN name %q collides with legacy VPN interface", in.MeshTUNName))
	}

	// Linux policy-routing table & fwmark must stay disjoint from Tailscale (table 52 / 0x80000).
	if in.LinuxRoutingTable == routing.TailscaleLinuxRouteTable {
		rep.Errors = append(rep.Errors, fmt.Sprintf("Linux routing table %d collides with Tailscale table 52", in.LinuxRoutingTable))
	}
	if in.LinuxFwMark != 0 && (in.LinuxFwMark&routing.TailscaleLinuxFwMark) != 0 {
		rep.Errors = append(rep.Errors, fmt.Sprintf("Linux fwmark 0x%x overlaps Tailscale mark 0x80000", in.LinuxFwMark))
	}

	// Startup CIDR/route overlap detection.
	for _, c := range ipam.CheckRouteOverlaps(in.MeshPrefixes, in.ExistingHostRoutes, in.StrictCoexistence) {
		rep.Errors = append(rep.Errors, c.String())
	}

	// Separate Split-DNS suffix guard.
	if isLegacyDNSSuffix(in.DomainSuffix) {
		rep.Errors = append(rep.Errors, fmt.Sprintf("mesh DNS suffix %q collides with legacy VPN domain", in.DomainSuffix))
	}

	// Automatic Exit Node conflict detection.
	checkExitNodeCoexistence(in, &rep)
	return rep
}
