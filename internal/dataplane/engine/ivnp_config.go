// Package engine integrates the ivmesh data plane with gosuda.org/ivnp
// (Veil-only VQUIC/VTLS router and destination), Cat-5 peer handshakes and
// soft rekeying, sharded outbound PacketConn pools, per-peer bounded CoDel
// queues, dynamic MSS clamping, Ingress Cryptokey Routing, ACL/ConnTrack,
// roaming, and immediate revocation eviction.
package engine

import (
	"crypto/sha512"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gosuda.org/ivnp"
	"gosuda.org/ivnp/veil"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

const (
	// IVNPNetworkHandle is the fixed internal IVNP network handle. We never
	// use the mesh slug because IVNP's validNetworkName rejects hyphens.
	IVNPNetworkHandle = "mesh"

	// IVNPDatagramNetwork is the Protocol 241 session datagram network name.
	IVNPDatagramNetwork = "mesh-session"

	// IVNPDataPort is the fixed destination port for Cat-5 L3 datagrams.
	IVNPDataPort uint16 = 1

	// IVNPControlPort is the fixed destination port for Cat-5 peer handshake,
	// soft rekey, and CRL sync reliable streams.
	IVNPControlPort uint16 = 1

	// DefaultIVNPNetID is the default 1-byte IVNP netId for ivmesh meshes.
	DefaultIVNPNetID uint32 = 107

	// OutboundWriteDeadline is the uncontended per-packet write deadline on
	// each sharded :0 PacketConn worker.
	OutboundWriteDeadline = 50 * time.Millisecond
)

// NetworkMode selects the IVNP router/destination preset.
type NetworkMode uint8

const (
	// ModeDedicatedDirectFirst is the standard listening peer preset:
	// NewDedicatedNetwork + ParticipationOnDemand (or Contributor on relays) +
	// WithDirectFirst() so peers prefer 0-hop direct and retain 1-hop relayed fallback.
	ModeDedicatedDirectFirst NetworkMode = iota

	// ModeClientOutboundOnly is the mobile / macOS-Windows Exit Node preset:
	// NewClientNetwork + ParticipationClient + WithOutboundOnly() (placed after
	// WithVTLS/WithVQUIC) + WithDirectOutbound().
	ModeClientOutboundOnly

	// ModeDirectZeroHop is a pure 0-hop direct mesh preset (NewDirectNetwork +
	// DirectDestinationConfig) for direct-only peering without relay hops.
	ModeDirectZeroHop
)

// ResourceProfile selects desktop/server vs. mobile memory/queue budgets.
type ResourceProfile uint8

const (
	ProfileDesktop ResourceProfile = iota
	ProfileMobile
)

// DesktopRouterLimits returns the complete desktop/server IVNP RouterLimits.
func DesktopRouterLimits() ivnp.RouterLimits {
	return ivnp.RouterLimits{
		MaxDestinations:        64,
		MaxPendingPacketWrites: 512,
		PacketQueueBytes:       64 << 20,
	}
}

// MobileRouterLimits returns the complete mobile IVNP RouterLimits (well under
// iOS's 50 MiB NEPacketTunnelProvider budget).
func MobileRouterLimits() ivnp.RouterLimits {
	return ivnp.RouterLimits{
		MaxDestinations:        4,
		MaxPendingPacketWrites: 16,
		PacketQueueBytes:       4 << 20,
	}
}

// DesktopPacketQueue returns the desktop/server Destination PacketQueueConfig.
func DesktopPacketQueue() ivnp.PacketQueueConfig {
	return ivnp.PacketQueueConfig{
		MaxPackets: 4096,
		MaxBytes:   8 << 20,
	}
}

// MobilePacketQueue returns the mobile Destination PacketQueueConfig.
func MobilePacketQueue() ivnp.PacketQueueConfig {
	return ivnp.PacketQueueConfig{
		MaxPackets: 64,
		MaxBytes:   1 << 20,
	}
}

// OutboundShardCount returns the number of sharded :0 outbound PacketConn
// sockets: min(NumCPU, 8) on desktop/server, 2 on mobile.
func OutboundShardCount(profile ResourceProfile) int {
	if profile == ProfileMobile {
		return 2
	}
	n := runtime.NumCPU()
	if n < 1 {
		return 1
	}
	if n > 8 {
		return 8
	}
	return n
}

// CoDelCapacity returns the per-peer bounded CoDel egress queue slot cap:
// 1024 on desktop/server, 32 on mobile.
func CoDelCapacity(profile ResourceProfile) int {
	if profile == ProfileMobile {
		return 32
	}
	return 1024
}

// DerivePartitionKey derives the 32-byte IVNP Veil PartitionKey as
// SHA-512("ivmesh-ivnp-part-v1" || MeshID || MeshPartitionSecret)[0:32].
func DerivePartitionKey(meshID string, partitionSecret []byte) [32]byte {
	h := sha512.New()
	h.Write([]byte("ivmesh-ivnp-part-v1"))
	h.Write([]byte(meshID))
	h.Write(partitionSecret)
	var full [64]byte
	h.Sum(full[:0])
	var out [32]byte
	copy(out[:], full[:32])
	clear(full[:])
	return out
}

// IVNPOptions configures the Veil-only IVNP router and destination for a mesh.
type IVNPOptions struct {
	MeshID               string
	NetID                uint32
	PartitionSecret      []byte
	PartitionKeyOverride *[32]byte // optional explicit 32-byte partition key

	Mode              NetworkMode
	Profile           ResourceProfile
	IsRelay           bool // sets ParticipationContributor on listening routers
	RelayCount        int  // >= 2 raises NetDB MinRouters/FloodfillK to 2
	MaxTransitTunnels int  // optional hard cap on transit tunnels (e.g. standalone control replica)
	StateDir          string
	Logger            *slog.Logger
	ReadyMode         ivnp.DestinationReadyMode
	WaitReadyOnStart  bool // when false and ReadyMode is zero, uses ReadyAsync so Engine.New never blocks before peers are imported
	Identity          *ivnp.Identity
	SocketControl     ivnp.SocketControlFunc
	PeerAdmission     ivnp.PeerAdmissionFunc
	PeerAddressPol    ivnp.PeerAddressPolicy

	// Veil transport configuration. At least one of EnableVQUIC or EnableVTLS
	// must be true (defaults to VQUIC + VTLS enabled when both are false).
	EnableVQUIC          bool
	EnableVTLS           bool
	DisableVQUIC         bool
	DisableVTLS          bool
	DisableRecordPadding bool
	VQUICBind            netip.AddrPort
	VQUICAdvertised      netip.AddrPort
	VTLSBind             netip.AddrPort
	VTLSAdvertised       netip.AddrPort
	VQUICSNIs            []string
	VTLSSNIs             []string
	VTLSFallbackAddr     string
	VQUICFallbackAddr    string
	AllowMITMBypass      bool
	DisableAutoPin       bool
	ShortID              string
	SNIClasses           veil.SNIClassMask
	DeniedProviders      veil.SNIProviderMask
	SharePort            bool

	BootstrapRouterInfos [][]byte
}

func (o *IVNPOptions) vquicEnabled() bool {
	if o.DisableVQUIC {
		return false
	}
	if o.EnableVQUIC || o.EnableVTLS {
		return o.EnableVQUIC
	}
	return true
}

func (o *IVNPOptions) vtlsEnabled() bool {
	if o.DisableVTLS {
		return false
	}
	if o.EnableVQUIC || o.EnableVTLS {
		return o.EnableVTLS
	}
	return true
}

func (o *IVNPOptions) effectiveNetID() uint32 {
	if o.NetID == 0 {
		return DefaultIVNPNetID
	}
	return o.NetID
}

func (o *IVNPOptions) effectivePartitionKey() [32]byte {
	if o.PartitionKeyOverride != nil {
		return *o.PartitionKeyOverride
	}
	if o.MeshID == "" && len(o.PartitionSecret) == 0 {
		return [32]byte{}
	}
	return DerivePartitionKey(o.MeshID, o.PartitionSecret)
}

func defaultBindForAdvertised(adv netip.AddrPort) netip.AddrPort {
	if adv.IsValid() && adv.Addr().Is6() {
		return netip.MustParseAddrPort("[::]:0")
	}
	return netip.MustParseAddrPort("0.0.0.0:0")
}

// BuildIVNPRouterConfig constructs a validated Veil-only *ivnp.RouterConfig
// strictly following ivmesh's IVNP option ordering and limit invariants.
func BuildIVNPRouterConfig(opts IVNPOptions) (ivnp.RouterConfig, error) {
	netID := opts.effectiveNetID()
	if netID < 1 || netID > 255 || netID == ivnp.NetworkIDPublicI2P || netID == ivnp.NetworkIDIVNP || netID == ivnp.NetworkIDIVNPTestnet {
		return ivnp.RouterConfig{}, fmt.Errorf("engine: invalid ivnp netId %d", netID)
	}
	useVQUIC := opts.vquicEnabled()
	useVTLS := opts.vtlsEnabled()
	if !useVQUIC && !useVTLS {
		return ivnp.RouterConfig{}, fmt.Errorf("engine: at least one Veil transport (VQUIC or VTLS) must be enabled")
	}

	netOpts := buildIVNPNetworkOptions(opts, useVTLS, useVQUIC)
	netCfg := buildIVNPNetworkConfig(opts, netID, netOpts)

	limits := DesktopRouterLimits()
	if opts.Profile == ProfileMobile {
		limits = MobileRouterLimits()
	}
	routerOpts := []ivnp.RouterOption{ivnp.WithLimits(limits)}
	if opts.StateDir != "" {
		routerOpts = append(routerOpts, ivnp.WithPersistence(opts.StateDir))
	}
	if opts.Logger != nil {
		routerOpts = append(routerOpts, ivnp.WithLogger(opts.Logger))
	}
	return ivnp.NewRouterConfig(netCfg).With(routerOpts...), nil
}

func buildIVNPNetworkOptions(opts IVNPOptions, useVTLS, useVQUIC bool) []ivnp.NetworkOption {
	maxSessions := 256
	if opts.Profile == ProfileMobile {
		maxSessions = 16
	}
	minRouters, floodfillK := 1, 1
	if opts.RelayCount >= 2 {
		minRouters, floodfillK = 2, 2
	}
	netDBCfg := ivnp.NetDBConfig{
		DisableBucketSubnetQuota: true,
		MinRouters:               minRouters,
		RouterInfoFloodfillK:     floodfillK,
		LeaseSetFloodfillK:       floodfillK,
	}

	netOpts := []ivnp.NetworkOption{
		ivnp.WithDisableReseed(),
		ivnp.WithIPRestriction(0),
		ivnp.WithDisableNTCP2(),
		ivnp.WithDisableSSU2(),
		ivnp.WithNetDBConfig(netDBCfg),
	}
	if opts.PeerAddressPol != ivnp.PeerAddressPolicyDefault {
		netOpts = append(netOpts, ivnp.WithPeerAddressPolicy(opts.PeerAddressPol))
	}
	if opts.MaxTransitTunnels > 0 {
		netOpts = append(netOpts, ivnp.WithTransitLimits(ivnp.TransitLimits{
			MaxTunnels: opts.MaxTransitTunnels,
		}))
	}
	if useVTLS {
		netOpts = append(netOpts, ivnp.WithVTLS(buildVeilTransportConfig(opts, veilTransportSpec{
			bind:        opts.VTLSBind,
			adv:         opts.VTLSAdvertised,
			snis:        opts.VTLSSNIs,
			fallback:    opts.VTLSFallbackAddr,
			maxSessions: maxSessions,
		})))
	}
	if useVQUIC {
		netOpts = append(netOpts, ivnp.WithVQUIC(buildVeilTransportConfig(opts, veilTransportSpec{
			bind:           opts.VQUICBind,
			adv:            opts.VQUICAdvertised,
			snis:           opts.VQUICSNIs,
			fallback:       opts.VQUICFallbackAddr,
			maxSessions:    maxSessions,
			highThroughput: opts.Profile == ProfileDesktop,
		})))
	}

	// Order invariant: WithOutboundOnly MUST be placed AFTER WithVTLS/WithVQUIC
	// because it mutates only already-enabled transports.
	if opts.Mode == ModeClientOutboundOnly {
		netOpts = append(netOpts, ivnp.WithOutboundOnly())
	} else {
		netOpts = append(netOpts, ivnp.WithAllowZeroHop())
	}
	if opts.SharePort && opts.Mode != ModeClientOutboundOnly {
		netOpts = append(netOpts, ivnp.WithSharedPort())
	}
	if partKey := opts.effectivePartitionKey(); partKey != ([32]byte{}) {
		netOpts = append(netOpts, ivnp.WithPartitionKey(partKey))
	}
	if opts.SocketControl != nil {
		netOpts = append(netOpts, ivnp.WithSocketControl(opts.SocketControl))
	}
	if opts.PeerAdmission != nil {
		netOpts = append(netOpts, ivnp.WithPeerAdmission(opts.PeerAdmission))
	}
	if len(opts.BootstrapRouterInfos) > 0 {
		netOpts = append(netOpts, ivnp.WithPeerSeeds(opts.BootstrapRouterInfos...))
	}
	return netOpts
}

type veilTransportSpec struct {
	bind           netip.AddrPort
	adv            netip.AddrPort
	snis           []string
	fallback       string
	maxSessions    int
	highThroughput bool
}

func buildVeilTransportConfig(opts IVNPOptions, spec veilTransportSpec) ivnp.VeilTransportConfig {
	outboundOnly := opts.Mode == ModeClientOutboundOnly
	var effectiveBind, effectiveAdv netip.AddrPort
	if !outboundOnly {
		effectiveBind = spec.bind
		if !effectiveBind.IsValid() {
			effectiveBind = defaultBindForAdvertised(spec.adv)
		}
		effectiveAdv = spec.adv
	}
	return ivnp.VeilTransportConfig{
		Enabled:              true,
		OutboundOnly:         outboundOnly,
		Bind:                 effectiveBind,
		Advertised:           effectiveAdv,
		MaxSessions:          spec.maxSessions,
		IdleTimeout:          10 * time.Minute,
		SNIs:                 append([]string(nil), spec.snis...),
		SNIClasses:           opts.SNIClasses,
		DeniedProviders:      opts.DeniedProviders,
		AllowMITMBypass:      opts.AllowMITMBypass,
		DisableAutoPin:       opts.DisableAutoPin,
		FallbackAddr:         spec.fallback,
		ShortID:              opts.ShortID,
		DisableRecordPadding: opts.DisableRecordPadding,
		HighThroughput:       spec.highThroughput,
	}
}

func buildIVNPNetworkConfig(opts IVNPOptions, netID uint32, netOpts []ivnp.NetworkOption) ivnp.NetworkConfig {
	if opts.Mode == ModeClientOutboundOnly {
		allOpts := append([]ivnp.NetworkOption{ivnp.WithParticipation(ivnp.ParticipationClient)}, netOpts...)
		return ivnp.NewClientNetwork(IVNPNetworkHandle, netID, allOpts...)
	}
	part := ivnp.ParticipationOnDemand
	if opts.IsRelay {
		part = ivnp.ParticipationContributor
	}
	allOpts := append([]ivnp.NetworkOption{ivnp.WithParticipation(part)}, netOpts...)
	if opts.Mode == ModeDirectZeroHop {
		return ivnp.NewDirectNetwork(IVNPNetworkHandle, netID, allOpts...)
	}
	return ivnp.NewDedicatedNetwork(IVNPNetworkHandle, netID, allOpts...)
}

// BuildIVNPDestinationConfig builds the matching ivnp.DestinationConfig for
// opts with complete PacketQueueConfig and WithOnPeerPathChanged wired.
func BuildIVNPDestinationConfig(opts IVNPOptions, onPathChanged func(ivnp.PeerRouteInfo)) ivnp.DestinationConfig {
	pq := DesktopPacketQueue()
	if opts.Profile == ProfileMobile {
		pq = MobilePacketQueue()
	}

	readyMode := opts.ReadyMode
	if !opts.WaitReadyOnStart && readyMode == ivnp.ReadyAnyNetwork {
		readyMode = ivnp.ReadyAsync
	}
	destOpts := []ivnp.DestinationOption{
		ivnp.WithNetworks(IVNPNetworkHandle),
		ivnp.WithReadyMode(readyMode),
	}
	if opts.Identity != nil {
		destOpts = append(destOpts, ivnp.WithIdentity(opts.Identity))
	}
	if onPathChanged != nil {
		destOpts = append(destOpts, ivnp.WithOnPeerPathChanged(onPathChanged))
	}

	var cfg ivnp.DestinationConfig
	switch opts.Mode {
	case ModeClientOutboundOnly:
		destOpts = append(destOpts, ivnp.WithDirectOutbound())
		cfg = ivnp.DefaultDestinationConfig(destOpts...)
	case ModeDirectZeroHop:
		cfg = ivnp.DirectDestinationConfig(destOpts...)
	default:
		destOpts = append(destOpts, ivnp.WithDirectFirst())
		cfg = ivnp.DefaultDestinationConfig(destOpts...)
	}
	cfg.PacketQueue = pq
	return cfg
}

var veilDeniedProviderMap = map[string]veil.SNIProviderMask{
	"apple":      veil.SNIProviderApple,
	"microsoft":  veil.SNIProviderMicrosoft,
	"google":     veil.SNIProviderGoogle,
	"cloudflare": veil.SNIProviderCloudflare,
	"fastly":     veil.SNIProviderFastly,
	"aws-vendor": veil.SNIProviderAWSVendor,
	"oss":        veil.SNIProviderOSS,
}

func parseVeilSNIClasses(names []string) (veil.SNIClassMask, error) {
	var mask veil.SNIClassMask
	for _, raw := range names {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return 0, errors.New("engine: empty veil sni_classes entry")
		}
		m, err := veil.ParseSNIClassNames(trimmed)
		if err != nil {
			return 0, fmt.Errorf("engine: invalid veil sni_classes entry %q: %w", raw, err)
		}
		if m == 0 {
			return 0, fmt.Errorf("engine: empty veil sni_classes mask for %q", raw)
		}
		mask |= m
	}
	return mask, nil
}

func parseVeilDeniedProviders(names []string) (veil.SNIProviderMask, error) {
	var mask veil.SNIProviderMask
	for _, raw := range names {
		key := strings.ToLower(strings.TrimSpace(raw))
		if key == "" {
			return 0, errors.New("engine: empty veil denied_providers entry")
		}
		bit, ok := veilDeniedProviderMap[key]
		if !ok {
			return 0, fmt.Errorf("engine: unsupported veil denied provider %q", raw)
		}
		mask |= bit
	}
	return mask, nil
}

func parseOptionalVeilAddrPort(field, raw string, dst *netip.AddrPort) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return fmt.Errorf("engine: invalid %s %q: %w", field, raw, err)
	}
	*dst = ap
	return nil
}

func applyVeilAddrPorts(opts *IVNPOptions, v *v1alpha1.VeilTransportSpec) error {
	if err := parseOptionalVeilAddrPort("veil.vtls_bind_addr", v.VtlsBindAddr, &opts.VTLSBind); err != nil {
		return err
	}
	if err := parseOptionalVeilAddrPort("veil.vquic_bind_addr", v.VquicBindAddr, &opts.VQUICBind); err != nil {
		return err
	}
	if err := parseOptionalVeilAddrPort("veil.vtls_advertised_addr", v.VtlsAdvertisedAddr, &opts.VTLSAdvertised); err != nil {
		return err
	}
	return parseOptionalVeilAddrPort("veil.vquic_advertised_addr", v.VquicAdvertisedAddr, &opts.VQUICAdvertised)
}

func applyVeilTransportSpec(opts *IVNPOptions, v *v1alpha1.VeilTransportSpec) error {
	if v == nil {
		return nil
	}
	if err := applyVeilAddrPorts(opts, v); err != nil {
		return err
	}
	if len(v.VtlsSnis) > 0 {
		opts.VTLSSNIs = append([]string(nil), v.VtlsSnis...)
	}
	if len(v.VquicSnis) > 0 {
		opts.VQUICSNIs = append([]string(nil), v.VquicSnis...)
	}
	opts.VTLSFallbackAddr = strings.TrimSpace(v.VtlsFallbackAddr)
	opts.VQUICFallbackAddr = strings.TrimSpace(v.VquicFallbackAddr)
	opts.DisableVQUIC = opts.DisableVQUIC || v.DisableVquic
	opts.DisableVTLS = opts.DisableVTLS || v.DisableVtls
	opts.DisableRecordPadding = opts.DisableRecordPadding || v.DisableRecordPadding
	opts.DisableAutoPin = v.DisableAutoPin
	opts.AllowMITMBypass = v.AllowMitmBypass
	opts.ShortID = strings.TrimSpace(v.ShortId)
	opts.SharePort = v.SharePort
	return applyVeilSNIPolicy(opts, v)
}

func applyVeilSNIPolicy(opts *IVNPOptions, v *v1alpha1.VeilTransportSpec) error {
	if len(v.SniClasses) > 0 {
		classes, err := parseVeilSNIClasses(v.SniClasses)
		if err != nil {
			return err
		}
		opts.SNIClasses = classes
	}
	if len(v.DeniedProviders) > 0 {
		denied, err := parseVeilDeniedProviders(v.DeniedProviders)
		if err != nil {
			return err
		}
		opts.DeniedProviders = denied
	}
	return nil
}

// IVNPOptionsFromMeshProfile translates a MeshProfileSpec (including its Veil
// transport settings) into canonical IVNPOptions.
func IVNPOptionsFromMeshProfile(prof *v1alpha1.MeshProfileSpec) (IVNPOptions, error) {
	if prof == nil {
		return IVNPOptions{}, errors.New("engine: nil MeshProfileSpec")
	}
	netID := prof.IvnpNetId
	if netID == 0 {
		netID = DefaultIVNPNetID
	}
	opts := IVNPOptions{
		MeshID:               strings.TrimSpace(prof.MeshId),
		NetID:                netID,
		PartitionSecret:      append([]byte(nil), prof.PartitionSecret...),
		Mode:                 ModeDedicatedDirectFirst,
		Profile:              ProfileDesktop,
		DisableVQUIC:         prof.DisableVquic,
		DisableRecordPadding: prof.DisableRecordPadding,
	}
	relayCount := 0
	for _, bp := range prof.BootstrapRelays {
		if bp == nil {
			continue
		}
		relayCount++
		if len(bp.RouterInfoWire) > 0 {
			opts.BootstrapRouterInfos = append(opts.BootstrapRouterInfos, append([]byte(nil), bp.RouterInfoWire...))
		}
	}
	opts.RelayCount = relayCount

	if err := applyVeilTransportSpec(&opts, prof.Veil); err != nil {
		return IVNPOptions{}, err
	}
	if !opts.vquicEnabled() && !opts.vtlsEnabled() {
		return IVNPOptions{}, errors.New("engine: at least one Veil transport (VQUIC or VTLS) must be enabled")
	}
	if opts.PeerAddressPol == ivnp.PeerAddressPolicyDefault && shouldUsePeerAddressPolicyAny(&opts) {
		opts.PeerAddressPol = ivnp.PeerAddressPolicyAny
	}
	return opts, nil
}

// IVNPOptionsFromControlSpec translates a ControlServerSpec into Veil-only
// IVNPOptions for the control-plane overlay listener.
func IVNPOptionsFromControlSpec(spec *v1alpha1.ControlServerSpec) (IVNPOptions, error) {
	if spec == nil {
		return IVNPOptions{}, errors.New("engine: nil ControlServerSpec")
	}
	if len(spec.IvnpPartitionSecret) == 0 {
		return IVNPOptions{}, errors.New("engine: control server ivnp_partition_secret is required")
	}
	meshID := strings.TrimSpace(spec.IvnpMeshId)
	if meshID == "" {
		meshID = fmt.Sprintf("cluster-%d", spec.ClusterId)
	}
	netID := spec.IvnpNetId
	if netID == 0 {
		netID = DefaultIVNPNetID
	}
	mode := ModeDedicatedDirectFirst
	isRelay := false
	maxTransitTunnels := 0
	if len(spec.IvnpBootstrapPeers) == 0 {
		// A standalone Pure-Veil control replica with no external relay seeds
		// acts as a Contributor and publishes a 0-hop LeaseSet immediately so
		// enrolling nodes can resolve and dial ivnp://<b32>:443. Each 1-hop
		// client builds up to ~16 exploratory+client tunnels through the sole
		// router, so transit tunnels are capped at 256 to support standalone
		// deployments while preventing unbounded relay abuse.
		mode = ModeDirectZeroHop
		isRelay = true
		maxTransitTunnels = 256
	}
	opts := IVNPOptions{
		MeshID:            meshID,
		NetID:             netID,
		PartitionSecret:   append([]byte(nil), spec.IvnpPartitionSecret...),
		Mode:              mode,
		Profile:           ProfileDesktop,
		IsRelay:           isRelay,
		MaxTransitTunnels: maxTransitTunnels,
	}
	if dir := strings.TrimSpace(spec.DataDir); dir != "" {
		opts.StateDir = filepath.Join(dir, "ivnp")
	}
	for _, bp := range spec.IvnpBootstrapPeers {
		if bp != nil && len(bp.RouterInfoWire) > 0 {
			opts.BootstrapRouterInfos = append(opts.BootstrapRouterInfos, append([]byte(nil), bp.RouterInfoWire...))
		}
	}

	if err := applyVeilTransportSpec(&opts, spec.Veil); err != nil {
		return IVNPOptions{}, err
	}
	if err := applyControlDefaultBinds(&opts); err != nil {
		return IVNPOptions{}, err
	}
	if opts.PeerAddressPol == ivnp.PeerAddressPolicyDefault && shouldUsePeerAddressPolicyAny(&opts) {
		opts.PeerAddressPol = ivnp.PeerAddressPolicyAny
	}
	return opts, nil
}

func isLoopbackAddrPort(ap netip.AddrPort) bool {
	if !ap.IsValid() {
		return false
	}
	return ap.Addr().Unmap().IsLoopback()
}

func isLocalOrPrivateAddrPort(ap netip.AddrPort) bool {
	if !ap.IsValid() {
		return false
	}
	ip := ap.Addr().Unmap()
	return ip.IsLoopback() || ip.IsPrivate()
}

func isPublicAdvertisedAddrPort(ap netip.AddrPort) bool {
	if !ap.IsValid() {
		return false
	}
	ip := ap.Addr().Unmap()
	return !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}

func shouldUsePeerAddressPolicyAny(opts *IVNPOptions) bool {
	if isLocalOrPrivateAddrPort(opts.VTLSAdvertised) || isLocalOrPrivateAddrPort(opts.VQUICAdvertised) {
		return true
	}
	hasPublicAdv := isPublicAdvertisedAddrPort(opts.VTLSAdvertised) || isPublicAdvertisedAddrPort(opts.VQUICAdvertised)
	if !hasPublicAdv && (isLoopbackAddrPort(opts.VTLSBind) || isLoopbackAddrPort(opts.VQUICBind)) {
		return true
	}
	return false
}

func applyControlDefaultBinds(opts *IVNPOptions) error {
	useVTLS := opts.vtlsEnabled()
	useVQUIC := opts.vquicEnabled()
	if !useVTLS && !useVQUIC {
		return errors.New("engine: at least one Veil transport (VQUIC or VTLS) must be enabled")
	}
	if useVTLS && !opts.VTLSBind.IsValid() {
		opts.VTLSBind = defaultBindForAdvertised(opts.VTLSAdvertised)
	}
	if useVQUIC && !opts.VQUICBind.IsValid() {
		opts.VQUICBind = defaultBindForAdvertised(opts.VQUICAdvertised)
	}
	return nil
}
