package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"gosuda.org/ivnp/veil"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

var (
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	thisNetworkPrefix = netip.MustParsePrefix("0.0.0.0/8")

	validVeilDeniedProviders = map[string]veil.SNIProviderMask{
		"apple":      veil.SNIProviderApple,
		"microsoft":  veil.SNIProviderMicrosoft,
		"google":     veil.SNIProviderGoogle,
		"cloudflare": veil.SNIProviderCloudflare,
		"fastly":     veil.SNIProviderFastly,
		"aws-vendor": veil.SNIProviderAWSVendor,
		"oss":        veil.SNIProviderOSS,
	}
)

// EffectiveDisableVQUIC returns true when VQUIC is disabled on the profile or its Veil spec.
func EffectiveDisableVQUIC(spec *v1alpha1.MeshProfileSpec) bool {
	if spec == nil {
		return false
	}
	return spec.DisableVquic || (spec.Veil != nil && spec.Veil.DisableVquic)
}

// EffectiveDisableRecordPadding returns true when record padding is disabled on the profile or its Veil spec.
func EffectiveDisableRecordPadding(spec *v1alpha1.MeshProfileSpec) bool {
	if spec == nil {
		return false
	}
	return spec.DisableRecordPadding || (spec.Veil != nil && spec.Veil.DisableRecordPadding)
}

func validateHeader(apiVersion, kind, expectedKind string) error {
	if apiVersion != v1alpha1.APIVersion {
		return fmt.Errorf("config: unsupported apiVersion %q (expected %q)", apiVersion, v1alpha1.APIVersion)
	}
	if kind != expectedKind {
		return fmt.Errorf("config: unexpected kind %q (expected %q)", kind, expectedKind)
	}
	return nil
}

// ApplyNodeConfigDefaults populates omitted NodeConfig defaults.
func ApplyNodeConfigDefaults(cfg *v1alpha1.NodeConfig) {
	if cfg == nil {
		return
	}
	if cfg.Spec == nil {
		cfg.Spec = &v1alpha1.NodeConfigSpec{}
	}
	spec := cfg.Spec
	if spec.LinuxRoutingTable == 0 {
		spec.LinuxRoutingTable = v1alpha1.DefaultLinuxRoutingTable
	}
	if spec.LinuxFwmark == 0 {
		spec.LinuxFwmark = v1alpha1.DefaultLinuxFWMark
	}
	if spec.KeystoreKekProvider == "" {
		spec.KeystoreKekProvider = "file"
	}
	for _, m := range spec.Meshes {
		if m != nil && m.InlineProfile != nil {
			ApplyMeshProfileSpecDefaults(m.InlineProfile)
		}
	}
}

// ValidateNodeConfig validates a v1alpha1 NodeConfig resource.
func ValidateNodeConfig(cfg *v1alpha1.NodeConfig) error {
	if cfg == nil {
		return fmt.Errorf("config: NodeConfig is nil")
	}
	if err := validateHeader(cfg.ApiVersion, cfg.Kind, v1alpha1.KindNodeConfig); err != nil {
		return err
	}
	if cfg.Spec == nil {
		return fmt.Errorf("config: NodeConfig spec is required")
	}
	spec := cfg.Spec
	switch spec.KeystoreKekProvider {
	case "", "file", "tpm2", "keychain", "dpapi":
	default:
		return fmt.Errorf("config: unsupported keystoreKekProvider %q", spec.KeystoreKekProvider)
	}
	if strings.TrimSpace(spec.MetricsListenAddr) != "" {
		if err := validateLoopbackListenAddr(spec.MetricsListenAddr); err != nil {
			return fmt.Errorf("config: metricsListenAddr %q must be loopback-only: %w", spec.MetricsListenAddr, err)
		}
	}

	seenMeshes, err := validateNodeMeshes(spec.Meshes)
	if err != nil {
		return err
	}
	return validateNodeInteropBridges(spec.InteropBridges, seenMeshes)
}

func validateNodeMeshes(meshes []*v1alpha1.MeshMount) (map[string]struct{}, error) {
	seenMeshes := make(map[string]struct{}, len(meshes))
	seenTuns := make(map[string]struct{}, len(meshes))
	exitNodeCount := 0
	for i, m := range meshes {
		if err := validateNodeMeshMount(i, m, seenMeshes, seenTuns, &exitNodeCount); err != nil {
			return nil, err
		}
	}
	return seenMeshes, nil
}

func validateNodeMeshMount(i int, m *v1alpha1.MeshMount, seenMeshes, seenTuns map[string]struct{}, exitNodeCount *int) error {
	if m == nil {
		return fmt.Errorf("config: meshes[%d] is nil", i)
	}
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("config: meshes[%d].name is required", i)
	}
	if _, dup := seenMeshes[m.Name]; dup {
		return fmt.Errorf("config: duplicate mesh mount name %q", m.Name)
	}
	seenMeshes[m.Name] = struct{}{}

	if m.ProfilePath == "" && m.InlineProfile == nil {
		return fmt.Errorf("config: mesh %q requires profilePath or inlineProfile", m.Name)
	}
	if m.InlineProfile != nil {
		if err := ValidateMeshProfileSpec(m.InlineProfile); err != nil {
			return fmt.Errorf("config: mesh %q inlineProfile: %w", m.Name, err)
		}
	}
	if m.TunName != "" {
		if _, dup := seenTuns[m.TunName]; dup {
			return fmt.Errorf("config: duplicate tunName %q", m.TunName)
		}
		seenTuns[m.TunName] = struct{}{}
	}
	if strings.TrimSpace(m.ExitNode) != "" {
		*exitNodeCount++
		if *exitNodeCount > 1 {
			return fmt.Errorf("config: at most one active exitNode is permitted across all mounted meshes")
		}
	}
	return validatePrefixList(fmt.Sprintf("mesh %q invalid advertiseRoute", m.Name), m.AdvertiseRoutes)
}

func validateNodeInteropBridges(bridges []*v1alpha1.InteropBridgeConfig, seenMeshes map[string]struct{}) error {
	for i, b := range bridges {
		if b == nil {
			return fmt.Errorf("config: interopBridges[%d] is nil", i)
		}
		switch b.Provider {
		case "tailscale", "netbird":
		default:
			return fmt.Errorf("config: interopBridges[%d] unsupported provider %q", i, b.Provider)
		}
		if strings.TrimSpace(b.ZoneName) == "" {
			return fmt.Errorf("config: interopBridges[%d].zoneName is required", i)
		}
		if len(seenMeshes) > 0 {
			if _, ok := seenMeshes[b.Mesh]; !ok {
				return fmt.Errorf("config: interopBridges[%d] references unmounted mesh %q", i, b.Mesh)
			}
		}
		if err := validatePrefixList(fmt.Sprintf("interopBridges[%d] invalid cidr", i), b.Cidrs); err != nil {
			return err
		}
	}
	return nil
}

func validatePrefixList(label string, cidrs []string) error {
	for _, cidr := range cidrs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("config: %s %q: %w", label, cidr, err)
		}
	}
	return nil
}

// ApplyMeshProfileDefaults populates omitted MeshProfile defaults.
func ApplyMeshProfileDefaults(profile *v1alpha1.MeshProfile) {
	if profile == nil {
		return
	}
	if profile.Spec == nil {
		profile.Spec = &v1alpha1.MeshProfileSpec{}
	}
	ApplyMeshProfileSpecDefaults(profile.Spec)
}

// ApplyMeshProfileSpecDefaults populates omitted MeshProfileSpec defaults.
func ApplyMeshProfileSpecDefaults(spec *v1alpha1.MeshProfileSpec) {
	if spec == nil {
		return
	}
	if spec.IvnpNetId == 0 {
		spec.IvnpNetId = v1alpha1.DefaultIVNPNetID
	}
	if spec.Ipv4Cidr == "" && !spec.Ipv6Enabled {
		spec.Ipv4Cidr = v1alpha1.DefaultIPv4CIDR
		if !spec.StrictCamouflage {
			spec.Ipv6Enabled = true
		}
	}
	if spec.TunMtu == 0 {
		if spec.StrictCamouflage {
			spec.TunMtu = v1alpha1.StrictCamouflageMTU
		} else if spec.MtuOverride != 0 {
			spec.TunMtu = spec.MtuOverride
		} else {
			spec.TunMtu = v1alpha1.DefaultTUNMTU
		}
	}
	if spec.KemSuiteId == 0 {
		spec.KemSuiteId = uint32(v1alpha1.KEMSuiteP521MLKEM1024)
	}
	if spec.SignSuiteId == 0 {
		spec.SignSuiteId = uint32(v1alpha1.SignSuiteMLDSA87Ed448)
	}
	if len(spec.PreferredAeads) == 0 {
		spec.PreferredAeads = []uint32{
			uint32(v1alpha1.AEADSuiteAES256GCM),
			uint32(v1alpha1.AEADSuiteXChaCha20Poly1305),
		}
	}
	if spec.NodeCertTtlSeconds == 0 {
		spec.NodeCertTtlSeconds = v1alpha1.DefaultNodeCertTTLSeconds
	}
	if spec.Dns == nil {
		spec.Dns = &v1alpha1.DnsConfig{DomainSuffix: v1alpha1.DefaultDomainSuffix}
	} else if spec.Dns.DomainSuffix == "" {
		spec.Dns.DomainSuffix = v1alpha1.DefaultDomainSuffix
	}
}

// ValidateMeshProfile validates a v1alpha1 MeshProfile resource.
func ValidateMeshProfile(profile *v1alpha1.MeshProfile) error {
	if profile == nil {
		return fmt.Errorf("config: MeshProfile is nil")
	}
	if err := validateHeader(profile.ApiVersion, profile.Kind, v1alpha1.KindMeshProfile); err != nil {
		return err
	}
	return ValidateMeshProfileSpec(profile.Spec)
}

// ValidateMeshProfileSpec validates a MeshProfileSpec against Cat-5 crypto, IVNP, and MTU rules.
func ValidateMeshProfileSpec(spec *v1alpha1.MeshProfileSpec) error {
	if spec == nil {
		return fmt.Errorf("config: MeshProfile spec is required")
	}
	if strings.TrimSpace(spec.MeshId) == "" {
		return fmt.Errorf("config: meshId is required")
	}
	if !v1alpha1.IsValidIVNPNetID(spec.IvnpNetId) {
		return fmt.Errorf("config: ivnpNetId %d must be in 1..255 excluding 2, 105, 106", spec.IvnpNetId)
	}
	if err := validateMeshProfileCIDRs(spec); err != nil {
		return err
	}
	effectiveDisableVQUIC := EffectiveDisableVQUIC(spec)
	if effectiveDisableVQUIC && spec.Veil != nil && spec.Veil.DisableVtls {
		return fmt.Errorf("config: cannot disable both VQUIC and VTLS transports")
	}
	if spec.Veil != nil {
		if err := validateVeilTransportSpec("veil", spec.Veil, true); err != nil {
			return err
		}
	}
	if err := validateMeshProfileMTU(spec, effectiveDisableVQUIC); err != nil {
		return err
	}
	return validateMeshProfileCrypto(spec)
}

func validateMeshProfileCIDRs(spec *v1alpha1.MeshProfileSpec) error {
	if spec.Ipv4Cidr == "" && !spec.Ipv6Enabled {
		return fmt.Errorf("config: at least one of ipv4Cidr or ipv6Enabled must be configured")
	}
	if spec.Ipv4Cidr != "" {
		pfx, err := netip.ParsePrefix(spec.Ipv4Cidr)
		if err != nil || !pfx.Addr().Is4() {
			return fmt.Errorf("config: invalid ipv4Cidr %q", spec.Ipv4Cidr)
		}
		if pfx.Bits() < 14 || pfx.Bits() > 30 {
			return fmt.Errorf("config: ipv4Cidr %q prefix length must be between /14 and /30", spec.Ipv4Cidr)
		}
	}
	if spec.Ipv6UlaPrefix != "" {
		pfx, err := netip.ParsePrefix(spec.Ipv6UlaPrefix)
		if err != nil || !pfx.Addr().Is6() || pfx.Bits() != 48 {
			return fmt.Errorf("config: invalid ipv6UlaPrefix %q (must be RFC 4193 /48)", spec.Ipv6UlaPrefix)
		}
		raw := pfx.Addr().As16()
		if raw[0] != 0xfd {
			return fmt.Errorf("config: ipv6UlaPrefix %q must start with fd00::/8", spec.Ipv6UlaPrefix)
		}
	}
	return nil
}

func validateMeshProfileMTU(spec *v1alpha1.MeshProfileSpec, effectiveDisableVQUIC bool) error {
	if spec.StrictCamouflage {
		if spec.Ipv6Enabled {
			return fmt.Errorf("config: strictCamouflage requires ipv6Enabled=false (IPv4-only)")
		}
		if spec.MtuOverride != 0 {
			return fmt.Errorf("config: strictCamouflage cannot be combined with mtuOverride")
		}
		if spec.TunMtu != 0 && spec.TunMtu != v1alpha1.StrictCamouflageMTU {
			return fmt.Errorf("config: strictCamouflage requires tunMtu=%d, got %d", v1alpha1.StrictCamouflageMTU, spec.TunMtu)
		}
		return validateStrictCamouflageSpec(spec)
	}
	if spec.MtuOverride != 0 {
		if !effectiveDisableVQUIC {
			return fmt.Errorf("config: mtuOverride requires disableVquic=true (VTLS-only private mesh)")
		}
		if spec.MtuOverride < v1alpha1.DefaultTUNMTU || spec.MtuOverride > v1alpha1.MaxMTUOverride {
			return fmt.Errorf("config: mtuOverride %d must be in [%d, %d]", spec.MtuOverride, v1alpha1.DefaultTUNMTU, v1alpha1.MaxMTUOverride)
		}
	}
	if spec.TunMtu != 0 {
		maxMTU := v1alpha1.DefaultTUNMTU
		if effectiveDisableVQUIC {
			maxMTU = v1alpha1.MaxMTUOverride
		}
		if spec.TunMtu < v1alpha1.DefaultTUNMTU || spec.TunMtu > maxMTU {
			return fmt.Errorf("config: tunMtu %d out of range [%d, %d]", spec.TunMtu, v1alpha1.DefaultTUNMTU, maxMTU)
		}
	}
	return nil
}

func validateMeshProfileCrypto(spec *v1alpha1.MeshProfileSpec) error {
	kemID := uint16(spec.KemSuiteId)
	if spec.KemSuiteId > 0xffff || !v1alpha1.IsValidKEMSuite(kemID) {
		return fmt.Errorf("config: unsupported kemSuiteId 0x%04x", spec.KemSuiteId)
	}
	if kemID == v1alpha1.KEMSuiteP521Classical && !spec.AllowClassicalDowngrade {
		return fmt.Errorf("config: classical P-521 KEM (0x0003) requires allowClassicalDowngrade=true")
	}

	signID := uint16(spec.SignSuiteId)
	if spec.SignSuiteId > 0xffff || !v1alpha1.IsValidSignSuite(signID) {
		return fmt.Errorf("config: unsupported signSuiteId 0x%04x", spec.SignSuiteId)
	}

	if len(spec.PreferredAeads) == 0 {
		return fmt.Errorf("config: preferredAeads must contain at least one Cat-5 AEAD suite")
	}
	seenAEAD := make(map[uint16]struct{}, len(spec.PreferredAeads))
	for _, a := range spec.PreferredAeads {
		id := uint16(a)
		if a > 0xffff || !v1alpha1.IsValidAEADSuite(id) {
			return fmt.Errorf("config: unsupported AEAD suite 0x%04x", a)
		}
		if _, dup := seenAEAD[id]; dup {
			return fmt.Errorf("config: duplicate AEAD suite 0x%04x", id)
		}
		seenAEAD[id] = struct{}{}
	}

	if spec.NodeCertTtlSeconds < v1alpha1.MinNodeCertTTLSeconds || spec.NodeCertTtlSeconds > v1alpha1.MaxNodeCertTTLSeconds {
		return fmt.Errorf("config: nodeCertTtlSeconds %d must be between %d and %d",
			spec.NodeCertTtlSeconds, v1alpha1.MinNodeCertTTLSeconds, v1alpha1.MaxNodeCertTTLSeconds)
	}
	return nil
}

// ApplyMeshPolicyDefaults populates omitted MeshPolicy defaults.
func ApplyMeshPolicyDefaults(policy *v1alpha1.MeshPolicy) {
	if policy == nil {
		return
	}
	if policy.Spec == nil {
		policy.Spec = &v1alpha1.MeshPolicySpec{}
	}
	if policy.Spec.DefaultAction == "" {
		policy.Spec.DefaultAction = "deny"
	}
}

// ValidateMeshPolicy validates a v1alpha1 MeshPolicy resource.
func ValidateMeshPolicy(policy *v1alpha1.MeshPolicy) error {
	if policy == nil {
		return fmt.Errorf("config: MeshPolicy is nil")
	}
	if err := validateHeader(policy.ApiVersion, policy.Kind, v1alpha1.KindMeshPolicy); err != nil {
		return err
	}
	return ValidateMeshPolicySpec(policy.Spec)
}

// ValidateMeshPolicySpec validates ACL rules, grants, groups, tag owners, and assertions.
func ValidateMeshPolicySpec(spec *v1alpha1.MeshPolicySpec) error {
	if spec == nil {
		return fmt.Errorf("config: MeshPolicy spec is required")
	}
	if spec.DefaultAction != "deny" && spec.DefaultAction != "allow" {
		return fmt.Errorf("config: invalid defaultAction %q (must be \"deny\" or \"allow\")", spec.DefaultAction)
	}
	if err := validatePolicyRules(spec.Rules); err != nil {
		return err
	}
	if err := validatePolicyGrants(spec.Grants); err != nil {
		return err
	}
	return validatePolicyAssertions(spec.Assertions)
}

func validatePolicyRules(rules []*v1alpha1.PolicyRule) error {
	seenRuleIDs := make(map[string]struct{}, len(rules))
	for i, r := range rules {
		if err := validatePolicyRule(i, r, seenRuleIDs); err != nil {
			return err
		}
	}
	return nil
}

func validatePolicyRule(i int, r *v1alpha1.PolicyRule, seenRuleIDs map[string]struct{}) error {
	if r == nil {
		return fmt.Errorf("config: rules[%d] is nil", i)
	}
	if strings.TrimSpace(r.Id) == "" {
		return fmt.Errorf("config: rules[%d].id is required", i)
	}
	if _, dup := seenRuleIDs[r.Id]; dup {
		return fmt.Errorf("config: duplicate rule id %q", r.Id)
	}
	seenRuleIDs[r.Id] = struct{}{}
	if len(r.Src) == 0 {
		return fmt.Errorf("config: rule %q requires at least one src selector", r.Id)
	}
	if len(r.Dst) == 0 {
		return fmt.Errorf("config: rule %q requires at least one dst selector", r.Id)
	}
	if !isValidProto(r.Proto) {
		return fmt.Errorf("config: rule %q invalid proto %q", r.Id, r.Proto)
	}
	if r.Action != "allow" && r.Action != "deny" {
		return fmt.Errorf("config: rule %q invalid action %q", r.Id, r.Action)
	}
	for _, p := range r.Ports {
		if err := validatePortSpec(p); err != nil {
			return fmt.Errorf("config: rule %q port %q: %w", r.Id, p, err)
		}
	}
	return nil
}

func validatePolicyGrants(grants []*v1alpha1.RouteGrant) error {
	for i, g := range grants {
		if g == nil {
			return fmt.Errorf("config: grants[%d] is nil", i)
		}
		if len(g.Subjects) == 0 {
			return fmt.Errorf("config: grants[%d].subjects must not be empty", i)
		}
		if err := validatePrefixList(fmt.Sprintf("grants[%d] invalid advertiseRoute", i), g.AdvertiseRoutes); err != nil {
			return err
		}
		if err := validateGrantInteropZones(i, g.InteropZones); err != nil {
			return err
		}
	}
	return nil
}

func validateGrantInteropZones(grantIdx int, zones []*v1alpha1.InteropZoneGrant) error {
	for j, z := range zones {
		if z == nil || strings.TrimSpace(z.ZoneName) == "" {
			return fmt.Errorf("config: grants[%d].interopZones[%d] requires zoneName", grantIdx, j)
		}
		if err := validatePrefixList(fmt.Sprintf("grants[%d].interopZones[%d] invalid cidr", grantIdx, j), z.Cidrs); err != nil {
			return err
		}
	}
	return nil
}

func validatePolicyAssertions(assertions []*v1alpha1.PolicyAssertion) error {
	for i, a := range assertions {
		if a == nil {
			return fmt.Errorf("config: assertions[%d] is nil", i)
		}
		if strings.TrimSpace(a.Src) == "" || strings.TrimSpace(a.Dst) == "" {
			return fmt.Errorf("config: assertions[%d] requires src and dst", i)
		}
		if !isValidProto(a.Proto) {
			return fmt.Errorf("config: assertions[%d] invalid proto %q", i, a.Proto)
		}
		if a.Expect != "allow" && a.Expect != "deny" {
			return fmt.Errorf("config: assertions[%d] invalid expect %q", i, a.Expect)
		}
	}
	return nil
}

func isValidProto(p string) bool {
	switch strings.ToLower(p) {
	case "", "any", "*", "tcp", "udp", "icmp", "icmpv6":
		return true
	default:
		return false
	}
}

func validatePortSpec(s string) error {
	if s == "*" {
		return nil
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return fmt.Errorf("invalid port range")
		}
		lo, err1 := strconv.Atoi(parts[0])
		hi, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
			return fmt.Errorf("port range out of bounds 1..65535")
		}
		return nil
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("port out of bounds 1..65535")
	}
	return nil
}

// ApplyControlServerConfigDefaults populates omitted ControlServerConfig defaults.
func ApplyControlServerConfigDefaults(cfg *v1alpha1.ControlServerConfig) {
	if cfg == nil {
		return
	}
	if cfg.Spec == nil {
		cfg.Spec = &v1alpha1.ControlServerSpec{}
	}
	spec := cfg.Spec
	if spec.IvnpNetId == 0 {
		spec.IvnpNetId = v1alpha1.DefaultIVNPNetID
	}
	if spec.KemSuiteId == 0 {
		spec.KemSuiteId = uint32(v1alpha1.KEMSuiteP521MLKEM1024)
	}
	if spec.SignSuiteId == 0 {
		spec.SignSuiteId = uint32(v1alpha1.SignSuiteMLDSA87Ed448)
	}
	if len(spec.PreferredAeads) == 0 {
		spec.PreferredAeads = []uint32{
			uint32(v1alpha1.AEADSuiteAES256GCM),
			uint32(v1alpha1.AEADSuiteXChaCha20Poly1305),
		}
	}
	if spec.Vsr == nil {
		spec.Vsr = &v1alpha1.VsrTuningConfig{}
	}
	if spec.Vsr.ActiveCount == 0 && len(spec.Replicas) > 0 {
		var active, standby uint32
		for _, r := range spec.Replicas {
			if r != nil && r.IsStandby {
				standby++
			} else {
				active++
			}
		}
		if active > 0 {
			spec.Vsr.ActiveCount = active
			if spec.Vsr.StandbyCount == 0 {
				spec.Vsr.StandbyCount = standby
			}
		}
	}
	applyVSRTuningDefaults(spec.Vsr)
	applyAuditSinkDefaults(spec)
}

func defaultUint32(dst *uint32, val uint32) {
	if *dst == 0 {
		*dst = val
	}
}

func applyVSRTuningDefaults(vsr *v1alpha1.VsrTuningConfig) {
	defaultUint32(&vsr.ActiveCount, 3)
	defaultUint32(&vsr.ReplicationQuorumMax, min(3, vsr.ActiveCount))
	defaultUint32(&vsr.PipelineMax, 8)
	defaultUint32(&vsr.ClientsMax, 128)
	defaultUint32(&vsr.JournalSlots, 1024)
	defaultUint32(&vsr.CompactionOps, 32)
	defaultUint32(&vsr.MessageSizeMax, 1<<20)
	defaultUint32(&vsr.BlockSize, 512<<10)
	defaultUint32(&vsr.CheckpointMax, 4096)
	defaultUint32(&vsr.PrimaryRequestQueueMax, 64)
	defaultUint32(&vsr.RepairRequestsMax, 64)
	defaultUint32(&vsr.ScrubReadConcurrency, 1)
}

func applyAuditSinkDefaults(spec *v1alpha1.ControlServerSpec) {
	if spec.Audit == nil {
		spec.Audit = &v1alpha1.AuditSinkConfig{Mode: "jsonl", BufferSize: 4096}
		return
	}
	if spec.Audit.Mode == "" {
		spec.Audit.Mode = "jsonl"
	}
	if spec.Audit.BufferSize == 0 {
		spec.Audit.BufferSize = 4096
	}
}

// ValidateControlServerConfig validates a v1alpha1 ControlServerConfig resource.
func ValidateControlServerConfig(cfg *v1alpha1.ControlServerConfig) error {
	if cfg == nil {
		return fmt.Errorf("config: ControlServerConfig is nil")
	}
	if err := validateHeader(cfg.ApiVersion, cfg.Kind, v1alpha1.KindControlServerConfig); err != nil {
		return err
	}
	if cfg.Spec == nil {
		return fmt.Errorf("config: ControlServerConfig spec is required")
	}
	spec := cfg.Spec
	if spec.ClusterId == 0 {
		return fmt.Errorf("config: clusterId must be non-zero")
	}
	if !v1alpha1.IsValidIVNPNetID(spec.IvnpNetId) {
		return fmt.Errorf("config: ivnpNetId %d must be in 1..255 excluding 2, 105, 106", spec.IvnpNetId)
	}
	if err := validateControlCrypto(spec); err != nil {
		return err
	}
	if err := validateVSRTuning(spec.Vsr); err != nil {
		return err
	}
	if len(spec.Replicas) > 0 && len(spec.Replicas) != int(spec.Vsr.ActiveCount+spec.Vsr.StandbyCount) {
		return fmt.Errorf("config: replicas count %d must equal vsr.activeCount+vsr.standbyCount (%d)",
			len(spec.Replicas), spec.Vsr.ActiveCount+spec.Vsr.StandbyCount)
	}
	return validateControlAuditAndVeil(spec)
}

func validateControlCrypto(spec *v1alpha1.ControlServerSpec) error {
	kemID := uint16(spec.KemSuiteId)
	if spec.KemSuiteId > 0xffff || !v1alpha1.IsPostQuantumKEMSuite(kemID) {
		return fmt.Errorf("config: control server requires post-quantum Cat-5 KEM suite (got 0x%04x)", spec.KemSuiteId)
	}
	signID := uint16(spec.SignSuiteId)
	if spec.SignSuiteId > 0xffff || !v1alpha1.IsValidSignSuite(signID) {
		return fmt.Errorf("config: unsupported signSuiteId 0x%04x", spec.SignSuiteId)
	}
	if len(spec.PreferredAeads) == 0 {
		return fmt.Errorf("config: preferredAeads must not be empty")
	}
	for _, a := range spec.PreferredAeads {
		if a > 0xffff || !v1alpha1.IsValidAEADSuite(uint16(a)) {
			return fmt.Errorf("config: unsupported AEAD suite 0x%04x", a)
		}
	}
	return nil
}

func validateVSRTuning(vsr *v1alpha1.VsrTuningConfig) error {
	if vsr == nil {
		return fmt.Errorf("config: vsr tuning section is required")
	}
	if err := validateVSRMembership(vsr); err != nil {
		return err
	}
	return validateVSRStorageAndQueues(vsr)
}

func validateVSRMembership(vsr *v1alpha1.VsrTuningConfig) error {
	if vsr.ActiveCount < 1 || vsr.ActiveCount > 5 || vsr.ActiveCount%2 == 0 {
		return fmt.Errorf("config: vsr.activeCount %d must be an odd quorum count in {1, 3, 5}", vsr.ActiveCount)
	}
	if vsr.StandbyCount > 6 {
		return fmt.Errorf("config: vsr.standbyCount %d must be in 0..6", vsr.StandbyCount)
	}
	if vsr.ActiveCount+vsr.StandbyCount > 12 {
		return fmt.Errorf("config: total VSR members %d exceeds supervsr MembersMax (12)", vsr.ActiveCount+vsr.StandbyCount)
	}
	minQuorum := (vsr.ActiveCount / 2) + 1
	if vsr.ReplicationQuorumMax < minQuorum || vsr.ReplicationQuorumMax > vsr.ActiveCount {
		return fmt.Errorf("config: vsr.replicationQuorumMax %d must be in [%d, %d]", vsr.ReplicationQuorumMax, minQuorum, vsr.ActiveCount)
	}
	if vsr.PipelineMax < 1 || vsr.PipelineMax > 15 {
		return fmt.Errorf("config: vsr.pipelineMax %d must be in 1..15", vsr.PipelineMax)
	}
	return nil
}

func validateVSRStorageAndQueues(vsr *v1alpha1.VsrTuningConfig) error {
	if !isPowerOfTwo(vsr.CompactionOps) {
		return fmt.Errorf("config: vsr.compactionOps %d must be a power of two", vsr.CompactionOps)
	}
	rounded := ((2*vsr.PipelineMax + vsr.CompactionOps - 1) / vsr.CompactionOps) * vsr.CompactionOps
	if !isPowerOfTwo(vsr.JournalSlots) || vsr.JournalSlots <= vsr.CompactionOps+rounded {
		return fmt.Errorf("config: vsr.journalSlots %d must be a power of two > compactionOps+roundUp(2*pipelineMax, compactionOps) (%d)",
			vsr.JournalSlots, vsr.CompactionOps+rounded)
	}
	if vsr.CheckpointMax == 0 || vsr.PrimaryRequestQueueMax == 0 || vsr.RepairRequestsMax == 0 {
		return fmt.Errorf("config: vsr checkpointMax, primaryRequestQueueMax, and repairRequestsMax must be > 0")
	}
	if vsr.BlockSize < 16384 || !isPowerOfTwo(vsr.BlockSize) {
		return fmt.Errorf("config: vsr.blockSize %d must be a power of two >= 16384", vsr.BlockSize)
	}
	if vsr.StorageSizeLimit != 0 && vsr.StorageSizeLimit%uint64(vsr.BlockSize) != 0 {
		return fmt.Errorf("config: vsr.storageSizeLimit %d must be aligned to blockSize %d", vsr.StorageSizeLimit, vsr.BlockSize)
	}
	if vsr.MessageSizeMax < 4096 {
		return fmt.Errorf("config: vsr.messageSizeMax %d must be >= 4096", vsr.MessageSizeMax)
	}
	if vsr.ClientsMax < vsr.ActiveCount {
		return fmt.Errorf("config: vsr.clientsMax %d must be >= activeCount (%d)", vsr.ClientsMax, vsr.ActiveCount)
	}
	if uint64(vsr.ClientsMax)*264 > uint64(vsr.BlockSize)-256 {
		return fmt.Errorf("config: vsr.clientsMax (%d) exceeds single-block session trailer capacity for blockSize %d", vsr.ClientsMax, vsr.BlockSize)
	}
	return nil
}

func validateControlAuditAndVeil(spec *v1alpha1.ControlServerSpec) error {
	if spec.Audit != nil {
		switch spec.Audit.Mode {
		case "sqlite", "jsonl", "noop":
		default:
			return fmt.Errorf("config: unsupported audit.mode %q", spec.Audit.Mode)
		}
	}
	if spec.EnableIvnpListener && len(spec.IvnpPartitionSecret) == 0 {
		return fmt.Errorf("config: ivnpPartitionSecret must be non-empty when enableIvnpListener is true")
	}
	if spec.Veil != nil {
		if err := validateVeilTransportSpec("veil", spec.Veil, false); err != nil {
			return err
		}
		if spec.Veil.DisableVquic && spec.Veil.DisableVtls {
			return fmt.Errorf("config: veil cannot disable both VQUIC and VTLS transports")
		}
	}
	return nil
}

func validateVeilTransportSpec(fieldPrefix string, v *v1alpha1.VeilTransportSpec, enforcePublicFallback bool) error {
	if v == nil {
		return nil
	}
	if err := validateVeilEndpointPair(fieldPrefix+".vtlsBindAddr", v.VtlsBindAddr, fieldPrefix+".vtlsAdvertisedAddr", v.VtlsAdvertisedAddr); err != nil {
		return err
	}
	if err := validateVeilEndpointPair(fieldPrefix+".vquicBindAddr", v.VquicBindAddr, fieldPrefix+".vquicAdvertisedAddr", v.VquicAdvertisedAddr); err != nil {
		return err
	}
	if err := validateVeilSNIs(fieldPrefix+".vtlsSnis", v.VtlsSnis); err != nil {
		return err
	}
	if err := validateVeilSNIs(fieldPrefix+".vquicSnis", v.VquicSnis); err != nil {
		return err
	}
	if err := validateVeilShortID(fieldPrefix+".shortId", v.ShortId); err != nil {
		return err
	}
	if err := validateVeilSNIClasses(fieldPrefix+".sniClasses", v.SniClasses); err != nil {
		return err
	}
	if err := validateVeilDeniedProviders(fieldPrefix+".deniedProviders", v.DeniedProviders); err != nil {
		return err
	}
	if err := validateVeilFallbackAddr(fieldPrefix+".vtlsFallbackAddr", v.VtlsFallbackAddr, enforcePublicFallback); err != nil {
		return err
	}
	if err := validateVeilFallbackAddr(fieldPrefix+".vquicFallbackAddr", v.VquicFallbackAddr, enforcePublicFallback); err != nil {
		return err
	}
	return nil
}

func validateVeilEndpointPair(bindField, bindRaw, advField, advRaw string) error {
	bindAP, hasBind, err := parseVeilAddrPort(bindField, bindRaw)
	if err != nil {
		return err
	}
	advAP, hasAdv, err := parseVeilAddrPort(advField, advRaw)
	if err != nil {
		return err
	}
	if !hasAdv {
		return nil
	}
	advAddr := advAP.Addr()
	if !advAddr.IsGlobalUnicast() && !advAddr.IsLoopback() {
		return fmt.Errorf("config: %s %q must be a global unicast or loopback address", advField, advRaw)
	}
	if hasBind {
		if advAP.Port() == 0 && bindAP.Port() != 0 {
			return fmt.Errorf("config: %s %q must specify a non-zero port when %s %q has a fixed port", advField, advRaw, bindField, bindRaw)
		}
		if advAddr.Is4() != bindAP.Addr().Is4() {
			return fmt.Errorf("config: %s %q IP family must match %s %q", advField, advRaw, bindField, bindRaw)
		}
	}
	return nil
}

func parseVeilAddrPort(field, raw string) (netip.AddrPort, bool, error) {
	if raw == "" {
		return netip.AddrPort{}, false, nil
	}
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.AddrPort{}, false, fmt.Errorf("config: %s %q must be a valid IP:port: %w", field, raw, err)
	}
	addr := ap.Addr()
	if addr.Zone() != "" || addr.Is4In6() || addr.IsMulticast() {
		return netip.AddrPort{}, false, fmt.Errorf("config: %s %q has unsupported IP form", field, raw)
	}
	return ap, true, nil
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateVeilSNIs(field string, snis []string) error {
	if len(snis) > 32 {
		return fmt.Errorf("config: %s has %d entries (max 32)", field, len(snis))
	}
	for i, sni := range snis {
		if sni == "" || len(sni) > 253 || strings.ContainsAny(sni, " /:@\r\n\t") || hasASCIIControl(sni) {
			return fmt.Errorf("config: %s[%d] invalid SNI %q", field, i, sni)
		}
	}
	return nil
}

func validateVeilShortID(field, raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) < 2 || len(raw) > 16 || len(raw)%2 != 0 {
		return fmt.Errorf("config: %s %q must be 2..16 even hex characters (1..8 bytes)", field, raw)
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) < 1 || len(decoded) > 8 {
		return fmt.Errorf("config: %s %q must be valid hex (1..8 bytes)", field, raw)
	}
	return nil
}

func validateVeilSNIClasses(field string, classes []string) error {
	for i, raw := range classes {
		if strings.TrimSpace(raw) == "" {
			return fmt.Errorf("config: %s[%d] must not be empty", field, i)
		}
		mask, err := veil.ParseSNIClassNames(raw)
		if err != nil || mask == 0 {
			return fmt.Errorf("config: %s[%d] invalid SNI class %q", field, i, raw)
		}
	}
	return nil
}

func validateVeilDeniedProviders(field string, providers []string) error {
	for i, raw := range providers {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return fmt.Errorf("config: %s[%d] must not be empty", field, i)
		}
		if _, ok := validVeilDeniedProviders[strings.ToLower(trimmed)]; !ok {
			return fmt.Errorf("config: %s[%d] unsupported provider %q", field, i, raw)
		}
	}
	return nil
}

func validateVeilFallbackAddr(field, raw string, enforcePublic bool) error {
	if raw == "" {
		return nil
	}
	if strings.TrimSpace(raw) != raw || hasASCIIControl(raw) {
		return fmt.Errorf("config: %s %q contains invalid whitespace or control characters", field, raw)
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || host == "" {
		return fmt.Errorf("config: %s %q must be host:port", field, raw)
	}
	if strings.ContainsAny(host, " /@\r\n\t") || hasASCIIControl(host) {
		return fmt.Errorf("config: %s %q has invalid host", field, raw)
	}
	portNum, portErr := strconv.ParseUint(portStr, 10, 16)
	if portErr != nil || portNum == 0 {
		return fmt.Errorf("config: %s %q port must be in 1..65535", field, raw)
	}
	if !enforcePublic {
		return nil
	}
	return validatePublicFallbackHost(field, raw, host)
}

func validatePublicFallbackHost(field, raw, host string) error {
	if strings.Contains(host, "%") {
		return fmt.Errorf("config: %s %q must not contain an IPv6 zone identifier", field, raw)
	}
	lowerHost := strings.TrimRight(strings.ToLower(host), ".")
	if lowerHost == "" || lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		return fmt.Errorf("config: %s %q must not target localhost", field, raw)
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if ip.Zone() != "" {
			return fmt.Errorf("config: %s %q must not contain an IPv6 zone identifier", field, raw)
		}
		if isRestrictedFallbackIP(ip.Unmap()) {
			return fmt.Errorf("config: %s %q must target a public address", field, raw)
		}
	}
	return nil
}

func isRestrictedFallbackIP(ip netip.Addr) bool {
	return !ip.IsGlobalUnicast() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsPrivate() ||
		ip.IsUnspecified() ||
		ip.IsMulticast() ||
		cgnatPrefix.Contains(ip) ||
		thisNetworkPrefix.Contains(ip)
}
