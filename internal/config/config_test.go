package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
)

const sampleMeshPolicyYAML = `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshPolicy
metadata:
  name: prod-access
  mesh: ops
spec:
  defaultAction: deny
  rules:
    - id: db-read
      src: ["tag:api"]
      dst: ["tag:pg"]
      proto: tcp
      ports: ["5432"]
      action: allow
    - id: corp-bridge
      src: ["tag:ops-admin"]
      dst: ["zone:interop-ts"]
      proto: tcp
      ports: ["22", "443"]
      action: allow
      allowInteropDowngrade: true
  grants:
    - subjects: ["tag:gw"]
      advertiseRoutes: ["10.42.0.0/16"]
      autoApproveRoutes: true
  assertions:
    - src: "tag:api"
      dst: "tag:pg:5432"
      proto: tcp
      expect: allow
    - src: "tag:api"
      dst: "zone:interop-ts:22"
      proto: tcp
      expect: deny
`

func TestLoadMeshPolicyAndStripAssertions(t *testing.T) {
	t.Parallel()

	apiVer, kind, err := config.DetectResourceHeader([]byte(sampleMeshPolicyYAML))
	if err != nil {
		t.Fatalf("DetectResourceHeader: %v", err)
	}
	if apiVer != v1alpha1.APIVersion || kind != v1alpha1.KindMeshPolicy {
		t.Fatalf("header=(%q, %q), want (%q, %q)", apiVer, kind, v1alpha1.APIVersion, v1alpha1.KindMeshPolicy)
	}

	policy, err := config.LoadMeshPolicy([]byte(sampleMeshPolicyYAML))
	if err != nil {
		t.Fatalf("LoadMeshPolicy: %v", err)
	}
	if policy.Metadata.GetName() != "prod-access" || policy.Metadata.GetMesh() != "ops" {
		t.Fatalf("unexpected metadata: %+v", policy.Metadata)
	}
	if len(policy.Spec.Rules) != 2 {
		t.Fatalf("len(rules)=%d, want 2", len(policy.Spec.Rules))
	}
	if !policy.Spec.Rules[1].AllowInteropDowngrade {
		t.Fatalf("expected allowInteropDowngrade=true on corp-bridge rule")
	}
	if len(policy.Spec.Assertions) != 2 {
		t.Fatalf("len(assertions)=%d, want 2", len(policy.Spec.Assertions))
	}

	stripped := config.StripPolicyAssertions(policy)
	if len(stripped.Spec.Assertions) != 0 {
		t.Fatalf("expected stripped policy assertions to be empty, got %d", len(stripped.Spec.Assertions))
	}
	// Original policy must retain assertions for `ivmesh policy test`.
	if len(policy.Spec.Assertions) != 2 {
		t.Fatalf("original policy assertions were mutated")
	}

	specOnly := config.StripPolicySpecAssertions(policy.Spec)
	if len(specOnly.Assertions) != 0 {
		t.Fatalf("expected stripped spec assertions to be empty")
	}

	// MarshalYAML round-trip of stripped policy.
	outYAML, err := config.MarshalYAML(stripped)
	if err != nil {
		t.Fatalf("MarshalYAML: %v", err)
	}
	reloaded, err := config.LoadMeshPolicy(outYAML)
	if err != nil {
		t.Fatalf("reload MarshalYAML: %v", err)
	}
	if !proto.Equal(stripped, reloaded) {
		t.Fatalf("YAML round-trip mismatch:\ngot:  %v\nwant: %v", reloaded, stripped)
	}
}

func TestStrictDiscardUnknownFalse(t *testing.T) {
	t.Parallel()

	badYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshPolicy
metadata:
  name: bad
spec:
  defaultAction: deny
  unknownFutureField: true
`
	_, err := config.LoadMeshPolicy([]byte(badYAML))
	if err == nil {
		t.Fatal("expected error for unknown YAML field with DiscardUnknown:false")
	}
	if !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("expected unknown-field error, got: %v", err)
	}
}

func TestRejectWrongAPIVersionAndKind(t *testing.T) {
	t.Parallel()

	wrongVer := `
apiVersion: ivmesh.gosuda.org/v999
kind: MeshPolicy
spec:
  defaultAction: deny
`
	if _, err := config.LoadMeshPolicy([]byte(wrongVer)); err == nil {
		t.Fatal("expected error for unsupported apiVersion")
	}

	wrongKind := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: NodeConfig
spec:
  defaultAction: deny
`
	if _, err := config.LoadMeshPolicy([]byte(wrongKind)); err == nil {
		t.Fatal("expected error for mismatched kind")
	}
}

func TestMeshProfileValidationAndClassicalGate(t *testing.T) {
	t.Parallel()

	validYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshProfile
metadata:
  name: ops
spec:
  meshId: ops
  controlEndpoints:
    - https://ctrl-1.example.net
`
	prof, err := config.LoadMeshProfile([]byte(validYAML))
	if err != nil {
		t.Fatalf("LoadMeshProfile(valid): %v", err)
	}
	if prof.Spec.IvnpNetId != v1alpha1.DefaultIVNPNetID {
		t.Fatalf("default ivnpNetId=%d, want %d", prof.Spec.IvnpNetId, v1alpha1.DefaultIVNPNetID)
	}
	if prof.Spec.KemSuiteId != uint32(v1alpha1.KEMSuiteP521MLKEM1024) {
		t.Fatalf("default kemSuiteId=0x%04x, want 0x0001", prof.Spec.KemSuiteId)
	}
	if prof.Spec.TunMtu != 1280 {
		t.Fatalf("default tunMtu=%d, want 1280", prof.Spec.TunMtu)
	}

	// Classical P-521 KEM must be rejected unless allowClassicalDowngrade=true.
	classicalRejected := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshProfile
spec:
  meshId: ops
  kemSuiteId: 3
`
	if _, err := config.LoadMeshProfile([]byte(classicalRejected)); err == nil {
		t.Fatal("expected classical P-521 KEM to be rejected without allowClassicalDowngrade=true")
	}

	classicalAllowed := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshProfile
spec:
  meshId: ops
  kemSuiteId: 3
  allowClassicalDowngrade: true
`
	if _, err := config.LoadMeshProfile([]byte(classicalAllowed)); err != nil {
		t.Fatalf("expected classical P-521 KEM with allowClassicalDowngrade=true to pass, got: %v", err)
	}

	// Reserved IVNP net IDs (2, 105, 106) must be rejected.
	for _, reserved := range []string{"2", "105", "106"} {
		badNet := "apiVersion: ivmesh.gosuda.org/v1alpha1\nkind: MeshProfile\nspec:\n  meshId: ops\n  ivnpNetId: " + reserved + "\n"
		if _, err := config.LoadMeshProfile([]byte(badNet)); err == nil {
			t.Fatalf("expected reserved ivnpNetId=%s to be rejected", reserved)
		}
	}

	// strictCamouflage must enforce IPv4-only and MTU 1046.
	strictOK := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshProfile
spec:
  meshId: stealth
  ipv4Cidr: 10.241.0.0/16
  strictCamouflage: true
`
	sp, err := config.LoadMeshProfile([]byte(strictOK))
	if err != nil {
		t.Fatalf("strictCamouflage valid: %v", err)
	}
	if sp.Spec.TunMtu != 1046 || sp.Spec.Ipv6Enabled {
		t.Fatalf("strictCamouflage defaults: mtu=%d ipv6=%v", sp.Spec.TunMtu, sp.Spec.Ipv6Enabled)
	}
}

func TestNodeConfigValidationAndMultiMeshExitGuard(t *testing.T) {
	t.Parallel()

	goodNode := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: NodeConfig
metadata:
  name: host-a
spec:
  strictCoexistence: true
  meshes:
    - name: ops
      inlineProfile:
        meshId: ops
      tunName: ivm0
      exitNode: exit-1
    - name: dev
      inlineProfile:
        meshId: dev
        ipv4Cidr: 10.242.0.0/16
      tunName: ivm1
`
	nc, err := config.LoadNodeConfig([]byte(goodNode))
	if err != nil {
		t.Fatalf("LoadNodeConfig(valid): %v", err)
	}
	if nc.Spec.LinuxRoutingTable != 5300 || nc.Spec.LinuxFwmark != 0x40000 {
		t.Fatalf("unexpected Linux defaults: table=%d fwmark=0x%x", nc.Spec.LinuxRoutingTable, nc.Spec.LinuxFwmark)
	}

	// Two active exit nodes across mounted meshes must be rejected.
	twoExits := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: NodeConfig
spec:
  meshes:
    - name: ops
      profilePath: ops.yaml
      exitNode: exit-1
    - name: dev
      profilePath: dev.yaml
      exitNode: exit-2
`
	if _, err := config.LoadNodeConfig([]byte(twoExits)); err == nil {
		t.Fatal("expected error when two mounted meshes configure active exitNode")
	}
}

func TestControlServerConfigValidationAndFileLoader(t *testing.T) {
	t.Parallel()

	ctrlYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: ControlServerConfig
metadata:
  name: ctrl-0
spec:
  clusterId: 1001
  replicaIndex: 0
  nodeRpcListenAddr: "127.0.0.1:8443"
  adminUiListenAddr: "127.0.0.1:8080"
  vsrBusListenAddr: "127.0.0.1:9443"
  audit:
    mode: sqlite
    path: audit.sqlite
`
	dir := t.TempDir()
	p := filepath.Join(dir, "control.yaml")
	if err := os.WriteFile(p, []byte(ctrlYAML), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfg, err := config.LoadControlServerConfigFile(p)
	if err != nil {
		t.Fatalf("LoadControlServerConfigFile: %v", err)
	}
	if cfg.Spec.Vsr.ActiveCount != 3 || cfg.Spec.Vsr.BlockSize != 512<<10 {
		t.Fatalf("unexpected VSR defaults: %+v", cfg.Spec.Vsr)
	}

	// Control server must reject classical-only KEM.
	badCtrl := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: ControlServerConfig
spec:
  clusterId: 1001
  kemSuiteId: 3
`
	if _, err := config.LoadControlServerConfig([]byte(badCtrl)); err == nil {
		t.Fatal("expected control server to reject classical P-521 KEM")
	}

	// Non-loopback metricsListenAddr must be rejected.
	badMetrics := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: NodeConfig
spec:
  metricsListenAddr: "0.0.0.0:9090"
`
	if _, err := config.LoadNodeConfig([]byte(badMetrics)); err == nil {
		t.Fatal("expected non-loopback metricsListenAddr to be rejected")
	}
	goodMetrics := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: NodeConfig
spec:
  metricsListenAddr: "127.0.0.1:9090"
`
	if _, err := config.LoadNodeConfig([]byte(goodMetrics)); err != nil {
		t.Fatalf("expected loopback metricsListenAddr to pass: %v", err)
	}

	// Invalid VSR bounds must be rejected.
	invalidVSRSpecs := []struct {
		name   string
		mutate func(v *v1alpha1.VsrTuningConfig)
	}{
		{"quorum_below_majority", func(v *v1alpha1.VsrTuningConfig) { v.ActiveCount = 5; v.ReplicationQuorumMax = 2 }},
		{"quorum_above_active", func(v *v1alpha1.VsrTuningConfig) { v.ActiveCount = 3; v.ReplicationQuorumMax = 4 }},
		{"journal_not_pow2", func(v *v1alpha1.VsrTuningConfig) { v.JournalSlots = 100 }},
		{"journal_too_small", func(v *v1alpha1.VsrTuningConfig) { v.CompactionOps = 32; v.PipelineMax = 8; v.JournalSlots = 32 }},
		{"checkpoint_zero", func(v *v1alpha1.VsrTuningConfig) { v.CheckpointMax = 0 }},
		{"primary_queue_zero", func(v *v1alpha1.VsrTuningConfig) { v.PrimaryRequestQueueMax = 0 }},
		{"repair_queue_zero", func(v *v1alpha1.VsrTuningConfig) { v.RepairRequestsMax = 0 }},
		{"unaligned_storage", func(v *v1alpha1.VsrTuningConfig) { v.StorageSizeLimit = uint64(v.BlockSize) + 1 }},
	}
	for _, tc := range invalidVSRSpecs {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			c := &v1alpha1.ControlServerConfig{
				ApiVersion: v1alpha1.APIVersion,
				Kind:       v1alpha1.KindControlServerConfig,
				Spec:       &v1alpha1.ControlServerSpec{ClusterId: 1001},
			}
			config.ApplyControlServerConfigDefaults(c)
			tc.mutate(c.Spec.Vsr)
			if err := config.ValidateControlServerConfig(c); err == nil {
				t.Fatalf("expected ValidateControlServerConfig error for %s", tc.name)
			}
		})
	}
}

func TestVeilTransportValidationAndControlIVNP(t *testing.T) {
	t.Parallel()

	// 1. Valid MeshProfile with full VeilTransportSpec and public fallback addresses.
	validMeshYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshProfile
metadata:
  name: stealth-ops
spec:
  meshId: stealth-ops
  mtuOverride: 1400
  veil:
    vtlsBindAddr: "0.0.0.0:443"
    vquicBindAddr: "[::]:443"
    vtlsAdvertisedAddr: "203.0.113.10:443"
    vquicAdvertisedAddr: "[2001:db8::10]:443"
    vtlsSnis: ["cdn.example.com", "updates.example.org"]
    vquicSnis: ["quic.example.net"]
    vtlsFallbackAddr: "example.com:443"
    vquicFallbackAddr: "1.1.1.1:443"
    disableVquic: true
    disableRecordPadding: true
    disableAutoPin: true
    allowMitmBypass: true
    shortId: "0123456789abcdef"
    sniClasses: ["update-apple", "update-ms", "dev-registry", "default"]
    deniedProviders: ["apple", "microsoft", "google", "cloudflare", "fastly", "aws-vendor", "oss"]
    sharePort: true
`
	prof, err := config.LoadMeshProfile([]byte(validMeshYAML))
	if err != nil {
		t.Fatalf("LoadMeshProfile(valid veil): %v", err)
	}
	if !config.EffectiveDisableVQUIC(prof.Spec) {
		t.Fatalf("expected EffectiveDisableVQUIC=true when veil.disableVquic=true")
	}
	if !config.EffectiveDisableRecordPadding(prof.Spec) {
		t.Fatalf("expected EffectiveDisableRecordPadding=true when veil.disableRecordPadding=true")
	}

	// Logical OR across top-level and veil flags.
	topOnly := &v1alpha1.MeshProfileSpec{DisableVquic: true, DisableRecordPadding: true}
	if !config.EffectiveDisableVQUIC(topOnly) || !config.EffectiveDisableRecordPadding(topOnly) {
		t.Fatalf("expected top-level disable flags to be honored")
	}
	if config.EffectiveDisableVQUIC(nil) || config.EffectiveDisableRecordPadding(nil) {
		t.Fatalf("expected nil spec effective flags to be false")
	}

	// 2. Reject disabling both VQUIC and VTLS (either via top-level+veil OR both inside veil).
	bothDisabledTopAndVeil := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshProfile
spec:
  meshId: ops
  disableVquic: true
  veil:
    disableVtls: true
`
	if _, err := config.LoadMeshProfile([]byte(bothDisabledTopAndVeil)); err == nil {
		t.Fatal("expected error when top-level disableVquic and veil.disableVtls are both true")
	}
	bothDisabledVeil := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshProfile
spec:
  meshId: ops
  veil:
    disableVquic: true
    disableVtls: true
`
	if _, err := config.LoadMeshProfile([]byte(bothDisabledVeil)); err == nil {
		t.Fatal("expected error when veil disables both VQUIC and VTLS")
	}

	// 3. Invalid VeilTransportSpec field cases on MeshProfile.
	makeValidMeshSpec := func() *v1alpha1.MeshProfileSpec {
		s := &v1alpha1.MeshProfileSpec{
			MeshId: "ops",
			Veil:   &v1alpha1.VeilTransportSpec{},
		}
		config.ApplyMeshProfileSpecDefaults(s)
		return s
	}

	tooManySNIs := make([]string, 33)
	for i := range tooManySNIs {
		tooManySNIs[i] = "example.com"
	}
	invalidVeilCases := []struct {
		name   string
		mutate func(v *v1alpha1.VeilTransportSpec)
	}{
		{"bad_vtls_bind", func(v *v1alpha1.VeilTransportSpec) { v.VtlsBindAddr = "not-an-addr" }},
		{"bad_vquic_bind_no_port", func(v *v1alpha1.VeilTransportSpec) { v.VquicBindAddr = "0.0.0.0" }},
		{"bad_vtls_adv_zone", func(v *v1alpha1.VeilTransportSpec) { v.VtlsAdvertisedAddr = "[fe80::1%eth0]:443" }},
		{"bad_vquic_adv_multicast", func(v *v1alpha1.VeilTransportSpec) { v.VquicAdvertisedAddr = "224.0.0.1:443" }},
		{"bad_vtls_adv_unspecified_v4", func(v *v1alpha1.VeilTransportSpec) { v.VtlsAdvertisedAddr = "0.0.0.0:443" }},
		{"bad_vquic_adv_unspecified_v6", func(v *v1alpha1.VeilTransportSpec) { v.VquicAdvertisedAddr = "[::]:443" }},
		{"bad_vtls_adv_linklocal_v4", func(v *v1alpha1.VeilTransportSpec) { v.VtlsAdvertisedAddr = "169.254.1.1:443" }},
		{"bad_vquic_adv_linklocal_v6", func(v *v1alpha1.VeilTransportSpec) { v.VquicAdvertisedAddr = "[fe80::1]:443" }},
		{"bad_vtls_adv_zero_port_with_fixed_bind", func(v *v1alpha1.VeilTransportSpec) {
			v.VtlsBindAddr = "0.0.0.0:443"
			v.VtlsAdvertisedAddr = "203.0.113.10:0"
		}},
		{"bad_vquic_adv_zero_port_with_fixed_bind", func(v *v1alpha1.VeilTransportSpec) {
			v.VquicBindAddr = "[::]:443"
			v.VquicAdvertisedAddr = "[2001:db8::10]:0"
		}},
		{"bad_vtls_bind_adv_family_v4_v6", func(v *v1alpha1.VeilTransportSpec) {
			v.VtlsBindAddr = "0.0.0.0:443"
			v.VtlsAdvertisedAddr = "[2001:db8::10]:443"
		}},
		{"bad_vquic_bind_adv_family_v6_v4", func(v *v1alpha1.VeilTransportSpec) {
			v.VquicBindAddr = "[::]:443"
			v.VquicAdvertisedAddr = "203.0.113.10:443"
		}},
		{"bad_vtls_bind_4in6", func(v *v1alpha1.VeilTransportSpec) { v.VtlsBindAddr = "[::ffff:1.2.3.4]:443" }},
		{"sni_count_gt_32", func(v *v1alpha1.VeilTransportSpec) { v.VtlsSnis = tooManySNIs }},
		{"sni_empty", func(v *v1alpha1.VeilTransportSpec) { v.VtlsSnis = []string{""} }},
		{"sni_too_long", func(v *v1alpha1.VeilTransportSpec) { v.VquicSnis = []string{strings.Repeat("a", 254)} }},
		{"sni_space", func(v *v1alpha1.VeilTransportSpec) { v.VtlsSnis = []string{"bad host.com"} }},
		{"sni_slash", func(v *v1alpha1.VeilTransportSpec) { v.VtlsSnis = []string{"example.com/path"} }},
		{"sni_colon", func(v *v1alpha1.VeilTransportSpec) { v.VtlsSnis = []string{"example.com:443"} }},
		{"sni_at", func(v *v1alpha1.VeilTransportSpec) { v.VtlsSnis = []string{"user@example.com"} }},
		{"sni_newline", func(v *v1alpha1.VeilTransportSpec) { v.VtlsSnis = []string{"example.com\n"} }},
		{"sni_ctrl_char", func(v *v1alpha1.VeilTransportSpec) { v.VquicSnis = []string{"example.com\x00"} }},
		{"short_id_odd_len", func(v *v1alpha1.VeilTransportSpec) { v.ShortId = "abc" }},
		{"short_id_too_long", func(v *v1alpha1.VeilTransportSpec) { v.ShortId = "0123456789abcdef00" }},
		{"short_id_non_hex", func(v *v1alpha1.VeilTransportSpec) { v.ShortId = "zz" }},
		{"short_id_spaces", func(v *v1alpha1.VeilTransportSpec) { v.ShortId = "  " }},
		{"sni_class_empty", func(v *v1alpha1.VeilTransportSpec) { v.SniClasses = []string{""} }},
		{"sni_class_whitespace", func(v *v1alpha1.VeilTransportSpec) { v.SniClasses = []string{"   "} }},
		{"sni_class_comma_only", func(v *v1alpha1.VeilTransportSpec) { v.SniClasses = []string{","} }},
		{"sni_class_unknown", func(v *v1alpha1.VeilTransportSpec) { v.SniClasses = []string{"nonexistent-class"} }},
		{"denied_provider_empty", func(v *v1alpha1.VeilTransportSpec) { v.DeniedProviders = []string{""} }},
		{"denied_provider_whitespace", func(v *v1alpha1.VeilTransportSpec) { v.DeniedProviders = []string{" \t "} }},
		{"denied_provider_unknown", func(v *v1alpha1.VeilTransportSpec) { v.DeniedProviders = []string{"acme-cdn"} }},
		{"fallback_no_port", func(v *v1alpha1.VeilTransportSpec) { v.VtlsFallbackAddr = "example.com" }},
		{"fallback_port_zero", func(v *v1alpha1.VeilTransportSpec) { v.VtlsFallbackAddr = "example.com:0" }},
		{"fallback_port_overflow", func(v *v1alpha1.VeilTransportSpec) { v.VquicFallbackAddr = "example.com:65536" }},
		{"fallback_empty_host", func(v *v1alpha1.VeilTransportSpec) { v.VtlsFallbackAddr = ":443" }},
		{"fallback_ctrl_char", func(v *v1alpha1.VeilTransportSpec) { v.VtlsFallbackAddr = "example.com:443\n" }},
	}
	for _, tc := range invalidVeilCases {
		tc := tc
		t.Run("veil_"+tc.name, func(t *testing.T) {
			s := makeValidMeshSpec()
			tc.mutate(s.Veil)
			if err := config.ValidateMeshProfileSpec(s); err == nil {
				t.Fatalf("expected ValidateMeshProfileSpec error for %s", tc.name)
			}
		})
	}

	// 4. SSRF guard on MeshProfileSpec.Veil fallback addresses.
	ssrfFallbacks := []string{
		"localhost:443",
		"LOCALHOST.:443",
		"sub.localhost:443",
		"127.0.0.1:443",
		"[::1]:443",
		"[::ffff:127.0.0.1]:443",
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"[fe80::1]:443",
		"[fe80::1%eth0]:443",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:443",
		"[::ffff:10.0.0.1]:443",
		"[fc00::1]:443",
		"[fd00:ec2::254]:80",
		"100.64.0.1:443",
		"[::ffff:100.64.0.1]:443",
		"0.0.0.0:443",
		"0.0.0.1:443",
		"[::]:443",
		"224.0.0.1:443",
		"[ff02::1]:443",
	}
	for _, addr := range ssrfFallbacks {
		addr := addr
		t.Run("ssrf_mesh_"+addr, func(t *testing.T) {
			s := makeValidMeshSpec()
			s.Veil.VtlsFallbackAddr = addr
			if err := config.ValidateMeshProfileSpec(s); err == nil {
				t.Fatalf("expected MeshProfileSpec SSRF guard to reject vtlsFallbackAddr=%q", addr)
			}
			s2 := makeValidMeshSpec()
			s2.Veil.VquicFallbackAddr = addr
			if err := config.ValidateMeshProfileSpec(s2); err == nil {
				t.Fatalf("expected MeshProfileSpec SSRF guard to reject vquicFallbackAddr=%q", addr)
			}
		})
	}

	// Public IPv6 fallback is allowed on MeshProfileSpec.
	sPub6 := makeValidMeshSpec()
	sPub6.Veil.VtlsFallbackAddr = "[2606:4700:4700::1111]:443"
	if err := config.ValidateMeshProfileSpec(sPub6); err != nil {
		t.Fatalf("expected public IPv6 fallback to pass on MeshProfileSpec: %v", err)
	}

	// Valid Advertised endpoint combinations: loopback and ephemeral port-0 matching bind.
	validEndpointCases := []struct {
		name   string
		mutate func(v *v1alpha1.VeilTransportSpec)
	}{
		{"loopback_v4_and_v6", func(v *v1alpha1.VeilTransportSpec) {
			v.VtlsBindAddr = "127.0.0.1:0"
			v.VtlsAdvertisedAddr = "127.0.0.1:443"
			v.VquicBindAddr = "[::1]:0"
			v.VquicAdvertisedAddr = "[::1]:443"
		}},
		{"ephemeral_adv_port_with_zero_bind", func(v *v1alpha1.VeilTransportSpec) {
			v.VtlsBindAddr = "0.0.0.0:0"
			v.VtlsAdvertisedAddr = "203.0.113.10:0"
			v.VquicAdvertisedAddr = "[2001:db8::10]:0"
		}},
	}
	for _, tc := range validEndpointCases {
		tc := tc
		t.Run("veil_valid_"+tc.name, func(t *testing.T) {
			s := makeValidMeshSpec()
			tc.mutate(s.Veil)
			if err := config.ValidateMeshProfileSpec(s); err != nil {
				t.Fatalf("expected ValidateMeshProfileSpec to accept %s: %v", tc.name, err)
			}
		})
	}

	// 5. ControlServerSpec: enableIvnpListener requires non-empty ivnpPartitionSecret;
	//    node-local fallback addresses are permitted; disabling both VQUIC and VTLS is rejected.
	ctrlNoSecret := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: ControlServerConfig
spec:
  clusterId: 1001
  enableIvnpListener: true
`
	if _, err := config.LoadControlServerConfig([]byte(ctrlNoSecret)); err == nil {
		t.Fatal("expected ControlServerConfig error when enableIvnpListener=true without ivnpPartitionSecret")
	}

	ctrlValidVeil := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: ControlServerConfig
spec:
  clusterId: 1001
  enableIvnpListener: true
  ivnpMeshId: "ctrl-mesh-1"
  ivnpPartitionSecret: "c2VjcmV0LXBhcnRpdGlvbi1rZXk="
  veil:
    vtlsBindAddr: "0.0.0.0:443"
    vquicBindAddr: "0.0.0.0:443"
    vtlsFallbackAddr: "127.0.0.1:8443"
    vquicFallbackAddr: "localhost:8443"
    shortId: "deadbeef"
    sniClasses: ["update-oss"]
    deniedProviders: ["cloudflare"]
`
	if _, err := config.LoadControlServerConfig([]byte(ctrlValidVeil)); err != nil {
		t.Fatalf("expected valid ControlServerConfig with local Veil fallback to pass: %v", err)
	}

	ctrlBothDisabled := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: ControlServerConfig
spec:
  clusterId: 1001
  enableIvnpListener: true
  ivnpPartitionSecret: "c2VjcmV0LXBhcnRpdGlvbi1rZXk="
  veil:
    disableVquic: true
    disableVtls: true
`
	if _, err := config.LoadControlServerConfig([]byte(ctrlBothDisabled)); err == nil {
		t.Fatal("expected ControlServerConfig error when veil disables both VQUIC and VTLS")
	}
}
