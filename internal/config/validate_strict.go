package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

func validateStrictCamouflageSpec(spec *v1alpha1.MeshProfileSpec) error {
	if EffectiveDisableRecordPadding(spec) {
		return fmt.Errorf("config: strictCamouflage prohibits disableRecordPadding=true")
	}
	for _, ep := range spec.ControlEndpoints {
		trimmed := strings.TrimSpace(ep)
		if !strings.HasPrefix(strings.ToLower(trimmed), "ivnp://") {
			return fmt.Errorf("config: strictCamouflage requires ivnp:// controlEndpoints only, got %q", ep)
		}
	}
	if spec.Veil == nil {
		return nil
	}
	if spec.Veil.AllowMitmBypass {
		return fmt.Errorf("config: strictCamouflage prohibits veil.allowMitmBypass=true")
	}
	for _, pair := range []struct {
		field string
		raw   string
	}{
		{"veil.vtlsBindAddr", spec.Veil.VtlsBindAddr},
		{"veil.vquicBindAddr", spec.Veil.VquicBindAddr},
		{"veil.vtlsAdvertisedAddr", spec.Veil.VtlsAdvertisedAddr},
		{"veil.vquicAdvertisedAddr", spec.Veil.VquicAdvertisedAddr},
	} {
		if err := rejectIPv6AddrPort(pair.field, pair.raw); err != nil {
			return err
		}
	}
	return nil
}

func rejectIPv6AddrPort(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("config: %s %q must be host:port: %w", field, raw, err)
	}
	if ip, perr := netip.ParseAddr(host); perr == nil && ip.Is6() {
		return fmt.Errorf("config: strictCamouflage prohibits IPv6 %s %q", field, raw)
	}
	return nil
}

func isPowerOfTwo(v uint32) bool {
	return v > 0 && (v&(v-1)) == 0
}

func validateLoopbackListenAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() || ip.Zone() != "" {
		return fmt.Errorf("non-loopback host %q", host)
	}
	return nil
}
