package osnet

import (
	"context"
	"net/netip"

	"gosuda.org/ivmesh/internal/overlay/routing"
)

// NoopConfigurator is a no-op Configurator used in -userspace mode and on
// unsupported platforms.
type NoopConfigurator struct{}

// NewNoopConfigurator returns a no-op Configurator.
func NewNoopConfigurator() Configurator {
	return NoopConfigurator{}
}

func (NoopConfigurator) ConfigureLink(context.Context, LinkConfig) error          { return nil }
func (NoopConfigurator) SyncRoutes(context.Context, string, []netip.Prefix) error { return nil }
func (NoopConfigurator) ApplyExitNode(context.Context, routing.ExitNodeConfig, bool) error {
	return nil
}
func (NoopConfigurator) ClearExitNode(context.Context, string, int) error      { return nil }
func (NoopConfigurator) SyncIsolation(context.Context, *IsolationConfig) error { return nil }
func (NoopConfigurator) ApplyDNS(context.Context, DNSConfig) error             { return nil }
func (NoopConfigurator) RestoreDNS(context.Context, string, string) error      { return nil }
func (NoopConfigurator) RecoverPendingDNS(context.Context, string) error       { return nil }
func (NoopConfigurator) DetectUplink(context.Context, uint32) (UplinkInfo, error) {
	return UplinkInfo{}, nil
}
func (NoopConfigurator) Close(context.Context) error { return nil }
