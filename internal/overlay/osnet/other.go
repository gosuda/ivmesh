//go:build !linux && !darwin && !windows

package osnet

func newPlatformConfigurator(_ Options) Configurator {
	return NewNoopConfigurator()
}
