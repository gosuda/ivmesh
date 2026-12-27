//go:build !linux && !darwin && !windows

package routing

func applyPlatformSocketBypass(_ uintptr, _ string, _ uint32, _ bool, _ int) error {
	return nil
}

func bindPlatformSocketToInterface(_ uintptr, _, _ string, _ int) error {
	return nil
}
