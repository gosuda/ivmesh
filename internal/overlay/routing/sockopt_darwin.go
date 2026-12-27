//go:build darwin

package routing

import (
	"strings"
	"syscall"
)

const (
	darwinIPBoundIF   = 25  // IP_BOUND_IF
	darwinIPv6BoundIF = 125 // IPV6_BOUND_IF
)

func applyPlatformSocketBypass(fd uintptr, network string, _ uint32, exitNodeActive bool, uplinkIndex int) error {
	if !exitNodeActive || uplinkIndex <= 0 {
		return nil
	}
	if strings.HasSuffix(network, "6") {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, darwinIPv6BoundIF, uplinkIndex)
	}
	if strings.HasSuffix(network, "4") {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, darwinIPBoundIF, uplinkIndex)
	}
	// Dual-stack socket: attempt IPv4 bind first; ignore EINVAL on pure IPv6 sockets.
	if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, darwinIPBoundIF, uplinkIndex); err != nil {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, darwinIPv6BoundIF, uplinkIndex)
	}
	return nil
}

func bindPlatformSocketToInterface(fd uintptr, network, _ string, ifaceIdx int) error {
	return applyPlatformSocketBypass(fd, network, 0, ifaceIdx > 0, ifaceIdx)
}
