//go:build linux

package device

// GROBufferSize returns the per-packet buffer size required for Linux
// wireguard/tun IFF_VNET_HDR tcpGRO super-packet coalescing when batching
// is active, or 0 otherwise.
func (t *KernelTUN) GROBufferSize() int {
	if t.batchSize > 1 {
		return Headroom + 65536 + Tailroom
	}
	return 0
}
