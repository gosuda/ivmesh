//go:build !linux

package device

// GROBufferSize returns 0 on platforms where KernelTUN does not perform
// in-place 64 KiB tcpGRO coalescing inside WriteBatch.
func (t *KernelTUN) GROBufferSize() int {
	return 0
}
