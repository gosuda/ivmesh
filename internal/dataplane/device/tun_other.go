//go:build !unix

package device

import (
	"errors"
	"fmt"
	"os"
)

// NewKernelTUNFromFile is unsupported on non-Unix platforms (Wintun uses
// NewKernelTUN instead of raw file descriptors).
func NewKernelTUNFromFile(_ *os.File, _ int) (*KernelTUN, error) {
	return nil, fmt.Errorf("device: NewKernelTUNFromFile: %w", errors.ErrUnsupported)
}
