//go:build unix && !linux && !android

package mobile

import (
	"os"
	"syscall"
	"testing"
)

func TestWrapUnmonitoredTUNFDClosesFDOnError(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer w.Close()

	// Duplicate r's fd so we can pass an independent fd to wrapUnmonitoredTUNFD.
	dupFD, err := syscall.Dup(int(r.Fd()))
	_ = r.Close()
	if err != nil {
		t.Fatalf("syscall.Dup: %v", err)
	}

	// A pipe fd is not a valid TUN device, so NewKernelTUNFromFile must fail and close dupFD.
	if dev, err := wrapUnmonitoredTUNFD(dupFD, DefaultMobileMTU); err == nil {
		_ = dev.Close()
		t.Fatal("expected wrapUnmonitoredTUNFD to fail on non-TUN pipe fd")
	}

	// Verify dupFD was closed (fstat / close should return EBADF).
	var st syscall.Stat_t
	if err := syscall.Fstat(dupFD, &st); err != syscall.EBADF {
		_ = syscall.Close(dupFD)
		t.Fatalf("expected leaked TUN fd to be closed (EBADF), got fstat err=%v", err)
	}
}
