//go:build darwin

package localapi

import (
	"context"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// DefaultSocketPath returns the standard macOS LocalAPI Unix socket path.
func DefaultSocketPath() string {
	return "/var/run/ivmesh/ivmeshd.sock"
}

// ListenIPC binds the LocalAPI Unix domain socket with restrictive 0660 permissions.
func ListenIPC(addr string) (net.Listener, error) {
	if addr == "" {
		addr = DefaultSocketPath()
	}
	if err := os.MkdirAll(filepath.Dir(addr), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(addr)
	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(addr, 0o660)
	return ln, nil
}

// DialIPC dials the LocalAPI Unix domain socket.
func DialIPC(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		addr = DefaultSocketPath()
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", addr)
}

func extractPeerCred(c net.Conn) (PeerCred, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return PeerCred{}, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return PeerCred{}, false
	}
	var cred PeerCred
	var okCred bool
	_ = raw.Control(func(fd uintptr) {
		xucred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err == nil && xucred != nil {
			var gid uint32
			if xucred.Ngroups > 0 {
				gid = xucred.Groups[0]
			}
			pid, _ := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
			cred = PeerCred{
				HasOSCred: true,
				UID:       xucred.Uid,
				GID:       gid,
				PID:       int32(pid),
			}
			okCred = true
		}
	})
	return cred, okCred
}
