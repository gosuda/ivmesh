//go:build linux

package localapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

var unixListenMu sync.Mutex

// DefaultSocketPath returns the standard Linux LocalAPI Unix socket path.
func DefaultSocketPath() string {
	return "/run/ivmesh/ivmeshd.sock"
}

// ListenIPC binds the LocalAPI Unix domain socket with restrictive 0600 permissions,
// refusing symlink or non-socket targets and avoiding a permission TOCTOU window.
func ListenIPC(addr string) (net.Listener, error) {
	if addr == "" {
		addr = DefaultSocketPath()
	}
	if err := os.MkdirAll(filepath.Dir(addr), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(addr); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("localapi: refusing symlink socket target %q", addr)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("localapi: refusing non-socket existing path %q", addr)
		}
		if err := os.Remove(addr); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	unixListenMu.Lock()
	oldUmask := unix.Umask(0o177)
	ln, err := net.Listen("unix", addr)
	unix.Umask(oldUmask)
	unixListenMu.Unlock()
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(addr, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(addr)
		return nil, fmt.Errorf("localapi: chmod socket %q: %w", addr, err)
	}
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
		ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err == nil && ucred != nil {
			cred = PeerCred{
				HasOSCred: true,
				UID:       ucred.Uid,
				GID:       ucred.Gid,
				PID:       ucred.Pid,
			}
			okCred = true
		}
	})
	return cred, okCred
}
