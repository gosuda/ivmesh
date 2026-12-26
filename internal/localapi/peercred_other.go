//go:build !linux && !darwin && !windows

package localapi

import (
	"context"
	"net"
	"os"
)

func DefaultSocketPath() string {
	return "/tmp/ivmeshd.sock"
}

func ListenIPC(addr string) (net.Listener, error) {
	if addr == "" {
		addr = DefaultSocketPath()
	}
	_ = os.Remove(addr)
	return net.Listen("unix", addr)
}

func DialIPC(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		addr = DefaultSocketPath()
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", addr)
}

func extractPeerCred(_ net.Conn) (PeerCred, bool) {
	return PeerCred{}, false
}
