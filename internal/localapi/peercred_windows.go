//go:build windows

package localapi

import (
	"context"
	"net"

	"github.com/Microsoft/go-winio"
)

const (
	// DefaultWindowsPipeSDDL restricts LocalAPI Named Pipe access to LocalSystem (SY)
	// and Builtin Administrators (BA) via an explicit Windows DACL.
	DefaultWindowsPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
)

// DefaultSocketPath returns the standard Windows LocalAPI Named Pipe path.
func DefaultSocketPath() string {
	return `\\.\pipe\ivmeshd`
}

// ListenIPC creates a Windows Named Pipe with an explicit DACL via go-winio.
func ListenIPC(addr string) (net.Listener, error) {
	if addr == "" {
		addr = DefaultSocketPath()
	}
	return winio.ListenPipe(addr, &winio.PipeConfig{
		SecurityDescriptor: DefaultWindowsPipeSDDL,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
}

// DialIPC connects to the Windows LocalAPI Named Pipe.
func DialIPC(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		addr = DefaultSocketPath()
	}
	return winio.DialPipeContext(ctx, addr)
}

func extractPeerCred(c net.Conn) (PeerCred, bool) {
	if c == nil {
		return PeerCred{}, false
	}
	// Only trust concrete Windows Named Pipe connections gated by DefaultWindowsPipeSDDL.
	// Fail closed for any non-pipe connection.
	if _, ok := c.(winio.PipeConn); !ok {
		return PeerCred{}, false
	}
	return PeerCred{HasOSCred: true, UID: 0}, true
}
