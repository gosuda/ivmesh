//go:build !linux && !darwin && !windows

package localapi

import (
	"context"
	"errors"
	"net"
)

var errUnsupportedIPCPlatform = errors.New("localapi: IPC peer credentials unsupported on this platform")

func DefaultSocketPath() string {
	return ""
}

func ListenIPC(_ string) (net.Listener, error) {
	return nil, errUnsupportedIPCPlatform
}

func DialIPC(_ context.Context, _ string) (net.Conn, error) {
	return nil, errUnsupportedIPCPlatform
}

func extractPeerCred(_ net.Conn) (PeerCred, bool) {
	return PeerCred{}, false
}
