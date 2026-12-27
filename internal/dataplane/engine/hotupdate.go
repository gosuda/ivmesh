package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"

	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
)

// LocalCert returns the currently active local NodeCert lock-free.
func (e *Engine) LocalCert() *cert.NodeCert { return e.localCertPtr.Load() }

// TrustBundle returns the currently active ReplicaTrustBundle lock-free.
func (e *Engine) TrustBundle() *cert.ReplicaTrustBundle { return e.trustBundlePtr.Load() }

// UpdateTrustBundle atomically installs a verified newer ReplicaTrustBundle.
func (e *Engine) UpdateTrustBundle(next *cert.ReplicaTrustBundle) error {
	if next == nil {
		return cert.ErrInvalidBundle
	}
	if cur := e.trustBundlePtr.Load(); cur != nil {
		if next.MeshID != cur.MeshID {
			return cert.ErrMeshMismatch
		}
		if next.RootEpoch < cur.RootEpoch {
			return cert.ErrCertRollback
		}
	}
	e.trustBundlePtr.Store(next)
	return nil
}

// UpdateLocalCert validates a renewed local NodeCert against the current local
// certificate, installs it atomically, refreshes local context metadata, and
// initiates bounded background hitless soft rekeys with all active peers.
func (e *Engine) UpdateLocalCert(next *cert.NodeCert) error {
	if next == nil {
		return errors.New("engine: nil local cert")
	}
	cur := e.localCertPtr.Load()
	if cur != nil && sameNodeCert(cur, next) {
		return nil
	}
	tb := e.trustBundlePtr.Load()
	crl := e.crlPtr.Load()
	nowUnix := e.nowTime().Unix()
	if cur != nil {
		if err := cert.VerifyNodeCertRenewal(cur, next, tb, crl, nowUnix); err != nil {
			return fmt.Errorf("engine: verify local cert renewal: %w", err)
		}
	} else if err := cert.VerifyNodeCert(next, tb, crl, nowUnix); err != nil {
		return fmt.Errorf("engine: verify local cert: %w", err)
	}
	e.localCertPtr.Store(next)

	activePeers := e.refreshLocalContextAndSnapshotActivePeers(next)
	if len(activePeers) == 0 {
		return nil
	}
	maxWorkers := 8
	if e.cfg.IVNP.Profile == ProfileMobile {
		maxWorkers = 2
	}
	workers := min(len(activePeers), maxWorkers)
	var nextIdx atomic.Int64
	for range workers {
		e.goWorker(func() {
			for {
				if e.ctx.Err() != nil {
					return
				}
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(activePeers) {
					return
				}
				ctx, cancel := context.WithTimeout(e.ctx, handshake.StreamTimeout)
				_ = e.performOutboundRekey(ctx, activePeers[idx], next)
				cancel()
			}
		})
	}
	return nil
}

func (e *Engine) refreshLocalContextAndSnapshotActivePeers(next *cert.NodeCert) []*peerEntry {
	e.peersMu.Lock()
	defer e.peersMu.Unlock()

	var lc cryptokey.LocalContext
	if snap := e.localCtxPtr.Load(); snap != nil {
		lc = snap.ctx
	}
	lc.LocalNodeID = next.NodeID
	if next.MeshIPv4 != "" {
		if ip, err := netip.ParseAddr(next.MeshIPv4); err == nil {
			lc.LocalMeshIPv4 = ip.Unmap()
		}
	}
	if next.MeshIPv6 != "" {
		if ip, err := netip.ParseAddr(next.MeshIPv6); err == nil {
			lc.LocalMeshIPv6 = ip.Unmap()
		}
	}
	lc.LocalTags = append([]string(nil), next.Tags...)
	e.localCtxGen++
	e.localCtxPtr.Store(&localCtxSnapshot{ctx: cryptokey.PrepareLocalContext(lc), gen: e.localCtxGen})
	e.rebuildRouteTableLocked()

	activePeers := make([]*peerEntry, 0, len(e.peersByID))
	for _, p := range e.peersByID {
		if p.activePtr.Load() != nil && !p.revokedFlag.Load() {
			activePeers = append(activePeers, p)
		}
	}
	return activePeers
}

// ListPeerStats returns a snapshot of live PeerStats for every registered peer.
func (e *Engine) ListPeerStats() []PeerStats {
	e.peersMu.RLock()
	peers := make([]*peerEntry, 0, len(e.peersByID))
	for _, p := range e.peersByID {
		peers = append(peers, p)
	}
	e.peersMu.RUnlock()

	out := make([]PeerStats, 0, len(peers))
	for _, p := range peers {
		out = append(out, peerStatsFromEntry(p))
	}
	return out
}
