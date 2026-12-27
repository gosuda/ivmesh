package server

import (
	"bytes"
	"context"
	"errors"

	"connectrpc.com/connect"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/controlcrypto"
)

type syncStreamConn struct {
	server       *ControlServer
	dc           *statemachine.DeltaChain
	meshID       string
	viewerNodeID []byte
	knownPeers   map[string]struct{}
	sc           *controlcrypto.StreamCipher
	stream       *connect.ServerStream[v1alpha1.EncryptedEnvelope]
}

func (s *ControlServer) handleSyncStream(
	ctx context.Context,
	req *connect.Request[v1alpha1.EncryptedEnvelope],
	stream *connect.ServerStream[v1alpha1.EncryptedEnvelope],
) error {
	entry, subReq, efSeq, err := s.openSyncStreamRequest(req.Msg)
	if err != nil {
		return err
	}
	sc, err := entry.sess.OpenStreamCipher(v1alpha1.ProcedureControlSyncStream, efSeq)
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	defer sc.Close()

	dc := s.cfg.StateMachine.DeltaChain(subReq.MeshId)
	if dc == nil {
		return connect.NewError(connect.CodeNotFound, errors.New("mesh not found"))
	}
	conn := &syncStreamConn{
		server:       s,
		dc:           dc,
		meshID:       subReq.MeshId,
		viewerNodeID: entry.nodeID,
		knownPeers:   make(map[string]struct{}),
		sc:           sc,
		stream:       stream,
	}
	return conn.run(ctx, subReq.LastSeenRevision)
}

func (s *ControlServer) openSyncStreamRequest(
	msg *v1alpha1.EncryptedEnvelope,
) (*sessionEntry, *v1alpha1.SyncStreamRequest, uint64, error) {
	entry, ef, err := s.lookupAndParseEnvelope(msg)
	if err != nil {
		return nil, nil, 0, connect.NewError(connect.CodeUnauthenticated, err)
	}
	if entry.sess.AuthMode() != controlcrypto.AuthModeNode {
		return nil, nil, 0, connect.NewError(connect.CodePermissionDenied, controlcrypto.ErrModeDenied)
	}
	if err := s.checkStandbyFreshness(); err != nil {
		return nil, nil, 0, err
	}
	pt, err := entry.sess.OpenC2S(v1alpha1.ProcedureControlSyncStream, ef)
	if err != nil {
		return nil, nil, 0, connect.NewError(connect.CodeUnauthenticated, err)
	}
	var subReq v1alpha1.SyncStreamRequest
	uerr := subReq.UnmarshalVT(pt)
	clear(pt)
	if uerr != nil {
		return nil, nil, 0, connect.NewError(connect.CodeInvalidArgument, uerr)
	}
	if entry.meshID == "" || subReq.MeshId != entry.meshID {
		return nil, nil, 0, connect.NewError(connect.CodePermissionDenied, errors.New("mesh_id mismatch"))
	}
	if len(subReq.NodeId) > 0 && !bytes.Equal(subReq.NodeId, entry.nodeID) {
		return nil, nil, 0, connect.NewError(connect.CodePermissionDenied, errors.New("node_id mismatch"))
	}
	return entry, &subReq, ef.Seq, nil
}

func (s *ControlServer) checkStandbyFreshness() error {
	if s.cfg.Freshness == nil || s.cfg.ReplicaSnapshot == nil || s.cfg.ReplicaMetrics == nil {
		return nil
	}
	isPrimary := s.cfg.IsPrimary != nil && s.cfg.IsPrimary()
	if !s.cfg.Freshness.IsFresh(s.cfg.ReplicaSnapshot(), s.cfg.ReplicaMetrics(), s.cfg.Freshness.NowMono(), isPrimary) {
		return connect.NewError(connect.CodeUnavailable, ErrStaleStandby)
	}
	return nil
}

func (c *syncStreamConn) sendDelta(d *v1alpha1.MeshDelta) error {
	raw, merr := d.MarshalVT()
	if merr != nil {
		return merr
	}
	defer clear(raw)
	frame, serr := c.sc.Seal(raw)
	if serr != nil {
		return serr
	}
	return c.stream.Send(&v1alpha1.EncryptedEnvelope{
		SessionId:  frame.SessionID[:],
		Seq:        frame.Seq,
		Ciphertext: frame.Ciphertext,
	})
}

func (c *syncStreamConn) sendFullResync(send bool) error {
	snap := c.server.cfg.StateMachine.MeshSnapshot(c.meshID)
	full, err := c.server.buildFullMeshDelta(c.meshID, c.viewerNodeID, snap, c.knownPeers)
	if err != nil {
		return err
	}
	if !send {
		return nil
	}
	return c.sendDelta(full)
}

func (c *syncStreamConn) sendIncrementalDelta(delta *statemachine.MeshDelta) error {
	wireDelta, err := c.server.buildIncrementalDelta(delta, c.viewerNodeID, c.knownPeers)
	if err != nil || wireDelta == nil {
		return err
	}
	return c.sendDelta(wireDelta)
}

func (c *syncStreamConn) run(ctx context.Context, lastSeenRevision uint64) error {
	cur, evicted := c.dc.CursorForRevision(lastSeenRevision)
	sendFull := evicted || lastSeenRevision == 0
	if err := c.sendFullResync(sendFull); err != nil {
		return err
	}
	if sendFull {
		cur = c.dc.Cursor()
	}

	for {
		nxt, delta, status := statemachine.NextDelta(cur, ctx.Done())
		switch status {
		case statemachine.DeltaClosed:
			return nil
		case statemachine.DeltaReset, statemachine.DeltaEvicted:
			if err := c.sendFullResync(true); err != nil {
				return err
			}
			cur = c.dc.Cursor()
		case statemachine.DeltaOK:
			if err := c.sendIncrementalDelta(delta); err != nil {
				return err
			}
			cur = nxt
		}
	}
}

func canSeePeer(tbl *statemachine.SelectorClassTable, viewer, peer *v1alpha1.NodeRecord) bool {
	if viewer == nil || peer == nil {
		return false
	}
	if bytes.Equal(viewer.NodeId, peer.NodeId) {
		return true
	}
	if tbl == nil {
		return false
	}
	vc := tbl.ClassForNode(statemachine.NodeClassIdentity{
		NodeID: string(viewer.NodeId),
		Tags:   viewer.Tags,
	})
	pc := tbl.ClassForNode(statemachine.NodeClassIdentity{
		NodeID: string(peer.NodeId),
		Tags:   peer.Tags,
	})
	return tbl.CanSee(vc, pc)
}

func nodeRecordToPeerState(n *v1alpha1.NodeRecord) *v1alpha1.PeerState {
	// Project full control-plane NodeRecord down to the peer-visible PeerState subset.
	var ps v1alpha1.PeerState
	ps.NodeId = n.NodeId
	ps.Hostname = n.Hostname
	ps.Cert = n.Cert
	ps.Endpoints = n.Endpoints
	return &ps
}

func (s *ControlServer) buildFullMeshDelta(
	meshID string,
	viewerNodeID []byte,
	snap *statemachine.MeshReadSnapshot,
	knownPeers map[string]struct{},
) (*v1alpha1.MeshDelta, error) {
	viewer := s.cfg.StateMachine.NodeRecord(meshID, viewerNodeID)
	if viewer == nil || viewer.Revoked || !viewer.Approved {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("subscriber node not active"))
	}
	var tbl *statemachine.SelectorClassTable
	if snap != nil {
		tbl = snap.PolicyClasses
	}
	meta := s.cfg.StateMachine.MeshMeta(meshID)
	nodes := s.cfg.StateMachine.ActiveNodes(meshID)
	d := &v1alpha1.MeshDelta{
		MeshId:     meshID,
		FullResync: true,
	}
	if snap != nil {
		d.MeshRevision = snap.Revision
		for _, bv := range snap.BucketVersions {
			d.BucketVersions = append(d.BucketVersions, &v1alpha1.BucketVersion{
				Bucket:               uint32(bv.Key.Bucket()),
				LastModifiedRevision: bv.Revision,
			})
		}
	}
	if meta != nil {
		d.TrustBundle = meta.TrustBundle.CloneVT()
		d.PolicyEpoch = meta.SealedPolicy.CloneVT()
		d.Crl = meta.LatestCrl.CloneVT()
		if meta.Profile != nil {
			d.Relays = meta.Profile.BootstrapRelays
		}
	}
	clear(knownPeers)
	for _, n := range nodes {
		if !canSeePeer(tbl, viewer, n) {
			continue
		}
		knownPeers[string(n.NodeId)] = struct{}{}
		d.NodesAdded = append(d.NodesAdded, nodeRecordToPeerState(n))
	}
	return d, nil
}

type incrementalDeltaBuilder struct {
	server      *ControlServer
	meshID      string
	tbl         *statemachine.SelectorClassTable
	viewer      *v1alpha1.NodeRecord
	activeNodes []*v1alpha1.NodeRecord
	nodesByID   map[string]*v1alpha1.NodeRecord
	knownPeers  map[string]struct{}
	delta       *v1alpha1.MeshDelta
}

func (s *ControlServer) buildIncrementalDelta(
	delta *statemachine.MeshDelta,
	viewerNodeID []byte,
	knownPeers map[string]struct{},
) (*v1alpha1.MeshDelta, error) {
	viewer := s.cfg.StateMachine.NodeRecord(delta.MeshID, viewerNodeID)
	if viewer == nil || viewer.Revoked || !viewer.Approved {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("subscriber node revoked or inactive"))
	}
	snap := s.cfg.StateMachine.MeshSnapshot(delta.MeshID)
	var tbl *statemachine.SelectorClassTable
	if snap != nil {
		tbl = snap.PolicyClasses
	}
	d := &v1alpha1.MeshDelta{
		MeshId:       delta.MeshID,
		MeshRevision: delta.Revision,
	}
	for _, bv := range delta.DirtyBuckets {
		d.BucketVersions = append(d.BucketVersions, &v1alpha1.BucketVersion{
			Bucket:               uint32(bv.Key.Bucket()),
			LastModifiedRevision: bv.Revision,
		})
	}
	activeNodes := s.cfg.StateMachine.ActiveNodes(delta.MeshID)
	b := &incrementalDeltaBuilder{
		server:      s,
		meshID:      delta.MeshID,
		tbl:         tbl,
		viewer:      viewer,
		activeNodes: activeNodes,
		nodesByID:   indexActiveNodes(activeNodes),
		knownPeers:  knownPeers,
		delta:       d,
	}

	policyChanged := false
	for _, ev := range delta.Events {
		if b.applyEvent(ev) {
			policyChanged = true
		}
	}
	if policyChanged {
		b.reconcilePolicyVisibility()
	}
	if isMeshDeltaEmpty(d) {
		return nil, nil
	}
	return d, nil
}

func indexActiveNodes(nodes []*v1alpha1.NodeRecord) map[string]*v1alpha1.NodeRecord {
	nodesByID := make(map[string]*v1alpha1.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodesByID[string(n.NodeId)] = n
	}
	return nodesByID
}

func (b *incrementalDeltaBuilder) applyEvent(ev statemachine.DeltaEvent) bool {
	switch ev.Kind {
	case statemachine.DeltaNodeAdded:
		id := string(ev.EntityID)
		if n := b.nodesByID[id]; n != nil && canSeePeer(b.tbl, b.viewer, n) {
			b.knownPeers[id] = struct{}{}
			b.delta.NodesAdded = append(b.delta.NodesAdded, nodeRecordToPeerState(n))
		}
	case statemachine.DeltaNodeUpdated, statemachine.DeltaEndpointsUpdated, statemachine.DeltaCertSealed:
		b.applyNodeUpdate(ev.EntityID)
	case statemachine.DeltaNodeRemoved:
		id := string(ev.EntityID)
		if _, known := b.knownPeers[id]; known {
			delete(b.knownPeers, id)
			b.delta.NodesRemoved = append(b.delta.NodesRemoved, bytes.Clone(ev.EntityID))
		}
	case statemachine.DeltaPolicyUpdated:
		if meta := b.server.cfg.StateMachine.MeshMeta(b.meshID); meta != nil {
			b.delta.PolicyEpoch = meta.SealedPolicy.CloneVT()
		}
		return true
	case statemachine.DeltaCRLUpdated:
		if meta := b.server.cfg.StateMachine.MeshMeta(b.meshID); meta != nil {
			b.delta.Crl = meta.LatestCrl.CloneVT()
		}
	case statemachine.DeltaMeshUpdated:
		if meta := b.server.cfg.StateMachine.MeshMeta(b.meshID); meta != nil {
			b.delta.TrustBundle = meta.TrustBundle.CloneVT()
		}
	}
	return false
}

func (b *incrementalDeltaBuilder) applyNodeUpdate(entityID []byte) {
	id := string(entityID)
	n := b.nodesByID[id]
	if n != nil && canSeePeer(b.tbl, b.viewer, n) {
		if _, known := b.knownPeers[id]; known {
			b.delta.NodesUpdated = append(b.delta.NodesUpdated, nodeRecordToPeerState(n))
			return
		}
		b.knownPeers[id] = struct{}{}
		b.delta.NodesAdded = append(b.delta.NodesAdded, nodeRecordToPeerState(n))
		return
	}
	if _, known := b.knownPeers[id]; known {
		delete(b.knownPeers, id)
		b.delta.NodesRemoved = append(b.delta.NodesRemoved, bytes.Clone(entityID))
	}
}

func (b *incrementalDeltaBuilder) reconcilePolicyVisibility() {
	visibleNow := make(map[string]*v1alpha1.NodeRecord, len(b.activeNodes))
	for _, n := range b.activeNodes {
		if !canSeePeer(b.tbl, b.viewer, n) {
			continue
		}
		id := string(n.NodeId)
		visibleNow[id] = n
		if _, wasKnown := b.knownPeers[id]; !wasKnown {
			b.knownPeers[id] = struct{}{}
			b.delta.NodesAdded = append(b.delta.NodesAdded, nodeRecordToPeerState(n))
		}
	}
	for id := range b.knownPeers {
		if _, stillVisible := visibleNow[id]; !stillVisible {
			delete(b.knownPeers, id)
			b.delta.NodesRemoved = append(b.delta.NodesRemoved, []byte(id))
		}
	}
}

func isMeshDeltaEmpty(d *v1alpha1.MeshDelta) bool {
	return len(d.NodesAdded) == 0 && len(d.NodesUpdated) == 0 && len(d.NodesRemoved) == 0 &&
		d.PolicyEpoch == nil && d.Crl == nil && d.TrustBundle == nil
}
