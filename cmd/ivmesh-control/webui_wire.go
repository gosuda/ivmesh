package main

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/server"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"z.gfire.dev/supervsr/replication"
	"z.gfire.dev/supervsr/replication/protocol"
)

func (rt *controlRuntime) attachAdminWebUICallbacks(cfg *server.AdminWebUIConfig) {
	cfg.OverviewProvider = rt.buildAdminOverview
	cfg.OnCreatePreAuth = rt.handleAdminCreatePreAuth
	cfg.OnNodeDecision = rt.handleAdminNodeDecision
	// OIDC runtime discovery/JWKS verification is intentionally out of scope here;
	// fail closed rather than silently accepting credentials.
	cfg.OnUpdateOIDC = func(_, _ string, secret []byte) error {
		clear(secret)
		return errors.New("OIDC runtime configuration is unsupported in this release")
	}
}

func (rt *controlRuntime) buildAdminOverview() server.AdminOverview {
	snap := rt.replica.Snapshot()
	status := "bootstrapping"
	if snap.Status == replication.StatusNormal {
		status = "healthy"
	} else if snap.Status != 0 {
		status = "degraded"
	}
	primaryIdx := rt.membership.Primary(snap.View)
	totalMembers := int(rt.membership.ActiveCount + rt.membership.StandbyCount)
	quorumReady := 0
	if snap.Status == replication.StatusNormal {
		quorumReady = int(rt.membership.ActiveCount)
	}

	var auditEvents, auditDropped uint64
	auditMode := "noop"
	if rt.spec.Audit != nil && rt.spec.Audit.Mode != "" {
		auditMode = rt.spec.Audit.Mode
	}
	if rt.asyncAudit != nil {
		auditEvents = rt.asyncAudit.WrittenEvents()
		auditDropped = rt.asyncAudit.DroppedEvents()
	}

	ov := server.AdminOverview{
		Cluster: server.AdminClusterHealth{
			ClusterID:     fmt.Sprintf("cluster-%d", rt.spec.ClusterId),
			Status:        status,
			PrimaryID:     fmt.Sprintf("replica-%d", primaryIdx),
			QuorumReady:   quorumReady,
			QuorumTotal:   totalMembers,
			View:          uint64(snap.View),
			CommitOp:      uint64(rt.sm.LastOp()),
			AuditSink:     auditMode,
			AuditEvents:   auditEvents,
			AuditDropped:  auditDropped,
			RootCAOffline: true,
		},
		Replicas: rt.buildAdminReplicas(snap, primaryIdx),
	}

	meshes := rt.sm.ListMeshes()
	for _, meta := range meshes {
		ov.Cluster.PolicyEpoch = max(ov.Cluster.PolicyEpoch, meta.CurrentPolicyEpoch)
		rt.appendAdminMeshSnapshot(&ov, meta)
	}
	return ov
}

func (rt *controlRuntime) buildAdminReplicas(snap replication.ReplicaSnapshot, primaryIdx protocol.ReplicaIndex) []server.AdminReplicaInfo {
	if len(rt.spec.Replicas) <= 1 {
		role := "primary"
		if rt.spec.IsStandby {
			role = "standby"
		}
		return []server.AdminReplicaInfo{{
			ReplicaID: string(rt.id.replicaID),
			Role:      role,
			Address:   rt.spec.NodeRpcListenAddr,
			View:      uint64(snap.View),
			CommitOp:  uint64(rt.sm.LastOp()),
			Freshness: "fresh",
		}}
	}
	out := make([]server.AdminReplicaInfo, 0, len(rt.spec.Replicas))
	for _, r := range rt.spec.Replicas {
		if r == nil {
			continue
		}
		role := "backup"
		if r.IsStandby {
			role = "standby"
		} else if protocol.ReplicaIndex(r.ReplicaIndex) == primaryIdx {
			role = "primary"
		}
		rid := string(r.ReplicaId)
		if rid == "" {
			rid = fmt.Sprintf("replica-%d", r.ReplicaIndex)
		}
		out = append(out, server.AdminReplicaInfo{
			ReplicaID: rid,
			Role:      role,
			Address:   r.NodeRpcUrl,
			View:      uint64(snap.View),
			CommitOp:  uint64(rt.sm.LastOp()),
			Freshness: "fresh",
		})
	}
	return out
}

func (rt *controlRuntime) appendAdminMeshSnapshot(ov *server.AdminOverview, meta *v1alpha1.MeshMetaAndPolicyShard) {
	allNodes := rt.sm.ListAllNodes(meta.MeshId)
	activeCount := 0
	pendingCount := 0
	for _, n := range allNodes {
		st := "pending"
		if n.Revoked {
			st = "revoked"
		} else if n.Approved {
			st = "active"
			activeCount++
		} else {
			pendingCount++
		}
		ov.Nodes = append(ov.Nodes, server.AdminNodeInfo{
			NodeID:   hex.EncodeToString(n.NodeId),
			Hostname: n.Hostname,
			MeshID:   meta.MeshId,
			MeshIP:   n.MeshIpv4,
			Tags:     append([]string(nil), n.Tags...),
			Status:   st,
		})
	}

	var v4CIDR, v6CIDR string
	if meta.Profile != nil {
		v4CIDR = meta.Profile.Ipv4Cidr
		v6CIDR = meta.Profile.Ipv6UlaPrefix
	}
	ov.Meshes = append(ov.Meshes, server.AdminMeshInfo{
		MeshID:      meta.MeshId,
		IPv4CIDR:    v4CIDR,
		IPv6CIDR:    v6CIDR,
		ActiveNodes: activeCount,
		Pending:     pendingCount,
		Revision:    meta.MeshRevision,
		CryptoSuite: "P-521+ML-KEM-1024 / ML-DSA-87+Ed448",
	})

	for _, pak := range rt.sm.ListPreAuthKeys(meta.MeshId) {
		fp := sha512.Sum512(pak.KeyHash)
		status := "active"
		if pak.Used && !pak.Reusable {
			status = "used"
		}
		scope := "single-use"
		if pak.Reusable {
			scope = "reusable"
		}
		ov.PreAuthKeys = append(ov.PreAuthKeys, server.AdminPreAuthInfo{
			KeyID:     "pak-" + hex.EncodeToString(fp[:8]),
			MeshID:    meta.MeshId,
			Tags:      strings.Join(pak.Tags, ","),
			Scope:     scope,
			ExpiresAt: time.Unix(0, pak.ExpiresAtNano).UTC().Format(time.RFC3339),
			Status:    status,
		})
	}
}

func (rt *controlRuntime) handleAdminCreatePreAuth(meshID, tagsCSV string, secret []byte) (string, error) {
	defer clear(secret)
	if len(secret) < 16 {
		return "", errors.New("pre-auth key secret must be at least 16 bytes")
	}
	if strings.TrimSpace(meshID) == "" {
		return "", errors.New("meshId is required")
	}
	var tags []string
	for part := range strings.SplitSeq(tagsCSV, ",") {
		t := strings.TrimSpace(part)
		if t != "" {
			tags = append(tags, t)
		}
	}
	sum := sha512.Sum512(secret)
	var reqID [16]byte
	_, _ = rand.Read(reqID[:])
	raw, err := (&v1alpha1.ControlCommandBatch{
		Commands: []*v1alpha1.ControlCommand{{
			ClientRequestId: reqID[:],
			MeshId:          meshID,
			Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
				CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
					KeyHash:       sum[:],
					CreatedBy:     "admin-webui",
					Tags:          tags,
					Reusable:      false,
					ExpiresAtNano: time.Now().Add(24 * time.Hour).UnixNano(),
				},
			},
		}},
	}).MarshalVT()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(rt.ctx, 10*time.Second)
	defer cancel()
	replyBytes, err := rt.submit(ctx, statemachine.OpControlBatch, raw)
	if err != nil {
		return "", err
	}
	var rep v1alpha1.ControlCommandBatchReply
	if err := rep.UnmarshalVT(replyBytes); err != nil {
		return "", err
	}
	if len(rep.Results) == 0 || rep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		return "", errors.New("create pre-auth key rejected by state machine")
	}
	fp := sha512.Sum512(sum[:])
	return "pak-" + hex.EncodeToString(fp[:8]), nil
}

func (rt *controlRuntime) handleAdminNodeDecision(nodeIDHex string, approve bool) error {
	nodeID, err := hex.DecodeString(strings.TrimSpace(nodeIDHex))
	if err != nil || len(nodeID) != 16 {
		return errors.New("invalid 32-character hex nodeId")
	}
	var matchedMesh string
	for _, meta := range rt.sm.ListMeshes() {
		if rt.sm.NodeRecord(meta.MeshId, nodeID) != nil {
			if matchedMesh != "" {
				return errors.New("ambiguous nodeId exists in multiple meshes")
			}
			matchedMesh = meta.MeshId
		}
	}
	if matchedMesh == "" {
		return errors.New("node not found")
	}
	var cmd *v1alpha1.ControlCommand
	if approve {
		cmd = &v1alpha1.ControlCommand{
			MeshId: matchedMesh,
			Body:   &v1alpha1.ControlCommand_ApproveNode{ApproveNode: &v1alpha1.ApproveNodeCmd{NodeId: nodeID}},
		}
	} else {
		cmd = &v1alpha1.ControlCommand{
			MeshId: matchedMesh,
			Body:   &v1alpha1.ControlCommand_RevokeNode{RevokeNode: &v1alpha1.RevokeNodeCmd{NodeId: nodeID, Reason: "admin-rejected"}},
		}
	}
	raw, err := (&v1alpha1.ControlCommandBatch{Commands: []*v1alpha1.ControlCommand{cmd}}).MarshalVT()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(rt.ctx, 10*time.Second)
	defer cancel()
	replyBytes, err := rt.submit(ctx, statemachine.OpControlBatch, raw)
	if err != nil {
		return err
	}
	var rep v1alpha1.ControlCommandBatchReply
	if err := rep.UnmarshalVT(replyBytes); err != nil {
		return err
	}
	if len(rep.Results) == 0 || rep.Results[0].Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		return errors.New("node decision rejected by state machine")
	}
	rt.wakeSigner()
	return nil
}
