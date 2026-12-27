package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

const (
	signerPollInterval = 250 * time.Millisecond
	reconcileInterval  = 5 * time.Second
	signerCooldown     = 2 * time.Second
)

func (rt *controlRuntime) runSignerAndReconcilerLoop() {
	ticker := time.NewTicker(signerPollInterval)
	defer ticker.Stop()

	cooldowns := make(map[string]time.Time)
	var signerSuite sign.Suite
	if !rt.spec.IsStandby {
		var err error
		signerSuite, err = sign.Lookup(rt.id.signSuiteID)
		if err != nil {
			rt.logger.Error("invalid replica signing suite", "err", err)
			return
		}
	}

	var lastReconcile time.Time
	woken := true
	for {
		now := time.Now()
		if rt.isPrimary() && (woken || now.Sub(lastReconcile) >= reconcileInterval) {
			rt.reconcileNodeCertificates(now, cooldowns)
			lastReconcile = now
		}
		if !rt.spec.IsStandby && signerSuite != nil {
			rt.signPendingSpecs(signerSuite, now, cooldowns)
		}
		pruneCooldowns(cooldowns, now)

		woken = false
		select {
		case <-rt.ctx.Done():
			return
		case <-rt.wakeCh:
			woken = true
		case <-ticker.C:
		}
	}
}

func (rt *controlRuntime) reconcileNodeCertificates(now time.Time, cooldowns map[string]time.Time) {
	nowUnix := now.Unix()
	for _, meta := range rt.sm.ListMeshes() {
		rt.reconcileMeshNodeCertificates(meta, now, nowUnix, cooldowns)
	}
}

func (rt *controlRuntime) reconcileMeshNodeCertificates(
	meta *v1alpha1.MeshMetaAndPolicyShard,
	now time.Time,
	nowUnix int64,
	cooldowns map[string]time.Time,
) {
	pendingCerts := indexPendingNodeCertTargets(meta.UnsealedSpecs)
	var cmds []*v1alpha1.ControlCommand
	var submittedKeys []string
	for _, n := range rt.sm.ActiveNodes(meta.MeshId) {
		if n == nil || !n.Approved || n.Revoked || len(n.NodeId) != 16 {
			continue
		}
		if pendingCerts[string(n.NodeId)] || !nodeNeedsCert(n, nowUnix) {
			continue
		}
		cdKey := "reconcile:" + meta.MeshId + ":" + hex.EncodeToString(n.NodeId)
		if until, ok := cooldowns[cdKey]; ok && now.Before(until) {
			continue
		}
		cmds = append(cmds, buildNodeCertCommitCmd(meta, n, nowUnix))
		submittedKeys = append(submittedKeys, cdKey)
		if len(cmds) >= 16 {
			break
		}
	}
	if len(cmds) == 0 {
		return
	}
	raw, err := (&v1alpha1.ControlCommandBatch{Commands: cmds}).MarshalVT()
	if err != nil {
		return
	}
	subCtx, cancel := context.WithTimeout(rt.ctx, 5*time.Second)
	serr := rt.submitSigner(subCtx, statemachine.OpControlBatch, raw)
	cancel()
	if serr == nil {
		for _, k := range submittedKeys {
			cooldowns[k] = now.Add(signerCooldown)
		}
	}
}

func indexPendingNodeCertTargets(specs []*v1alpha1.UnsealedSpec) map[string]bool {
	out := make(map[string]bool)
	for _, sp := range specs {
		if sp != nil && sp.Kind == v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT {
			out[string(sp.TargetId)] = true
		}
	}
	return out
}

func nodeNeedsCert(n *v1alpha1.NodeRecord, nowUnix int64) bool {
	if n.Cert == nil || len(n.Cert.BodyBytes) == 0 || len(n.Cert.QuorumSignatures) == 0 {
		return true
	}
	var cb v1alpha1.NodeCertBody
	if err := cb.UnmarshalVT(n.Cert.BodyBytes); err != nil {
		return true
	}
	if cb.NotAfterUnix <= nowUnix {
		return true
	}
	lifetime := cb.NotAfterUnix - cb.NotBeforeUnix
	if lifetime <= 0 {
		return true
	}
	// Trigger proactive renewal once < 50% of cert lifetime remains.
	return (cb.NotAfterUnix - nowUnix) <= lifetime/2
}

func buildNodeCertCommitCmd(meta *v1alpha1.MeshMetaAndPolicyShard, n *v1alpha1.NodeRecord, nowUnix int64) *v1alpha1.ControlCommand {
	ttl := int64(v1alpha1.DefaultNodeCertTTLSeconds)
	if meta.Profile != nil && meta.Profile.NodeCertTtlSeconds >= v1alpha1.MinNodeCertTTLSeconds {
		ttl = int64(meta.Profile.NodeCertTtlSeconds)
	}
	var rootEpoch uint64
	if meta.TrustBundle != nil && len(meta.TrustBundle.BodyBytes) > 0 {
		var tbBody v1alpha1.ReplicaTrustBundleBody
		if tbBody.UnmarshalVT(meta.TrustBundle.BodyBytes) == nil {
			rootEpoch = tbBody.RootEpoch
		}
	}
	var reqID [16]byte
	_, _ = rand.Read(reqID[:])
	return &v1alpha1.ControlCommand{
		ClientRequestId: reqID[:],
		MeshId:          meta.MeshId,
		Body: &v1alpha1.ControlCommand_CertSpecCommit{
			CertSpecCommit: &v1alpha1.CertSpecCommitCmd{
				CertBody: &v1alpha1.NodeCertBody{
					MeshId:              meta.MeshId,
					NodeId:              bytes.Clone(n.NodeId),
					IdentitySignSuiteId: n.IdentitySignSuiteId,
					IdentityPubKey:      bytes.Clone(n.IdentityPubKey),
					IvnpDestHash:        bytes.Clone(n.IvnpDestHash),
					MeshIpv4:            n.MeshIpv4,
					MeshIpv6:            n.MeshIpv6,
					Tags:                append([]string(nil), n.Tags...),
					ApprovedRoutes:      n.ApprovedRoutes,
					NotBeforeUnix:       nowUnix - 60,
					NotAfterUnix:        nowUnix + ttl,
					Serial:              0, // state machine allocates strictly monotonic NextCertSerial
					RootEpoch:           rootEpoch,
					MeshRevision:        meta.MeshRevision,
				},
			},
		},
	}
}

func (rt *controlRuntime) signPendingSpecs(signerSuite sign.Suite, now time.Time, cooldowns map[string]time.Time) {
	pending := rt.sm.UnsealedSpecs()
	if len(pending) == 0 {
		return
	}
	perMesh := make(map[string][]*v1alpha1.SignatureInstallItem)
	perMeshKeys := make(map[string][]string)

	for _, ps := range pending {
		sp := ps.Spec
		if sp == nil || alreadySignedByReplica(sp.Signatures, rt.id.replicaID) {
			continue
		}
		cdKey := fmt.Sprintf("sign:%s:%d:%d:%x", ps.MeshID, sp.Kind, sp.SerialOrEpoch, sp.TargetId)
		if until, ok := cooldowns[cdKey]; ok && now.Before(until) {
			continue
		}
		sig, err := signerSuite.Sign(rand.Reader, rt.id.privKey, sp.DigestSha512)
		if err != nil {
			continue
		}
		perMesh[ps.MeshID] = append(perMesh[ps.MeshID], &v1alpha1.SignatureInstallItem{
			Kind:                sp.Kind,
			TargetId:            bytes.Clone(sp.TargetId),
			TargetEpochOrSerial: sp.SerialOrEpoch,
			DigestSha512:        bytes.Clone(sp.DigestSha512),
			Signature: &v1alpha1.QuorumSignature{
				SignerReplicaId: bytes.Clone(rt.id.replicaID),
				SignSuiteId:     uint32(rt.id.signSuiteID),
				Signature:       sig,
			},
		})
		perMeshKeys[ps.MeshID] = append(perMeshKeys[ps.MeshID], cdKey)
	}

	for meshID, items := range perMesh {
		raw, err := (&v1alpha1.ControlCommandBatch{
			Commands: []*v1alpha1.ControlCommand{{
				MeshId: meshID,
				Body: &v1alpha1.ControlCommand_SignatureInstallBatch{
					SignatureInstallBatch: &v1alpha1.SignatureInstallBatchCmd{Items: items},
				},
			}},
		}).MarshalVT()
		if err != nil {
			continue
		}
		subCtx, cancel := context.WithTimeout(rt.ctx, 5*time.Second)
		serr := rt.submitSigner(subCtx, statemachine.OpControlBatch, raw)
		cancel()
		if serr == nil {
			for _, k := range perMeshKeys[meshID] {
				cooldowns[k] = now.Add(signerCooldown)
			}
		}
	}
}

func alreadySignedByReplica(sigs []*v1alpha1.QuorumSignature, replicaID []byte) bool {
	for _, s := range sigs {
		if s != nil && bytes.Equal(s.SignerReplicaId, replicaID) {
			return true
		}
	}
	return false
}

func pruneCooldowns(m map[string]time.Time, now time.Time) {
	for k, exp := range m {
		if !now.Before(exp) {
			delete(m, k)
		}
	}
}
