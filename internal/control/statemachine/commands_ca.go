package statemachine

import (
	"bytes"
	"sort"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"z.gfire.dev/supervsr/replication/protocol"
)

// Two-phase quorum CA signing commands.

func (sm *StateMachine) applyCertSpecCommitLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.CertSpecCommitCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || cmd.CertBody == nil || len(cmd.CertBody.NodeId) != 16 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid cert spec"), 0, nil, nil
	}
	if cmd.CertBody.MeshId != "" && cmd.CertBody.MeshId != meshID {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "cert body mesh_id mismatch"), 0, nil, nil
	}
	if cmd.CertBody.Serial == 0 && len(cmd.DigestSha512) > 0 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "digest_sha512 cannot be pre-supplied when serial is auto-assigned"), 0, nil, nil
	}
	rev := sm.nextBatchRevisionLocked(slot, op)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	cb := cmd.CertBody.CloneVT()
	if cb.MeshId == "" {
		cb.MeshId = meshID
	}
	if cb.Serial == 0 {
		cb.Serial = mMeta.NextCertSerial
		mMeta.NextCertSerial++
	}
	bodyBytes, err := cb.MarshalVT()
	if err != nil {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "marshal cert body failed"), 0, nil, nil
	}
	digestArr := cert.NodeCertProtoSignDigest(bodyBytes)
	digest := digestArr[:]
	if len(cmd.DigestSha512) > 0 && !bytes.Equal(cmd.DigestSha512, digest) {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "digest mismatch"), 0, nil, nil
	}
	exp := int64(tsNano) + UnsealedSpecTTLNs
	spec := &v1alpha1.UnsealedSpec{
		Kind:          v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT,
		TargetId:      bytes.Clone(cb.NodeId),
		SerialOrEpoch: cb.Serial,
		MeshRevision:  rev,
		BodyBytes:     bodyBytes,
		DigestSha512:  bytes.Clone(digest),
		ExpiresAtNano: exp,
	}
	mMeta.UnsealedSpecs = append(mMeta.UnsealedSpecs, spec)
	sortUnsealedSpecs(mMeta.UnsealedSpecs)
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: exp,
		meshSlot:      slot,
		kind:          expiryUnsealedSpec,
		key:           unsealedSpecKey(spec.Kind, spec.TargetId, spec.SerialOrEpoch),
	})
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          rev,
		NodeId:                bytes.Clone(cb.NodeId),
		AssignedSerialOrEpoch: cb.Serial,
		Sealed:                false,
	}, slot, nil, nil
}

func (sm *StateMachine) applyEpochOpenLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.EpochOpenCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.BodyBytes) == 0 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid epoch spec"), 0, nil, nil
	}
	kind, digest, errRes := validateEpochOpenBody(meshID, cmd)
	if errRes != nil {
		return errRes, 0, nil, nil
	}
	if len(cmd.DigestSha512) > 0 && !bytes.Equal(cmd.DigestSha512, digest) {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "digest mismatch"), 0, nil, nil
	}
	rev := sm.nextBatchRevisionLocked(slot, op)
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	exp := int64(tsNano) + UnsealedSpecTTLNs
	spec := &v1alpha1.UnsealedSpec{
		Kind:          kind,
		SerialOrEpoch: cmd.Epoch,
		MeshRevision:  rev,
		BodyBytes:     bytes.Clone(cmd.BodyBytes),
		DigestSha512:  digest,
		ExpiresAtNano: exp,
	}
	mMeta.UnsealedSpecs = append(mMeta.UnsealedSpecs, spec)
	sortUnsealedSpecs(mMeta.UnsealedSpecs)
	sm.expiries.pushItem(expiryItem{
		expiresAtNano: exp,
		meshSlot:      slot,
		kind:          expiryUnsealedSpec,
		key:           unsealedSpecKey(spec.Kind, spec.TargetId, spec.SerialOrEpoch),
	})
	return &v1alpha1.ControlCommandResult{
		Status:                v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision:          rev,
		AssignedSerialOrEpoch: cmd.Epoch,
		Sealed:                false,
	}, slot, nil, nil
}

func validateEpochOpenBody(meshID string, cmd *v1alpha1.EpochOpenCmd) (v1alpha1.SignatureTargetKind, []byte, *v1alpha1.ControlCommandResult) {
	switch cmd.Kind {
	case v1alpha1.EpochKind_EPOCH_KIND_POLICY:
		var pb v1alpha1.PolicyEpochBody
		if err := pb.UnmarshalVT(cmd.BodyBytes); err != nil {
			return 0, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid policy epoch body")
		}
		if pb.MeshId != meshID {
			return 0, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "policy epoch mesh_id mismatch")
		}
		d := cert.PolicyEpochProtoSignDigest(cmd.BodyBytes)
		return v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_POLICY_EPOCH, bytes.Clone(d[:]), nil
	case v1alpha1.EpochKind_EPOCH_KIND_CRL:
		var cb v1alpha1.CRLBody
		if err := cb.UnmarshalVT(cmd.BodyBytes); err != nil {
			return 0, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid crl body")
		}
		if cb.MeshId != meshID {
			return 0, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "crl body mesh_id mismatch")
		}
		d := cert.CRLProtoSignDigest(cmd.BodyBytes)
		return v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_CRL, bytes.Clone(d[:]), nil
	default:
		return 0, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "unknown epoch kind")
	}
}

func (sm *StateMachine) applySignatureInstallBatchLocked(
	op protocol.Op,
	tsNano uint64,
	meshID string,
	cmd *v1alpha1.SignatureInstallBatchCmd,
) (*v1alpha1.ControlCommandResult, uint32, []DeltaEvent, []ShardKey) {
	slot, ok := sm.meshIDToSlot[meshID]
	if !ok {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_NOT_FOUND, "mesh not found"), 0, nil, nil
	}
	if cmd == nil || len(cmd.Items) == 0 {
		return errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "empty signature batch"), 0, nil, nil
	}
	mMeta := sm.mutableMeshMetaLocked(slot, op)
	nowUnix := int64(tsNano / 1e9)
	var events []DeltaEvent
	var touched []ShardKey
	anySealed := false

	for _, item := range cmd.Items {
		sealed, ev, tk, errRes := sm.applySignatureItemLocked(op, slot, meshID, mMeta, nowUnix, item)
		if errRes != nil {
			return errRes, 0, nil, nil
		}
		if sealed {
			anySealed = true
		}
		if ev != nil {
			events = append(events, *ev)
		}
		if tk != nil {
			touched = append(touched, *tk)
		}
	}
	return &v1alpha1.ControlCommandResult{
		Status:       v1alpha1.CommandStatus_COMMAND_STATUS_OK,
		MeshRevision: mMeta.MeshRevision,
		Sealed:       anySealed,
	}, slot, events, touched
}

func (sm *StateMachine) applySignatureItemLocked(
	op protocol.Op,
	slot uint32,
	meshID string,
	mMeta *v1alpha1.MeshMetaAndPolicyShard,
	nowUnix int64,
	item *v1alpha1.SignatureInstallItem,
) (bool, *DeltaEvent, *ShardKey, *v1alpha1.ControlCommandResult) {
	if item == nil || item.Signature == nil {
		return false, nil, nil, nil
	}
	idx := findUnsealedSpecIndex(mMeta.UnsealedSpecs, item)
	if idx < 0 {
		// Already sealed or expired: late vote treated as no-op.
		return false, nil, nil, nil
	}
	spec := mMeta.UnsealedSpecs[idx]
	if len(item.DigestSha512) > 0 && !bytes.Equal(spec.DigestSha512, item.DigestSha512) {
		return false, nil, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "signature digest mismatch")
	}
	qr, err := verifyReplicaSignature(mMeta.TrustBundle, spec.DigestSha512, item.Signature, nowUnix)
	if err != nil {
		return false, nil, nil, errResult(v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, err.Error())
	}
	if hasReplicaSignature(spec.Signatures, item.Signature.SignerReplicaId) || uint32(len(spec.Signatures)) >= qr {
		return false, nil, nil, nil
	}
	spec.Signatures = append(spec.Signatures, item.Signature.CloneVT())
	sort.Slice(spec.Signatures, func(i, j int) bool {
		return bytes.Compare(spec.Signatures[i].SignerReplicaId, spec.Signatures[j].SignerReplicaId) < 0
	})
	if uint32(len(spec.Signatures)) < qr {
		return false, nil, nil, nil
	}
	ev, tk := sm.sealSpecLocked(op, slot, meshID, mMeta, spec)
	mMeta.UnsealedSpecs = append(mMeta.UnsealedSpecs[:idx], mMeta.UnsealedSpecs[idx+1:]...)
	return true, ev, tk, nil
}

func findUnsealedSpecIndex(specs []*v1alpha1.UnsealedSpec, item *v1alpha1.SignatureInstallItem) int {
	for i, sp := range specs {
		if sp.Kind == item.Kind && sp.SerialOrEpoch == item.TargetEpochOrSerial && bytes.Equal(sp.TargetId, item.TargetId) {
			return i
		}
	}
	return -1
}

func hasReplicaSignature(sigs []*v1alpha1.QuorumSignature, replicaID []byte) bool {
	for _, existing := range sigs {
		if bytes.Equal(existing.SignerReplicaId, replicaID) {
			return true
		}
	}
	return false
}

func (sm *StateMachine) sealSpecLocked(
	op protocol.Op,
	slot uint32,
	meshID string,
	mMeta *v1alpha1.MeshMetaAndPolicyShard,
	spec *v1alpha1.UnsealedSpec,
) (*DeltaEvent, *ShardKey) {
	rev := sm.nextBatchRevisionLocked(slot, op)
	switch spec.Kind {
	case v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_NODE_CERT:
		return sm.sealNodeCertSpecLocked(op, slot, meshID, spec, rev)
	case v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_POLICY_EPOCH:
		mMeta.SealedPolicy = &v1alpha1.SignedPolicyEpoch{
			BodyBytes:        bytes.Clone(spec.BodyBytes),
			QuorumSignatures: spec.Signatures,
		}
		mMeta.CurrentPolicyEpoch = spec.SerialOrEpoch
		return &DeltaEvent{Kind: DeltaPolicyUpdated}, nil
	case v1alpha1.SignatureTargetKind_SIGNATURE_TARGET_KIND_CRL:
		mMeta.LatestCrl = &v1alpha1.SignedCRL{
			BodyBytes:        bytes.Clone(spec.BodyBytes),
			QuorumSignatures: spec.Signatures,
		}
		mMeta.CurrentCrlEpoch = spec.SerialOrEpoch
		return &DeltaEvent{Kind: DeltaCRLUpdated}, nil
	default:
		return nil, nil
	}
}

func (sm *StateMachine) sealNodeCertSpecLocked(
	op protocol.Op,
	slot uint32,
	meshID string,
	spec *v1alpha1.UnsealedSpec,
	rev uint64,
) (*DeltaEvent, *ShardKey) {
	rt := sm.ensureMeshRuntimeLocked(slot, meshID)
	bucket, _ := rt.dirs[DomainNodes].LookupKey(spec.TargetId)
	sk := MakeShardKey(DomainNodes, slot, bucket)
	if sm.findNodeInShardLocked(sk, spec.TargetId) == nil {
		return nil, nil
	}
	sm.updateNodeRecordInShardLocked(sk, op, spec.TargetId, rev, func(n *v1alpha1.NodeRecord) {
		n.Cert = &v1alpha1.SignedNodeCert{
			BodyBytes:        bytes.Clone(spec.BodyBytes),
			QuorumSignatures: spec.Signatures,
		}
	})
	ev := DeltaEvent{Kind: DeltaCertSealed, EntityID: bytes.Clone(spec.TargetId), BucketShardKey: sk}
	return &ev, &sk
}

func sortUnsealedSpecs(specs []*v1alpha1.UnsealedSpec) {
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].Kind != specs[j].Kind {
			return specs[i].Kind < specs[j].Kind
		}
		if specs[i].SerialOrEpoch != specs[j].SerialOrEpoch {
			return specs[i].SerialOrEpoch < specs[j].SerialOrEpoch
		}
		return bytes.Compare(specs[i].TargetId, specs[j].TargetId) < 0
	})
}
