package statemachine

import (
	"bytes"
	"container/heap"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

const (
	// IdempotencyTTLNs is the 5-minute TTL for Domain 5 idempotency records.
	IdempotencyTTLNs = int64(5 * 60 * 1e9)

	// DefaultLeaseTTLSeconds is the default node lease TTL (24 hours).
	DefaultLeaseTTLSeconds = int64(24 * 3600)

	// UnsealedSpecTTLNs bounds how long unsealed Phase-1 specs remain pending (1 hour).
	UnsealedSpecTTLNs = int64(3600 * 1e9)
)

// worstCaseReplySize computes a conservative upper bound on ControlCommandBatchReply
// encoded bytes so Validate guarantees Commit can never overflow reply.
func worstCaseReplySize(batch *v1alpha1.ControlCommandBatch) int {
	// cluster_op (varint <= 10 + tag) + per-command result envelope
	const perCmdMax = 512
	return 32 + len(batch.Commands)*perCmdMax
}

// canonicalizeStrings returns a sorted, deduplicated copy of in.
func canonicalizeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	w := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[w-1] {
			out[w] = out[i]
			w++
		}
	}
	return out[:w]
}

// canonicalizeRoutes returns a deterministically sorted copy of routes.
func canonicalizeRoutes(in []*v1alpha1.ApprovedRoute) []*v1alpha1.ApprovedRoute {
	if len(in) == 0 {
		return nil
	}
	out := make([]*v1alpha1.ApprovedRoute, len(in))
	for i, r := range in {
		out[i] = r.CloneVT()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Cidr != out[j].Cidr {
			return out[i].Cidr < out[j].Cidr
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].ZoneName != out[j].ZoneName {
			return out[i].ZoneName < out[j].ZoneName
		}
		return out[i].Priority < out[j].Priority
	})
	return out
}

// deriveULAPrefix computes the RFC 4193 cryptographic IPv6 ULA /48 prefix:
// "fd" || SHA-512("ivmesh-ula-v1" || rootPubKey || meshID)[0:5] || "::/48".
func deriveULAPrefix(rootPubKey []byte, meshID string) netip.Prefix {
	h := sha512.New()
	h.Write([]byte("ivmesh-ula-v1"))
	h.Write(rootPubKey)
	h.Write([]byte(meshID))
	sum := h.Sum(nil)
	var b [16]byte
	b[0] = 0xfd
	copy(b[1:6], sum[0:5])
	return netip.PrefixFrom(netip.AddrFrom16(b), 48)
}

// ipv4UsableRange returns the first usable host offset (.2, reserving .0 network
// and .1 MagicDNS) and the count of usable host offsets before broadcast.
func ipv4UsableRange(prefix netip.Prefix) (minHost, usable uint32, ok bool) {
	if !prefix.Addr().Is4() {
		return 0, 0, false
	}
	bits := prefix.Bits()
	if bits < 1 || bits > 30 {
		return 0, 0, false
	}
	hostBits := 32 - bits
	maxHost := uint32(1)<<hostBits - 1
	const firstHost uint32 = 2
	if maxHost <= firstHost {
		return 0, 0, false
	}
	return firstHost, maxHost - firstHost, true
}

// ipv4At returns the IPv4 address at host offset cursor inside prefix.
func ipv4At(prefix netip.Prefix, cursor uint32) (netip.Addr, bool) {
	if !prefix.Addr().Is4() {
		return netip.Addr{}, false
	}
	bits := prefix.Bits()
	if bits < 1 || bits > 30 {
		return netip.Addr{}, false
	}
	hostBits := 32 - bits
	maxHost := uint32(1)<<hostBits - 1
	if cursor >= maxHost {
		return netip.Addr{}, false
	}
	base := prefix.Masked().Addr().As4()
	baseU := binary.BigEndian.Uint32(base[:])
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], baseU+cursor)
	return netip.AddrFrom4(out), true
}

// ipv6At returns the IPv6 address at host offset inside /48 prefix.
func ipv6At(prefix netip.Prefix, offset uint64) (netip.Addr, bool) {
	if !prefix.Addr().Is6() || offset == 0 {
		return netip.Addr{}, false
	}
	base := prefix.Masked().Addr().As16()
	binary.BigEndian.PutUint64(base[8:16], offset)
	return netip.AddrFrom16(base), true
}

// parseMeshIPv4Prefix returns the mesh's IPv4 prefix (or invalid if IPv6-only).
func parseMeshIPv4Prefix(profile *v1alpha1.MeshProfileSpec) (netip.Prefix, bool) {
	if profile == nil {
		p, _ := netip.ParsePrefix(v1alpha1.DefaultIPv4CIDR)
		return p.Masked(), true
	}
	if profile.Ipv4Cidr == "" {
		if profile.Ipv6Enabled && profile.Ipv6UlaPrefix != "" {
			return netip.Prefix{}, false
		}
		p, _ := netip.ParsePrefix(v1alpha1.DefaultIPv4CIDR)
		return p.Masked(), true
	}
	p, err := netip.ParsePrefix(profile.Ipv4Cidr)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// parseMeshIPv6Prefix returns the mesh's IPv6 ULA /48 prefix.
func parseMeshIPv6Prefix(profile *v1alpha1.MeshProfileSpec, tb *v1alpha1.SignedReplicaTrustBundle, meshID string) (netip.Prefix, bool) {
	if profile != nil && profile.StrictCamouflage {
		return netip.Prefix{}, false
	}
	if profile != nil && profile.Ipv6UlaPrefix != "" {
		p, err := netip.ParsePrefix(profile.Ipv6UlaPrefix)
		if err == nil && p.Addr().Is6() {
			return p.Masked(), true
		}
	}
	var rootPub []byte
	if tb != nil && len(tb.BodyBytes) > 0 {
		var body v1alpha1.ReplicaTrustBundleBody
		if err := body.UnmarshalVT(tb.BodyBytes); err == nil {
			rootPub = body.RootPublicKey
		}
	}
	return deriveULAPrefix(rootPub, meshID), true
}

// verifyReplicaSignature verifies qs against the active voting replicas in tb.
func verifyReplicaSignature(tb *v1alpha1.SignedReplicaTrustBundle, digest []byte, qs *v1alpha1.QuorumSignature, nowUnix int64) (requiredQuorum uint32, err error) {
	if tb == nil || qs == nil || len(tb.BodyBytes) == 0 {
		return 0, errors.New("missing trust bundle or signature")
	}
	var body v1alpha1.ReplicaTrustBundleBody
	if err := body.UnmarshalVT(tb.BodyBytes); err != nil {
		return 0, fmt.Errorf("invalid trust bundle body: %w", err)
	}
	if body.RequiredQuorum == 0 {
		return 0, errors.New("invalid required quorum 0")
	}
	rc, found := findVotingReplicaCert(body.ActiveVotingReplicaCerts, qs.SignerReplicaId)
	if !found {
		return 0, errors.New("signer replica not in active voting set")
	}
	if err := verifyReplicaCertSignature(rc, digest, qs, nowUnix); err != nil {
		return 0, err
	}
	return body.RequiredQuorum, nil
}

func findVotingReplicaCert(certs []*v1alpha1.SignedReplicaCert, signerID []byte) (*v1alpha1.ReplicaCertBody, bool) {
	for _, rcSigned := range certs {
		if rcSigned == nil || len(rcSigned.BodyBytes) == 0 {
			continue
		}
		var rc v1alpha1.ReplicaCertBody
		if err := rc.UnmarshalVT(rcSigned.BodyBytes); err != nil {
			continue
		}
		if bytes.Equal(rc.ReplicaId, signerID) {
			return &rc, true
		}
	}
	return nil, false
}

func verifyReplicaCertSignature(rc *v1alpha1.ReplicaCertBody, digest []byte, qs *v1alpha1.QuorumSignature, nowUnix int64) error {
	if !rc.CanSignCa {
		return errors.New("replica lacks can_sign_ca")
	}
	if nowUnix > 0 && (nowUnix < rc.NotBeforeUnix || nowUnix > rc.NotAfterUnix) {
		return errors.New("replica signing cert expired")
	}
	if rc.SignSuiteId != qs.SignSuiteId {
		return errors.New("signature suite mismatch")
	}
	s, err := sign.Lookup(uint16(rc.SignSuiteId))
	if err != nil {
		return err
	}
	if !s.Verify(rc.PublicKey, digest, qs.Signature) {
		return errors.New("signature verification failed")
	}
	return nil
}

// stripPolicy removes CLI test assertions before consensus admission.
func stripPolicy(spec *v1alpha1.MeshPolicySpec) *v1alpha1.MeshPolicySpec {
	if spec == nil {
		return nil
	}
	return config.StripPolicySpecAssertions(spec.CloneVT())
}

// compileACLFromPolicy converts a MeshPolicySpec and node list into an immutable SelectorClassTable.
func compileACLFromPolicy(rev uint64, spec *v1alpha1.MeshPolicySpec, nodes []*v1alpha1.NodeRecord) *SelectorClassTable {
	defaultAllow := false
	var rules []ACLRuleSpec
	if spec != nil {
		defaultAllow = spec.DefaultAction == "allow"
		rules = make([]ACLRuleSpec, 0, len(spec.Rules))
		for _, r := range spec.Rules {
			if r == nil {
				continue
			}
			rules = append(rules, ACLRuleSpec{
				ID:           r.Id,
				SrcSelectors: r.Src,
				DstSelectors: r.Dst,
				Allow:        r.Action == "allow",
			})
		}
	}
	identities := make([]NodeClassIdentity, 0, len(nodes))
	for _, n := range nodes {
		if n == nil || n.Revoked || !n.Approved {
			continue
		}
		identities = append(identities, NodeClassIdentity{
			NodeID: string(n.NodeId),
			Tags:   n.Tags,
		})
	}
	return CompileSelectorClassTable(rev, defaultAllow, rules, identities)
}

// Expiry min-heap (in-memory secondary index rebuilt on StartOpen).

type expiryKind uint8

const (
	expiryNode expiryKind = iota + 1
	expiryPreAuth
	expiryIdempotency
	expiryCRL
	expiryUnsealedSpec
)

type expiryItem struct {
	expiresAtNano int64
	meshSlot      uint32
	kind          expiryKind
	key           string // entity key (nodeID / keyHash / clientRequestID / serial)
}

type expiryMinHeap []expiryItem

func (h expiryMinHeap) Len() int { return len(h) }
func (h expiryMinHeap) Less(i, j int) bool {
	if h[i].expiresAtNano != h[j].expiresAtNano {
		return h[i].expiresAtNano < h[j].expiresAtNano
	}
	if h[i].meshSlot != h[j].meshSlot {
		return h[i].meshSlot < h[j].meshSlot
	}
	if h[i].kind != h[j].kind {
		return h[i].kind < h[j].kind
	}
	return h[i].key < h[j].key
}
func (h expiryMinHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *expiryMinHeap) Push(x any)   { *h = append(*h, x.(expiryItem)) }
func (h *expiryMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

func (h *expiryMinHeap) pushItem(item expiryItem) {
	if item.expiresAtNano <= 0 {
		return
	}
	heap.Push(h, item)
}

func (h *expiryMinHeap) peekNano() uint64 {
	if len(*h) == 0 {
		return 0
	}
	v := (*h)[0].expiresAtNano
	if v <= 0 {
		return 0
	}
	return uint64(v)
}

// bucketRecordsSize computes 4 + SizeVT() for canonical shard payload sizing.
func bucketEncodedSize(p *v1alpha1.ShardPayload) int {
	if p == nil {
		return 4
	}
	return 4 + p.SizeVT()
}

// unsealedSpecKey produces a deterministic unique key for an UnsealedSpec.
func unsealedSpecKey(kind v1alpha1.SignatureTargetKind, targetID []byte, serialOrEpoch uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], serialOrEpoch)
	return string([]byte{byte(kind)}) + string(buf[:]) + string(targetID)
}

// NodeEndpointsSignBytes returns the domain-separated SHA-512 digest signed by
// a node's identity key for SignedNodeEndpoints.
func NodeEndpointsSignBytes(bodyBytes []byte) []byte {
	d := cert.NodeEndpointsProtoSignDigest(bodyBytes)
	return d[:]
}

type endpointVerifyInput struct {
	meshID          string
	nodeID          []byte
	identitySuiteID uint32
	identityPubKey  []byte
	ep              *v1alpha1.SignedNodeEndpoints
	tsNano          uint64
	prev            *v1alpha1.SignedNodeEndpoints
}

// verifySignedNodeEndpoints verifies a self-signed SignedNodeEndpoints payload
// against the node's identity suite/public key, mesh/node IDs, expiry, and
// optional previous monotonic sequence number.
func verifySignedNodeEndpoints(in endpointVerifyInput) (v1alpha1.CommandStatus, string) {
	if in.ep == nil || len(in.ep.BodyBytes) == 0 || len(in.ep.Signature) == 0 {
		return v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "signed endpoints body and signature required"
	}
	if st, msg := verifyEndpointsBody(in); st != v1alpha1.CommandStatus_COMMAND_STATUS_OK {
		return st, msg
	}
	return verifyEndpointsSignature(in)
}

func verifyEndpointsBody(in endpointVerifyInput) (v1alpha1.CommandStatus, string) {
	var eb v1alpha1.NodeEndpointsBody
	if err := eb.UnmarshalVT(in.ep.BodyBytes); err != nil {
		return v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "invalid endpoints body"
	}
	if eb.MeshId != in.meshID || !bytes.Equal(eb.NodeId, in.nodeID) {
		return v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, "endpoints body mesh_id/node_id mismatch"
	}
	if eb.Seq == 0 {
		return v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "endpoints seq must be >= 1"
	}
	if eb.ExpiresAtUnix <= 0 {
		return v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "endpoints expires_at_unix required"
	}
	if in.tsNano > 0 && int64(in.tsNano/1e9) > eb.ExpiresAtUnix {
		return v1alpha1.CommandStatus_COMMAND_STATUS_EXPIRED, "endpoints expired"
	}
	if isEndpointsSeqStale(in.prev, eb.Seq) {
		return v1alpha1.CommandStatus_COMMAND_STATUS_CONFLICT, "stale endpoints seq"
	}
	return v1alpha1.CommandStatus_COMMAND_STATUS_OK, ""
}

func isEndpointsSeqStale(prev *v1alpha1.SignedNodeEndpoints, seq uint64) bool {
	if prev == nil || len(prev.BodyBytes) == 0 {
		return false
	}
	var prevEB v1alpha1.NodeEndpointsBody
	return prevEB.UnmarshalVT(prev.BodyBytes) == nil && prevEB.Seq > 0 && seq <= prevEB.Seq
}

func verifyEndpointsSignature(in endpointVerifyInput) (v1alpha1.CommandStatus, string) {
	if len(in.identityPubKey) == 0 {
		return v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, "node has no registered identity public key"
	}
	if in.ep.SignSuiteId != in.identitySuiteID {
		return v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, "endpoints sign suite mismatch"
	}
	s, err := sign.Lookup(uint16(in.identitySuiteID))
	if err != nil {
		return v1alpha1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "unsupported endpoints sign suite"
	}
	if !s.Verify(in.identityPubKey, NodeEndpointsSignBytes(in.ep.BodyBytes), in.ep.Signature) {
		return v1alpha1.CommandStatus_COMMAND_STATUS_UNAUTHORIZED, "endpoints signature verification failed"
	}
	return v1alpha1.CommandStatus_COMMAND_STATUS_OK, ""
}

// sha512Bytes computes the SHA-512 digest of b.
func sha512Bytes(b []byte) []byte {
	sum := sha512.Sum512(b)
	return sum[:]
}

// compareStrings compares two strings lexicographically.
func compareStrings(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// encodeShardPayload serializes p via vtprotobuf.
func encodeShardPayload(p *v1alpha1.ShardPayload) ([]byte, error) {
	if p == nil {
		return nil, errors.New("statemachine: nil ShardPayload")
	}
	return p.MarshalVT()
}

// decodeShardPayload parses a canonical ShardPayload via vtprotobuf.
func decodeShardPayload(raw []byte) (*v1alpha1.ShardPayload, error) {
	p := &v1alpha1.ShardPayload{}
	if err := p.UnmarshalVT(raw); err != nil {
		return nil, err
	}
	return p, nil
}
