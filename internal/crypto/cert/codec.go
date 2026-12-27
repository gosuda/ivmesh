package cert

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"sort"
)

// Deterministic canonical encoding helpers.

type enc struct {
	b bytes.Buffer
}

func (e *enc) u8(v uint8) { e.b.WriteByte(v) }
func (e *enc) boolByte(v bool) {
	if v {
		e.b.WriteByte(1)
	} else {
		e.b.WriteByte(0)
	}
}

func (e *enc) u16(v uint16) {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	e.b.Write(buf[:])
}

func (e *enc) u32(v uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	e.b.Write(buf[:])
}

func (e *enc) u64(v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	e.b.Write(buf[:])
}

func (e *enc) i64(v int64) { e.u64(uint64(v)) }

func (e *enc) bytes(p []byte) {
	e.u32(uint32(len(p)))
	e.b.Write(p)
}

func (e *enc) str(s string) {
	e.u32(uint32(len(s)))
	e.b.WriteString(s)
}

func (e *enc) raw(p []byte) { e.b.Write(p) }

// Signing payloads.

func (rc *ReplicaCert) signingBytes() []byte {
	var e enc
	e.str(domReplicaCert)
	e.str(rc.MeshID)
	e.str(rc.ReplicaID)
	e.u16(rc.SuiteID)
	e.bytes(rc.PubKey)
	e.boolByte(rc.CanSignCA)
	e.i64(rc.NotBefore)
	e.i64(rc.NotAfter)
	e.u64(rc.Serial)
	return e.b.Bytes()
}

func (tb *ReplicaTrustBundle) signingBytes() []byte {
	var e enc
	e.str(domTrustBundle)
	e.u64(tb.RootEpoch)
	e.str(tb.MeshID)
	e.u32(tb.RequiredQuorum)
	e.i64(tb.NotBefore)
	e.i64(tb.NotAfter)
	e.u32(uint32(len(tb.ActiveVotingReplicaCerts)))
	for i := range tb.ActiveVotingReplicaCerts {
		rc := &tb.ActiveVotingReplicaCerts[i]
		e.bytes(rc.signingBytes())
		e.u16(rc.RootSuiteID)
		e.bytes(rc.RootSig)
	}
	e.u32(uint32(len(tb.ActiveStandbyTransportCerts)))
	for i := range tb.ActiveStandbyTransportCerts {
		rc := &tb.ActiveStandbyTransportCerts[i]
		e.bytes(rc.signingBytes())
		e.u16(rc.RootSuiteID)
		e.bytes(rc.RootSig)
	}
	return e.b.Bytes()
}

// SigningBytes returns the canonical byte representation signed by quorum replicas.
func (nc *NodeCert) SigningBytes() []byte {
	var e enc
	e.str(domNodeCert)
	e.str(nc.MeshID)
	e.raw(nc.NodeID[:])
	e.u16(nc.IdentitySuiteID)
	e.bytes(nc.IdentityPubKey)
	e.raw(nc.IVNPDestHash[:])
	e.str(nc.MeshIPv4)
	e.str(nc.MeshIPv6)
	e.u32(uint32(len(nc.Tags)))
	for _, t := range nc.Tags {
		e.str(t)
	}
	e.u32(uint32(len(nc.ApprovedRoutes)))
	for _, r := range nc.ApprovedRoutes {
		e.str(r.CIDR)
		e.u8(r.Kind)
		e.str(r.ZoneName)
		e.boolByte(r.NoSNAT)
		e.u32(r.RoutePriority)
		e.boolByte(r.AllowInteropDowngrade)
	}
	e.i64(nc.NotBefore)
	e.i64(nc.NotAfter)
	e.u64(nc.Serial)
	e.u64(nc.KeyEpoch)
	return e.b.Bytes()
}

// CanonicalBytes serializes the NodeCert including QuorumSigs deterministically
// for use inside handshake and rekey transcripts.
func (nc *NodeCert) CanonicalBytes() []byte {
	var e enc
	if len(nc.rawProtoBody) > 0 {
		e.bytes(nc.rawProtoBody)
	} else {
		e.bytes(nc.SigningBytes())
	}
	sigs := make([]QuorumSignature, len(nc.QuorumSigs))
	copy(sigs, nc.QuorumSigs)
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].SignerReplicaID < sigs[j].SignerReplicaID })
	e.u32(uint32(len(sigs)))
	for _, s := range sigs {
		e.str(s.SignerReplicaID)
		e.u16(s.SuiteID)
		e.bytes(s.Signature)
	}
	return e.b.Bytes()
}

func (ne *NodeEndpoints) signingBytes() []byte {
	var e enc
	e.str(domNodeEndpoints)
	e.str(ne.MeshID)
	e.raw(ne.NodeID[:])
	e.u64(ne.Seq)
	e.i64(ne.ExpiresAt)
	e.raw(ne.IVNPRouterHash[:])
	e.str(ne.IVNPDestB32)
	e.bytes(ne.IVNPRouterInfoWire)
	return e.b.Bytes()
}

// SigningBytes returns the canonical byte representation of the CRL signed by quorum replicas.
func (c *CRL) SigningBytes() []byte {
	var e enc
	e.str(domCRL)
	e.str(c.MeshID)
	e.u64(c.CRLEpoch)
	e.i64(c.IssuedAt)
	e.i64(c.ExpiresAt)
	e.u32(uint32(len(c.RevokedSerials)))
	for _, s := range c.RevokedSerials {
		e.u64(s)
	}
	e.u32(uint32(len(c.RevokedNodeIDs)))
	for i := range c.RevokedNodeIDs {
		e.raw(c.RevokedNodeIDs[i][:])
	}
	return e.b.Bytes()
}

// SummaryDigest returns a SHA-512 summary of the CRL for handshake exchange.
func (c *CRL) SummaryDigest() [32]byte {
	var sum [64]byte
	if len(c.rawProtoBody) > 0 {
		sum = sha512.Sum512(c.rawProtoBody)
	} else {
		sum = sha512.Sum512(c.SigningBytes())
	}
	var out [32]byte
	copy(out[:], sum[:32])
	return out
}

// SigningBytes returns the canonical byte representation of the PolicyEpoch signed by quorum replicas.
func (p *PolicyEpoch) SigningBytes() []byte {
	var e enc
	e.str(domPolicyEpoch)
	e.str(p.MeshID)
	e.u64(p.Epoch)
	e.i64(p.IssuedAt)
	e.raw(p.PolicyHash[:])
	e.bytes(p.PolicyBytes)
	return e.b.Bytes()
}

type dec struct {
	b   []byte
	pos int
}

func (d *dec) rem() int { return len(d.b) - d.pos }

func (d *dec) u8() (uint8, error) {
	if d.rem() < 1 {
		return 0, ErrInvalidEncoding
	}
	v := d.b[d.pos]
	d.pos++
	return v, nil
}

func (d *dec) boolByte() (bool, error) {
	v, err := d.u8()
	if err != nil {
		return false, err
	}
	switch v {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, ErrInvalidEncoding
	}
}

func (d *dec) u16() (uint16, error) {
	if d.rem() < 2 {
		return 0, ErrInvalidEncoding
	}
	v := binary.BigEndian.Uint16(d.b[d.pos : d.pos+2])
	d.pos += 2
	return v, nil
}

func (d *dec) u32() (uint32, error) {
	if d.rem() < 4 {
		return 0, ErrInvalidEncoding
	}
	v := binary.BigEndian.Uint32(d.b[d.pos : d.pos+4])
	d.pos += 4
	return v, nil
}

func (d *dec) u64() (uint64, error) {
	if d.rem() < 8 {
		return 0, ErrInvalidEncoding
	}
	v := binary.BigEndian.Uint64(d.b[d.pos : d.pos+8])
	d.pos += 8
	return v, nil
}

func (d *dec) i64() (int64, error) {
	v, err := d.u64()
	return int64(v), err
}

func (d *dec) raw(n int) ([]byte, error) {
	if n < 0 || d.rem() < n {
		return nil, ErrInvalidEncoding
	}
	out := make([]byte, n)
	copy(out, d.b[d.pos:d.pos+n])
	d.pos += n
	return out, nil
}

func (d *dec) bytes() ([]byte, error) {
	n, err := d.u32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(d.rem()) {
		return nil, ErrInvalidEncoding
	}
	return d.raw(int(n))
}

func (d *dec) str() (string, error) {
	b, err := d.bytes()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (d *dec) decodeTags() ([]string, error) {
	tagCount, err := d.u32()
	if err != nil || tagCount > 4096 {
		return nil, ErrInvalidEncoding
	}
	if tagCount == 0 {
		return nil, nil
	}
	tags := make([]string, tagCount)
	for i := range tagCount {
		s, err := d.str()
		if err != nil {
			return nil, err
		}
		tags[i] = s
	}
	return tags, nil
}

func (d *dec) decodeApprovedRoute() (ApprovedRoute, error) {
	cidr, err := d.str()
	if err != nil {
		return ApprovedRoute{}, err
	}
	kind, err := d.u8()
	if err != nil {
		return ApprovedRoute{}, err
	}
	zoneName, err := d.str()
	if err != nil {
		return ApprovedRoute{}, err
	}
	noSNAT, err := d.boolByte()
	if err != nil {
		return ApprovedRoute{}, err
	}
	priority, err := d.u32()
	if err != nil {
		return ApprovedRoute{}, err
	}
	allowInterop, err := d.boolByte()
	if err != nil {
		return ApprovedRoute{}, err
	}
	return ApprovedRoute{
		CIDR:                  cidr,
		Kind:                  kind,
		ZoneName:              zoneName,
		NoSNAT:                noSNAT,
		RoutePriority:         priority,
		AllowInteropDowngrade: allowInterop,
	}, nil
}

func (d *dec) decodeApprovedRoutes() ([]ApprovedRoute, error) {
	routeCount, err := d.u32()
	if err != nil || routeCount > 8192 {
		return nil, ErrInvalidEncoding
	}
	if routeCount == 0 {
		return nil, nil
	}
	routes := make([]ApprovedRoute, routeCount)
	for i := range routeCount {
		r, err := d.decodeApprovedRoute()
		if err != nil {
			return nil, err
		}
		routes[i] = r
	}
	return routes, nil
}

func (d *dec) decodeNodeCertIdentity(nc *NodeCert) error {
	meshID, err := d.str()
	if err != nil {
		return err
	}
	nid, err := d.raw(NodeIDSize)
	if err != nil {
		return err
	}
	suiteID, err := d.u16()
	if err != nil {
		return err
	}
	pubKey, err := d.bytes()
	if err != nil {
		return err
	}
	dh, err := d.raw(DestHashSize)
	if err != nil {
		return err
	}
	nc.MeshID = meshID
	copy(nc.NodeID[:], nid)
	nc.IdentitySuiteID = suiteID
	nc.IdentityPubKey = pubKey
	copy(nc.IVNPDestHash[:], dh)
	return nil
}

func (d *dec) decodeNodeCertValidity(nc *NodeCert) error {
	notBefore, err := d.i64()
	if err != nil {
		return err
	}
	notAfter, err := d.i64()
	if err != nil {
		return err
	}
	serial, err := d.u64()
	if err != nil {
		return err
	}
	keyEpoch, err := d.u64()
	if err != nil {
		return err
	}
	nc.NotBefore = notBefore
	nc.NotAfter = notAfter
	nc.Serial = serial
	nc.KeyEpoch = keyEpoch
	return nil
}

// UnmarshalNodeCertBody decodes canonical SigningBytes back into a NodeCert (without QuorumSigs).
func UnmarshalNodeCertBody(body []byte) (*NodeCert, error) {
	d := dec{b: body}
	if dom, err := d.str(); err != nil || dom != domNodeCert {
		return nil, ErrInvalidEncoding
	}
	nc := &NodeCert{}
	if err := d.decodeNodeCertIdentity(nc); err != nil {
		return nil, err
	}
	var err error
	if nc.MeshIPv4, err = d.str(); err != nil {
		return nil, err
	}
	if nc.MeshIPv6, err = d.str(); err != nil {
		return nil, err
	}
	if nc.Tags, err = d.decodeTags(); err != nil {
		return nil, err
	}
	if nc.ApprovedRoutes, err = d.decodeApprovedRoutes(); err != nil {
		return nil, err
	}
	if err := d.decodeNodeCertValidity(nc); err != nil {
		return nil, err
	}
	if d.rem() != 0 {
		return nil, ErrInvalidEncoding
	}
	return nc, nil
}

func (d *dec) decodeRevokedSerials() ([]uint64, error) {
	serCount, err := d.u32()
	if err != nil || serCount > 1<<20 || uint64(serCount)*8 > uint64(d.rem()) {
		return nil, ErrInvalidEncoding
	}
	if serCount == 0 {
		return nil, nil
	}
	serials := make([]uint64, serCount)
	for i := range serCount {
		s, err := d.u64()
		if err != nil {
			return nil, err
		}
		serials[i] = s
	}
	return serials, nil
}

func (d *dec) decodeRevokedNodeIDs() ([][NodeIDSize]byte, error) {
	idCount, err := d.u32()
	if err != nil || idCount > 1<<20 || uint64(idCount)*NodeIDSize > uint64(d.rem()) {
		return nil, ErrInvalidEncoding
	}
	if idCount == 0 {
		return nil, nil
	}
	ids := make([][NodeIDSize]byte, idCount)
	for i := range idCount {
		rawID, err := d.raw(NodeIDSize)
		if err != nil {
			return nil, err
		}
		copy(ids[i][:], rawID)
	}
	return ids, nil
}

// UnmarshalCRLBody decodes canonical SigningBytes back into a CRL (without QuorumSigs).
func UnmarshalCRLBody(body []byte) (*CRL, error) {
	d := dec{b: body}
	if dom, err := d.str(); err != nil || dom != domCRL {
		return nil, ErrInvalidEncoding
	}
	meshID, err := d.str()
	if err != nil {
		return nil, err
	}
	crlEpoch, err := d.u64()
	if err != nil {
		return nil, err
	}
	issuedAt, err := d.i64()
	if err != nil {
		return nil, err
	}
	expiresAt, err := d.i64()
	if err != nil {
		return nil, err
	}
	serials, err := d.decodeRevokedSerials()
	if err != nil {
		return nil, err
	}
	ids, err := d.decodeRevokedNodeIDs()
	if err != nil {
		return nil, err
	}
	if d.rem() != 0 {
		return nil, ErrInvalidEncoding
	}
	return &CRL{
		MeshID:         meshID,
		CRLEpoch:       crlEpoch,
		IssuedAt:       issuedAt,
		ExpiresAt:      expiresAt,
		RevokedSerials: serials,
		RevokedNodeIDs: ids,
	}, nil
}
