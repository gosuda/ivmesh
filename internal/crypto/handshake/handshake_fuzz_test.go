package handshake

import (
	"bytes"
	"testing"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

func fuzzSampleNodeCert() *cert.NodeCert {
	var nid [cert.NodeIDSize]byte
	nid[0] = 0x01
	nid[15] = 0x02
	var dh [cert.DestHashSize]byte
	dh[0] = 0xaa
	return &cert.NodeCert{
		MeshID:          "ops",
		NodeID:          nid,
		IdentitySuiteID: sign.SuiteMLDSA87Ed448,
		IdentityPubKey:  bytes.Repeat([]byte{0x42}, 64),
		IVNPDestHash:    dh,
		MeshIPv4:        "10.240.0.10",
		MeshIPv6:        "fd11:2233:4455::10",
		Tags:            []string{"tag:api", "tag:prod"},
		ApprovedRoutes: []cert.ApprovedRoute{
			{
				CIDR:                  "10.42.0.0/16",
				Kind:                  0,
				ZoneName:              "zone:corp",
				NoSNAT:                true,
				RoutePriority:         100,
				AllowInteropDowngrade: false,
			},
		},
		NotBefore: 1700000000,
		NotAfter:  1700086400,
		Serial:    7,
		KeyEpoch:  1,
		QuorumSigs: []cert.QuorumSignature{
			{
				SignerReplicaID: "replica-0",
				SuiteID:         sign.SuiteMLDSA87Ed448,
				Signature:       bytes.Repeat([]byte{0x99}, 64),
			},
		},
	}
}

func fuzzSampleCRL() *cert.CRL {
	var revID [cert.NodeIDSize]byte
	revID[0] = 0xfe
	return &cert.CRL{
		MeshID:         "ops",
		CRLEpoch:       5,
		IssuedAt:       1700000000,
		ExpiresAt:      1700086400,
		RevokedSerials: []uint64{1, 2, 99},
		RevokedNodeIDs: [][cert.NodeIDSize]byte{revID},
		QuorumSigs: []cert.QuorumSignature{
			{
				SignerReplicaID: "replica-0",
				SuiteID:         sign.SuiteMLDSA87Ed448,
				Signature:       bytes.Repeat([]byte{0x77}, 64),
			},
		},
	}
}

func FuzzWireFrameAndCertUnmarshal(f *testing.F) {
	nc := fuzzSampleNodeCert()
	crl := fuzzSampleCRL()

	addProtoSeed := func(msgType uint8, v any) {
		pf, err := toProtoFrame(msgType, v)
		if err != nil {
			f.Fatalf("toProtoFrame(0x%02x): %v", msgType, err)
		}
		raw, err := pf.MarshalVT()
		if err != nil {
			f.Fatalf("MarshalVT(0x%02x): %v", msgType, err)
		}
		f.Add(raw)

		var framed bytes.Buffer
		if err := WriteFrame(&framed, msgType, raw); err == nil {
			f.Add(framed.Bytes())
		}
	}

	var digest [32]byte
	digest[0] = 0x11
	var pskMeta [25]byte
	pskMeta[0] = 0x01
	var confirm [32]byte
	confirm[0] = 0x22
	var mac [64]byte
	mac[0] = 0x33
	var snd, rcv [cert.NodeIDSize]byte
	snd[0] = 0x01
	rcv[0] = 0x02

	addProtoSeed(MsgHandshakeInit, &HandshakeInit{
		ProtocolVersion: ProtocolVersion,
		MeshID:          "ops",
		KEMSuiteID:      kem.SuiteP521MLKEM1024,
		OfferedAEADs:    []uint16{aead.SuiteAES256GCM, aead.SuiteXChaCha20Poly1305},
		EphemPubC:       bytes.Repeat([]byte{0x04}, 32),
		EphemPubPQ:      bytes.Repeat([]byte{0x05}, 32),
		SessionIDI:      1,
		NodeCertI:       nc,
		CRLEpoch:        5,
		CRLDigest:       digest,
		PSKMeta:         pskMeta,
	})
	addProtoSeed(MsgHandshakeResp, &HandshakeResp{
		SelectedAEAD: aead.SuiteAES256GCM,
		PSKApplied:   1,
		CTClassical:  bytes.Repeat([]byte{0x06}, 32),
		CTPQ:         bytes.Repeat([]byte{0x07}, 32),
		SessionIDR:   2,
		NodeCertR:    nc,
		CRLEpoch:     5,
		CRLDigest:    digest,
		Signature:    bytes.Repeat([]byte{0x08}, 32),
		ConfirmR:     confirm,
	})
	addProtoSeed(MsgHandshakeCommit, &HandshakeCommit{
		Signature: bytes.Repeat([]byte{0x09}, 32),
		ConfirmI:  confirm,
	})
	addProtoSeed(MsgRekeyInit, &RekeyInit{
		SenderNodeID:          snd,
		ReceiverNodeID:        rcv,
		PrevLocalRxSessionID:  1,
		PrevRemoteRxSessionID: 2,
		RekeyEpoch:            1,
		NewSessionIDI:         3,
		EphemPubC:             bytes.Repeat([]byte{0x0a}, 32),
		EphemPubPQ:            bytes.Repeat([]byte{0x0b}, 32),
		PSKMeta:               pskMeta,
		UpdatedNodeCertI:      nc,
		CRLEpoch:              5,
		CRLDigest:             digest,
		MAC:                   mac,
	})
	addProtoSeed(MsgRekeyResp, &RekeyResp{
		CTClassical:      bytes.Repeat([]byte{0x0c}, 32),
		CTPQ:             bytes.Repeat([]byte{0x0d}, 32),
		NewSessionIDR:    4,
		UpdatedNodeCertR: nc,
		CRLEpoch:         5,
		CRLDigest:        digest,
		ConfirmR:         confirm,
	})
	addProtoSeed(MsgRekeyCommit, &RekeyCommit{ConfirmI: confirm})
	addProtoSeed(MsgCRLSyncReq, &CRLSyncReq{MeshID: "ops", HaveEpoch: 5})
	addProtoSeed(MsgCRLSyncResp, &CRLSyncResp{CRL: crl})

	// Direct canonical NodeCertBody and CRLBody seeds.
	f.Add(nc.SigningBytes())
	f.Add(crl.SigningBytes())

	// Malformed, truncated, and oversized-length-prefix seeds.
	f.Add([]byte{})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0x01})
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x00, 0x04, 0x00, 0x01, 0x01, 0x02})

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. PeerStreamFrame vtprotobuf unmarshal and conversion across all frame types.
		var pf v1alpha1.PeerStreamFrame
		if err := pf.UnmarshalVT(data); err == nil {
			var hi HandshakeInit
			_ = fromProtoFrame(MsgHandshakeInit, &pf, &hi)
			var hr HandshakeResp
			_ = fromProtoFrame(MsgHandshakeResp, &pf, &hr)
			var hc HandshakeCommit
			_ = fromProtoFrame(MsgHandshakeCommit, &pf, &hc)
			var ri RekeyInit
			_ = fromProtoFrame(MsgRekeyInit, &pf, &ri)
			var rr RekeyResp
			_ = fromProtoFrame(MsgRekeyResp, &pf, &rr)
			var rc RekeyCommit
			_ = fromProtoFrame(MsgRekeyCommit, &pf, &rc)
			var req CRLSyncReq
			_ = fromProtoFrame(MsgCRLSyncReq, &pf, &req)
			var resp CRLSyncResp
			_ = fromProtoFrame(MsgCRLSyncResp, &pf, &resp)
		}

		// 2. CRL sync payload unmarshalers.
		_, _ = UnmarshalCRLSyncReq(data)
		_, _ = UnmarshalCRLSyncResp(data)

		// 3. Canonical NodeCertBody and CRLBody unmarshalers.
		if parsedNC, err := cert.UnmarshalNodeCertBody(data); err == nil {
			if _, rtErr := cert.UnmarshalNodeCertBody(parsedNC.SigningBytes()); rtErr != nil {
				t.Fatalf("NodeCertBody round-trip failed: %v", rtErr)
			}
		}
		if parsedCRL, err := cert.UnmarshalCRLBody(data); err == nil {
			if _, rtErr := cert.UnmarshalCRLBody(parsedCRL.SigningBytes()); rtErr != nil {
				t.Fatalf("CRLBody round-trip failed: %v", rtErr)
			}
		}

		// 4. Length-prefixed stream framing reader (256 KiB hard cap).
		_, _, _ = ReadFrame(bytes.NewReader(data))
	})
}
