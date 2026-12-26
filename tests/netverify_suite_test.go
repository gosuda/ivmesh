package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"gosuda.org/ivnp"

	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/crypto/aead"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/envelope"
	"gosuda.org/ivmesh/internal/crypto/handshake"
	"gosuda.org/ivmesh/internal/crypto/kem"
	"gosuda.org/ivmesh/internal/crypto/psk"
	"gosuda.org/ivmesh/internal/crypto/sign"
	"gosuda.org/ivmesh/internal/dataplane/acl"
	"gosuda.org/ivmesh/internal/dataplane/cryptokey"
	"gosuda.org/ivmesh/internal/dataplane/device"
	"gosuda.org/ivmesh/internal/dataplane/engine"
	"gosuda.org/ivmesh/internal/dataplane/l3"
	"gosuda.org/ivmesh/internal/overlay/dns"
	"gosuda.org/ivmesh/internal/overlay/interop"
	"gosuda.org/ivmesh/internal/overlay/ipam"
	"gosuda.org/ivmesh/internal/overlay/multimesh"
	"gosuda.org/ivmesh/internal/overlay/pair"
	"gosuda.org/ivmesh/internal/overlay/routing"
	"gosuda.org/ivmesh/internal/webui"
)

func reserveUDP(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve UDP: %v", err)
	}
	ap := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = pc.Close()
	return ap
}

func reserveTCP(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve TCP: %v", err)
	}
	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	_ = ln.Close()
	return ap
}

type simCA struct {
	meshID      string
	rootSuite   uint16
	rootPub     []byte
	rootPriv    []byte
	repSuite    uint16
	repIDs      [2]string
	repPrivs    [2][]byte
	trustBundle *cert.ReplicaTrustBundle
}

func newSimCA(t *testing.T, meshID string, rootSuiteID, repSuiteID uint16) *simCA {
	t.Helper()
	rs, err := sign.Lookup(rootSuiteID)
	if err != nil {
		t.Fatalf("root sign.Lookup(%#x): %v", rootSuiteID, err)
	}
	rootPub, rootPriv, err := rs.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("root keygen: %v", err)
	}
	reps, err := sign.Lookup(repSuiteID)
	if err != nil {
		t.Fatalf("replica sign.Lookup(%#x): %v", repSuiteID, err)
	}
	now := time.Now().Unix()
	var repCerts []cert.ReplicaCert
	var repIDs [2]string
	var repPrivs [2][]byte
	for i := range 2 {
		id := fmt.Sprintf("ctrl-%d", i+1)
		pub, priv, err := reps.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("replica keygen: %v", err)
		}
		rc := cert.ReplicaCert{
			MeshID:    meshID,
			ReplicaID: id,
			SuiteID:   repSuiteID,
			PubKey:    pub,
			CanSignCA: true,
			NotBefore: now - 60,
			NotAfter:  now + 86400,
			Serial:    uint64(i + 1),
		}
		if err := cert.SignReplicaCert(rand.Reader, &rc, rootSuiteID, rootPriv); err != nil {
			t.Fatalf("SignReplicaCert: %v", err)
		}
		repCerts = append(repCerts, rc)
		repIDs[i] = id
		repPrivs[i] = priv
	}

	tb := &cert.ReplicaTrustBundle{
		RootEpoch:                1,
		MeshID:                   meshID,
		RequiredQuorum:           2,
		ActiveVotingReplicaCerts: repCerts,
		NotBefore:                now - 60,
		NotAfter:                 now + 86400,
	}
	if err := cert.SignTrustBundle(rand.Reader, tb, rootSuiteID, rootPriv); err != nil {
		t.Fatalf("SignTrustBundle: %v", err)
	}
	return &simCA{
		meshID:      meshID,
		rootSuite:   rootSuiteID,
		rootPub:     rootPub,
		rootPriv:    rootPriv,
		repSuite:    repSuiteID,
		repIDs:      repIDs,
		repPrivs:    repPrivs,
		trustBundle: tb,
	}
}

func (c *simCA) issueNodeCert(t *testing.T, nodeID [16]byte, identitySuite uint16, identityPub []byte, destHash ivnp.Hash, ip4, ip6 string, tags []string, routes []cert.ApprovedRoute, serial, epoch uint64) *cert.NodeCert {
	t.Helper()
	now := time.Now().Unix()
	nc := &cert.NodeCert{
		MeshID:          c.meshID,
		NodeID:          nodeID,
		IdentitySuiteID: identitySuite,
		IdentityPubKey:  identityPub,
		IVNPDestHash:    destHash,
		MeshIPv4:        ip4,
		MeshIPv6:        ip6,
		Tags:            tags,
		ApprovedRoutes:  routes,
		NotBefore:       now - 60,
		NotAfter:        now + 86400,
		Serial:          serial,
		KeyEpoch:        epoch,
	}
	for i := range 2 {
		qs, err := cert.SignNodeCert(rand.Reader, nc, c.repIDs[i], c.repSuite, c.repPrivs[i])
		if err != nil {
			t.Fatalf("SignNodeCert: %v", err)
		}
		nc.QuorumSigs = append(nc.QuorumSigs, qs)
	}
	return nc
}

func (c *simCA) signCRL(t *testing.T, epoch uint64, serials []uint64, nodeIDs [][16]byte) *cert.CRL {
	t.Helper()
	now := time.Now().Unix()
	crl := &cert.CRL{
		MeshID:         c.meshID,
		CRLEpoch:       epoch,
		IssuedAt:       now - 10,
		ExpiresAt:      now + 3600,
		RevokedSerials: serials,
		RevokedNodeIDs: nodeIDs,
	}
	for i := range 2 {
		qs, err := cert.SignCRL(rand.Reader, crl, c.repIDs[i], c.repSuite, c.repPrivs[i])
		if err != nil {
			t.Fatalf("SignCRL: %v", err)
		}
		crl.QuorumSigs = append(crl.QuorumSigs, qs)
	}
	return crl
}

func signNodeEndpoints(t *testing.T, eng *engine.Engine, meshID string, nodeID [16]byte, suiteID uint16, priv []byte, seq uint64) *cert.NodeEndpoints {
	t.Helper()
	ri, err := eng.ExportLocalRouterInfo()
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo: %v", err)
	}
	ep := &cert.NodeEndpoints{
		MeshID:             meshID,
		NodeID:             nodeID,
		Seq:                seq,
		ExpiresAt:          time.Now().Unix() + 3600,
		IVNPRouterHash:     [32]byte(eng.Router().Hash()),
		IVNPDestB32:        eng.Destination().B32(),
		IVNPRouterInfoWire: ri,
	}
	if err := cert.SignNodeEndpoints(rand.Reader, ep, suiteID, priv); err != nil {
		t.Fatalf("SignNodeEndpoints: %v", err)
	}
	return ep
}

func buildTestIPv4UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = l3.ProtoUDP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[0+10:12], l3.ComputeChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	info, err := l3.Parse(pkt)
	if err == nil {
		binary.BigEndian.PutUint16(pkt[26:28], l3.ComputeUDPChecksum(pkt, info))
	}
	return pkt
}

func buildTestIPv6UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	plen := 8 + len(payload)
	pkt := make([]byte, 40+plen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(plen))
	pkt[6] = l3.ProtoUDP
	pkt[7] = 64
	s6 := src.As16()
	d6 := dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	binary.BigEndian.PutUint16(pkt[40:42], sport)
	binary.BigEndian.PutUint16(pkt[42:44], dport)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(plen))
	copy(pkt[48:], payload)
	info, err := l3.Parse(pkt)
	if err == nil {
		binary.BigEndian.PutUint16(pkt[46:48], l3.ComputeUDPChecksum(pkt, info))
	}
	return pkt
}

func buildTestTCPSYN(ipv6 bool, src, dst netip.Addr, sport, dport uint16, mss uint16, includeMSS bool) []byte {
	var optLen int
	if includeMSS {
		optLen = 4
	}
	tcpLen := 20 + optLen
	if !ipv6 {
		total := 20 + tcpLen
		pkt := make([]byte, total)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
		pkt[6] = 0x40 // DF
		pkt[8] = 64
		pkt[9] = l3.ProtoTCP
		s4, d4 := src.As4(), dst.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], l3.ComputeChecksum(pkt[:20]))
		binary.BigEndian.PutUint16(pkt[20:22], sport)
		binary.BigEndian.PutUint16(pkt[22:24], dport)
		pkt[32] = uint8((tcpLen / 4) << 4)
		pkt[33] = l3.TCPFlagSYN
		binary.BigEndian.PutUint16(pkt[34:36], 65535)
		if includeMSS {
			pkt[40] = 2
			pkt[41] = 4
			binary.BigEndian.PutUint16(pkt[42:44], mss)
		}
		if info, err := l3.Parse(pkt); err == nil {
			binary.BigEndian.PutUint16(pkt[36:38], l3.ComputeTCPChecksum(pkt, info))
		}
		return pkt
	}
	pkt := make([]byte, 40+tcpLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = l3.ProtoTCP
	pkt[7] = 64
	s6, d6 := src.As16(), dst.As16()
	copy(pkt[8:24], s6[:])
	copy(pkt[24:40], d6[:])
	binary.BigEndian.PutUint16(pkt[40:42], sport)
	binary.BigEndian.PutUint16(pkt[42:44], dport)
	pkt[52] = uint8((tcpLen / 4) << 4)
	pkt[53] = l3.TCPFlagSYN
	binary.BigEndian.PutUint16(pkt[54:56], 65535)
	if includeMSS {
		pkt[60] = 2
		pkt[61] = 4
		binary.BigEndian.PutUint16(pkt[62:64], mss)
	}
	if info, err := l3.Parse(pkt); err == nil {
		binary.BigEndian.PutUint16(pkt[56:58], l3.ComputeTCPChecksum(pkt, info))
	}
	return pkt
}

func TestNetVerifyLiveCat5SuitesAndRelayedMesh(t *testing.T) {
	suites := []struct {
		name      string
		kemID     uint16
		aeadID    uint16
		rootSigID uint16
		nodeSigID uint16
	}{
		{
			name:      "P521-MLKEM1024_AES256GCM_MLDSA87Ed448",
			kemID:     kem.SuiteP521MLKEM1024,
			aeadID:    aead.SuiteAES256GCM,
			rootSigID: sign.SuiteMLDSA87Ed448,
			nodeSigID: sign.SuiteMLDSA87Ed448,
		},
		{
			name:      "X448-SNTRUP1277_XChaCha20_SLHDSA256f",
			kemID:     kem.SuiteX448SNTRUP1277,
			aeadID:    aead.SuiteXChaCha20Poly1305,
			rootSigID: sign.SuiteSLHDSASHAKE256f,
			nodeSigID: sign.SuiteMLDSA87Ed448,
		},
	}

	for idx, tc := range suites {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			meshID := fmt.Sprintf("netverify-mesh-%d", idx)
			netID := uint32(120 + idx)
			ca := newSimCA(t, meshID, tc.rootSigID, sign.SuiteMLDSA87Ed448)
			sigSuite, err := sign.Lookup(tc.nodeSigID)
			if err != nil {
				t.Fatal(err)
			}

			// Verify Root CA trust bundle with chosen root signature suite.
			if err := cert.VerifyTrustBundle(ca.trustBundle, tc.rootSigID, ca.rootPub, time.Now().Unix()); err != nil {
				t.Fatalf("VerifyTrustBundle: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()

			ulaPrefix, err := ipam.DeriveULAPrefix(ca.rootPub, []byte(meshID))
			if err != nil {
				t.Fatal(err)
			}
			ipA4 := netip.MustParseAddr("10.240.0.10")
			ipB4 := netip.MustParseAddr("10.240.0.20")
			ipA6 := netip.AddrFrom16(ulaPrefix.Addr().As16())
			ipB6 := ipA6.Next().Next()
			ipA6 = ipA6.Next()

			var idA, idB, idRelay [16]byte
			idA[15] = 0x0A
			idB[15] = 0x0B
			idRelay[15] = 0x0C
			pubA, privA, err := sigSuite.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pubB, privB, err := sigSuite.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pubR, privR, err := sigSuite.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			destIDA, err := ivnp.GenerateIdentity()
			if err != nil {
				t.Fatal(err)
			}
			destIDB, err := ivnp.GenerateIdentity()
			if err != nil {
				t.Fatal(err)
			}
			destIDR, err := ivnp.GenerateIdentity()
			if err != nil {
				t.Fatal(err)
			}

			certA := ca.issueNodeCert(t, idA, tc.nodeSigID, pubA, destIDA.Hash(), ipA4.String(), ipA6.String(), []string{"tag:client"}, nil, 10, 1)
			certB := ca.issueNodeCert(t, idB, tc.nodeSigID, pubB, destIDB.Hash(), ipB4.String(), ipB6.String(), []string{"tag:server"}, nil, 20, 1)
			certR := ca.issueNodeCert(t, idRelay, tc.nodeSigID, pubR, destIDR.Hash(), "10.240.0.1", "", []string{"tag:relay"}, nil, 30, 1)

			partSecret := []byte("netverify-shared-partition-secret")
			allowPolicy, err := acl.Compile(acl.PolicySpec{
				DefaultAction: acl.ActionDeny,
				Rules: []acl.RuleSpec{{
					ID:     "allow-all-mesh",
					Src:    []string{"tag:client", "tag:server"},
					Dst:    []string{"tag:client", "tag:server"},
					Proto:  "any",
					Action: acl.ActionAllow,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}

			mountedCIDRs := []netip.Prefix{
				netip.MustParsePrefix("10.240.0.0/16"),
				ulaPrefix,
			}

			bindR := reserveUDP(t)
			bindRT := reserveTCP(t)
			// Dedicated relay router (ParticipationContributor) for 1-hop relayed path verification.
			devR := device.NewChannelPacketDevice("ch-r", l3.DefaultTUNMTU, 64, 16)
			relayEng, err := engine.New(ctx, engine.EngineConfig{
				IVNP: engine.IVNPOptions{
					MeshID:          meshID,
					NetID:           netID,
					PartitionSecret: partSecret,
					Mode:            engine.ModeDirectZeroHop,
					IsRelay:         true,
					Identity:        destIDR,
					EnableVQUIC:     true,
					VQUICBind:       bindR,
					VQUICAdvertised: bindR,
					VQUICSNIs:       []string{"fonts.gstatic.com"},
					EnableVTLS:      true,
					VTLSBind:        bindRT,
					VTLSAdvertised:  bindRT,
					VTLSSNIs:        []string{"fonts.gstatic.com"},
				},
				Device: devR,
				Handshake: handshake.Config{
					MeshID:         meshID,
					KEMSuiteID:     tc.kemID,
					OfferedAEADs:   []uint16{tc.aeadID},
					PreferredAEADs: []uint16{tc.aeadID},
					LocalCert:      certR,
					LocalPrivKey:   privR,
					TrustBundle:    ca.trustBundle,
				},
				Policy:       allowPolicy,
				LocalContext: cryptokey.LocalContext{MountedMeshCIDRs: mountedCIDRs},
			})
			if err != nil {
				t.Fatalf("start relay engine: %v", err)
			}
			defer relayEng.Close()
			epR := signNodeEndpoints(t, relayEng, meshID, idRelay, tc.nodeSigID, privR, 1)

			bindA := reserveUDP(t)
			bindAT := reserveTCP(t)
			bindB := reserveUDP(t)
			bindBT := reserveTCP(t)
			devA := device.NewChannelPacketDevice("ch-a", l3.DefaultTUNMTU, 64, 16)
			devB := device.NewChannelPacketDevice("ch-b", l3.DefaultTUNMTU, 64, 16)

			engA, err := engine.New(ctx, engine.EngineConfig{
				IVNP: engine.IVNPOptions{
					MeshID:          meshID,
					NetID:           netID,
					PartitionSecret: partSecret,
					Mode:            engine.ModeDirectZeroHop,
					IsRelay:         true,
					Identity:        destIDA,
					EnableVQUIC:     true,
					VQUICBind:       bindA,
					VQUICAdvertised: bindA,
					VQUICSNIs:       []string{"fonts.gstatic.com"},
					EnableVTLS:      true,
					VTLSBind:        bindAT,
					VTLSAdvertised:  bindAT,
					VTLSSNIs:        []string{"fonts.gstatic.com"},
				},
				Device:       devA,
				PinnedRelays: []ivnp.Hash{epR.IVNPRouterHash},
				Handshake: handshake.Config{
					MeshID:         meshID,
					KEMSuiteID:     tc.kemID,
					OfferedAEADs:   []uint16{tc.aeadID},
					PreferredAEADs: []uint16{tc.aeadID},
					LocalCert:      certA,
					LocalPrivKey:   privA,
					TrustBundle:    ca.trustBundle,
				},
				Policy:       allowPolicy,
				LocalContext: cryptokey.LocalContext{MountedMeshCIDRs: mountedCIDRs},
			})
			if err != nil {
				t.Fatalf("start engA: %v", err)
			}
			defer engA.Close()

			engB, err := engine.New(ctx, engine.EngineConfig{
				IVNP: engine.IVNPOptions{
					MeshID:          meshID,
					NetID:           netID,
					PartitionSecret: partSecret,
					Mode:            engine.ModeDirectZeroHop,
					IsRelay:         true,
					Identity:        destIDB,
					EnableVQUIC:     true,
					VQUICBind:       bindB,
					VQUICAdvertised: bindB,
					VQUICSNIs:       []string{"fonts.gstatic.com"},
					EnableVTLS:      true,
					VTLSBind:        bindBT,
					VTLSAdvertised:  bindBT,
					VTLSSNIs:        []string{"fonts.gstatic.com"},
				},
				Device:       devB,
				PinnedRelays: []ivnp.Hash{epR.IVNPRouterHash},
				Handshake: handshake.Config{
					MeshID:         meshID,
					KEMSuiteID:     tc.kemID,
					OfferedAEADs:   []uint16{tc.aeadID},
					PreferredAEADs: []uint16{tc.aeadID},
					LocalCert:      certB,
					LocalPrivKey:   privB,
					TrustBundle:    ca.trustBundle,
				},
				Policy:       allowPolicy,
				LocalContext: cryptokey.LocalContext{MountedMeshCIDRs: mountedCIDRs},
			})
			if err != nil {
				t.Fatalf("start engB: %v", err)
			}
			defer engB.Close()

			epA := signNodeEndpoints(t, engA, meshID, idA, tc.nodeSigID, privA, 1)
			epB := signNodeEndpoints(t, engB, meshID, idB, tc.nodeSigID, privB, 1)

			// Register relay + peers on all nodes (verifying SignedNodeEndpoints + IVNPRouterInfoWire).
			if err := relayEng.UpsertPeer(ctx, engine.PeerConfig{Cert: certA, Endpoints: epA}); err != nil {
				t.Fatal(err)
			}
			if err := relayEng.UpsertPeer(ctx, engine.PeerConfig{Cert: certB, Endpoints: epB}); err != nil {
				t.Fatal(err)
			}
			if err := engA.UpsertPeer(ctx, engine.PeerConfig{Cert: certR, Endpoints: epR}); err != nil {
				t.Fatal(err)
			}
			if err := engA.UpsertPeer(ctx, engine.PeerConfig{Cert: certB, Endpoints: epB}); err != nil {
				t.Fatal(err)
			}
			if err := engB.UpsertPeer(ctx, engine.PeerConfig{Cert: certR, Endpoints: epR}); err != nil {
				t.Fatal(err)
			}
			if err := engB.UpsertPeer(ctx, engine.PeerConfig{Cert: certA, Endpoints: epA}); err != nil {
				t.Fatal(err)
			}
			if err := relayEng.WaitReady(ctx); err != nil {
				t.Fatalf("relayEng.WaitReady: %v", err)
			}
			if err := engA.WaitReady(ctx); err != nil {
				t.Fatalf("engA.WaitReady: %v", err)
			}
			if err := engB.WaitReady(ctx); err != nil {
				t.Fatalf("engB.WaitReady: %v", err)
			}

			if err := engA.InitiateHandshake(ctx, idB); err != nil {
				t.Fatalf("InitiateHandshake A->B: %v", err)
			}

			// 1. Real L3 IPv4 packet.
			v4Payload := []byte("ivmesh-netverify-ipv4-ok")
			pkt4 := buildTestIPv4UDP(ipA4, ipB4, 40001, 50001, v4Payload)
			if err := devA.InjectOutbound(ctx, pkt4); err != nil {
				t.Fatal(err)
			}
			rx4, err := devB.ReceiveInbound(ctx)
			if err != nil {
				t.Fatalf("receive IPv4: %v", err)
			}
			if !bytes.Equal(rx4[28:], v4Payload) {
				t.Fatalf("IPv4 payload mismatch")
			}

			// 2. Real L3 IPv6 packet.
			v6Payload := []byte("ivmesh-netverify-ipv6-ok")
			pkt6 := buildTestIPv6UDP(ipA6, ipB6, 40002, 50002, v6Payload)
			if err := devA.InjectOutbound(ctx, pkt6); err != nil {
				t.Fatal(err)
			}
			rx6, err := devB.ReceiveInbound(ctx)
			if err != nil {
				t.Fatalf("receive IPv6: %v", err)
			}
			if !bytes.Equal(rx6[48:], v6Payload) {
				t.Fatalf("IPv6 payload mismatch")
			}

			// 3. 1200-byte Nested QUIC Initial pass-through (IPv4 1228 B & IPv6 1248 B).
			qInit := bytes.Repeat([]byte{0xC3}, 1200)
			pktQ4 := buildTestIPv4UDP(ipA4, ipB4, 44300, 443, qInit)
			if err := devA.InjectOutbound(ctx, pktQ4); err != nil {
				t.Fatal(err)
			}
			rxQ4, err := devB.ReceiveInbound(ctx)
			if err != nil || len(rxQ4) != len(pktQ4) {
				t.Fatalf("1200 B Nested QUIC IPv4 pass-through failed: len=%d err=%v", len(rxQ4), err)
			}
			pktQ6 := buildTestIPv6UDP(ipA6, ipB6, 44301, 443, qInit)
			if err := devA.InjectOutbound(ctx, pktQ6); err != nil {
				t.Fatal(err)
			}
			rxQ6, err := devB.ReceiveInbound(ctx)
			if err != nil || len(rxQ6) != len(pktQ6) {
				t.Fatalf("1200 B Nested QUIC IPv6 pass-through failed: len=%d err=%v", len(rxQ6), err)
			}

			// 4. Hitless soft rekeying with cert renewal.
			renewedA := ca.issueNodeCert(t, idA, tc.nodeSigID, pubA, destIDA.Hash(), ipA4.String(), ipA6.String(), []string{"tag:client"}, nil, 11, 2)
			if err := engA.TriggerSoftRekey(ctx, idB, renewedA); err != nil {
				t.Fatalf("TriggerSoftRekey: %v", err)
			}
			// Verify data flows smoothly post-rekey.
			postPayload := []byte("post-rekey-ok")
			pktPost := buildTestIPv4UDP(ipA4, ipB4, 40009, 50009, postPayload)
			if err := devA.InjectOutbound(ctx, pktPost); err != nil {
				t.Fatal(err)
			}
			rxPost, err := devB.ReceiveInbound(ctx)
			if err != nil || !bytes.Equal(rxPost[28:], postPayload) {
				t.Fatalf("post-rekey IPv4 failed: err=%v", err)
			}

			// 5. Authenticated PingProbe (0x02).
			rtt, err := engA.PingPeer(ctx, idB)
			if err != nil || rtt < 0 {
				t.Fatalf("PingPeer: rtt=%v err=%v", rtt, err)
			}

			// 6. CRL revocation immediate session eviction.
			crl := ca.signCRL(t, 2, []uint64{certA.Serial, renewedA.Serial}, [][16]byte{idA})
			if err := engB.ApplyCRL(crl); err != nil {
				t.Fatalf("ApplyCRL: %v", err)
			}
			if _, ok := engB.PeerStats(idA); ok {
				t.Fatalf("revoked peer A still present in engB after ApplyCRL")
			}
			// Data from revoked peer A must be dropped immediately.
			if err := devA.InjectOutbound(ctx, buildTestIPv4UDP(ipA4, ipB4, 40010, 50010, []byte("should-drop"))); err != nil {
				t.Fatal(err)
			}
			shortCtx, shortCancel := context.WithTimeout(ctx, 250*time.Millisecond)
			defer shortCancel()
			if leaked, err := devB.ReceiveInbound(shortCtx); err == nil {
				t.Fatalf("revoked peer packet leaked into devB (%d bytes)", len(leaked))
			}
		})
	}
}

func TestNetVerifyDynamicMSSAndReplayWindow(t *testing.T) {
	ip4A := netip.MustParseAddr("10.240.0.10")
	ip4B := netip.MustParseAddr("10.240.0.20")
	ip6A := netip.MustParseAddr("fd00:1::10")
	ip6B := netip.MustParseAddr("fd00:1::20")

	cases := []struct {
		name     string
		budget   int
		wantMSS4 uint16
		wantMSS6 uint16
	}{
		{"shaped-VQUIC-1046", 1046, 1006, 986},
		{"unshaped-VQUIC-1252", 1252, 1212, 1192},
		{"vtls-only-1280", 1280, 1240, 1220},
	}

	for _, tc := range cases {
		// IPv4 SYN with MSS=1460
		syn4 := buildTestTCPSYN(false, ip4A, ip4B, 50000, 443, 1460, true)
		info4, err := l3.Parse(syn4)
		if err != nil {
			t.Fatal(err)
		}
		out4, clamped, err := l3.ClampTCPMSS(syn4, info4, tc.budget, 1280)
		if err != nil || !clamped {
			t.Fatalf("%s IPv4 clamp failed: clamped=%v err=%v", tc.name, clamped, err)
		}
		got4 := binary.BigEndian.Uint16(out4[42:44])
		if got4 != tc.wantMSS4 {
			t.Fatalf("%s IPv4 MSS=%d want %d", tc.name, got4, tc.wantMSS4)
		}

		// IPv6 SYN with NO MSS option -> 4-byte insertion
		syn6 := buildTestTCPSYN(true, ip6A, ip6B, 50001, 443, 0, false)
		info6, err := l3.Parse(syn6)
		if err != nil {
			t.Fatal(err)
		}
		out6, clamped6, err := l3.ClampTCPMSS(syn6, info6, tc.budget, 1280)
		if err != nil || !clamped6 {
			t.Fatalf("%s IPv6 insert clamp failed: clamped=%v err=%v", tc.name, clamped6, err)
		}
		if len(out6) != len(syn6)+4 {
			t.Fatalf("%s IPv6 SYN len=%d want %d", tc.name, len(out6), len(syn6)+4)
		}
		got6 := binary.BigEndian.Uint16(out6[62:64])
		if got6 != tc.wantMSS6 {
			t.Fatalf("%s IPv6 MSS=%d want %d", tc.name, got6, tc.wantMSS6)
		}
	}

	// RFC 6479 2048-packet anti-replay window.
	var win envelope.ReplayWindow
	if !win.Accept(0) {
		t.Fatal("seq 0 rejected")
	}
	if win.Accept(0) {
		t.Fatal("duplicate seq 0 accepted")
	}
	if !win.Accept(3000) {
		t.Fatal("seq 3000 rejected")
	}
	if win.Accept(3000 - envelope.ReplayWindowSize) {
		t.Fatal("seq outside 2048-packet window accepted")
	}
	if !win.Accept(3000 - envelope.ReplayWindowSize + 1) {
		t.Fatal("seq inside 2048-packet window edge rejected")
	}
}

func TestNetVerifyLANPSKPairingAndRatchet(t *testing.T) {
	sigSuite, err := sign.Lookup(sign.SuiteMLDSA87Ed448)
	if err != nil {
		t.Fatal(err)
	}
	pubA, privA, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := sigSuite.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var idA, idB [16]byte
	idA[15], idB[15] = 0x11, 0x22
	meshID := "psk-mesh"

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var resA, resB *pair.Result
	var errA, errB error
	done := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	go func() {
		defer close(done)
		resB, errB = pair.RunResponder(ctx, c2, pair.Identity{
			MeshID: meshID, NodeID: idB, KEMSuiteID: kem.SuiteP521MLKEM1024, SignSuiteID: sign.SuiteMLDSA87Ed448,
			SignPubKey: pubB, SignPrivKey: privB,
		}, func(_ context.Context, _ [16]byte, _ pair.SASInfo) (bool, error) {
			return true, nil
		}, nil)
	}()

	resA, errA = pair.RunInitiator(ctx, c1, pair.Identity{
		MeshID: meshID, NodeID: idA, KEMSuiteID: kem.SuiteP521MLKEM1024, SignSuiteID: sign.SuiteMLDSA87Ed448,
		SignPubKey: pubA, SignPrivKey: privA,
	}, func(_ context.Context, _ [16]byte, _ pair.SASInfo) (bool, error) {
		return true, nil
	}, nil)
	<-done
	if errA != nil || errB != nil {
		t.Fatalf("LAN pairing failed: errA=%v errB=%v", errA, errB)
	}
	if resA.SAS.Digest != resB.SAS.Digest {
		t.Fatal("SAS digest mismatch")
	}
	if resA.PSK != resB.PSK {
		t.Fatal("512-byte PSK mismatch")
	}

	// Verify 2-slot ratchetPsk tentative +1 and e+1->e+2 guard.
	pairID := psk.PairID(meshID, idA, idB)
	slotA := psk.NewRatchetSlot(0, resA.PSK)
	slotB := psk.NewRatchetSlot(0, resB.PSK)

	ep, err := slotA.Advance(pairID)
	if err != nil || ep != 1 {
		t.Fatalf("slotA.Advance: ep=%d err=%v", ep, err)
	}
	if _, err := slotA.Advance(pairID); !errors.Is(err, psk.ErrRatchetBlocked) {
		t.Fatalf("expected ErrRatchetBlocked while prevPSK populated, got %v", err)
	}
	metaA, err := slotA.Meta(pairID)
	if err != nil {
		t.Fatal(err)
	}
	matched, tent, err := slotB.ResolveForPeer(pairID, metaA)
	if err != nil || !tent || matched != slotA.CurrPSK {
		t.Fatalf("ResolveForPeer tentative +1 failed: tent=%v err=%v", tent, err)
	}
	slotB.CommitTentative()
	if slotB.Epoch != 1 || !slotB.HasPrev {
		t.Fatalf("expected epoch 1 with prevPSK after CommitTentative")
	}
	slotB.ConfirmCurr()
	if slotB.HasPrev {
		t.Fatal("expected prevPSK cleared after ConfirmCurr")
	}

	// Handshake PSK mismatch fail-closed.
	ca := newSimCA(t, meshID, sign.SuiteMLDSA87Ed448, sign.SuiteMLDSA87Ed448)
	certA := ca.issueNodeCert(t, idA, sign.SuiteMLDSA87Ed448, pubA, ivnp.Hash{}, "10.240.0.10", "", nil, nil, 1, 1)
	certB := ca.issueNodeCert(t, idB, sign.SuiteMLDSA87Ed448, pubB, ivnp.Hash{}, "10.240.0.20", "", nil, nil, 2, 1)
	s1, s2 := net.Pipe()
	defer s1.Close()
	defer s2.Close()
	errCh := make(chan error, 1)
	go func() {
		_, err := handshake.Respond(s2, handshake.Config{
			MeshID: meshID, KEMSuiteID: kem.SuiteP521MLKEM1024, LocalCert: certB, LocalPrivKey: privB, TrustBundle: ca.trustBundle,
			PSKLookup: func(_ []byte) *psk.RatchetSlot { return slotB },
		}, 200)
		errCh <- err
	}()
	if _, err := handshake.Initiate(s1, handshake.Config{
		MeshID: meshID, KEMSuiteID: kem.SuiteP521MLKEM1024, LocalCert: certA, LocalPrivKey: privA, TrustBundle: ca.trustBundle,
	}, 100); err == nil {
		t.Fatal("expected handshake without PSK to fail closed when peer holds PSK")
	}
	if err := <-errCh; !errors.Is(err, psk.ErrPSKRequired) {
		t.Fatalf("expected ErrPSKRequired, got %v", err)
	}
}

func TestNetVerifyCryptokeyAndACLAndEgressFilter(t *testing.T) {
	var idPeer, idExit, idLocal [16]byte
	idPeer[15], idExit[15], idLocal[15] = 0x01, 0x02, 0x03

	localCtx := cryptokey.LocalContext{
		LocalNodeID:      idLocal,
		LocalMeshIPv4:    netip.MustParseAddr("10.240.0.3"),
		LocalTags:        []string{"tag:app"},
		MountedMeshCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		ActiveExitNodeID: idExit,
	}
	peer := &cryptokey.PeerCertView{
		NodeID:               idPeer,
		MeshIPv4:             netip.MustParseAddr("10.240.0.1"),
		Tags:                 []string{"tag:api"},
		ApprovedSubnetRoutes: []cryptokey.SubnetRoute{{Prefix: netip.MustParsePrefix("10.50.0.0/16"), NoSNAT: false}},
		ApprovedInteropZones: []cryptokey.InteropZoneRoute{{Name: "interop-ts", Prefix: netip.MustParsePrefix("100.64.0.0/10")}},
	}
	exitPeer := &cryptokey.PeerCertView{
		NodeID:       idExit,
		MeshIPv4:     netip.MustParseAddr("10.240.0.2"),
		IsExitNodeV4: true,
	}

	rtr := cryptokey.NewRouter()
	ct := acl.NewConnTrack(1024)

	// 1. Forged srcIP dropped.
	spoofPkt := buildTestIPv4UDP(netip.MustParseAddr("10.240.0.99"), localCtx.LocalMeshIPv4, 1234, 80, []byte("x"))
	spoofInfo, _ := l3.Parse(spoofPkt)
	if v := rtr.ClassifyIngress(peer, &localCtx, ct, spoofPkt, spoofInfo); v.Allowed {
		t.Fatal("forged peer srcIP was allowed")
	}
	if rtr.SpoofDrops() != 1 {
		t.Fatalf("SpoofDrops=%d want 1", rtr.SpoofDrops())
	}

	// 2. Unsolicited noSnat:false subnet route dropped, return flow permitted.
	subSrc := netip.MustParseAddr("10.50.1.5")
	subRet := buildTestIPv4UDP(subSrc, localCtx.LocalMeshIPv4, 5432, 45000, []byte("ret"))
	subRetInfo, _ := l3.Parse(subRet)
	if v := rtr.ClassifyIngress(peer, &localCtx, ct, subRet, subRetInfo); v.Allowed {
		t.Fatal("unsolicited noSnat:false inbound packet allowed")
	}
	subOut := buildTestIPv4UDP(localCtx.LocalMeshIPv4, subSrc, 45000, 5432, []byte("out"))
	subOutInfo, _ := l3.Parse(subOut)
	ct.Record(acl.DirOutbound, acl.OwnerBinding{PeerNodeID: idPeer}, subOutInfo)
	if v := rtr.ClassifyIngress(peer, &localCtx, ct, subRet, subRetInfo); !v.Allowed || !v.ReturnMatched {
		t.Fatalf("expected active noSnat:false return flow allowed, got %+v", v)
	}

	// 3. Compromised Exit Node spoofing mesh IP / IMDS dropped; valid public return allowed.
	pubIP := netip.MustParseAddr("93.184.216.34")
	exitOut := buildTestIPv4UDP(localCtx.LocalMeshIPv4, pubIP, 46000, 443, []byte("req"))
	exitOutInfo, _ := l3.Parse(exitOut)
	ct.Record(acl.DirOutbound, acl.OwnerBinding{PeerNodeID: idExit}, exitOutInfo)

	exitRet := buildTestIPv4UDP(pubIP, localCtx.LocalMeshIPv4, 443, 46000, []byte("res"))
	exitRetInfo, _ := l3.Parse(exitRet)
	if v := rtr.ClassifyIngress(exitPeer, &localCtx, ct, exitRet, exitRetInfo); !v.Allowed {
		t.Fatalf("valid exit return dropped: %+v", v)
	}
	for _, bad := range []string{"10.240.0.10", "169.254.169.254", "127.0.0.1", "10.0.0.1"} {
		badPkt := buildTestIPv4UDP(netip.MustParseAddr(bad), localCtx.LocalMeshIPv4, 443, 46000, []byte("spoof"))
		badInfo, _ := l3.Parse(badPkt)
		if v := rtr.ClassifyIngress(exitPeer, &localCtx, ct, badPkt, badInfo); v.Allowed {
			t.Fatalf("compromised exit node spoofed %s and was allowed", bad)
		}
	}

	// 4. Interop Zone strips NodeID tags and requires allowInteropDowngrade: true.
	interopPkt := buildTestIPv4UDP(netip.MustParseAddr("100.64.0.7"), localCtx.LocalMeshIPv4, 40000, 80, []byte("ts"))
	interopInfo, _ := l3.Parse(interopPkt)
	iv := rtr.ClassifyIngress(peer, &localCtx, ct, interopPkt, interopInfo)
	if !iv.Allowed || iv.SrcPrincipal.Zone != "zone:interop-ts" || len(iv.SrcPrincipal.Tags) != 0 {
		t.Fatalf("unexpected interop verdict: %+v", iv)
	}
	polNoDowngrade, err := acl.Compile(acl.PolicySpec{
		DefaultAction: acl.ActionDeny,
		Rules: []acl.RuleSpec{{
			ID: "missing-downgrade", Src: []string{"zone:interop-ts"}, Dst: []string{"tag:app"}, Proto: "udp", Ports: []string{"80"}, Action: acl.ActionAllow,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec := polNoDowngrade.Evaluate(iv.SrcPrincipal, iv.DstPrincipal, l3.ProtoUDP, 80); dec.Allowed {
		t.Fatal("interop zone allowed without allowInteropDowngrade: true")
	}

	// 5. gVisor NetstackDevice pre-connect filter blocks IMDS/loopback/self-IP including IPv4-mapped IPv6.
	ef := routing.NewEgressFilter(routing.EgressFilterConfig{
		Mode:              routing.EgressModeExitNode,
		VPNInterfaceCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		HostLocalIPs:      []netip.Addr{netip.MustParseAddr("203.0.113.55")},
	})
	ns, err := device.NewNetstackDevice(device.NetstackConfig{
		LocalIPv4: localCtx.LocalMeshIPv4,
		PreConnectFilter: func(_ context.Context, network string, dst netip.AddrPort) error {
			proto := routing.EgressProtoTCP
			if strings.HasPrefix(network, "udp") {
				proto = routing.EgressProtoUDP
			}
			return ef.Check(proto, dst.Addr())
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	for _, blocked := range []string{"127.0.0.1:80", "169.254.169.254:80", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "203.0.113.55:443", "10.240.0.1:53"} {
		addrStr := blocked
		if !strings.Contains(addrStr, "]:") && strings.Count(addrStr, ":") > 1 {
			addrStr = "[" + addrStr + "]:80"
		}
		if _, err := ns.DialContext(context.Background(), "tcp", addrStr); !errors.Is(err, device.ErrDestinationBlocked) {
			t.Fatalf("expected %s blocked by gvisor pre-connect filter, got %v", addrStr, err)
		}
	}
}

func TestNetVerifyMultiMeshDNSAndMigrate(t *testing.T) {
	// Multi-Mesh isolation.
	mm := multimesh.NewManager("tailscale0", "wt0")
	if err := mm.Mount(multimesh.MeshMount{
		MeshID: "m1", Slug: "ops", TUNName: "ivm0",
		PrimaryCIDRs:   []netip.Prefix{netip.MustParsePrefix("10.240.0.0/16")},
		ExitNodeActive: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mm.Mount(multimesh.MeshMount{
		MeshID: "m2", Slug: "dup", TUNName: "ivm1",
		PrimaryCIDRs: []netip.Prefix{netip.MustParsePrefix("10.240.1.0/24")},
	}); !errors.Is(err, multimesh.ErrPrimaryCIDROverlap) {
		t.Fatalf("expected ErrPrimaryCIDROverlap, got %v", err)
	}
	if err := mm.Mount(multimesh.MeshMount{
		MeshID: "m3", Slug: "corp", TUNName: "ivm2",
		PrimaryCIDRs:   []netip.Prefix{netip.MustParsePrefix("10.241.0.0/16")},
		ExitNodeActive: true,
	}); !errors.Is(err, multimesh.ErrMultipleExitNodes) {
		t.Fatalf("expected ErrMultipleExitNodes, got %v", err)
	}

	// DNS-to-CIDR containment + daemon auto-disable + dot boundary.
	resp := dns.NewResponder(dns.Config{
		MeshSlug:         "ops",
		ServiceIPv4:      netip.MustParseAddr("10.240.0.1"),
		InteropZoneCIDRs: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		Detector:         dns.StaticDetector{Tailscaled: true},
	})
	dropped := resp.SetBridgedPeers([]dns.BridgedRecord{
		{Provider: "ts", Hostname: "ok", IPv4: netip.MustParseAddr("100.64.1.2")},
		{Provider: "ts", Hostname: "leak", IPv4: netip.MustParseAddr("192.168.1.99")},
	})
	if dropped != 1 {
		t.Fatalf("expected 1 out-of-CIDR bridged IP dropped, got %d", dropped)
	}
	qLeak := new(mdns.Msg)
	qLeak.SetQuestion("leak.ts.ivmesh.internal.", mdns.TypeA)
	if len(resp.Resolve(context.Background(), qLeak).Answer) != 0 {
		t.Fatal("out-of-CIDR bridged DNS record leaked")
	}
	qTS := new(mdns.Msg)
	qTS.SetQuestion("box.ts.net.", mdns.TypeA)
	if ans := resp.Resolve(context.Background(), qTS); ans.Rcode != mdns.RcodeRefused {
		t.Fatalf("expected REFUSED for *.ts.net when tailscaled running, got %d", ans.Rcode)
	}
	qLookalike := new(mdns.Msg)
	qLookalike.SetQuestion("evilivmesh.internal.", mdns.TypeA)
	if ans := resp.Resolve(context.Background(), qLookalike); ans.Rcode == mdns.RcodeNameError {
		t.Fatal("lookalike domain evilivmesh.internal. was swallowed as NXDOMAIN")
	}

	// Tailscale HuJSON migration -> strict v1alpha1 YAML with assertions.
	hujson := []byte(`{
		// comment
		"tagOwners": { "tag:api": ["autogroup:admin",], },
		"acls": [ { "action": "accept", "src": ["tag:api"], "dst": ["tag:db:5432"], }, ],
		"tests": [ { "src": "tag:api", "accept": ["tag:db:5432"], "deny": ["tag:db:22"], }, ],
	}`)
	mig, err := interop.MigrateTailscale("ops", hujson)
	if err != nil {
		t.Fatalf("MigrateTailscale: %v", err)
	}
	loaded, err := config.LoadMeshPolicy(mig.PolicyYAML)
	if err != nil {
		t.Fatalf("LoadMeshPolicy on migrated YAML: %v", err)
	}
	if len(loaded.Spec.Assertions) != 2 {
		t.Fatalf("expected 2 generated assertions, got %d", len(loaded.Spec.Assertions))
	}
}

func TestNetVerifyWebUIAndVKB(t *testing.T) {
	// 95-slot bijection check.
	kt, err := webui.NewKeyTranslator(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[byte]bool, webui.SlotCount)
	for i := range webui.SlotCount {
		ps, err := webui.PhysicalForSlot(i)
		if err != nil {
			t.Fatal(err)
		}
		b, ok := kt.Translate(ps.Code, ps.Shift)
		if !ok {
			t.Fatalf("slot %d (%s, shift=%v) failed translate", i, ps.Code, ps.Shift)
		}
		if b < 0x20 || b > 0x7E {
			t.Fatalf("byte out of printable ASCII range: %#x", b)
		}
		seen[b] = true
	}
	if len(seen) != webui.SlotCount {
		t.Fatalf("expected 95 unique ASCII chars, got %d", len(seen))
	}
	if _, ok := kt.Translate("Space", true); ok {
		t.Fatal("Shift+Space must be unmapped no-op")
	}
	kt.Wipe()
	for i, b := range kt.Table() {
		if b != 0 {
			t.Fatalf("table[%d]=%d not wiped", i, b)
		}
	}

	// Hardened loopback WebUI security checks.
	srv, err := webui.NewServer("127.0.0.1:43123", webui.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	nonce, err := srv.IssueLaunchNonce()
	if err != nil {
		t.Fatal(err)
	}

	// Bad Host -> 403.
	reqBadHost := httptest.NewRequest(http.MethodGet, "http://evil.example/auth/launch?nonce="+nonce, nil)
	reqBadHost.Host = "evil.example"
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, reqBadHost)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("bad Host status=%d want 403", rw.Code)
	}

	// Valid launch -> 303 + HttpOnly + SameSite=Strict + CSP.
	reqOK := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43123/auth/launch?nonce="+nonce, nil)
	reqOK.Host = "127.0.0.1:43123"
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, reqOK)
	if rw.Code != http.StatusSeeOther {
		t.Fatalf("launch status=%d want 303", rw.Code)
	}
	if rw.Header().Get("Content-Security-Policy") == "" || rw.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing strict security headers")
	}
	cookies := rw.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie attributes: %+v", cookies)
	}

	// Replayed nonce -> 401.
	reqReplay := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:43123/auth/launch?nonce="+nonce, nil)
	reqReplay.Host = "127.0.0.1:43123"
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, reqReplay)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("replayed nonce status=%d want 401", rw.Code)
	}
}
