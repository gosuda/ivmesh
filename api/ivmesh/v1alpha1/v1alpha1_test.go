package v1alpha1_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"sigs.k8s.io/yaml"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

// Compile-time check that VTProtoCodec satisfies connect.Codec.
var _ connect.Codec = v1alpha1.VTProtoCodec{}

func TestVTProtoRoundTripAllCoreTypes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		msg  interface {
			v1alpha1.VTMessage
			proto.Message
		}
		newDst func() interface {
			v1alpha1.VTMessage
			proto.Message
		}
	}{
		{
			name: "NodeConfig",
			msg: &v1alpha1.NodeConfig{
				ApiVersion: v1alpha1.APIVersion,
				Kind:       v1alpha1.KindNodeConfig,
				Metadata:   &v1alpha1.ObjectMeta{Name: "edge-1"},
				Spec: &v1alpha1.NodeConfigSpec{
					StateDir:          "/var/lib/ivmesh",
					LinuxRoutingTable: v1alpha1.DefaultLinuxRoutingTable,
					LinuxFwmark:       v1alpha1.DefaultLinuxFWMark,
					Meshes: []*v1alpha1.MeshMount{
						{Name: "ops", TunName: "ivm0", AcceptRoutes: true, AcceptDns: true},
					},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.NodeConfig{}
			},
		},
		{
			name: "MeshProfile",
			msg: &v1alpha1.MeshProfile{
				ApiVersion: v1alpha1.APIVersion,
				Kind:       v1alpha1.KindMeshProfile,
				Metadata:   &v1alpha1.ObjectMeta{Name: "ops-profile", Mesh: "ops"},
				Spec: &v1alpha1.MeshProfileSpec{
					MeshId:           "ops",
					IvnpNetId:        v1alpha1.DefaultIVNPNetID,
					Ipv4Cidr:         v1alpha1.DefaultIPv4CIDR,
					Ipv6Enabled:      true,
					TunMtu:           v1alpha1.DefaultTUNMTU,
					KemSuiteId:       uint32(v1alpha1.KEMSuiteP521MLKEM1024),
					SignSuiteId:      uint32(v1alpha1.SignSuiteMLDSA87Ed448),
					PreferredAeads:   []uint32{uint32(v1alpha1.AEADSuiteAES256GCM), uint32(v1alpha1.AEADSuiteXChaCha20Poly1305)},
					ControlEndpoints: []string{"https://ctrl-1.example.net"},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.MeshProfile{}
			},
		},
		{
			name: "MeshPolicy",
			msg: &v1alpha1.MeshPolicy{
				ApiVersion: v1alpha1.APIVersion,
				Kind:       v1alpha1.KindMeshPolicy,
				Metadata:   &v1alpha1.ObjectMeta{Name: "prod-access", Mesh: "ops"},
				Spec: &v1alpha1.MeshPolicySpec{
					DefaultAction: "deny",
					Rules: []*v1alpha1.PolicyRule{
						{Id: "db-read", Src: []string{"tag:api"}, Dst: []string{"tag:pg"}, Proto: "tcp", Ports: []string{"5432"}, Action: "allow"},
					},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.MeshPolicy{}
			},
		},
		{
			name: "ControlServerConfig",
			msg: &v1alpha1.ControlServerConfig{
				ApiVersion: v1alpha1.APIVersion,
				Kind:       v1alpha1.KindControlServerConfig,
				Metadata:   &v1alpha1.ObjectMeta{Name: "ctrl-0"},
				Spec: &v1alpha1.ControlServerSpec{
					ClusterId:    42,
					ReplicaIndex: 0,
					KemSuiteId:   uint32(v1alpha1.KEMSuiteP521MLKEM1024),
					SignSuiteId:  uint32(v1alpha1.SignSuiteMLDSA87Ed448),
					Vsr: &v1alpha1.VsrTuningConfig{
						ActiveCount:          3,
						ReplicationQuorumMax: 3,
						PipelineMax:          8,
						ClientsMax:           128,
						JournalSlots:         1024,
						CompactionOps:        32,
						MessageSizeMax:       1 << 20,
						BlockSize:            512 << 10,
						CheckpointMax:        4096,
					},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.ControlServerConfig{}
			},
		},
		{
			name: "SignedReplicaTrustBundle",
			msg: &v1alpha1.SignedReplicaTrustBundle{
				BodyBytes:       []byte("canonical-bundle"),
				RootSignSuiteId: uint32(v1alpha1.SignSuiteSLHDSASHAKE256s),
				RootSignature:   []byte("root-sig"),
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.SignedReplicaTrustBundle{}
			},
		},
		{
			name: "SignedNodeCert",
			msg: &v1alpha1.SignedNodeCert{
				BodyBytes: []byte("canonical-node-cert"),
				QuorumSignatures: []*v1alpha1.QuorumSignature{
					{SignerReplicaId: []byte{1}, SignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448), Signature: []byte("sig1")},
					{SignerReplicaId: []byte{2}, SignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448), Signature: []byte("sig2")},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.SignedNodeCert{}
			},
		},
		{
			name: "SignedNodeEndpoints",
			msg: &v1alpha1.SignedNodeEndpoints{
				BodyBytes:   []byte("endpoints"),
				SignSuiteId: uint32(v1alpha1.SignSuiteMLDSA87Ed448),
				Signature:   []byte("self-sig"),
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.SignedNodeEndpoints{}
			},
		},
		{
			name: "EncryptedEnvelope",
			msg: &v1alpha1.EncryptedEnvelope{
				SessionId:  make([]byte, 16),
				Seq:        7,
				Ciphertext: []byte("sealed-bytes"),
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.EncryptedEnvelope{}
			},
		},
		{
			name: "ControlCommandBatch",
			msg: &v1alpha1.ControlCommandBatch{
				Atomic: true,
				Commands: []*v1alpha1.ControlCommand{
					{
						ClientRequestId: []byte("0123456789abcdef"),
						MeshId:          "ops",
						Body: &v1alpha1.ControlCommand_RevokeNode{
							RevokeNode: &v1alpha1.RevokeNodeCmd{
								NodeId: []byte("0123456789abcdef"),
								Reason: "rotated",
							},
						},
					},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.ControlCommandBatch{}
			},
		},
		{
			name: "ControlCommandBatchReply",
			msg: &v1alpha1.ControlCommandBatchReply{
				ClusterOp: 99,
				Results: []*v1alpha1.ControlCommandResult{
					{Status: v1alpha1.CommandStatus_COMMAND_STATUS_OK, MeshRevision: 12, Sealed: true},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.ControlCommandBatchReply{}
			},
		},
		{
			name: "MeshDelta",
			msg: &v1alpha1.MeshDelta{
				MeshId:       "ops",
				MeshRevision: 12,
				NodesRemoved: [][]byte{[]byte("0123456789abcdef")},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.MeshDelta{}
			},
		},
		{
			name: "PeerStreamFrame_HandshakeInit",
			msg: &v1alpha1.PeerStreamFrame{
				Payload: &v1alpha1.PeerStreamFrame_HandshakeInit{
					HandshakeInit: &v1alpha1.HandshakeInit{
						ProtocolVersion: v1alpha1.ProtocolVersion,
						MeshId:          "ops",
						KemSuiteId:      uint32(v1alpha1.KEMSuiteP521MLKEM1024),
						OfferedAeads:    []uint32{uint32(v1alpha1.AEADSuiteAES256GCM)},
						SessionIdI:      1001,
						PskMeta:         &v1alpha1.PskMeta{Mode: 0, Epoch: 0, Fingerprint: make([]byte, 16)},
					},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.PeerStreamFrame{}
			},
		},
		{
			name: "StatusResponse",
			msg: &v1alpha1.StatusResponse{
				DaemonVersion: "0.1.0",
				UserspaceMode: true,
				Meshes: []*v1alpha1.MeshStatus{
					{Mesh: "ops", MeshId: "ops", TunMtu: 1280, KemSuiteId: uint32(v1alpha1.KEMSuiteP521MLKEM1024)},
				},
			},
			newDst: func() interface {
				v1alpha1.VTMessage
				proto.Message
			} {
				return &v1alpha1.StatusResponse{}
			},
		},
	}

	codec := v1alpha1.VTProtoCodec{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wire, err := tc.msg.MarshalVT()
			if err != nil {
				t.Fatalf("MarshalVT: %v", err)
			}
			if got, want := len(wire), tc.msg.SizeVT(); got != want {
				t.Fatalf("len(wire)=%d != SizeVT()=%d", got, want)
			}

			// Verify deterministic output on repeated MarshalVT calls.
			wire2, err := codec.Marshal(tc.msg)
			if err != nil {
				t.Fatalf("codec.Marshal: %v", err)
			}
			if !bytes.Equal(wire, wire2) {
				t.Fatalf("non-deterministic MarshalVT output")
			}

			dst := tc.newDst()
			if err := codec.Unmarshal(wire, dst); err != nil {
				t.Fatalf("codec.Unmarshal: %v", err)
			}
			if !proto.Equal(tc.msg, dst) {
				t.Fatalf("round-trip mismatch:\ngot:  %v\nwant: %v", dst, tc.msg)
			}

			// Verify YAML <-> JSON <-> protojson round-trip.
			jsonBytes, err := protojson.Marshal(tc.msg)
			if err != nil {
				t.Fatalf("protojson.Marshal: %v", err)
			}
			yamlBytes, err := yaml.JSONToYAML(jsonBytes)
			if err != nil {
				t.Fatalf("yaml.JSONToYAML: %v", err)
			}
			backJSON, err := yaml.YAMLToJSON(yamlBytes)
			if err != nil {
				t.Fatalf("yaml.YAMLToJSON: %v", err)
			}
			yamlDst := tc.newDst()
			if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(backJSON, yamlDst); err != nil {
				t.Fatalf("protojson.Unmarshal: %v", err)
			}
			if !proto.Equal(tc.msg, yamlDst) {
				t.Fatalf("YAML round-trip mismatch:\ngot:  %v\nwant: %v", yamlDst, tc.msg)
			}
		})
	}
}

func TestProtoSchemasForbidMapAndWeakCurves(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	forbidden := []string{"map<", "X25519", "Ed25519", "P-256", "secp256k1", "\u2014"}
	protoCount := 0
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".proto") {
			continue
		}
		protoCount++
		raw, err := os.ReadFile(filepath.Join(".", entry.Name()))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", entry.Name(), err)
		}
		text := string(raw)
		for _, tok := range forbidden {
			if strings.Contains(text, tok) {
				t.Errorf("%s contains forbidden token %q", entry.Name(), tok)
			}
		}
	}
	if protoCount == 0 {
		t.Fatal("expected at least one .proto file in api/ivmesh/v1alpha1")
	}
}
