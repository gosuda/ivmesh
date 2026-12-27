package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
	"gosuda.org/ivmesh/internal/control/statemachine"
	"gosuda.org/ivmesh/internal/crypto/cert"
	"gosuda.org/ivmesh/internal/crypto/sign"
)

const bootstrapPreAuthEnvVar = "IVMESH_BOOTSTRAP_PREAUTH"

type bootstrapManifest struct {
	MeshID            string   `json:"meshId"`
	ProfileB64        string   `json:"profileB64"`
	TrustBundleB64    string   `json:"trustBundleB64"`
	InitialPolicyB64  string   `json:"initialPolicyB64"`
	PreAuthKeyHashHex string   `json:"preAuthKeyHashHex,omitempty"`
	PreAuthTags       []string `json:"preAuthTags,omitempty"`
	PreAuthReusable   bool     `json:"preAuthReusable,omitempty"`
}

func newKeygenCmd() *cobra.Command {
	var dataDir string
	var replicaID string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate a persistent Cat-5 replica signing keypair",
		RunE: func(_ *cobra.Command, _ []string) error {
			if strings.TrimSpace(dataDir) == "" {
				return errors.New("--data-dir is required")
			}
			if strings.TrimSpace(replicaID) == "" {
				replicaID = "replica-0"
			}
			_, err := generateReplicaKeyFiles(dataDir, replicaID, sign.SuiteMLDSA87Ed448)
			return err
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "Replica data directory for replica.key and replica.pub.json")
	cmd.Flags().StringVar(&replicaID, "replica-id", "replica-0", "Unique replica identifier")
	return cmd
}

type bootstrapOptions struct {
	outPath          string
	profileOutPath   string
	meshID           string
	ipv4CIDR         string
	ivnpNetID        uint32
	controlEndpoints []string
	replicaPubFiles  []string
	strictCamouflage bool
	defaultAllow     bool
	preAuthReusable  bool
	preAuthTags      []string
	partitionSecret  string
}

func newBootstrapCmd() *cobra.Command {
	var opts bootstrapOptions
	cmd := &cobra.Command{
		Use:   "bootstrap",
		Short: "Generate an offline Root CA, signed replica certs, trust bundle, and bootstrap manifest",
		RunE: func(_ *cobra.Command, _ []string) error {
			return runBootstrapCmd(opts)
		},
	}
	cmd.Flags().StringVar(&opts.outPath, "out", "", "Output path for bootstrap.json")
	cmd.Flags().StringVar(&opts.profileOutPath, "profile-out", "", "Optional output path for MeshProfile YAML")
	cmd.Flags().StringVar(&opts.meshID, "mesh-id", "mesh-ops", "Mesh identifier")
	cmd.Flags().StringVar(&opts.ipv4CIDR, "ipv4-cidr", v1alpha1.DefaultIPv4CIDR, "Mesh IPv4 CIDR")
	cmd.Flags().Uint32Var(&opts.ivnpNetID, "ivnp-net-id", v1alpha1.DefaultIVNPNetID, "IVNP network ID")
	cmd.Flags().StringSliceVar(&opts.controlEndpoints, "control-endpoint", nil, "Control plane endpoint URL(s)")
	cmd.Flags().StringSliceVar(&opts.replicaPubFiles, "replica-pub", nil, "Path(s) to replica.pub.json files")
	cmd.Flags().BoolVar(&opts.strictCamouflage, "strict-camouflage", false, "Enable IPv4-only strict camouflage profile")
	cmd.Flags().BoolVar(&opts.defaultAllow, "default-allow", true, "Set initial mesh policy default action to allow")
	cmd.Flags().BoolVar(&opts.preAuthReusable, "preauth-reusable", true, "Make bootstrap pre-auth key reusable")
	cmd.Flags().StringSliceVar(&opts.preAuthTags, "preauth-tag", nil, "Default tag(s) assigned by bootstrap pre-auth key")
	cmd.Flags().StringVar(&opts.partitionSecret, "ivnp-partition-secret", "", "Optional IVNP partition secret string")
	return cmd
}

func runBootstrapCmd(opts bootstrapOptions) error {
	if strings.TrimSpace(opts.outPath) == "" || len(opts.replicaPubFiles) == 0 {
		return errors.New("--out and at least one --replica-pub are required")
	}
	rootSuite := sign.Default()
	rootPub, rootPriv, err := rootSuite.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(rootPriv)

	outDir := filepath.Dir(opts.outPath)
	if err := writeFileAtomic0600(filepath.Join(outDir, "root.key"), rootPriv); err != nil {
		return err
	}

	now := time.Now().Unix()
	votingCerts, err := signReplicaPubFiles(opts, rootSuite, rootPriv, now)
	if err != nil {
		return err
	}
	qr := uint32(len(votingCerts)/2 + 1)
	tb, err := buildSignedTrustBundle(trustBundleSignInput{
		meshID:         opts.meshID,
		requiredQuorum: qr,
		rootSuite:      rootSuite,
		rootPub:        rootPub,
		rootPriv:       rootPriv,
		voting:         votingCerts,
		now:            now,
	})
	if err != nil {
		return err
	}
	profile := buildBootstrapProfile(opts, tb)
	policy := buildBootstrapPolicy(opts.defaultAllow)

	if err := writeBootstrapManifest(opts, profile, tb, policy); err != nil {
		return err
	}
	if opts.profileOutPath != "" {
		return writeBootstrapProfileYAML(opts.profileOutPath, opts.meshID, profile)
	}
	return nil
}

func signReplicaPubFiles(
	opts bootstrapOptions,
	rootSuite sign.Suite,
	rootPriv []byte,
	now int64,
) ([]*v1alpha1.SignedReplicaCert, error) {
	voting := make([]*v1alpha1.SignedReplicaCert, 0, len(opts.replicaPubFiles))
	for i, pubPath := range opts.replicaPubFiles {
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			return nil, err
		}
		var pubRec replicaPubFile
		if err := json.Unmarshal(raw, &pubRec); err != nil {
			return nil, fmt.Errorf("decode %s: %w", pubPath, err)
		}
		pubBytes, err := hex.DecodeString(pubRec.PublicKeyHex)
		if err != nil || len(pubBytes) == 0 {
			return nil, fmt.Errorf("invalid publicKeyHex in %s", pubPath)
		}
		rcBody, err := (&v1alpha1.ReplicaCertBody{
			MeshId:        opts.meshID,
			ReplicaId:     []byte(pubRec.ReplicaID),
			SignSuiteId:   uint32(pubRec.SignSuiteID),
			PublicKey:     pubBytes,
			CanSignCa:     true,
			NotBeforeUnix: now - 300,
			NotAfterUnix:  now + 365*24*3600,
			Serial:        uint64(i + 1),
		}).MarshalVT()
		if err != nil {
			return nil, err
		}
		rcDigest := cert.ReplicaCertProtoSignDigest(rcBody)
		rcSig, err := rootSuite.Sign(rand.Reader, rootPriv, rcDigest[:])
		if err != nil {
			return nil, err
		}
		sc := &v1alpha1.SignedReplicaCert{
			BodyBytes:       rcBody,
			RootSignSuiteId: uint32(rootSuite.ID()),
			RootSignature:   rcSig,
		}
		scWire, err := sc.MarshalVT()
		if err != nil {
			return nil, err
		}
		certPath := filepath.Join(filepath.Dir(pubPath), "replica.cert")
		if err := writeFileAtomic0600(certPath, scWire); err != nil {
			return nil, err
		}
		voting = append(voting, sc)
	}
	return voting, nil
}

type trustBundleSignInput struct {
	meshID         string
	requiredQuorum uint32
	rootSuite      sign.Suite
	rootPub        []byte
	rootPriv       []byte
	voting         []*v1alpha1.SignedReplicaCert
	now            int64
}

func buildSignedTrustBundle(in trustBundleSignInput) (*v1alpha1.SignedReplicaTrustBundle, error) {
	tbBody, err := (&v1alpha1.ReplicaTrustBundleBody{
		MeshId:                   in.meshID,
		RootEpoch:                1,
		RequiredQuorum:           in.requiredQuorum,
		RootSignSuiteId:          uint32(in.rootSuite.ID()),
		RootPublicKey:            bytes.Clone(in.rootPub),
		ActiveVotingReplicaCerts: in.voting,
		IssuedAtUnix:             in.now,
	}).MarshalVT()
	if err != nil {
		return nil, err
	}
	tbDigest := cert.TrustBundleProtoSignDigest(tbBody)
	tbSig, err := in.rootSuite.Sign(rand.Reader, in.rootPriv, tbDigest[:])
	if err != nil {
		return nil, err
	}
	return &v1alpha1.SignedReplicaTrustBundle{
		BodyBytes:       tbBody,
		RootSignSuiteId: uint32(in.rootSuite.ID()),
		RootSignature:   tbSig,
	}, nil
}

func buildBootstrapProfile(opts bootstrapOptions, tb *v1alpha1.SignedReplicaTrustBundle) *v1alpha1.MeshProfileSpec {
	mtu := v1alpha1.DefaultTUNMTU
	ipv6 := true
	if opts.strictCamouflage {
		mtu = v1alpha1.StrictCamouflageMTU
		ipv6 = false
	}
	var partSecret []byte
	if opts.partitionSecret != "" {
		partSecret = []byte(opts.partitionSecret)
	}
	return &v1alpha1.MeshProfileSpec{
		MeshId:           opts.meshID,
		IvnpNetId:        opts.ivnpNetID,
		PartitionSecret:  partSecret,
		Ipv4Cidr:         opts.ipv4CIDR,
		Ipv6Enabled:      ipv6,
		StrictCamouflage: opts.strictCamouflage,
		TunMtu:           mtu,
		KemSuiteId:       uint32(v1alpha1.KEMSuiteP521MLKEM1024),
		SignSuiteId:      uint32(v1alpha1.SignSuiteMLDSA87Ed448),
		PreferredAeads: []uint32{
			uint32(v1alpha1.AEADSuiteAES256GCM),
			uint32(v1alpha1.AEADSuiteXChaCha20Poly1305),
		},
		NodeCertTtlSeconds: v1alpha1.DefaultNodeCertTTLSeconds,
		ControlEndpoints:   append([]string(nil), opts.controlEndpoints...),
		TrustBundle:        tb,
	}
}

func buildBootstrapPolicy(defaultAllow bool) *v1alpha1.MeshPolicySpec {
	action := "deny"
	if defaultAllow {
		action = "allow"
	}
	return &v1alpha1.MeshPolicySpec{DefaultAction: action}
}

func writeBootstrapManifest(
	opts bootstrapOptions,
	profile *v1alpha1.MeshProfileSpec,
	tb *v1alpha1.SignedReplicaTrustBundle,
	policy *v1alpha1.MeshPolicySpec,
) error {
	profRaw, err := profile.MarshalVT()
	if err != nil {
		return err
	}
	tbRaw, err := tb.MarshalVT()
	if err != nil {
		return err
	}
	polRaw, err := policy.MarshalVT()
	if err != nil {
		return err
	}
	m := bootstrapManifest{
		MeshID:           opts.meshID,
		ProfileB64:       base64.StdEncoding.EncodeToString(profRaw),
		TrustBundleB64:   base64.StdEncoding.EncodeToString(tbRaw),
		InitialPolicyB64: base64.StdEncoding.EncodeToString(polRaw),
		PreAuthTags:      opts.preAuthTags,
		PreAuthReusable:  opts.preAuthReusable,
	}
	if secret := strings.TrimSpace(os.Getenv(bootstrapPreAuthEnvVar)); secret != "" {
		sum := sha512.Sum512([]byte(secret))
		m.PreAuthKeyHashHex = hex.EncodeToString(sum[:])
	}
	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic0600(opts.outPath, encoded)
}

func writeBootstrapProfileYAML(path, meshID string, spec *v1alpha1.MeshProfileSpec) error {
	res := &v1alpha1.MeshProfile{
		ApiVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindMeshProfile,
		Metadata:   &v1alpha1.ObjectMeta{Name: meshID},
		Spec:       spec,
	}
	yb, err := config.MarshalYAML(res)
	if err != nil {
		return err
	}
	return writeFileAtomic0600(path, yb)
}

type decodedBootstrapManifest struct {
	manifest bootstrapManifest
	profile  v1alpha1.MeshProfileSpec
	tb       v1alpha1.SignedReplicaTrustBundle
	policy   v1alpha1.MeshPolicySpec
}

func decodeBootstrapManifest(manifestPath string) (*decodedBootstrapManifest, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("ivmesh-control: read bootstrap manifest %q: %w", manifestPath, err)
	}
	out := &decodedBootstrapManifest{}
	if err := json.Unmarshal(raw, &out.manifest); err != nil {
		return nil, fmt.Errorf("ivmesh-control: parse bootstrap manifest: %w", err)
	}
	profRaw, err := base64.StdEncoding.DecodeString(out.manifest.ProfileB64)
	if err != nil {
		return nil, err
	}
	tbRaw, err := base64.StdEncoding.DecodeString(out.manifest.TrustBundleB64)
	if err != nil {
		return nil, err
	}
	polRaw, err := base64.StdEncoding.DecodeString(out.manifest.InitialPolicyB64)
	if err != nil {
		return nil, err
	}
	if err := out.profile.UnmarshalVT(profRaw); err != nil {
		return nil, err
	}
	if err := out.tb.UnmarshalVT(tbRaw); err != nil {
		return nil, err
	}
	if err := out.policy.UnmarshalVT(polRaw); err != nil {
		return nil, err
	}
	return out, nil
}

func submitBootstrapCommand(ctx context.Context, rt *controlRuntime, cmd *v1alpha1.ControlCommand) (v1alpha1.CommandStatus, error) {
	batchRaw, err := (&v1alpha1.ControlCommandBatch{Commands: []*v1alpha1.ControlCommand{cmd}}).MarshalVT()
	if err != nil {
		return 0, err
	}
	subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	replyBytes, err := rt.submit(subCtx, statemachine.OpControlBatch, batchRaw)
	if err != nil {
		return 0, fmt.Errorf("ivmesh-control: bootstrap submit: %w", err)
	}
	var reply v1alpha1.ControlCommandBatchReply
	if err := reply.UnmarshalVT(replyBytes); err != nil {
		return 0, err
	}
	if len(reply.Results) != 1 {
		return 0, errors.New("ivmesh-control: empty bootstrap command reply")
	}
	res := reply.Results[0]
	if res.Status != v1alpha1.CommandStatus_COMMAND_STATUS_OK &&
		res.Status != v1alpha1.CommandStatus_COMMAND_STATUS_ALREADY_EXISTS {
		return res.Status, fmt.Errorf("ivmesh-control: bootstrap command failed: %v %s", res.Status, res.ErrorMessage)
	}
	return res.Status, nil
}

func waitPrimaryOrMeshPresent(ctx context.Context, rt *controlRuntime, meshID string, timeout time.Duration) (bool, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if rt.sm.MeshMeta(meshID) != nil {
			return false, nil
		}
		if rt.isPrimary() {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-deadline.C:
			return false, errors.New("ivmesh-control: timed out waiting for primary or replicated bootstrap mesh")
		case <-ticker.C:
		}
	}
}

func applyBootstrapManifest(ctx context.Context, rt *controlRuntime, manifestPath string) error {
	dm, err := decodeBootstrapManifest(manifestPath)
	if err != nil {
		return err
	}
	// Skip command submission if the mesh already exists (restart or follower replica).
	if rt.sm.MeshMeta(dm.manifest.MeshID) != nil {
		rt.wakeSigner()
		return waitMeshPolicySealed(ctx, rt.sm, dm.manifest.MeshID, 15*time.Second)
	}
	isPrimary, err := waitPrimaryOrMeshPresent(ctx, rt, dm.manifest.MeshID, 15*time.Second)
	if err != nil {
		return err
	}
	if isPrimary {
		var reqID1 [16]byte
		_, _ = rand.Read(reqID1[:])
		createStatus, err := submitBootstrapCommand(ctx, rt, &v1alpha1.ControlCommand{
			ClientRequestId: reqID1[:],
			MeshId:          dm.manifest.MeshID,
			Body: &v1alpha1.ControlCommand_CreateMesh{
				CreateMesh: &v1alpha1.CreateMeshCmd{
					Profile:       &dm.profile,
					TrustBundle:   &dm.tb,
					InitialPolicy: &dm.policy,
				},
			},
		})
		if err != nil {
			return err
		}
		// Only seed the bootstrap PreAuthKey on fresh mesh creation so restarts
		// never reactivate a consumed single-use PreAuthKey.
		if createStatus == v1alpha1.CommandStatus_COMMAND_STATUS_OK && dm.manifest.PreAuthKeyHashHex != "" {
			pakHash, err := hex.DecodeString(dm.manifest.PreAuthKeyHashHex)
			if err != nil || len(pakHash) == 0 {
				return errors.New("ivmesh-control: invalid preAuthKeyHashHex in bootstrap manifest")
			}
			var reqID2 [16]byte
			_, _ = rand.Read(reqID2[:])
			if _, err := submitBootstrapCommand(ctx, rt, &v1alpha1.ControlCommand{
				ClientRequestId: reqID2[:],
				MeshId:          dm.manifest.MeshID,
				Body: &v1alpha1.ControlCommand_CreatePreAuthKey{
					CreatePreAuthKey: &v1alpha1.CreatePreAuthKeyCmd{
						KeyHash:       pakHash,
						CreatedBy:     "bootstrap",
						Tags:          dm.manifest.PreAuthTags,
						Reusable:      dm.manifest.PreAuthReusable,
						ExpiresAtNano: time.Now().Add(365 * 24 * time.Hour).UnixNano(),
					},
				},
			}); err != nil {
				return err
			}
		}
	}
	rt.wakeSigner()
	return waitMeshPolicySealed(ctx, rt.sm, dm.manifest.MeshID, 15*time.Second)
}

func waitMeshPolicySealed(ctx context.Context, sm *statemachine.StateMachine, meshID string, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if meta := sm.MeshMeta(meshID); meta != nil && meta.SealedPolicy != nil && len(meta.SealedPolicy.QuorumSignatures) > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("ivmesh-control: timed out waiting for initial policy quorum seal on mesh %q", meshID)
		case <-ticker.C:
		}
	}
}
