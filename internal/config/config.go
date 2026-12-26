package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"sigs.k8s.io/yaml"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

// ErrEmptyDocument is returned when a YAML manifest contains no content.
var ErrEmptyDocument = errors.New("config: empty YAML document")

type resourceHeader struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

// DetectResourceHeader inspects apiVersion and kind from a YAML or JSON manifest.
func DetectResourceHeader(data []byte) (apiVersion, kind string, err error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return "", "", ErrEmptyDocument
	}
	jsonBytes, err := yaml.YAMLToJSON(data)
	if err != nil {
		return "", "", fmt.Errorf("config: yaml to json: %w", err)
	}
	if len(bytes.TrimSpace(jsonBytes)) == 0 || bytes.Equal(bytes.TrimSpace(jsonBytes), []byte("null")) {
		return "", "", ErrEmptyDocument
	}
	var hdr resourceHeader
	if err := json.Unmarshal(jsonBytes, &hdr); err != nil {
		return "", "", fmt.Errorf("config: decode resource header: %w", err)
	}
	return hdr.APIVersion, hdr.Kind, nil
}

// LoadYAML converts a Kubernetes-style YAML manifest to JSON and unmarshals it
// strictly into dst with protojson.UnmarshalOptions{DiscardUnknown: false}.
func LoadYAML(data []byte, dst proto.Message) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return ErrEmptyDocument
	}
	jsonBytes, err := yaml.YAMLToJSON(data)
	if err != nil {
		return fmt.Errorf("config: yaml to json: %w", err)
	}
	trimmed := bytes.TrimSpace(jsonBytes)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ErrEmptyDocument
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("config: expected YAML mapping object, got %q", string(trimmed[:min(len(trimmed), 16)]))
	}
	opts := protojson.UnmarshalOptions{
		DiscardUnknown: false,
	}
	if err := opts.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("config: strict protojson unmarshal: %w", err)
	}
	return nil
}

// LoadFile reads a YAML file from disk and unmarshals it strictly into dst.
func LoadFile(path string, dst proto.Message) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config: read %s: %w", path, err)
	}
	return LoadYAML(data, dst)
}

// MarshalYAML encodes a protobuf message to canonical Kubernetes-style camelCase YAML.
func MarshalYAML(msg proto.Message) ([]byte, error) {
	jsonBytes, err := (protojson.MarshalOptions{
		UseProtoNames:   false,
		EmitUnpopulated: false,
	}).Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("config: protojson marshal: %w", err)
	}
	out, err := yaml.JSONToYAML(jsonBytes)
	if err != nil {
		return nil, fmt.Errorf("config: json to yaml: %w", err)
	}
	return out, nil
}

// LoadNodeConfig decodes, defaults, and validates a v1alpha1 NodeConfig YAML manifest.
func LoadNodeConfig(data []byte) (*v1alpha1.NodeConfig, error) {
	cfg := &v1alpha1.NodeConfig{}
	if err := LoadYAML(data, cfg); err != nil {
		return nil, err
	}
	ApplyNodeConfigDefaults(cfg)
	if err := ValidateNodeConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadNodeConfigFile reads, defaults, and validates a NodeConfig YAML file.
func LoadNodeConfigFile(path string) (*v1alpha1.NodeConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return LoadNodeConfig(data)
}

// LoadMeshProfile decodes, defaults, and validates a v1alpha1 MeshProfile YAML manifest.
func LoadMeshProfile(data []byte) (*v1alpha1.MeshProfile, error) {
	profile := &v1alpha1.MeshProfile{}
	if err := LoadYAML(data, profile); err != nil {
		return nil, err
	}
	ApplyMeshProfileDefaults(profile)
	if err := ValidateMeshProfile(profile); err != nil {
		return nil, err
	}
	return profile, nil
}

// LoadMeshProfileFile reads, defaults, and validates a MeshProfile YAML file.
func LoadMeshProfileFile(path string) (*v1alpha1.MeshProfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return LoadMeshProfile(data)
}

// LoadMeshPolicy decodes, defaults, and validates a v1alpha1 MeshPolicy YAML manifest.
// Assertions are preserved on the returned object so `ivmesh policy test` can evaluate them;
// callers admitting policy into VSR consensus must call StripPolicyAssertions or StripPolicySpecAssertions.
func LoadMeshPolicy(data []byte) (*v1alpha1.MeshPolicy, error) {
	policy := &v1alpha1.MeshPolicy{}
	if err := LoadYAML(data, policy); err != nil {
		return nil, err
	}
	ApplyMeshPolicyDefaults(policy)
	if err := ValidateMeshPolicy(policy); err != nil {
		return nil, err
	}
	return policy, nil
}

// LoadMeshPolicyFile reads, defaults, and validates a MeshPolicy YAML file.
func LoadMeshPolicyFile(path string) (*v1alpha1.MeshPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return LoadMeshPolicy(data)
}

// LoadControlServerConfig decodes, defaults, and validates a v1alpha1 ControlServerConfig YAML manifest.
func LoadControlServerConfig(data []byte) (*v1alpha1.ControlServerConfig, error) {
	cfg := &v1alpha1.ControlServerConfig{}
	if err := LoadYAML(data, cfg); err != nil {
		return nil, err
	}
	ApplyControlServerConfigDefaults(cfg)
	if err := ValidateControlServerConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// LoadControlServerConfigFile reads, defaults, and validates a ControlServerConfig YAML file.
func LoadControlServerConfigFile(path string) (*v1alpha1.ControlServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return LoadControlServerConfig(data)
}

// StripPolicyAssertions returns a deep copy of policy with spec.Assertions removed
// for control-plane admission and VSR persistence.
func StripPolicyAssertions(policy *v1alpha1.MeshPolicy) *v1alpha1.MeshPolicy {
	if policy == nil {
		return nil
	}
	cp := policy.CloneVT()
	if cp.Spec != nil {
		cp.Spec.Assertions = nil
	}
	return cp
}

// StripPolicySpecAssertions returns a deep copy of spec with Assertions removed
// for VSR consensus and SignedPolicyEpoch serialization.
func StripPolicySpecAssertions(spec *v1alpha1.MeshPolicySpec) *v1alpha1.MeshPolicySpec {
	if spec == nil {
		return nil
	}
	cp := spec.CloneVT()
	cp.Assertions = nil
	return cp
}
