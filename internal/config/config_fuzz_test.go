package config_test

import (
	"encoding/json"
	"testing"

	"sigs.k8s.io/yaml"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
	"gosuda.org/ivmesh/internal/config"
)

func injectUnknownField(yamlBytes []byte) ([]byte, bool) {
	jsonBytes, err := yaml.YAMLToJSON(yamlBytes)
	if err != nil {
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal(jsonBytes, &obj); err != nil || obj == nil {
		return nil, false
	}
	obj["unknownFuzzFieldXYZ"] = true
	mutated, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return mutated, true
}

func FuzzLoadYAMLAndValidate(f *testing.F) {
	validNodeYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: NodeConfig
metadata:
  name: host-a
spec:
  strictCoexistence: true
  metricsListenAddr: "127.0.0.1:9090"
  meshes:
    - name: ops
      inlineProfile:
        meshId: ops
        ipv4Cidr: 10.240.0.0/16
      tunName: ivm0
`
	validNodeJSON := `{"apiVersion":"ivmesh.gosuda.org/v1alpha1","kind":"NodeConfig","metadata":{"name":"host-json"},"spec":{"strictCoexistence":true,"meshes":[{"name":"ops","inlineProfile":{"meshId":"ops"}}]}}`

	validCtrlYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: ControlServerConfig
metadata:
  name: ctrl-0
spec:
  clusterId: 1001
  replicaIndex: 0
  nodeRpcListenAddr: "127.0.0.1:8443"
  adminUiListenAddr: "127.0.0.1:8080"
  vsrBusListenAddr: "127.0.0.1:9443"
  audit:
    mode: sqlite
    path: audit.sqlite
`
	validCtrlJSON := `{"apiVersion":"ivmesh.gosuda.org/v1alpha1","kind":"ControlServerConfig","spec":{"clusterId":1001,"audit":{"mode":"jsonl"}}}`

	validProfileYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshProfile
metadata:
  name: ops
spec:
  meshId: ops
  ipv4Cidr: 10.240.0.0/16
`

	validPolicyYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshPolicy
metadata:
  name: prod-access
  mesh: ops
spec:
  defaultAction: deny
  rules:
    - id: db-read
      src: ["tag:api"]
      dst: ["tag:pg"]
      proto: tcp
      ports: ["5432"]
      action: allow
`

	unknownFieldYAML := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: NodeConfig
spec:
  unknownExtraKey: true
`
	badAPIVersion := `
apiVersion: ivmesh.gosuda.org/v999
kind: ControlServerConfig
spec:
  clusterId: 1001
`
	classicalCtrl := `
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: ControlServerConfig
spec:
  clusterId: 1001
  kemSuiteId: 3
`

	seeds := []string{
		validNodeYAML,
		validNodeJSON,
		validCtrlYAML,
		validCtrlJSON,
		validProfileYAML,
		validPolicyYAML,
		unknownFieldYAML,
		badAPIVersion,
		classicalCtrl,
		"",
		"null",
		"[]",
		"- item1\n- item2\n",
		":::invalid yaml:::",
		"{",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _, _ = config.DetectResourceHeader(raw)
		fuzzCheckNodeConfig(t, raw)
		fuzzCheckControlServerConfig(t, raw)
		fuzzCheckMeshResources(t, raw)
		fuzzCheckInjectedUnknownFields(t, raw)
	})
}

func fuzzCheckNodeConfig(t *testing.T, raw []byte) {
	t.Helper()
	nc, err := config.LoadNodeConfig(raw)
	if err != nil {
		return
	}
	if err := config.ValidateNodeConfig(nc); err != nil {
		t.Fatalf("LoadNodeConfig succeeded but ValidateNodeConfig failed: %v", err)
	}
	marshaled, err := config.MarshalYAML(nc)
	if err != nil {
		return
	}
	if _, err := config.LoadNodeConfig(marshaled); err != nil {
		t.Fatalf("NodeConfig MarshalYAML round-trip failed: %v", err)
	}
	if mutated, ok := injectUnknownField(marshaled); ok {
		if err := config.LoadYAML(mutated, &v1alpha1.NodeConfig{}); err == nil {
			t.Fatalf("LoadYAML accepted NodeConfig with unknown field")
		}
	}
}

func fuzzCheckControlServerConfig(t *testing.T, raw []byte) {
	t.Helper()
	ctrl, err := config.LoadControlServerConfig(raw)
	if err != nil {
		return
	}
	if err := config.ValidateControlServerConfig(ctrl); err != nil {
		t.Fatalf("LoadControlServerConfig succeeded but ValidateControlServerConfig failed: %v", err)
	}
	marshaled, err := config.MarshalYAML(ctrl)
	if err != nil {
		return
	}
	if _, err := config.LoadControlServerConfig(marshaled); err != nil {
		t.Fatalf("ControlServerConfig MarshalYAML round-trip failed: %v", err)
	}
	if mutated, ok := injectUnknownField(marshaled); ok {
		if err := config.LoadYAML(mutated, &v1alpha1.ControlServerConfig{}); err == nil {
			t.Fatalf("LoadYAML accepted ControlServerConfig with unknown field")
		}
	}
}

func fuzzCheckMeshResources(t *testing.T, raw []byte) {
	t.Helper()
	if prof, err := config.LoadMeshProfile(raw); err == nil {
		if err := config.ValidateMeshProfile(prof); err != nil {
			t.Fatalf("LoadMeshProfile succeeded but ValidateMeshProfile failed: %v", err)
		}
	}
	if pol, err := config.LoadMeshPolicy(raw); err == nil {
		if err := config.ValidateMeshPolicy(pol); err != nil {
			t.Fatalf("LoadMeshPolicy succeeded but ValidateMeshPolicy failed: %v", err)
		}
	}
}

func fuzzCheckInjectedUnknownFields(t *testing.T, raw []byte) {
	t.Helper()
	mutated, ok := injectUnknownField(raw)
	if !ok {
		return
	}
	if err := config.LoadYAML(mutated, &v1alpha1.NodeConfig{}); err == nil {
		t.Fatalf("LoadYAML accepted NodeConfig with injected unknown field")
	}
	if err := config.LoadYAML(mutated, &v1alpha1.ControlServerConfig{}); err == nil {
		t.Fatalf("LoadYAML accepted ControlServerConfig with injected unknown field")
	}
}
