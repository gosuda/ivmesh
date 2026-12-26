package main

import (
	"bytes"
	"strings"
	"testing"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

func TestVersionCmd(t *testing.T) {
	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got := strings.TrimSpace(buf.String()); got != v1alpha1.APIVersion {
		t.Fatalf("version=%q want %q", got, v1alpha1.APIVersion)
	}
}
