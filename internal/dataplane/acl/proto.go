package acl

import (
	"fmt"

	v1alpha1 "gosuda.org/ivmesh/api/ivmesh/v1alpha1"
)

// SpecFromProto converts a v1alpha1.MeshPolicySpec into a PolicySpec ready for Compile.
func SpecFromProto(pb *v1alpha1.MeshPolicySpec) (PolicySpec, error) {
	if pb == nil {
		return PolicySpec{DefaultAction: ActionDeny}, nil
	}
	defAction, err := ParseAction(pb.GetDefaultAction())
	if err != nil {
		return PolicySpec{}, fmt.Errorf("acl: defaultAction: %w", err)
	}
	spec := PolicySpec{
		DefaultAction: defAction,
		Rules:         make([]RuleSpec, 0, len(pb.GetRules())),
		Assertions:    make([]AssertionSpec, 0, len(pb.GetAssertions())),
	}
	for i, r := range pb.GetRules() {
		if r == nil {
			continue
		}
		act, err := ParseAction(r.GetAction())
		if err != nil {
			return PolicySpec{}, fmt.Errorf("acl: rule %d (%q): %w", i, r.GetId(), err)
		}
		spec.Rules = append(spec.Rules, RuleSpec{
			ID:                    r.GetId(),
			Src:                   append([]string(nil), r.GetSrc()...),
			Dst:                   append([]string(nil), r.GetDst()...),
			Proto:                 r.GetProto(),
			Ports:                 append([]string(nil), r.GetPorts()...),
			Action:                act,
			AllowInteropDowngrade: r.GetAllowInteropDowngrade(),
		})
	}
	for i, a := range pb.GetAssertions() {
		if a == nil {
			continue
		}
		exp, err := ParseAction(a.GetExpect())
		if err != nil {
			return PolicySpec{}, fmt.Errorf("acl: assertion %d: %w", i, err)
		}
		spec.Assertions = append(spec.Assertions, AssertionSpec{
			Src:    a.GetSrc(),
			Dst:    a.GetDst(),
			Proto:  a.GetProto(),
			Expect: exp,
		})
	}
	return spec, nil
}

// CompileProto compiles a v1alpha1.MeshPolicy directly into a CompiledPolicy.
func CompileProto(mp *v1alpha1.MeshPolicy) (*CompiledPolicy, error) {
	if mp == nil || mp.GetSpec() == nil {
		return DefaultDenyPolicy(), nil
	}
	spec, err := SpecFromProto(mp.GetSpec())
	if err != nil {
		return nil, err
	}
	return Compile(spec)
}

// EvaluateProtoAssertions compiles mp and evaluates its assertions block for
// ivmesh policy test.
func EvaluateProtoAssertions(mp *v1alpha1.MeshPolicy) ([]AssertionResult, error) {
	if mp == nil || mp.GetSpec() == nil {
		return nil, nil
	}
	spec, err := SpecFromProto(mp.GetSpec())
	if err != nil {
		return nil, err
	}
	compiled, err := Compile(spec)
	if err != nil {
		return nil, err
	}
	return EvaluateAssertions(compiled, spec.Assertions), nil
}
