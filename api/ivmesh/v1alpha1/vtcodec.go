package v1alpha1

import (
	"fmt"

	"google.golang.org/protobuf/proto"
)

// VTMessage is implemented by generated vtprotobuf message types.
type VTMessage interface {
	MarshalVT() ([]byte, error)
	UnmarshalVT([]byte) error
	SizeVT() int
}

// VTProtoCodec implements connectrpc.com/connect.Codec using zero-reflection
// vtprotobuf MarshalVT and UnmarshalVT. Decoded messages are regular GC values
// and are never returned to a VT pool automatically.
type VTProtoCodec struct{}

// Name returns the ConnectRPC protobuf codec identifier.
func (VTProtoCodec) Name() string {
	return "proto"
}

// Marshal encodes msg using MarshalVT when available, falling back to proto.Marshal.
func (VTProtoCodec) Marshal(msg any) ([]byte, error) {
	if vt, ok := msg.(interface{ MarshalVT() ([]byte, error) }); ok {
		return vt.MarshalVT()
	}
	pm, ok := msg.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("v1alpha1: %T does not implement proto.Message", msg)
	}
	return proto.Marshal(pm)
}

// Unmarshal decodes data into msg using UnmarshalVT when available, falling back to proto.Unmarshal.
func (VTProtoCodec) Unmarshal(data []byte, msg any) error {
	if vt, ok := msg.(interface{ UnmarshalVT([]byte) error }); ok {
		return vt.UnmarshalVT(data)
	}
	pm, ok := msg.(proto.Message)
	if !ok {
		return fmt.Errorf("v1alpha1: %T does not implement proto.Message", msg)
	}
	return proto.Unmarshal(data, pm)
}
