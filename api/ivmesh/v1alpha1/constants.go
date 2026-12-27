package v1alpha1

const (
	// APIVersion is the Kubernetes-style version string for v1alpha1 manifests.
	APIVersion = "ivmesh.gosuda.org/v1alpha1"

	// Resource kinds for versioned configuration manifests.
	KindNodeConfig          = "NodeConfig"
	KindMeshProfile         = "MeshProfile"
	KindMeshPolicy          = "MeshPolicy"
	KindControlServerConfig = "ControlServerConfig"

	// ProtocolVersion is the current Cat-5 peer and control handshake protocol version.
	ProtocolVersion uint32 = 1

	// NIST Category 5 KEM wire suite IDs.
	KEMSuiteP521MLKEM1024  uint16 = 0x0001
	KEMSuiteX448SNTRUP1277 uint16 = 0x0002
	KEMSuiteP521Classical  uint16 = 0x0003

	// NIST Category 5 signature wire suite IDs.
	SignSuiteMLDSA87Ed448    uint16 = 0x0101
	SignSuiteSLHDSASHAKE256s uint16 = 0x0102
	SignSuiteSLHDSASHAKE256f uint16 = 0x0103
	SignSuiteSLHDSASHA2256s  uint16 = 0x0104
	SignSuiteSLHDSASHA2256f  uint16 = 0x0105

	// 256-bit AEAD wire suite IDs.
	AEADSuiteAES256GCM         uint16 = 0x0201
	AEADSuiteXChaCha20Poly1305 uint16 = 0x0202

	// Network and addressing defaults.
	DefaultIVNPNetID         uint32 = 107
	DefaultIPv4CIDR                 = "10.240.0.0/16"
	DefaultDomainSuffix             = "ivmesh.internal"
	DefaultTUNMTU            uint32 = 1280
	StrictCamouflageMTU      uint32 = 1046
	MaxMTUOverride           uint32 = 1420
	DefaultLinuxRoutingTable uint32 = 5300
	DefaultLinuxFWMark       uint32 = 0x40000

	// NodeCert TTL bounds (24 hours to 30 days, default 14 days).
	MinNodeCertTTLSeconds     uint64 = 24 * 3600
	DefaultNodeCertTTLSeconds uint64 = 14 * 24 * 3600
	MaxNodeCertTTLSeconds     uint64 = 30 * 24 * 3600

	// ConnectRPC procedure paths for ivmesh-control.
	ProcedureControlAuthHandshake    = "/ivmesh.v1alpha1.ControlAuthService/Handshake"
	ProcedureControlEnroll           = "/ivmesh.v1alpha1.ControlService/Enroll"
	ProcedureControlFetchCert        = "/ivmesh.v1alpha1.ControlService/FetchCert"
	ProcedureControlSubmitBatch      = "/ivmesh.v1alpha1.ControlService/SubmitBatch"
	ProcedureControlLinearizableRead = "/ivmesh.v1alpha1.ControlService/LinearizableRead"
	ProcedureControlSyncStream       = "/ivmesh.v1alpha1.ControlService/SyncStream"
	ProcedureControlUpdateEndpoints  = "/ivmesh.v1alpha1.ControlService/UpdateEndpoints"

	// ConnectRPC procedure paths for ivmeshd LocalAPI.
	ProcedureLocalAPIStatus      = "/ivmesh.v1alpha1.LocalAPIService/Status"
	ProcedureLocalAPIUp          = "/ivmesh.v1alpha1.LocalAPIService/Up"
	ProcedureLocalAPIDown        = "/ivmesh.v1alpha1.LocalAPIService/Down"
	ProcedureLocalAPIPing        = "/ivmesh.v1alpha1.LocalAPIService/Ping"
	ProcedureLocalAPINetcheck    = "/ivmesh.v1alpha1.LocalAPIService/Netcheck"
	ProcedureLocalAPIPair        = "/ivmesh.v1alpha1.LocalAPIService/Pair"
	ProcedureLocalAPIPairConfirm = "/ivmesh.v1alpha1.LocalAPIService/PairConfirm"
)

// IsValidKEMSuite reports whether id is a recognized KEM suite ID.
func IsValidKEMSuite(id uint16) bool {
	switch id {
	case KEMSuiteP521MLKEM1024, KEMSuiteX448SNTRUP1277, KEMSuiteP521Classical:
		return true
	default:
		return false
	}
}

// IsPostQuantumKEMSuite reports whether id is a post-quantum Cat-5 KEM suite.
func IsPostQuantumKEMSuite(id uint16) bool {
	return id == KEMSuiteP521MLKEM1024 || id == KEMSuiteX448SNTRUP1277
}

// IsValidSignSuite reports whether id is a recognized Cat-5 signature suite ID.
func IsValidSignSuite(id uint16) bool {
	switch id {
	case SignSuiteMLDSA87Ed448,
		SignSuiteSLHDSASHAKE256s,
		SignSuiteSLHDSASHAKE256f,
		SignSuiteSLHDSASHA2256s,
		SignSuiteSLHDSASHA2256f:
		return true
	default:
		return false
	}
}

// IsValidAEADSuite reports whether id is a recognized 256-bit AEAD suite ID.
func IsValidAEADSuite(id uint16) bool {
	return id == AEADSuiteAES256GCM || id == AEADSuiteXChaCha20Poly1305
}

// IsValidIVNPNetID reports whether netID is within 1..255 excluding reserved IDs (2, 105, 106).
func IsValidIVNPNetID(netID uint32) bool {
	if netID < 1 || netID > 255 {
		return false
	}
	return netID != 2 && netID != 105 && netID != 106
}
