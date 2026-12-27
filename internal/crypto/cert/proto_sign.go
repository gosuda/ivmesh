package cert

import "crypto/sha512"

const (
	// DefaultProtoCRLTTLSeconds bounds the validity window for protobuf-encoded
	// CRLBody payloads, which record issued_at_unix without an explicit expires_at.
	DefaultProtoCRLTTLSeconds int64 = 30 * 24 * 3600

	domProtoNodeCert    = "ivmesh-proto-node-cert-v1"
	domProtoCRL         = "ivmesh-proto-crl-v1"
	domProtoPolicyEpoch = "ivmesh-proto-policy-epoch-v1"
	domProtoReplicaCert = "ivmesh-proto-replica-cert-v1"
	domProtoTrustBundle = "ivmesh-proto-trust-bundle-v1"
)

func domainSHA512(domain string, bodyBytes []byte) [64]byte {
	h := sha512.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write(bodyBytes)
	var out [64]byte
	h.Sum(out[:0])
	return out
}

// NodeCertProtoSignDigest computes the domain-separated SHA-512 digest signed
// by quorum replicas over canonical vtprotobuf NodeCertBody bytes.
func NodeCertProtoSignDigest(bodyBytes []byte) [64]byte {
	return domainSHA512(domProtoNodeCert, bodyBytes)
}

// NodeEndpointsProtoSignDigest computes the domain-separated SHA-512 digest
// self-signed by a node over canonical vtprotobuf NodeEndpointsBody bytes.
func NodeEndpointsProtoSignDigest(bodyBytes []byte) [64]byte {
	return domainSHA512(domNodeEndpoints, bodyBytes)
}

// CRLProtoSignDigest computes the domain-separated SHA-512 digest signed by
// quorum replicas over canonical vtprotobuf CRLBody bytes.
func CRLProtoSignDigest(bodyBytes []byte) [64]byte {
	return domainSHA512(domProtoCRL, bodyBytes)
}

// PolicyEpochProtoSignDigest computes the domain-separated SHA-512 digest
// signed by quorum replicas over canonical vtprotobuf PolicyEpochBody bytes.
func PolicyEpochProtoSignDigest(bodyBytes []byte) [64]byte {
	return domainSHA512(domProtoPolicyEpoch, bodyBytes)
}

// ReplicaCertProtoSignDigest computes the domain-separated SHA-512 digest
// signed by the offline Mesh Root CA over vtprotobuf ReplicaCertBody bytes.
func ReplicaCertProtoSignDigest(bodyBytes []byte) [64]byte {
	return domainSHA512(domProtoReplicaCert, bodyBytes)
}

// TrustBundleProtoSignDigest computes the domain-separated SHA-512 digest
// signed by the offline Mesh Root CA over vtprotobuf ReplicaTrustBundleBody bytes.
func TrustBundleProtoSignDigest(bodyBytes []byte) [64]byte {
	return domainSHA512(domProtoTrustBundle, bodyBytes)
}
