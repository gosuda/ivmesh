# ivmesh Architecture Specification

This is the greenfield design specification for `ivmesh`, a zero-trust mesh VPN built on [gosuda.org/ivnp](https://github.com/gosuda/IVNP). It covers the client data plane, overlay networking, NIST Category 5 cryptography, the high-availability control plane, coexistence and bridging with Tailscale and NetBird, and multi-platform packaging.

For the replicated control-plane storage engine, incremental checkpointing, and replica scaling internals, see [state-machine.md](state-machine.md).

## Why we're building ivmesh

Tailscale, Headscale, and NetBird work well on open networks, but two design choices become hard limits in hostile networks or high-assurance environments. WireGuard's UDP wire signature is trivial for middleboxes to fingerprint and throttle, and its data plane is fixed to `X25519` without post-quantum key agreement or algorithm agility.

`ivmesh` splits transport obfuscation from end-to-end cryptography. Censorship resistance comes from `gosuda.org/ivnp`, whose Veil transports (VQUIC and VTLS) mimic browser TLS 1.3 and QUIC handshakes while keeping direct peer-to-peer links, roaming, and relayed fallback. Everything inside the `ivmesh` trust domain stays at NIST Category 5 post-quantum security, banning 256-bit curves (`X25519`, `Ed25519`, `P-256`, `secp256k1`) from node identity, key exchange, control RPCs, cluster consensus, and tunnel sessions.

We also want a practical migration path. A host can run `ivmeshd` alongside `tailscaled` and `netbird` without routing or DNS fights, bridge traffic selectively across an explicit trust boundary, or move completely to a self-hosted `ivmesh-control` cluster. One `ivmeshd` instance can attach to multiple isolated meshes at the same time, each with its own IVNP router, address space, TUN interface, ACL state, and split-DNS suffix.

We don't include a serverless gossip control plane in v1. Production meshes run on a centralized HA `ivmesh-control` cluster, while cached signed state and peer-to-peer revocation gossip keep the data plane and roaming working through controller outages. `ivmesh` also doesn't speak the proprietary WireGuard control protocols of Tailscale or NetBird directly.

## Monorepo layout and dependencies

Everything lives in one Go module (`gosuda.org/ivmesh`, Go 1.27+ to match `gosuda.org/ivnp`) so protobuf schemas and crypto suites never drift between binaries.

The repository contains four executables (`cmd/ivmeshd`, `cmd/ivmesh`, `cmd/ivmesh-control`, `cmd/ivmesh-tray`), versioned schemas under `api/ivmesh/v1alpha1`, public Go and mobile libraries (`pkg/ivmesh`, `pkg/mobile`), and internal packages under `internal/` (crypto suites, packet pipeline, ACL engine, OS networking, `supervsr` state machine, and interop adapters).

| Component | Package or library | Role |
| --- | --- | --- |
| Overlay transport | `gosuda.org/ivnp` | Veil VQUIC/VTLS carrier, `*ivnp.Router` and `*ivnp.Destination`, `mesh-session` datagrams (protocol 241), reliable control streams, `PeerRouteInfo`, `WithOnPeerPathChanged`, `WithSocketControl`, `WithPartitionKey`, `DisableRecordPadding`, `NotifyNetworkChange`, `UpdatePeerAdmission`, `DisconnectPeer`, `ImportRouterInfo` |
| Kernel TUN | `golang.zx2c4.com/wireguard/tun` | Linux `IFF_VNET_HDR` GSO/GRO and `ReadBatch`/`WriteBatch`, macOS `utun`, Windows `Wintun`, mobile `CreateUnmonitoredTUNFromFD` |
| Userspace netstack | `gvisor.dev/gvisor/pkg/tcpip` | Userspace/container mode, SOCKS5 and HTTP CONNECT proxies, embedded SDK, uniform cross-platform Subnet Router, Exit Node, and Interop Zone SNAT |
| OS networking and IPC | `github.com/vishvananda/netlink`, `github.com/google/nftables`, `golang.zx2c4.com/wireguard/windows/tunnel/winipcfg`, `github.com/Microsoft/go-winio`, `golang.org/x/sys/unix` | Direct OS route/link control, Linux isolation rules (`table inet ivmesh`), Windows Named Pipes with DACLs |
| Embedded DNS | `github.com/miekg/dns` | Local MagicDNS (`*.ivmesh.internal`), Split-DNS forwarding, Exit Node global DNS override, interop DNS federation |
| Serialization and RPC | `google.golang.org/protobuf`, `github.com/planetscale/vtprotobuf`, `connectrpc.com/connect` | Zero-reflection `MarshalVT`/`UnmarshalVT` wire encoding, typed `EncryptedEnvelope` over ConnectRPC, HTTP/2 streaming, Connect-Web admin APIs |
| Config versioning | `sigs.k8s.io/yaml`, `protojson`, `buf` | Kubernetes-style versioned YAML/JSON manifests (`apiVersion: ivmesh.gosuda.org/v1alpha1`, `v1beta1`, `v1`, `kind`) |
| NIST Cat 5 cryptography | Go stdlib (`crypto/ecdh` P-521, `crypto/mlkem`, `crypto/aes`, `crypto/sha512`, `crypto/sha3`, `crypto/hkdf`), `golang.org/x/crypto/chacha20poly1305`, `github.com/cloudflare/circl` (`X448`, `Ed448`, `ML-DSA-87`, `SLH-DSA-256`), pure-Go `sntrup1277` | `P-521 + ML-KEM-1024`, `X448 + sntrup1277`, `P-521`, `ML-DSA-87 + Ed448`, `SLH-DSA-256`, `AES-256-GCM`, `XChaCha20-Poly1305` |
| HA consensus and audit | `z.gfire.dev/supervsr`, `modernc.org/sqlite` | Viewstamped Replication (VSR) deterministic state machine for authoritative control state; async SQLite or JSONL sink for audit logs |
| CLI, tray, and logging | `github.com/spf13/cobra`, `log/slog`, platform tray glue | Operator CLI, structured logging, minimal OS tray icon launching loopback web UI |

Core binaries (`ivmeshd`, `ivmesh`, `ivmesh-control`) build CGO-free. `ivmesh-tray` avoids heavy desktop toolkits by staying a thin tray menu (pure-Go D-Bus on Linux, Win32 syscalls on Windows, minimal `purego`/AppKit status-item glue on macOS) that opens a LocalAPI-authenticated loopback web UI in the default browser for pairing, diagnostics, and optional virtual-keyboard input. Loopback web endpoints verify `Host` (`127.0.0.1:<port>` or `[::1]:<port>`), `Origin`/`Sec-Fetch-Site`, and Content-Security-Policy headers, exchanging a single-use launch nonce for an `HttpOnly; SameSite=Strict` cookie rather than leaving tokens in URLs. All Go builds strip paths and build IDs with `-trimpath -buildvcs=false -ldflags="-buildid="`.

### Kubernetes-style configuration versioning

Config files, ACLs, and control manifests live under `api/ivmesh/v1alpha1` and promote through `v1beta1` to `v1`. The four resource kinds are `NodeConfig` (local daemon and multi-mesh mounts), `MeshProfile` (CIDR, `ivnpNetId`, MTU and crypto profile, control endpoints, bootstrap seeds), `MeshPolicy` (ACLs, route grants, and CLI test assertions), and `ControlServerConfig` (VSR topology, listeners, audit sinks).

YAML files convert through `sigs.k8s.io/yaml.YAMLToJSON` and unmarshal via `protojson.UnmarshalOptions{DiscardUnknown: false}` directly into `v1alpha1` structs. We won't add a separate canonical hub conversion layer until `v1beta1` actually exists. Consensus and signed `.proto` files enforce a `buf` lint rule forbidding protobuf `map<K, V>` fields so `vtprotobuf` binary output stays byte-identical across replicas. ConnectRPC does not call `ReturnToVTPool`, so RPC handlers treat decoded messages as normal GC values unless pooled explicitly at the transport edge.

Here is a sample `MeshPolicy`. The `assertions` block runs only in `ivmesh policy test` and gets stripped before VSR persistence:

```yaml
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
    - id: corp-bridge
      src: ["tag:ops-admin"]
      dst: ["zone:interop-ts"]
      proto: tcp
      ports: ["22", "443"]
      action: allow
      allowInteropDowngrade: true
  grants:
    - subjects: ["tag:gw"]
      advertiseRoutes: ["10.42.0.0/16"]
      autoApproveRoutes: true
  assertions:
    - src: "tag:api"
      dst: "tag:pg:5432"
      proto: tcp
      expect: allow
    - src: "tag:api"
      dst: "zone:interop-ts:22"
      proto: tcp
      expect: deny
```

## Cryptography and trust model

Every cryptographic primitive inside the `ivmesh` trust domain targets NIST Category 5 (post-quantum security at or above AES-256). Classical 128-bit-security (~256-bit field) curves (`X25519`, `Ed25519`, `P-256`, `secp256k1`) are prohibited in `ivmesh` identities, certificates, key agreement, control RPCs, cluster consensus, and end-to-end tunnel sessions.

### IVNP underlay boundary

`gosuda.org/ivnp` acts purely as an untrusted transport locator and DoS-filtering carrier. Its Veil transports (`VQUIC` and `VTLS`) mimic browser TLS 1.3 and QUIC handshakes (such as `X25519MLKEM768`) on the outer wire, and its I2P-derived `RouterInfo` and `.b32` `Destination` keys use `Ed25519`, `Red25519`, `P-256`, or `P-384` (Veil v2 rejects `P-521`). Swapping Veil's outer ClientHello to non-browser curves would ruin DPI camouflage. Instead, `ivmesh` runs its own independent Cat-5 session layer above IVNP so even a full retroactive break of IVNP and every 256-bit curve leaves `ivmesh` payloads and authentication intact.

Each mounted mesh owns one `*ivnp.Router` and one `*ivnp.Destination` with the fixed internal network handle `"mesh"` (datagram network `"mesh-session"`). We hardcode `"mesh"` instead of using the mesh slug because `ivnp`'s `validNetworkName` rejects hyphens. Each mesh selects a 1-byte `MeshProfile.ivnpNetId` (`1..255` excluding `2`, `105`, `106`; default `107`) plus a 32-byte `PartitionKey` derived as `SHA-512("ivmesh-ivnp-part-v1" || MeshID || MeshPartitionSecret)[0:32]`.

A few `ivnp` option ordering rules matter in code:

- Listening peers build `ivnp.NewDedicatedNetwork("mesh", netID, ...)` with `WithParticipation(ivnp.ParticipationOnDemand)` (or `ParticipationContributor` on relays), `WithDisableReseed()`, `WithIPRestriction(0)`, `WithDisableNTCP2()`, `WithDisableSSU2()`, `WithVTLS(...)`, `WithVQUIC(...)`, `WithAllowZeroHop()`, and `WithPartitionKey(...)`. `ivnp` rejects `WithPartitionKey` if NTCP2 or SSU2 stays enabled.
- Set `DisableBucketSubnetQuota: true` inside `ivnp.NetDBConfig{DisableBucketSubnetQuota: true, MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}` (raising `MinRouters` and `FloodfillK` to `2` when two or more relays exist). Calling `WithBucketSubnetQuota(0)` before `WithNetDBConfig(...)` doesn't work because `WithNetDBConfig` overwrites the whole `NetDB` struct and silently restores the 16-peer `/16` quota.
- Listening destinations use `ivnp.DefaultDestinationConfig(ivnp.WithIdentity(destID), ivnp.WithDirectFirst())`, which keeps 1-hop relayed inbound fallback (`ivnp` rejects `PathDirectFirst` on `NewDirectNetwork`).
- Outbound-only clients (mobile, or macOS/Windows while an Exit Node is active) use `ivnp.NewClientNetwork` with `WithParticipation(ivnp.ParticipationClient)`, `WithDisableReseed()`, `WithDisableNTCP2()`, `WithDisableSSU2()`, `WithVTLS(...)`, `WithVQUIC(...)` (passing `MaxSessions: 16` on mobile to override the 256-session default), `WithOutboundOnly()` placed after `WithVTLS`/`WithVQUIC` (it mutates only already-enabled transports), and `WithPartitionKey(...)`. Their destination uses `ivnp.WithDirectOutbound()` instead of `WithDirectFirst()` so they dial peers 0-hop direct without publishing an unreachable 0-hop inbound lease that causes 250ms Happy Eyeballs stalls.

Router state persists via `ivnp.WithPersistence(meshStateDir)` and destination identity via `ivnp.ExportIdentity`/`ivnp.ImportIdentity` + `ivnp.WithIdentity`, keeping `IVNPRouterHash` and `IVNPDestHash` stable across restarts. Nodes upload `router.ExportLocalRouterInfo("mesh")` inside self-signed `SignedNodeEndpoints` on boot and address changes. Peers import locators through `router.ImportRouterInfo(ctx, "mesh", wire)` after verifying `parseB32(IVNPDestB32) == SignedNodeCert.IVNPDestHash` and `importedHash == SignedNodeEndpoints.IVNPRouterHash`.

`router.UpdatePeerAdmission("mesh", fn)` filters by 32-byte IVNP Router Hash. Its allowlist permanently pins authorized mesh relays and `ivnp://` control replica router hashes alongside active peers so dynamic updates can't lock a node out of its control plane. On revocation, `ivmeshd` always calls `UpdatePeerAdmission` before `DisconnectPeer` so a revoked peer cannot race a reconnect during teardown.

### Algorithm suites and wire registries

| Function | Wire ID (`uint16`) | Suite | Notes |
| --- | --- | --- | --- |
| KEM | `0x0001` | `P-521 + ML-KEM-1024` hybrid | Default Cat-5 KEM |
| KEM | `0x0002` | `X448 + sntrup1277` hybrid | Opt-in Cat-5 diversity suite (Montgomery + Streamlined NTRU Prime) |
| KEM | `0x0003` | `P-521` classical-only | Rejected unless `MeshProfile.allowClassicalDowngrade: true` |
| Signature | `0x0101` | `ML-DSA-87 + Ed448` hybrid | Default Cat-5 signature suite |
| Signature | `0x0102` | `SLH-DSA-SHAKE-256s` | Default FIPS 205 hash-based suite (29,792 B sig) |
| Signature | `0x0103` | `SLH-DSA-SHAKE-256f` | Fast FIPS 205 variant (49,856 B sig) |
| Signature | `0x0104` / `0x0105` | `SLH-DSA-SHA2-256s` / `256f` | SHA-2 FIPS 205 variants |
| AEAD | `0x0201` | `AES-256-GCM` | Default on hardware AES CPUs |
| AEAD | `0x0202` | `XChaCha20-Poly1305` | Preferred on non-AES CPUs or explicit policy |

`X448` and `Ed448` provide ~224-bit classical strength while avoiding 256-bit curves; Category 5 post-quantum security in those hybrids comes from `sntrup1277` (`p=1277, q=7879, w=492`, 2,067-byte public key, 1,847-byte ciphertext) and `ML-DSA-87`. Pairing `X448 + sntrup1277` alongside `P-521 + ML-KEM-1024` gives operators independent curve and lattice families. Because `sntrup1277` isn't in Go stdlib or `cloudflare/circl`, we keep it opt-in behind `internal/crypto/kem.Suite`, implemented with `crypto/subtle` constant-time code and verified against SUPERCOP KAT vectors, differential fuzzing, disassembly checks, and `dudect` timing harnesses before considering it default-ready.

Classical-only `P-521` has no post-quantum protection, so nodes reject it unless an operator explicitly sets `allowClassicalDowngrade: true` on the `MeshProfile` (flagged in `ivmesh status`). Hash and KDF primitives use `SHA-512`, `HKDF-SHA512`, and `SHAKE256` (`crypto/sha3`).

`internal/crypto/kem.Suite` and `internal/crypto/sign.Suite` expose `ID() uint16`, `PublicKeySize() int`, `CiphertextSize() int` (or `SignatureSize() int`), `GenerateKey(io.Reader)`, `Encapsulate`/`Decapsulate`, and `Sign`/`Verify`. Because `SLH-DSA-256s` signing takes hundreds of milliseconds, deployments reserve `SLH-DSA-256` for the offline Mesh Root CA and low-frequency anchors while using `ML-DSA-87 + Ed448` for high-frequency `SignedNodeCert` issuance and handshakes. High-assurance node profiles can still pick `SLH-DSA-256` for node identity.

### Four-tier key hierarchy

1. Offline Mesh Root CA (`SLH-DSA-SHAKE-256s` or `ML-DSA-87 + Ed448`): kept offline per mesh. It signs a monotonic `SignedReplicaTrustBundle` (`rootEpoch`, `MeshID`, `requiredQuorum Qr`, `activeVotingReplicaCerts[]`, `activeStandbyTransportCerts[]`) and emergency root-rotation bundles. Retiring a compromised replica bumps `rootEpoch` so old replica keys can never forge certs again.
2. Control Replica Signing and Transport Keys: each active voting replica gets its own `ReplicaSigningCert` (`ML-DSA-87 + Ed448`, `canSignCA = true`) chained to the Mesh Root CA. Non-voting regional standbys hold no CA signing keys; they get only a Root-signed `StandbyTransportCert` (`canSignCA = false`) to authenticate `ControlAuthService.Handshake`. Every `SignedNodeCert`, `SignedPolicyEpoch`, and `SignedCRL` carries `Qr` distinct active voting replica signatures (such as 2-of-3) committed in VSR.
3. Node Identity Keys (`ML-DSA-87 + Ed448` default, or `SLH-DSA-256`): generated locally on each node. We dropped long-term per-node Static KEM keys because `SignedNodeCert` + identity signatures already authenticate ephemeral KEM exchanges, saving ~20 MiB of dead key material across 10,000 nodes. Private keys sit behind a `KeyStore` interface (`0600` local file by default). Optional TPM2, macOS Keychain, and Windows DPAPI plugins act only as at-rest KEK sealing wrappers that unwrap the encrypted Cat-5 key file into memory on daemon start, since TPM 2.0 and Secure Enclave hardware cannot run `ML-DSA-87`, `SLH-DSA-256`, `Ed448`, `ML-KEM-1024`, or `sntrup1277`. Ephemeral secrets and shutdown buffers are wiped with `clear()`.
4. Ephemeral Data-Plane Session Keys: negotiated peer-to-peer with fresh ephemeral KEM pairs per session. Soft rekeying triggers at `min(105 seconds, 2^23 packets, 8 GiB)` to stay safely under RFC 8446 Section 5.5's `AES-256-GCM` bound (`2^24.5` records). Hard ceilings (`RejectAfterTime = 180 seconds`, `RejectAfterMessages = 2^24` for `AES-256-GCM` or `2^32` for `XChaCha20-Poly1305`) drop traffic if rekeying stalls, and idle sessions wipe keys after 180 seconds.

### Peer handshake, cert refresh, and soft rekeying

Cat-5 certificates and signatures can reach ~150 KiB for a 3-cert `SLH-DSA-256f` chain, far too big for UDP datagrams. All peer handshakes, soft rekeys, and peer-to-peer CRL pulls (`CRLSyncReq`/`CRLSyncResp`) therefore run on a dedicated IVNP reliable stream on destination port `1` using `uint32 BE` length-prefixed `vtprotobuf` frames (max `256 KiB`, 15-second timeout). L3 packets run separately on IVNP `"mesh-session"` datagram port `1`.

Go's `crypto/x509` cannot parse `ML-DSA-87 + Ed448` or `SLH-DSA-256`, so certificates use a canonical `vtprotobuf` `SignedNodeCert` containing `MeshID`, `NodeID` (16-byte UUID), `IdentityPubKey`, `IVNPDestHash`, `MeshIPv4`, `MeshIPv6`, `Tags`, `ApprovedRoutes[]` (Subnet Routes, Exit Node, and Interop Zone CIDRs), `NotBefore`, `NotAfter`, `Serial`, and `QuorumSignatures`. Binding IPs and routes into the quorum-signed cert prevents a single compromised replica or standby from hijacking traffic. Default `NodeCert` TTL is 14 days (configurable 24 hours to 30 days) with renewal at 50% TTL.

Peers publish their own IVNP transport locators via self-signed `SignedNodeEndpoints` (`MeshID`, `NodeID`, `Seq`, `ExpiresAt`, `IVNPRouterHash`, `IVNPDestB32`, `IVNPRouterInfoWire`) signed by the node's `IdentityPubKey`. Replicas fan these out untouched.

A full handshake runs three flights (`HandshakeInit`, `HandshakeResp`, `HandshakeCommit`). Simultaneous-dial glare keeps the stream initiated by the lexicographically greater `NodeID`. All integer fields (`u16`, `u32`, `u64`, `len32`) in transcript and pair-ID encodings are big-endian:

1. Initiator sends `HandshakeInit`: `ProtocolVersion`, `MeshID`, `kem_suite_id` (matching `MeshProfile`), ordered `offered_aeads`, ephemeral public keys `(e_pk_c, e_pk_pq)`, local receive index `SessionID_I` (30-bit non-zero), `SignedNodeCert_I`, latest `SignedCRL` epoch summary (triggering `CRLSyncReq`/`CRLSyncResp` if peer epochs differ), and canonical `PSKMeta` (`mode[1] || epoch[8 BE] || fingerprint[16]`). `PSKMeta.mode` is a 2-value enum: `0x00=none` (`epoch = 0`, `fingerprint = 0x00*16`) when the sender has no persisted PSK for `PairID`, and `0x01=required` when it does. Unknown mode bytes fail the handshake immediately.
2. Responder validates `SignedNodeCert_I` against the Root-pinned `SignedReplicaTrustBundle` and CRL, checks `info, ok := ivnp.ConnInfo(conn)` (dropping if `!ok` or `SignedNodeCert_I.IVNPDestHash != info.RemoteAddr.Hash`), picks `selected_aead` from `offered_aeads`, and checks PSK presence. If either peer holds a persisted PSK for `PairID`, both must match; a `none` vs. local-PSK mismatch or fingerprint mismatch aborts with `ErrPSKRequired` or `ErrPSKMismatch`. Responder encapsulates `(e_pk_c, e_pk_pq)` to get `(ct_c, ct_pq)` and `(SS_c, SS_pq)`, derives session keys and `ConfirmR`, signs `"ivmesh-cat5-sig-resp-v1" || TranscriptHash`, and sends `HandshakeResp` (`selected_aead`, `psk_applied` (`0x00`/`0x01`), `(ct_c, ct_pq)`, local receive index `SessionID_R`, `SignedNodeCert_R`, responder signature, and 32-byte `ConfirmR`).
3. Initiator validates `SignedNodeCert_R`, `IVNPDestHash`, `psk_applied`, and responder signature, decapsulates `(SS_c, SS_pq)`, derives session keys and expected `ConfirmR`, verifies `ConfirmR` in constant time, signs `"ivmesh-cat5-sig-init-v1" || TranscriptHash`, installs directional keys, and sends `HandshakeCommit` (initiator signature + 32-byte `ConfirmI`). Responder verifies `HandshakeCommit` and activates the session.

Every variable-length field in `TranscriptHash` is `len32`-prefixed, and key derivation chains `HKDF-Extract` so variable-length secrets cannot alias:

```text
ChainKey_0     = SHA-512("ivmesh-cat5-chain0-v1" || len32(MeshID) || MeshID)
TranscriptHash = SHA-512("ivmesh-cat5-transcript-v1" || u16(ProtoVer) || u16(KEMSuite) || u16(SelectedAEAD) ||
                         u8(PSKApplied) || len32(MeshID) || len32(NodeCert_I) || len32(NodeCert_R) ||
                         len32(e_pk_c) || len32(e_pk_pq) || len32(ct_c) || len32(ct_pq) ||
                         u32(SessionID_I) || u32(SessionID_R) || PSKMeta[25])
ck1            = HKDF-Extract(ChainKey_prev, len32(SS_c) || SS_c)
ck2            = HKDF-Extract(ck1, len32(SS_pq) || SS_pq)       // omitted only under allowClassicalDowngrade P-521
ck3            = HKDF-Extract(ck2, len32(PSK_512B) || PSK_512B) // len32(0) when no PSK
```

Directional keys and secret IVs expand via `HKDF-Expand(ck3, label || TranscriptHash, size)` using distinct labels `"tx-key-i2r"`, `"tx-iv-i2r"`, `"tx-key-r2i"`, `"tx-iv-r2i"`, `"confirm-i"` (32 B), `"confirm-r"` (32 B), `"rekey-auth"` (32 B), and `"next-chain"` (64 B).

Hitless soft rekeying runs on the port-1 stream using fresh ephemeral KEM pairs + `PSK_512B` + `PrevChainKey` without re-signing identity certs (keeping `SLH-DSA-256` nodes fast during 2-minute rotations):

1. Either peer may send `RekeyInit` at `t = 105s` or 80% of TX/RX packet or byte thresholds (glare breaks toward the lexicographically greater `NodeID`). `RekeyInit` carries `SenderNodeID`, `ReceiverNodeID`, `PrevLocalRxSessionID`, `PrevRemoteRxSessionID`, `RekeyEpoch` (`currentEpoch + 1`), `NewSessionID_I`, new ephemeral KEM keys `(e_pk_c, e_pk_pq)`, `PSKMeta`, optional `UpdatedNodeCert_I`, `SignedCRL` epoch summary, and an authentication MAC `HMAC-SHA512(RekeyAuthKey, "ivmesh-cat5-rekey-init-v1" || SenderNodeID[16] || ReceiverNodeID[16] || u32(PrevLocalRxSessionID) || u32(PrevRemoteRxSessionID) || u64(RekeyEpoch) || u32(NewSessionID_I) || len32(e_pk_c) || len32(e_pk_pq) || PSKMeta[25] || len32(UpdatedNodeCert_I))`. Receivers reject `SenderNodeID == LocalNodeID`, mismatched session IDs, or duplicate/in-progress epochs to block reflection over untrusted IVNP.
2. Both peers check `now < PeerCert.NotAfter` and validate any `UpdatedNodeCert_I` or `UpdatedNodeCert_R` against `SignedReplicaTrustBundle`, CRL, and immutable `(MeshID, NodeID, IdentityPubKey, IVNPDestHash)` so long-lived flows rotate certs cleanly before day 14. Responder checks the MAC, encapsulates `(ct_c, ct_pq)`, hashes `RekeyTranscriptHash = SHA-512("ivmesh-cat5-rekey-transcript-v1" || SenderNodeID[16] || ReceiverNodeID[16] || PrevChainKey[64] || u32(PrevLocalRxSessionID) || u32(PrevRemoteRxSessionID) || u64(RekeyEpoch) || u32(NewSessionID_I) || u32(NewSessionID_R) || len32(e_pk_c) || len32(e_pk_pq) || len32(ct_c) || len32(ct_pq) || PSKMeta[25] || len32(UpdatedNodeCert_I) || len32(UpdatedNodeCert_R))`, installs `(NewSessionID_R, NewRxKey)`, and returns `RekeyResp` (`(ct_c, ct_pq)`, `NewSessionID_R`, optional `UpdatedNodeCert_R`, `ConfirmR`).
3. Initiator decapsulates, checks `ConfirmR`, installs `NewRxKey`, switches outbound `TxKey` to `NewSessionID_R`, and sends `RekeyCommit` with `ConfirmI`. Responder checks `ConfirmI` (or the first valid AEAD packet on `NewSessionID_R`) and switches outbound `TxKey`. Both keep the old `RxKey` for a 15-second overlap before wiping it.

### Peer-to-peer 512-byte PSK key material

Two peers can pair over a trusted local LAN or an out-of-band channel (QR code or file) to share a 512-byte (4096-bit) symmetric PSK scoped to `PairID = len32(MeshID) || MeshID || A[16] || B[16]`, where `A = min(NodeID_A, NodeID_B)` and `B = max(NodeID_A, NodeID_B)`. Raw PSKs never touch `ivmesh-control`.

`ivmesh pair --lan` discovers peers via mDNS (`_ivmesh-pair._tcp.local.`) or `--addr host:port`, opens an authenticated ephemeral Cat-5 channel, and runs a single-attempt commit-then-reveal exchange:

1. Each peer draws 512 bytes of local CSPRNG entropy (`randA`, `randB`) and sends a domain- and sender-bound commitment `comm = SHA-512("ivmesh-pair-commit-v1" || PairID || SenderNodeID[16] || len32(ephemPub) || rand)`. Neither peer reveals `rand` until both commitments arrive.
2. Pairing `TranscriptHash` hashes length-prefixed `("ivmesh-pair-transcript-v1" || PairID || IdentityPubKey_A || IdentityPubKey_B || e_pk_c || e_pk_pq || ct_c || ct_pq || commA || commB)`.
3. Both derive a >= 32-bit Short Authentication String (SAS: 4 words, 8 hex chars, or a 256-bit QR digest) from `HKDF-Expand(HKDF-Extract(TranscriptHash, randA || randB), "ivmesh-pair-sas-v1" || PairID, 32)` so the SAS commits to both random nonces. Neither peer saves the PSK until both operators confirm the SAS match.
4. Once confirmed, both save `PSK_512B = HKDF-SHA512-Expand(HKDF-Extract(TranscriptHash, randA || randB), "ivmesh-psk-v1" || PairID, 512)` in `KeyStore`.

Handshakes carry `psk_mode` (`0x00=none`, `0x01=required`), `psk_epoch` (`uint64`), and `psk_fingerprint = Trunc16(HMAC-SHA512(PSK_512B, "ivmesh-psk-fp-v1" || PairID || u64(Epoch)))`.

An optional per-pair `ratchetPsk` mode advances the PSK on daily or explicit epoch boundaries via:

```text
PSK(e+1) = HKDF-SHA512-Expand(HKDF-Extract(PairID, PSK(e)), "ivmesh-psk-ratchet-v1" || u64(e+1), 512)
```

We deliberately keep `ratchetPsk` off the 2-minute session rekey path to avoid Two Generals lockouts and TPM2 NVRAM wearout. It persists `(pskEpoch, currPSK, prevPSK)` in the KEK-encrypted `0600` file, refuses to advance from `e+1` to `e+2` while `prevPSK` is still populated (`|epoch_A - epoch_B| <= 1`), lets a Responder receiving `epoch = local + 1` derive `PSK(e+1)` tentatively (verified against `psk_fingerprint`) and commit it on `HandshakeCommit`, and wipes `prevPSK` only after seeing an authenticated packet or `RekeyCommit` under `currPSK`.

### Data-plane framing and ingress cryptokey routing

Each encrypted packet on IVNP `"mesh-session"` port `1` adds a 28-byte envelope (`12 B` header + ciphertext + `16 B` AEAD tag):

| Offset | Length | Field |
| --- | --- | --- |
| `0..3` | 4 B | `uint32 BE`: top 2 bits = `frameType`, bottom 30 bits = non-zero `receiverIndex` |
| `4..11` | 8 B | `uint64 LE`: monotonic per-session `Counter` (2048-packet RFC 6479 sliding anti-replay window) |
| `12..N-17` | variable | Encrypted payload |
| `N-16..N-1` | 16 B | AEAD tag (`AES-256-GCM` or `XChaCha20-Poly1305`) |

Frame types are `0x0 = Data` (raw IPv4/IPv6 packet), `0x1 = Keepalive` (0-byte plaintext), `0x2 = PingProbe` (17-byte `uint8 kind (0x00=Request, 0x01=Reply) || uint64 LE probeID || uint64 LE txMonoNano`; peers echo only `0x00` as `0x01` and drop unmatched `0x01` replies), and `0x3 = Reserved`. Every datagram passes `Header[0:12]` verbatim as AEAD AAD and builds nonces per RFC 8446 Section 5.3 using the secret per-direction `WriteIV`: `WriteIV[0:12] XOR (0x00*4 || Header[4:12])` for `AES-256-GCM`, and `WriteIV[0:24] XOR (0x00*16 || Header[4:12])` for `XChaCha20-Poly1305`.

Right after `SessionID -> Peer` lookup and AEAD verification (before updating peer route state or evaluating ACLs), `ivmeshd` runs ingress cryptokey routing against the authenticated session's quorum-certified `SignedNodeCert`. ConnTrack entries bind to `(PeerNodeID, 5-tuple)` (or to the certified subnet-route selector for `noSnat: true` HA). Four ordered, mutually exclusive classification rules inspect inner `srcIP`:

1. `srcIP` matches `NodeID`'s own `MeshIPv4` or `MeshIPv6`: principal is `NodeID` (`SignedNodeCert.Tags`).
2. `srcIP` matches an `ApprovedInteropZone` CIDR certified for `NodeID`: principal becomes `zone:<name>` (`NodeID`'s own tags are stripped) and requires `allowInteropDowngrade: true`.
3. `srcIP` matches a non-default (`prefixLen > 0`) `ApprovedSubnetRoute` CIDR certified for `NodeID` that doesn't overlap any mounted mesh primary CIDR: under `noSnat: true`, classify as that subnet-route selector (allowing ACL-authorized inbound and return flows); under `noSnat: false`, allow only return packets matching an active outbound ConnTrack entry bound to `(NodeID, 5-tuple)` and drop unsolicited inbound flows.
4. Exit Node return traffic: when `NodeID` is certified as an Exit Node (`0.0.0.0/0` or `::/0` in `SignedNodeCert.ApprovedRoutes`), is this node's currently selected active Exit Node, and `srcIP` falls outside every mounted mesh CIDR, approved Subnet Route, Interop Zone, loopback, link-local, RFC 1918, CGNAT, and ULA range, allow only return packets matching an active outbound ConnTrack entry bound to `(ExitNodeID, 5-tuple)`.

Any inner `srcIP` failing all four rules drops immediately and increments the spoof-drop audit counter. Inner `dstIP` must likewise target this node's `MeshIP`, a locally hosted approved Subnet Route or Interop Zone, or Exit Node egress when this node is an active approved Exit Node; everything else drops.

## Data plane, MTU, and packet pipeline

### Fixed TUN MTU, IVNP 131-byte framing math, and dynamic MSS clamping

Changing a TUN device's MTU during roaming tears down active sockets and breaks RFC 8200's 1280-byte IPv6 floor. `ivmesh` keeps the default TUN MTU fixed at 1280 bytes and tracks per-peer path limits through `WithOnPeerPathChanged`.

In `gosuda.org/ivnp`, zero-hop Protocol 241 adds 131 bytes of framing (`72 B` base payload + `24 B` ECIES ExistingSession + `20 B` I2NP garlic + `6 B` tunnel gateway + `9 B` transport I2NP). VQUIC caps single unreliable `FrameDatagram` payloads at 1420 bytes (`1280 + 131 = 1411 B <= 1420 B`). Subtracting `ivmesh`'s 28-byte Cat-5 envelope gives an unreliable VQUIC L3 ceiling of `1420 - 131 - 28 = 1261 B` (`RecommendedPayload = 1280` -> `E = 1252 B`), and `1074 - 28 = 1046 B` on 1250-byte shaped VQUIC:

| IVNP peer path | `UnreliableDatagrams` | `RecommendedPayload` | Effective L3 budget `E` | Dynamic TCP MSS (IPv4 / IPv6) |
| --- | --- | --- | --- | --- |
| Shaped VQUIC (1250 B UDP camouflage) | `true` | 1074 B | 1046 B | `1006` / `986` |
| Unshaped VQUIC | `true` | 1280 B | 1252 B | `1212` / `1192` |
| VTLS / Relayed (when VQUIC enabled on mesh) | `false` | 1280 B | 1252 B (promoted-safe) | `1212` / `1192` |
| VTLS-only private mesh (`VQUIC` disabled) | `false` | 1280 B | `tunMTU` (up to 1420) | `1240`/`1220` (at 1280) |

We cap VTLS/Relayed TCP MSS to `1212`/`1192` (`E = 1252`) whenever VQUIC is enabled on the mesh. Otherwise, a TCP flow that starts over a relay and gets promoted to direct VQUIC mid-flow would keep emitting 1280-byte segments (`1280 + 28 + 131 = 1439 B > 1420 B`), trapping IPv6 TCP flows permanently in reliable `FrameI2NPFrag` TCP-over-TCP since OS kernels ignore ICMPv6 Packet Too Big `< 1280`.

The zero-alloc L3/L4 parser clamps outbound and inbound TCP `SYN`/`SYN-ACK` MSS options to `min(existingMSS, E - ipHeaderLen - 20)`, finalizing any partial `VIRTIO_NET_HDR_F_NEEDS_CSUM` checksum before applying RFC 1624 incremental edits. If an IPv6 `SYN` omits an MSS option, `ivmeshd` inserts a 4-byte MSS option when `DataOffset < 15` and `packetLen + 4 <= tunMTU`, bumping `IPv6 PayloadLength += 4` and `DataOffset += 1`, preserving any TCP Fast Open payload, and recomputing the TCP checksum. On mid-flow shrink (`1252 -> 1046`), `ivmeshd` synthesizes local ICMPv4 `Fragmentation Needed (MTU = 1046)` back into TUN for oversized DF IPv4 packets; IPv6 packets in `(1046, 1261]` ride as single unreliable VQUIC datagrams (`<= 1420 B`), while `1262..1280 B` IPv6 UDP packets degrade to reliable `FrameI2NPFrag`.

Nested QUIC (HTTP/3) 1200-byte Initial datagrams over shaped VQUIC total `1228..1248 B` IP + `28 B` Cat-5 + `131 B` IVNP = `1387..1407 B <= 1420 B`. IVNP sends them as single unreliable VQUIC datagrams instead of dropping them, trading the 1250-byte camouflage target on those Initials so Nested QUIC works out of the box. Two optional `MeshProfile` overrides exist: `strict-camouflage` (TUN MTU `1046`, IPv4-only, incompatible with 1200-byte Nested QUIC Initials) and `mtuOverride` (up to `1420` for VTLS-only `DisableRecordPadding` private meshes).

### Batch I/O, sharded outbound sockets, and IVNP limits

Kernel TUN (`wireguard/tun`) and `gvisor` sit behind one `PacketDevice` interface that reserves leading headroom for `virtioNetHdr` + 28-byte envelope encryption in place. Batch I/O uses `wireguard/tun`'s `ReadBatch` and `WriteBatch` (`batchSize = 128` on desktop/server, `16` on mobile) with Linux `IFF_VNET_HDR` offload, letting `wireguard/tun` split GSO super-packets using the clamped SYN MSS rather than maintaining a custom segmentation loop.

The TUN reader looks up peers in a lock-free LPM trie, runs bidirectional ACL/ConnTrack checks, and pushes pooled buffers into per-peer bounded CoDel queues (256 slots desktop/server, 32 mobile). Packets arriving before a peer's Cat-5 handshake completes sit in a 16-packet staging queue per peer with a 1/second handshake rate limiter.

Because `ivnp.WithLimits` replaces the entire `RouterLimits` struct (omitting `MaxDestinations` fails `ivnp.NewRouter` with `ErrInvalidConfig`), and `PacketQueue.MaxBytes` must fall in `[62690, PacketQueueBytes]`, each profile sets complete structs:

```go
// Desktop / server profile
ivnp.WithLimits(ivnp.RouterLimits{
	MaxDestinations:        64,
	MaxPendingPacketWrites: 512,
	PacketQueueBytes:       64 << 20,
})
// DestinationConfig.PacketQueue: {MaxPackets: 1024, MaxBytes: 4 << 20}

// Mobile profile (keeps well under iOS's 50 MiB NEPacketTunnelProvider limit)
ivnp.WithLimits(ivnp.RouterLimits{
	MaxDestinations:        4,
	MaxPendingPacketWrites: 16,
	PacketQueueBytes:       4 << 20,
})
// DestinationConfig.PacketQueue: {MaxPackets: 64, MaxBytes: 1 << 20}
// plus debug.SetMemoryLimit(35 << 20)
```

One `ivnp` gotcha shapes the TX worker pool: `*ivnp.PacketConn`'s `SetWriteDeadline` and `writeEpoch` are socket-wide (`ivnp/packet_io.go`), so concurrent egress goroutines calling `SetWriteDeadline` on one shared `*ivnp.PacketConn` either keep resetting each other's timer or cancel healthy peers together on timeout. Meanwhile, every `dest.ListenPacket("mesh-session", ":0")` registers a bounded inbound queue counting against `RouterLimits.PacketQueueBytes`. We handle both cleanly by keeping the single `:1` `*ivnp.PacketConn` for inbound `ReadFromAddr` and sharding outbound writes across a bounded pool of `:0` `*ivnp.PacketConn` sockets (`min(NumCPU, 8)` on desktop/server, `2` on mobile). Each `:0` socket has one writer goroutine sending to `ToPort: 1` with an uncontended 50ms write deadline after checking `dest.PeerRouteInfo` (cold route discovery runs on the port-1 handshake worker), plus one lightweight discard-reader goroutine calling `ReadFromAddr` in a loop (continuing on `ivnp.ErrMessageTruncated` and exiting only on `net.ErrClosed`) so unsolicited packets sent back to an ephemeral `FromPort` immediately free their pooled slabs and `packetBudget`.

On OS link changes, `ivmeshd` calls `router.NotifyNetworkChange(ctx, ivnp.NetworkChangeEvent{Kind: ivnp.NetworkChangeTopology, ResetConnections: true})` (preserving IVNP's non-public ticket cache) and re-opens active peers' port-1 control streams so soft rekeys don't stall across roaming.

### Uniform gVisor forwarding and pre-connect egress filtering

In v1, `gvisor.dev/gvisor/pkg/tcpip` handles Subnet Router SNAT, Exit Node SNAT, Interop Zone bridging, mesh DNS interception, and userspace proxies across Linux, macOS, Windows, and unprivileged containers. Running `gvisor` everywhere in v1 avoids duplicating a Linux-only `nftables` SNAT path and prevents firewall fights with `tailscaled`, `netbird`, and Docker on coexistence hosts; an opt-in Linux `nftables` fast-path stays an open post-v1 optimization if benchmarks justify it.

Because `gvisor` terminates flows in userspace and dials host sockets (`OUTPUT` chain, bypassing Linux `FORWARD` rules), every `gvisor` egress path (TCP, UDP, and ICMP) normalizes targets with `addr.Unmap()` (blocking IPv4-mapped IPv6 bypasses like `::ffff:127.0.0.1` or `::ffff:169.254.169.254`) and enforces a pre-connect destination filter plus interface binding:

- Exit Node egress drops loopback (`127.0.0.0/8`, `::1/128`), unspecified/this-net (`0.0.0.0/8`, `::/128`), reserved/broadcast (`240.0.0.0/4`, `255.255.255.255/32`), link-local and cloud IMDS (`169.254.0.0/16`, `fe80::/10`, `fec0::/10`), multicast, discard (`100::/64`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), RFC 1918, CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), every CIDR owned by any mounted `ivm*`/`tailscale0`/`wt0` interface, and every IP assigned to any local interface on the Exit Node host (blocking self-reflection into local services). Egress sockets bind to the physical uplink or bypass `SO_MARK`.
- Subnet Router egress allows only destinations inside the node's quorum-approved `advertiseRoutes` CIDRs.
- Interop Zone egress allows only destinations inside the approved legacy Interop Zone CIDR and binds sockets to the target legacy interface/routing scope.

In userspace-only mode (0 capabilities, no TUN), apps connect through `pkg/ivmesh` (`DialContext`) or authenticated local SOCKS5/HTTP CONNECT proxies (Unix socket with `SO_PEERCRED` or token-authenticated loopback, enforcing `MeshPolicy` ACLs to block browser SSRF pivots).

## Overlay addressing, DNS, routing, and multi-mesh

### Dual-stack IPAM

Tailscale and NetBird both claim RFC 6598 CGNAT `100.64.0.0/10` (`100.64.0.0`..`100.127.255.255`). To avoid overlapping either one by default, `ivmesh` allocates IPv4 from `10.240.0.0/16` (reserving `10.240.0.1` for local DNS; operators can pick any unused RFC 1918 prefix up to `/14` or run IPv6-only). In strict coexistence mode, `ivmeshd` installs `/32` per-peer host routes and aborts startup if any local interface or peer route overlaps `tailscaled` or `netbird`.

Unless `strict-camouflage` (IPv4-only) is enabled, every mesh derives an RFC 4193 IPv6 ULA `/48` from its cryptographic trust root rather than its human-readable slug, reserving `<ULA_Prefix>::1` for IPv6 MagicDNS:

```text
ULA_Prefix = "fd" || SHA-512("ivmesh-ula-v1" || MeshRootCAPubKey || MeshUUID)[0:5] || "::/48"
```

### MagicDNS, Split-DNS, and leak prevention

`ivmeshd` intercepts DNS queries to each mesh's service IP (`10.240.0.1:53` and `[<ULA_Prefix>::1]:53`) in-process using `github.com/miekg/dns` before kernel TUN injection, avoiding `EADDRNOTAVAIL` host-bind errors in Kernel TUN mode and behaving identically in Userspace mode. Default names resolve under `<node>.<mesh>.ivmesh.internal` (ICANN's reserved `.internal` TLD), with custom suffixes and corporate Split-DNS forwarders configurable per mesh.

OS Split-DNS prefers `systemd-resolved` D-Bus per-link rules on Linux (falling back to NetworkManager, then journaled `/etc/resolv.conf`), `/etc/resolver/<domain>` on macOS, and `winipcfg` plus crash-recoverable tagged NRPT rules on Windows. When an Exit Node is active or global DNS is mandated, `ivmeshd` intercepts all DNS lookups and forwards them through the Exit Node or configured DoH/DoT resolver. On macOS, global Exit Node DNS updates `SCDynamicStore` with a crash-safe rollback journal and warns if `tailscaled` or `netbird` already owns global DNS.

### Routing, Subnet Router HA, and dual-stack Exit Node loop prevention

Peer `/32` and `/128` routes, Subnet Router CIDRs, and Exit Node default routes live in a lock-free LPM trie. When multiple nodes advertise the same subnet, `ivmeshd` runs active-standby failover using `PeerRouteInfo` (liveness, direct vs. relayed status, SRTT, and `routePriority`). Subnet Routers default to `gvisor` SNAT (`noSnat: false`), with `noSnat: true` available for routed L3 networks (bypassing per-node ConnTrack on transit packets so asymmetric HA return paths don't break).

Exit Node loop prevention wires the same socket-bypass hook into both IVNP underlay sockets (`ivnp.WithSocketControl`) and `ivmeshd`'s own `http.Transport.DialContext` and bootstrap DNS resolver for `ivmesh-control` endpoints, covering both IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) across every OS. When a user picks an IPv4-only Exit Node on a dual-stack host (Linux, macOS, Windows, or mobile), `ivmeshd` installs a `::/0` blackhole/capture route (and symmetrically `0.0.0.0/0` on an IPv6-only Exit Node) so native traffic cannot leak around the tunnel:

- On Linux, `ivmeshd` sets `SO_MARK` (`0x40000/0x40000` default) and policy-routing table `5300` (disjoint from Tailscale `table 52` / `0x80000`) for both `ip rule` and `ip -6 rule`. All mounted `ivm*` TUN CIDRs and approved Subnet Routes live inside table `5300` so `allow-lan-access: false` blocks LAN access without blackholing mesh traffic; when `allow-lan-access: true` (default), `suppress_prefixlength 0` preserves local LAN routes. Startup checks advise `rp_filter=2`.
- On macOS and Windows, clients keep listening VQUIC/VTLS sockets enabled by default (preserving direct P2P Cone-to-Cone hole punching) and bind underlay sockets via `IP_BOUND_IF` / `IP_UNICAST_IF` (switching to `WithOutboundOnly()` or restarting the mesh's `*ivnp.Router` on uplink transitions) only while an Exit Node is active.
- On Android, `pkg/mobile` wires `VpnService.protect(fd)`; on iOS, `NEPacketTunnelProvider` excludes its own sockets automatically (`SocketProtector` is `nil`).

### Multi-Mesh isolation

One `ivmeshd` daemon can mount multiple `MeshProfile`s simultaneously, each owning its own `*ivnp.Router`, `*ivnp.Destination`, `PartitionKey`, Cat-5 trust anchor, ACL ConnTrack table, Split-DNS suffix, and OS TUN interface (`ivm0..N` on Linux, tracked `utunN` on macOS, `ivmesh-<mesh>` Wintun adapter on Windows). Mount-time guards reject overlapping primary mesh CIDRs, require `routePriority` for overlapping Subnet Routes, permit at most one active Exit Node globally, and install default-drop Linux `table inet ivmesh` `FORWARD` rules blocking kernel forwarding between `ivm*` interfaces (and between `tailscale0`/`wt0` and `ivm*`) whenever `ip_forward=1` is enabled.

## Centralized HA control plane

Production meshes run `ivmesh-control`, built on `z.gfire.dev/supervsr` with 1 to 6 active voting replicas (3 or 5 recommended) plus up to 6 non-voting regional standbys (`MembersMax = 12`). Authoritative control state lives in a deterministic in-memory `replication.StateMachine` persisted incrementally to `replica.vsr` (`blockStore` checkpoints, no external DB), replica-to-replica frames travel over a Cat-5 `replication.MessageBus`, and audit logs flow asynchronously into an idempotent `AuditSink` (`modernc.org/sqlite` or JSONL/SIEM). Full VSR internals are in [state-machine.md](state-machine.md).

### Client multi-homing, typed Cat-5 RPC envelope, and listener separation

Go's `crypto/tls` ignores `tls.Config.CipherSuites` for TLS 1.3 (defaulting to 128-bit `TLS_AES_128_GCM_SHA256`), and browsers and L7 reverse proxies don't support `CurveP521`-only TLS 1.3. `ivmesh-control` therefore splits node RPCs from browser endpoints and never relies on outer TLS 1.3 for Cat-5 confidentiality.

The Node Control RPC listener (`ivmeshd <-> ivmesh-control`) is reachable over per-replica regional HTTPS/HTTP2 endpoints (`https://ctrl-1.example.net`, `https://ctrl-2.example.net`, with opt-in `CurveP521` TLS when direct) and censorship-resistant IVNP streams (`ivnp://<control-replica.b32>:443`, carrying HTTP/2 `h2c` on port `443`, distinct from peer port `1`). Outer HTTPS or IVNP acts as an untrusted reverse-proxy-compatible carrier.

Before calling control RPCs, `ivmeshd` runs unencrypted unary `ControlAuthService.Handshake` against the replica's Root-bundled `ReplicaSigningCert` or `StandbyTransportCert` (`P-521 + ML-KEM-1024` or `X448 + sntrup1277`). Two modes keep enrollment isolated from steady-state traffic: `AuthModeEnroll` is server-auth-only and restricted to enrollment RPCs (protecting OIDC and Pre-Auth tokens from HNDL before a node has a `SignedNodeCert`), while `AuthModeNode` runs full mutual authentication with `SignedNodeCert` and a replica replay cache.

Because Go's `connect.Codec` is stateless (`Marshal`/`Unmarshal` has no `context.Context` or procedure path), all post-handshake unary RPCs and server-streaming `SyncStream` push messages run over standard `vtprotobuf` ConnectRPC inside a typed envelope:

```protobuf
message EncryptedEnvelope {
  bytes session_id = 1;
  uint64 seq = 2;
  bytes ciphertext = 3;
}
```

Handlers and client wrappers encrypt and decrypt using RFC 8446 Section 5.3 XOR nonces (`IV XOR LE64(seq)`) over the negotiated Cat-5 AEAD (`AES-256-GCM` or `XChaCha20-Poly1305`) with three distinct directional key/IV pairs derived via `HKDF-Expand` with explicit labels (`"ivmesh-ctrl-c2s-v1"`, `"ivmesh-ctrl-s2c-unary-v1"`, and `"ivmesh-ctrl-s2c-stream-v1" || u64BE(streamReqSeq)`):

- `C2S` (`direction = 0x01`): client-to-server requests with a 2048-packet server replay window (`reqSeq = 0`).
- `S2CUnary` (`direction = 0x02`): server-side atomic monotonic `s2c_seq`; the client validates single-use in-flight `reqSeq` (the request's `c2s_seq`) bound in AAD.
- `S2CStream` (`direction = 0x03`): per-stream key derived from `streamReqSeq` with strictly monotonic `0, 1, 2, ...` sequence numbers and `reqSeq = streamReqSeq` bound in AAD.

AAD binds `(session_id[16], direction[1], u64BE(seq), u64BE(reqSeq), len32(procedure) || procedure)` on every frame (with fixed 16-byte `session_id` and `key || iv` split from one `HKDF-Expand` of length `32 + ivLen`) so an untrusted L7 proxy cannot swap responses across concurrent calls. Control sessions rekey at `min(1 hour, 2^23 frames)` and return `ErrControlSessionExpired` on expiry or replica failover.

The Browser Admin WebUI and OIDC callback listener runs separately (standard browser TLS 1.3, or accessed through a local `ivmesh admin` loopback proxy tunneled over Cat-5) protected by OIDC and CSRF tokens.

Clients stream incremental `MeshDelta` updates carrying quorum-signed `SignedNodeCert`, `SignedPolicyEpoch`, `SignedCRL`, and self-signed `SignedNodeEndpoints` from the nearest healthy voting replica or standby (gated by standby freshness checks), while mutations route to the VSR primary. If all control endpoints go unreachable, `ivmeshd` keeps forwarding and roaming using its last verified state, persisting only Root/quorum-signed monotonic epochs (`highestRootEpoch`, `highestPolicyEpoch`, `highestCRLEpoch`, never unverified `MeshRevision`) so a compromised standby cannot brick sync by sending a bogus revision.

### Onboarding and three-layer enforcement

Nodes enroll via interactive OIDC (PKCE) browser login (`KeyExpiry` / `disableKeyExpiry`), Pre-Auth and Ephemeral keys (one-shot or reusable, tag-bound, auto-evicted on disconnect timeout), or Manual Administrator Approval.

Three concentric layers enforce policy. First, IVNP router admission (`UpdatePeerAdmission` before `DisconnectPeer`) blocks unauthorized transport peers before session setup. Second, Cat-5 mutual authentication (`SignedNodeCert` + quorum-signed `SignedCRL` + ingress cryptokey routing) blocks revoked peers and spoofed inner source IPs across direct and relayed IVNP paths, immediately evicting revoked peers from the Cat-5 session table (wiping keys), LPM trie, and ConnTrack table. Third, the destination stateful L3/L4 ACL engine compiled from `MeshPolicy` (`defaultAction: deny`, explicit-deny-overrides-allow) checks inbound flows against a bounded per-mesh ConnTrack table (65,536 entries, LRU eviction, TCP established 15m / half-open 60s / UDP 60s / ICMP 30s, allowing ConnTrack-matched ICMP/ICMPv6 errors). Sender-side pre-filtering allows outbound packets if either egress ACL permits them or they match an active inbound ConnTrack entry. Operators verify policy edits locally with `ivmesh policy test policy.yaml`.

## NetBird and Tailscale coexistence and interoperability

Level 1 (zero-conflict host coexistence) lets `ivmeshd` run alongside `tailscaled` and `netbird` via separate TUN names, default IPv4 CIDR `10.240.0.0/16` outside `100.64.0.0/10` (with startup route-overlap checks), disjoint Linux policy-routing table `5300` / `fwmark 0x40000/0x40000` ordered cleanly against Tailscale (`table 52`, `0x80000`) and NetBird, separate `.ivmesh.internal` Split-DNS, and automatic Exit Node conflict detection.

Level 2 (dual-homed gateway bridge and Interop Zone) links an existing Tailscale/Headscale or NetBird network to an `ivmesh` mesh without touching legacy endpoints:

- Thin read-only adapters discover legacy peers without importing upstream monoliths: Tailscale over `Tailscale LocalAPI` (`Host: local-tailscaled.sock`, `/localapi/v0/status`), and NetBird via `netbird status --json` (or minimal generated gRPC status stubs).
- Selected legacy subnets are advertised into `ivmesh` as an explicit `Interop Zone` (such as `zone:interop-ts`) with its own quorum-certified CIDR inside `SignedNodeCert.ApprovedRoutes`.
- Outbound `ivmesh -> legacy` flows terminate inside `ivmeshd`'s `gvisor` bridge datapath (defaulting to legacy-side SNAT so legacy networks need no extra return routes, with opt-in symmetric routing if `ivmesh` CIDRs are advertised back into Tailscale/NetBird).
- Inbound `legacy -> ivmesh` flows never masquerade as the bridge's Cat-5 host IP. Cross-platform v1 binds explicit bridge listeners or virtual-IP port-forwards on the bridge's legacy interface (`ivmeshd` checks that `RemoteAddr` lies in the Interop Zone CIDR, enforces `allowInteropDowngrade: true`, and injects packets into `ivmesh` carrying that legacy `srcIP` via `gvisor`). On Linux routed L3 bridges, `table inet ivmesh` installs a paired exception (for IPv4 `ip` and, when enabled, IPv6 `ip6`): inbound `iifname <legacy_if> ip saddr <interop_cidr> oifname <ivm_if> ip daddr <mesh_cidr> accept` into `ivmeshd`'s TUN fd (where `allowInteropDowngrade: true` ACLs and telemetry run), paired with stateful return `iifname <ivm_if> ip saddr <mesh_cidr> oifname <legacy_if> ip daddr <interop_cidr> ct state established,related accept` (or symmetric `accept` when opt-in non-SNAT outbound routing is enabled and `ivmeshd` checks egress ACLs before TUN injection).
- `miekg/dns` exposes bridged peers under `<peer>.ts.ivmesh.internal` and `<peer>.nb.ivmesh.internal`, dropping any bridged DNS answer outside the approved Interop Zone CIDR and disabling opt-in `*.ts.net` / `*.netbird.cloud` forwarding automatically on hosts running local `tailscaled` or `netbird`.

Level 3 (migration and censorship-circumvention carrier) provides `ivmesh migrate tailscale` and `ivmesh migrate netbird` to translate Tailscale HuJSON ACLs, Headscale exports, or NetBird API configs into `apiVersion: ivmesh.gosuda.org/v1alpha1` `MeshPolicy` and `NodeConfig` YAML with generated `assertions`. When middleboxes block Tailscale DERP TCP relays or self-hosted Headscale/NetBird HTTPS control servers, `ivmeshd`'s authenticated `gvisor` local proxy/port-forwarder can tunnel those TCP/HTTPS flows over an `ivmesh` IVNP Veil channel during transition (UDP WireGuard and TURN flows are out of scope for TCP proxy tunneling).

## Multi-platform integration, LocalAPI, and secure virtual keyboard

Privileged networking stays inside `ivmeshd`. Local clients (`ivmesh` CLI, `ivmesh-tray`, loopback admin tools) talk to `ivmeshd LocalAPI` (ConnectRPC over local IPC: `/run/ivmesh/ivmeshd.sock` with `SO_PEERCRED` on Linux, `/var/run/ivmesh/ivmeshd.sock` with `LOCAL_PEERCRED` on macOS, `\\.\pipe\ivmeshd` via `go-winio` with an explicit DACL on Windows). LocalAPI enforces both RBAC (read-only vs. privileged RPCs) and per-mesh UID/GID/token scoping.

### Optional secure virtual keyboard and desktop key translator

Every password and secret input field in `ivmesh-tray`'s loopback WebUI, `ivmesh-control`'s Admin WebUI, local air-gapped Root CA unlock tooling, and mobile unlock/enrollment views (KeyStore passphrase, Pre-Auth key, manual PSK entry; offline Root CA keys are never unlocked in the online `ivmesh-control` Admin WebUI) embeds an inline virtual-keyboard toggle icon button right inside the password input box. The toggle defaults to off so normal typing is unaffected unless enabled.

When toggled on, the input switches to `readonly` and `inputmode="none"`, clears any prior unmasked `<input>.value` (and clears the masked buffer if toggled off mid-entry), and opens a randomized on-screen virtual keyboard supporting all 95 printable ASCII characters (`0x20..0x7E`: 26 lowercase English letters, 26 uppercase English letters, 10 digits `0-9`, all 32 ASCII special characters, and Space `0x20`), plus Shift, Backspace, Clear, and Done:

- An inline rearrange (shuffle) icon button re-shuffles the layout on demand via CSPRNG Fisher-Yates (`crypto/rand` or `crypto.getRandomValues`), and an optional per-keystroke auto-rearrange toggle re-shuffles after every entered character (ignoring bare `ShiftLeft`/`ShiftRight` layer toggles).
- On desktop, the panel acts as a virtual-keyboard key translator supporting both mouse clicks and direct physical keyboard entry while looking at the screen. The 47 printable physical ANSI keycodes (`KeyboardEvent.code`: `KeyA..KeyZ`, `Digit0..Digit9`, `Minus`, `Equal`, `BracketLeft`, `BracketRight`, `Backslash`, `Semicolon`, `Quote`, `Comma`, `Period`, `Slash`, `Backquote`) across unshifted and shifted layers plus unshifted `Space` form a 95-slot 1-to-1 bijection with all 95 printable ASCII characters (`0x20..0x7E`). The CSPRNG performs a single joint 95-element Fisher-Yates permutation mixing lowercase, uppercase, digits, symbols, and Space uniformly across both Shift layers so neither physical `Shift` events nor physical `Space` presses leak character classes or word boundaries to a passive keylogger.
- Each shuffled virtual keycap renders both its target character (primary glyph) and its currently mapped physical key legend (secondary badge). A capture-phase `keydown` handler calls `event.preventDefault()` and `event.stopPropagation()` for translated keys (passing through `ctrlKey || metaKey || altKey` shortcuts, suppressing unmapped `Shift+Space` as a no-op, and rejecting or cancelling IME composition via `event.isComposing`), and resolves `KeyboardEvent.code + shiftState` (layout-independent across QWERTY/Dvorak/IME) through an ephemeral permutation table.
- Because JavaScript strings are immutable and cannot be wiped from memory, browser implementations keep both the 95-slot permutation table and the masked input buffer in mutable `Uint8Array` buffers, render only opaque bullet glyphs in the DOM (never writing plaintext to `<input>.value` or `data-*` attributes, with `autocomplete="off"` and clipboard/history disabled), submit encoded `Uint8Array` bytes directly without building plaintext JS `String` values, and wipe both arrays with `.fill(0)` on submit, cancel, idle timeout, or `pagehide`/`unload`.

This mechanism mitigates passive OS/hardware keyloggers and static click-coordinate loggers. It does not defend against an already-compromised host running active screen capture combined with browser or process memory scraping (where JS runtime copies would also be exposed).

### Platform packaging and diagnostics

Linux ships a `systemd` unit with `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` only (no `CAP_NET_RAW`; `ivmesh ping` uses unprivileged `SOCK_DGRAM` ICMP and in-process TUN/datagram probes), `ProtectSystem=strict`, `PrivateTmp=true`, and `MemoryDenyWriteExecute=true`; containers run `gvisor` userspace mode with 0 capabilities. macOS ships a `launchd` daemon (`utun` + `/etc/resolver` + `SCDynamicStore` Exit Node DNS), sharing its FD-injection core with a future macOS `NEPacketTunnelProvider` app extension. Windows ships a Windows Service (`Wintun` + `winipcfg` + crash-recoverable NRPT). Mobile (`pkg/mobile`) exports a compact Go/C-ABI surface (`Start`, `Stop`, `NotifyNetworkChange`, `StatusJSON`, TUN FD injection, and optional `SocketProtector` for Android / `nil` on iOS) using the mobile memory profile.

Operator diagnostics cover `ivmesh status [--json|--yaml]`, `ivmesh ping <peer>` (L3 ICMP + direct `0x2` PingProbe), `ivmesh netcheck` (NAT type, IVNP VQUIC/VTLS reachability, Control Multi-Homing latency), opt-in loopback Prometheus `/metrics`, and structured `log/slog` audit logs.

## Implementation roadmap

We plan to build `ivmesh` in six vertical slices so each milestone yields runnable, tested code:

1. Foundation and Cat-5 crypto core: monorepo scaffold, `api/ivmesh/v1alpha1` protobuf/`vtprotobuf`/`sigs.k8s.io/yaml` pipeline, `kem.Suite` (`P-521 + ML-KEM-1024`, opt-in `X448 + sntrup1277`, gated `P-521`), `sign.Suite`, trust bundles and certs, 3-flight handshake and authenticated soft rekeying, 512-byte PSK pairing + ratchet, `KeyStore`, and 28-byte AEAD datagram framing with ingress cryptokey routing tests.
2. Control plane (`ivmesh-control`) and `supervsr` state machine: deterministic `replication.StateMachine`, bounded-fanout `blockStore` CoW checkpoints, content-addressed `BlockValidator`, Cat-5 `replication.MessageBus`, `replication/sim` CI gate, 2-phase quorum signing, `EncryptedEnvelope` ConnectRPC + Multi-Homing API, OIDC/Pre-Auth enrollment, and async JSONL/SQLite audit sink.
3. Data plane (`ivmeshd`) and single-mesh tunneling: Kernel TUN and `gvisor` `PacketDevice` abstraction, `*ivnp.Router`/`*ivnp.Destination` Veil-only wiring with sharded `:0` outbound sockets, dynamic MSS clamping (`1046` / `1252`), Nested QUIC tests, CoDel per-peer queues, and bidirectional ConnTrack ACLs + `ivmesh policy test`.
4. Overlay networking, multi-mesh, and LAN PSK pairing: `10.240.0.0/16` + cryptographic IPv6 ULA IPAM, in-process `miekg/dns` MagicDNS/Split-DNS, `gvisor` Subnet Router HA + pre-connect egress filters + dual-stack Exit Node loop prevention, Multi-Mesh isolation (`table inet ivmesh`), and `ivmesh pair --lan`.
5. NetBird and Tailscale coexistence, bridge, and migration: Level 1 coexistence guards, Level 2 `gvisor`/L3 bridge with `Tailscale LocalAPI` and NetBird adapters, Interop Zone ACL/DNS containment, Level 3 `ivmesh migrate` CLI and authenticated `gvisor` TCP/HTTPS proxy carrier.
6. Desktop tray GUI, secure virtual keyboard, admin UI, mobile core, and hardening: `cmd/ivmesh-tray` + hardened loopback UI with inline password-field secure virtual keyboard, rearrange button, and 95-slot desktop key translator, `ivmesh-control` Admin WebUI, `pkg/mobile` (with iOS 50 MiB memory-limit tests), OS service packaging, TPM2/Keychain/DPAPI KEK `KeyStore` wrappers, and chaos/scale benchmarks.
