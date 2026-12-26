# Control-Plane State Machine Design

This document specifies the replicated state machine inside `ivmesh-control`, built on [z.gfire.dev/supervsr](https://github.com/gfire-sigs/supervsr) (Viewstamped Replication). The main engineering problem here is keeping checkpoints, compactions, and client map pushes proportional to what changed rather than to total mesh size, while scaling to tens of thousands of Cat-5 nodes without an external database.

## Why authoritative state stays native to supervsr

`supervsr` drives each replica on a single-threaded event loop (`Replica.Run`) backed by one file (`replica.vsr`). Formatting preallocates superblock copies, WAL header and prepare rings, and client reply slots through `BlockBase`; the block-addressed `blockStore` grows dynamically above `BlockBase` up to `ProcessConfig.StorageSizeLimit`, with 128-bit frame checksums (`AEGIS-128L` or `Wyhash-128`), peer state sync, and background scrubbing.

Putting SQLite inside `StateMachine.Commit` fights `supervsr` at every turn. A second WAL and `fsync` inside `Commit` stalls VSR pipelining on the event-loop thread. An external `.sqlite` file sits outside `replica.vsr`'s atomic superblock and `CheckpointBlockTransaction` boundary, so `supervsr` can no longer repair bit-rot or state-sync lagging replicas automatically. SQLite's page cache, temp files, and wall-clock assumptions also break deterministic fault simulation in `supervsr/replication/sim`.

So we split storage by access pattern:

- Authoritative control state (meshes, per-mesh `SignedReplicaTrustBundle`s, IPAM cursors, nodes, quorum-signed `SignedNodeCert`s, self-signed `SignedNodeEndpoints`, `MeshPolicy` rules, users/groups, Pre-Auth keys, CRLs, and idempotency records) lives in a deterministic in-memory `replication.StateMachine` checkpointed directly into `supervsr`'s `blockStore`. With NIST Cat-5 key sizes (`ML-DSA-87` 2,592 B pubkey, `Ed448`, IVNP `RouterInfo`, and quorum `ML-DSA-87 + Ed448` multi-signatures referencing `ReplicaSigningCert`s by compact KeyID), each node is ~14 KiB on a 3-active (`Qr=2`) cluster and ~18 to 20 KiB on a 5-active (`Qr=3`) cluster. Ten thousand nodes sit around 140 to 200 MiB serialized; 100,000 nodes run ~1.5 to 2.0 GiB raw (roughly 3 to 4 GiB RAM with cached wire chunks and Go overhead). We reserve `SLH-DSA-256` (29 to 49 KiB signatures) for the offline Mesh Root CA and `SignedReplicaTrustBundle` rather than 100,000 leaf certs.
- High-volume audit logs (logins, policy edits, revocations, TTL expirations) stream asynchronously out of the VSR loop into a non-blocking `AuditSink` backed by `modernc.org/sqlite` or JSONL/SIEM. Every control-plane audit row uses deterministic primary key `(GroupID, VsrOp, SubCmdIndex, EventSeq)` with `INSERT OR IGNORE` so crash WAL replay stays idempotent and multi-event ticks like `OperationPulse` never collide. The enqueue buffer is bounded and drops with a metric counter on overflow rather than blocking `Replica.Run`. Compliance consumers can tail committed ops across replicas with gap detection so peer state sync never leaves silent audit holes. Non-consensus data-plane Interop Zone flow telemetry goes to a separate table keyed by `(NodeID, CollectorSeq)`. In `replication/sim`, `AuditSink` is a no-op.

## Cluster configuration and Cat-5 MessageBus

`supervsr` splits settings across `replication.ClusterConfig`, `replication.Membership`, `replication.StateMachineCapacities`, and `replication.ProcessConfig`. `Open` checks exact equality on `RequestBytes`/`ReplyBytes` and enforces several field couplings:

| Struct | Parameter | Recommended value | Notes |
| --- | --- | --- | --- |
| `Membership` | `ActiveCount` / `StandbyCount` | `3` or `5` active (odd), `0..6` standbys | `ActiveMax = 6`, `StandbyMax = 6`, `MembersMax = 12`; odd active counts keep `Qr == Majority` so signing quorums intersect |
| `ClusterConfig` | `ReplicationQuorumMax` | `3` | `Qr = 2` on 3-active, `Qr = 3` on 5-active (`Qr + Qv > N`) |
| `ClusterConfig` | `PipelineMax` | `8` (max `15`) | Overlaps WAL syncs across batched writes |
| `ClusterConfig` | `ViewChangeHeadersSuffixMax` | `9` (`PipelineMax + 1`) | Required by `ClusterConfig.Validate` |
| `ClusterConfig` | `ClientsMax` | `128` | Preallocates `ClientsMax * alignUp(MessageSizeMax, 4096)` reply slots; sized for `gateways * P + ActiveMax <= ClientsMax` |
| `ClusterConfig` | `JournalSlots` | `1024` (or `2048`) | Sets `CheckpointInterval() = JournalSlots - CompactionOps - roundUp(2*PipelineMax, CompactionOps)` |
| `ClusterConfig` | `CompactionOps` | `32` | Power-of-two checkpoint trigger lag |
| `ClusterConfig` | `MessageSizeMax` / `BlockSize` | `1 MiB` / `512 KiB` | `524,032` payload bytes per block (`BlockSize - 256`); `ApplicationBatchSizeMax = ApplicationReplySizeMax = MessageSizeMax - 256` |
| `StateMachineCapacities` | `RequestBytes` / `ReplyBytes` / `PrefetchMax` / `CheckpointMax` | `MessageSizeMax-256` / `MessageSizeMax-256` / `>= PipelineMax` / `4096` (or `16384` for 100k nodes) | `Open` requires exact equality on `RequestBytes`/`ReplyBytes`; `checkpointGraphScratch` uses ~1.6 MiB at `4096` and ~4.5 MiB at `16384` |
| `ProcessConfig` | `PrimaryRequestQueueMax` | `>= 64` | Default `2` drops concurrent gateway batches during bursts or `OperationRegister` barriers |
| `ProcessConfig` | `StorageSizeLimit` | Multiple of `BlockSize` above `BlockBase` | Must satisfy `(StorageSizeLimit - BlockBase) % BlockSize == 0` |
| `ProcessConfig` | `RepairRequestsMax` / `ScrubReadConcurrency` | `64` (uniform cluster-wide) / `1` | Sizes `targetCapacity` (`201` on 3-active, `331` on 5-active); `validateGetBlocks` rejects requests exceeding receiver's `RepairRequestsMax` |

Replica-to-replica and client-to-replica VSR frames run over a custom `replication.MessageBus` (`internal/control/vsrbus`, implementing `SendReplica`, `SendClient`, and `BroadcastReplicas`) wrapped in an authenticated NIST Cat-5 channel (`P-521 + ML-KEM-1024` or `X448 + sntrup1277` + `ML-DSA-87 + Ed448` / `SLH-DSA-256` + `AES-256-GCM` / `XChaCha20-Poly1305`) over TCP or IVNP streams.

A few `supervsr` buffer rules apply to `vsrbus`:

- Outbound async queues for `SendReplica`, `BroadcastReplicas`, and `SendClient` must call `frame.Retain()` once per target before returning and `frame.Release()` after sending (or copy `frame.Bytes()` synchronously). Per-peer send queues are bounded and drop on full rather than exhausting `Replica`'s `FramePool`, leaving recovery to VSR retransmit/repair.
- Inbound frames come from a `protocol.FramePool`, get authenticated and bound via `frame.BindReplica(memberID, senderIndex)` or `frame.BindClient()`, and are released by `vsrbus` only when `Replica.Submit(frame)` returns an error.
- `NewClient` allocates a 2-frame pool, and `ManagedClient` deadlocks if `SendReplica` calls `ManagedClient.HandleFrame` synchronously. `vsrbus` always delivers client replies asynchronously and releases client frames immediately after copy/write.
- One `ManagedClient` permits only one in-flight request at a time, so each ingress gateway holds a pool of `P` `ManagedClient` sessions (`>= PipelineMax`, bounded so `gateways * P + ActiveMax <= ClientsMax`, reserving up to 6 slots for voting replicas' internal `OpSignatureInstall` clients).

## Command model, batching, and 2-phase quorum signing

All mutations enter `supervsr` as a canonical `vtprotobuf`-encoded `ControlCommandBatch` with no protobuf `map<K, V>` fields and all repeated fields sorted canonically.

| Operation | Mutates state | Contract |
| --- | --- | --- |
| `OpControlBatch` (`OperationApplicationMin + 0`) | Yes | Coalesced batch of 1 to `MaxBatchCommands` domain sub-commands |
| `OpControlReadLinearizable` (`OperationApplicationMin + 1`) | No | Empty or `MeshID`-scoped barrier returning `uint64 LE ClusterOp` (and optional `MeshRevision`), coalesced and rate-limited at ingress |
| `protocol.OperationPulse` (VSR built-in) | Yes | Triggered by `PulseNeeded(timestamp)` on idle clusters for bounded TTL eviction; `Commit` receives `reply == nil` |

### `Validate` vs `Commit` isolation and idempotency

In `supervsr` (`replica_normal.go`), returning anything other than `ValidationOK` from `Validate` sends `CommandEviction` and permanently evicts the submitting `ManagedClient` session. `Validate` therefore checks only outer `ControlCommandBatch` framing, `len(batch.Commands) <= MaxBatchCommands`, and `worstCaseReplySize(batch) <= ApplicationReplySizeMax` so `Commit` can never overflow `reply`. Sub-commands are pre-checked at ConnectRPC ingress, and remaining business errors return inside `Commit`'s `ControlCommandBatchReply{ClusterOp, Results[N]}` with `err == nil` (returning a non-nil `error` from `Commit` fail-stops the replica).

Coalesced gateway batches run sub-commands `0..N-1` sequentially with isolated per-command failure (`atomic = false`). Multi-command admin transactions can set `atomic = true`, staging on CoW scratch and aborting the whole batch if any sub-command fails.

Because gateway failover or client retries can re-submit a request inside a new batch on a different `ManagedClient`, non-naturally-idempotent commands (`CreateMesh`, `EnrollNode`, `CreatePreAuthKey`, `IssueCertSpec`) carry a 16-byte `ClientRequestID` stored in the TTL-bounded `IdempotencyIndex` domain (5-minute TTL using `input.Timestamp`), returning the cached compact reply verbatim on duplicates. Naturally idempotent commands (`UpdateRoutes`, `UpdateEndpoints`, `UpdatePolicy` with CAS `expectedRevision`) skip the dedup table.

### Determinism and 2-phase quorum CA signing

`StartPrefetch` returns `Ready(PrefetchToken(0))` immediately because the working set lives in RAM. Inside `Commit`, code never calls `time.Now()` or `crypto/rand` and never iterates Go maps during IP allocation, index updates, reply encoding, or checkpoint encoding.

We keep per-heartbeat `last-seen` timestamps completely out of VSR state. `blockStore.Write` runs `Storage.Sync()` on every block write, so dirtying all node buckets on heartbeats would wreck O(dirty) checkpointing. Live online presence stays ephemeral on the connected ConnectRPC replica, while ephemeral node leases renew coarsely (every 15 to 60 minutes) in consensus.

Non-voting regional standbys hold no CA signing keys (only a Root-signed `StandbyTransportCert` for `ControlAuthService.Handshake`), and push streams never sign per-subscriber deltas. Low-frequency CA objects (`SignedNodeCert`, `SignedPolicyEpoch`, `SignedCRL`) go through a 2-phase consensus flow:

1. Phase 1 commits the canonical unsigned spec (`OpCertSpecCommit` or `OpEpochOpen`) with its `MeshRevision` and `SHA-512` digest. `RevokeNode` removes the node from active peer visibility immediately in Phase 1 (emitting `NodeRemoved` deltas without waiting for CRL sealing).
2. Active voting replicas watch for unsealed specs (including a `StartOpen` rescan after crash recovery so stalled specs don't hang), sign the digest asynchronously outside `Commit` with their Root-chained `ReplicaSigningCert` (`ML-DSA-87 + Ed448`), and submit batched `OpSignatureInstall` commands (16 to 32 signatures per batch) on their reserved `ManagedClient`.
3. Inside `Commit`, `OpSignatureInstall` looks up the target mesh's Root-pinned `SignedReplicaTrustBundle` in Domain 1 (`MeshMetaAndPolicy`), checks the `ML-DSA-87 + Ed448` signature deterministically (verifying signer liveness/non-revocation and pre-checking at ingress), deduplicates by `SignerReplicaID` so one replica can't vote twice, caps stored signatures at `Qr == Majority` (treating late `Qr+1`-th votes as no-ops), and marks the object `Sealed`. Expired or superseded unsealed specs are collected during `Commit`/`OperationPulse`. Both voting replicas and keyless standbys then serve byte-identical quorum-signed objects with no hot-path signing cost.

### Idle expiration (`PulseNeeded`) and `StartCompact` purity

Two `supervsr` behaviors shaped our TTL expiration design. First, WAL crash replay (`open.go:replayCommitted`) calls only `StartPrefetch` and `Commit` (including `OperationPulse`), never `StartCompact`; mutating authoritative state inside `StartCompact` would diverge replicas on recovery. Second, `replica_timer_handlers.go:handlePulseTimeout` calls `PulseNeeded(replica.lastPrepareTimestamp)` rather than wall-clock `sample.Wall`, so on an idle cluster `lastPrepareTimestamp` freezes and comparing only `timestamp >= minExpiryNano` would never trigger idle expiries.

To handle both, all authoritative TTL eviction (Nodes, `SignedNodeCert`s, Pre-Auth keys, `IdempotencyIndex`, unsealed specs, and expired CRLs once `revokedCert.NotAfter < input.Timestamp`) and bucket splitting run inside `Commit` (both `OpControlBatch` and `OperationPulse`), capped at `MaxEvictionsPerTick = 64` across meshes in ascending `MeshSlot` order. Auth and enrollment commands also check `record.ExpiresAtNano > input.Timestamp` inline.

The state machine holds the replica's `replication.Clock` (`ClockSynchronizer` in production). In `replication/sim`, `sim.NewCluster` runs the machine factory before returning `*sim.Cluster`, so the harness attaches the member clock via `SetClock(cluster.MemberClock(index))` right after `NewCluster` and again on `cluster.Restart(ctx, index)` (or captures `var cluster *sim.Cluster` in the factory closure). `PulseNeeded(timestamp uint64) bool` guards `sm.clock != nil` and checks:

```go
now := timestamp
if sm.clock != nil {
	now = max(now, sm.clock.Now().Wall)
}
return sm.minExpiryNano != 0 && now >= sm.minExpiryNano
```

Because `PulseNeeded` runs only on the primary in `handlePulseTimeout` to decide whether to propose `OperationPulse`, while `createPulse` stamps the replicated `input.Timestamp` from `max(1, sample.Wall, lastPrepareTimestamp+1, lastCommitTimestamp+1)`, this stays deterministic across replicas. `StartCompact` remains side-effect-free on authoritative state, freezing crossed compaction boundaries and returning `Ready(CompactResult{})`.

## Sharded CoW state and extendible hashing

Authoritative records sit in deterministic shards keyed by a 64-bit big-endian `ShardKey` (`[0]=Domain`, `[1:4]=MeshSlot uint24 BE`, `[4:6]=Bucket uint16 BE`, `[6:8]=0x0000`), sorted in ascending byte order:

| Domain | Name | Allocation and sharding | Contents |
| --- | --- | --- | --- |
| `0` | `ClusterMeta` | 1 global shard (created on first mesh) | `FormatVersion`, `NextMeshSlot`, `MeshID -> MeshSlot` directory |
| `1` | `MeshMetaAndPolicy` | 1 shard / mesh | Per-mesh Root-signed `SignedReplicaTrustBundle`, `MeshProfile` (configurable IPv4 `/16`..`/14` or IPv6-only, cryptographic ULA `/48`), monotonic `MeshRevision uint64`, compact IPAM cursors (`NextIPv4Cursor uint32`, `NextIPv6HostOffset uint64`), DNS config, `MeshPolicy` (without CLI assertions), active bucket depth tables (capped at `4 + SizeVT() <= 524,032`) |
| `2` | `Nodes` | Extendible-hash buckets / mesh (`0 <= d <= 16`) | Node records, Cat-5 identity public keys, sealed `SignedNodeCert` (referencing `ReplicaSigningCert`s by KeyID), self-signed `SignedNodeEndpoints`, IPv4/IPv6 leases, tags, routes, `ExpiresAtNano` |
| `3` | `CRLs` | Lazy extendible-hash buckets / mesh (`0 <= d <= 16`) | Revoked cert serials (`revokedCert.NotAfter` for GC) and quorum-signed CRL shard digests keyed by `sha512(CertSerial)[0:2]` |
| `4` | `UsersGroupsAndPreAuth` | Lazy extendible-hash buckets / mesh (`0 <= d <= 16`) | Users, groups, OIDC identities, Pre-Auth keys, `ExpiresAtNano` |
| `5` | `IdempotencyIndex` | Lazy extendible-hash buckets / mesh (`0 <= d <= 16`) | `ClientRequestID [16]byte -> (ExpiresAtNano, CompactReplyBytes)` |

Keeping each mesh's `SignedReplicaTrustBundle` in Domain 1 instead of Domain 0 keeps independent organizations' Root CAs isolated on shared VSR clusters. Neither the expiry min-heap nor per-node IPv4/IPv6 occupancy maps are persisted in Domain 1; both are pure in-memory secondary indexes rebuilt during `StartOpen` from Domains 2, 4, and 5. Domains 3, 4, and 5 are created lazily on first write and pruned when empty, so a small mesh needs only 2 to 5 shards instead of 65.

### LSB-first extendible hashing (`0 <= d <= 16`)

Domains 2 through 5 use LSB-first extendible hashing over `h := binary.LittleEndian.Uint16(sha512(EntityKey)[0:2])` starting at depth `d = 0` (1 bucket) up to `d = 16` (65,536 buckets/mesh). Splitting one hot bucket `b` at depth `d < 16` allocates one sibling `sibling = b | uint16(1 << d)`, sets both depths to `d + 1`, and partitions only bucket `b`'s records by bit `d`. No other bucket gets dirtied. The in-memory `bucketLUT` is sized dynamically to `uint32(1) << maxDepth` per domain (using `uint32` shifts so `maxDepth == 16` does not overflow `uint16`) instead of a fixed 65,536-entry array.

Each bucket tracks its exact canonical encoded size via `vtprotobuf`'s `SizeVT()`. Inside `Commit`, if `4 + projectedBytes > 491,520` (`HardSplitBytes`), `Commit` loops splits while `4 + projectedBytes > HardSplitBytes && depth < 16` after pre-checking `CheckpointMax` headroom (returning `StatusShardLimitReached` or `StatusBucketCapacityReached` if depth 16 or `CheckpointMax` would be exceeded). Proactive splits (up to 2 per `Commit` crossing 75% capacity) scan touched buckets in ascending `ShardKey` order. We don't implement bucket merging in v1.

### Target-vs-trigger CoW freezing, `modifiedOp`, and `persistedTree`

`supervsr` freezes client sessions at `op == target` (`checkpointAfter`) and invokes `StartCheckpoint(Op: target)` `CompactionOps` commits later at `op == trigger`. Internal VSR ops (`OperationRegister`, `OperationNoop`, `OperationReconfigure`, `OperationUpgrade`) bypass `Commit`, and `CheckpointInterval == CompactionOps` can place `trigger == nextTarget` on the same op.

Following `supervsr/replication/sim/ledger.go`, both the outer `ShardKey -> *Shard` directory and each inner shard use persistent structural-sharing CoW B-trees (order 32), giving O(log S) / O(log K) updates, O(1) snapshot clones, and sorted canonical iteration. Each shard header carries `modifiedOp protocol.Op` and `frozenEpoch uint64`. `freeze(op)` increments a monotonic `currentFreezeEpoch` and records the O(1) CoW root pointer into a 2-slot frozen snapshot ring keyed by `CompactionOps` boundary `op`, avoiding any O(S) scan over 6,000+ shards every 32 ops. `mutableShard(key)` shallow-clones a shard whenever `shard.frozenEpoch < currentFreezeEpoch` and updates `modifiedOp`; shard deletions go into a small CoW `deletedShards[ShardKey] -> deletedOp` map pruned for `op <= baseCheckpointOp`.

Before mutating state in `Commit`, `captureThrough(input.Op - 1)` freezes any crossed boundaries; after mutating, if `(input.Op + 1) % CompactionOps == 0`, it freezes `input.Op`. `StartCompact(input)` calls `captureThrough(input.Op)` idempotently. An immutable `persistedTree` (`baseCheckpointOp` plus all on-disk `DirectoryEntry` references for leaves and internal `BlockIndex` nodes) initializes in `StartOpen` from `input.State` and is replaced atomically with `nextPersistedTree` (`baseCheckpointOp = target`) by the checkpoint worker before `completion.Complete`. Because `StartCheckpoint(target)` computes dirty shards as `modifiedOp > baseCheckpointOp && modifiedOp <= target` (plus deletions in `(baseCheckpointOp, target]`) against `frozen[target]` and `persistedTree`, mutations in `target + 1 .. trigger` can neither leak into `target` nor be dropped from the next checkpoint.

## Incremental bounded-fanout checkpointing on `blockStore`

In `supervsr/replication/replica.go`, `replica.blockRequirements`, `replica.blockRepairTargets`, and `replica.blockCatalog` have fixed length:

```text
targetCapacity = memberCount * (ProcessConfig.RepairRequestsMax + 1) + ProcessConfig.ScrubReadConcurrency + 5
```

Under default `ProcessConfig`, `targetCapacity` is only 21 on a 3-node cluster. `ivmesh-control` therefore stores its shard directory as a bounded-fanout CoW `BlockIndex` tree with max fan-out `F = 16` (`CheckpointManifest.BlockCount = 0`, `CheckpointManifest.Root` pointing to the Root `BlockIndex`). `ValidateBlock` never returns more than 16 child references, and checkpoints rewrite only O(log_16 S) internal path blocks above dirty leaves.

### Block metadata and binary layouts

`protocol.BlockIndex` (Root and internal directory nodes) header metadata (`[96]byte`):

| Bytes | Type | Value |
| --- | --- | --- |
| `0..3` | `uint32` LE | `values` (`1 <= values <= 16`) |
| `4..7` | `uint32` LE | `maximum` (`16`) |
| `8..11` | `uint32` LE | `keySize` (`8`, 64-bit `ShardKey`) |
| `12` | `uint8` | `treeLevel` (`0` = leaf parent, `1..3` = internal node) |
| `13` | `uint8` | `formatVersion` (`1`) |
| `14..95` | `[82]byte` | `0x00` (mandatory) |

The `BlockIndex` body holds `values` sorted 56-byte `DirectoryEntry` records (`len(body) == values * 56`), ordered by ascending big-endian `FirstShardKey`:

| Offset | Length | Field |
| --- | --- | --- |
| `0..7` | 8 B | `FirstShardKey` (big-endian) |
| `8` | 1 B | `ChildType` (`BlockValue` if `treeLevel == 0`, else `BlockIndex`) |
| `9..11` | 3 B | `Reserved` (`0x00`) |
| `12..19` | 8 B | `ChildAddress` (`uint64` LE) |
| `20..35` | 16 B | `ChildChecksum` (`[16]byte`) |
| `36..43` | 8 B | `CreatedSnapshotOp` (`uint64` LE) |
| `44..47` | 4 B | `ChildBodySize` (`uint32` LE) |
| `48..51` | 4 B | `SubtreeBlockCount` (`uint32` LE) |
| `52..55` | 4 B | `RecordCount` (`uint32` LE) |

`protocol.BlockValue` (shard leaf) header metadata (`[96]byte`):

| Bytes | Type | Value |
| --- | --- | --- |
| `0..3` | `uint32` LE | `maximum` (`(BlockSize - 256) / 64 = 8188` at 512 KiB) |
| `4..7` | `uint32` LE | `count` (`ceil((4 + protoLen) / 64)`, `>= 1`) |
| `8..11` | `uint32` LE | `valueSize` (`64`, enforcing `count * 64 == len(body)`) |
| `12` | `uint8` | `Domain` |
| `13` | `uint8` | `formatVersion` (`1`) |
| `14..95` | `[82]byte` | `0x00` (mandatory) |

Each `BlockValue` body holds `uint32 LE protoLen` + canonical `vtprotobuf` `ShardPayload` + `0x00` padding to `count * 64`. `ValidateBlock` checks `4 + protoLen <= len(body)`, `count == ceil((4 + protoLen) / 64)`, and that all trailing padding bytes are `0x00`.

### `targetCapacity` and single-block trailer sizing

Because `supervsr`'s `state_sync.go` enqueues discovered children into `blockRepairTargets` (capacity `targetCapacity`), clusters with `<= 200` live blocks (3-active) or `<= 330` live blocks (5-active) configure `ProcessConfig.RepairRequestsMax = 64` uniformly across all replicas (`targetCapacity = 201` / `331`). Scaling past `targetCapacity` live blocks (such as 100k-node clusters with ~6,000 leaves) needs an upstream `supervsr` change decoupling streaming state-sync frontier and `blockCatalog` sizing from `RepairRequestsMax`, which we'll tackle before running the 100k-node scale gate.

All deployments also keep trailers inside a single block (`ClientsMax * 264 <= BlockSize - 256` and EWAH free-set `<= BlockSize - 256`, easily met at `BlockSize = 512 KiB`, `ClientsMax = 128`, `CheckpointMax = 16384`; `replication/sim` configs use `BlockSize >= 16 KiB` or `ClientsMax <= 14`) so `ResolveBlock`'s trailer fallback covers every trailer block if `blockCatalog` evicts one during scrub.

### Checkpoint execution, content-addressed `BlockValidator`, and `StartReset`

When `values == 0` (genesis empty state), `StartCheckpoint` returns `Ready(CheckpointManifest{})` (`Root == Zero`) without writing an empty block, and `CheckpointRoot` returns `(BlockRequirement{}, nil)` when `SnapshotRootAddress == 0`. Otherwise, `StartCheckpoint(input, completion)` computes dirty leaves `D` and ancestor `BlockIndex` nodes `I` (`I >= 1` Root even when `D == 0 && values > 0`, stamping the new Root with `Snapshot = uint64(input.Op)` so `CheckpointRoot`'s `SnapshotExact: true` passes without rewriting unchanged leaves) and reserves `D + I` blocks synchronously via `input.Blocks.Reserve(...)` before returning `Pending[CheckpointManifest]()`.

In production, a worker goroutine tracked under `workerCtx`/`workerWg` writes dirty leaves and ancestor index blocks bottom-up via `CheckpointBlock.Write` (`blockStore.Write` serializes on `store.mu` with one `Storage.Sync()` per block), installs `nextPersistedTree`, and calls `completion.Complete` (retrying on `ErrReplicaBackpressure` until `nil`, `ErrCompletionGeneration`, or cancellation). In `replication/sim`, the state machine sets `SyncMode: true` (inline `Ready(...)` completion for `StartCheckpoint`, `StartOpen`, and `StartReset`, matching `sim.LedgerMachine`) so `sim.Cluster.settle()` stays deterministic; dedicated async tests exercise `Pending()`, `ErrReplicaBackpressure` retry, and `yieldCheckpointToView` / `StartReset` cancellation.

`BlockValidationInput` carries no `(SnapshotRootAddress, SnapshotRootChecksum)`, and `sim.Cluster` shares one `BlockValidator` across up to 12 replicas. `BlockValidator` therefore keeps a thread-safe content-addressed edge graph `childrenByRef[BlockReference] -> []BlockRequirement` populated whenever `ValidateBlock` or `StartOpen` visits a `BlockIndex`. During scrub, `finishScrubRead` passes `NeededAtCheckpoint == 0` into `ValidateBlock`, so `ValidateBlock` enforces `input.Snapshot <= uint64(input.NeededAtCheckpoint)` only when `input.NeededAtCheckpoint != 0`.

To prevent premature pruning of an in-flight checkpoint root while an earlier scrub I/O finishes, `BlockValidator` pins roots in its retained-root LRU inside `CheckpointRoot(checkpoint)` and `StartOpen(input)` as well as `ResolveBlock(checkpoint, address)`. Production single-replica validators retain at least 4 roots and prune `childrenByRef` entries unreachable from any retained root; shared `replication/sim` mode disables `childrenByRef` pruning (or pins every replica's active `Snapshot().Checkpoint` root) so a replica paused across more than 64 checkpoints never loses `ResolveBlock` metadata before state-syncing. `CheckpointRoot` returns `{Root, BlockIndex, PrepareOp(), SnapshotExact: true, BodySize: 0}`. `ResolveBlock(checkpoint, address)` lazily builds a per-root `map[address]BlockRequirement` from `childrenByRef` and resolves (1) the Root `BlockIndex`, (2) any internal or leaf block in that root's map, and (3) `supervsr`'s trailer last-block addresses (`AcquiredTrailerLastAddress`, `ReleasedTrailerLastAddress`, `SessionTrailerLastAddress`, with `BodySize: 0`), returning `(zero, false, nil)` for unknown addresses.

Checkpoint `formatVersion` advances only via `input.Release` (or a committed `ClusterMeta.FormatVersion` command), never by local binary version; `StartOpen` and `ValidateBlock` accept `[MinSupportedVersion, MaxSupportedVersion]`.

On recovery, `StartOpen` walks the `BlockIndex` tree (concurrency 16 in production, inline in `SyncMode`), decodes all `BlockValue` shards, and rebuilds secondary state:

- `MeshID -> MeshSlot`, `(MeshSlot, NodeID) -> Bucket`, and dynamic `bucketLUT` tables
- in-memory IPv4/IPv6 lease occupancy, `PubKey -> NodeID`, `PreAuthKeyHash -> Key`, and the `EphemeralIndex` min-heap
- `CompiledACL`, `persistedTree`, `BlockValidator` `childrenByRef` + pinned root, unsealed-spec signing queue, and `MeshReadSnapshot`

`StartOpen` also resets the `Commits()` sim buffer before completing `SMCompletionOpen`. `StartReset` (invoked on `Replica.Close`, state sync, and release activation) cancels `workerCtx` for both `StartCheckpoint` and `StartOpen` workers, wakes waiting `MeshDelta` subscribers via `resetSentinel`, waits on `workerWg.Wait()` so no `block.Write` races `Storage.Close()`, clears all in-memory state and the `Commits()` buffer, and completes `SMCompletionReset` (retrying on `ErrReplicaBackpressure`).

## Incremental client push fan-out and read scaling

Each mesh's read snapshot (`atomic.Pointer[MeshReadSnapshot]`) captures the immutable inner CoW B-tree root pointers and immutable per-bucket compressed wire-chunk pointers (not the mutable `*Shard` header structs, which `mutableShard` can update in place within the same `freezeEpoch`). Publishing a new snapshot allocates only `O(dirty_buckets)` (~1 to 2 KiB).

`MeshRevision uint64` increments once per mutating `Commit` or `OperationPulse` per mesh, rolling all successful sub-commands for that mesh in a batch into one `MeshDelta` and one `MeshReadSnapshot` publish. Deltas append to a wait-free singly-linked chain (`delta`, `next atomic.Pointer[deltaNode]`, `ready chan struct{}`) trimmed synchronously on every post-`Commit` append past depth 4096 or 32 MiB/mesh. Evicting head node `old` writes `old.next.Store(evictedSentinel)` so a stalled subscriber pins at most one node and falls back to bucket-version vector diffing (`(BucketID, LastModifiedMeshRevision)`). `StartReset` writes `resetSentinel` into `tail.next` and closes `tail.ready` to unblock waiting readers.

`MeshPolicy` compiles into an immutable equivalence-class table (`SelectorClass -> Set[VisibleClasses]`, with per-node IP/NodeID rules assigned singleton classes) rebuilt only on policy or group edits. Live subscribers register under their `SelectorClass` for `O(|affected_subscribers|)` fan-out. When a node moves `oldClass -> newClass` on a tag or group edit, the replica emits `NodeRemoved` to `VisibleBy(oldClass) \ VisibleBy(newClass)`, `NodeAdded` to `VisibleBy(newClass) \ VisibleBy(oldClass)`, `NodeUpdated` to the intersection, and pushes the symmetric peer diff to the moved node. Policy edits emit per-class `addedClasses`/`removedClasses` diffs or class-scoped resync barriers.

Write RPCs return `CommittedMeshRevision`, and standby read/subscribe RPCs accept `minRequiredRevision` (waiting briefly or redirecting). Because `Replica.Snapshot()` exposes no heartbeat age and partitioned standbys remain `Status == StatusNormal`, the standby freshness circuit-breaker combines `Replica.Snapshot()` (`Status == StatusNormal`, `CommitMax - CommitMin`), `ReplicaMetrics.Snapshot().FaultDetectorLevel` (must be Green / `0`), and a `vsrbus`-tracked monotonic `lastPrimaryCommitMono atomic.Int64` updated on authenticated `CommandCommit`/`CommandPrepare` frames from `Snapshot().Primary`, shedding fresh syncs whenever lag exceeds 5 to 15 seconds. Security-critical reads (`RevocationCheck`, `AuthDecision`, admin reads) route through `OpControlReadLinearizable` or the primary.

## Horizontal scaling beyond one VSR cluster

One 3- or 5-active + 6-standby `supervsr` cluster handles tens of thousands of nodes across isolated meshes (bounded by single-primary write rate and `CheckpointMax * 512 KiB`). Beyond that envelope, `ivmesh-control` scales horizontally via Mesh-Partitioned Cluster Sharding: a thin stateless L7 Control Router holds a `MeshID -> GroupID` directory returning signed `ShardRedirect` responses (handling org-level OIDC and Admin WebUI federation) and supports freeze-export-import mesh migration across independent VSR clusters with no cross-cluster distributed transactions.

## Deterministic fault-simulation invariants (`replication/sim`)

`ivmesh-control` wires its `replication.StateMachine` (`SyncMode: true`) and shared `BlockValidator` into `supervsr/replication/sim` as a CI gate, implementing `Commits() []sim.Commit` (reset on `StartOpen`/`StartReset`) for `sim.Cluster.CheckInvariants()` plus a step-harness asserting six invariants across partitions, drops, crashes, view changes, bit-flips, and state sync:

- Cross-replica state digest equality: every replica at the same committed `op` computes the exact same `StateDigest() [64]byte` (`SHA-512` over `FormatVersion`, `NextMeshSlot`, and ascending `(ShardKey, canonical ShardPayload)`).
- Checkpoint-replay equivalence: `StartOpen` from any checkpoint followed by WAL replay `op + 1 .. commitMax` yields the same `StateDigest()` as continuous execution from `op = 1`.
- Target-vs-trigger and internal-op isolation: mutations in `target + 1 .. trigger` never leak into `target`'s checkpoint and are never lost after recovery, including when `target` is `OperationRegister`, `OperationNoop`, or `OperationPulse`.
- Block reachability and `yieldCheckpointToView` resilience: every acquired non-trailer block is reachable from `CheckpointManifest.Root`, untouched shards preserve their exact `(Address, Checksum, CreatedSnapshotOp)`, and aborting checkpoints on view changes never corrupts `ResolveBlock` or later checkpoints.
- IPAM, revocation, and revision safety: no two active nodes share an IPv4 or IPv6 lease, sealed revocations never reappear after recovery or state sync, and per-mesh `MeshRevision` values stay gap-free.
- Bounded event-loop work: `Commit` and `OperationPulse` stay within their per-tick eviction and split caps regardless of concurrent expirations.
