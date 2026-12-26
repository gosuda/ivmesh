# ivmesh

`ivmesh` is a zero-trust mesh VPN built on [IVNP](https://github.com/gosuda/IVNP). You can run it on the same host as Tailscale or NetBird without breaking either one, bridge into an existing Tailscale or NetBird network while migrating, or run it standalone with its own control plane.

Most mesh VPNs rely on WireGuard (`X25519`) over raw UDP, which makes them easy for middleboxes to fingerprint and locks them to 128-bit classical curves. We layer `ivmesh` over IVNP's Veil transports (VQUIC and VTLS) to blend in with ordinary browser traffic, then run our own NIST Category 5 end-to-end cryptography above IVNP so nothing in the `ivmesh` trust domain depends on `X25519`, `Ed25519`, `P-256`, or `secp256k1`. For the control plane, we embed [supervsr](https://github.com/gfire-sigs/supervsr) (Viewstamped Replication) with an in-memory state machine and block-addressed checkpoints instead of asking operators to run Postgres or Raft + SQLite.

## Status

The core packages and all four binaries are implemented and tested in-tree, along with the `supervsr/replication/sim` chaos tests and live multi-node IVNP verification suite. We haven't cut tagged releases yet.

Use `make vet`, `make test`, `make test-sim`, `make test-netverify`, or `make build` to verify or build locally.

## Design documents

- [Architecture Specification](docs/architecture.md) covers the client data plane, IVNP framing and MTU math, overlay addressing, NIST Category 5 handshakes and 512-byte peer PSKs, Tailscale/NetBird interop, and desktop/mobile packaging.
- [Control-Plane State Machine Design](docs/state-machine.md) details the `supervsr` replicated state machine for `ivmesh-control`, including incremental copy-on-write block checkpoints, `BlockValidator` reachability, quorum CA signing, and delta fan-out.

## Binaries and packages

Everything lives in one Go module (`gosuda.org/ivmesh`) sharing versioned `api/ivmesh/v1alpha1` schemas:

- `ivmeshd` owns the TUN device (or `gvisor` userspace stack), multi-mesh routers, local DNS responder, and LocalAPI IPC socket.
- `ivmesh` is the operator CLI for joining meshes, checking `status`/`ping`/`netcheck`, pairing 512-byte LAN PSKs, testing ACL policies, and importing Tailscale/NetBird configs.
- `ivmesh-control` runs the `supervsr` HA cluster, encrypted ConnectRPC node APIs, admin web UI, and an async audit sink.
- `ivmesh-tray` sits in the desktop tray without elevated privileges and opens a LocalAPI-backed loopback UI (with an optional scrambled virtual keyboard and key translator on password inputs).
- `pkg/ivmesh` exposes an embedded userspace Go SDK (`DialContext`), and `pkg/mobile` wraps the TUN-FD and Android socket-protect callbacks for mobile VPN extensions.

## License

MIT. See [LICENSE](LICENSE).
