# ivmesh

`ivmesh` is a mesh VPN written in Go on top of [IVNP](https://github.com/gosuda/IVNP).

WireGuard is hard to beat on open networks, but middleboxes fingerprint its UDP header easily and it is locked to `X25519`. We split transport obfuscation from tunnel crypto instead. IVNP handles browser-mimicking VQUIC and VTLS connections and relayed fallback, while `ivmesh` runs its own NIST Category 5 session layer inside with `P-521 + ML-KEM-1024` and `ML-DSA-87 + Ed448`. 256-bit curves are banned inside the mesh trust domain.

The control plane embeds [supervsr](https://github.com/gfire-sigs/supervsr) so you don't need Postgres or etcd. You can also run `ivmesh` alongside Tailscale or NetBird on the same host and import their policy files.

Requires Go 1.27+ (matching `gosuda.org/ivnp`). No tagged releases yet.

## Current status

The Cat-5 data plane in `internal/dataplane/engine` works end-to-end over IVNP VQUIC/VTLS sockets, Linux kernel TUN devices, and gVisor netstack. We haven't hooked that packet loop into `ivmeshd` yet, and OS route/firewall adapters (`netlink`, `nftables`, `winipcfg`) are still missing. For now `ivmeshd` only runs the LocalAPI server along with IPAM, coexistence checks, split-DNS, and pairing state.

To actually move encrypted packets today, use `pkg/ivmesh`, `pkg/mobile`, or the integration tests in `tests/`.

## Build and test

Build all four CGO-free binaries (`ivmeshd`, `ivmesh`, `ivmesh-control`, `ivmesh-tray`):

```sh
make build
```

`make test` runs `go test -race -count=1 ./...`. The SLH-DSA-256 tests under `internal/crypto/sign` take a few minutes with `-race`, so while hacking on the data plane or CLI it's faster to run just the packages you changed:

```sh
go test -race -count=1 ./internal/dataplane/... ./cmd/...
```

The [Makefile](Makefile) also has `test-sim`, `fuzz`, `bench`, and `lint` targets. Kernel TUN throughput tests in `tests/netns_kernel_linux_test.go` skip automatically unless run on Linux as root or with `CAP_NET_ADMIN`.

## Trying it locally

You can validate ACLs offline without running a control plane. Put a `MeshPolicy` in `policy.yaml`:

```yaml
apiVersion: ivmesh.gosuda.org/v1alpha1
kind: MeshPolicy
metadata:
  name: staging-acl
  mesh: staging
spec:
  defaultAction: deny
  rules:
    - id: app-to-db
      src: ["tag:app"]
      dst: ["tag:db"]
      proto: tcp
      ports: ["5432"]
      action: allow
  assertions:
    - src: "tag:app"
      dst: "tag:db:5432"
      proto: tcp
      expect: allow
    - src: "tag:app"
      dst: "tag:db:22"
      proto: tcp
      expect: deny
```

```sh
./bin/ivmesh policy test policy.yaml
```

Unknown YAML fields fail strict parsing, and `assertions` are stripped before a policy gets committed to VSR. To convert an existing Tailscale or NetBird config, run `./bin/ivmesh migrate tailscale <file>` or `./bin/ivmesh migrate netbird <file>`.

To run `ivmeshd` in userspace mode and query it over LocalAPI:

```sh
./bin/ivmeshd -userspace -socket ./ivmesh.sock
```

```sh
./bin/ivmesh --socket ./ivmesh.sock status
./bin/ivmesh --socket ./ivmesh.sock netcheck
```

## Go library

`pkg/ivmesh` wraps gVisor netstack and an in-process MagicDNS responder so a Go service can join a mesh without root or a TUN device:

```go
client, err := ivmesh.New(ivmesh.Config{
	MeshSlug:  "lab",
	LocalIPv4: netip.MustParseAddr("10.240.0.12"),
})
if err != nil {
	return err
}

if err := client.Start(ctx); err != nil {
	return err
}
defer client.Close()

conn, err := client.DialContext(ctx, "tcp", "db-1.lab.ivmesh.internal:5432")
```

Set `EngineConfig` to attach the live IVNP data plane, or leave it nil for standalone netstack mode.

## Repo layout

Everything stays in one Go module so protobuf schemas and crypto suites don't drift between binaries.

- `cmd/`: `ivmeshd`, `ivmesh`, `ivmesh-control`, `ivmesh-tray`
- `pkg/`: embedded userspace SDK (`pkg/ivmesh`) and Android/iOS tunnel controller (`pkg/mobile`)
- `api/ivmesh/v1alpha1/`: protobuf manifests, wire frames, and RPCs (protobuf `map` fields are disallowed so VSR snapshots stay byte-identical across replicas)
- `internal/crypto/`: Cat-5 KEM/signature suites, quorum certs, handshake, and data envelopes
- `internal/dataplane/`: L3 parsing, ACLs, TUN/netstack devices, and the batched packet engine
- `internal/control/`: embedded `supervsr` state machine and ConnectRPC server
- `internal/overlay/`: IPAM, MagicDNS, coexistence, pairing, and interop
- `tests/`: E2E, DPI, allocation, netns, and repo invariant tests

## Docs

- [Architecture](docs/architecture.md)
- [Control-plane state machine](docs/state-machine.md)

## License

MIT. See [LICENSE](LICENSE).
