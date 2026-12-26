# ivmesh

`ivmesh` is a mesh VPN written in Go on top of [IVNP](https://github.com/gosuda/IVNP).

It runs its own end-to-end cryptography over IVNP's VQUIC and VTLS transports using NIST Category 5 primitives, without any 256-bit curves in the mesh trust domain. The control plane embeds [supervsr](https://github.com/gfire-sigs/supervsr) so a cluster doesn't need an external database. It can run alongside Tailscale or NetBird on the same host, or bridge to them during a migration.

The repo contains four commands: `ivmeshd`, `ivmesh`, `ivmesh-control`, and `ivmesh-tray`, plus the Go packages under `pkg/ivmesh` and `pkg/mobile`. No tagged releases yet.

## Build and test

```sh
go vet ./...
go test ./...
go build ./cmd/...
```

See the [Makefile](Makefile) for the race, VSR simulation, and network verification targets.

## Docs

- [Architecture](docs/architecture.md)
- [Control-plane state machine](docs/state-machine.md)

## License

MIT. See [LICENSE](LICENSE).
