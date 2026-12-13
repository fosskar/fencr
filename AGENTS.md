# fencr agent playbook

Sealed Firecracker microVM sandboxes for AI agents, declared through `nixosModules.fencr` (and `nixosModules.default`).

## rules

- all host configuration changes go through `nixos-rebuild`; the `fencr` CLI does not mutate host config
- fencr does not bundle an agent, clone repos, or mount host working trees (payloads come from `fencr.sandboxes.<name>.services`)
- use the Firecracker version in pinned nixpkgs; do not propose a custom build or upstream upgrade
- never put real secret values in the Nix store
- assertions and log prefixes use `fencr:`, never `fencr.sandboxes:`
- read `docs/decisions/` before changing any boundary (`hypervisor.md`, `checkpoints.md`)

## architecture

Source routing:

- options & host/guest composition: `modules/options.nix`, `modules/default.nix`, `modules/mcp-gateway.nix`
- pure builders fixed point (`core`): `modules/core/` (`instance.nix`, `hardening.nix`, `microvm.nix`, `firewall.nix`, `egress.nix`, `checkpoint.nix`, `host-units.nix`, `guest.nix`)
- CLI binary: `pkgs/cli/` (stdlib-only Go, `vendorHash = null`, generated `tables.go`)
- egress DNS/SNI/credential proxy: `pkgs/egress/` (stdlib-only Go, `vendorHash = null`)
- MCP gateway: `pkgs/mcp-gateway/` (Go + `modelcontextprotocol/go-sdk`, carries `vendorHash`)
- shared wildcard rule (`covers`): `pkgs/domain.go` (mirrored in `modules/core/instance.nix` for eval)
- subsystem docs: `docs/overview.md`, `docs/networking.md`, `docs/credentials.md`, `docs/mcp-gateway.md`, `docs/access.md`

Keep shared defaults in `core.defaults` and derived names in `modules/core/instance.nix` (`resolveInstance`, `guestOf`, `guestPortsOf`) instead of duplicating them in modules or the CLI.

## networking & egress

- `outbound` defaults to `[ "internet" ]`; setting it replaces the default (`[ ]` disables all egress including DNS)
- domain grants cannot combine with `"internet"`; `*.example.com` excludes `example.com`
- a deny entry uncovered by or equal to a grant is an eval error
- `dialPublic` refuses loopback, the sandbox subnet, `0.0.0.0/8`, and `hostOwns` unless `hostTls` grants `host:443`
- for `"internet"`, `dns.go` relays to `127.0.0.53`, refuses special-use and unread address records (`SVCB`, `HTTPS`, `APL`), and returns empty for `AAAA`/`SVCB`/`HTTPS`
- sandbox nftables filter chains run at `filter - 1`, before the host firewall
- check `systemd.network.enable` (not `networking.useNetworkd`) so scripted-networking/dhcpcd hosts still work

## credentials, secrets & mcp

- credentials declare `secretFile` or `secretCommand`, never both
- egress reads credentials from `$CREDENTIALS_DIRECTORY` at start and scrubs full headers and bare keys (`secretOf`) from response headers and bodies up to 1 MiB
- `core.providers` presets carry no `allow` rules and cannot share a `guestEnv`
- `opencode` is the OpenCode preset (`opencode-go`/`opencode-zen` without a provider throw); its `pathHeaders` send the bare key in `x-api-key` on `/messages`
- raw `secrets` relay over vsock port 5 uses `requisite` (not `requires`) on the microVM unit so a connection never starts a stopped sandbox
- `fencr.mcpGateway` retries failed tool listings once on a fresh session, never failed tool calls
- MCP backends set either `url` (host IPv4 loopback + `tokenFile`) or `command` (absolute path, no `tokenFile`)

## verification

```bash
nix fmt
nix build --no-link -L .#checks.x86_64-linux.{formatting,core,cli,egress,mcp-gateway,mcp-module,nixos-module}
nix build --no-link -L .#checks.x86_64-linux.{nixos-boot,nixos-scripted}
```

- skip `nix flake check` on `x86_64-linux` hosts with `aarch64-linux` `binfmt` enabled (multi-arch `checks` builds `aarch64-linux` under QEMU)
- extend `checks/core.nix` for builder, validation, and unit changes; `checks/cli.nix` tests parsers against `firewallOf` output
- `checks.egress` and `checks.mcp-gateway` run `go test` in `buildGoModule`'s check phase
- `checks/nixos-boot.nix` needs nested KVM (`-cpu host` on x86_64 for `KVM_CAP_XCRS`, `-cpu cortex-a72` on aarch64), btrfs for reflinks, and has a 1800s timeout
- manual fuzzing for `pkgs/egress`: `go test -run '^$' -fuzz '^FuzzQuery$' -fuzztime 2m` with `pkgs/domain.go` beside it; commit crashers under `testdata/fuzz/`

## sharp edges

- sandbox names are `[A-Za-z0-9_-]`, max 11 chars so `tap-<name>` fits `IFNAMSIZ`
- register any new derived unit or interface name in `nameClaims` (`modules/default.nix`) to prevent collisions
- `fencr status` reads `GET /` on the Firecracker API socket with a 2s timeout; `VMM:` state is independent of systemd state
- stopping a sandbox triggers the power button over vsock port 4, which reboots the guest because Firecracker exits on CPU reset
- `diskBandwidth` does not meter discards
- `effects.nix` runs scheduled `nixbot` flake-input updates
