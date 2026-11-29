# instructions

## scope

fencr provides sealed sandboxes through `nixosModules.fencr` (also
`nixosModules.default`). A sandbox is a Firecracker microVM and the host units
that decide what it reaches: its egress proxy, its nftables tables, its
credentials and its certificate authority. The microVM is one part of it, not
the whole. Payloads are NixOS modules supplied through
`fencr.sandboxes.<name>.services`; fencr ships no agent, repository cloning, or host
working-tree mounts. Every host change goes through `nixos-rebuild`; the `fencr`
CLI does not mutate host configuration, but `fencr ssh` can run commands as guest root
and `fencr checkpoint`/`fencr restore` change a sandbox's disk state. Instance and
unit tables are compiled into its binary.

Design rationale lives in `docs/decisions/`. Consult the relevant record before
changing a boundary. `hypervisor.md` holds the qemu, crosvm and Firecracker
history and what each move cost, and what Firecracker's production host
guidance changed; `checkpoints.md` holds the copy model and why the sandbox is not
paused for one. `docs/quickstart.md` and `docs/access.md` describe
configuration, SSH access and the checkpoint commands.

## architecture

- `modules/options.nix` and `modules/mcp-gateway.nix` declare the options; `modules/default.nix`
  composes host networking, systemd units, users, and guest evaluations. Guests
  use the host's `pkgs`; payloads receive the resolved contract through
  `specialArgs.agentSandbox`.
- `modules/core/` holds the pure builders, one file per concern, joined by
  `default.nix` into one fixed point every part sees as `core`: `instance.nix`
  (`defaults`, derived names, `resolveInstance`, `hostErrors`),
  `hardening.nix` (unit hardening sets, `specialUseNetworks`), `microvm.nix`
  (`microvmService`, `watchUnits`), `firewall.nix` (the sandbox's nftables tables: `forwardRules`,
  `inputRules`, `outputRules`, `natRules`, `redirectRules`, `firewallOf`),
  `egress.nix` (the authority, `parseAllow`, and the sandbox's egress unit:
  `egressConfig`, `egressServiceConfig`, and the two bridge ports
  `egressDnsPort` and `egressTlsPort` that `redirectRules` reaches from the
  guest's 53 and 443),
  `checkpoint.nix` (`checkpointCommand`, `checkpointUnits`, `apiSocketOf`),
  `host-units.nix` (`hostUnits`: services, sockets, paths, timers) and `guest.nix`
  (`guestBase`, with the boot-time fetch in `guest-fetch.sh`, which the secrets
  and trust units share). `emptyRootOf`
  in `hardening.nix` is the microvm unit's and the checkpoint unit's sandbox,
  and the watch unit's with the run directory read-only and no state directory. `guestPortsOf` in `instance.nix` is
  the one list of guest ports the host may reach; the guest firewall and the
  output chain both take it. Keep shared defaults in `core.defaults` and
  derivation logic here rather than duplicating it in the module or CLI.
  `resolveInstance` sorts `outbound` entries by kind into `internet`,
  `domains`, `denied`, `hostPorts` and `destinations`, one flat record with
  `inbound` and the derived names; `guestOf` selects the `guestFields` the
  guest receives as `agentSandbox`. Builders read those fields.
- `pkgs/cli/cli.go` is the fencr command, one Go program with the standard
  library as its whole dependency tree, so `buildGoModule` takes
  `vendorHash = null`; `pkgs/cli/default.nix` composes its source at build
  from `cli.go`, a generated `tables.go` holding the instance tables and tool
  paths, and `pkgs/domain.go`. That last file is the one wildcard rule,
  `covers`, shared with the egress unit rather than written twice —
  `instance.nix` still carries it a third time for evaluation. `checks/cli.nix` feeds the command a ruleset
  rendered by `firewallOf` and canned journal lines, so its parsers run on the
  text the firewall writes. `fencr status` also reads `GET /` from each sandbox's
  Firecracker API socket with a two-second timeout. `VMM:` is separate from
  systemd state; an unavailable API does not mean the sandbox is stopped.
- `pkgs/egress/` is the sandbox's road out, one Go program, standard library only,
  so `buildGoModule` takes `vendorHash = null`: `dns.go` answers A queries
  with the bridge address for domain grants and relays queries to the host
  stub for `"internet"`; `sni.go` reads the server name from the client
  hello, `main.go` splices an allowed name onward or terminates TLS for a
  credential's domain using the authority and handler in `credentials.go`
  to inject the header. `nix build .#egress` builds it on its own and runs its tests.
- `modules/mcp-gateway.nix` wires the optional host gateway in
  `pkgs/mcp-gateway/`, one Go program on the official MCP SDK
  (`github.com/modelcontextprotocol/go-sdk`), fencr's one third-party Go
  module, so its `buildGoModule` carries a `vendorHash`. Enabled sandboxes call
  `http://127.0.0.1:<fencr.mcpGateway.port>/mcp/` (`agentSandbox.mcp.url`);
  the guest's `fencr-mcp.socket` hands each connection to `fencr-mcp@.service`,
  which forwards it to vsock port 7 (`mcpPort`), and Firecracker delivers it to
  `/run/fencr-<name>/vsock_7`. `fencr-mcp-gateway.socket` holds one such socket
  per sandbox, and the gateway names the principal by the socket path a
  connection arrived on (`http.LocalAddrContextKey`); `run` refuses to start
  unless systemd passed exactly the principals' sockets. No egress unit,
  credential or token is involved. `main.go` keeps a separate
  `StreamableHTTPHandler`, and so a separate session registry, per principal
  and forwards to explicit backends: `url` ones on
  host loopback with host-held tokens, `command` ones over the stdio
  transport, an `IOTransport` on the unix socket. A stdio backend is not a child of
  the gateway: `fencr-mcp-backend-<server>.socket` holds
  `/run/fencr-mcp/<server>.sock` with `Accept=yes`, group `fencr-mcp` (the
  gateway's supplementary group, nothing else's), and starts
  `fencr-mcp-backend-<server>@.service` per connection under its own
  dynamic user, so the backend cannot read the gateway's backend tokens.
  A server some sandbox names in `mcp.credentials` has no shared socket:
  each sandbox gets `/run/fencr-mcp/<server>/<sandbox>.sock` and
  `fencr-mcp-backend-<server>-<sandbox>@.service`, a copy of the shared
  template's `environment`, `path` and `serviceConfig` plus its own
  `LoadCredential`, and the gateway picks it by principal (`backend_sockets`). Its `Sessions` keeps a backend session open for a
  30-second idle window, keyed by principal and backend, never by backend
  alone: a sandbox reuses only what it opened itself. A backend no `allow`
  pattern of a principal can reach is never opened for it (`reachable`).
  Sessions open on first use,
  not at startup, so a backend that is down cannot keep the gateway from
  starting and every mcp-enabled sandbox from its other backends.
  `mcp.allow` matches `<server>.<tool>` with `path.Match`; clients see
  `<server>__<tool>`. Payloads configure their own MCP clients.
- The bridge is the road between host and guest: the guest's sshd listens on
  `fencr.sandboxes.<name>.ip`; payloads provide listeners for `inbound` ports on
  that address. The firewall's output chain lets the host reach those ports and
  nothing else. vsock
  carries only the boot-time fetches, the power button and the MCP gateway: Firecracker's
  unix socket `/run/fencr-<name>/vsock`, in a directory only the sandbox's user
  enters, with guest-to-host port N arriving on `vsock_N` beside it and
  Firecracker's API socket at `api.sock`. Both Firecracker and this socket
  live on the host. The run directory is mode 0700: host root and that sandbox's
  host user can access the API, ordinary host users and guest root cannot.
- Guest journald stays inside the sandbox for agents to inspect. The host microvm unit
  discards serial stdout with `StandardOutput=null`; Firecracker diagnostics
  use `--log-path /proc/self/fd/2` through a pipe into the host journal. The
  pipe is required because Firecracker reopens its log path and cannot reopen
  journald's socket as a file. Early serial-only boot diagnostics are lost.
- Each sandbox runs as `fencr-<name>` with persistent state at
  `/var/lib/fencr-sandboxes/<name>/state.img`, mounted as the guest's root
  filesystem: the root disk persists across reboots and rebuilds; volatile
  mounts such as `/run` do not. The guest closure is replaced on rebuild
  as a read-only store image at `/nix/store`, not
  a host store share. The state drive uses Firecracker's `Writeback` cache, so
  guest flushes reach the host disk; the runner's default would lose them.
  With `discard`, the default, the state drive runs on Firecracker's `Sync`
  engine with `discard = true`, so the guest's `fstrim.timer` (nixpkgs'
  default) punches holes in the image; `discard = false` keeps the
  runner's `Async`. The read-only store drive never takes discard.
  Copies of the image live in `checkpoints/` beside it, taken after a
  clean stop when `checkpoints.onStop` is enabled (the default), by
  `fencr checkpoint` and by an optional timer, always with
  `cp --reflink=always` except on the stop path. Writers take turns on a
  `flock` of `checkpoints/`, and the one holding it removes any `*.img.tmp`, a
  copy killed before its rename. Never mount a state image or
  a checkpoint on the host: `debugfs` reads them without the host kernel.

## boundaries

- `outbound` defaults to `[ "internet" ]`; setting it replaces that rather
  than adding to it, and `[ ]` means no egress at all, including no DNS
  grant. Explicit IPv4/CIDR
  and port entries grant TCP access; `"internet"` grants public IPv4 and DNS
  but still blocks other special-use ranges. DNS means the sandbox's own egress
  unit: once that unit answers, port 53 to anywhere else is dropped as
  `dns-blocked`, unless an explicit destination grant names that resolver.
  IPv6 is dropped on the bridge. An allowed domain is dialled by resolved
  address, never on loopback and never on the sandbox's own subnet: the egress
  unit's `IPAddressAllow` must carry both — loopback for a credential's
  upstream, the subnet so the guest can reach the unit at all — and
  `IPAddressDeny` cannot outrank them, so `dialPublic` refuses them itself
  from the `blocked` list `egressConfig` renders. It also refuses
  `0.0.0.0/8`, whose connect lands on host loopback, and any address the host
  holds (`hostOwns`), unless `hostTls` says the sandbox has `host:443`. The sandbox's nftables filter chains run at `filter - 1`, before
  the host firewall; preserve both the sandbox's tables and the host firewall integration.
- Domain grants in `outbound` cannot accompany `"internet"`. Either way the
  sandbox's egress unit is the guest's resolver: for domain grants it answers
  A queries with the bridge address and authorizes TLS by SNI without
  decrypting it or using proxy environment variables; for `"internet"` it
  relays to the host stub, with a `maxQueries` cap on UDP queries waiting, a `queryRate` and
  `queryBurst` shared by UDP and TCP, and a smaller
  `maxStreams` cap for TCP connections, dialled only once a query arrives, and judges no name, but answers REFUSED where the
  stub's answer holds a special-use address or a query is a reverse lookup
  of one, and answers AAAA queries empty, since the bridge drops IPv6, so the
  guest does not see the host's private naming. `*.example.com` does not include `example.com`, and
  `"!name"` refuses a name a wildcard grant would otherwise admit; a deny no
  grant covers, or one equal to a grant, is an evaluation error.
- `credentials` intercepts TLS for the credential's domain only: the guest's
  `/etc/hosts` points the domain at the bridge, and the same unit that judges
  every other name ends this one itself, by SNI. It holds a certificate per
  granted domain from the sandbox's own authority, which `fencr-<name>-ca.service`
  keeps in `/var/lib/fencr/ca/<name>`, so a certificate minted for one sandbox is
  worthless against another. It injects that
  credential's header, read from `$CREDENTIALS_DIRECTORY` per request rather
  than from its environment, and scrubs the value back to the placeholder in
  the response, in headers and in bodies up to 1 MiB, so an upstream that
  echoes a request cannot hand the guest the real key. For a stored
  `Bearer <key>` it then scrubs the key alone too (`secretOf`).
  `LoadCredential` copies the source at startup;
  `reloadUnits` watches `secretFile` sources and restarts running credential
  egress units through `fencr-credentials-reload.service` on changes; a
  changed `secretCommand` restarts them at switch through the egress unit's
  `restartTriggers`, since its resolver socket's path stays the same. A
  credential declares `secretFile` or `secretCommand`, never both;
  `secretCommand` is served by `fencr-secret-<name>.socket`, a
  socket-activated resolver `LoadCredential` reads instead of a file, which
  the sandbox's egress unit requires before it starts; `secretSourceOf` picks
  file or socket. `allow` entries scope a
  credential to methods and paths, and the host answers 403 itself for the
  rest. Credentials sharing a domain need non-empty `allow` entries;
  exactly one credential must match a request, otherwise the host returns
  403\. Every preset in `core.providers` names the `guestEnv` its provider's
  own tools read, and two granted credentials may not share a `guestEnv`. A
  preset never restricts its api and carries no `allow`; which endpoints a
  sandbox may call is the user's `allow`, not fencr's. One OpenCode key
  reaches Zen and Go, so `opencode` is the one OpenCode preset; a credential
  named `opencode-go` or `opencode-zen` without a provider throws, naming it.
  Its `pathHeaders` send the bare key in `x-api-key` on the `/messages`
  paths, which ignore `Authorization`; the egress unit drops the header it
  did not inject, so the guest's placeholder never reaches upstream. Provider presets using `Authorization`
  accept bare API keys and existing `Bearer ` values. Every request is
  logged without its headers, which `fencr status` lists. The guest fetches the authority
  beside its secrets and rebuilds the system trust store at boot in
  `/run/fencr`. Raw `secrets` instead enter guest `/run/agent-secrets`, fetched
  at boot over vsock port 5 from a socket-activated relay service that serves its
  own systemd credentials once per start of the guest, then stops its socket,
  since vsock carries no guest uid; they are readable by guest root. With
  `secretsRestartOnChange`, `fencr-<name>-secrets-reload.path` restarts a running
  sandbox when a source is written. Never put real secret
  values in the Nix store.
- `fencr.mcpGateway` is disabled by default; enabled sandboxes need explicit
  `mcp.allow` grants. The gateway does not ask for approval; `mcp.allow`
  and `hiddenTools` alone decide what a sandbox may list and call. A failed
  tool listing is retried once on a fresh session, a failed tool call is
  not: the backend may have acted. The gateway logs every call and refusal,
  since `fencr status` sees no MCP request. A backend sets exactly one of `url`
  (host IPv4 loopback, with `tokenFile`) and `command` (absolute executable,
  no `tokenFile`); guests cannot reach the gateway or backends directly by
  default. A `command` backend reaches only its `outbound` addresses, plus
  resolved's stub at `127.0.0.53` when that list is not empty; `[ ]` means
  no network.
- A sandbox name is letters, digits, `_` and `-`, at most 11 characters, checked
  once in `instance.nix`: every derived name is this one with a prefix, and
  `tap-<name>` must fit `IFNAMSIZ`. Since a name may hold `-`, one sandbox's
  name can equal another's with a suffix; `namesOf` lists what a sandbox
  derives, and `nameErrors` refuses any name two parts of fencr derive —
  sandboxes, `secretCommand` resolvers, the MCP gateway and its stdio
  backends. A new derived name belongs in one of those lists (`nameClaims`
  in `default.nix`). Assertions and log prefixes say `fencr:`,
  never `fencr.sandboxes:` — this is fencr, not fencr sandboxes.
- SSH combines `fencr.adminKeys` and per-sandbox `authorizedKeys`; no keys means no
  SSH listener and no output-chain pinhole for it. Guest root is the intended
  privilege level. `inbound` opens a guest port to every host process; it does
  not authenticate.
- The secrets relay uses `requisite`, not `requires`, for the microvm unit: a
  connection must not start a stopped sandbox. Keep relay identities separate from
  sandbox users.
- Hosts need KVM, systemd-networkd and systemd-resolved, whose stub at
  `127.0.0.53` the egress units resolve through. The module checks
  `systemd.network.enable`, not `useNetworkd`; a host keeping its own
  networking gets fencr's `br-*`/`tap-*` in `networking.dhcpcd.denyInterfaces`
  and `networking.networkmanager.unmanaged`, and both links carry
  `RequiredForOnline = no`. networkd turns resolved on, and dhcpcd cannot hand
  it the servers it learns ("Failed to set DNS configuration: Access
  denied"), so the module warns on dhcpcd without `networking.nameservers`. No guest reaches it:
  with domain grants or `"internet"`, guest queries to the bridge's port 53
  are redirected to the sandbox's own egress unit. It answers A queries with the
  bridge address for domain grants and relays queries for `"internet"`. KSM is disabled. The microvm unit runs as
  the sandbox's user with `/dev/kvm` and `/dev/net/tun` as its explicit `DeviceAllow` entries; group
  `kvm` is for those two. Its `ExecStartPre` waits up to 30 seconds for a
  writable `/dev/kvm`, since udev sets the group after the module loads. The unit's root is an empty read-only tmpfs with the store, the
  run directory and the state directory bound in, which is what Firecracker's
  jailer builds with its chroot. On x86_64, a CPU template hides vmx and svm from the guest. Stopping presses the guest's vsock power
  button (port 4), which reboots, because Firecracker exits on CPU reset.
- Firecracker's signal handlers can deadlock it and it sends no `sd_notify`,
  so `fencr-<name>-watch.timer` starts a oneshot every minute that runs
  `GET /` on `api.sock` as the sandbox's user. Ten 5-second timeouts in a
  row, 25 seconds apart, 275 seconds in all, make it exit 28; the window
  is long because `GET /` waits for the VMM thread, which the Sync engine
  blocks on disk IO. The timer counts from the probe's end, so probes
  never overlap, and `TimeoutStartSec = 6min` fails a longer one without a
  kill. Its `OnFailure=` starts
  `fencr-<name>-watch-kill.service`, root without capabilities, which runs
  `systemctl kill --signal=KILL` on the microvm unit only if the probe's
  `ExecMainStatus` is 28 and that unit is active; `Restart=on-failure`
  brings the sandbox back. A `+` command cannot do the kill: it keeps the
  empty root, without `/sys` or systemd's socket. No listener is not a hang:
  curl's exit 7 ends the probe. The watcher never starts a sandbox.
- Beyond `cpuQuota` and `memoryMax`: `diskBandwidth` and `networkBandwidth`
  are Firecracker's token buckets on the state drive and the tap, unset by
  default; discards are not metered by `diskBandwidth`, which sets only a
  byte bucket; `maxConnections` is a `ct count` rule in the sandbox's forward and input
  chains, 2048 by default, counted per chain. A host with a swap partition and
  no `randomEncryption` draws a warning: guest memory is the hypervisor's
  memory.

## development and verification

Use the Firecracker version in the pinned nixpkgs, currently 1.18.0. An
upstream release does not make a version available in nixpkgs. Do not propose a
custom build or upgrade as the solution to issues waiting on nixpkgs support.

Flake outputs cover `x86_64-linux` and `aarch64-linux`. Commands below use
`x86_64-linux`; substitute the builder's system when needed.

```bash
nix develop
nix fmt
nix build .#checks.x86_64-linux.formatting --no-link
nix build .#checks.x86_64-linux.core --no-link
nix build .#checks.x86_64-linux.cli --no-link
nix build .#checks.x86_64-linux.egress --no-link
nix build .#checks.x86_64-linux.mcp-gateway --no-link
nix build .#checks.x86_64-linux.mcp-module --no-link
nix build .#checks.x86_64-linux.nixos-module --no-link
nix build .#checks.x86_64-linux.nixos-boot --no-link -L
nix build .#checks.x86_64-linux.nixos-scripted --no-link -L
nix flake check
```

- `treefmt.nix` enables nixfmt, deadnix, statix, mdformat and gofmt. The dev
  shell provides the treefmt wrapper. There is no default package to build;
  the CLI is installed by the NixOS module when sandboxes are declared.
- `checks/core.nix` probes pure builders and generated configuration through
  evaluation assertions. Extend it for derivation, validation, and unit changes.
- `checks/cli.nix` exercises the compiled CLI with mocked system commands.
- `checks.egress` is the package itself: `buildGoModule` runs `pkgs/egress`'s
  own `go test` cases in its check phase.
- `checks.mcp-gateway` is the package itself: `buildGoModule` runs
  `pkgs/mcp-gateway/gateway_test.go`, which starts the gateway as its own
  process on sockets passed as systemd passes them, against a fake `url` and
  stdio backend, covering authorization, session isolation, backend session
  reuse and its per-principal keying, retries and both backend transports.
  `FENCR_MCP_GATEWAY` runs the same cases against another executable. `checks/mcp-module.nix` verifies gateway
  options, credentials, unit wiring and validation.
- `checks/nixos-module.nix` asserts host/guest module wiring; its flake check
  builds the resulting NixOS toplevel, not just evaluation.
- `checks/nixos-boot.nix` runs a Firecracker guest inside a NixOS test sandbox,
  requiring nested KVM; on x86_64 the test sandbox uses `-cpu host` because Firecracker
  needs `KVM_CAP_XCRS`; on aarch64 it uses `-cpu cortex-a72`. The state
  images sit on a btrfs disk so reflinks exist. It checks SSH, raw secrets,
  persistent state, the hypervisor's empty root, ingress, denied traffic,
  domain egress with a deny entry, credential injection with `allow`
  entries and the access log, the guest seeing the placeholder rather than the
  value in an echoed response, checkpoints and restore, a trim that
  shrinks the image but not a checkpoint, and a clean stop.
  It also checks MCP tool filtering, session isolation, a stdio backend's
  process per sandbox and its lack of access to the gateway's credentials,
  the per-sandbox vsock sockets, the gateway's call log, a gateway restart,
  and blocked direct gateway/backend access.
  It checks guest-local logs, serial suppression, Firecracker diagnostics,
  API permissions, a start that waits for `/dev/kvm`, and bounded `fencr status` behavior with a stopped VMM
  process (`SIGSTOP`, then `SIGCONT`), without changing systemd's active state.
  A VMM left stopped is killed by the watcher, the sandbox comes back and
  answers SSH, and the other sandbox's watcher has killed nothing.
  Its timeout is 1800 seconds; `nix flake check` includes this integration
  test.
- `checks/nixos-scripted.nix` boots a host that keeps scripted networking
  with dhcpcd and sets only `systemd.network.enable`, beside a dnsmasq node:
  the uplink stays dhcpcd's, dhcpcd leaves `br-*` alone, `wait-online`
  succeeds and the sandbox answers SSH. It also evaluates the resolved
  warning with and without `networking.nameservers`.
- `effects.nix` defines nixbot's scheduled flake-input updates.
