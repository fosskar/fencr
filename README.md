# fencr

<div align="center">

*Sealed Firecracker microVM sandboxes for AI agents on NixOS*

[![nixbot](https://nixbot.fosskar.eu/badge/460332d5-0e2a-4b0f-abd5-94932856c103.svg)](https://nixbot.fosskar.eu/repos/github/fosskar/fencr)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat)](LICENSE)
[![NixOS flake](https://img.shields.io/badge/NixOS-flake-5277C3?style=flat&logo=nixos&logoColor=white)](flake.nix)
[![microVM: Firecracker](https://img.shields.io/badge/microVM-Firecracker-FF9900?style=flat)](https://firecracker-microvm.github.io/)

[Example](#example) • [How it compares](#how-it-compares) • [Security](#security) • [Documentation](#documentation)

</div>

______________________________________________________________________

fencr bundles the established security practices for running autonomous AI
agents — [Firecracker](https://firecracker-microvm.github.io/) microVMs,
default-closed LAN/host networking, transparent domain allowlists, host-held
API credentials, disk checkpoints and optional MCP tool gating — into one
declarative NixOS module (`nixosModules.fencr`).

fencr ships no agent, clones no repositories and mounts no host working tree.
You pass your workload as ordinary NixOS modules in `services`; fencr owns the
sandbox and the boundary around it. *Pronounced **fencer** /ˈfɛnsər/.*

## Example

Add `inputs.fencr.url = "github:fosskar/fencr";` on a NixOS host with KVM and
`networking.useNetworkd = true` (or `systemd.network.enable = true`):

```nix
{ fencr, pkgs, ... }:
{
  imports = [ fencr.nixosModules.fencr ];
  networking.useNetworkd = true;

  fencr.credentials.anthropic = {
    secretFile = "/run/secrets/anthropic";
    allow = [ "POST /v1/messages" ];
  };

  fencr.sandboxes.myagent = {
    authorizedKeys = [ "ssh-ed25519 AAAA... you" ];
    inbound = [ 9119 ];
    outbound = [ "github.com" "*.github.com" "!gist.github.com" ];
    credentials = [ "anthropic" ];
    services = [
      { environment.systemPackages = [ pkgs.ripgrep ]; }
      ./my-agent.nix
    ];
  };
}
```

Deploy with `nixos-rebuild`, connect with `ssh myagent`, and inspect what the
sandbox reached or tried to reach:

```console
$ sudo fencr status myagent
myagent  RUNNING  10.11.0.2  memory 412M
VMM: Running
Inbound (from host):
  ✓ TCP 22, 9119 (22: ssh)                    3 packets
Outbound (otherwise denied):
  ✓ github.com TLS 443                        4 connections
  · *.github.com TLS 443                      unused
  ✓ !gist.github.com TLS 443 (denied)         1 connection
  ✓ api.anthropic.com TLS 443 (credential anthropic)  6 connections

Blocked (journal, rate-limited sample):
  ✗ guest → gist.github.com:443/tls   x1     denied by outbound "!gist.github.com"
  ✗ guest → pypi.org:443/tls          x3     outbound "pypi.org"

Credential requests (journal):
  POST api.anthropic.com/v1/messages → 200  x6
  POST api.anthropic.com/v1/complete → 403  x1

Services: egress RUNNING
```

See the [quickstart](docs/quickstart.md) for SSH from another machine, resource
limits, checkpoints and host prerequisites.

## How it compares

fencr does not try to reinvent sandboxing — it packages the host glue
(nftables, DNS screening, per-sandbox CAs, egress proxies, jump SSH and systemd
hardening) so you do not have to hand-roll and maintain it yourself.

| Boundary | Containers / `bwrap` (`jail.nix`, Docker) | Plain `microvm.nix` | Cloud / daemon sandboxes (E2B, Fly Sprites, Docker Sandboxes) | **fencr** |
| --- | --- | --- | --- | --- |
| **Isolation** | Shared kernel | Firecracker / KVM | Firecracker / container | Firecracker (musl seccomp, empty tmpfs root, unprivileged user & TAP) |
| **Model** | Local CLI / daemon | Declarative NixOS | Imperative daemon / SaaS | Declarative NixOS (`nixos-rebuild`), system-scoped |
| **LAN & host blocking** | Manual / opt-in | DIY nftables | Yes | Built-in per-sandbox nftables (`filter - 1`) |
| **Domain allowlists** | Proxy env vars | DIY | Usually `HTTPS_PROXY` | Transparent SNI on 443 (no proxy vars to bypass) |
| **DNS on local networks** | Host or public DNS | DIY | Usually public DNS | Relays host stub (works behind Unbound / forced LAN DNS) while refusing private/split-DNS answers |
| **API credentials** | Usually in guest env | DIY | Per-sandbox CA proxy | Per-sandbox CA, method/path `allow` rules, streaming response scrubbing |
| **MCP tool permissions** | Separate proxy | DIY | Separate gateway + tokens | Optional built-in gateway over per-sandbox vsock sockets (no tokens, works with `outbound = [ ]`) |
| **Checkpoints** | External | DIY | Disk / memory snapshots | Reflink disk checkpoints on stop, timer or demand |

For fast, disposable local sandboxes that mount a laptop working tree,
`jail.nix`, `bwrap` or Docker Sandboxes are lighter and built for that
workflow. fencr is built for persistent, declarative sandboxes on a NixOS host.

## Security

The host is the trust root: fencr defends the host and your credentials against
the guest, in that order. Firecracker runs as the static musl build (so its
seccomp allowlist is active) under an unprivileged per-sandbox user in an empty
read-only root with only `/dev/kvm` and `/dev/net/tun`.

SSH grants guest root (intended) and requires an authorized key; `inbound`
ports are open to all host processes without authentication; and credential
`allow` rules scope methods and paths, not what a permitted API call can do.
fencr is early — options may still change.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Quickstart](docs/quickstart.md) | Host requirements, first sandbox, SSH jump, limits and checkpoints |
| [How fencr works](docs/overview.md) | Units, firewall tables, egress flow and verification checks |
| [Network access](docs/networking.md) | Inbound ports, outbound grants and DNS screening |
| [Credentials and secrets](docs/credentials.md) | Provider presets, `allow` rules, `secretCommand` and raw secrets |
| [MCP gateway](docs/mcp-gateway.md) | Tool permissions, HTTP and stdio backends |
| [Access and operation](docs/access.md) | SSH, `fencr status`, checkpoints, restore and `debugfs` |

Design rationale lives in [docs/decisions/](docs/decisions/). For development,
run `nix develop`, `nix fmt`, and `nix flake check` (covers `x86_64-linux` and
`aarch64-linux`, including nested-KVM boot tests).
