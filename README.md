# fencr

<div align="center">

*Sealed Firecracker microVM sandboxes for AI agents on NixOS*

[![nixbot](https://nixbot.fosskar.eu/badge/460332d5-0e2a-4b0f-abd5-94932856c103.svg)](https://nixbot.fosskar.eu/repos/github/fosskar/fencr)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat)](LICENSE)
[![NixOS flake](https://img.shields.io/badge/NixOS-flake-5277C3?style=flat&logo=nixos&logoColor=white)](flake.nix)
[![microVM: Firecracker](https://img.shields.io/badge/microVM-Firecracker-FF9900?style=flat)](https://firecracker-microvm.github.io/)

[Overview](#overview) • [Features](#features) • [Getting started](#getting-started) • [How it works](#how-it-works) • [Security](#security) • [How it compares](#how-it-compares) • [Development](#development) • [Documentation](#documentation)

</div>

______________________________________________________________________

## Overview

fencr is a NixOS module that builds
[Firecracker](https://firecracker-microvm.github.io/)
[microVM](https://github.com/microvm-nix/microvm.nix) sandboxes and keeps
control of what each one can reach outside itself.

A sandbox is a microVM together with the host units that decide what it may
do: its own egress proxy, its own nftables tables, its credentials and its own
certificate authority. The microVM is the part your agent runs in — a full
NixOS guest with its own kernel, its own disk and an unprivileged host user,
nothing from the host mounted into it. What runs there is yours to declare;
fencr never supplies it.

A useful sandbox still needs network access and API credentials. Keeping those
inside it would put them within reach of whatever runs there, so fencr keeps
them on the host:

- **Outbound traffic goes only where you grant it.** By default that is the
  public internet, with the LAN and other special-use ranges closed; narrow it
  to named domains or addresses, or to nothing. The host's firewall and egress
  unit enforce it, and the guest can configure neither.
- **API keys stay on the host.** The guest holds a placeholder; the host puts
  the real key into the requests you permitted, and only those.
- **MCP tool calls go through a gateway** that lets each sandbox call only the
  tools you granted it.

> [!NOTE]
> fencr ships no agent, clones no repositories and mounts no working tree. You
> supply the agent as a NixOS module; fencr supplies the sandbox and the
> boundary around it.

*Pronounced **fencer** /ˈfɛnsər/ — "fence" + "er".*

## Features

- **[Credentials the guest never holds](docs/credentials.md).** The host injects the real key into
  requests whose method and path you allowed, answers the rest with 403, and
  replaces the key with the placeholder on the way back. Presets for Anthropic,
  OpenAI, OpenRouter, OpenCode, Gemini and GitHub; secret files, Clan vars and host
  commands as sources.
- **[MCP tool permissions](docs/mcp-gateway.md).** Put existing MCP servers, HTTP or stdio, behind one gateway that
  grants tools per sandbox — allow calendar lookups, not creating events.
  Backend tokens stay on the host.
- **[Outbound access you grant by name](docs/networking.md#outbound-grants).** Sandboxes get public IPv4 and DNS by
  default, with the LAN and other special-use ranges closed. Narrow that to
  named domains, IP/port pairs or host ports, or to nothing at all.
- **[Inbound only from the host](docs/networking.md#inbound-ports).** Guest ports you list are reachable from host
  processes. Nothing is published to the LAN.
- **[Persistent state and checkpoints](docs/access.md#checkpoints).** The guest's disk survives reboots and
  rebuilds. Copies are taken on clean stops, on a schedule or on demand, and
  `fencr restore` puts one back.
- **[Per-sandbox limits](docs/quickstart.md#workload-and-resource-limits).** CPU, memory, disk size, disk and network bandwidth,
  and concurrent connections.
- **[Visibility from one command](docs/access.md).** `fencr status` reports which grants were
  used, what was blocked and why, and every API request the host proxied.

## Getting started

> [!TIP]
> The [quickstart](docs/quickstart.md) walks through these steps with every
> option explained, including SSH from another machine.

### Requirements

- A NixOS host with KVM, on `x86_64-linux` or `aarch64-linux`
- networkd, best through `networking.useNetworkd = true`, or
  `systemd.network.enable = true` on a host that keeps its own networking. The
  bridge and tap are networkd units; fencr checks for networkd rather than
  switching your host's networking underneath you
- systemd-resolved, which networkd turns on by default: each sandbox's egress
  unit resolves granted names, and relays `"internet"` DNS, through its stub

### Add the flake

```nix
inputs.fencr.url = "github:fosskar/fencr";
```

### Declare a sandbox

```nix
{ fencr, pkgs, ... }:
{
  imports = [ fencr.nixosModules.fencr ];
  networking.useNetworkd = true;

  fencr.sandboxes.myagent = {
    authorizedKeys = [ "ssh-ed25519 AAAA... you" ];
    outbound = [ "github.com" ];
    services = [
      { environment.systemPackages = [ pkgs.ripgrep ]; }
      ./my-agent.nix
    ];
  };
}
```

`services` is the sandbox's own NixOS configuration: inline options, module
files or modules from other flakes, anything NixOS accepts. Replace the key and
deploy with `nixos-rebuild`.

### Use it

```console
ssh myagent
fencr status myagent
```

Your agent's module reads its own contract — address, inbound ports,
credential domains and placeholders — from `specialArgs.agentSandbox`, so it
needs no fencr-specific configuration of its own.

> [!TIP]
> [Access and operation](docs/access.md) covers SSH from another machine,
> `fencr status`, checkpoints and restore.

## How it works

> [!TIP]
> [How fencr works](docs/overview.md) goes through every unit, table and
> refusal in detail.

The sandbox above reaches `github.com` and nothing else. Give it an inbound
port, two more grants and an API credential:

```nix
fencr.credentials.anthropic = {
  secretFile = "/run/secrets/anthropic";
  allow = [ "POST /v1/messages" ];
};

fencr.sandboxes.myagent = {
  # ...as declared above
  inbound = [ 9119 ];
  outbound = [ "github.com" "*.github.com" "!gist.github.com" ];
  credentials = [ "anthropic" ];
};
```

`nixos-rebuild` turns that into a microVM, a bridge, a set of nftables tables
and one host process that is the sandbox's only road out. From inside the
guest:

1. Every DNS query goes to that process. A name you granted answers with the
   host's bridge address; nothing leaves the machine.
1. The connection is matched by the TLS server name and, if a grant covers it,
   passed onward without being opened.
1. A credential's domain is the exception. The host answers the TLS itself,
   checks the method and path against `allow`, adds the real key and forwards
   the request upstream.
1. Anything else is dropped, counted and logged.

Afterwards, `fencr status` shows what the sandbox actually did:

```console
$ fencr status myagent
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

The agent asked for `pypi.org` three times and never got there; the hint is the
grant that would let it. It also called `/v1/complete`, which `allow` does not
cover, so the host answered 403 without the key ever leaving.

## Security

The host is the trust root. fencr defends the host and your credentials
against the guest, in that order.

A guest that escapes its virtual machine lands in the Firecracker process,
so that process is confined too. It runs as the sandbox's unprivileged host
user in an empty read-only root, with `/dev/kvm` and `/dev/net/tun` as its
only devices, behind Firecracker's own seccomp filter. Firecracker ships that
filter for musl targets only and gives a glibc build an empty one
([`docs/seccomp.md`](https://github.com/firecracker-microvm/firecracker/blob/main/docs/seccomp.md)),
so fencr runs the static musl build.

> [!IMPORTANT]
> Host root is trusted: it controls the hypervisor, the state images and the
> units. That is not SSH access: `fencr ssh` as host root still needs a key
> from `fencr.adminKeys` or `authorizedKeys`, through a forwarded agent or
> from a machine holding one via `fencr-jump-<name>` (see
> [access](docs/access.md)). SSH into a sandbox grants
> guest root — that is the intended privilege level, not a weakness. `inbound`
> ports are open to every host process and do not authenticate; the guest
> service must do that itself.

> [!WARNING]
> Keeping a key on the host does not limit what the allowed API can do with it.
> `allow` narrows a credential to methods and paths, but any request that
> matches is made with the real key. If the upstream echoes a request back, the
> host replaces the key with the placeholder in response headers, trailers and
> streamed response bodies.

fencr is early. The interfaces here work and are covered by the checks in
`checks/`, up to a guest booting under nested KVM, but options may still
change.

## How it compares

fencr does not try to invent a new isolation model. The industry playbook for
running autonomous AI agents has converged on the same pieces: a Firecracker
microVM, blocked LAN/host egress, domain allowlists, host-held API keys behind
a per-sandbox CA, disk checkpoints and tool-level MCP gating. On NixOS, putting
all of those together cleanly — nftables, DNS screening, TLS interception,
systemd hardening and jump SSH — usually means hand-rolling and maintaining
your own glue. fencr bundles that baseline into one declarative module.

| Boundary | Containers / `bwrap` (`jail.nix`, Docker) | Plain `microvm.nix` (DIY) | Cloud / daemon sandboxes (E2B, Fly Sprites, Docker Sandboxes) | **fencr** |
| --- | --- | --- | --- | --- |
| **Isolation** | Shared host kernel | Firecracker / KVM | Firecracker / container | Firecracker (musl seccomp, empty tmpfs root, unprivileged user & TAP) |
| **Deployment model** | Local CLI / daemon | Declarative NixOS | Imperative daemon / SaaS | Declarative NixOS (`nixos-rebuild`), system-scoped |
| **LAN & host blocking** | Manual / opt-in | DIY nftables | Yes | Built-in per-sandbox nftables (`filter - 1`) |
| **Domain allowlists** | Proxy env vars (if any) | DIY | Usually `HTTPS_PROXY` | Transparent SNI on 443 — no proxy env vars to ignore |
| **DNS behind local resolvers** | Host / public resolver | DIY | Usually public DNS | Relays host stub (works behind Unbound / forced LAN DNS) while refusing private/split-DNS answers |
| **Host-held API keys** | Usually env vars inside | DIY | Growing standard (per-sandbox CA) | Per-sandbox CA, method/path `allow` rules, streaming response scrubbing |
| **MCP tool permissions** | Separate proxy | DIY | Separate gateway + tokens | Optional built-in gateway identified by vsock socket (no tokens, works with `outbound = [ ]`) |
| **Checkpoints / undo** | External | DIY | Snapshots (disk / memory) | Reflink disk checkpoints on stop, timer or demand |

Where fencr deliberately goes past a minimal sandbox:

- **No proxy cooperation required.** Domain grants work transparently at the
  TLS handshake, so binaries that ignore `HTTPS_PROXY` still obey the
  allowlist.
- **Works on real self-hosted networks.** If your LAN forces a local resolver
  such as Unbound and blocks outbound port 53, `"internet"` mode still resolves
  through the host's stub while screening private answers, reverse lookups and
  address-carrying records (`SVCB`/`HTTPS`/etc.) so your LAN naming stays hidden.
- **Defense in depth around credentials and MCP.** Every sandbox gets its own
  CA, method/path `allow` scoping, streaming response scrubbing, and (for MCP)
  unforgeable per-sandbox vsock sockets with isolated dynamic-user stdio
  backends.

Where another tool is a better fit: if you want fast, disposable local sandboxes
that mount your laptop's working tree for interactive coding sessions,
`jail.nix`, `bwrap` or Docker Sandboxes are lighter and built for that workflow.
fencr is built for persistent, declarative sandboxes on a NixOS host.

## Development

```bash
nix develop        # shell with the formatter and the tooling
nix fmt            # nixfmt, deadnix, statix, mdformat, gofmt
nix flake check    # every check below, including the booting guest
```

Each check also builds on its own, as
`nix build .#checks.x86_64-linux.<name> --no-link`:

| Check | What it covers |
| --- | --- |
| `formatting` | treefmt across Nix, Markdown and Go |
| `core` | the pure builders, evaluated without a host |
| `cli` | the compiled `fencr` binary against mocked system commands |
| `egress` | `go test` inside the egress package build |
| `mcp-gateway` | the gateway's contract tests |
| `mcp-module` | gateway options, sockets and unit wiring |
| `nixos-module` | builds a host toplevel, not just evaluation |
| `nixos-boot` | a Firecracker guest under nested KVM |
| `nixos-scripted` | a host on its own scripted networking and dhcpcd, networkd for fencr only |

> [!NOTE]
> `nixos-boot` needs nested KVM and runs a guest end to end — ssh, secrets,
> egress, credential injection, MCP, checkpoints and a clean stop. It is the
> slow one, and `nix flake check` includes it. `nixos-scripted` needs nested
> KVM as well.

Flake outputs cover `x86_64-linux` and `aarch64-linux`. There is no default
package; the CLI is installed by the NixOS module when sandboxes are declared.

## Documentation

| Guide | What it covers |
| --- | --- |
| [How fencr works](docs/overview.md) | The units, the road out and what is refused where |
| [Quickstart](docs/quickstart.md) | Creating a sandbox, defaults and resource limits |
| [Network access](docs/networking.md) | Inbound ports, egress grants and their limits |
| [Credentials and secrets](docs/credentials.md) | Provider presets, files, commands and raw secrets |
| [MCP gateway](docs/mcp-gateway.md) | Tool permissions and backends |
| [Access and operation](docs/access.md) | SSH, status, checkpoints and restore |

Design rationale lives in the [decision records](docs/decisions/).
