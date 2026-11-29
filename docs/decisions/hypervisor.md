# hypervisor

fencr runs its microvms on Firecracker through microvm.nix, since
2026-09-06. This file is the history of that choice: every hypervisor
considered, why it was taken or left, and what each move added or removed.
Nothing here is a rule. A later port starts from what these two ports
learned, not from their conclusions.

## timeline

- start: qemu through microvm.nix
- 2026-09-06: crosvm replaced qemu, accepted after a run on a real host
  (nixbox, one agent sandbox with three services and a migrated state tree)
- 2026-09-06, the same day: Firecracker replaced crosvm, accepted after
  `checks.nixos-boot` passed with its assertions unchanged, under nested kvm
- 2026-09-10: the host and guest configuration read against Firecracker's
  `docs/prod-host-setup.md` and the other agent sandboxes on Firecracker;
  what that changed is the section of that date
- 2026-11-29: an overwatcher for a hung Firecracker; the last section

## qemu, the start

- one process behind one seccomp filter; no per-device isolation
- nested virtualization was hidden through a cpu feature string
- raw `secrets` rode fw_cfg: microvm.nix's `credentialFiles`, read by the
  guest through the QEMU0002 acpi node

Nothing was removed on the way to crosvm; qemu was the baseline the crosvm
record measured against.

## cloud-hypervisor, rejected without a run

Rejected early because its vsock is the hybrid unix-socket model:
host-to-guest connections need a `CONNECT` handshake and guest-to-host
connections arrive on per-port unix sockets without a peer cid to check.
At the time the relays checked the guest's cid, so that was disqualifying.

The same vsock model is what Firecracker has, and fencr accepted it later
that day once the socket path became the identity. The reason no longer
holds. cloud-hypervisor was not re-evaluated after that; it is a candidate
with no findings, not a rejected one.

## crosvm, used for one day

Taken for:

- every virtio device in its own minijail with seccomp, on by default
- the file server for the state tree was a jailed device in a user
  namespace, not a root daemon: guest root was an unprivileged host uid by
  construction
- nested virtualization off is a flag, `--nested mode=off`
- a tap attached by name without any capability

What it required:

- raw `secrets` through crosvm's fw_cfg device, plus an ssdt declaring
  qemu's QEMU0002 node, because crosvm exposes no acpi node and the nixos
  kernel's driver takes no command line parameter
- microvm.nix's crosvm runner refused `credentialFiles`; fencr passed them
  through `crosvm.extraArgs`
- a two-line patch to the runner, `modules/microvm-crosvm-block.patch`,
  applied by import from derivation: the runner attached the store image
  with the deprecated `-r`, which added `root=/dev/vda` and made the systemd
  initrd fail on two root mounts, and it booted the unstripped `vmlinux`
  where crosvm takes a bzImage
- `ProcSubset` and `ProtectProc` off on the microvm unit, because the device
  jails remount /proc in their namespaces; `AF_INET` allowed for the tap
  ioctls
- unprivileged user namespaces on the host
- a rolling main with no releases; nixpkgs ships a dated snapshot
- crosvm marks all guest memory mergeable. KSM is off on a fencr host for a
  reason of its own, same-page merging lets a guest probe memory across
  sandboxes, so this cost nothing extra

Decided while on crosvm, and still standing:

- the state tree is a disk image, `/var/lib/fencr-sandboxes/<name>/state.img`,
  owned by the sandbox's user and created by the runner on first start. It
  replaced the virtio-fs share and its per-sandbox uid range: no file server
  faces the guest, the unit holds no `CAP_SETUID`/`CAP_SETGID`, and the host
  cannot browse the sandbox's files without mounting the image while the sandbox is
  stopped. A state tree from before the change is copied into the image by
  hand
- the microvm unit runs as a system user of its own, `fencr-<name>` in group
  `kvm`, so two sandboxes' hypervisor processes share no host identity and the
  state image has an owner that outlives the unit, which `DynamicUser`
  would not give it
- there is no hypervisor option. Every forward path would exist twice and
  the firewall rules could drift between two runners

Why it was left: the block image took away crosvm's reason. The jailed file
device had made guest root an unprivileged host uid; with no file server
the sandbox's user owns the image and that is the whole boundary. Per-device
jails weigh less than the crosvm record assumed: in a one-process vmm the
same device bug lands in a process that holds only its own sandbox's disk, tap
and vsock, which the guest already controls, and the next step is a kernel
bug either way. What remained was a rolling snapshot and a patch to carry.

## Firecracker, current

Facts, from firecracker's `README.md`, `CREDITS.md`, `docs/design.md`,
`docs/vsock.md`, `docs/prod-host-setup.md` and microvm.nix's
`lib/runners/firecracker.nix` at the pinned revision:

- one process per microvm, started by a `jailer` that sets up cgroup,
  chroot and namespaces, then drops privileges; "thread-specific seccomp
  filters"; a "minimalist design" that "excludes unnecessary devices"
- devices: block, net, vsock, balloon, entropy, pmem. No virtio-fs, no
  fw_cfg, no acpi tables, no gpu
- vsock: the host side is an `AF_UNIX` socket; host-initiated connections
  send `CONNECT <port>\n` and get `OK <port>\n`; guest-initiated
  connections to port N reach `<uds_path>_N` on the host. The host does not
  learn a peer cid; it does not need to
- the codebase "started with code from" crosvm; `CREDITS.md` names the
  crosvm authors
- versioned releases; production at AWS Lambda and Fargate; the hypervisor
  under E2B, Fly and Vercel sandboxes
- the microvm.nix runner supports tap by name, block volumes and vsock, and
  throws on virtio-fs shares and on `credentialFiles`. Neither is used, so
  the runner needs no patch

Three hypervisor-independent changes landed on crosvm first and made the
port small: the block image for the state tree, credentials declared once
and granted by name, and the transparent SNI proxy for `allowedDomains`.
Raw `secrets` were considered for removal and kept, for keys a program must
hold itself (`credentials.md`).

What the port changed:

- Firecracker's vsock on the host is a unix socket, `/run/fencr-<sandbox>/vsock`,
  created by Firecracker as the sandbox's user. The runner's own path for it
  lives in the working directory and is wiped on every start, so fencr
  names its own
- guest-to-host forwards are socket units on `/run/fencr-<sandbox>/vsock_<port>`,
  owned by the sandbox's user with mode 0600: the path is the identity, only that
  sandbox's Firecracker can open it. The relay's cid check and its unsafe
  `getpeername` went away
- host-to-guest relays and the ssh door speak the `CONNECT <port>`
  handshake through `fencr-vsock-forward connect`. The ssh door is a socket
  every host account may open, `/run/fencr-ssh-<sandbox>`, so the access model
  (`ssh-access-model.md`) holds unchanged. Later that day all of these
  relays went away: ssh and exposed ports moved onto the bridge, where the
  field puts them (`ssh-access-model.md`), and vsock kept only the secrets
  fetch and the power button
- raw `secrets` ride the vsock: at boot the guest fetches one tar stream
  from a host socket only its user can open, served from the unit's systemd
  credentials. No firmware device, nothing in the store, nothing on disk,
  and no longer x86-only
- the guest must not see the host's virtualization flags. crosvm had one
  flag; Firecracker takes a cpu template that clears two cpuid bits,
  generated from the bit numbers
- Firecracker's only shutdown signal is an emulated keyboard's ctrl-alt-del,
  and the nixos kernel's `i8042` driver fails to probe that keyboard. fencr
  does not use it: the guest runs a power button on vsock port 4 that
  reboots on any connection, which is how a Firecracker guest ends, since
  Firecracker exits on cpu reset and a power-off only halts. The stop script
  presses it and waits for Firecracker to exit; the boot check fails on a
  stop timeout
- Firecracker leaves its vsock socket behind; the unit removes it before
  each start
- the runner boots `vmlinux` from the kernel's `dev` output, 400 MiB with
  debug symbols; fencr stripped it to 57 MiB until Firecracker 1.17
  loaded a bzImage on x86_64 (issue 10). Since 2026-11-15 the guest boots
  the kernel's own `bzImage` and the strip derivation is gone

Removed with crosvm: the microvm.nix patch, the fw_cfg ssdt, the
user-namespace assertion, the vhost-vsock device and the `vhost_vsock`
module, the cid check in the relay.

Carried over without a new test at the time: `ProcSubset` and
`ProtectProc` stayed off on the microvm unit, as crosvm's device jails had
needed. Tried on 2026-09-10 with the boot check: Firecracker runs with
both, and they are on.

Cost:

- no memory balloon: microvm.nix's Firecracker runner refuses it, so a sandbox
  keeps its `MemoryMax` cap but does not return unused memory to the host
- the boot check's host needs `-cpu host`: Firecracker requires
  `KVM_CAP_XCRS`, which the synthetic `kvm64` model does not offer a nested
  hypervisor. A real host offers it
- a policy crosvm expressed as one flag is thirty lines of cpu template

Why it was the better trade: fewer devices, one process, versioned
releases, no patch to carry, and the hypervisor the field settled on.
Against `main` the port removed more lines than it added.

## 2026-09-10: the production host review

Firecracker's `docs/prod-host-setup.md`, `design.md`, `jailer.md` and
`block.md` read against the microvm unit and the runner's defaults, and the
setup compared with E2B, Fly Sprites, Docker Sandboxes and Claude Code's
sandbox. Firecracker was 1.16.1 throughout; what needs 1.17 is filed
(issues 21, 22, 23).

Changed:

- the state image honours flushes. microvm.nix's runner leaves
  `cache_type` at Firecracker's default `Unsafe`, which does not advertise
  the virtio flush feature: the guest's journal commits stayed in the
  host page cache and a host crash could leave the persistent image
  inconsistent. `Writeback` turns each guest flush into a host `fsync`.
  The runner's drive list is restated in `firecracker.extraConfig.drives`
  for it, since lists are replaced, not merged
- the block engine stays `Async` (io_uring), the runner's default.
  Firecracker calls it a developer preview because the io_uring workers
  escaped the process's cgroup on its 5.10 host kernel; "starting with
  kernel 5.12 the Firecracker cgroup is inherited", and every host fencr
  runs on is past that. Faster on nvme, and only 1.17's `discard` needs
  `Sync`. Since 2026-11-29 the state drive is on `Sync` with `discard`
  by default (issue 21): the guest's weekly `fstrim.timer`, on in
  nixpkgs, punches holes in `state.img`, so space the guest frees returns
  to the host and deleted data stops surviving in later checkpoints. The
  seccomp filter already allowed the hole punch on the vmm thread, and
  the guest could already reach the discard parser. The cost: `Sync`
  serves one request at a time on the vmm thread, which also runs net and
  vsock, unmeasured; `discard = false` keeps `Async`. The store drive is
  read-only, which Firecracker refuses discard for, and stays `Async`
- a virtio-rng: `firecracker.extraConfig.entropy`, so the guest's
  randomness does not rest on rdrand and jitter alone
- the microvm unit runs in an empty read-only root: `TemporaryFileSystem=/:ro`
  with the store, the run directory and the state directory bound in,
  which is what the jailer builds with its chroot. The unit had seen the
  whole host filesystem read-only. `ProtectSystem` and `ProtectHome`
  silently win over the tmpfs and are off on this unit; the boot check
  enters the process's mount namespace as the sandbox's user and finds no
  `/etc`, no `/var/lib/fencr`, no `/proc/1`. `PrivateIPC` on every unit
- per-sandbox caps beyond cpu and memory: `diskBandwidth` and
  `networkBandwidth` as Firecracker's token buckets on the state drive
  and the tap, off by default, filesystem-agnostic where the cgroup io
  controller is not; `maxConnections` as a `ct count` rule in the sandbox's
  forward and input chains, 2048 by default, so a port scan cannot fill
  the host's conntrack table. The two chains count separately
- a warning for a swap partition without random encryption: guest memory
  is the hypervisor's memory and would outlive the sandbox on disk

Considered and left:

- disabling smt (`nosmt`) as Firecracker recommends for tenant
  separation (`docs/prod-host-setup.md`, "Disable SMT"): a host-owner's
  call, not a module default, since it costs the second thread of every
  core. A warning naming it was added and removed again on 2026-09-19: it
  fired on every rebuild, the only action it offered cost half the
  machine's threads, and there was no way to acknowledge it. Revisited on
  2026-11-29, with the sources in issue #49:
  - L1TF and MDS are Intel-only. On Intel, L1TF, MDS, TAA and MMIO stale
    data stay open across siblings with smt on; the kernel disables smt
    for them only under `mitigations=auto,nosmt`
    (`Documentation/admin-guide/hw-vuln/attack_vector_controls.rst`). On
    AMD, VMSCAPE reaches host userspace across siblings unless STIBP is
    always on (`hw-vuln/vmscape.rst`), TSA needs microcode
    (`hw-vuln/attack_vector_controls.rst`; AMD-SB-7029,
    https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7029.html),
    and SRSO on family 0x19 needs no sibling, so smt does not change it
    (`hw-vuln/srso.rst`)
  - those are cpu bugs with kernel and microcode mitigations. Timing
    channels across siblings, through the shared caches or AMD's
    scheduler queues (SQUIP, Zen 1 to 4, AMD-SB-1039,
    https://www.amd.com/en/resources/product-security/bulletin/amd-sb-1039.html),
    have no kernel setting; the vendors' answer is constant-time code
  - a host owner reads `/sys/devices/system/cpu/vulnerabilities/*`. No
    line may say `Vulnerable`. On AMD, `spectre_v2` should include
    `STIBP: always-on`, `tsa` should say `Mitigation: Clear CPU buffers`
    and `spec_rstack_overflow` a `Mitigation:`. On Intel, `SMT vulnerable`
    in `l1tf`, `mds`, `tsx_async_abort` or `mmio_stale_data` means the
    sibling leak is open. Measured on 2026-11-29 on the owner's host, a
    Ryzen 7 5700X on kernel 6.18.63: all three AMD lines as above, every
    Intel line `Not affected`
  - pinning stays the likelier fix, but bare `AllowedCPUs=` on the
    microvm unit is not one: a cgroup v2 cpuset confines its own tasks and
    reserves nothing, so the egress unit and every other host process
    still run on the sibling. Exclusion takes a cpuset partition, which
    `hw-vuln/l1tf.rst` calls "the proper mechanism"
    (`Documentation/admin-guide/cgroup-v2.rst`, `cpuset.cpus.partition`):
    a top-level `fencr.slice` with `CPUSetPartition=root`, systemd 261 and
    later. A static per-sandbox cpu list fits fencr; a boot-time
    `systemctl set-property` would change the host outside
    `nixos-rebuild`. Kernel work on those cores, interrupts, softirqs,
    per-cpu kthreads and the sandbox's own vmexits, stays exposed
    (`hw-vuln/l1tf.rst`, "Guest VCPU confinement"); only `nosmt` closes it
    (`hw-vuln/core-scheduling.rst`)
  - the aws quote once cited for pinning, "CPU cores are never
    simultaneously shared among customers", describes EC2 instances on
    Nitro, not Firecracker hosts
    (https://docs.aws.amazon.com/whitepapers/latest/security-design-of-aws-nitro-system/the-ec2-approach-to-preventing-side-channels.html)
- the pci transport: microvm.nix passes `--enable-pci` to Firecracker
  1.13 and later, so the virtio devices ride the newer, larger pci
  transport rather than mmio, which fencr does not need. A flag cannot
  be removed through `firecracker.extraArgs`; it needs an upstream option
- the serial console: initially kept for boot debugging. Resolved issue 24
  by discarding the runner's stdout on the host, not disabling `ttyS0` in
  the guest, where root could reactivate it. Guest journald stays available
  to agents. Firecracker diagnostics use `--log-path /proc/self/fd/2`, with
  a pipe forwarding stderr to the host journal because Firecracker cannot
  reopen journald's socket as a file. This loses early serial-only boot
  diagnostics but keeps guest console data out of the host journal.
- the jailer itself: its effects are all present in the unit now, and
  the unit is one place instead of two binaries

Measured on the way: Firecracker 1.16 leaves host-to-guest vsock dead
after a bare pause/resume (fixed in 1.17, `#6100`), which takes the
power button with it; `checkpoints.md` has the consequence.

## 2026-11-29: the overwatcher

`prod-host-setup.md` warns that Firecracker's signal handlers are not
async-signal-safe and can deadlock a thread, and recommends "an
overwatcher process on the host, that periodically looks for Firecracker
processes that are unresponsive, and kills them, by SIGKILL". Firecracker
sends no `sd_notify`, so `WatchdogSec` cannot stand in (issue 27).

- `fencr-<name>-watch.timer` starts a oneshot every minute. It runs
  `GET /` on `api.sock` as the sandbox's user, the one user besides root
  that enters the run directory, in the microvm unit's empty root with the
  run directory read-only and no state directory
- ten 5-second timeouts in a row, 25 seconds apart, are a hang, and the
  probe exits 28: 275 seconds without an answer. A failed connect, curl's
  exit 7, is a Firecracker starting, stopped or gone, and ends the probe.
  The count is a shell variable; nothing persists between runs. The timer
  counts from the probe's end, so probes never overlap, and
  `TimeoutStartSec = 6min` fails a probe that runs longer without a kill
- the window was 35 seconds at first: three timeouts 10 seconds apart.
  Firecracker 1.18.0 answers `GET /` on the VMM thread
  (`serve_vmm_action_request` waits for its reply), and with `discard`
  the state drive uses the Sync engine, whose `process_queue` runs up to
  256 blocking reads, writes, `sync_all` calls and discards on that thread.
  A guest that flushes a lot of dirty image to a slow host disk could hold
  it past three probes and be killed with its vCPUs running. A deadlock
  stays deadlocked, so a longer wait costs nothing; a stall longer than
  275 seconds still reads as one
- only the kill runs as root, in `fencr-<name>-watch-kill.service`, which
  the probe's `OnFailure=` starts. It acts only on an `ExecMainStatus` of
  28 and only while the microvm unit is active, so a sandbox starting,
  stopping or stopped is left alone and none is started. It holds no
  capabilities: systemd trusts uid 0 on its private socket.
  `Restart=on-failure` restarts after a SIGKILL and needed no change
- the kill was first a `+` `ExecStopPost` on the probe. systemd 262 keeps
  the unit's `TemporaryFileSystem=` and binds for a `+` command but mounts
  no `/sys`, so it failed at step `NAMESPACE` on the cgroup's
  `io.pressure`; in that root it would not have reached systemd either
- a checkpoint never pauses the VMM (`checkpoints.md`) and a restore stops
  the unit first, so neither holds the API for the watcher to see
- the stop script waited on `/proc/$MAINPID`, and systemd runs it after a
  killed main process too, with `$MAINPID` unset: a kill sat out the
  60-second stop timeout before the restart. It now returns at once

Left: an API thread that is deadlocked as well stops accepting, and once
the listen backlog fills, a connect fails with exit 7 and reads as no
listener. The first run after the hang kills it long before that.
