{ lib, core, ... }:
let
  inherit (core)
    stateImageOf
    userOf
    runDirOf
    vsockOf
    powerPort
    emptyRootOf
    checkpointCommand
    unitsOf
    apiSocketOf
    hardened
    ;
in
{

  # firecracker's signal handlers can deadlock it, and it sends no sd_notify
  # for WatchdogSec (prod-host-setup.md). only the sandbox's user enters the
  # run directory and only root may kill a unit, so the probe runs as the one
  # and its failure starts the other. a "+" command would not do: it keeps the
  # empty root, without /sys or systemd's socket
  watchUnits =
    pkgs: instance:
    let
      units = unitsOf instance.name;
      microvmUnit = "${units.microvm}.service";
    in
    {
      services.${units.watch} = {
        description = "watch the hypervisor of fencr sandbox ${instance.name}";
        onFailure = [ "${units.watchKill}.service" ];
        # connect needs no write on the mount, so the socket's directory is
        # bound read-only and the state directory not at all
        serviceConfig = emptyRootOf instance.name // {
          Type = "oneshot";
          User = userOf instance.name;
          BindPaths = [ ];
          BindReadOnlyPaths = [
            "/nix/store"
            (runDirOf instance.name)
          ];
          RestrictAddressFamilies = [ "AF_UNIX" ];
          IPAddressDeny = "any";
          # the probe takes up to 275 s; past this it fails without a kill
          TimeoutStartSec = "6min";
          # GET / waits for the vmm thread, which the Sync engine blocks on disk
          # io; a deadlock outlasts a stalled flush, so ten tries span 275 s
          ExecStart = pkgs.writeShellScript "fencr-${instance.name}-watch" ''
            tries=0
            while :; do
              ${pkgs.curl}/bin/curl --disable --silent --noproxy '*' --max-time 5 --max-filesize 4096 \
                --output /dev/null --unix-socket ${apiSocketOf instance.name} http://localhost/
              status=$?
              # an answer, or no listener: a firecracker starting, stopped or gone
              case $status in
                0 | 7) exit 0 ;;
                28) ;;
                *)
                  echo "fencr: the api probe failed with curl exit $status" >&2
                  exit "$status"
                  ;;
              esac
              tries=$((tries + 1))
              [ "$tries" -lt 10 ] || exit 28
              ${pkgs.coreutils}/bin/sleep 25
            done
          '';
        };
      };
      # root without capabilities: systemd trusts uid 0 on its private socket.
      # a probe that failed some other way, or a sandbox starting, stopping or
      # stopped, is left alone
      services.${units.watchKill} = {
        description = "kill the hung hypervisor of fencr sandbox ${instance.name}";
        serviceConfig = hardened // {
          Type = "oneshot";
          RestrictAddressFamilies = [ "AF_UNIX" ];
          IPAddressDeny = "any";
          ExecStart = pkgs.writeShellScript "fencr-${instance.name}-watch-kill" ''
            if [ "$(${pkgs.systemd}/bin/systemctl show -P ExecMainStatus ${units.watch}.service)" = 28 ] &&
              ${pkgs.systemd}/bin/systemctl is-active --quiet ${microvmUnit}; then
              echo "fencr: firecracker answered no api request in 10 tries over 275 s; killing it"
              exec ${pkgs.systemd}/bin/systemctl kill --signal=KILL ${microvmUnit}
            fi
          '';
        };
      };
      # counted from the probe's end, so a probe never starts while one runs
      timers.${units.watch} = {
        description = "watch the hypervisor of fencr sandbox ${instance.name}";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnActiveSec = "1min";
          OnUnitInactiveSec = "1min";
          AccuracySec = "5s";
        };
      };
    };

  # the runner under a system user of its own, so two sandboxes share no host
  # identity and the state image has an owner outliving the unit. group kvm
  # is for /dev/kvm, AF_INET for the tap ioctls
  microvmService =
    pkgs: cli: instance: runner:
    let
      runDir = runDirOf instance.name;
      image = stateImageOf instance.name;
    in
    {
      description = "fencr sandbox ${instance.name}";
      wantedBy = [ "multi-user.target" ];
      # the sandbox's tables are what confine the guest: a ruleset that failed to
      # load, or was stopped, must not leave the guest running unconfined
      requires = [ "nftables.service" ];
      # the relays serve one fetch per boot and then close; every start of
      # the guest, restarts included, pulls them in again
      wants =
        lib.optional (instance.secrets != { }) "${(unitsOf instance.name).secrets}.socket"
        ++ lib.optional (instance.credentials != [ ]) "${(unitsOf instance.name).trust}.socket";
      after = [
        "network.target"
        "nftables.service"
      ];
      # the relay reads the sources only once the guest asks, and a missing one
      # hands the guest an empty stream. pid 1 checks, outside the empty root
      unitConfig.AssertPathExists = lib.attrValues instance.secrets;
      # firecracker's own per-thread allowlist is tighter than
      # @system-service and includes mincore, which that group lacks
      serviceConfig =
        removeAttrs (emptyRootOf instance.name) [
          "PrivateDevices"
          "SystemCallFilter"
        ]
        // {
          # firecracker leaves its vsock socket behind and refuses to bind over it.
          # the guest grows the filesystem after a larger stateSize grows the image
          ExecStartPre = pkgs.writeShellScript "fencr-${instance.name}-prepare" ''
            set -eu
            ${pkgs.coreutils}/bin/rm -f ${vsockOf instance.name}
            if [ -e ${image} ] && [ "$(${pkgs.coreutils}/bin/stat -c %s ${image})" -lt $((${toString instance.stateSize} * 1048576)) ]; then
              ${pkgs.coreutils}/bin/truncate -s ${toString instance.stateSize}M ${image}
            fi
            # udev hands /dev/kvm to group kvm after the module loads, on a busy boot after this unit starts
            n=0
            until [ -w /dev/kvm ] || [ "$n" -ge 60 ]; do
              ${pkgs.coreutils}/bin/sleep 0.5
              n=$((n + 1))
            done
          '';
          # firecracker reopens its log path; journald's socket cannot be reopened as a file
          ExecStart = pkgs.writeShellScript "fencr-${instance.name}-run" ''
            exec ${runner}/bin/microvm-run 2> >(exec ${pkgs.coreutils}/bin/cat >&2)
          '';
          StandardOutput = "null";
          StandardError = "journal";
          # wait for the exit so the guest unmounts its state; one that never
          # answers is killed at the stop timeout. systemd also runs this after
          # firecracker exited or was killed, then without $MAINPID
          ExecStop = pkgs.writeShellScript "fencr-${instance.name}-stop" ''
            [ -n "''${MAINPID:-}" ] || exit 0
            printf 'CONNECT ${toString powerPort}\n' | ${pkgs.socat}/bin/socat -t 1 - UNIX-CONNECT:${vsockOf instance.name}
            while [ -d /proc/$MAINPID ]; do sleep 0.5; done
          '';
          TimeoutStopSec = 60;
          # "-": a filesystem without reflinks must not fail the unit
          ExecStopPost = lib.optional instance.checkpoints.onStop "-${checkpointCommand cli instance} stop";
          User = userOf instance.name;
          WorkingDirectory = runDir;
          Restart = "on-failure";
          RestartSec = 5;
          MemoryMax = instance.memoryMax;
          CPUQuota = instance.cpuQuota;
          CPUWeight = 20;
          DevicePolicy = "closed";
          DeviceAllow = [
            "/dev/kvm rw"
            "/dev/net/tun rw"
          ];
          RestrictAddressFamilies = [
            "AF_UNIX"
            "AF_INET"
          ];
          IPAddressDeny = "any";
        };
    };
}
