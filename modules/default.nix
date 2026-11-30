# sealed sandboxes to run agents in: a microvm and the host units deciding
# what it reaches. a machine says what to put inside, and
# the module knows nothing about it:
#
#   fencr.sandboxes.myagent.services = [ my-agent-module ];
#
# subnet, mac and vsock cid derive from the instance's id, so instances
# never collide.
{ inputs }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  instances = config.fencr.sandboxes;
  sshKeysOf = cfg: config.fencr.adminKeys ++ cfg.authorizedKeys;
  core = import ./core { inherit lib; };
  resolvedInstances = lib.mapAttrs (
    name: options:
    core.resolveInstance {
      inherit name options;
      sshKeys = sshKeysOf options;
      credentials = config.fencr.credentials;
      mcpPort =
        if config.fencr.mcpGateway.enable && options.mcp.enable then config.fencr.mcpGateway.port else null;
    }
  ) instances;
  cli = import ../pkgs/cli {
    inherit lib pkgs;
    instances = resolvedInstances;
  };
  unitSets = lib.mapAttrs (_: core.hostUnits pkgs cli) resolvedInstances;
  secretUnits = core.secretUnits pkgs config.fencr.credentials;
  reloadUnits = core.reloadUnits pkgs resolvedInstances;
  forEachInstance = f: lib.mkMerge (lib.mapAttrsToList f resolvedInstances);
  gateway = config.fencr.mcpGateway;
  # the names each part of fencr derives; no two may share one
  nameClaims =
    lib.mapAttrsToList (name: _: {
      owner = "sandbox ${name}";
      names = core.namesOf name;
    }) instances
    ++ lib.mapAttrsToList (name: _: {
      owner = "credential ${name}";
      names = [ (core.secretUnitOf name) ];
    }) (lib.filterAttrs (_: credential: credential.secretCommand != null) config.fencr.credentials)
    ++ lib.optionals gateway.enable (
      [
        {
          owner = "the MCP gateway";
          names = [
            "fencr-mcp"
            "fencr-mcp-gateway"
          ];
        }
      ]
      ++ lib.mapAttrsToList (name: _: {
        owner = "MCP server ${name}";
        names = [ "fencr-mcp-backend-${name}" ];
      }) (lib.filterAttrs (_: server: server.command != null) gateway.servers)
      ++ lib.concatLists (
        lib.mapAttrsToList (
          name: options:
          lib.mapAttrsToList (server: _: {
            owner = "MCP server ${server} for sandbox ${name}";
            names = [ "fencr-mcp-backend-${server}-${name}" ];
          }) options.mcp.credentials
        ) (lib.filterAttrs (_: options: options.mcp.enable) instances)
      )
    );
  guestSystems = lib.mapAttrs (
    name: cfg:
    import "${pkgs.path}/nixos/lib/eval-config.nix" {
      inherit pkgs;
      system = pkgs.stdenv.hostPlatform.system;
      specialArgs = cfg.specialArgs // {
        agentSandbox = core.guestOf resolvedInstances.${name};
      };
      modules = [
        inputs.microvm.nixosModules.microvm
        core.guestBase
      ]
      ++ cfg.services;
    }
  ) instances;
in
{
  imports = [
    ./options.nix
    ./mcp-gateway.nix
  ];

  config = {
    fencr.guestSystems = guestSystems;

    # the sandbox's tables are nftables; the iptables backend cannot host them
    networking.nftables.enable = lib.mkIf (instances != { }) true;

    assertions =
      map
        (message: {
          assertion = false;
          message = "fencr: ${message}.";
        })
        (
          lib.concatMap (instance: instance.errors) (lib.attrValues resolvedInstances)
          ++ core.credentialErrors (
            removeAttrs config.fencr.credentials (
              lib.unique (
                lib.concatMap (instance: map (c: c.name) instance.credentials) (lib.attrValues resolvedInstances)
              )
            )
          )
          ++ core.hostErrors resolvedInstances
          ++ core.nameErrors nameClaims
        )
      ++ [
        {
          assertion = instances == { } || config.systemd.network.enable;
          message = "fencr: the bridge and tap are configured through systemd-networkd; set networking.useNetworkd = true (or systemd.network.enable = true) on this host.";
        }
      ];

    # guest memory is the hypervisor's memory and would outlive the sandbox on disk
    warnings =
      let
        plain = lib.filter (swap: !swap.randomEncryption.enable) config.swapDevices;
      in
      lib.optional (instances != { } && plain != [ ])
        "fencr: swap without randomEncryption (${
          lib.concatMapStringsSep ", " (swap: swap.device) plain
        }) can hold guest memory on disk; enable swapDevices.*.randomEncryption or use zramSwap."
      # networkd turns resolved on, and dhcpcd, still the host's own dhcp
      # client, cannot hand it the servers it learns: "Failed to set DNS
      # configuration: Access denied". the host falls back to resolved's
      # compiled-in servers
      ++
        lib.optional
          (
            instances != { }
            && !config.networking.useNetworkd
            && config.services.resolved.enable
            && config.systemd.services ? dhcpcd
            && config.networking.nameservers == [ ]
          )
          "fencr: networkd turns on systemd-resolved, which cannot take the dns servers dhcpcd learns; set networking.nameservers or networking.useNetworkd = true."
      ++
        lib.optional
          (
            instances != { }
            && (
              (config.boot.kernel.sysctl."net.ipv4.ip_nonlocal_bind" or 0) == 1
              || (config.boot.kernel.sysctl."net.ipv4.ip_nonlocal_bind" or false) == true
            )
          )
          "fencr: net.ipv4.ip_nonlocal_bind is enabled; egress host-address checks rely on local bind failures and cannot distinguish host-owned addresses while it is on.";

    environment.systemPackages = lib.mkIf (instances != { }) [ cli ];

    # any host user holding an authorized key gets in with their own identity
    programs.ssh.extraConfig = lib.concatStrings (
      lib.mapAttrsToList (
        name: cfg:
        lib.optionalString (cfg.sshKeys != [ ]) ''
          Host ${name}
            HostName ${cfg.ip}
            User root
            HostKeyAlias ${name}
            StrictHostKeyChecking accept-new
        ''
      ) resolvedInstances
    );

    # permitopen in authorized_keys is defense-in-depth; enforce PermitOpen and
    # forwarding restrictions per jump account in sshd_config too so an
    # authorized_keys mistake cannot widen a jump account to loopback or LAN
    services.openssh.extraConfig = lib.mkIf (instances != { }) (
      lib.mkAfter (
        lib.concatStrings (
          lib.mapAttrsToList (name: cfg: ''
            Match User ${core.jumpUserOf name}
              AllowTcpForwarding local
              PermitOpen ${cfg.ip}:22
              AllowStreamLocalForwarding no
              PermitListen none
              AllowAgentForwarding no
              PermitTTY no
              PermitUserRC no
              X11Forwarding no
              PermitTunnel no
          '') resolvedInstances
        )
      )
    );

    users.groups = forEachInstance (name: _: { ${core.jumpUserOf name} = { }; });

    users.users = forEachInstance (
      name: cfg: {
        ${core.userOf name} = {
          isSystemUser = true;
          group = "kvm";
        };
        # a way in for someone the host has no other business trusting: restrict
        # drops the pty, the shell and every forwarding, port-forwarding gives
        # back local and remote forwarding, and permitopen leaves the local
        # kind one destination; the match block above takes the remote kind
        # away. a jump opens a direct-tcpip channel without a session.
        # the sandbox's own sshd is still what authenticates them.
        #
        # every sandbox gets the account, keys or not, because which accounts exist
        # may not depend on sshKeys: adminKeys is commonly root's own
        # authorizedKeys, and reading it to decide the names would ask
        # users.users for the answer it is busy computing. an account nobody is
        # authorized against is one no one can use
        ${core.jumpUserOf name} = {
          isSystemUser = true;
          group = core.jumpUserOf name;
          shell = "${pkgs.shadow}/bin/nologin";
          openssh.authorizedKeys.keys = map (
            key: ''restrict,port-forwarding,permitopen="${cfg.ip}:22" ${key}''
          ) cfg.sshKeys;
        };
      }
    );

    # 0710 keeps host users outside group kvm away from every image
    systemd.tmpfiles.rules = [
      "d /var/lib/fencr-sandboxes 0710 root kvm -"
    ]
    ++ lib.concatMap (
      name:
      map (dir: "d ${dir} 0700 ${core.userOf name} kvm -") [
        (core.stateDirOf name)
        (core.checkpointDirOf name)
        (core.runDirOf name)
      ]
    ) (lib.attrNames instances);

    systemd.services = lib.mkMerge (
      lib.mapAttrsToList (name: instance: {
        ${(core.unitsOf name).microvm} =
          core.microvmService pkgs cli instance
            guestSystems.${name}.config.microvm.declaredRunner;
      }) resolvedInstances
      ++ map (units: units.services) (lib.attrValues unitSets)
      ++ lib.mapAttrsToList (
        name: instance:
        lib.optionalAttrs (instance.credentials != [ ]) {
          ${core.caUnitOf name} = core.caServiceOf pkgs config.networking.hostName name;
        }
      ) resolvedInstances
      ++ [
        (reloadUnits.services or { })
        (secretUnits.services or { })
      ]
    );

    systemd.sockets = lib.mkMerge (
      map (units: units.sockets) (lib.attrValues unitSets) ++ [ (secretUnits.sockets or { }) ]
    );

    systemd.timers = lib.mkMerge (map (units: units.timers) (lib.attrValues unitSets));

    systemd.paths = lib.mkMerge (
      map (units: units.paths) (lib.attrValues unitSets) ++ [ (reloadUnits.paths or { }) ]
    );

    # masquerade by source address, so the module needs no uplink interface
    boot.kernel.sysctl."net.ipv4.conf.all.forwarding" = lib.mkIf (instances != { }) (
      lib.mkDefault true
    );

    # same-page merging lets a guest probe memory across sandboxes
    # (firecracker's prod-host-setup.md)
    hardware.ksm.enable = lib.mkIf (instances != { }) false;

    # beside the main firewall, not inside it: nothing nixpkgs puts ahead of
    # extraForwardRules runs first, and the main firewall's interface rules
    # would only add ports, leaving globally open ones reachable from the bridge
    networking.nftables.tables = forEachInstance (_: cfg: core.firewallOf cfg);

    # firecracker attaches the tap by name with a virtio header and one queue.
    # the tap belongs to the sandbox's user alone: every sandbox user shares
    # group kvm, and a group-owned tap is one any of them may attach while
    # its sandbox is down, taking over its address and grants
    systemd.network = forEachInstance (
      name: cfg: {
        netdevs."10-${cfg.bridge}".netdevConfig = {
          Name = cfg.bridge;
          Kind = "bridge";
        };
        netdevs."11-${cfg.tap}" = {
          netdevConfig = {
            Name = cfg.tap;
            Kind = "tap";
          };
          tapConfig = {
            User = core.userOf name;
            VNetHeader = true;
          };
        };
        # a sandbox is no uplink: a stopped one has no carrier, and the host
        # is online without it
        networks."10-${cfg.bridge}" = {
          matchConfig.Name = cfg.bridge;
          networkConfig = {
            Address = "${cfg.hostIp}/${toString core.prefixLength}";
            ConfigureWithoutCarrier = true;
          };
          linkConfig.RequiredForOnline = "no";
        };
        networks."11-${cfg.tap}" = {
          matchConfig.Name = cfg.tap;
          networkConfig.Bridge = cfg.bridge;
          linkConfig.RequiredForOnline = "no";
        };
      }
    );

    # a host whose own networking is not networkd still runs dhcpcd or
    # NetworkManager, and either takes every link it is not told to leave
    networking.dhcpcd.denyInterfaces = lib.concatMap (cfg: [
      cfg.bridge
      cfg.tap
    ]) (lib.attrValues resolvedInstances);
    networking.networkmanager.unmanaged = lib.concatMap (cfg: [
      "interface-name:${cfg.bridge}"
      "interface-name:${cfg.tap}"
    ]) (lib.attrValues resolvedInstances);

    # the sandbox's input chain accepts first, but the main chain's drop policy
    # still runs after it
    networking.firewall.interfaces = forEachInstance (
      _: cfg: {
        ${cfg.bridge} = {
          allowedTCPPorts =
            cfg.hostPorts
            ++ lib.optional cfg.tlsEgress core.egressTlsPort
            ++ lib.optional cfg.internet core.egressDnsPort;
          allowedUDPPorts = lib.optional cfg.dnsEgress core.egressDnsPort;
        };
      }
    );

    # a drop in any chain is final, even after the sandbox's firewall accepted
    networking.firewall.extraForwardRules = lib.concatMapStrings (cfg: ''
      iifname "${cfg.bridge}" accept
    '') (lib.attrValues resolvedInstances);
  };
}
