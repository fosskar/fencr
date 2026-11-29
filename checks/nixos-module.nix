self: system:

# builds a host with two sandboxes: exposed ports, ssh, a credential and a raw
# secret on one, a domain allowlist on the other
{ config, lib, ... }:
let
  guestConfig = config.fencr.guestSystems.sbx.config;
in
{
  imports = [ self.nixosModules.fencr ];

  assertions = [
    {
      assertion =
        !(config.systemd.services ? fencr-mcp-gateway)
        && !(config.systemd.sockets ? fencr-mcp-gateway)
        && guestConfig.systemd.sockets ? fencr-mcp == false;
      message = "nixos module check: MCP gateway is not disabled by default";
    }
    {
      assertion =
        guestConfig.systemd.sockets.sshd.socketConfig.ListenStream == [ "10.11.0.2:22" ]
        && guestConfig.systemd.sockets.sshd.socketConfig.FreeBind
        &&
          guestConfig.networking.firewall.allowedTCPPorts == [
            22
            22100
            33627
          ]
        && config.fencr.sandboxes.sbx.ip == "10.11.0.2"
        && lib.hasInfix "HostName 10.11.0.2" config.programs.ssh.extraConfig;
      message = "nixos module check: the guest is not reached at its bridge address";
    }
    {
      assertion = lib.hasInfix "HostKeyAlias sbx" config.programs.ssh.extraConfig;
      message = "nixos module check: the host key is keyed by address, which a later sandbox can reuse";
    }
    {
      assertion =
        config.fencr.guestSystems.sealed.config.systemd.sockets.sshd.socketConfig.ListenStream
        == [ "10.11.1.2:22" ];
      message = "nixos module check: the admin keys did not open the second sandbox's ssh door";
    }
    {
      # an owner key reaches its own sandbox and no other; an admin key reaches
      # both, because it is in both sandboxes' keys to begin with
      assertion =
        let
          jump = name: config.users.users."fencr-jump-${name}";
          opens =
            name: map (key: lib.elemAt (lib.splitString "\"" key) 1) (jump name).openssh.authorizedKeys.keys;
        in
        opens "sbx" == [
          "10.11.0.2:22"
          "10.11.0.2:22"
        ]
        && opens "sealed" == [ "10.11.1.2:22" ]
        && lib.all (key: lib.hasPrefix "restrict,port-forwarding,permitopen=" key) (
          (jump "sbx").openssh.authorizedKeys.keys ++ (jump "sealed").openssh.authorizedKeys.keys
        )
        && lib.hasSuffix "/nologin" (jump "sbx").shell
        # permitopen does not bound listeners, so sshd itself refuses them
        && lib.hasInfix "Match User fencr-jump-*\n  AllowTcpForwarding local\n  AllowStreamLocalForwarding no\n  PermitListen none\n" config.services.openssh.extraConfig;
      message = "nixos module check: a jump account reaches something other than its own sandbox";
    }
    {
      assertion = !guestConfig.system.switch.enable;
      message = "nixos module check: guest system switching is enabled";
    }
    {
      assertion = !guestConfig.nix.enable && guestConfig.environment.defaultPackages == [ ];
      message = "nixos module check: guest minimal profile drifted";
    }
    {
      assertion =
        config.systemd.services ? fencr-sbx-ca
        && config.systemd.services ? fencr-sbx-egress
        && guestConfig.networking.hosts."10.11.0.1" == [ "api.anthropic.com" ]
        && guestConfig.environment.etc."ssl/certs/ca-certificates.crt".source == "/run/fencr/ca-bundle.crt"
        && guestConfig.systemd.globalEnvironment.NIX_SSL_CERT_FILE == "/run/fencr/ca-bundle.crt";
      message = "nixos module check: credential grant did not reach the guest";
    }
    {
      assertion =
        config.fencr.credentials.anthropic.upstream == "https://api.anthropic.com"
        && config.fencr.credentials.anthropic.header == "x-api-key"
        && config.fencr.credentials.sbx-openrouter.provider == "openrouter"
        && config.fencr.credentials.sbx-openrouter.upstream == "https://openrouter.ai"
        && config.fencr.credentials.sbx-openrouter.header == "X-Custom"
        && config.fencr.credentials.local.provider == null
        && config.fencr.credentials.opencode.upstream == "https://opencode.ai"
        && config.fencr.credentials.opencode.allow == [ ]
        && config.fencr.credentials.opencode.guestEnv == "OPENCODE_API_KEY"
        && lib.hasPrefix "fencr-" config.fencr.guestSystems.sealed.config.systemd.globalEnvironment.OPENCODE_API_KEY;
      message = "nixos module check: provider defaults did not apply";
    }
    {
      assertion =
        config.fencr.guestSystems.sealed.config.systemd.network.networks."10-lan".networkConfig.DNS
        == "10.11.1.1"
        && config.systemd.services ? "fencr-sealed-egress"
        && config.networking.firewall.interfaces."br-sealed".allowedUDPPorts == [ 33053 ]
        # a domain sandbox's unit answers dns over udp only
        && config.networking.firewall.interfaces."br-sealed".allowedTCPPorts == [ 33443 ]
        &&
          config.networking.firewall.interfaces."br-sbx".allowedTCPPorts == [
            443
            33053
            33443
          ];
      message = "nixos module check: outbound domains did not make the egress unit the resolver";
    }
    {
      assertion =
        guestConfig.systemd.network.networks."10-lan".networkConfig.DNS == "10.11.0.1"
        && !(config.services.resolved.settings.Resolve or { }) ? DNSStubListenerExtra
        && config.networking.firewall.interfaces."br-sbx".allowedUDPPorts == [ 33053 ];
      message = "nixos module check: an open grant still put resolved on the bridge";
    }
    {
      assertion =
        let
          rules = config.networking.nftables.tables.fencr-sealed.content;
        in
        lib.hasInfix ''counter drop comment "fencr:sealed:blocked"'' rules
        && !lib.hasInfix ''counter accept comment "fencr:sealed:internet"'' rules;
      message = "nixos module check: domain grants opened internet access";
    }
    {
      assertion =
        config.systemd.sockets ? fencr-sbx-secrets
        && config.systemd.sockets ? fencr-sbx-trust
        # one relay per feature: the secrets one carries no authority, and the
        # sealed sandbox holds a credential and no secrets, so it gets only trust
        &&
          config.systemd.services."fencr-sbx-secrets@".serviceConfig.LoadCredential == [
            "raw:/run/secrets/raw"
          ]
        &&
          config.systemd.services."fencr-sbx-trust@".serviceConfig.LoadCredential == [
            "ca.crt:/var/lib/fencr/ca/sbx/root.crt"
          ]
        && !(config.systemd.sockets ? fencr-sealed-secrets)
        && config.systemd.sockets ? fencr-sealed-trust
        && guestConfig.systemd.services ? fencr-secrets
        && guestConfig.systemd.services ? fencr-trust
        && !(config.fencr.guestSystems.sealed.config.systemd.services ? fencr-secrets)
        && guestConfig.microvm.firecracker.extraConfig.vsock.uds_path == "/run/fencr-sbx/vsock";
      message = "nixos module check: the vsock sockets are not the sandbox's own";
    }
    {
      assertion =
        config.systemd.paths.fencr-sbx-secrets-reload.pathConfig.PathModified == [ "/run/secrets/raw" ]
        && config.systemd.paths ? fencr-credentials-reload
        && config.systemd.services ? fencr-sbx-secrets-reload;
      message = "nixos module check: a rewritten raw secret does not restart its sandbox";
    }
    {
      assertion =
        guestConfig.microvm.hypervisor == "firecracker"
        && config.systemd.services."fencr-sbx".serviceConfig.User == "fencr-sbx"
        && config.users.users."fencr-sbx".group == "kvm"
        && guestConfig.fileSystems."/".device == "/dev/disk/by-label/fencr-state";
      message = "nixos module check: microvm unit is not wired to its user and image";
    }
    {
      assertion =
        let
          drives = guestConfig.microvm.firecracker.extraConfig.drives;
          state = lib.findFirst (
            drive: drive.path_on_host == "/var/lib/fencr-sandboxes/sbx/state.img"
          ) null drives;
        in
        map (drive: drive.path_on_host) drives == [
          guestConfig.microvm.storeDisk
          "/var/lib/fencr-sandboxes/sbx/state.img"
        ]
        && state.cache_type == "Writeback"
        && !state.is_read_only
        && (lib.head drives).is_read_only
        && guestConfig.microvm.firecracker.extraConfig ? entropy;
      message = "nixos module check: the guest's drives drifted from the runner's";
    }
    {
      # firecracker refuses discard on Async and on a read-only drive
      assertion =
        let
          sbx = guestConfig.microvm.firecracker.extraConfig.drives;
          sealed = config.fencr.guestSystems.sealed.config.microvm.firecracker.extraConfig.drives;
          runner = guestConfig.microvm.firecracker.driveIoEngine;
        in
        (lib.last sbx).io_engine == "Sync"
        && (lib.last sbx).discard
        && (lib.last sealed).io_engine == runner
        && !(lib.last sealed ? discard)
        && lib.all (store: store.is_read_only && store.io_engine == runner && !(store ? discard)) [
          (lib.head sbx)
          (lib.head sealed)
        ]
        # nixpkgs' default, which trims the image weekly
        && guestConfig.services.fstrim.enable;
      message = "nixos module check: discard on the state drive drifted";
    }
    {
      assertion =
        system != "x86_64-linux"
        ||
          lib.hasSuffix "/bzImage"
            guestConfig.microvm.firecracker.extraConfig."boot-source".kernel_image_path;
      message = "nixos module check: the x86_64 guest does not boot the kernel's bzImage";
    }
    {
      assertion =
        let
          sbx = guestConfig.microvm.firecracker.extraConfig;
          sealed = config.fencr.guestSystems.sealed.config.microvm.firecracker.extraConfig;
          tap = lib.head sealed.network-interfaces;
        in
        !(lib.last sbx.drives ? rate_limiter)
        && !(sbx ? network-interfaces)
        && (lib.last sealed.drives).rate_limiter.bandwidth.size == 200 * 1048576
        && tap.host_dev_name == "tap-sealed"
        && tap.rx_rate_limiter.bandwidth.size == 50 * 1048576
        && tap.tx_rate_limiter.bandwidth.refill_time == 1000;
      message = "nixos module check: the bandwidth caps did not reach firecracker";
    }
    {
      assertion =
        lib.elem "nftables.service" config.systemd.services.fencr-sbx.requires
        && lib.elem "nftables.service" config.systemd.services.fencr-sbx.after;
      message = "nixos module check: a sandbox runs without its firewall";
    }
    {
      # a group-owned tap is one every sandbox user in kvm may attach
      assertion =
        config.systemd.network.netdevs."11-tap-sbx".tapConfig == {
          User = "fencr-sbx";
          VNetHeader = true;
        };
      message = "nixos module check: a tap belongs to more than its sandbox's user";
    }
    {
      assertion = !config.hardware.ksm.enable;
      message = "nixos module check: same-page merging is on";
    }
    {
      assertion =
        let
          swap = lib.filter (lib.hasPrefix "fencr: swap") config.warnings;
        in
        lib.length swap == 1
        && lib.hasInfix "(/dev/sda2)" (lib.head swap)
        && !lib.hasInfix "sda3" (lib.head swap);
      message = "nixos module check: the swap warning names the wrong devices";
    }
    {
      assertion =
        lib.all (name: lib.elem name config.networking.dhcpcd.denyInterfaces) [
          "br-sbx"
          "tap-sbx"
          "br-sealed"
          "tap-sealed"
        ]
        && lib.elem "interface-name:tap-sbx" config.networking.networkmanager.unmanaged
        && lib.all (network: network.linkConfig.RequiredForOnline == "no") [
          config.systemd.network.networks."10-br-sbx"
          config.systemd.network.networks."11-tap-sbx"
        ]
        && !lib.any (lib.hasPrefix "fencr: networkd turns on") config.warnings;
      message = "nixos module check: another network manager may take a sandbox's links, or they hold up network-online";
    }
  ];

  # one plain partition, which the module warns about, and one encrypted
  swapDevices = [
    { device = "/dev/sda2"; }
    {
      device = "/dev/sda3";
      randomEncryption.enable = true;
    }
  ];

  networking.useNetworkd = true;
  boot.loader.grub.devices = [ "/dev/sda" ];
  fileSystems."/" = {
    device = "/dev/sda1";
    fsType = "ext4";
  };

  # never used; they only build the key-gated units. taken from root the way
  # docs/access.md suggests, which makes users.users a dependency of
  # fencr.adminKeys: anything of fencr's that reads the keys to decide which
  # accounts exist closes that loop and the host stops evaluating
  users.users.root.openssh.authorizedKeys.keys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAdminDummyAdminDummyAdminDummyAdminDummyAdmi check"
  ];
  fencr.adminKeys = config.users.users.root.openssh.authorizedKeys.keys;

  fencr.sandboxes.sbx = {
    authorizedKeys = [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwnerDummyOwnerDummyOwnerDummyOwnerDummyOwne check"
    ];
    outbound = [
      "internet"
      "host:443"
      "192.168.1.50:8123"
    ];
    inbound = [
      33627
      22100
    ];
    credentials = [ "anthropic" ];
    secrets.raw = "/run/secrets/raw";
    secretsRestartOnChange = true;
  };

  fencr.credentials = {
    anthropic = {
      secretFile = "/run/secrets/anthropic";
      guestEnv = "ANTHROPIC_API_KEY";
    };
    sbx-openrouter = {
      provider = "openrouter";
      header = "X-Custom";
      secretFile = "/run/secrets/openrouter";
    };
    opencode.secretCommand = [ "/host/token-provider" ];
    local = {
      upstream = "http://127.0.0.1:8764";
      domain = "local.fencr";
      secretFile = "/run/secrets/local";
    };
  };

  fencr.sandboxes.sealed = {
    credentials = [ "opencode" ];
    outbound = [
      "github.com"
      "*.github.com"
    ];
    diskBandwidth = 200;
    networkBandwidth = 50;
    discard = false;
  };

  system.stateVersion = "25.11";

  nixpkgs.hostPlatform = system;
}
