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
        lib.hasInfix "Match User fencr-jump-sbx" config.services.openssh.extraConfig
        && lib.hasInfix "PermitOpen 10.11.0.2:22" config.services.openssh.extraConfig
        && lib.hasInfix "Match User fencr-jump-sealed" config.services.openssh.extraConfig
        && lib.hasInfix "PermitOpen 10.11.1.2:22" config.services.openssh.extraConfig;
      message = "nixos module check: sshd_config does not enforce per-sandbox PermitOpen for jump accounts";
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
        && opens "sealed" == [ "10.11.1.2:22" ];
      message = "nixos module check: a jump account reaches something other than its own sandbox";
    }
    {
      assertion = guestConfig.networking.hosts."10.11.0.1" == [ "api.anthropic.com" ];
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
        && config.fencr.credentials.opencode.guestEnv == "OPENCODE_API_KEY"
        && lib.hasPrefix "fencr-" config.fencr.guestSystems.sealed.config.systemd.globalEnvironment.OPENCODE_API_KEY;
      message = "nixos module check: provider defaults did not apply";
    }
    {
      # firecracker refuses discard on Async
      assertion =
        let
          sealed = config.fencr.guestSystems.sealed.config.microvm.firecracker.extraConfig.drives;
          runner = guestConfig.microvm.firecracker.driveIoEngine;
        in
        (lib.last sealed).io_engine == runner && !(lib.last sealed ? discard);
      message = "nixos module check: discard on the state drive drifted";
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
        lib.elem "interface-name:tap-sbx" config.networking.networkmanager.unmanaged
        && lib.all (network: network.linkConfig.RequiredForOnline == "no") [
          config.systemd.network.networks."10-br-sbx"
          config.systemd.network.networks."11-tap-sbx"
        ];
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
