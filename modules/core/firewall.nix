{ lib, core, ... }:
let
  inherit (core)
    specialUseNetworks
    egressDnsPort
    egressTlsPort
    guestPortsOf
    forwardRules
    natRules
    redirectRules
    inputRules
    outputRules
    ;
  # `fencr status` sums these tags; a kind ending in blocked is a drop.
  # each kind gets one log+drop subchain so the match (including ct count and
  # the special-use address set) is evaluated once instead of twice
  tag = cfg: kind: "fencr:${cfg.name}:${kind}";
  drop = _cfg: match: kind: ''
    ${match} goto drop-${kind}
  '';
  dropChain = cfg: kind: ''
    chain drop-${kind} {
      limit rate 5/second log prefix "${tag cfg kind}: "
      counter drop comment "${tag cfg kind}"
    }
  '';
  dropKindsOf =
    cfg:
    [
      "spoof-blocked"
      "connections-blocked"
    ]
    ++ lib.optional cfg.dnsEgress "dns-blocked"
    ++ lib.optional cfg.internet "private-blocked"
    ++ lib.optional (!cfg.internet) "blocked"
    ++ lib.optional cfg.egress "local-blocked"
    ++ [
      "host-blocked"
      "guest-blocked"
    ];
  # every rule after this one keys on the interface, and the host's
  # reverse-path check may be loose: a guest sending as another sandbox's
  # address would get that sandbox's masquerade and replies
  spoofed = cfg: drop cfg ''iifname "${cfg.bridge}" ip saddr != ${cfg.ip}'' "spoof-blocked";
  # each chain counts its own, so the effective ceiling is up to twice this
  connectionCap =
    cfg:
    drop cfg ''iifname "${cfg.bridge}" ct state new ct count over ${toString cfg.maxConnections}''
      "connections-blocked";
in
{
  # what the guest reaches beyond the bridge
  forwardRules =
    cfg:
    let
      blocked = "{ ${lib.concatStringsSep ", " specialUseNetworks.v4} }";
    in
    ''
      iifname "${cfg.bridge}" meta nfproto ipv6 drop
    ''
    + spoofed cfg
    + connectionCap cfg
    + lib.concatMapStringsSep "\n" (
      destination:
      ''iifname "${cfg.bridge}" ip daddr ${destination.address} tcp dport ${toString destination.port} counter accept comment "${tag cfg "pin-${destination.address}-${toString destination.port}"}"''
    ) cfg.destinations
    + "\n"
    # the sandbox's own unit answers dns, so a query to a resolver out there is
    # the guest going around the cap and the journal, whether it meant to or
    # not: resolved falls back to public servers on its own. an explicit
    # destination grant above still reaches a resolver of the operator's
    # choosing, and this stops no encrypted dns, which is tls on 443
    + lib.optionalString cfg.dnsEgress (
      drop cfg ''iifname "${cfg.bridge}" meta l4proto { tcp, udp } th dport 53'' "dns-blocked"
    )
    + (
      if cfg.internet then
        drop cfg ''iifname "${cfg.bridge}" ip daddr ${blocked}'' "private-blocked"
        + ''
          iifname "${cfg.bridge}" counter accept comment "${tag cfg "internet"}"
        ''
      else
        drop cfg ''iifname "${cfg.bridge}"'' "blocked"
    )
    + ''
      oifname "${cfg.bridge}" ct state established,related accept
    '';

  natRules = cfg: ''
    ip saddr ${cfg.ip} oifname != "${cfg.bridge}" masquerade
  '';

  redirectRules =
    cfg:
    lib.optionalString cfg.dnsEgress ''
      iifname "${cfg.bridge}" ip daddr ${cfg.hostIp} udp dport 53 redirect to :${toString egressDnsPort}
    ''
    + lib.optionalString cfg.internet ''
      iifname "${cfg.bridge}" ip daddr ${cfg.hostIp} tcp dport 53 redirect to :${toString egressDnsPort}
    ''
    + lib.optionalString cfg.tlsEgress ''
      iifname "${cfg.bridge}" ip daddr ${cfg.hostIp} tcp dport 443 redirect to :${toString egressTlsPort}
    '';

  # what the guest reaches on the host itself. v6 is dropped first: the
  # host's own link-local multicast reflects off the bridge. only replies
  # pass on state: the guest's own packets meet the grants every time, so
  # a grant a rebuild removes also ends the connections opened under it
  inputRules =
    cfg:
    ''
      iifname "${cfg.bridge}" meta nfproto ipv6 drop
    ''
    + spoofed cfg
    + ''
      iifname "${cfg.bridge}" ct state established,related ct direction reply accept
    ''
    + connectionCap cfg
    # the egress unit listens on the bridge address, which the host itself
    # reaches over lo: the rules below scope the door to the bridge, so a
    # host process must be refused by name or it borrows the credentials
    + lib.optionalString cfg.egress (
      drop cfg
        ''iifname != "${cfg.bridge}" ip daddr ${cfg.hostIp} meta l4proto { tcp, udp } th dport { ${toString egressDnsPort}, ${toString egressTlsPort} }''
        "local-blocked"
    )
    # any address of the host's the guest can route to over the bridge, which
    # is every local one but loopback: the nat table redirects 443 on the
    # bridge address to the proxy, so scoping this rule there would leave
    # "host:443" matching nothing at all
    + lib.optionalString (cfg.hostPorts != [ ]) ''
      iifname "${cfg.bridge}" tcp dport { ${
        lib.concatMapStringsSep ", " toString cfg.hostPorts
      } } counter accept comment "${tag cfg "host"}"
    ''
    + lib.optionalString cfg.dnsEgress ''
      iifname "${cfg.bridge}" ip daddr ${cfg.hostIp} udp dport ${toString egressDnsPort} counter accept comment "${tag cfg "dns"}"
    ''
    + lib.optionalString cfg.internet ''
      iifname "${cfg.bridge}" ip daddr ${cfg.hostIp} tcp dport ${toString egressDnsPort} counter accept comment "${tag cfg "dns-tcp"}"
    ''
    + lib.optionalString cfg.tlsEgress ''
      iifname "${cfg.bridge}" ip daddr ${cfg.hostIp} tcp dport ${toString egressTlsPort} counter accept comment "${tag cfg "egress-tls"}"
    ''
    + drop cfg ''iifname "${cfg.bridge}"'' "host-blocked";

  # what the host may open toward the guest
  outputRules =
    cfg:
    let
      ports = guestPortsOf cfg;
    in
    ''
      oifname "${cfg.bridge}" meta nfproto ipv6 drop
      oifname "${cfg.bridge}" ct state established,related accept
    ''
    + lib.optionalString (ports != [ ]) ''
      oifname "${cfg.bridge}" ip daddr ${cfg.ip} tcp dport { ${
        lib.concatMapStringsSep ", " toString ports
      } } counter accept comment "${tag cfg "guest"}"
    ''
    + drop cfg ''oifname "${cfg.bridge}"'' "guest-blocked";

  # tables of their own so no host chain runs ahead of them, and one below
  # filter because a host chain at the same priority would tie
  firewallOf = cfg: {
    "fencr-${cfg.name}-nat" = {
      family = "ip";
      content = ''
        chain prerouting {
          type nat hook prerouting priority dstnat; policy accept;
          ${redirectRules cfg}
        }
        chain postrouting {
          type nat hook postrouting priority srcnat; policy accept;
          ${natRules cfg}
        }
      '';
    };
    "fencr-${cfg.name}" = {
      family = "inet";
      content = ''
        chain forward {
          type filter hook forward priority filter - 1; policy accept;
          ${forwardRules cfg}
          oifname "${cfg.bridge}" drop
        }
        chain input {
          type filter hook input priority filter - 1; policy accept;
          ${inputRules cfg}
        }
        chain output {
          type filter hook output priority filter - 1; policy accept;
          ${outputRules cfg}
        }
        ${lib.concatMapStrings (dropChain cfg) (dropKindsOf cfg)}
      '';
    };
  };
}
