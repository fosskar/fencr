_self: pkgs:

# Probes the builders in modules/core without a host. Nothing is built.
let
  inherit (pkgs) lib;
  core = import ../modules/core { inherit lib; };
  # every false fact is named, and all of them are reported at once; a fact
  # that throws still aborts evaluation, as any assert here does
  facts =
    subject: table:
    let
      broken = lib.attrNames (lib.filterAttrs (_: held: !held) table);
    in
    lib.assertMsg (broken == [ ]) "core check: ${subject}: ${lib.concatStringsSep "; " broken}";
  resolve =
    name: options:
    core.resolveInstance {
      inherit name;
      sshKeys = [ "ssh-ed25519 AAAA check" ];
      credentials = {
        api = {
          upstream = "https://api.example.com";
          domain = null;
          header = "Authorization";
          secretFile = "/run/secrets/api-token";
        };
        local = {
          upstream = "http://127.0.0.1:8764";
          domain = null;
          header = "Authorization";
          secretFile = "/run/secrets/local-token";
        };
        rotating = {
          upstream = "https://rotating.example.com";
          domain = null;
          header = "Authorization";
          secretFile = null;
          secretCommand = [
            "/bin/rbw"
            "get"
            "openrouter"
          ];
        };
      };
      inherit options;
    };
  resolved = resolve "sbx" {
    id = 0;
    outbound = [
      "github.com"
      "192.168.1.50:8123"
      "host:443"
    ];
    inbound = [ 33627 ];
    credentials = [ "api" ];
  };
  unknownCredential = resolve "sbx" {
    id = 0;
    credentials = [ "nope" ];
  };
  loopbackCredential = resolve "sbx" {
    id = 0;
    credentials = [ "local" ];
  };
  # outbound defaults to "internet", so a sandbox with no egress at all says so
  closed = resolve "sbx" {
    id = 0;
    outbound = [ ];
  };
  # a credential alone brings the egress proxy, but not its resolver
  keyed = resolve "keyed" {
    id = 2;
    outbound = [ ];
    credentials = [ "api" ];
  };
  cli = "/nix/store/cli";
  keyedUnits = core.hostUnits pkgs cli keyed;
  units = core.hostUnits pkgs cli resolved;
  longName = resolve "coding-agent-1" {
    id = 1;
    outbound = [ "internet" ];
  };
  samePort = resolve "sbx" {
    id = 0;
    inbound = [
      22100
      22100
    ];
  };
  tables = core.firewallOf resolved;
  filterTable = tables."fencr-sbx".content;
  natTable = tables."fencr-sbx-nat".content;
  rendered = filterTable + natTable;
  occurrences = needle: lib.length (lib.splitString needle rendered) - 1;
  check =
    label: actual: expected:
    lib.assertMsg (
      actual == expected
    ) "core check: ${label}: expected ${builtins.toJSON expected}, got ${builtins.toJSON actual}";
  invalidOutbound =
    entry: message:
    check "outbound ${builtins.toJSON entry} errors"
      (resolve "sbx" {
        id = 0;
        outbound = [ entry ];
      }).errors
      [ "sbx: outbound entry \"${entry}\": ${message}" ];
  outboundValue =
    entry: expected:
    check "outbound ${builtins.toJSON entry} value" (core.parseOutbound entry).value expected;
  outboundKind =
    entry: expected:
    check "outbound ${builtins.toJSON entry} kind" (core.parseOutbound entry).kind expected;
in
assert check "internet and domain grants"
  (resolve "sbx" {
    id = 0;
    outbound = [
      "internet"
      "github.com"
    ];
  }).errors
  [ "sbx: outbound cannot combine internet with domain grants" ];
assert (
  invalidOutbound "host" "host needs a port; expected host:<port>"
  && invalidOutbound "1.2.3.4" "an address needs a port"
  && invalidOutbound "example.123" "an address needs a port"
  && invalidOutbound "300.1.1.1:80" "octet out of range or written with a leading zero"
  && invalidOutbound "1.2.3:80" "expected a dotted-quad IPv4 address"
  && invalidOutbound "1.2.3.4/33:80" "prefix must be between 0 and 32, written without leading zeros"
  && invalidOutbound "1.2.3.4/24/1:80" "prefix must be between 0 and 32, written without leading zeros"
  &&
    lib.all
      (entry: invalidOutbound entry "port must be between 1 and 65535, written without leading zeros")
      [
        "host:0"
        "host:65536"
        "host:080"
        "host:00000000000000000000080"
        "host:no"
        "1.2.3.4:0"
        "1.2.3.4:65536"
        "1.2.3.4:no"
      ]
  && lib.all (entry: invalidOutbound entry "missing port") [
    "host:"
    "1.2.3.4:"
  ]
  && lib.all (entry: invalidOutbound entry "expected one colon separating the destination and port") [
    "host:8080:1"
    "1.2.3.4:80:1"
  ]
  && invalidOutbound "1.2.3.4/99999999999999999999:80" "prefix must be between 0 and 32, written without leading zeros"
  && invalidOutbound "99999999999999999999.1.1.1:80" "octet out of range or written with a leading zero"
  && invalidOutbound "010.001.002.003/08:080" "octet out of range or written with a leading zero"
  && invalidOutbound "0255.1.1.1:80" "octet out of range or written with a leading zero"
  && invalidOutbound "1.2.3.4/08:80" "prefix must be between 0 and 32, written without leading zeros"
  && invalidOutbound "localhost" ''"localhost": not a hostname pattern; expected "example.com" or "*.example.com"''
  && invalidOutbound "github.com:443" "expected host:<port> or <ipv4[/prefix]>:<port>; domains use TLS on 443 without a port"
);
assert check "internet with host and subnet grants"
  (resolve "sbx" {
    id = 0;
    outbound = [
      "internet"
      "host:8080"
      "192.168.20.0/24:1234"
    ];
  }).errors
  [ ];
assert (
  outboundValue "192.168.20.0/24:1234" {
    address = "192.168.20.0/24";
    port = 1234;
  }
  && outboundKind "example.host" "domain"
  && outboundKind "*.github.com" "domain"
  && outboundKind "0.0.0.0/0:1" "tcp"
  && outboundKind "255.255.255.255/32:65535" "tcp"
  && outboundKind "!gist.github.com" "deny"
  && outboundValue "!*.raw.github.com" "*.raw.github.com"
);
assert check "deny entries under a wildcard grant"
  (resolve "sbx" {
    id = 0;
    outbound = [
      "*.github.com"
      "github.com"
      "!gist.github.com"
      "!*.raw.github.com"
    ];
  }).denied
  [
    "gist.github.com"
    "*.raw.github.com"
  ];
assert check "deny entries no grant covers"
  (resolve "sbx" {
    id = 0;
    outbound = [
      "github.com"
      "!gist.github.com"
      "!github.com"
      "!*github.com"
    ];
  }).errors
  [
    "sbx: outbound entry \"!*github.com\": a deny entry names a domain pattern; \"*github.com\": a wildcard must be its own label (\"*.example.com\"); \"*example.com\" also matches evilexample.com"
    "sbx: outbound entry \"!github.com\" denies the whole grant \"github.com\""
    "sbx: outbound entry \"!gist.github.com\" denies nothing: no domain grant covers gist.github.com"
  ];
# the eval-time twin of covers() in pkgs/domain.go, which the egress unit and
# the command share; all three lower the pattern and the host before comparing
assert check "a grant in another case still covers a deny"
  (resolve "sbx" {
    id = 0;
    outbound = [
      "*.GitHub.com"
      "Example.com"
      "!gist.github.com"
      "!example.COM"
    ];
  }).errors
  [
    "sbx: outbound entry \"!example.COM\" denies the whole grant \"example.COM\""
  ];
assert check "deny entry with internet"
  (resolve "sbx" {
    id = 0;
    outbound = [
      "internet"
      "!gist.github.com"
    ];
  }).errors
  [
    "sbx: outbound entry \"!gist.github.com\" denies nothing: no domain grant covers gist.github.com"
  ];
assert lib.assertMsg (
  !(builtins.tryEval (
    builtins.deepSeq
      (lib.evalModules {
        modules = [
          ../modules/options.nix
          {
            fencr.sandboxes.sbx = {
              id = 0;
              inbound = [ "9119" ];
            };
          }
        ];
      }).config.fencr.sandboxes.sbx.inbound
      true
  )).success
) "core check: inbound accepted a string port";
assert lib.assertMsg (resolved.cid == 3) "core check: wrong cid";
assert lib.assertMsg (resolved.ip == "10.11.0.2") "core check: wrong guest address";
assert lib.assertMsg (resolved.inbound == [ 33627 ]) "core check: inbound was not resolved";
assert lib.assertMsg (
  resolved.memoryMax == "4608M"
  &&
    (resolve "sbx" {
      id = 0;
      mem = 8192;
    }).memoryMax == "8704M"
  &&
    (resolve "sbx" {
      id = 0;
      memoryMax = "1G";
    }).memoryMax == "1G"
) "core check: the unit's cap does not follow the guest's memory";
assert lib.assertMsg (
  let
    cap = ''iifname "br-sbx" ct state new ct count over 2048 counter drop comment "fencr:sbx:connections-blocked"'';
    capped = resolve "sbx" {
      id = 0;
      maxConnections = 16;
      diskBandwidth = 200;
      networkBandwidth = 50;
      discard = false;
    };
  in
  lib.hasInfix cap (core.forwardRules resolved)
  && lib.hasInfix cap (core.inputRules resolved)
  && lib.hasInfix "ct count over 16 " (core.forwardRules capped)
  && resolved.diskBandwidth == null
  && resolved.networkBandwidth == null
  && capped.diskBandwidth == 200
  && capped.networkBandwidth == 50
  && resolved.discard
  && !capped.discard
) "core check: the resource caps are not rendered";
# the sandbox's own unit is the guest's resolver either way: it answers with the
# bridge address where there is a name to judge, and relays to the host's
# stub where there is not. a sandbox with no grant at all resolves nothing
assert lib.assertMsg (
  resolved.egress
  && resolved.dnsEgress
  && resolved.dns == "10.11.0.1"
  && (builtins.fromJSON (core.egressConfig resolved)).resolver == ""
  && longName.egress
  && longName.dnsEgress
  && longName.internet
  && longName.dns == "10.11.1.1"
  && (builtins.fromJSON (core.egressConfig longName)).resolver == "127.0.0.53:53"
  # the default is "internet", so closing a sandbox is an explicit empty list
  && (resolve "sbx" { id = 0; }).internet
  && !closed.egress
  && !closed.dnsEgress
  && closed.dns == null
) "core check: the sandbox's unit is not the guest's resolver";
# IPAddressAllow carries the sandbox's own /26 so the guest stays reachable, and
# that beats the /8 in IPAddressDeny, so the unit is told to refuse a granted
# name that resolves onto its own bridge or guest
assert lib.assertMsg (
  (builtins.fromJSON (core.egressConfig resolved)).blocked == [ "10.11.0.0/26" ]
  && (builtins.fromJSON (core.egressConfig longName)).blocked == [ "10.11.1.0/26" ]
) "core check: the egress unit may dial its own subnet";
# one rule for the name every derived name is built from: the charset an
# interface, a unit and a user all carry, and the length "tap-" leaves
assert lib.assertMsg (
  longName.errors == [
    "sandbox name \"coding-agent-1\": letters, digits, \"_\" and \"-\", at most 11 of them, since \"tap-coding-agent-1\" must fit IFNAMSIZ"
  ]
  &&
    (resolve "my.sandbox" { id = 0; }).errors == [
      "sandbox name \"my.sandbox\": letters, digits, \"_\" and \"-\", at most 11 of them, since \"tap-my.sandbox\" must fit IFNAMSIZ"
    ]
  && (resolve "sbx" { id = 0; }).errors == [ ]
) "core check: a sandbox name the derived names cannot carry";
# the guest's 53 is redirected to the unit's own port, and only that port is
# admitted: resolved is never reachable from the bridge
assert lib.assertMsg (
  lib.hasInfix
    ''ip daddr 10.11.1.1 udp dport 33053 counter accept comment "fencr:coding-agent-1:dns"''
    (core.firewallOf longName)."fencr-coding-agent-1".content
  &&
    lib.hasInfix "ip daddr 10.11.1.1 udp dport 53 redirect to :33053"
      (core.firewallOf longName)."fencr-coding-agent-1-nat".content
  &&
    lib.hasInfix "ip daddr 10.11.1.1 tcp dport 53 redirect to :33053"
      (core.firewallOf longName)."fencr-coding-agent-1-nat".content
  && !lib.hasInfix "dport 53 counter accept" (core.firewallOf longName)."fencr-coding-agent-1".content
  && !lib.hasInfix "dport 53 counter accept" filterTable
) "core check: the guest can still reach resolved on the bridge";
# every later rule keys on the interface, so the guest may only send as itself
assert lib.assertMsg (lib.all
  (
    chain:
    lib.hasInfix ''iifname "br-sbx" ip saddr != 10.11.0.2 counter drop comment "fencr:sbx:spoof-blocked"'' chain
  )
  [
    (core.forwardRules resolved)
    (core.inputRules resolved)
  ]
) "core check: the guest may send as another address";
# a connection the guest opened is judged by the grants on every packet, so
# revoking a host port ends it rather than only refusing new ones
assert lib.assertMsg (
  lib.hasInfix ''iifname "br-sbx" ct state established,related ct direction reply accept''
    (core.firewallOf resolved)."fencr-sbx".content
  && !lib.hasInfix ''iifname "br-sbx" ct state established,related accept''
    (core.firewallOf resolved)."fencr-sbx".content
) "core check: an established guest connection outlives its grant";
# pid 1 binds exactly the doors the unit serves and the firewall redirects
# to, so no host user can hold one of them: tcp dns only where it relays,
# tls only where there is a name to judge
assert facts "egress doors" {
  "a domain sandbox's socket carries udp dns and tls" =
    units.sockets."fencr-sbx-egress".socketConfig == {
      ListenDatagram = [ "10.11.0.1:33053" ];
      ListenStream = [ "10.11.0.1:33443" ];
      FreeBind = true;
    };
  "an internet sandbox's socket carries udp and tcp dns" =
    (core.hostUnits pkgs cli longName).sockets."fencr-coding-agent-1-egress".socketConfig == {
      ListenDatagram = [ "10.11.1.1:33053" ];
      ListenStream = [ "10.11.1.1:33053" ];
      FreeBind = true;
    };
  "a credential-only sandbox's socket carries tls alone" =
    keyedUnits.sockets."fencr-keyed-egress".socketConfig == {
      ListenDatagram = [ ];
      ListenStream = [ "10.11.2.1:33443" ];
      FreeBind = true;
    };
  "a sandbox with no egress has no socket" =
    !((core.hostUnits pkgs cli closed).sockets ? "fencr-sbx-egress");
  "a domain sandbox's tcp 53 is not redirected" =
    !lib.hasInfix "tcp dport 53 redirect" (core.firewallOf resolved)."fencr-sbx-nat".content;
  "a domain sandbox's tcp dns port is not accepted" =
    !lib.hasInfix "dns-tcp" (core.firewallOf resolved)."fencr-sbx".content;
  "an internet sandbox's 443 is not redirected" =
    !lib.hasInfix "tcp dport 443 redirect"
      (core.firewallOf longName)."fencr-coding-agent-1-nat".content;
  "an internet sandbox's tls port is not accepted" =
    !lib.hasInfix "egress-tls" (core.firewallOf longName)."fencr-coding-agent-1".content;
};
# a resolver out on the internet is refused, so the sandbox's own unit is the one
# road for plain dns; an explicit destination grant is accepted before the
# drop, and a sandbox the unit does not resolve for keeps its dns as it was
assert lib.assertMsg (
  let
    pinned = resolve "sbx" {
      id = 0;
      outbound = [
        "internet"
        "192.168.10.5:53"
      ];
    };
    order = core.forwardRules pinned;
    accepted = ''ip daddr 192.168.10.5 tcp dport 53 counter accept comment "fencr:sbx:pin-192.168.10.5-53"'';
    dropped = ''meta l4proto { tcp, udp } th dport 53 counter drop comment "fencr:sbx:dns-blocked"'';
  in
  lib.hasInfix "dns-blocked" (core.forwardRules longName)
  && lib.hasInfix dropped order
  && lib.hasInfix accepted order
  && lib.strings.hasInfix accepted (lib.head (lib.splitString dropped order))
  && !lib.hasInfix "dns-blocked" (core.forwardRules closed)
) "core check: a public resolver is still reachable from the guest";
assert lib.assertMsg (
  samePort.errors == [ "sbx: inbound port 22100 declared twice" ]
) "core check: repeated inbound port accepted";
assert lib.assertMsg (
  core.hostErrors {
    first = resolved;
    second = resolved;
  } == [ "instance id 0 is shared by first, second; set id on one of them" ]
) "core check: duplicate instance id accepted";
assert lib.assertMsg (
  core.nameErrors [
    {
      owner = "sandbox dev";
      names = core.namesOf "dev";
    }
    {
      owner = "sandbox dev-secrets";
      names = core.namesOf "dev-secrets";
    }
    {
      owner = "credential gh";
      names = [ (core.secretUnitOf "gh") ];
    }
    {
      owner = "sandbox secret-gh";
      names = core.namesOf "secret-gh";
    }
  ] == [
    "sandbox dev and sandbox dev-secrets derive fencr-dev-secrets; rename one"
    "credential gh and sandbox secret-gh derive fencr-secret-gh; rename one"
  ]
) "core check: a sandbox took another part's derived name";
assert lib.assertMsg (
  core.nameErrors [
    {
      owner = "sandbox dev";
      names = core.namesOf "dev";
    }
    {
      owner = "sandbox dev2";
      names = core.namesOf "dev2";
    }
  ] == [ ]
) "core check: distinct sandboxes reported as sharing a name";
assert lib.assertMsg (
  let
    rotating = resolve "rot" {
      id = 3;
      credentials = [ "rotating" ];
    };
  in
  (core.hostUnits pkgs cli rotating).services.fencr-rot-egress.restartTriggers == [
    "/bin/rbw get openrouter"
  ]
  && keyedUnits.services.fencr-keyed-egress.restartTriggers == [ ]
) "core check: a changed secretCommand does not restart the egress unit";
assert lib.assertMsg (
  let
    names = [
      "zed"
      "alpha"
      "mid"
    ];
    last = resolve "zed" { id = core.idOf names "zed"; };
    top = resolve "top" { id = 255; };
  in
  core.idOf names "alpha" == 0
  && core.idOf names "mid" == 1
  && last.id == 2
  && last.ip == "10.11.2.2"
  && last.mac == "02:00:00:00:20:02"
  && top.mac == "02:00:00:00:20:ff"
  && top.cid == 258
) "core check: id from name order";
assert lib.assertMsg (
  builtins.attrNames (core.guestOf resolved) == [
    "bridge"
    "cid"
    "credentialDomains"
    "credentialEnv"
    "credentialPlaceholders"
    "discard"
    "diskBandwidth"
    "dns"
    "hostIp"
    "inbound"
    "ip"
    "mac"
    "mcp"
    "mem"
    "name"
    "networkBandwidth"
    "secretNames"
    "sshKeys"
    "stateSize"
    "tap"
    "vcpu"
  ]
) "core check: guest contract drifted";
assert lib.assertMsg (lib.all (
  net:
  lib.hasInfix net (
    lib.concatStrings (lib.mapAttrsToList (_: table: table.content) (core.firewallOf longName))
  )
) core.specialUseNetworks.v4) "core check: open egress does not block every special-use range";
assert lib.assertMsg (
  !(units.services."fencr-sbx-egress".serviceConfig ? AmbientCapabilities)
  &&
    lib.hasPrefix "${core.egressBin pkgs}/bin/fencr-egress "
      units.services."fencr-sbx-egress".serviceConfig.ExecStart
  &&
    units.services."fencr-sbx-egress".serviceConfig.IPAddressAllow == [
      "127.0.0.1/32"
      "127.0.0.53/32"
      "10.11.0.0/26"
    ]
  && !lib.elem "0.0.0.0/0" units.services."fencr-sbx-egress".serviceConfig.IPAddressAllow
  && occurrences ''iifname "br-sbx" tcp dport { 443 } counter accept comment "fencr:sbx:host"'' == 1
  &&
    occurrences ''iifname "br-sbx" ip daddr 192.168.1.50 tcp dport 8123 counter accept comment "fencr:sbx:pin-192.168.1.50-8123"''
    == 1
  && occurrences "ip daddr 10.11.0.1 udp dport 53 redirect to :33053" == 1
  && occurrences "ip daddr 10.11.0.1 tcp dport 443 redirect to :33443" == 1
  && occurrences ''ip daddr 10.11.0.1 udp dport 33053 counter accept comment "fencr:sbx:dns"'' == 1
  &&
    occurrences ''ip daddr 10.11.0.1 tcp dport 33443 counter accept comment "fencr:sbx:egress-tls"''
    == 1
) "unit check: the egress unit is not the sandbox's road out";
# the host reaches the bridge address over lo, where no bridge-scoped rule
# runs: a host process must be refused by name or it borrows the credentials
assert lib.assertMsg (
  let
    local = ''iifname != "br-sbx" ip daddr 10.11.0.1 meta l4proto { tcp, udp } th dport { 33053, 33443 } counter drop comment "fencr:sbx:local-blocked"'';
  in
  lib.hasInfix local (core.inputRules resolved)
  && !lib.hasInfix "local-blocked" (
    core.inputRules (
      resolve "sealed" {
        id = 1;
        outbound = [ ];
      }
    )
  )
) "core check: a host process reaches the sandbox's egress unit";
assert lib.assertMsg (
  units.services."fencr-sbx-egress".serviceConfig.SystemCallFilter == [
    "@system-service"
    "~@privileged"
    "~@resources"
  ]
  && !((core.microvmService pkgs cli resolved "/nix/store/runner").serviceConfig ? SystemCallFilter)
) "core check: syscall filter drifted";
# the unit's own user, no capabilities, and the empty root the jailer builds
assert lib.assertMsg (
  let
    sandbox = (core.microvmService pkgs cli resolved "/nix/store/runner").serviceConfig;
  in
  sandbox.User == "fencr-sbx"
  && sandbox.StandardOutput == "null"
  && sandbox.StandardError == "journal"
  && sandbox.CapabilityBoundingSet == ""
  && sandbox.RestrictSUIDSGID
  && sandbox.PrivateIPC
  && sandbox.TemporaryFileSystem == "/:ro"
  && sandbox.BindReadOnlyPaths == [ "/nix/store" ]
  &&
    sandbox.BindPaths == [
      "/run/fencr-sbx"
      "/var/lib/fencr-sandboxes/sbx"
    ]
  && sandbox.ProtectProc == "invisible"
  && sandbox.ProcSubset == "pid"
  && !(sandbox ? ProtectSystem)
  && !(sandbox ? ProtectHome)
  && sandbox.DevicePolicy == "closed"
  && sandbox.IPAddressDeny == "any"
) "core check: microvm unit drifted";
# systemd runs the stop script after a firecracker that exited or was killed
# too, without $MAINPID, and the wait would spin until the stop timeout
assert lib.assertMsg (lib.hasInfix ''[ -n "''${MAINPID:-}" ] || exit 0'' (
  builtins.readFile (core.microvmService pkgs cli resolved "/nix/store/runner").serviceConfig.ExecStop
)) "core check: the stop script waits for a firecracker that is gone";
assert lib.assertMsg (
  occurrences "priority filter - 1;" == 3
  && occurrences ''iifname "br-sbx" meta nfproto ipv6 drop'' == 2
  && occurrences ''oifname "br-sbx" meta nfproto ipv6 drop'' == 1
) "core check: chain priority or v6 drop drifted";
assert lib.assertMsg (
  unknownCredential.errors == [ "sbx: credential \"nope\" is not declared in fencr.credentials" ]
) "core check: unknown credential accepted";
assert lib.assertMsg (
  (core.resolveInstance {
    name = "sbx";
    credentials = lib.genAttrs [ "ca.key" "api:key" ] (credentialName: {
      upstream = "https://api.example.com";
      domain = "${lib.replaceStrings [ ":" ] [ "-" ] credentialName}.example.com";
      header = "Authorization";
      secretFile = "/run/secrets/api-token";
    });
    options = {
      id = 0;
      credentials = [
        "ca.key"
        "api:key"
      ];
      secrets."fencr-ca.crt" = "/run/secrets/raw";
    };
  }).errors == [
    "sbx: credential name \"api:key\" contains characters unsupported by systemd credentials"
    "sbx: credential name \"ca.key\" is reserved for the authority"
  ]
) "core check: a name the authority uses was accepted";
# the authority no longer lands among the secrets, so the name is free again
assert lib.assertMsg (
  resolved.credentialDomains == [ "api.example.com" ]
  &&
    loopbackCredential.errors == [
      "sbx: credential \"local\" needs fencr.credentials.local.domain: its upstream \"http://127.0.0.1:8764\" names no host a sandbox could call"
    ]
) "core check: credential domain drifted";
assert lib.assertMsg (
  keyed.egress
  && !keyed.dnsEgress
  && keyed.dns == null
  && keyedUnits.services ? "fencr-keyed-egress"
  && !(keyedUnits.services ? "fencr-keyed-credentials")
  &&
    keyedUnits.services."fencr-keyed-egress".requires == [
      "fencr-keyed-egress.socket"
      "fencr-keyed-ca.service"
    ]
  # the authority travels with the credentials; a sandbox declaring no secrets
  # gets none of the raw-secrets pipeline
  && keyedUnits.sockets ? "fencr-keyed-trust"
  && !(keyedUnits.sockets ? "fencr-keyed-secrets")
  && !(keyedUnits.services ? "fencr-keyed-secrets@")
  &&
    keyedUnits.services."fencr-keyed-trust@".serviceConfig.LoadCredential == [
      "ca.crt:/var/lib/fencr/ca/keyed/root.crt"
    ]
  &&
    lib.hasInfix ''ip daddr 10.11.2.1 tcp dport 33443 counter accept comment "fencr:keyed:egress-tls"''
      (core.firewallOf keyed)."fencr-keyed".content
  && !lib.hasInfix "egress-dns" (core.firewallOf keyed)."fencr-keyed".content
  && lib.hasInfix "tcp dport 443 redirect to :33443" (core.firewallOf keyed)."fencr-keyed-nat".content
  && !lib.hasInfix "udp dport 53 redirect" (core.firewallOf keyed)."fencr-keyed-nat".content
) "core check: a credential alone does not bring the interception path";
assert lib.assertMsg (
  # this sandbox holds a credential and declares no secrets, so it gets the
  # authority's socket and none of the raw-secrets pipeline
  builtins.attrNames units.sockets == [
    "fencr-sbx-egress"
    "fencr-sbx-trust"
  ]
  && units.sockets."fencr-sbx-trust".socketConfig.ListenStream == "/run/fencr-sbx/vsock_6"
  && !(units.sockets."fencr-sbx-trust".socketConfig ? SocketUser)
  && units.sockets."fencr-sbx-trust".socketConfig.SocketMode == "0666"
  &&
    builtins.attrNames
      (core.hostUnits pkgs cli (
        resolve "sbx" {
          id = 0;
          credentials = [ "api" ];
          secrets.raw = "/run/secrets/raw";
        }
      )).sockets == [
      "fencr-sbx-egress"
      "fencr-sbx-secrets"
      "fencr-sbx-trust"
    ]
) "unit check: host sockets drifted";
assert lib.assertMsg (
  units.services."fencr-sbx-trust@".after == [
    "fencr-sbx.service"
    "fencr-sbx-ca.service"
  ]
  && units.services."fencr-sbx-trust@".requisite == [ "fencr-sbx.service" ]
  && units.services."fencr-sbx-trust@".partOf == [ "fencr-sbx.service" ]
  && units.services."fencr-sbx-trust@".serviceConfig.DynamicUser
  # a relay serves one feature: the secrets one carries no authority
  &&
    (core.hostUnits pkgs cli (
      resolve "sbx" {
        id = 0;
        credentials = [ "api" ];
        secrets.raw = "/run/secrets/raw";
      }
    )).services."fencr-sbx-secrets@".serviceConfig.LoadCredential == [ "raw:/run/secrets/raw" ]
  # armed by the guest's start only, never by a switch
  && !(
    (core.hostUnits pkgs cli (
      resolve "sbx" {
        id = 0;
        secrets.raw = "/run/secrets/raw";
      }
    )).sockets."fencr-sbx-secrets"
      ? wantedBy
  )
  && !(units.sockets."fencr-sbx-trust" ? wantedBy)
) "unit check: the relays drifted";
# a rewritten raw secret restarts its sandbox, and only where asked
assert lib.assertMsg (
  let
    pathsOf = options: (core.hostUnits pkgs cli (resolve "sbx" ({ id = 0; } // options))).paths;
    watched = core.hostUnits pkgs cli (
      resolve "sbx" {
        id = 0;
        secrets.raw = "/run/secrets/raw";
        secretsRestartOnChange = true;
      }
    );
  in
  watched.paths.fencr-sbx-secrets-reload.pathConfig == {
    PathModified = [ "/run/secrets/raw" ];
  }
  && watched.paths.fencr-sbx-secrets-reload.wantedBy == [ "multi-user.target" ]
  && lib.hasSuffix "systemctl try-restart fencr-sbx.service" watched.services.fencr-sbx-secrets-reload.serviceConfig.ExecStart
  && pathsOf { secrets.raw = "/run/secrets/raw"; } == { }
  && pathsOf { secretsRestartOnChange = true; } == { }
) "unit check: a rewritten raw secret does not restart its sandbox";
# a missing source would fail the relay after the guest booted, and the guest
# would read an empty stream instead of its secrets
assert lib.assertMsg (
  (core.microvmService pkgs cli (resolve "sbx" {
    id = 0;
    secrets.raw = "/run/secrets/raw";
  }) "/run/x").unitConfig.AssertPathExists == [ "/run/secrets/raw" ]
  && (core.microvmService pkgs cli resolved "/run/x").unitConfig.AssertPathExists == [ ]
) "unit check: a missing raw secret source does not stop the sandbox";
assert lib.assertMsg (
  occurrences ''oifname "br-sbx" ip daddr 10.11.0.2 tcp dport { 22, 33627 } counter accept comment "fencr:sbx:guest"''
  == 1
  && occurrences ''oifname "br-sbx" counter drop comment "fencr:sbx:guest-blocked"'' == 1
) "core check: the host is not held to the guest's sshd and exposed ports";
# the placeholder: stable for a sandbox and credential, different per sandbox, in the
# guest's environment only where guestEnv names a variable
assert lib.assertMsg (
  let
    placeholder = core.placeholderOf "sbx" "api";
    substituting = resolved // {
      credentials = map (
        credential: credential // { substitutePlaceholder = true; }
      ) resolved.credentials;
    };
  in
  lib.hasPrefix "fencr-" placeholder
  && placeholder == core.placeholderOf "sbx" "api"
  && placeholder != core.placeholderOf "other" "api"
  && placeholder != core.placeholderOf "sbx" "other"
  && resolved.credentialPlaceholders == { api = placeholder; }
  && resolved.credentialEnv == { }
  # the proxy holds the placeholder either way, to put back what an upstream
  # echoes; the uri and body pass is what a credential has to ask for
  &&
    (lib.head (builtins.fromJSON (core.egressConfig resolved)).credentials).placeholder == placeholder
  && !(lib.head (builtins.fromJSON (core.egressConfig resolved)).credentials).substitute
  && (lib.head (builtins.fromJSON (core.egressConfig substituting)).credentials).substitute
) "unit check: the credential placeholder drifted";
# a rotated secretFile reaches the proxies: one watcher for the host, and
# none at all where no credential is granted
assert lib.assertMsg (
  let
    reload = core.reloadUnits pkgs {
      inherit keyed;
      sbx = resolved;
      sealed = resolve "sealed" { id = 1; };
    };
  in
  reload.paths.fencr-credentials-reload.pathConfig == {
    PathModified = [ "/run/secrets/api-token" ];
  }
  && lib.hasSuffix "systemctl try-restart fencr-keyed-egress.service fencr-sbx-egress.service" reload.services.fencr-credentials-reload.serviceConfig.ExecStart
  && core.reloadUnits pkgs { sealed = resolve "sealed" { id = 1; }; } == { }
) "unit check: a rotated credential file does not reach the proxies";
# one unit holds both, so it needs no runtime directory for a socket and no
# group to share one
assert lib.assertMsg (
  !(units.services."fencr-sbx-egress".serviceConfig ? RuntimeDirectory)
  && !(units.services."fencr-sbx-egress".serviceConfig ? Group)
  && !(units.services ? "fencr-sbx-credentials")
  &&
    units.services."fencr-sbx-egress".requires == [
      "fencr-sbx-egress.socket"
      "fencr-sbx-ca.service"
    ]
  &&
    units.services."fencr-sbx-egress".serviceConfig.LoadCredential == [
      "api:/run/secrets/api-token"
      "ca.crt:/var/lib/fencr/ca/sbx/root.crt"
      "ca.key:/var/lib/fencr/ca/sbx/root.key"
    ]
) "unit check: the egress unit still carries a credential socket";
assert lib.assertMsg (
  let
    config = builtins.fromJSON (
      core.egressConfig (
        resolved
        // {
          credentials = resolved.credentials ++ [
            {
              name = "second";
              domain = "second.example.com";
              upstream = "http://127.0.0.1:1";
              placeholder = "fencr-second-placeholder";
              header = "x-key";
            }
          ];
        }
      )
    );
  in
  config.bridge == "10.11.0.1"
  && config.dnsPort == 33053
  && config.tlsPort == 33443
  &&
    map (credential: credential.domain) config.credentials == [
      "api.example.com"
      "second.example.com"
    ]
  &&
    (lib.head config.credentials) == {
      name = "api";
      domain = "api.example.com";
      upstream = "https://api.example.com";
      header = "Authorization";
      placeholder = core.placeholderOf "sbx" "api";
      substitute = false;
      bearer = false;
      allow = [ ];
      pathHeaders = [ ];
    }
  && (lib.last config.credentials).header == "x-key"
  && !lib.hasInfix "secret" (core.egressConfig resolved)
) "unit check: the egress config drifted";
assert lib.assertMsg (
  let
    # two keys on one domain, told apart by path
    credential = name: path: {
      provider = null;
      upstream = "https://shared.example";
      header = "Authorization";
      domain = null;
      secretFile = "/run/secrets/${name}";
      guestEnv = "${lib.toUpper name}_KEY";
      allow = [ "* ${path}" ];
    };
    credentials = {
      first = credential "first" "/first/*";
      second = credential "second" "/second/*";
    };
    resolveShared =
      credentials:
      core.resolveInstance {
        name = "shared";
        inherit credentials;
        options = {
          id = 0;
          credentials = builtins.attrNames credentials;
        };
      };
    shared = resolveShared credentials;
    rendered = (builtins.fromJSON (core.egressConfig shared)).credentials;
    unscoped = resolveShared (
      credentials
      // {
        first = credentials.first // {
          allow = [ ];
        };
      }
    );
  in
  shared.errors == [ ]
  && shared.credentialEnv.FIRST_KEY == core.placeholderOf "shared" "first"
  && shared.credentialEnv.SECOND_KEY == core.placeholderOf "shared" "second"
  &&
    map (credential: credential.allow) rendered == [
      [
        {
          methods = [ ];
          path = "/first/*";
        }
      ]
      [
        {
          methods = [ ];
          path = "/second/*";
        }
      ]
    ]
  &&
    unscoped.errors == [
      "shared: credential \"first\" shares domain shared.example and needs non-empty allow entries"
    ]
) "core check: shared-domain credentials drifted";
# the presets name the variable their provider's own tools read
assert lib.assertMsg (
  lib.mapAttrs (_: provider: provider.guestEnv or null) core.providers == {
    anthropic = "ANTHROPIC_API_KEY";
    openai = "OPENAI_API_KEY";
    openrouter = "OPENROUTER_API_KEY";
    opencode = "OPENCODE_API_KEY";
    gemini = "GEMINI_API_KEY";
    github = "GITHUB_TOKEN";
  }
) "core check: a preset's guestEnv drifted";
# two placeholders cannot share one variable
assert lib.assertMsg (
  let
    credential = name: {
      inherit name;
      provider = "anthropic";
      upstream = "https://api.anthropic.com";
      domain = null;
      header = "x-api-key";
      secretFile = "/run/secrets/${name}";
      guestEnv = "ANTHROPIC_API_KEY";
      allow = [ "POST /v1/${name}" ];
    };
  in
  (core.resolveInstance {
    name = "twice";
    credentials = {
      first = credential "first";
      second = credential "second";
    };
    options = {
      id = 0;
      credentials = [
        "first"
        "second"
      ];
    };
  }).errors == [
    "twice: credentials first and second both set guestEnv ANTHROPIC_API_KEY; set another guestEnv on one of them"
  ]
) "core check: two credentials set one guestEnv";
# a preset restricts nothing; which endpoints a sandbox calls is allow's
assert lib.assertMsg (
  !lib.any (provider: provider ? allow) (lib.attrValues core.providers)
) "core check: a provider preset restricts its api";
assert lib.assertMsg (
  let
    bearerFor =
      provider: header:
      (lib.head
        (builtins.fromJSON (
          core.egressConfig (
            resolved
            // {
              credentials = [ ((lib.head resolved.credentials) // { inherit provider header; }) ];
            }
          )
        )).credentials
      ).bearer;
  in
  lib.all (provider: bearerFor provider "Authorization") [
    "openai"
    "openrouter"
    "opencode"
  ]
  && !(bearerFor "anthropic" "x-api-key")
  && !(bearerFor "anthropic" "Authorization")
  && !(bearerFor "openai" "X-Custom")
  && !(bearerFor null "Authorization")
) "core check: provider header formatting drifted";
# opencode's messages api takes x-api-key; a header the credential names
# itself replaces the preset's choice
assert lib.assertMsg (
  let
    pathHeadersFor =
      provider: header:
      (lib.head
        (builtins.fromJSON (
          core.egressConfig (
            resolved
            // {
              credentials = [ ((lib.head resolved.credentials) // { inherit provider header; }) ];
            }
          )
        )).credentials
      ).pathHeaders;
  in
  pathHeadersFor "opencode" "Authorization" == [
    {
      path = "/zen/v1/messages";
      header = "x-api-key";
    }
    {
      path = "/zen/v1/messages/*";
      header = "x-api-key";
    }
    {
      path = "/zen/go/v1/messages";
      header = "x-api-key";
    }
    {
      path = "/zen/go/v1/messages/*";
      header = "x-api-key";
    }
  ]
  && pathHeadersFor "opencode" "X-Custom" == [ ]
  && pathHeadersFor "openai" "Authorization" == [ ]
  && pathHeadersFor null "Authorization" == [ ]
) "core check: opencode's messages header drifted";
# allow entries reach the proxy as methods and a path; "*" on either side
# means no condition
assert lib.assertMsg (
  let
    config = builtins.fromJSON (
      core.egressConfig (
        resolved
        // {
          credentials = [
            {
              name = "gh";
              domain = "api.github.com";
              upstream = "https://api.github.com";
              placeholder = "fencr-gh-placeholder";
              header = "Authorization";
              allow = [
                "GET,HEAD *"
                "POST /repos/*/pulls"
                "* /user"
              ];
            }
          ];
        }
      )
    );
  in
  (lib.head config.credentials).allow == [
    {
      methods = [
        "GET"
        "HEAD"
      ];
      path = "";
    }
    {
      methods = [ "POST" ];
      path = "/repos/*/pulls";
    }
    {
      methods = [ ];
      path = "/user";
    }
  ]
  &&
    (core.parseAllow "GET /x") == {
      methods = [ "GET" ];
      path = "/x";
      error = null;
    }
  &&
    (core.parseAllow "get /x").error
    == "\"get /x\": methods are upper-case names separated by commas, or \"*\""
  && (core.parseAllow "GET x").error == "\"GET x\": the path starts with \"/\", or is \"*\""
  && (core.parseAllow "GET").error == "\"GET\": expected \"<methods> <path>\""
  &&
    (core.resolveInstance {
      name = "sbx";
      credentials.api = {
        upstream = "https://api.example.com";
        domain = null;
        header = "Authorization";
        secretFile = "/run/secrets/api-token";
        allow = [ "GET" ];
      };
      options = {
        id = 0;
        credentials = [ "api" ];
      };
    }).errors == [ "sbx: credential \"api\": allow entry \"GET\": expected \"<methods> <path>\"" ]
) "unit check: credential allow entries are not rendered or validated";
# one fact per message: a group of fifteen conjuncts named only itself, so a
# changed flag in the script said "checkpoints are not wired" and nothing more
assert facts "checkpoint" (
  let
    template = units.services."fencr-sbx-checkpoint@".serviceConfig;
    hourly = resolve "sbx" {
      id = 0;
      checkpoints.interval = "hourly";
      checkpoints.keep = 3;
    };
    timed = core.hostUnits pkgs cli hourly;
    silent = core.microvmService pkgs cli (resolve "sbx" {
      id = 0;
      checkpoints.onStop = false;
    }) "/run/x";
  in
  {
    "the copy runs as the sandbox's user" = template.User == "fencr-sbx";
    "the copy runs in the sandbox unit's empty root" =
      template.TemporaryFileSystem == "/:ro"
      && lib.elem "/var/lib/fencr-sandboxes/sbx" template.BindPaths;
    "the copy reaches nothing but a unix socket" = template.RestrictAddressFamilies == [ "AF_UNIX" ];
    "the template takes the checkpoint name" = lib.hasSuffix " %i" template.ExecStart;
    "the copy is the command's work, not a script of its own" =
      lib.hasPrefix "/nix/store/cli/bin/fencr write-checkpoint sbx " template.ExecStart;
    "no interval means no timer" = !(units.timers ? fencr-sbx-checkpoint);
    "an interval becomes a timer for the template" =
      timed.timers.fencr-sbx-checkpoint.timerConfig == {
        OnCalendar = "hourly";
        Unit = "fencr-sbx-checkpoint@timer.service";
      };
    "a clean stop leaves a checkpoint" =
      lib.any (lib.hasSuffix " stop")
        (core.microvmService pkgs cli resolved "/run/x").serviceConfig.ExecStopPost;
    "onStop = false leaves none" = silent.serviceConfig.ExecStopPost == [ ];
  }
);
# firecracker's overwatcher: a probe as the sandbox's user, a kill as root
assert facts "watch" (
  let
    service = units.services.fencr-sbx-watch;
    killer = units.services.fencr-sbx-watch-kill;
    probe = builtins.readFile service.serviceConfig.ExecStart;
    kill = builtins.readFile killer.serviceConfig.ExecStart;
  in
  {
    "the probe runs as the sandbox's user" = service.serviceConfig.User == "fencr-sbx";
    "the probe holds no capabilities" = service.serviceConfig.CapabilityBoundingSet == "";
    "the probe sees the run directory read-only and no state" =
      service.serviceConfig.TemporaryFileSystem == "/:ro"
      && service.serviceConfig.BindPaths == [ ]
      &&
        service.serviceConfig.BindReadOnlyPaths == [
          "/nix/store"
          "/run/fencr-sbx"
        ];
    "the probe reaches nothing but a unix socket" =
      service.serviceConfig.RestrictAddressFamilies == [ "AF_UNIX" ];
    "the probe asks the api socket" = lib.hasInfix "--unix-socket /run/fencr-sbx/api.sock" probe;
    "only a timeout counts" = lib.hasInfix "0 | 7) exit 0 ;;" probe;
    "ten timeouts in a row, 25 s apart, are a hang" =
      lib.hasInfix "--max-time 5 " probe
      && lib.hasInfix ''[ "$tries" -lt 10 ] || exit 28'' probe
      && lib.hasInfix "/bin/sleep 25\n" probe;
    "the start timeout outlasts the probe" = service.serviceConfig.TimeoutStartSec == "6min";
    "a failed probe starts the kill" = service.onFailure == [ "fencr-sbx-watch-kill.service" ];
    "the kill runs as root without capabilities" =
      !(killer.serviceConfig ? User)
      && killer.serviceConfig.CapabilityBoundingSet == ""
      && killer.serviceConfig.RestrictAddressFamilies == [ "AF_UNIX" ];
    "the kill needs a hang and a running sandbox" =
      lib.hasInfix ''systemctl show -P ExecMainStatus fencr-sbx-watch.service)" = 28 ]'' kill
      && lib.hasInfix "systemctl is-active --quiet fencr-sbx.service" kill;
    "the kill is a SIGKILL to the microvm unit" =
      lib.hasInfix "systemctl kill --signal=KILL fencr-sbx.service" kill;
    "nothing starts the sandbox" =
      lib.all
        (
          unit:
          lib.all (dependency: !(unit ? ${dependency})) [
            "requires"
            "wants"
            "bindsTo"
            "requisite"
          ]
        )
        [
          service
          killer
        ];
    "every sandbox has a timer" =
      units.timers.fencr-sbx-watch == {
        description = "watch the hypervisor of fencr sandbox sbx";
        wantedBy = [ "timers.target" ];
        timerConfig = {
          OnActiveSec = "1min";
          OnUnitInactiveSec = "1min";
          AccuracySec = "5s";
        };
      };
    "a sandbox named after the watcher is refused" =
      core.nameErrors [
        {
          owner = "sandbox dev";
          names = core.namesOf "dev";
        }
        {
          owner = "sandbox dev-watch";
          names = core.namesOf "dev-watch";
        }
      ] == [ "sandbox dev and sandbox dev-watch derive fencr-dev-watch; rename one" ];
  }
);
# a credential whose value comes from a command: a socket-activated resolver
# serves it, LoadCredential reads the socket, and the value never lands in a
# file for a watcher to watch
assert lib.assertMsg (
  let
    fetched = resolve "sbx" {
      id = 0;
      credentials = [ "rotating" ];
    };
    units = core.secretUnits pkgs {
      rotating = {
        upstream = "https://api.example.com";
        domain = null;
        header = "Authorization";
        secretFile = null;
        secretCommand = [
          "/bin/rbw"
          "get"
          "openrouter"
        ];
      };
    };
    unit = units.services."fencr-secret-rotating@";
    script = builtins.readFile unit.serviceConfig.ExecStart;
    egress = core.egressServiceConfig pkgs fetched;
  in
  core.secretSourceOf (lib.head fetched.credentials) == "/run/fencr/secrets/rotating"
  && lib.elem "rotating:/run/fencr/secrets/rotating" egress.LoadCredential
  &&
    units.sockets.fencr-secret-rotating.socketConfig == {
      ListenStream = "/run/fencr/secrets/rotating";
      SocketMode = "0600";
      Accept = true;
      MaxConnections = 4;
    }
  && unit.serviceConfig.StandardInput == "socket"
  && unit.serviceConfig.DynamicUser
  # the command runs in the resolver and nowhere else, and a command that
  # prints nothing fails the unit instead of serving an empty header
  && lib.hasInfix "/bin/rbw get openrouter" script
  && lib.hasInfix ''[ -n "$value" ]'' script
  # nothing watches a socket, so a sandbox with only fetched credentials has no
  # path unit at all
  && core.reloadUnits pkgs { sbx = fetched; } == { }
  &&
    (core.hostUnits pkgs cli fetched).services."fencr-sbx-egress".requires == [
      "fencr-sbx-egress.socket"
      "fencr-sbx-ca.service"
      "fencr-secret-rotating.socket"
    ]
) "unit check: a command-sourced credential is not resolved through a socket";
# one source or the other, never both and never neither
assert lib.assertMsg (
  let
    both = {
      name = "x";
      secretFile = "/run/secrets/x";
      secretCommand = [ "/bin/true" ];
    };
    neither = {
      name = "x";
      secretFile = null;
      secretCommand = null;
    };
  in
  core.credentialSecretError both
  == ''credential "x": secretFile and secretCommand are alternatives, not a pair''
  &&
    core.credentialSecretError neither
    == "credential \"x\" needs fencr.credentials.x.secretFile or .secretCommand"
  && core.credentialSecretError (neither // { secretCommand = [ "/bin/true" ]; }) == null
) "unit check: a credential with no source, or two, is accepted";
pkgs.writeText "fencr-core-check" (builtins.toJSON (lib.attrNames units.services))
