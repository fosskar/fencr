_self: pkgs:
let
  inherit (pkgs) lib;
  core = import ../modules/core { inherit lib; };
  credentials.api = {
    upstream = "http://127.0.0.1:8764";
    domain = "api.test";
    header = "Authorization";
    secretFile = "/run/secrets/api-token";
  };
  instance = core.resolveInstance {
    name = "sbx";
    sshKeys = [ "ssh-ed25519 AAAA check" ];
    inherit credentials;
    options = {
      id = 0;
      outbound = [
        "github.com"
        "*.github.com"
        "!gist.github.com"
      ];
      inbound = [ 33627 ];
      credentials = [ "api" ];
    };
  };
  instances = {
    sbx = instance;
    inherit sealed open keyed;
  };
  sealed = core.resolveInstance {
    name = "sealed";
    options = {
      id = 1;
      outbound = [ ];
    };
  };
  open = core.resolveInstance {
    name = "open";
    options = {
      id = 2;
      outbound = [
        "internet"
        "host:8080"
        "192.168.20.0/24:1234"
      ];
    };
  };
  keyed = core.resolveInstance {
    name = "keyed";
    inherit credentials;
    options = {
      id = 3;
      outbound = [ ];
      credentials = [ "api" ];
    };
  };
  systemctl = pkgs.writeShellScriptBin "systemctl" ''
    set -eu
    printf '%s\n' "$*" >> "$TEST_LOG"
    case "$TEST_STATE" in
      unavailable) exit 1 ;;
      missing) printf 'LoadState=not-found\n'; exit 0 ;;
    esac
    printf 'LoadState=loaded\nActiveState=%s\nMemoryCurrent=1048576\nActiveEnterTimestamp=Tue 2026-09-08 05:11:18 UTC\n' "$TEST_STATE"
  '';
  # what core renders, as nft lists it back: counters filled in, and the burst
  # nft adds to a rate limit, since "packets" is the token the parser keys on
  ruleset = pkgs.writeText "fencr-test-ruleset" (
    builtins.replaceStrings
      [ " counter " " limit rate 5/second log " ]
      [ " counter packets 3 bytes 300 " " limit rate 5/second burst 5 packets log " ]
      (
        lib.concatStrings (
          lib.mapAttrsToList (_: table: table.content) (core.firewallOf instance // core.firewallOf open)
        )
      )
  );
  nft = pkgs.writeShellScriptBin "nft" ''
    cat ${ruleset}
  '';
  # every drop chain, plus an igmp report and a stale reply the command must skip
  journalctl = pkgs.writeShellScriptBin "journalctl" ''
    printf '%s\n' "$*" >> "$TEST_LOG"
    case "$1" in
      -k)
        # journalctl -g exits 1 when nothing matches
        [ "''${TEST_QUIET-}" = 1 ] && exit 1
        printf 'fencr:sbx:blocked: IN=br-sbx OUT=eth0 SRC=10.11.0.2 DST=1.2.3.4 PROTO=TCP DPT=443\n'
        printf 'fencr:sbx:blocked: IN=br-sbx OUT=eth0 SRC=10.11.0.2 DST=1.2.3.4 PROTO=TCP DPT=443\n'
        printf 'fencr:sbx:guest-blocked: IN= OUT=br-sbx SRC=10.11.0.1 DST=10.11.0.2 PROTO=TCP DPT=9120\n'
        printf 'fencr:sbx:guest-blocked: IN= OUT=br-sbx SRC=10.11.0.1 DST=224.0.0.22 PROTO=2\n'
        printf 'fencr:sbx:host-blocked: IN=br-sbx OUT= SRC=10.11.0.2 DST=10.11.0.1 PROTO=TCP SPT=33627 DPT=58836\n'
        printf 'fencr:sbx:connections-blocked: IN=br-sbx OUT=eth0 SRC=10.11.0.2 DST=140.82.121.4 PROTO=TCP DPT=443\n'
        printf 'fencr:sbx:local-blocked: IN=lo OUT= SRC=10.11.0.1 DST=10.11.0.1 PROTO=TCP SPT=41000 DPT=33443\n'
        ;;
      -u)
        # one journal: the verdict per connection and, where a credential is
        # granted, one record per request it carried. a sandbox with an open
        # grant has a unit too, but it only forwards dns and judges nothing
        case "$2" in
          fencr-sbx-egress.service | fencr-keyed-egress.service) ;;
          *) exit 0 ;;
        esac
        printf 'allow github.com\ndeny evil.test\ndeny gist.github.com\nintercept api.test\n'
        # the wildcard rule the command carries in pkgs/domain.go: a
        # subdomain counts, the case does not, and a name that merely ends
        # in the pattern is not below it
        printf 'allow api.github.com\nallow OTHER.GitHub.com\nallow evilgithub.com\n'
        printf '{"msg":"handled request","method":"POST","host":"api.test","uri":"/v1/messages","status":200}\n'
        printf '{"msg":"handled request","method":"POST","host":"api.test","uri":"/v1/messages","status":200}\n'
        printf '{"msg":"handled request","method":"GET","host":"api.test","uri":"/v1/models?x=1","status":404}\n'
        # the guest chose the uri; a raw c1 csi must not reach the terminal
        printf '{"msg":"handled request","method":"GET","host":"api.test","uri":"/c1?q=\xc2\x9b0m","status":404}\n'
        ;;
    esac
  '';
  curl = pkgs.writeShellScriptBin "curl" ''
    set -eu
    printf '%s\n' "$*" >> "$TEST_LOG"
    case "''${TEST_API-Running}" in
      timeout) echo 'curl: (28) Operation timed out' >&2; exit 28 ;;
      denied) echo 'curl: permission denied' >&2; exit 7 ;;
      missing) echo 'curl: socket unavailable' >&2; exit 7 ;;
      invalid) echo '{}'; exit 0 ;;
    esac
    printf '{"state":"%s"}\n' "''${TEST_API-Running}"
  '';
  # the refusal is worthless if it prints and execs anyway, so the mock
  # records the call the command must not make
  ssh = pkgs.writeShellScriptBin "ssh" ''
    printf 'ssh %s\n' "$*" >> "$TEST_LOG"
  '';
  cli = import ../pkgs/cli {
    inherit lib;
    pkgs = pkgs // {
      systemd = pkgs.symlinkJoin {
        name = "fencr-test-systemd";
        paths = [
          systemctl
          journalctl
        ];
      };
      nftables = nft;
      openssh = ssh;
      inherit curl;
    };
    inherit instances;
  };
in
pkgs.runCommand "fencr-cli-check" { } ''
  export TEST_LOG="$PWD/queries"
  export TEST_STATE=active
  ${cli}/bin/fencr status sbx > actual
  cat > expected <<'EOF'
  sbx  RUNNING  10.11.0.2  memory 1M
  VMM: Running
  Inbound (from host):
    ✓ TCP 22, 33627 (22: ssh)                   3 packets
  Outbound (otherwise denied):
    ✓ github.com TLS 443                        1 connection
    ✓ *.github.com TLS 443                      2 connections
    ✓ !gist.github.com TLS 443 (denied)         1 connection
    ✓ api.test TLS 443 (credential api)         1 connection

  Blocked (journal, rate-limited sample):
    ✗ guest → 1.2.3.4:443/tcp           x2     outbound "1.2.3.4:443"
    ✗ guest → 140.82.121.4:443/tcp      x1     over maxConnections
    ✗ guest → evil.test:443/tls         x1     outbound "evil.test"
    ✗ guest → gist.github.com:443/tls   x1     denied by outbound "!gist.github.com"
    ✗ guest → host:58836/tcp            x1     reply to a connection the host no longer tracks
    ✗ host  → egress:33443/tcp          x1     a host process, not the guest; only the sandbox may use its egress
    ✗ host  → guest:9120/tcp            x1     inbound 9120

  Credential requests (journal):
    POST api.test/v1/messages → 200           x2
    GET api.test/c1?q=\u009b0m → 404          x1
    GET api.test/v1/models?x=1 → 404          x1

  Services: egress RUNNING

  EOF
  diff -u expected actual
  cat > expected-queries <<'EOF'
  show fencr-sbx.service --property=LoadState,ActiveState,MemoryCurrent,ActiveEnterTimestamp
  -k -q --no-pager -g fencr: -o cat -n 400 --since Tue 2026-09-08 05:11:18 UTC
  --disable --silent --show-error --fail --noproxy * --max-time 2 --max-filesize 4096 --unix-socket /run/fencr-sbx/api.sock http://localhost/
  -u fencr-sbx-egress.service -q -n 400 --no-pager -o cat
  show fencr-sbx-egress.service --property=LoadState,ActiveState
  EOF
  diff -u expected-queries "$TEST_LOG"
  for state in Running Paused 'Not started'; do
    TEST_API="$state" ${cli}/bin/fencr status sbx > actual
    grep -Fx "VMM: $state" actual
  done
  for state in timeout denied missing invalid; do
    TEST_API="$state" ${cli}/bin/fencr status sbx > actual
    grep -F 'sbx  RUNNING' actual
    grep -F 'VMM: unavailable:' actual
  done
  TEST_QUIET=1 ${cli}/bin/fencr status sbx > actual
  grep -Fx '  ✗ guest → evil.test:443/tls         x1     outbound "evil.test"' actual
  if grep -F '1.2.3.4' actual; then exit 1; fi
  ${cli}/bin/fencr status sbx --full > /dev/null
  grep -Fx "status fencr-sbx.service fencr-sbx-egress.service --no-pager" "$TEST_LOG"
  ${cli}/bin/fencr status sealed > actual
  test "$(grep -c '^  denied$' actual)" = 2
  ${cli}/bin/fencr status open > actual
  grep -Fx '  ✓ public IPv4 internet and DNS (special-use ranges excluded)  3 packets' actual
  grep -Fx '  ✓ host TCP 8080                             3 packets' actual
  grep -Fx '  ✓ 192.168.20.0/24 TCP 1234                  3 packets' actual
  grep -Fx '  none' actual
  # no state directory here, so there is nothing to list and a restore of an
  # unknown name must stop nothing
  ${cli}/bin/fencr checkpoint sbx before-agent > actual
  grep -Fx 'start fencr-sbx-checkpoint@before-agent.service' "$TEST_LOG"
  grep -Fx 'sbx has no checkpoints' actual
  ${cli}/bin/fencr checkpoint sbx > /dev/null
  grep -Fx 'start fencr-sbx-checkpoint@manual.service' "$TEST_LOG"
  if ${cli}/bin/fencr restore sbx before-agent 2> actual; then exit 1; fi
  grep -Fx 'fencr: sbx has no checkpoint "before-agent"' actual
  if grep -F 'stop fencr-sbx.service' "$TEST_LOG"; then exit 1; fi
  if ${cli}/bin/fencr checkpoints sbx --rm '../state' 2> actual; then exit 1; fi
  grep -Fx 'fencr: "../state" is not a checkpoint name' actual
  # no keys means no Host alias, so the bare name must not reach ssh at all
  if ${cli}/bin/fencr ssh sealed 2> actual; then exit 1; fi
  grep -Fx 'fencr: sealed has no ssh keys; set fencr.adminKeys or fencr.sandboxes.sealed.authorizedKeys' actual
  if grep -F 'ssh sealed' "$TEST_LOG"; then exit 1; fi
  # a sandbox with keys reaches ssh under the alias the module wrote
  ${cli}/bin/fencr ssh sbx uptime
  grep -Fx 'ssh sbx uptime' "$TEST_LOG"
  # off the host the known_hosts entry is keyed by name, since addresses are reused
  FENCR_HOST=server ${cli}/bin/fencr ssh sbx uptime
  grep -Fx 'ssh -J fencr-jump-sbx@server -o StrictHostKeyChecking=accept-new -o HostKeyAlias=sbx root@10.11.0.2 uptime' "$TEST_LOG"
  ${cli}/bin/fencr status keyed > actual
  grep -Fx '  ✓ api.test TLS 443 (credential api)         1 connection' actual
  if grep -F 'github.com TLS 443' actual; then exit 1; fi
  ${cli}/bin/fencr list > actual
  grep -E '^sealed +1 +10.11.1.2 +denied / denied$' actual
  grep -F 'TCP 22, 33627 (22: ssh) / github.com TLS 443, *.github.com TLS 443, !gist.github.com TLS 443 (denied), api.test TLS 443 (credential api)' actual
  # what the checkpoint units run. the copy itself needs the sandbox's own
  # paths, so nixos-boot covers that; these are the decisions that used to be
  # a shell case statement
  export TEST_STATE=active
  if ${cli}/bin/fencr write-checkpoint sbx stop-20260101T000000 2> actual; then exit 1; fi
  grep -Fx 'fencr: "stop-20260101T000000" is reserved for automatic checkpoints' actual
  if ${cli}/bin/fencr write-checkpoint sbx 'a name' 2> actual; then exit 1; fi
  grep -Fx 'fencr: "a name" is not a checkpoint name (letters, digits, "_.-")' actual
  # a sandbox that died leaves a disk nobody should keep as a restore point,
  # and ExecStopPost must not fail the unit over it
  SERVICE_RESULT=timeout ${cli}/bin/fencr write-checkpoint sbx stop 2> actual
  grep -Fx 'fencr: no stop checkpoint: the sandbox ended with timeout' actual
  # a timer that fires at a stopped sandbox has nothing to copy
  TEST_API=timeout ${cli}/bin/fencr write-checkpoint sbx timer 2> actual
  grep -Fx 'fencr: no timer checkpoint: the sandbox is not running' actual
  for state in failed inactive missing unavailable; do
    export TEST_STATE="$state"
    case "$state" in
      failed) health=FAILED ;;
      inactive) health=STOPPED ;;
      missing) health=MISSING ;;
      unavailable) health="unavailable: exit status 1" ;;
    esac
    ${cli}/bin/fencr status sbx > actual
    grep -F "sbx  $health  10.11.0.2" actual
    grep -Fx "Services: egress $health" actual
  done
  touch "$out"
''
