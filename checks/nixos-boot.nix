self: pkgs:

# Boots the nixos surface end to end and drives real traffic through every
# path the module promises. Every probe carries a timeout: a hang means the
# firewall swallowed a reply, and the test should say so rather than wait.
let
  inherit (import (pkgs.path + "/nixos/tests/ssh-keys.nix") pkgs)
    snakeOilEd25519PrivateKey
    snakeOilEd25519PublicKey
    ;
  core = import ../modules/core { inherit (pkgs) lib; };
  placeholder = core.placeholderOf "sbx" "api";
  # a credential whose value is uri-safe, for the placeholder in a query
  queryPlaceholder = core.placeholderOf "sbx" "query";
  documentRoot = pkgs.writeTextDir "index.html" "fencr ingress\n";
  targetRoot = pkgs.writeTextDir "index.html" "fencr target\n";
  # mutable, so the test can rotate it; a real host writes it with sops or agenix
  credentialFile = "/run/fencr-test/api-token";
  rawSecret = "/run/fencr-test/raw";
  # echoes the Authorization header and the uri it received
  upstream = pkgs.writeText "fencr-test-upstream.py" ''
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from urllib.parse import urlparse, parse_qs

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            # this upstream echoes what it received, which the proxy scrubs
            # back to the placeholder on the way out. a length is not a secret
            # and survives that, so the test can still tell a real value from
            # a placeholder, and one rotation from the next
            authorization = self.headers.get("Authorization") or ""
            fetched = self.headers.get("X-Fetched") or ""
            key = parse_qs(urlparse(self.path).query).get("key", [""])[0]
            body = (
                "authorization: %s\nlength: %d\n"
                "x-fetched: %s\nfetched-length: %d\n"
                "uri: %s\nkey-length: %d\n"
                % (
                    self.headers.get("Authorization"),
                    len(authorization),
                    self.headers.get("X-Fetched"),
                    len(fetched),
                    self.path,
                    len(key),
                )
            ).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            sent = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = ("body-length: %d\nbody: %s\n" % (len(sent), sent.decode())).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
  '';
  tlsCert = pkgs.runCommand "fencr-test-cert" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=allowed.test \
      -keyout $out/key.pem -out $out/cert.pem
  '';
  # one tls server on *:443, serving the target document. the squatter is the
  # same one on the host, where it also takes *:53: the egress unit has to
  # live beside both, and a granted name must not reach either
  tlsServerText = ''
    import os, ssl
    from http.server import SimpleHTTPRequestHandler, HTTPServer

    os.chdir("${targetRoot}")
    server = HTTPServer(("0.0.0.0", 443), SimpleHTTPRequestHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("${tlsCert}/cert.pem", "${tlsCert}/key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
  '';
  tlsServer = pkgs.writeText "fencr-test-tls.py" tlsServerText;
  squatter = pkgs.writeText "fencr-test-squatter.py" (
    ''
      import socket

      udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
      # resolved's stub already holds 127.0.0.53:53 with SO_REUSEADDR; a
      # wildcard bind beside it needs the same
      udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      udp.bind(("0.0.0.0", 53))
    ''
    + tlsServerText
  );
in
import (pkgs.path + "/nixos/tests/make-test-python.nix")
  ({ pkgs, ... }: {
    name = "fencr-nixos-boot";

    nodes.host = {
      imports = [ self.nixosModules.fencr ];

      virtualisation.qemu.options = [
        "-cpu"
        {
          aarch64-linux = "cortex-a72";
          # firecracker needs xsave state (KVM_CAP_XCRS), which the synthetic
          # kvm64 model does not offer a nested hypervisor
          x86_64-linux = "host";
        }
        .${pkgs.stdenv.hostPlatform.system}
      ];
      virtualisation.diskSize = 4096;
      virtualisation.memorySize = 2048;
      # reflinks, as checkpoints need
      virtualisation.emptyDiskImages = [ 2048 ];
      virtualisation.fileSystems."/var/lib/fencr-sandboxes" = {
        device = "/dev/vdb";
        fsType = "btrfs";
        autoFormat = true;
      };

      networking.useNetworkd = true;
      networking.nameservers = [ "9.9.9.9" ];
      # the host's own sshd, for the jump accounts
      services.openssh.enable = true;
      environment.systemPackages = [
        pkgs.curl
        pkgs.netcat
        pkgs.openssh
      ];

      # globally open: the sandbox's firewall must still keep it from the sandbox
      networking.firewall.allowedTCPPorts = [ 80 ];
      networking.firewall.filterForward = true;
      systemd.services.host-80 = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 80 --bind 0.0.0.0 --directory ${targetRoot}";
      };
      # a host already serving *:443 and *:53; the egress proxy must live beside it
      systemd.services.host-squatter = {
        wantedBy = [ "multi-user.target" ];
        before = [ "fencr-sbx-egress.service" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${squatter}";
      };
      # stands in for sops or agenix: the secret exists before the proxy starts
      systemd.tmpfiles.settings."10-fencr-test" = {
        "/run/fencr-test/api-token".f = {
          mode = "0400";
          argument = "Bearer fencr-api-token";
        };
        "/run/fencr-test/query-token".f = {
          mode = "0400";
          argument = "querytoken-9f3";
        };
        ${rawSecret}.f = {
          mode = "0400";
          argument = "fencr secret";
        };
        "/run/fencr-test/vault".f = {
          mode = "0444";
          argument = "vaulted-first";
        };
      };
      systemd.services.upstream-8765 = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${upstream}";
      };

      fencr.mcpGateway = {
        enable = true;
        servers.test = {
          url = "http://127.0.0.1:8766/mcp/";
          tokenFile = pkgs.writeText "test-backend-token" "backend-test-token";
          service = "mcp-backend.service";
          hiddenTools = [ "hidden" ];
        };
        servers.local.command = [
          "${pkgs.python3}/bin/python3"
          "${./mcp-stdio-backend.py}"
        ];
        servers.login.command = [
          "${pkgs.python3}/bin/python3"
          "${./mcp-stdio-backend.py}"
        ];
      };
      systemd.services.mcp-backend.serviceConfig.ExecStart =
        "${pkgs.python3}/bin/python3 ${./mcp-backend.py}";

      fencr.sandboxes.sbx = {
        mcp = {
          enable = true;
          allow = [
            "test.*"
            "local.*"
            "login.*"
          ];
          credentials.login.login = pkgs.writeText "sbx-login" "sbx";
        };
        id = 0;
        vcpu = 1;
        mem = 768;
        authorizedKeys = [ snakeOilEd25519PublicKey ];
        secrets.raw = rawSecret;
        secretsRestartOnChange = true;
        # the firewall: closed egress with one pinhole into the test network,
        # and one name allowed over tls; both names resolve to the target
        # on the host, only one is on the list
        # private.test resolves to the host's own address on the test
        # network, lan.allowed.test to a private one the proxy unit denies.
        # the wildcard admits every name under allowed.test except the
        # one the deny entry names
        outbound = [
          "192.168.1.2:8123"
          "allowed.test"
          "*.allowed.test"
          "!sub.allowed.test"
          "private.test"
        ];
        # the web ui: reachable from the host at the guest's address, on
        # this port and no other
        inbound = [ 9119 ];
        # generous caps: firecracker must accept the limiter config and
        # nothing below may slow down; the cap itself is not measured
        diskBandwidth = 500;
        networkBandwidth = 100;
        # the credential: the guest calls api.test over https as it would
        # any site, the host ends the tls and injects the bearer token,
        # the value never enters the sandbox
        credentials = [
          "api"
          "query"
          "fetched"
        ];
        services = [
          (
            { agentSandbox, ... }:
            {
              environment.systemPackages = [ pkgs.curl ];
              # a service on the guest's address waits for the address
              systemd.services.ingress = {
                wantedBy = [ "multi-user.target" ];
                after = [ "network-online.target" ];
                wants = [ "network-online.target" ];
                serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 9119 --bind ${agentSandbox.ip} --directory ${documentRoot}";
              };
              systemd.services.unexposed = {
                wantedBy = [ "multi-user.target" ];
                after = [ "network-online.target" ];
                wants = [ "network-online.target" ];
                serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 9120 --bind ${agentSandbox.ip} --directory ${documentRoot}";
              };
            }
          )
        ];
      };

      fencr.credentials.api = {
        upstream = "http://127.0.0.1:8765";
        domain = "api.test";
        secretFile = credentialFile;
        # the credential rides on GET / and nothing else
        allow = [ "GET /" ];
        guestEnv = "FENCR_TEST_KEY";
      };

      # the one credential that asks for the uri and body pass, which is off
      # by default: the header alone is what every other credential needs
      fencr.credentials.query = {
        upstream = "http://127.0.0.1:8765";
        domain = "api2.test";
        header = "X-Key";
        secretFile = "/run/fencr-test/query-token";
        substitutePlaceholder = true;
      };

      # a credential with no file of its own: the command prints whatever
      # stands in /run/fencr-test/vault, as a password manager would
      fencr.credentials.fetched = {
        upstream = "http://127.0.0.1:8765";
        domain = "api3.test";
        header = "X-Fetched";
        secretCommand = [
          "${pkgs.coreutils}/bin/cat"
          "/run/fencr-test/vault"
        ];
      };

      # a second sandbox with open egress: its own unit relays to the host's stub
      fencr.sandboxes.open = {
        mcp = {
          enable = true;
          allow = [
            "test.read"
            "local.*"
            "login.*"
          ];
          credentials.login.login = pkgs.writeText "open-login" "open";
        };
        id = 1;
        vcpu = 1;
        mem = 512;
        # a name for the host, or for a granted destination, must still resolve
        outbound = [
          "internet"
          "host:80"
          "192.168.1.2:8123"
        ];
        authorizedKeys = [ snakeOilEd25519PublicKey ];
        services = [
          {
            environment.systemPackages = [
              pkgs.dnsutils
              pkgs.curl
            ];
          }
        ];
      };

      networking.hosts."192.168.1.2" = [
        "allowed.test"
        "other.allowed.test"
        "denied.test"
      ];
      networking.hosts."192.168.1.1" = [ "private.test" ];
      # a public address the relay passes; nothing is dialled
      networking.hosts."1.2.3.4" = [ "public.test" ];
      networking.hosts."192.168.1.3" = [
        "lan.test"
        "lan.allowed.test"
      ];
      # a granted name on host loopback: the unit allows loopback for a
      # credential's upstream, and an allowed name must not inherit it
      networking.hosts."127.0.0.1" = [ "loopback.allowed.test" ];
      # a connect to 0.0.0.0 lands on host loopback, and a public address the
      # host holds reaches the squatter on *:443; IPAddressDeny stops neither
      networking.hosts."0.0.0.0" = [ "zero.allowed.test" ];
      networking.hosts."1.2.3.5" = [ "owned.allowed.test" ];
      systemd.network.netdevs."10-owned".netdevConfig = {
        Name = "owned0";
        Kind = "dummy";
      };
      systemd.network.networks."10-owned" = {
        matchConfig.Name = "owned0";
        address = [ "1.2.3.5/32" ];
      };
      # the test network is a private range the proxy unit denies; allow
      # the one target, which is the "internet" here
      systemd.services.fencr-sbx-egress.serviceConfig.IPAddressAllow = [ "192.168.1.2/32" ];

      system.stateVersion = "25.11";
    };

    # a machine beside the host on the test network: the pinhole target on
    # 8123, and a listener on 80 that the firewall must keep unreachable
    nodes.target = {
      networking.firewall.allowedTCPPorts = [
        80
        443
        8123
      ];
      systemd.services.target-443 = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${tlsServer}";
      };
      systemd.services.target-8123 = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 8123 --bind 0.0.0.0 --directory ${targetRoot}";
      };
      systemd.services.target-80 = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 -m http.server 80 --bind 0.0.0.0 --directory ${targetRoot}";
      };
      system.stateVersion = "25.11";
    };

    testScript = ''
      ssh = "ssh -i /root/.ssh/id_ed25519 -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.11.0.2"

      target.wait_for_unit("target-8123.service")
      target.wait_for_unit("target-80.service")
      host.wait_for_unit("fencr-sbx.service", timeout=1200)
      # the guest at its address: the exposed port answers, the other one
      # and everything else the host tries is dropped by the firewall's output
      # chain before it leaves the host
      host.wait_until_succeeds("curl --fail --silent http://10.11.0.2:9119 | grep -Fx 'fencr ingress'", timeout=600)
      host.fail("curl --silent --max-time 3 http://10.11.0.2:9120")
      host.succeed("nft list table inet fencr-sbx | grep 'fencr:sbx:guest-blocked\"' | grep -qv 'packets 0 '")
      host.succeed("nc -z -w 2 10.11.0.2 22")

      host.succeed("install -d -m 0700 /root/.ssh")
      host.succeed("install -m 0600 '${snakeOilEd25519PrivateKey}' /root/.ssh/id_ed25519")
      host.wait_until_succeeds(f"{ssh} 'printf fencr-ssh' | grep -Fx fencr-ssh", timeout=300)
      # the same key through the jump account: one direct-tcpip channel to
      # the sandbox's sshd, no session, and no other destination
      # -J would not carry -i and BatchMode to the jump host, so the proxy is spelled out
      keyed = "ssh -i /root/.ssh/id_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
      jump = f"{keyed} -o 'ProxyCommand={keyed} -W %h:%p fencr-jump-sbx@127.0.0.1'"
      host.wait_for_unit("sshd.service")
      host.succeed(f"{jump} root@10.11.0.2 'printf fencr-jump' | grep -Fx fencr-jump", timeout=120)
      # nor a listener on the host: an accepted -R never exits, so the refusal
      # is what is asserted, not a failing exit
      for listen in ["127.0.0.1:18764", "/tmp/fencr-jump.sock"]:
          _, refused = host.execute(f"timeout 30 {keyed} -o ExitOnForwardFailure=yes -N -R {listen}:127.0.0.1:22 fencr-jump-sbx@127.0.0.1 2>&1", timeout=60)
          assert "remote port forwarding failed" in refused, refused
      host.fail(f"{keyed} fencr-jump-sbx@127.0.0.1 true", timeout=60)
      host.fail(f"{jump} root@10.11.1.2 true", timeout=60)
      host.succeed(f"{ssh} 'echo fencr-serial-private > /dev/ttyS0; echo fencr-guest-journal | systemd-cat; journalctl --sync'", timeout=60)
      host.succeed(f"{ssh} 'journalctl -b -o cat | grep -Fx fencr-guest-journal'", timeout=60)
      host.succeed("journalctl --sync")
      host.fail("journalctl -u fencr-sbx.service -o cat | grep -F fencr-serial-private")
      host.fail("journalctl -u fencr-sbx.service -o cat | grep -F fencr-guest-journal")
      host.succeed("journalctl -u fencr-sbx.service -o cat | grep -F 'Running Firecracker v'")
      host.succeed("fencr status sbx | grep -Fx 'VMM: Running'")
      host.succeed("test \"$(stat -c %U:%a /run/fencr-sbx)\" = fencr-sbx:700")
      host.fail("su -s /bin/sh nobody -c 'curl --fail --max-time 2 --unix-socket /run/fencr-sbx/api.sock http://localhost/'")
      host.succeed("su -s /bin/sh fencr-sbx -c 'curl --fail --max-time 2 --unix-socket /run/fencr-sbx/api.sock http://localhost/'")
      host.succeed(f"{ssh} 'test ! -e /run/fencr-sbx/api.sock'", timeout=60)
      host.succeed("systemctl kill --kill-whom=main --signal=STOP fencr-sbx.service")
      try:
          status = host.succeed("timeout 10 fencr status sbx", timeout=15)
          assert "sbx  RUNNING" in status, status
          assert "VMM: unavailable:" in status and "(28)" in status, status
      finally:
          host.succeed("systemctl kill --kill-whom=main --signal=CONT fencr-sbx.service")
      host.succeed("fencr status sbx | grep -Fx 'VMM: Running'")
      # a raw secret arrived over vsock, readable by guest root only
      host.succeed(f"{ssh} 'cat /run/agent-secrets/raw' | grep -Fx 'fencr secret'", timeout=60)
      # vsock carries no guest uid, so the relay closed after the boot fetch:
      # no guest process, root included, fetches the secrets again
      host.fail(f"{ssh} '${pkgs.socat}/bin/socat -u VSOCK-CONNECT:2:5 /dev/null'", timeout=60)
      host.fail("systemctl is-active fencr-sbx-secrets.socket")
      host.fail(f"{ssh} '${pkgs.socat}/bin/socat -u VSOCK-CONNECT:2:6 /dev/null'", timeout=60)
      host.fail("systemctl is-active fencr-sbx-trust.socket")
      host.succeed(f"{ssh} 'stat -c %a /run/agent-secrets/raw' | grep -Fx 400", timeout=60)
      host.succeed("test \"$(stat -c %U:%a /run/fencr-sbx/vsock_5)\" = root:666")
      # the sandbox's vsock sockets belong to its user
      host.succeed("test \"$(stat -c %U:%a /run/fencr-sbx/vsock)\" = fencr-sbx:700")
      # the tap is the sandbox user's alone, not group kvm's
      host.succeed("test \"$(cat /sys/class/net/tap-sbx/owner):$(cat /sys/class/net/tap-sbx/group)\" = \"$(id -u fencr-sbx):-1\"")

      host.succeed(f"{ssh} 'findmnt -n -o FSTYPE /nix/store' | grep -Fx erofs", timeout=60)
      # the test host exposes svm and vmx; the guest must not see either
      host.fail(f"{ssh} 'grep -qwE \"svm|vmx\" /proc/cpuinfo'", timeout=60)
      host.fail(f"{ssh} 'touch /nix/store/fencr-probe'", timeout=60)
      # the root filesystem is one image owned by the sandbox's user, and it
      # outlives the sandbox: what the guest writes, root's home included, is
      # there again after a restart
      host.succeed("test \"$(stat -c %U:%a /var/lib/fencr-sandboxes/sbx/state.img)\" = fencr-sbx:600")
      host.succeed(f"{ssh} 'findmnt -n -o SOURCE /' | grep -Fx /dev/vdb", timeout=60)
      # the state image honours flushes: firecracker's Writeback cache
      # advertises the virtio flush feature, which the guest reports as
      # write-back cache mode; the entropy device shows up as hwrng
      host.succeed(f"{ssh} 'cat /sys/block/vdb/queue/write_cache' | grep -Fx 'write back'", timeout=60)
      host.succeed(f"{ssh} 'test -c /dev/hwrng'", timeout=60)
      # the hypervisor process sits in an empty root: no /etc, no host
      # /var, only the store and the sandbox's own directories; other users'
      # processes are hidden from its /proc
      pid = host.succeed("systemctl show -p MainPID --value fencr-sbx.service").strip()
      # the store is bound in, so a resolved binary path still works inside
      inside = f"nsenter -t {pid} -m -S $(id -u fencr-sbx) -G $(id -g fencr-sbx) $(dirname $(readlink -f $(command -v ls)))"
      host.succeed(f"{inside}/ls / | tr '\\n' ' ' | grep -qxE '(dev|nix|proc|run|sys|tmp|var| )+'")
      host.fail(f"{inside}/test -e /etc")
      host.fail(f"{inside}/test -e /var/lib/fencr")
      host.succeed(f"{inside}/test -f /var/lib/fencr-sandboxes/sbx/state.img")
      host.fail(f"{inside}/test -d /proc/1")
      host.fail(f"{inside}/test -e /proc/cpuinfo")
      host.succeed(f"{ssh} 'echo survives > ~/fencr-probe'", timeout=60)
      # a rewritten raw secret restarts the sandbox, and the new start of the
      # guest opens the relay for one fetch again
      host.succeed("install -m 0400 /dev/stdin ${rawSecret} <<< 'fencr secret rotated'")
      host.wait_until_succeeds(f"{ssh} 'cat /run/agent-secrets/raw' | grep -Fx 'fencr secret rotated'", timeout=300)
      # a clean stop, not a kill after the stop timeout
      host.fail("journalctl -u fencr-sbx.service | grep -q 'Stopping timed out'")
      host.succeed(f"{ssh} 'cat ~/fencr-probe' | grep -Fx survives", timeout=60)

      # the clean stop above left one; a file written after the manual one
      # must vanish on restore while the earlier probe stays
      host.succeed("fencr checkpoints sbx | grep '^stop-'")
      # a stop copy killed before its rename; the next checkpoint clears it
      host.succeed("su -s /bin/sh fencr-sbx -c 'touch /var/lib/fencr-sandboxes/sbx/checkpoints/stop-20200101T000000.img.tmp'")
      host.succeed("fencr checkpoint sbx before-agent | grep '^before-agent '")
      host.succeed("test ! -e /var/lib/fencr-sandboxes/sbx/checkpoints/stop-20200101T000000.img.tmp")
      host.succeed("test \"$(stat -c %U:%a /var/lib/fencr-sandboxes/sbx/checkpoints/before-agent.img)\" = fencr-sbx:600")
      # the copy is on disk when the command returns, not only in page cache
      host.succeed("test \"$(stat -c %b /var/lib/fencr-sandboxes/sbx/checkpoints/before-agent.img)\" -gt 0")
      host.succeed(f"{ssh} 'test -f ~/fencr-probe && echo after > ~/fencr-after && sync'", timeout=60)
      host.succeed("fencr restore sbx before-agent")
      host.wait_until_succeeds(f"{ssh} 'cat ~/fencr-probe' | grep -Fx survives", timeout=300)
      host.fail(f"{ssh} 'test -e ~/fencr-after'", timeout=60)
      host.succeed("test \"$(fencr checkpoints sbx | grep -c '^stop-')\" = 2")
      host.succeed("test \"$(stat -c %U:%a /var/lib/fencr-sandboxes/sbx/state.img)\" = fencr-sbx:600")
      host.succeed("fencr checkpoints sbx --rm before-agent | grep -Fx 'removed before-agent'")
      host.fail("fencr checkpoints sbx | grep -q before-agent")
      # the sandbox's user owns the directory, so a link it plants there is no
      # checkpoint: root neither copies nor removes through one
      host.succeed("su -s /bin/sh fencr-sbx -c 'ln -s /etc/shadow /var/lib/fencr-sandboxes/sbx/checkpoints/planted.img'")
      host.fail("fencr checkpoints sbx | grep -q planted")
      host.fail("fencr restore sbx planted")
      host.fail("fencr checkpoints sbx --rm planted")
      host.succeed("test -L /var/lib/fencr-sandboxes/sbx/checkpoints/planted.img && rm /var/lib/fencr-sandboxes/sbx/checkpoints/planted.img")
      # nor are the names it chooses printed to root's terminal
      host.succeed("su -s /bin/sh fencr-sbx -c 'touch \"/var/lib/fencr-sandboxes/sbx/checkpoints/$(printf \"\\033]0;x\\a\").img\"'")
      host.fail("fencr checkpoints sbx | grep -qF \"$(printf '\\033')\"")
      host.succeed("rm /var/lib/fencr-sandboxes/sbx/checkpoints/*$(printf '\\033')*")
      # a reserved name is the unit's error, relayed by the command
      host.fail("fencr checkpoint sbx stop-now")

      # a trim punches holes in the image; the checkpoint keeps its blocks.
      # btrfs counts blocks per file, so the drop shows despite shared extents
      host.succeed(f"{ssh} 'test $(cat /sys/block/vdb/queue/discard_max_bytes) -gt 0'", timeout=60)
      trimmed = host.succeed(f"{ssh} 'head -c 64M /dev/urandom > ~/fencr-trim && sync && sha256sum ~/fencr-trim'", timeout=60).split()[0]
      host.succeed("fencr checkpoint sbx pre-trim")
      blocks = "stat -c %b /var/lib/fencr-sandboxes/sbx/state.img /var/lib/fencr-sandboxes/sbx/checkpoints/pre-trim.img"
      image, copy = map(int, host.succeed(blocks).split())
      # ext4 returns freed blocks to the bitmap at the journal commit
      host.succeed(f"{ssh} 'rm ~/fencr-trim && sync && fstrim -v /'", timeout=120)
      trimmed_image, trimmed_copy = map(int, host.succeed(blocks).split())
      assert trimmed_image < image, (image, trimmed_image)
      assert trimmed_copy == copy, (copy, trimmed_copy)
      host.succeed(f"{ssh} 'systemctl start fstrim.service'", timeout=120)
      host.succeed("fencr restore sbx pre-trim")
      host.wait_until_succeeds(f"{ssh} 'sha256sum ~/fencr-trim' | grep -F {trimmed}", timeout=300)
      host.succeed("fencr checkpoints sbx --rm pre-trim")

      # the firewall, probed with real packets from inside the sandbox
      host.succeed("nft list table inet fencr-sbx | grep -q 'fencr:sbx:blocked'")
      host.succeed("nft list table inet fencr-sbx | grep -q 'ct count over 2048'")
      host.fail(f"{ssh} 'curl --insecure --silent --max-time 5 https://loopback.allowed.test/'", timeout=60)
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -F 'every address is loopback'")
      host.succeed("ip -4 addr show owned0 | grep -F 1.2.3.5")
      host.succeed("curl --insecure --fail --silent --max-time 5 --resolve owned.allowed.test:443:1.2.3.5 https://owned.allowed.test/ | grep -Fx 'fencr target'")
      for name in ["zero.allowed.test", "owned.allowed.test"]:
          host.fail(f"{ssh} 'curl --insecure --silent --max-time 5 https://{name}/'", timeout=60)
      host.succeed(f"{ssh} 'curl --fail --silent --max-time 5 http://192.168.1.2:8123' | grep -Fx 'fencr target'", timeout=60)
      host.fail(f"{ssh} 'curl --silent --max-time 5 http://192.168.1.2:80'", timeout=60)
      host.wait_for_unit("host-80.service")
      host.succeed("curl --fail --silent http://127.0.0.1:80 | grep -Fx 'fencr target'", timeout=60)
      host.fail(f"{ssh} 'curl --silent --max-time 5 http://10.11.0.1:80'", timeout=60)
      host.fail(f"{ssh} 'curl --silent --max-time 5 http://192.168.1.1:80'", timeout=60)
      host.succeed("nft list table inet fencr-sbx | grep 'fencr:sbx:blocked\"' | grep -qv 'packets 0 '")
      host.succeed("nft list table inet fencr-sbx | grep 'fencr:sbx:host-blocked\"' | grep -qv 'packets 0 '")

      # every name resolves to the host; the allowed one is passed through,
      # the other refused by name, a raw address on 443 by the forward chain
      target.wait_for_unit("target-443.service")
      host.wait_for_unit("fencr-sbx-egress.service")
      host.succeed(f"{ssh} 'getent hosts denied.test' | grep -q '^10.11.0.1 '", timeout=60)
      host.succeed(f"{ssh} 'curl --fail --silent --insecure --max-time 10 https://allowed.test/' | grep -Fx 'fencr target'", timeout=60)
      host.fail(f"{ssh} 'curl --silent --insecure --max-time 10 https://denied.test/'", timeout=60)
      host.fail(f"{ssh} 'curl --silent --insecure --max-time 5 https://192.168.1.2/'", timeout=60)
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -Fx 'allow allowed.test'")
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -Fx 'deny denied.test'")
      # the deny entry inside the wildcard grant
      host.succeed(f"{ssh} 'curl --fail --silent --insecure --max-time 10 https://other.allowed.test/' | grep -Fx 'fencr target'", timeout=60)
      host.fail(f"{ssh} 'curl --silent --insecure --max-time 10 https://sub.allowed.test/'", timeout=60)
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -Fx 'allow other.allowed.test'")
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -Fx 'deny sub.allowed.test'")
      # an allowed name resolving into the lan: the unit's deny list drops the
      # syn, so the connect times out
      host.fail(f"{ssh} 'curl --silent --insecure --max-time 15 https://lan.allowed.test/'", timeout=60)
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -F 'relay: dial tcp4 192.168.1.3:443: i/o timeout'")
      # one resolving onto the host's own address never gets that far: the
      # squatter answers there, and the sandbox holds no host:443
      host.fail(f"{ssh} 'curl --silent --insecure --max-time 15 https://private.test/'", timeout=60)
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -Fx 'allow private.test'")
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -F 'relay: dial private.test: every address is loopback'")

      # the guest trusts the host's authority without being told to, and
      # whatever it sent as a header is replaced
      host.wait_for_unit("upstream-8765.service")
      host.wait_for_unit("fencr-sbx-egress.service")
      host.succeed("test \"$(stat -c %U:%a /var/lib/fencr/ca/sbx/root.key)\" = root:600")
      host.succeed("${pkgs.openssl}/bin/openssl x509 -in /var/lib/fencr/ca/sbx/root.crt -noout -ext keyUsage | grep -F 'Certificate Sign, CRL Sign'")
      # one process holds both listeners, so no socket carries a credential
      # between two of them
      host.fail("systemctl cat fencr-sbx-credentials.service")
      pid = host.succeed("systemctl show -p MainPID --value fencr-sbx-egress.service").strip()
      host.succeed(f"test $(ss -lntupH | grep -c 'pid={pid},') -eq 2")
      host.succeed("curl --fail --silent http://127.0.0.1:8765/ | grep -Fx 'authorization: None'", timeout=60)
      host.succeed(f"{ssh} 'test -e /run/fencr/ca-bundle.crt && test ! -e /run/agent-secrets/ca.crt'", timeout=60)
      # a payload need not run as root, so the authority has to be readable
      # without being root; the raw secrets must not be
      host.succeed(f"{ssh} 'runuser -u nobody -- cat /run/fencr/ca-bundle.crt > /dev/null'", timeout=60)
      host.succeed(f"{ssh} 'stat -c %a /run/fencr' | grep -Fx 755", timeout=60)
      host.succeed(f"{ssh} 'stat -c %a /run/agent-secrets' | grep -Fx 700", timeout=60)
      host.fail(f"{ssh} 'runuser -u nobody -- cat /run/agent-secrets/raw'", timeout=60)
      # the upstream echoes the header it received, so the placeholder coming
      # back proves both halves at once: the proxy put the real value in, and
      # scrubbed it out of the response the guest reads. had injection failed
      # the echo would read "Bearer placeholder", the guest's own value
      host.succeed(f"{ssh} 'curl --fail --silent --max-time 10 -H \"Authorization: Bearer placeholder\" https://api.test/' | grep -Fx 'authorization: ${placeholder}'", timeout=60)
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -Fx 'intercept api.test'")
      host.fail(f"{ssh} 'grep -r fencr-api-token /proc/self/environ /run'", timeout=60)
      # the same door from the host itself, over lo rather than the bridge: a
      # host process naming the credential's domain must not borrow it
      host.fail("su -s /bin/sh nobody -c 'curl --silent --insecure --max-time 5 --resolve api.test:33443:10.11.0.1 https://api.test:33443/'")
      host.succeed("journalctl -k -o cat | grep -F 'fencr:sbx:local-blocked:' | grep -qF 'DPT=33443'")
      host.succeed("fencr status sbx | grep -F 'host  → egress:33443/tcp'")
      # the access log holds the request without the headers it carried
      host.succeed("journalctl -u fencr-sbx-egress.service -o cat | grep -F 'handled request' | grep -F '\"method\":\"GET\"' | grep -F '\"host\":\"api.test\"' | grep -F '\"uri\":\"/\"' | grep -qF '\"status\":200'")
      host.fail("journalctl -u fencr-sbx-egress.service -o cat | grep -qiF 'placeholder'")
      host.succeed("fencr status sbx | grep -F 'GET api.test/ \u2192 200'")
      # the upstream echoes the header, so its absence shows nothing reached it
      host.succeed(f"{ssh} 'curl --silent --max-time 10 -o /dev/null -w %{{http_code}} -X POST https://api.test/' | grep -Fx 403", timeout=60)
      host.succeed(f"{ssh} 'curl --silent --max-time 10 -X POST https://api.test/other' | grep -Fx \"fencr: request not allowed for any credential\"", timeout=60)
      host.fail(f"{ssh} 'curl --silent --max-time 10 https://api.test/other' | grep -F authorization", timeout=60)
      host.succeed("fencr status sbx | grep -F 'POST api.test/ \u2192 403'")
      # the placeholder: the guest is given it, may put it in the uri where a
      # header has no room, and the proxy substitutes the value it never sees.
      # the length the upstream reports is how the test tells the two apart:
      # "querytoken-9f3" is 14, the placeholder 30
      host.succeed(f"{ssh} 'systemctl show ingress.service --property=Environment' | grep -F 'FENCR_TEST_KEY=${placeholder}'", timeout=60)
      host.succeed(f"{ssh} 'curl --fail --silent --max-time 10 \"https://api2.test/?key=${queryPlaceholder}\"' | grep -Fx 'key-length: 14'", timeout=60)
      # and in a request body, which the caddy proxy could not reach
      host.succeed(f"{ssh} 'curl --fail --silent --max-time 10 -d \"{{\\\"key\\\":\\\"${queryPlaceholder}\\\"}}\" https://api2.test/' | grep -Fx 'body-length: 24'", timeout=60)
      # and the value never comes back: this upstream echoes what it received,
      # so the guest reads its own placeholder where the secret would have been
      host.succeed(f"{ssh} 'curl --fail --silent --max-time 10 \"https://api2.test/?key=${queryPlaceholder}\"' | grep -Fx 'uri: /?key=${queryPlaceholder}'", timeout=60)
      host.fail(f"{ssh} 'curl --silent --max-time 10 \"https://api2.test/?key=${queryPlaceholder}\"' | grep -F querytoken", timeout=60)
      # a rotated secret reaches the proxy without anyone restarting it: the
      # path unit sees the write, the next request carries the new value
      host.succeed("install -m 0400 /dev/stdin /run/fencr-test/api-token <<< 'Bearer fencr-rotated-token'")
      host.wait_until_succeeds(f"{ssh} 'curl --fail --silent --max-time 10 https://api.test/' | grep -Fx 'length: 26'", timeout=60)

      # a credential with no file of its own: a socket, and a resolver that
      # ran when the egress unit started
      host.succeed("test -S /run/fencr/secrets/fetched")
      host.succeed(f"{ssh} 'curl --fail --silent --max-time 10 https://api3.test/' | grep -Fx 'fetched-length: 13'", timeout=60)
      # and the echo never carries it back to the guest
      host.fail(f"{ssh} 'curl --silent --max-time 10 https://api3.test/' | grep -F vaulted", timeout=60)
      # the value is in the unit's credentials and in no file anywhere
      host.fail("grep -rl vaulted-first /run/fencr /var/lib/fencr")
      # the next start resolves again, so a rotated value needs no new unit
      host.succeed("install -m 0444 /dev/stdin /run/fencr-test/vault <<< 'vaulted-second'")
      host.succeed("systemctl restart fencr-sbx-egress.service")
      host.wait_until_succeeds(f"{ssh} 'curl --fail --silent --max-time 10 https://api3.test/' | grep -Fx 'fetched-length: 14'", timeout=60)

      # an internet grant resolves through its own unit, which relays to the
      # host's stub: the real address comes back, unlike a domain grant where
      # every name is the bridge
      ssh_open = ssh.replace("10.11.0.2", "10.11.1.2")
      host.wait_for_unit("fencr-open.service", timeout=600)
      host.wait_for_unit("fencr-open-egress.service")
      host.wait_until_succeeds(f"{ssh_open} 'getent hosts public.test' | grep -q '^1.2.3.4 '", timeout=300)
      # tcp is relayed too, for the answer a truncated one sends there
      host.succeed(f"{ssh_open} 'dig +tcp +short public.test @10.11.1.1' | grep -Fx '1.2.3.4'", timeout=60)
      # the host's own view is not the guest's: a private answer, or a reverse
      # lookup of a private address, is refused over either road
      for road in ["", "+tcp"]:
          host.succeed(f"{ssh_open} 'dig {road} lan.test @10.11.1.1' | grep -F 'status: REFUSED'", timeout=60)
          host.succeed(f"{ssh_open} 'dig {road} -x 192.168.1.2 @10.11.1.1' | grep -F 'status: REFUSED'", timeout=60)
      host.succeed("journalctl -u fencr-open-egress.service -o cat | grep -F 'lan.test refused: its answer is a special-use address'")
      # unless the sandbox may go there: the host itself under host:80, a
      # destination under its grant, and the name then works end to end
      host.succeed(f"{ssh_open} 'dig +short private.test @10.11.1.1' | grep -Fx 192.168.1.1", timeout=60)
      host.succeed(f"{ssh_open} 'dig +short allowed.test @10.11.1.1' | grep -Fx 192.168.1.2", timeout=60)
      host.succeed(f"{ssh_open} 'curl --fail --silent --max-time 10 http://private.test/' | grep -Fx 'fencr target'", timeout=60)
      # resolved never listens on a bridge, so the guest cannot reach it even
      # by naming the port the redirect came from
      host.fail("ss -lntupH | grep -E 'systemd-resolve.*10\\.11\\.[01]\\.1:53'")
      pid = host.succeed("systemctl show -p MainPID --value fencr-open-egress.service").strip()
      # dns over udp and tcp; no tls door, since no credential needs one
      host.succeed(f"test $(ss -lntupH | grep -c 'pid={pid},') -eq 2")
      # a resolver out there is refused, so the unit is the one road for plain
      # dns and the guest cannot fall back past the cap
      host.fail(f"{ssh_open} 'dig +short +time=2 +tries=1 allowed.test @192.168.1.2'", timeout=60)
      host.succeed("journalctl -k -o cat | grep -F 'fencr:open:dns-blocked'")

      import json
      import re
      import shlex

      # the guest's loopback port, forwarded over vsock to the gateway
      def mcp(transport, message, session=None):
          command = ["curl", "--silent", "--show-error", "--max-time", "15", "-i",
                     "-H", "Content-Type: application/json", "-H", "Accept: application/json, text/event-stream"]
          if session:
              command += ["-H", "Mcp-Session-Id: " + session, "-H", "MCP-Protocol-Version: 2025-03-26"]
          command += ["--data", json.dumps(message), "http://127.0.0.1:8764/mcp/"]
          return host.succeed(transport + " " + shlex.quote(shlex.join(command)), timeout=30)

      initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
          "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}
      answer = mcp(ssh, initialize)
      assert re.search(r"^HTTP/\S+ 200\b", answer), answer
      match = re.search(r"(?im)^mcp-session-id: (\S+)", answer)
      assert match is not None, answer
      session = match.group(1)
      mcp(ssh, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
      tools = mcp(ssh, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session)
      assert "test__read" in tools and "test__write" in tools and "test__hidden" not in tools, tools
      read = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "test__read", "arguments": {}}}
      assert "called read" in mcp(ssh, read, session)
      # the socket a request arrives on names the sandbox, so another one
      # cannot use this session
      refused = mcp(ssh_open, read, session)
      assert re.search(r"^HTTP/\S+ 404\b", refused), refused
      for path in ["/", "/metrics"]:
          off_path = host.succeed(ssh + " " + shlex.quote(
              f"curl --silent --max-time 10 -o /dev/null -w %{{http_code}} http://127.0.0.1:8764{path}"), timeout=30)
          assert off_path.strip() == "404", (path, off_path)
      write = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "test__write", "arguments": {}}}
      assert "called write" in mcp(ssh, write, session)

      # a stdio backend: one process per sandbox, under its own user, which
      # cannot read the gateway's tokens
      def probe(transport, session, server="local"):
          answer = mcp(transport, {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                   "params": {"name": f"{server}__probe", "arguments": {}}}, session)
          match = re.search(r'probe (\{[^}]*\})', answer.replace('\\"', '"'))
          assert match is not None, answer
          return json.loads(match.group(1))

      assert "local__probe" in tools, tools
      first = probe(ssh, session)
      assert first == probe(ssh, session), "a sandbox reuses its own backend process"
      assert not first["gateway"], first
      answer = mcp(ssh_open, initialize)
      match = re.search(r"(?im)^mcp-session-id: (\S+)", answer)
      assert match is not None, answer
      open_session = match.group(1)
      mcp(ssh_open, {"jsonrpc": "2.0", "method": "notifications/initialized"}, open_session)
      assert probe(ssh_open, open_session)["pid"] != first["pid"]
      assert re.search(r'"isError":\s*true', mcp(ssh_open, write, open_session)), "open may not write"
      host.succeed("systemctl list-units --no-legend 'fencr-mcp-backend-local@*' | grep -c running | grep -Fx 2")
      host.succeed("stat -c '%U:%G %a' /run/fencr-mcp/local.sock | grep -Fx 'root:fencr-mcp 660'")
      # a server with per-sandbox credentials: each sandbox's backend holds only its own
      assert probe(ssh, session, "login")["login"] == "sbx"
      assert probe(ssh_open, open_session, "login")["login"] == "open"
      assert probe(ssh, session)["login"] is None
      host.succeed("stat -c '%U:%G %a' /run/fencr-mcp/login/sbx.sock | grep -Fx 'root:fencr-mcp 660'")
      for transport in [ssh, ssh_open]:
          for port in [8766, 8764]:
              status, output = host.execute(transport + f" 'curl --silent --show-error --fail --max-time 3 http://10.11.0.1:{port}/mcp/'", timeout=30)
              assert status in [7, 28], (status, output)
          host.fail(transport + " 'grep -r backend-test-token /run /proc/self/environ'", timeout=60)
      host.succeed("curl --silent --max-time 5 -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8766/mcp/ | grep -Fx 401", timeout=30)
      for name in ["sbx", "open"]:
          host.succeed(f"stat -c '%U:%G %a' /run/fencr-{name}/vsock_7 | grep -Fx 'root:root 666'")
      # mcp needs neither the authority nor a credential: open has no other
      host.fail("systemctl is-active fencr-open-trust.socket fencr-open-ca.service")
      host.succeed("journalctl -u fencr-mcp-gateway.service -o cat | grep -Fx 'sbx: called test.read'")
      host.succeed("journalctl -u fencr-mcp-gateway.service -o cat | grep -F 'open: refused \"test__write\"'")
      # pid 1 holds the sockets, so a sandbox reaches a restarted gateway
      host.succeed("systemctl restart fencr-mcp-gateway.service", timeout=60)
      assert re.search(r"^HTTP/\S+ 200\b", mcp(ssh_open, initialize)), "no gateway after a restart"

      # udev hands /dev/kvm to group kvm after the module loads, which on a busy
      # boot is after the unit starts: the unit waits instead of failing
      host.succeed("systemctl stop fencr-open.service")
      mode = host.succeed("stat -c %a /dev/kvm").strip()
      host.succeed("chmod 0600 /dev/kvm")
      host.succeed("systemctl start --no-block fencr-open.service")
      host.succeed(f"sleep 8; chmod {mode} /dev/kvm")
      host.wait_for_unit("fencr-open.service")
      host.wait_until_succeeds(f"{ssh_open} true", timeout=600)
      host.succeed("systemctl show --property=NRestarts --value fencr-open.service | grep -Fx 0")

      # a hung firecracker: its api socket accepts and nothing answers. the
      # watcher kills it after ten timeouts over 275 s, the unit's restart
      # brings the sandbox back, and the killed unit does not sit out the stop
      # timeout
      host.succeed("systemctl is-active fencr-open-watch.timer")
      host.succeed("systemctl kill --kill-whom=main --signal=STOP fencr-open.service")
      host.wait_until_succeeds("systemctl show --property=NRestarts --value fencr-open.service | grep -Fx 1", timeout=600)
      host.succeed("journalctl -u fencr-open-watch-kill.service -o cat | grep -Fx 'fencr: firecracker answered no api request in 10 tries over 275 s; killing it'")
      host.wait_until_succeeds(f"{ssh_open} true", timeout=600)
      host.fail("journalctl -u fencr-open.service | grep -q 'Stopping timed out'")
      # neither the boots, the checkpoints, the restore nor the short stop
      # before `fencr status` tripped it
      host.succeed("journalctl -u fencr-sbx-watch.service -o cat | grep -F 'Finished watch the hypervisor of fencr sandbox sbx.'")
      host.fail("journalctl -u fencr-sbx-watch-kill.service -o cat | grep -F killing")

      # a missing raw secret keeps the sandbox from starting, and says which
      host.succeed("systemctl stop fencr-sbx.service")
      host.succeed("rm ${rawSecret}")
      host.fail("systemctl start fencr-sbx.service")
      _, status = host.execute("systemctl status fencr-sbx.service")
      assert "AssertPathExists=${rawSecret} was not met" in status, status
    '';

    meta.timeout = 1800;
  })
  {
    inherit pkgs;
    system = pkgs.stdenv.hostPlatform.system;
  }
