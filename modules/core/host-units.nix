{ lib, core, ... }:
let
  inherit (core)
    unitsOf
    vsockOf
    secretsPort
    trustPort
    caUnitOf
    caCertOf
    egressDnsPort
    egressTlsPort
    guestTrust
    hardened
    egressServiceConfig
    secretUnitOf
    checkpointUnits
    watchUnits
    ;
in
{

  hostUnits =
    pkgs: cli: instance:
    let
      units = unitsOf instance.name;
      microvmUnit = "${units.microvm}.service";
      ca = lib.optional (instance.credentials != [ ]) "${caUnitOf instance.name}.service";
      checkpoints = checkpointUnits cli instance;
      watch = watchUnits pkgs instance;
      # the socket, not the resolver: systemd connects to it while starting
      # the egress unit, which starts an instance of the service behind it
      commandCredentials = lib.filter (
        credential: (credential.secretCommand or null) != null
      ) instance.credentials;
      resolvers = map (credential: "${secretUnitOf credential.name}.socket") commandCredentials;
      secrets = instance.secrets != { };
      secretsReload = secrets && instance.secretsRestartOnChange;
      trusted = instance.credentials != [ ];
    in
    {
      services =
        checkpoints.services
        // watch.services
        // lib.optionalAttrs secrets {
          "${units.secrets}@" = {
            description = "raw secrets for ${instance.name}";
            after = [ microvmUnit ] ++ ca;
            requisite = [ microvmUnit ];
            requires = ca;
            partOf = [ microvmUnit ];
            unitConfig.CollectMode = "inactive-or-failed";
            # served from systemd credentials, so no secret touches the store
            # or a disk; a throwaway uid shares nothing with the hypervisor
            serviceConfig = hardened // {
              DynamicUser = true;
              StandardInput = "socket";
              StandardError = "journal";
              RestrictAddressFamilies = "none";
              LoadCredential = lib.mapAttrsToList (
                secretName: source: "${secretName}:${source}"
              ) instance.secrets;
              ExecStart = pkgs.writeShellScript "fencr-${instance.name}-secrets" ''
                exec ${pkgs.gnutar}/bin/tar -C "$CREDENTIALS_DIRECTORY" -cf - .
              '';
              # vsock carries no guest uid, so any guest process could fetch
              # again what only guest root may read. the boot fetch runs before
              # any payload does; after it, the door is closed until the guest
              # starts again
              ExecStopPost =
                "+"
                + pkgs.writeShellScript "fencr-${instance.name}-secrets-served" ''
                  if [ "$SERVICE_RESULT" = success ]; then
                    exec ${pkgs.systemd}/bin/systemctl --no-block stop ${units.secrets}.socket
                  fi
                '';
            };
          };
        }
        // lib.optionalAttrs trusted {
          # the authority is what makes the interception work, so it travels
          # with the credentials rather than among the guest's raw secrets
          "${units.trust}@" = {
            description = "certificate authority for ${instance.name}";
            after = [ microvmUnit ] ++ ca;
            requisite = [ microvmUnit ];
            requires = ca;
            partOf = [ microvmUnit ];
            unitConfig.CollectMode = "inactive-or-failed";
            serviceConfig = hardened // {
              DynamicUser = true;
              StandardInput = "socket";
              StandardError = "journal";
              RestrictAddressFamilies = "none";
              LoadCredential = [ "${guestTrust.member}:${caCertOf instance.name}" ];
              ExecStart = pkgs.writeShellScript "fencr-${instance.name}-trust" ''
                exec ${pkgs.gnutar}/bin/tar -C "$CREDENTIALS_DIRECTORY" -cf - .
              '';
              # the certificate is public, but every connection is a unit pid 1
              # starts, and one that is starting holds up a stop of the guest
              ExecStopPost =
                "+"
                + pkgs.writeShellScript "fencr-${instance.name}-trust-served" ''
                  if [ "$SERVICE_RESULT" = success ]; then
                    exec ${pkgs.systemd}/bin/systemctl --no-block stop ${units.trust}.socket
                  fi
                '';
            };
          };
        }
        // lib.optionalAttrs instance.egress {
          ${units.egress} = {
            description = "egress and credentials for ${instance.name}";
            wantedBy = [ "multi-user.target" ];
            # the socket is implied only once both units exist; the first
            # switch onto socket activation restarts this before starting it
            after = [
              "network.target"
              "${units.egress}.socket"
            ]
            ++ ca
            ++ resolvers;
            requires = [ "${units.egress}.socket" ] ++ ca ++ resolvers;
            # LoadCredential reads a resolver's socket, whose path stays the
            # same when its command changes; the value is read only at start
            restartTriggers = map (credential: lib.escapeShellArgs credential.secretCommand) commandCredentials;
            serviceConfig = egressServiceConfig pkgs instance;
          };
        }
        // lib.optionalAttrs secretsReload {
          ${units.secretsReload} = {
            description = "restart ${instance.name} for its raw secrets";
            serviceConfig = {
              Type = "oneshot";
              ExecStart = "${pkgs.systemd}/bin/systemctl try-restart ${microvmUnit}";
            };
          };
        };
      # no SocketUser: pid 1 would chown the socket by path after binding it,
      # in a directory the sandbox's user owns and can swap a symlink into.
      # that directory's 0700 is what keeps other users off the socket
      sockets =
        lib.optionalAttrs instance.egress {
          # pid 1 holds the guest's doors while the unit restarts, so no other
          # host user can bind a port the firewall redirects the guest to.
          # FreeBind: the bridge gets its address from networkd, maybe later
          ${units.egress} = {
            description = "egress doors for ${instance.name}";
            wantedBy = [ "sockets.target" ];
            socketConfig = {
              ListenDatagram = lib.optional instance.dnsEgress "${instance.hostIp}:${toString egressDnsPort}";
              ListenStream =
                lib.optional instance.internet "${instance.hostIp}:${toString egressDnsPort}"
                ++ lib.optional instance.tlsEgress "${instance.hostIp}:${toString egressTlsPort}";
              FreeBind = true;
            };
          };
        }
        // lib.optionalAttrs trusted {
          # like the secrets relay: one fetch per start of the guest
          ${units.trust} = {
            description = "certificate authority for ${instance.name}";
            socketConfig = {
              ListenStream = "${vsockOf instance.name}_${toString trustPort}";
              SocketMode = "0666";
              Accept = true;
              MaxConnections = 4;
            };
          };
        }
        // lib.optionalAttrs secrets {
          # only the microvm unit pulls this in: armed by sockets.target, a
          # switch would open it again under a guest that has long fetched
          ${units.secrets} = {
            description = "raw secrets for ${instance.name}";
            socketConfig = {
              ListenStream = "${vsockOf instance.name}_${toString secretsPort}";
              SocketMode = "0666";
              Accept = true;
              MaxConnections = 4;
            };
          };
        };
      # the guest fetches its raw secrets once per start, and a path unit can
      # only start a unit, so the service it starts restarts the sandbox
      paths = lib.optionalAttrs secretsReload {
        ${units.secretsReload} = {
          description = "watch the raw secrets of ${instance.name}";
          wantedBy = [ "multi-user.target" ];
          pathConfig.PathModified = lib.unique (lib.attrValues instance.secrets);
        };
      };
      timers = checkpoints.timers // watch.timers;
    };
}
