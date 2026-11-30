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
      # the socket, not the resolver: systemd connects to it while starting
      # the egress unit, which starts an instance of the service behind it
      commandCredentials = lib.filter (
        credential: (credential.secretCommand or null) != null
      ) instance.credentials;
      resolvers = map (credential: "${secretUnitOf credential.name}.socket") commandCredentials;
      secrets = instance.secrets != { };
      secretsReload = secrets && instance.secretsRestartOnChange;
      trusted = instance.credentials != [ ];
      # boot-time tar relay over vsock: served from systemd credentials under a
      # throwaway uid, and closed after the first successful fetch since vsock
      # carries no guest uid. no SocketUser: pid 1 would chown the socket by
      # path in a directory the sandbox's user owns; that directory's 0700 keeps
      # other users off it
      vsockTarRelay =
        {
          unit,
          description,
          port,
          loadCredential,
          extraDeps ? [ ],
        }:
        {
          service."${unit}@" = {
            inherit description;
            after = [ microvmUnit ] ++ extraDeps;
            requisite = [ microvmUnit ];
            requires = extraDeps;
            partOf = [ microvmUnit ];
            unitConfig.CollectMode = "inactive-or-failed";
            serviceConfig = hardened // {
              DynamicUser = true;
              StandardInput = "socket";
              StandardError = "journal";
              RestrictAddressFamilies = "none";
              LoadCredential = loadCredential;
              ExecStart = pkgs.writeShellScript unit ''
                exec ${pkgs.gnutar}/bin/tar -C "$CREDENTIALS_DIRECTORY" -cf - .
              '';
              ExecStopPost =
                "+"
                + pkgs.writeShellScript "${unit}-served" ''
                  if [ "$SERVICE_RESULT" = success ]; then
                    exec ${pkgs.systemd}/bin/systemctl --no-block stop ${unit}.socket
                  fi
                '';
            };
          };
          # only the microvm unit pulls this in: armed by sockets.target, a
          # switch would open it again under a guest that has long fetched
          socket.${unit} = {
            inherit description;
            socketConfig = {
              ListenStream = "${vsockOf instance.name}_${toString port}";
              SocketMode = "0666";
              Accept = true;
              MaxConnections = 1;
            };
          };
        };
      secretsRelay = lib.optionalAttrs secrets (vsockTarRelay {
        unit = units.secrets;
        description = "raw secrets for ${instance.name}";
        port = secretsPort;
        loadCredential = lib.mapAttrsToList (
          secretName: source: "${secretName}:${source}"
        ) instance.secrets;
      });
      trustRelay = lib.optionalAttrs trusted (vsockTarRelay {
        unit = units.trust;
        description = "certificate authority for ${instance.name}";
        port = trustPort;
        loadCredential = [ "${guestTrust.member}:${caCertOf instance.name}" ];
        extraDeps = ca;
      });
    in
    {
      services =
        checkpoints.services
        // (secretsRelay.service or { })
        // (trustRelay.service or { })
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
        // (trustRelay.socket or { })
        // (secretsRelay.socket or { });
      # the guest fetches its raw secrets once per start, and a path unit can
      # only start a unit, so the service it starts restarts the sandbox
      paths = lib.optionalAttrs secretsReload {
        ${units.secretsReload} = {
          description = "watch the raw secrets of ${instance.name}";
          wantedBy = [ "multi-user.target" ];
          pathConfig.PathModified = lib.unique (lib.attrValues instance.secrets);
        };
      };
      inherit (checkpoints) timers;
    };
}
