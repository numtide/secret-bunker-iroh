{ packagesFor }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.bunker-creds;
  socket = "/run/bunker-creds.sock";
  host = cfg.secrets.hosts.${config.networking.hostName} or { };
  # A unit that this configuration does not start itself comes from a
  # package, a template or a program that writes units at run time. A
  # unit file written for it would hide the real one.
  # The drop-in must not carry the default PATH either: it would replace
  # the PATH of the real unit.
  extend =
    unit:
    let
      foreign = !(config.systemd.services.${unit}.serviceConfig ? ExecStart);
    in
    {
      overrideStrategy = lib.mkIf foreign "asDropin";
      enableDefaultPath = lib.mkIf foreign false;
    };
  printCredential = pkgs.writeShellScript "print-credential" ''
    exec ${pkgs.coreutils}/bin/cat "$CREDENTIALS_DIRECTORY/$1"
  '';
in
{
  options.services.bunker-creds = {
    enable = lib.mkEnableOption "serving secret-bunker secrets to systemd units via LoadCredential=";

    package = lib.mkOption {
      type = lib.types.package;
      default = (packagesFor pkgs).bunker-creds;
      defaultText = lib.literalExpression "bunker-creds from the secret-bunker-iroh flake";
      description = "The bunker-creds package.";
    };

    bunker = lib.mkOption {
      type = lib.types.str;
      description = "EndpointId of the bunker this host mirrors.";
    };

    addr = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "192.0.2.1:4433" ];
      description = "Direct addresses of the bunker. Empty means discovery by EndpointId.";
    };

    identityKeyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Unencrypted endpoint key, made with
        `secret-bunker-iroh keygen-endpoint`. This is for a file that
        sops-nix or agenix decrypts on the host. When this is not set,
        the host creates its own key on first boot and encrypts it with
        systemd-creds.
      '';
    };

    units = lib.mkOption {
      default = { };
      example = lib.literalExpression ''{ myapp-setup.group = "myapp"; }'';
      description = ''
        Services that read the group of another unit instead of the group
        that is named after them. Use it when two units load the same
        secrets under the same names. The service gets the line
        `SetCredential=bunker-group:<group>`, which is how bunker-creds
        learns about it.
      '';
      type = lib.types.attrsOf (
        lib.types.submodule {
          options.group = lib.mkOption {
            type = lib.types.str;
            description = "The group that the service reads its credentials from.";
          };
        }
      );
    };

    consumers = lib.mkOption {
      type = lib.types.attrsOf (lib.types.listOf lib.types.str);
      default = { };
      example = {
        myapp = [ "db-password" ];
      };
      description = ''
        Credentials to load from the bunker, per service. Each one adds
        a `LoadCredential=<credential>:${socket}` line to the service.
        The value is the secret `myapp.service/db-password` in the group
        `host-<hostname>` if that exists, and otherwise `db-password` in
        the group `myapp`. An instance of a template unit is written as
        `myapp@a`.
      '';
    };

    files = lib.mkOption {
      default = { };
      example = lib.literalExpression ''
        {
          myapp-env = {
            owner = "myapp";
            restartUnits = [ "myapp" ];
          };
        }
      '';
      description = ''
        Secrets to write to files, for programs that cannot read a
        credential. This is the case for `EnvironmentFile=`, for mount
        units and for a service that has to start without the bunker.
        Each file is written by the service `bunker-file-<name>`, which
        loads its credentials like any other consumer. Its secrets are
        therefore in the group `bunker-file-<name>`.
      '';
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, config, ... }:
          {
            options = {
              path = lib.mkOption {
                type = lib.types.path;
                default = "/run/bunker-files/${name}";
                description = "Where the file is written. It should be on a tmpfs.";
              };
              owner = lib.mkOption {
                type = lib.types.str;
                default = "root";
                description = "The user that owns the file.";
              };
              group = lib.mkOption {
                type = lib.types.str;
                default = "root";
                description = "The group that owns the file.";
              };
              mode = lib.mkOption {
                type = lib.types.str;
                default = "0400";
                description = "The permissions of the file.";
              };
              credentials = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ "value" ];
                description = "The credentials that the file is made of.";
              };
              content = lib.mkOption {
                type = lib.types.lines;
                default = lib.concatMapStringsSep "\n" (
                  c: "cat \"$CREDENTIALS_DIRECTORY\"/${lib.escapeShellArg c}"
                ) config.credentials;
                defaultText = "The credentials, one after the other.";
                description = ''
                  Shell code that prints the content of the file. It finds
                  the credentials in `$CREDENTIALS_DIRECTORY`.
                '';
              };
              restartUnits = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                example = [ "myapp" ];
                description = ''
                  Services that read the file. They start after the file is
                  written and are restarted when it changes.
                '';
              };
            };
          }
        )
      );
    };

    pinned = lib.mkOption {
      type = lib.types.attrsOf lib.types.path;
      default = { };
      example = lib.literalExpression ''{ "ca.crt@myapp" = ./ca.crt; }'';
      description = ''
        Files of the configuration that have to be equal to a secret,
        by the name of the credential that holds it. This is for a public
        value such as a CA certificate that the configuration needs at
        evaluation time and that is therefore committed.

        A switch to the configuration is refused when a file differs
        from its secret. Whitespace at the end is ignored. A secret that
        the host does not have yet is reported and not compared.
      '';
    };

    secrets = lib.mkOption {
      type = lib.types.nullOr (lib.types.attrsOf lib.types.anything);
      default = null;
      description = ''
        The `policy` of a secrets file evaluated with `lib.evalSecrets`.
        It sets `bunker` and `addr`, and takes `consumers` and `files`
        from the entry of this host under `hosts`.
      '';
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      (lib.mkIf (cfg.secrets != null) {
        warnings = lib.optional (!cfg.secrets.hosts ? ${config.networking.hostName}) ''
          services.bunker-creds.secrets has no host named "${config.networking.hostName}",
          so no unit gets credentials from it.
        '';
        services.bunker-creds = {
          bunker = lib.mkDefault cfg.secrets.bunker.id;
          addr = lib.mkDefault cfg.secrets.bunker.addr;
          consumers = lib.mapAttrs (_: creds: lib.mkDefault creds) (host.consumers or { });
          units = lib.mapAttrs (_: unit: lib.mkDefault unit) (host.units or { });
          files = lib.mapAttrs (_: file: {
            credentials = lib.mkDefault file.credentials;
            # Not a default: an installer places the file there.
            path = lib.mkIf (file.path != null) file.path;
          }) (host.files or { });
        };
      })
      {
        environment.systemPackages = [ cfg.package ];
        systemd.packages = [ cfg.package ];
        systemd.sockets.bunker-creds.wantedBy = [ "sockets.target" ];

        systemd.services.bunker-creds = {
          environment = {
            BUNKER_ID = cfg.bunker;
          }
          // lib.optionalAttrs (cfg.addr != [ ]) {
            BUNKER_ADDR = lib.concatStringsSep "," cfg.addr;
          };
          # Restart in one step instead of stop and start. Units that
          # start during a switch can then still get their credentials.
          stopIfChanged = false;
          # A later setting for the same credential replaces the sealed
          # one from the packaged unit.
          serviceConfig = lib.mkIf (cfg.identityKeyFile != null) {
            LoadCredential = "identity.key:${cfg.identityKeyFile}";
          };
        };
        systemd.services.bunker-creds-keygen.enable = cfg.identityKeyFile == null;
      }
      (lib.mkIf (cfg.pinned != { }) {
        system.preSwitchChecks.bunker-pinned = ''
          differs=0
          compare() {
            # The first switch to a system with bunker-creds has no mirror yet.
            if ! ${lib.getExe cfg.package} resolve bunker-pinned.service "$1" 2>/dev/null | ${lib.getExe pkgs.gnugrep} -q served; then
              echo "bunker-creds: $1 is not on this host yet, $2 was not compared"
              return
            fi
            # A transient unit, because only a unit can load a credential.
            if ! secret=$(${config.systemd.package}/bin/systemd-run --quiet --wait --pipe --collect \
              -p Type=oneshot -p TimeoutStartSec=30 -p LoadCredential="$1:${socket}" \
              ${printCredential} "$1"); then
              echo "bunker-creds: could not read $1, $2 was not compared"
              return
            fi
            file=$(${pkgs.coreutils}/bin/cat "$2")
            # Whitespace at the end does not count.
            if [ "''${secret%"''${secret##*[![:space:]]}"}" != "''${file%"''${file##*[![:space:]]}"}" ]; then
              echo "bunker-creds: $2 differs from the secret $1"
              differs=1
            fi
          }
          ${lib.concatLines (
            lib.mapAttrsToList (
              cred: file: "compare ${lib.escapeShellArg cred} ${lib.escapeShellArg "${file}"}"
            ) cfg.pinned
          )}
          exit "$differs"
        '';
      })
      {
        systemd.services = lib.mapAttrs (
          unit: creds:
          extend unit
          // {
            wants = [ "bunker-creds.socket" ];
            after = [ "bunker-creds.socket" ];
            serviceConfig.LoadCredential = map (cred: "${cred}:${socket}") creds;
          }
        ) cfg.consumers;
      }
      {
        systemd.services = lib.mapAttrs (
          unit:
          { group }:
          extend unit
          // {
            serviceConfig.SetCredential = [ "bunker-group:${group}" ];
          }
        ) cfg.units;
      }
      {
        services.bunker-creds.consumers = lib.mapAttrs' (
          name: file: lib.nameValuePair "bunker-file-${name}" file.credentials
        ) cfg.files;
        systemd.services = lib.mkMerge (
          lib.mapAttrsToList (
            name: file:
            let
              writer = "bunker-file-${name}.service";
              path = lib.escapeShellArg file.path;
            in
            {
              "bunker-file-${name}" = {
                wantedBy = [ "multi-user.target" ];
                serviceConfig = {
                  Type = "oneshot";
                  RemainAfterExit = true;
                  # A oneshot has no start timeout by default. Without
                  # one, a secret that never arrives keeps the boot from
                  # finishing, and a switch then does not start new units.
                  # bunker-creds starts the unit again when the secret
                  # arrives.
                  TimeoutStartSec = 90;
                };
                script = ''
                  mkdir -p "$(dirname ${path})"
                  umask 077
                  (
                  ${file.content}
                  ) > ${path}.tmp
                  chown ${lib.escapeShellArg "${file.owner}:${file.group}"} ${path}.tmp
                  chmod ${lib.escapeShellArg file.mode} ${path}.tmp
                  mv ${path}.tmp ${path}
                '';
              };
            }
            // lib.genAttrs file.restartUnits (
              unit:
              extend unit
              // {
                wants = [ writer ];
                after = [ writer ];
                partOf = [ writer ];
              }
            )
          ) cfg.files
        );
      }
    ]
  );
}
