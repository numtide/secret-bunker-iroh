# The nix-darwin counterpart of bunker-creds.nix. launchd cannot hand a
# credential to a service, so every secret is a file here.
{ packagesFor }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.bunker-creds;
  host = cfg.secrets.hosts.${config.networking.hostName} or { };
  stateDir = "/var/lib/bunker-creds";
  restart =
    daemon: "launchctl kickstart -k system/${config.launchd.daemons.${daemon}.serviceConfig.Label}";
  files = pkgs.writeText "bunker-creds-files.json" (
    builtins.toJSON (
      lib.mapAttrs (_: file: {
        inherit (file)
          path
          credential
          owner
          group
          mode
          ;
        onChange =
          if file.restartDaemons == [ ] then
            null
          else
            lib.concatMapStringsSep "\n" restart file.restartDaemons;
      }) cfg.files
    )
  );
in
{
  options.services.bunker-creds = {
    enable = lib.mkEnableOption "the secret-bunker credential daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = (packagesFor pkgs).bunker-creds;
      defaultText = lib.literalExpression "bunker-creds from this repository";
      description = "The bunker-creds package.";
    };

    bunker = lib.mkOption {
      type = lib.types.str;
      description = "Endpoint id of the bunker to mirror.";
    };

    addr = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "192.0.2.1:4433" ];
      description = "Direct addresses of the bunker, instead of discovery.";
    };

    sealIdentity = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether to seal the key of this host with the Secure Enclave. The
        key is placed as `${stateDir}/identity.key` and replaced by a
        sealed copy when the daemon first starts. A Mac without the
        enclave keeps the plain file.
      '';
    };

    files = lib.mkOption {
      default = { };
      example = lib.literalExpression ''
        {
          builder-key.owner = "joerg";
        }
      '';
      description = ''
        Secrets to write to files. The secret of a file is looked up like
        a credential of the unit `bunker-file-<name>.service` on NixOS, so
        it is declared the same way in a secrets file.
      '';
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, ... }:
          {
            options = {
              path = lib.mkOption {
                type = lib.types.path;
                default = "/run/bunker-files/${name}";
                description = "Where the file is written.";
              };
              credential = lib.mkOption {
                type = lib.types.str;
                default = "value";
                example = "ssh-key@builders";
                description = ''
                  The credential to write. `<name>@<group>` reads the
                  secret `<name>` of another group.
                '';
              };
              owner = lib.mkOption {
                type = lib.types.str;
                default = "root";
                description = "The user that owns the file.";
              };
              group = lib.mkOption {
                type = lib.types.str;
                default = "wheel";
                description = "The group of the file.";
              };
              mode = lib.mkOption {
                type = lib.types.str;
                default = "0400";
                description = "The permissions of the file.";
              };
              restartDaemons = lib.mkOption {
                type = lib.types.listOf lib.types.str;
                default = [ ];
                example = [ "telegraf" ];
                description = ''
                  Names in `launchd.daemons` to restart when the file got
                  new content. launchd cannot order a daemon after the
                  file. One that starts before the file is written
                  therefore fails once, and is started again here when the
                  file arrives.
                '';
              };
            };
          }
        )
      );
    };

    secrets = lib.mkOption {
      type = lib.types.nullOr (lib.types.attrsOf lib.types.anything);
      default = null;
      description = ''
        The `policy` of a secrets file evaluated with `lib.evalSecrets`.
        It sets `bunker` and `addr`, and takes `files` from the entry of
        this host under `hosts`.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    warnings =
      lib.optional (cfg.secrets != null && !cfg.secrets.hosts ? ${config.networking.hostName})
        ''
          services.bunker-creds.secrets has no host named "${config.networking.hostName}",
          so no file is written from it.
        '';

    services.bunker-creds = lib.mkIf (cfg.secrets != null) {
      bunker = lib.mkDefault cfg.secrets.bunker.id;
      addr = lib.mkDefault cfg.secrets.bunker.addr;
      files = lib.mapAttrs (name: file: {
        credential = lib.mkDefault (
          if lib.length file.credentials == 1 then
            lib.head file.credentials
          else
            throw "services.bunker-creds.files.${name}: a file has one credential on a Mac, not ${toString file.credentials}"
        );
        # Not a default: an installer places the file there.
        path = lib.mkIf (file.path != null) file.path;
      }) (host.files or { });
    };

    launchd.daemons.bunker-creds = {
      script = ''
        mkdir -p -m 700 ${stateDir}
        exec ${lib.getExe cfg.package} serve --files ${files}
      '';
      serviceConfig = {
        EnvironmentVariables = {
          BUNKER_ID = cfg.bunker;
          BUNKER_ADDR = lib.concatStringsSep "," cfg.addr;
          BUNKER_HOST = config.networking.hostName;
          STATE_DIRECTORY = stateDir;
        }
        // lib.optionalAttrs cfg.sealIdentity {
          BUNKER_CREDS_SEAL = "${cfg.package}/libexec/bunker-creds-seal";
        };
        RunAtLoad = true;
        KeepAlive = true;
        StandardErrorPath = "/var/log/bunker-creds.log";
      };
    };
  };
}
