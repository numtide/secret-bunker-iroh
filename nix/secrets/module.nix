{
  lib,
  config,
  ...
}:
let
  inherit (lib) mkOption types;
  instance = types.addCheck types.raw (v: v._type or null == "bunker-instance") // {
    description = "secret instance (the result of a kind)";
  };
  # Records where an instance is stored, so that it can be used as an
  # input of another instance.
  place =
    value: group: name:
    value // { _placed = { inherit group name; }; };
  # A credential of a unit. An instance that is already stored somewhere
  # is not stored again. The unit loads it as `<name>@<group>`, and the
  # option has to be named like that, so that the name in the
  # configuration is the name the unit sees.
  consume =
    host: app: cred: value:
    let
      loaded = "${value._placed.name}@${value._placed.group}";
      # Every output but the first is stored as `<name>.<output>`.
      outputs = map (output: "${value._placed.name}.${output}@${value._placed.group}") (
        lib.tail value.outputs
      );
      option = "hosts.${host}.consumers.${app}";
      # The instances of a template unit share one group.
      group = config.hosts.${host}.units.${app}.group or (lib.head (lib.splitString "@" app));
    in
    if value ? _placed then
      # A unit that reads the group of another unit loads its secrets
      # under their own names.
      if
        value._placed == {
          inherit group;
          name = cred;
        }
      then
        value
      else if lib.hasInfix "/" value._placed.name then
        throw "bunker secrets: ${option}.${cred} is the credential of one unit on one host (${value._placed.group}/${value._placed.name}), and no other unit can load it. Declare it in a group to share it"
      else if cred != loaded && !lib.elem cred outputs then
        throw "bunker secrets: ${option}.${cred} is already stored as ${value._placed.group}/${value._placed.name}. Name the credential ${option}.\"${loaded}\" to load it from there"
      else
        value
    else if lib.hasInfix "@" cred then
      throw "bunker secrets: ${option}.\"${cred}\" names a group, so it has to be assigned an instance that is stored there"
    else
      place value "host-${host}" "${app}.service/${cred}";

  # The first output is stored under the name of the secret, every other
  # one as `<name>.<output>`.
  suffix =
    option:
    { secret, output, ... }:
    if output == null || output == lib.head secret.outputs then
      ""
    else if lib.elem output secret.outputs then
      ".${output}"
    else
      throw "bunker secrets: ${option} has no output ${output}, only ${lib.concatStringsSep ", " secret.outputs}";
  # The credential from which `bunker-file-<name>` writes a file.
  fileCredential =
    option: file:
    if file.secret ? _placed then
      "${file.secret._placed.name}${suffix option file}@${file.secret._placed.group}"
    else if suffix option file == "" then
      "value"
    else
      throw "bunker secrets: ${option} needs a secret that is declared elsewhere, for example in a group, to load its output ${file.output}";
  # A secret, and which of its outputs is meant.
  outputOptions = {
    secret = mkOption {
      type = instance;
      description = "The secret.";
    };
    output = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "public-key";
      description = "The output of the secret. Unset is the first one.";
    };
  };
in
{
  options = {
    bunker = {
      id = mkOption {
        type = types.str;
        description = "EndpointId of the bunker.";
      };
      addr = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Direct addresses of the bunker. Empty means discovery by EndpointId.";
      };
    };

    identities = mkOption {
      default = { };
      description = "Keys known to the bunker: hosts, people and other clients.";
      type = types.attrsOf (
        types.submodule (
          { config, ... }:
          {
            options = {
              id = mkOption {
                type = types.nullOr types.str;
                default =
                  if config.idFile != null && builtins.pathExists config.idFile then
                    lib.trim (builtins.readFile config.idFile)
                  else
                    null;
                defaultText = "contents of idFile";
                description = ''
                  EndpointId of the key. `apply` skips an identity without
                  an id until the id is known.
                '';
              };
              idFile = mkOption {
                type = types.nullOr types.path;
                default = null;
                description = "File that contains the id. It may not exist yet.";
              };
              serviceAdmin = mkOption {
                type = types.bool;
                default = false;
                description = "Whether the identity may administer the whole bunker.";
              };
            };
          }
        )
      );
    };

    hosts = mkOption {
      default = { };
      description = "Hosts that run bunker-creds. Each needs an identity of the same name.";
      type = types.attrsOf (
        types.submodule (
          { name, config, ... }:
          {
            options.provisionKey = mkOption {
              type = types.bool;
              default = false;
              description = ''
                Let `apply` create the key of this host and keep it in
                the bunker, as `hostkeys/<host>`. An installer fetches it
                from there and puts it on the host. `apply` reads the id
                from the bunker, so the identity needs no `id`.
              '';
            };
            options.units = mkOption {
              default = { };
              example = lib.literalExpression ''{ myapp-setup.group = "myapp"; }'';
              description = ''
                Units that read the group of another unit instead of the
                group that is named after them. Use it when two units load
                the same secrets under the same names.
              '';
              type = types.attrsOf (
                types.submodule {
                  options.group = mkOption {
                    type = types.str;
                    description = "The group that the unit reads its credentials from.";
                  };
                }
              );
            };
            options.consumers = mkOption {
              default = { };
              example = lib.literalExpression "{ myapp.db-password = kinds.password { }; }";
              description = ''
                Credentials per app, as `<app>.<credential> = <instance>`.
                The unit `<app>.service` on this host can load them. A new
                secret belongs to this unit alone. To share one, declare it
                in a group and assign it here.
              '';
              type = types.attrsOf (types.attrsOf instance);
              apply = lib.mapAttrs (app: lib.mapAttrs (consume name app));
            };
            options.files = mkOption {
              default = { };
              example = lib.literalExpression ''
                {
                  myapp-env = kinds.envFile { DB_PASSWORD = config.groups.myapp.secrets.db-password; };
                  ca-crt = {
                    secret = config.groups.pki.secrets.ca;
                    output = "cert";
                  };
                }
              '';
              description = ''
                Secrets that bunker-creds writes to a file of this host, by
                the name of the file in `services.bunker-creds.files`. The
                value is a secret, or a set with the options below. This is
                short for the consumer `bunker-file-<name>`.
              '';
              type = types.attrsOf (
                types.coercedTo instance (secret: { inherit secret; }) (
                  types.submodule {
                    options = outputOptions // {
                      install = mkOption {
                        type = types.nullOr types.str;
                        default = null;
                        example = "/var/lib/bunker-files/password-hash";
                        description = ''
                          Path of a file that has to be there before the
                          bunker can be asked, for example when users are
                          created at boot. An installer places it, and
                          bunker-creds keeps it up to date there.
                        '';
                      };
                    };
                  }
                )
              );
            };
            options.install = mkOption {
              default = { };
              example = lib.literalExpression ''
                { "/etc/ssh/ssh_host_ed25519_key".secret = config.shared.web1-host-key; }
              '';
              description = ''
                Secrets that an installer places on the disk of this host,
                by their path. bunker-creds does not touch them.
              '';
              type = types.attrsOf (
                types.submodule {
                  options = outputOptions // {
                    mode = mkOption {
                      type = types.str;
                      default = "0400";
                      description = "The permissions of the file.";
                    };
                    unpack = mkOption {
                      type = types.bool;
                      default = false;
                      description = "The secret is a tar archive that is unpacked in the path.";
                    };
                  };
                }
              );
              apply = lib.mapAttrs (
                path: file:
                let
                  option = "hosts.${name}.install.\"${path}\"";
                  placed =
                    file.secret._placed
                      or (throw "bunker secrets: ${option} needs a secret that is declared elsewhere, for example in a group");
                in
                {
                  inherit (file) mode unpack;
                  inherit (placed) group;
                  name = placed.name + suffix option file;
                }
              );
            };
            config =
              let
                option = file: "hosts.${name}.files.${file}";
              in
              {
                consumers = lib.mapAttrs' (
                  file: value:
                  lib.nameValuePair "bunker-file-${file}" {
                    ${fileCredential (option file) value} = value.secret;
                  }
                ) config.files;
                install = lib.mapAttrs' (
                  file: value:
                  lib.nameValuePair value.install {
                    inherit (value) output;
                    secret = config.consumers."bunker-file-${file}".${fileCredential (option file) value};
                  }
                ) (lib.filterAttrs (_: value: value.install != null) config.files);
              };
          }
        )
      );
    };

    shared = mkOption {
      default = { };
      description = ''
        Instances that are not a credential of a unit, for example a CA
        that signs certificates. They are stored in the group `shared`.
      '';
      type = types.attrsOf instance;
      apply = lib.mapAttrs (name: value: place value "shared" name);
    };

    groups = mkOption {
      default = { };
      description = ''
        Grants in addition to those the hosts get for their consumers,
        and secrets that are stored in a group without being the
        credential of its unit.
      '';
      type = types.attrsOf (
        types.submodule (
          { name, ... }:
          {
            options.secrets = mkOption {
              type = types.attrsOf instance;
              default = { };
              example = lib.literalExpression "{ env = kinds.password { }; }";
              description = ''
                Instances stored as `<group>/<name>`, which several units
                and hosts can share. A unit loads one as the credential
                `<name>@<group>`, or as `<name>` if the group has the name
                of the unit.
              '';
              apply = lib.mapAttrs (secret: value: place value name secret);
            };
            options.grants = mkOption {
              type = types.attrsOf types.str;
              default = { };
              example = {
                ci = "rw";
              };
              description = "Permissions (`r`, `rw` or `rwa`) per identity.";
            };
          }
        )
      );
    };

    kinds = mkOption {
      type = types.attrsOf types.raw;
      default = { };
      description = "Additional kinds. They are passed to modules together with the built-in ones.";
    };
  };

  config._module.args.kinds = config._module.args.builtinKinds // config.kinds;
}
