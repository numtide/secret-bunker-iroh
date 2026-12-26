# evalSecrets: evaluates secrets modules into the file that
# `secret-bunker-iroh apply` reads.
#
#   policy  identities, hosts and grants as an attrset. It needs no
#           package set, so a NixOS host can read it cheaply.
#   file    derivation of the complete file, with the generators
#   outline the file as an attrset, without the scripts. Evaluating it
#           instantiates no package, and `apply --dry-run` can read it.
#   needs   the secrets that the units of each host load, as `group/name`.
#           With the report of `apply --json` it tells what a host lacks.
#   installFiles
#           per host and path, the secrets that an installer has to place
#           before the host can ask the bunker
{ lib, packagesFor }:
let
  mkKind = import ./mk-kind.nix;

  evalSecrets =
    {
      # Only needed for `file`.
      pkgs ? throw "evalSecrets: pkgs is required to build generator scripts",
      modules,
    }:
    let
      cfg =
        (lib.evalModules {
          modules = [
            ./module.nix
            { _module.args.builtinKinds = import ./kinds.nix { inherit lib pkgs mkKind; }; }
          ]
          ++ modules;
          specialArgs = {
            inherit pkgs mkKind;
          };
        }).config;

      hostConsumers = lib.concatMap (h: lib.concatMap lib.attrValues (lib.attrValues h.consumers)) (
        lib.attrValues cfg.hosts
      );
      provisioned = lib.filterAttrs (_: h: h.provisionKey) cfg.hosts;
      hostKeys = lib.mapAttrsToList (
        host: _:
        mkKind {
          outputs = [
            "value"
            "id"
          ];
          runtimeInputs = [ (packagesFor pkgs).secret-bunker-iroh ];
          script = ''
            secret-bunker-iroh keygen-endpoint --out "$out/value" > "$out/id"
          '';
        }
        // {
          _placed = {
            group = "hostkeys";
            name = host;
          };
        }
      ) provisioned;
      declared =
        hostConsumers
        ++ lib.attrValues cfg.shared
        ++ lib.concatMap (g: lib.attrValues g.secrets) (lib.attrValues cfg.groups);
      placed = lib.filter (i: !i.external) declared ++ hostKeys;

      # The group and name of the entity a published output is named after.
      publishName =
        i:
        if lib.hasPrefix "host-" i._placed.group && i.scope == "host" then
          lib.removePrefix "host-" i._placed.group
        else if i._placed.group == "shared" then
          i._placed.name
        else
          i._placed.group;

      # An instance used as input without being declared elsewhere is
      # stored next to the instance that uses it.
      withInputs =
        i:
        let
          inputs = lib.mapAttrs (
            name: input:
            if input ? _placed then
              input
            else
              input
              // {
                _placed = {
                  inherit (i._placed) group;
                  name = "${i._placed.name}.${name}";
                };
              }
          ) i.inputs;
        in
        [ (i // { inherit inputs; }) ] ++ lib.concatMap withInputs (lib.attrValues inputs);

      path = p: "${p.group}/${p.name}";

      entry = i: {
        inherit (i._placed) group name;
        inherit (i) outputs rotate validation;
        publish = lib.mapAttrs (_: group: "${group}/${publishName i}") i.publish;
        inputs = lib.concatMapAttrs (
          name: input:
          lib.listToAttrs (
            lib.imap0 (n: output: {
              name = if n == 0 then name else "${name}.${output}";
              value = path input._placed + lib.optionalString (n != 0) ".${output}";
            }) input.outputs
          )
        ) i.inputs;
        prompts = lib.mapAttrsToList (name: p: {
          inherit name;
          description = p.description or "";
        }) i.prompts;
        script =
          let
            system = pkgs.stdenv.hostPlatform.system;
            # nixpkgs refuses packages that are unsupported or broken here.
            missing = lib.filter (p: !(builtins.tryEval p.drvPath).success) i.runtimeInputs;
          in
          # A tool that does not exist here must not keep the other
          # secrets from being generated, or the file from being read.
          if missing != [ ] then
            pkgs.writeShellScript "secret-generator" ''
              echo "cannot be generated on ${system}, which lacks ${
                lib.concatMapStringsSep ", " lib.getName missing
              }" >&2
              exit 1
            ''
          else
            pkgs.writeShellScript "secret-generator" ''
              set -euo pipefail
              umask 077
              export PATH=${lib.makeBinPath ([ pkgs.coreutils ] ++ i.runtimeInputs)}
              ${i.script}
            '';
      };

      # A secret without a script is one that `apply` neither generates
      # nor prunes.
      external = i: { inherit (i._placed) group name; };

      entries = map (i: if i.external then external i else entry i) (
        lib.concatMap withInputs (declared ++ hostKeys)
      );
      byPath = lib.groupBy (e: "${e.group}/${e.name}") entries;
      # Comparing the scripts instantiates their packages, so the outline
      # leaves them out before it compares.
      secretsOf =
        shown:
        lib.mapAttrsToList (
          p: same:
          let
            first = shown (lib.head same);
          in
          if lib.all (e: shown e == first) same then
            first
          else
            throw "bunker secrets: ${p} is declared several times with different arguments"
        ) byPath;
      secrets = secretsOf lib.id;

      publishGroups = lib.concatMap (i: lib.attrValues i.publish) placed;
      groups =
        lib.genAttrs
          (
            publishGroups
            ++ lib.optional (cfg.shared != { }) "shared"
            ++ lib.optional (provisioned != { }) "hostkeys"
          )
          (_: {
            grants = { };
          })
        // lib.mapAttrs (_: g: { inherit (g) grants; }) cfg.groups;

      undeclared =
        lib.concatLists (
          lib.mapAttrsToList (
            group: g:
            map (identity: "group ${group} grants to ${identity}") (
              lib.filter (identity: !cfg.identities ? ${identity}) (lib.attrNames g.grants)
            )
          ) groups
        )
        ++ map (host: "host ${host}") (
          lib.filter (host: !cfg.identities ? ${host}) (lib.attrNames cfg.hosts)
        );

      # A host can read the group that is named after one of its apps, so
      # an app must not have the name of a group that holds other secrets.
      reserved = lib.filter (
        app:
        lib.elem (lib.head (lib.splitString "@" app)) [
          "shared"
          "hostkeys"
        ]
      ) (lib.concatMap (h: lib.attrNames h.consumers) (lib.attrValues cfg.hosts));

      policy = {
        bunker = { inherit (cfg.bunker) id addr; };
        identities = lib.mapAttrs (
          name: i:
          {
            inherit (i) id serviceAdmin;
          }
          // lib.optionalAttrs (provisioned ? ${name}) { idSecret = "hostkeys/${name}.id"; }
        ) cfg.identities;
        hosts = lib.mapAttrs (_: h: {
          consumers = lib.mapAttrs (_: lib.attrNames) h.consumers;
          inherit (h) units;
          # Only for the modules of the host, see `applied`. A file can also
          # be declared as the consumer that writes it.
          files = lib.concatMapAttrs (
            unit: creds:
            let
              name = lib.removePrefix "bunker-file-" unit;
            in
            lib.optionalAttrs (name != unit) {
              ${name} = {
                credentials = lib.attrNames creds;
                path = h.files.${name}.install or null;
              };
            }
          ) h.consumers;
        }) cfg.hosts;
        inherit groups;
      };
      # `apply` refuses fields that it does not know.
      applied = result.policy // {
        hosts = lib.mapAttrs (_: h: removeAttrs h [ "files" ]) result.policy.hosts;
      };
      result = {
        config = cfg;
        policy =
          if reserved != [ ] then
            throw "bunker secrets: an app cannot be named ${lib.head reserved}, the group of that name is reserved"
          else if undeclared == [ ] then
            policy
          else
            throw "bunker secrets: no identity declared for: ${lib.concatStringsSep ", " undeclared}";
        inherit secrets;
        outline = applied // {
          secrets = secretsOf (e: removeAttrs e [ "script" ]);
        };
        needs = lib.mapAttrs (
          host: h:
          lib.unique (
            map (i: path i._placed) (lib.concatMap lib.attrValues (lib.attrValues h.consumers))
            ++ lib.optional h.provisionKey "hostkeys/${host}"
          )
        ) cfg.hosts;
        installFiles = lib.mapAttrs (
          host: h:
          h.install
          // lib.optionalAttrs h.provisionKey {
            "/var/lib/bunker-creds/identity.key" = {
              group = "hostkeys";
              name = host;
              mode = "0400";
              unpack = false;
            };
          }
        ) cfg.hosts;
        file = pkgs.writeText "secrets.json" (builtins.toJSON (applied // { inherit secrets; }));
      };
    in
    result;
in
{
  inherit evalSecrets mkKind;
}
