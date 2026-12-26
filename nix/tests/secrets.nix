# Evaluates the example secrets file and runs the script of every kind
# once. `apply` itself cannot run here, because it cannot reach a bunker
# from inside a build. The container test covers that.
{ pkgs, bunker }:
let
  inherit (pkgs) lib;
  secrets = bunker.lib.evalSecrets { modules = [ ./secrets-example.nix ]; };

  inherit (secrets) policy;
  entries = lib.listToAttrs (map (e: lib.nameValuePair "${e.group}/${e.name}" e) secrets.secrets);

  withoutPkgs =
    (import ../.. {
      pkgs = null;
      inherit lib;
    }).lib.evalSecrets
      { modules = [ ./secrets-example.nix ]; };

  conflict = bunker.lib.evalSecrets {
    modules = [
      ./secrets-example.nix
      ({ kinds, ... }: { groups.shared.secrets.internal-ca = kinds.password { }; })
    ];
  };
  borrowed = bunker.lib.evalSecrets {
    modules = [
      ./secrets-example.nix
      (
        { config, ... }:
        {
          hosts.web2.consumers.vpn.key = config.hosts.web1.consumers.vpn.key;
        }
      )
    ];
  };
  undeclared = bunker.lib.evalSecrets {
    modules = [
      ./secrets-example.nix
      { groups.myapp.grants.ghost = "r"; }
    ];
  };
  unnamed = bunker.lib.evalSecrets {
    modules = [
      ./secrets-example.nix
      (
        { config, ... }:
        {
          hosts.web1.consumers.sidecar.ca = config.shared.internal-ca;
        }
      )
    ];
  };
  elsewhere = bunker.lib.evalSecrets {
    inherit pkgs;
    modules = [
      ./secrets-example.nix
      (
        { mkKind, ... }:
        {
          groups.myapp.secrets.firmware-key = mkKind {
            runtimeInputs = [
              (pkgs.hello.overrideAttrs { meta.platforms = [ "riscv32-none" ]; })
              (pkgs.hello.overrideAttrs { meta.broken = true; })
            ];
            script = "hello > $out/value";
          };
        }
      )
    ];
  };
  withFiles =
    module:
    bunker.lib.evalSecrets {
      modules = [
        ./secrets-example.nix
        module
      ];
    };
  files = withFiles (
    { config, kinds, ... }:
    {
      hosts.web1 = {
        provisionKey = true;
        files.own = kinds.password { };
        files.token = config.groups.tokens.secrets.token;
        files.cert = {
          secret = config.shared.internal-ca;
          output = "cert";
        };
        files.login = {
          secret = kinds.passwordHash {
            password = config.groups.admin.secrets.password;
          };
          install = "/var/lib/login";
        };
        install."/etc/ca.crt" = {
          secret = config.shared.internal-ca;
          output = "cert";
          mode = "0444";
        };
        install."/var/lib/keys" = {
          secret = config.hosts.web1.consumers.vpn.key;
          unpack = true;
        };
      };
    }
  );
  # The same as `files`, but written with the names that it stands for.
  byHand = withFiles (
    { config, kinds, ... }:
    {
      hosts.web1 = {
        provisionKey = true;
        consumers = {
          bunker-file-own.value = kinds.password { };
          bunker-file-token."token@tokens" = config.groups.tokens.secrets.token;
          bunker-file-cert."internal-ca.cert@shared" = config.shared.internal-ca;
          bunker-file-login.value = kinds.passwordHash {
            password = config.groups.admin.secrets.password;
          };
        };
      };
    }
  );
  # The module of a host, with the policy of `files`.
  nixos =
    module:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = null;
      modules = [
        bunker.nixosModules.bunker-creds
        {
          nixpkgs.pkgs = pkgs;
          networking.hostName = "web1";
          services.bunker-creds = {
            enable = true;
            secrets = files.policy;
          };
        }
        module
      ];
    }).config.services.bunker-creds.files;
  darwin =
    hostName:
    (lib.evalModules {
      specialArgs = { inherit pkgs; };
      modules = [
        bunker.darwinModules.bunker-creds
        {
          options.launchd = lib.mkOption { type = lib.types.raw; };
          options.networking.hostName = lib.mkOption { default = hostName; };
          options.warnings = lib.mkOption { default = [ ]; };
          config.services.bunker-creds = {
            enable = true;
            secrets = files.policy;
          };
        }
      ];
    }).config;
  withSecret =
    kind:
    bunker.lib.evalSecrets {
      modules = [
        ./secrets-example.nix
        ({ kinds, ... }: { groups.tokens.secrets.short = kind kinds; })
      ];
    };
  fails = value: !(builtins.tryEval (builtins.deepSeq value value)).success;

  check = name: ok: lib.assertMsg ok "secrets test failed: ${name}";

  # Instances that read other instances have to run after them.
  ordered = lib.sort (a: b: a.inputs == { } && b.inputs != { }) (
    lib.filter (i: i ? script) secrets.secrets
  );
  target = i: output: if output == lib.head i.outputs then i.name else "${i.name}.${output}";
in
assert check "the policy can be evaluated without a package set" (withoutPkgs.policy == policy);
assert check "an id file that does not exist yet gives an unknown id" (
  policy.identities.web2.id == null
);
assert check "instances of a template unit are separate consumers" (
  policy.hosts.web2.consumers ? "worker@a" && policy.hosts.web2.consumers ? "worker@b"
);
assert check "and share one secret" (lib.count (e: e.group == "worker") secrets.secrets == 1);
assert check "a group that a secret is published to is declared" (
  policy.groups.backup-keys.grants == { }
);
assert check "a secret that could be guessed is refused" (
  lib.all (kind: fails (withSecret kind).policy) [
    (kinds: kinds.password { length = 10; })
    (kinds: kinds.passphrase { words = 4; })
    (kinds: kinds.random { bytes = 7; })
  ]
);
assert check "and one with 64 bits of entropy is not" (
  lib.all (kind: !fails (withSecret kind).policy) [
    (kinds: kinds.password { length = 11; })
    (kinds: kinds.passphrase { words = 5; })
    (kinds: kinds.random { bytes = 8; })
  ]
);
assert check "publish" (
  entries."host-web1/backup.service/age".publish == {
    public-key = "backup-keys/web1";
  }
);
assert check "every output of an input is passed on" (
  entries."host-web1/nginx.service/tls".inputs == {
    ca = "shared/internal-ca";
    "ca.cert" = "shared/internal-ca.cert";
  }
);
assert check "rotate" (entries."myapp/db-password".rotate == "90d");
assert check "an external secret is only named" (
  entries."host-web1/legacy.service/token" == {
    group = "host-web1";
    name = "legacy.service/token";
  }
);
assert check "a second unit loads an instance from where it is stored" (
  policy.hosts.web1.consumers.sidecar == [
    "db-password@myapp"
    "ssh.public-key@backup"
    "token@tokens"
  ]
  && !entries ? "sidecar/db-password"
);
assert check "a secret can be declared in a group" (
  entries ? "tokens/token" && policy.groups.tokens.grants == { }
);
assert check "a second unit has to name the group" (
  fails unnamed.policy.hosts.web1.consumers.sidecar
);
assert check "an external secret can be an input" (
  entries."host-web1/legacy.service/env".inputs == { token = "host-web1/legacy.service/token"; }
);
assert check "the needs of a host are the secrets its units load, each once" (
  lib.all (path: entries ? ${path}) secrets.needs.web1
  &&
    lib.subtractLists secrets.needs.web1 [
      "host-web1/backup.service/age"
      "myapp/db-password"
      "tokens/token"
      "shared/internal-ca"
    ] == [ "shared/internal-ca" ]
  && lib.unique secrets.needs.web1 == secrets.needs.web1
  && withoutPkgs.needs == secrets.needs
);
assert check "a secret whose tools do not exist on this platform does not break the file" (
  let
    script =
      builtins.readFile
        (lib.findFirst (e: e.name == "firmware-key") null elsewhere.secrets).script;
  in
  lib.hasInfix "cannot be generated on ${pkgs.stdenv.hostPlatform.system}" script
  && !lib.hasInfix "hello >" script
);
assert check "a file is the consumer that writes it" (
  files.outline == byHand.outline && files.needs == byHand.needs
);
assert check "a file cannot take an output that the secret does not have" (
  fails
    (withFiles (
      { config, ... }:
      {
        hosts.web1.files.ca = {
          secret = config.shared.internal-ca;
          output = "crt";
        };
      }
    )).policy
);
assert check "or that is not stored under a name of its own" (
  fails
    (withFiles (
      { kinds, ... }:
      {
        hosts.web1.files.ca = {
          secret = kinds.sshKey { };
          output = "public-key";
        };
      }
    )).policy
);
assert check "the files that an installer places" (
  files.installFiles.web1 == {
    "/etc/ca.crt" = {
      group = "shared";
      name = "internal-ca.cert";
      mode = "0444";
      unpack = false;
    };
    "/var/lib/bunker-creds/identity.key" = {
      group = "hostkeys";
      name = "web1";
      mode = "0400";
      unpack = false;
    };
    "/var/lib/keys" = {
      group = "host-web1";
      name = "vpn.service/key";
      mode = "0400";
      unpack = true;
    };
    "/var/lib/login" = {
      group = "host-web1";
      name = "bunker-file-login.service/value";
      mode = "0400";
      unpack = false;
    };
  }
  && files.installFiles.web2 == { }
);
assert check "a secret that is stored nowhere cannot be installed" (
  fails
    (withFiles (
      { kinds, ... }:
      {
        hosts.web1.install."/etc/pw".secret = kinds.password { };
      }
    )).installFiles
);
assert check "a host takes the credentials and paths of its files from the policy" (
  let
    of = lib.mapAttrs (_: file: { inherit (file) credentials path; }) (nixos { });
  in
  of == {
    own = {
      credentials = [ "value" ];
      path = "/run/bunker-files/own";
    };
    token = {
      credentials = [ "token@tokens" ];
      path = "/run/bunker-files/token";
    };
    cert = {
      credentials = [ "internal-ca.cert@shared" ];
      path = "/run/bunker-files/cert";
    };
    login = {
      credentials = [ "value" ];
      path = "/var/lib/login";
    };
  }
);
assert check "a host can name other credentials" (
  (nixos { services.bunker-creds.files.token.credentials = [ "other@tokens" ]; }).token.credentials
  == [ "other@tokens" ]
);
assert check "but not another path than the one that is installed" (
  fails (nixos { services.bunker-creds.files.login.path = "/run/login"; }).login.path
);
assert check "a Mac takes them from the policy as well" (
  let
    inherit ((darwin "web1").services.bunker-creds) files;
  in
  files.token.credential == "token@tokens"
  && files.own.credential == "value"
  && files.login.path == "/var/lib/login"
);
assert check "a Mac that the policy does not know is told so" (
  (darwin "web1").warnings == [ ] && lib.length (darwin "other").warnings == 1
);
assert check "a host has its own value unless the secret is in a group" (
  entries ? "host-web1/myapp.service/session-key"
  && !entries ? "myapp/session-key"
  && lib.elem "myapp/db-password" secrets.needs.web1
  && lib.elem "myapp/db-password" secrets.needs.web2
);
assert check "the secret of a unit cannot be loaded elsewhere" (
  fails borrowed.policy.hosts.web2.consumers
);
assert check "conflicting declarations are rejected" (fails (map (i: i.name) conflict.secrets));
assert check "undeclared identities are rejected" (fails undeclared.policy);
pkgs.runCommand "bunker-secrets-test" { nativeBuildInputs = [ pkgs.openssl ]; } ''
  bunker=$PWD/bunker
  mkdir -p bunker/host-web1/legacy.service
  echo by-hand > bunker/host-web1/legacy.service/token
  ${lib.concatMapStrings (i: ''
    echo "generating ${i.group}/${i.name}"
    work=$(mktemp -d)
    mkdir "$work/in" "$work/out" "$work/prompts"
    ${lib.concatStrings (
      lib.mapAttrsToList (name: path: ''
        cp "$bunker/${path}" "$work/in/${name}"
      '') i.inputs
    )}
    ${lib.concatMapStrings (p: ''
      echo typed-in > "$work/prompts/${p.name}"
    '') i.prompts}
    (cd "$work" && in=$work/in out=$work/out prompts=$work/prompts ${i.script})
    mkdir -p "$(dirname "$bunker/${i.group}/${i.name}")"
    ${lib.concatMapStrings (output: ''
      test -s "$work/out/${output}"
      cp "$work/out/${output}" "$bunker/${i.group}/${target i output}"
    '') i.outputs}
  '') ordered}

  test "$(wc -c < bunker/myapp/db-password)" -eq 24
  test "$(cat bunker/host-web1/postfix.service/smtp-pass)" = typed-in
  test "$(tr -cd - < bunker/admin/password | wc -c)" -eq 5
  grep -q '^\$y\$' bunker/host-web1/login.service/hash
  grep -q '^DB_PASSWORD=.\{24\}$' bunker/host-web1/myapp.service/env
  test "$(wc -c < bunker/host-web1/vpn.service/key.public-key)" -eq 45
  grep -q 'PRIVATE KEY' bunker/host-web1/sso.service/issuer-key
  grep -q '^admin:' bunker/host-web1/nginx.service/htpasswd
  test "$(cat bunker/host-web1/legacy.service/env)" = TOKEN=by-hand

  openssl verify -CAfile bunker/shared/internal-ca.cert bunker/host-web1/nginx.service/tls.cert
  openssl x509 -in bunker/host-web1/nginx.service/tls.cert -noout -ext subjectAltName | grep -q www.internal
  touch $out
''
