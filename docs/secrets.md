# Declarative secrets with `apply`

When managing multiple machines to use a bunker,
setting up identities, groups, grants and secret values by hand gets tedious.

To counter that, you can describe the state in one file and let `secret-bunker-iroh apply` bring the bunker in line with it.
`apply` creates the identities, groups and grants that the file describes,
and then creates or rotates the secret values.

The file is plain JSON, so you can write it by hand or produce it with any tool.
The last part of this page describes a Nix library that generates it.

```sh
secret-bunker-iroh apply --file secrets.json \
    [--dry-run] [--prune] [--rotate-due] [--regenerate GROUP/NAME]... [--no-prompt] [--no-sandbox]
```

```json
{
  "bunker": { "id": "1a98…", "addr": [] },
  "identities": {
    "web1":  { "id": "…" },
    "web2":  { "id": null },
    "alice": { "id": "…", "serviceAdmin": true },
    "ci":    { "id": "…" }
  },
  "hosts": {
    "web1": { "consumers": { "myapp": ["db-password"], "wireguard-wg0": ["private-key"] } }
  },
  "groups": {
    "myapp": { "grants": { "ci": "rw", "alice": "rwa" } }
  },
  "secrets": [
    { "group": "myapp", "name": "db-password",
      "outputs": ["value"], "rotate": "90d", "script": "./gen/password.sh" },

    { "group": "host-web1", "name": "wireguard-wg0.service/private-key",
      "outputs": ["value", "public-key"],
      "publish": { "public-key": "wg-peers/web1" },
      "script": "./gen/wireguard.sh" },

    { "group": "nginx", "name": "tls",
      "outputs": ["value", "cert"],
      "inputs": { "ca": "shared/ca", "ca.cert": "shared/ca.cert" },
      "script": "./gen/cert.sh" },

    { "group": "postfix", "name": "smtp-pass",
      "outputs": ["value"],
      "prompts": [{ "name": "value", "description": "SMTP relay password" }],
      "script": "./gen/prompt.sh" }
  ]
}
```

`apply` needs the key of a service admin, and that key needs `rw` on the
groups whose secrets it generates. All groups it generates itself, will have `rw` access.
`apply` prints every change it makes and is idempotent.
Changes are printed to stdout and problems to stderr.

## Access

### What the file says

`bunker` names the bunker that `apply` connects to. `addr` is a list of
`ip:port` addresses and is only needed in networks where the bunker cannot
be discovered by its id.

`identities` lists the keys that the bunker should know. The id of a host
is often not known when you first describe it, because the host creates
its key on first boot. In that case set `"id": null`. Such an identity is
pending and `apply` skips it until you fill in the id. If the bunker
already knows an identity of that name, `apply` leaves it and its grants
as they are. An identity can also say `"idSecret": "group/name"`. Then
`apply` reads the id from that secret as soon as the secret exists. This
is used for host keys that `apply` generates, see "Host keys from the
bunker" below.

`hosts` lists the machines that run
[bunker-creds](../bunker-creds/README.md). Every host needs an identity of
the same name. Under `consumers` you list the units of the host and the
credentials they load. For each unit the host gets an `r` grant on the
group that has the name of the unit, and one on its own group
`host-<name>`. These are the two groups in which bunker-creds looks for a
credential. A credential named `<secret>@<group>` is looked up in that
group instead, and the host gets an `r` grant on it. `apply` creates
these groups if they do not exist. A unit listed under `units`, as in
`"units": { "myapp-setup": { "group": "myapp" } }`, reads that group
instead of the one with its own name. An instance of a
template unit is written as `myapp@a`, and it uses the group `myapp` like
every other instance of that template.

`groups` is for all other grants, typically those of people and of CI.

A group that an entry under `secrets` stores a value in does not have to
be listed. `apply` creates it, and it counts as a group that the file
mentions.

### What `apply` changes

For a group that appears in the file, the file is the complete list of
grants. `apply` adds what is missing and revokes what is not listed. There
is one exception. The key that runs `apply` keeps its own grant unless the
file says otherwise, because a group needs an admin and that key is
often the only one. `apply` refuses a file that would leave a group
without an admin, before it changes anything.

Groups and identities that the file does not mention are not touched.
This has a consequence that is easy to miss. If you delete a host from
`hosts`, its groups are no longer mentioned and the host keeps its access.
To take the access away, remove the identity of the host, or list the
group under `groups` without a grant for it.

With `--prune`, `apply` also removes identities that are not in the
file. It never removes the identity that runs it, and it never deletes
groups. `--prune` also deletes secrets, see "Removing secrets" below.

If the id of an identity changes, `apply` removes the identity and adds it
again with the new id. Removing an identity makes the bunker encrypt the
groups that the identity could read with a new key.

To rename an identity, change the name in the file and run `apply` with
`--prune`. The bunker does not accept the same id under two names, so
without `--prune` the command stops before it changes anything.

If a host already runs units that load credentials from bunker-creds, you
do not have to write its `hosts` entry by hand.
`bunker-creds print-grants` prints it.

## Secret values

### What the file says

Every entry under `secrets` describes one script and the place where its
results are stored.

| Field | Meaning |
|---|---|
| `group`, `name` | Where the first output is stored. |
| `outputs` | The files that the script writes. The first one is stored as `group/name`, every other one as `group/name.<output>`. |
| `publish` | Outputs that are stored a second time at another `group/name`. A typical case is a public key that other hosts need to read. |
| `inputs` | Secrets that the script needs, written as `<file name>: <group/name>`. |
| `prompts` | Values that a person has to type in. |
| `rotate` | The maximum age of the value. It is a number followed by `s`, `m`, `h`, `d`, `w` or `y`. |
| `validation` | Any JSON value. The secret is generated again when it changes. Use it for settings that end up in the secret, such as the names in a certificate. |
| `script` | The program to run. A relative path is taken relative to the secrets file. Leave it out for a secret that gets into the bunker by other means. If an entry has other fields but no script, `apply --dry-run` still tells whether the secret would be generated, and a real run fails for it. |

`outputs` can be left out if the script writes a single file named `value`.

### Writing a script

A script finds its inputs as files in the directory `$in` and the typed-in
values as files in `$prompts`. It has to write every output as a file into
`$out`. An output that is empty counts as a failure, because an empty
secret is almost always the result of a command that went wrong.

```sh
#!/bin/sh
wg genkey > "$out/value"
wg pubkey < "$out/value" > "$out/public-key"
```

The script starts in an empty directory. Of your environment it only sees
`PATH`. `HOME` points to the empty directory. Everything else is dropped,
so that tokens in your shell do not leak into a script and the result does
not depend on who runs the command.

Scripts also run in a [bubblewrap](https://github.com/containers/bubblewrap)
sandbox. They have no network and can only read the program directories
of the system and the directory that contains the script. This needs
`bwrap` to be installed. The Nix apps described below bring it along. Pass
`--no-sandbox` to run the scripts without it.

There is no `bwrap` on macOS, so the Nix apps pass `--no-sandbox` there. A
secret whose `runtimeInputs` do not exist on the machine that runs `apply`
fails with a message that names them. The other secrets are not affected.

### Which scripts `apply` runs

`apply` runs the script of an entry in five cases:

- One of the outputs does not exist yet.
- You passed `--rotate-due` and the first output is older than `rotate`.
- You named the entry with `--regenerate`.
- One of its inputs has changed since the script last ran.
- Its `validation` has changed since the script last ran.

For the last two cases `apply` notes the `validation` and the versions of
the inputs in a secret named `group/name.generated-from`. A secret that
exists without this note was stored by hand. `apply` keeps its value and
writes the note, so only later changes generate it again.

Entries are processed in an order that puts inputs before the entries that
use them. If a script fails, `apply` reports it, skips the entries that
depend on it, carries on with the rest and exits with status 1 at the end.
In such a run `--prune` does not delete any secrets.

Every write names the version it expects to replace. If somebody else
changed the secret in the meantime, the entry fails and the other change
is kept.

`--no-prompt` makes entries that need typed-in values fail instead of
waiting for input, which is what you want in CI.

### Removing secrets

Deleting an entry from the file does not delete its secret. Run `apply`
with `--prune` for that. For every group that the file mentions, `--prune`
deletes the secrets that no entry accounts for. A secret that an entry
reads as an input is kept. Groups that the file does not mention are left
alone.

This also affects secrets that `apply` did not create, such as a value
that someone stored by hand. List such a secret as an entry without a
script, and `--prune` keeps it. As long as nobody has stored it, every
run reports it as missing together with the `client put` command that
stores it. Such an entry can only have a group and a name:

```json
{ "group": "myapp", "name": "license-key" }
```

Run `apply --prune --dry-run` first. It prints a line such as
`- secret myapp/old-token` for everything it would delete, and a deleted
secret cannot be brought back unless a script can create it again.

Remove a credential from the units that load it before you delete its
secret. A unit that still asks for a deleted secret waits for it the next
time it starts. Deleting a secret also does not undo that hosts have had
it.

### Things to keep in mind

Changing a script does not change values that already exist. Use
`--regenerate` if you want a new value.

Hosts that run bunker-creds restart the affected units when a value
changes. That makes rotation safe for secrets that only the consuming unit
has to know, such as a password that the unit sets itself on start. Do not
give `rotate` to a secret that also has to be changed somewhere else, for
example at an external provider.

## Dry runs and CI

`--dry-run` prints the changes without making them: the identities, groups
and grants that would change and the secrets that would be generated. The
exit status is 2 if there is anything, which is useful as a check.

`--json` prints a report for other programs on stdout and moves the lines
above to stderr. In a dry run `generated` and `deleted` are what a run
would generate and delete:

```json
{
  "generated": ["myapp/db-password"],
  "waiting": [{ "secret": "legacy/env", "needs": ["legacy/token"] }],
  "missing": ["legacy/token"],
  "failed": [],
  "deleted": []
}
```

A secret is `waiting` when it is made from one that somebody has to store
first. That is not a failure. `apply` generates it in the run after the
secret was stored.

A common setup is to let CI run `apply --no-prompt` after every merge, and
`apply --rotate-due --no-prompt` on a schedule. The key that CI uses is a
service admin, so treat the CI system as carefully as an admin's machine.

## Nix

The flake, and `default.nix` for use without flakes, contains a module
system in which you describe hosts and their credentials once. It produces
the JSON file from that description.

```nix
# secrets.nix
{ config, kinds, pkgs, ... }:
{
  bunker.id = "1a98…";

  identities = {
    web1.idFile = ./ids/web1;      # pending until the file exists
    alice = { id = "…"; serviceAdmin = true; };
    ci.id = "…";
  };

  hosts.web1.consumers = {
    myapp.db-password           = kinds.password { length = 32; rotate = "90d"; };
    myapp.session-key           = kinds.random { bytes = 64; format = "base64"; };
    backup.age                  = kinds.ageKey { scope = "host"; publish.public-key = "backup-keys"; };
    nginx.tls                   = kinds.tlsCert { ca = config.shared.internal-ca; names = [ "web1.internal" ]; };
    postfix.smtp-pass           = kinds.prompt { description = "SMTP relay password"; };
    legacy.token                = kinds.external { };
  };

  shared.internal-ca = kinds.tlsCa { subject = "Internal CA"; };

  groups.myapp.grants = { ci = "rw"; alice = "rwa"; };
}
```

A line such as `hosts.web1.consumers.myapp.db-password = kinds.password { }`
is all you write for a credential. It makes `myapp.service` on `web1` load
the credential, it gives `web1` the grant it needs to read it, and it
tells `apply` how to create the value.

### Where values are stored

The kind decides whether a value is shared between hosts or belongs to one
host. The built-in kinds are shared, which is `scope = "app"`. Pass
`scope = "host"` to a kind when every host needs its own value.

| Declared as | Stored at |
|---|---|
| consumer, kind with app scope | `<app>/<credential>` |
| consumer, kind with host scope | `host-<host>/<app>.service/<credential>` |
| `hosts.<host>.files.<name>`, new secret | like the credential `value` of a consumer `bunker-file-<name>` |
| `shared.<name>` | `shared/<name>` |
| `groups.<group>.secrets.<name>` | `<group>/<name>` |
| instance that is only used as an input | `<group>/<name>.<input>`, next to the instance that uses it |

You can declare the same shared credential on several hosts. The
declarations have to be identical, and all of these hosts get the same
value.

`shared` is for values that no unit loads directly, such as a certificate
authority that only signs other certificates.

When a second unit needs the same value, assign the instance that is
already declared, and name the credential `<secret>@<group>` after the
place where it is stored:

```nix
hosts.web1.consumers.sidecar."db-password@myapp" = config.hosts.web1.consumers.myapp.db-password;
```

`sidecar.service` then loads the same secret as `myapp.service`, and
finds it in `$CREDENTIALS_DIRECTORY/db-password@myapp`. Another output of
the instance is loaded as `"<secret>.<output>@<group>"`. A credential
with host scope belongs to one unit and cannot be loaded by another.

When the second unit has to load the secrets under the same names, which
is the case for two units of one NixOS module, let it read the group of
the first one:

```nix
hosts.web1.units.myapp-setup.group = "myapp";
```

`myapp-setup.service` then finds `db-password` in the group `myapp`
without `@` in the name.

A host that loads one secret of a group can read the whole group. Do not
load from `shared` for that reason. Declare the secret in a group of its
own instead:

```nix
groups.mail.secrets.smtp-password = kinds.password { };
hosts.web1.consumers.myapp."smtp-password@mail" = config.groups.mail.secrets.smtp-password;
```

### Files

Some programs can only read a secret from a file. Declare it under `files`,
and bunker-creds writes it to `/run/bunker-files/<name>` on the host:

```nix
hosts.web1.files = {
  # a new secret
  myapp-env = kinds.envFile { DB_PASSWORD = config.groups.myapp.secrets.db-password; };

  # a secret that is declared elsewhere
  smtp-password = config.groups.mail.secrets.smtp-password;

  # an output other than the first one
  ca-crt = {
    secret = config.groups.pki.secrets.ca;
    output = "cert";
  };
};
```

The configuration of the host only adds what is specific to it, such as the
owner of the file or the services to restart:

```nix
services.bunker-creds.files.myapp-env = {
  owner = "myapp";
  restartUnits = [ "myapp" ];
};
```

On NixOS a systemd unit called `bunker-file-<name>` writes the file. You see
that name in the journal and, for a new secret, as its group in the output of
`apply`.

### Files that an installer places

Some files have to exist before the host can reach the bunker, for example
its ssh host key, or a password hash that is read at boot. Whatever installs
the host has to put them on the disk. There are two ways to declare them:

| Option | After the installation |
|---|---|
| `files.<name>.install = "<path>"` | bunker-creds keeps the file up to date |
| `install."<path>"` | bunker-creds never touches the file |

```nix
hosts.web1 = {
  files.root-hash = {
    secret = kinds.passwordHash { password = config.groups.admin.secrets.password; };
    install = "/var/lib/bunker-files/root-hash";
  };

  install."/etc/ssh/ssh_host_ed25519_key".secret = config.groups.web1-ssh.secrets.host-key;
};
```

`install."<path>"` also takes an `output`, a `mode` (default `0400`), and
`unpack = true` for a tar archive that is unpacked at the path.

This only declares the files. The installer reads the list from
`installFiles`, which `evalSecrets` returns:

```nix
secrets.installFiles.web1."/etc/ssh/ssh_host_ed25519_key" = {
  group = "web1-ssh";
  name = "host-key";
  mode = "0400";
  unpack = false;
};
```

With `provisionKey`, the list also has the key that the host uses to log in
to the bunker.

### Kinds

| Kind | Makes |
|---|---|
| `random { bytes, format }` | random bytes as `hex` or `base64` |
| `password { length }` | letters and digits |
| `passphrase { words }` | words from the EFF list, for a secret that a person types |
| `passwordHash { password }` | the yescrypt hash of another secret |
| `sshKey { type }` | a key and its `public-key` |
| `ageKey` | a key and its `public-key` |
| `wireguardKey` | a key and its `public-key` |
| `rsaKey { bits }` | an RSA key |
| `jwt` | an ES256 key and its `public-key` |
| `tlsCa { subject }` | a key and its `cert` |
| `tlsCert { ca, names }` | a key and a `cert` signed by a `tlsCa` |
| `envFile { VAR = secret; }` | a file for `EnvironmentFile=` made of other secrets |
| `prompt { description }` | what a person types in when `apply` runs |
| `external` | nothing |

`random`, `password` and `passphrase` refuse arguments that give less
than 64 bits of entropy. That is 8 bytes, 11 characters or 5 words. The
defaults are 32 bytes, 32 characters and 6 words.

Use `external` for a secret that gets into the bunker in some other way. The
host is granted access, `apply` does not generate the secret, and
`--prune` does not delete it. `kinds.external { scope = "host"; }`
declares one that belongs to a single host.

Every kind accepts `rotate`, `scope` and the other arguments of `mkKind`
in addition to its own. You define a kind of your own as a function that
returns `mkKind { … }`:

```nix
kinds.htpasswd = { user }: mkKind {
  inputs.pw = kinds.password { };
  runtimeInputs = [ pkgs.apacheHttpd ];
  script = ''
    htpasswd -nbB ${user} "$(cat "$in/pw")" > "$out/value"
  '';
};
```

Generated values are never available to the Nix evaluation. If one host
needs public data of another host, such as a WireGuard public key, publish
it into a group and load it at runtime with `LoadCredential=`.

### Host keys from the bunker

By default a host creates its key on first boot. You then have to copy its
id into the secrets file and run `apply`, and the units of the host wait for
their credentials until you have done that. If you want a host to work from its
first boot, let `apply` create the key instead:

```nix
identities.web3 = { };
hosts.web3 = {
  provisionKey = true;
  consumers.myapp.db-password = kinds.password { };
};
```

`apply` now creates the key and stores it as `hostkeys/web3`, together
with its id as `hostkeys/web3.id`. It then registers the host with that
id in the same run, so there is no id file to keep up to date.

Be careful with grants on `hostkeys`. Whoever can read a key from that
group can act as the host it belongs to, so only admins should have
access.

When you install the host, fetch the key and put it on the machine:

```sh
nix run .#bunker -- get --group hostkeys --name web3 -q
```

The section "Setting up a host" in the
[bunker-creds README](../bunker-creds/README.md) shows how to do this with
nixos-anywhere, with and without a TPM.

A host that is reinstalled this way keeps its identity. To give it a new
key, run `bunker-apply -- --regenerate hostkeys/web3`. After that, either reinstall the host, or copy the new key
to `/var/lib/bunker-creds/identity.key` on the host and restart
`bunker-creds.service`.

### In a flake

```nix
{
  inputs.secret-bunker-iroh.url = "github:fables-for-robots/secret-bunker-iroh";

  outputs = { nixpkgs, secret-bunker-iroh, ... }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
      modules = [ ./secrets.nix ];
    in
    {
      # bunker-apply and bunker (the plain client)
      apps.x86_64-linux = secret-bunker-iroh.lib.secretsApps { inherit pkgs modules; };

      nixosConfigurations.web1 = nixpkgs.lib.nixosSystem {
        modules = [
          secret-bunker-iroh.nixosModules.bunker-creds
          {
            networking.hostName = "web1";
            services.bunker-creds = {
              enable = true;
              # Sets the bunker and adds LoadCredential= to the units of web1.
              secrets = (secret-bunker-iroh.lib.evalSecrets { inherit modules; }).policy;
            };
          }
        ];
      };
    };
}
```

`secretsApps` gives you two apps. They run the CLI with the generated
file and the address of the bunker already filled in, and they pass
further arguments on:

```sh
nix run .#bunker-apply                        # apply --file <generated>
nix run .#bunker-apply -- --rotate-due --no-prompt
nix run .#bunker -- ls --group myapp          # client --server <id> ...
```

### Without flakes

```nix
let
  bunker = import secret-bunker-iroh { inherit pkgs; };
  secrets = bunker.lib.evalSecrets { modules = [ ./secrets.nix ]; };
in
secrets.file
```

Build the file and pass it to `apply --file`.

`secrets.needs` lists per host the secrets that its units load. Together
with `apply --dry-run --json` it tells which secrets a host still lacks.
