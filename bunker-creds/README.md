# bunker-creds

bunker-creds hands bunker secrets to systemd units through `LoadCredential=`.
It keeps a local copy of the groups that the host is allowed to read,
so the system can still decrypt secrets even if the bunger machine is not readable.
When secrets gets updated the affected systemd units are restarted

```ini
# myapp.service
[Service]
LoadCredential=db-password:/run/bunker-creds.sock
ExecStart=/usr/bin/myapp --password-file %d/db-password
```

## Secret <-> Service mapping

The mapping from credentials to secrets is implicit and derived from the systemd unit name + credential

i.e When `myapp.service` on the host `web1` asks for `db-password`,
it first looks up for the host specific secret and than for the shared version:

| | group | secret | meant for |
|---|---|---|---|
| 1 | `host-web1` | `myapp.service/db-password` | a value for this host only |
| 2 | `myapp` | `db-password` | a value shared by all hosts |

For an instance of a template unit, such as `myapp@a.service`, the host
group uses the full unit name and the shared group drops the instance:

| | group | secret | meant for |
|---|---|---|---|
| 1 | `host-web1` | `myapp@a.service/db-password` | a value for this instance on this host |
| 2 | `myapp` | `db-password` | a value shared by all instances on all hosts |

A unit can also load a secret of another group. It then names the group in the credential, as `<secret>@<group>`:

```ini
[Service]
LoadCredential=db-password@myapp:/run/bunker-creds.sock
```

This credential is only looked up as `db-password` in the group `myapp`, and its file is `$CREDENTIALS_DIRECTORY/db-password@myapp`.
Several units can load one secret this way.

When two units load the same secrets under the same names, one of them can read the group of the other.
It says so with a credential named `bunker-group`:

```ini
# myapp-setup.service
[Service]
LoadCredential=db-password:/run/bunker-creds.sock
SetCredential=bunker-group:myapp
```

`db-password` is then looked up in the group `myapp` instead of `myapp-setup`. A value in the host group still comes first.
In NixOS this is `services.bunker-creds.units.myapp-setup.group = "myapp"`.

`bunker-creds` mirrors all groups that have an `r` granted for it identity.

You can debug this behavior by running `bunker-creds resolve myapp.service db-password` on the host.
It prints both places and tells you which one is served.

## Secret rotation

systemd loads a credential when it starts a unit, and keeps the value it was started with.
To change a secret it therefore has to restart the running unit.

A unit that failed because its secret was missing is started again as soon as the secret arrives.

Some services should not be restarted for a new certificate or password.
Since version 260 systemd can load the credentials of a unit again when the unit is reloaded.
If a unit asks has `RefreshOnReload`, the daemon reloads it instead of restarting it:

```ini
[Service]
LoadCredential=tls-key:/run/bunker-creds.sock
RefreshOnReload=credentials
ExecReload=nginx -s reload
```

`ExecReload=` is optional here. Without it the reload replaces the files in `$CREDENTIALS_DIRECTORY` and
does nothing else, which is fine for a program that reads the file each time it needs the value.

## When secrets are missing at startup or secret bunker is unavailable

If the daemon cannot serve a request, it blocks the request until the secret arrives.
The unit stays in `activating` in the meantime and then starts normally.

If the secret does not arrive before the start timeout of the unit (`TimeoutStartSec=`, 90 seconds by default), the unit fails.

The daemon starts a failed unit again when its secret arrives later.

The bunker-creds writes the reason to the journal. The log entries carry the
fields `UNIT` and `CREDENTIAL`, and `systemctl status bunker-creds` shows
how many requests are waiting.

| Situation | What the unit gets |
|---|---|
| The secret does not exist, or the host has no grant on the group | it waits |
| The bunker is unreachable and the host has synced before | the value from the local copy |
| The bunker is unreachable and the host has never synced | it waits |
| The bunker does not know the host yet | it waits until the host is registered |
| A grant was revoked | it waits the next time it starts. Running units are left alone |
| The identity of the host was removed on the bunker | the value from the last sync. The host no longer receives updates |
| The secret is larger than systemd's limit of 1 MiB | the unit fails to start with status `243/CREDENTIALS` |

Removing an identity does not delete the local copy on the host, because bunker refuses connection.
To clear secrets in a host that you still control, revoke its grants before you remove its identity.

A waiting request survives a restart of bunker-creds. The daemon hands
it to systemd for safekeeping and picks it up again when it starts, so the
unit keeps waiting and does not see an empty credential.

## Setting up a host

Every host has its own key that needs to be registered in the bunker before it will serve secrets.
This key can be can be created on first boot or placed at installation time:

### Let the host create its key

Install the units and start them.
On the first start `bunker-creds-keygen.service` creates a key and encrypts it with `systemd-creds`, using the TPM if the machine has one.

As bunker has this key not yet registered, you will see the following message `identity <id> not registered`
when running the `systemctl status bunker-creds` command. Units that need a credential wait in the meantime.

Now register the host:

```sh
ssh web1 cat /var/lib/bunker-creds/endpoint-id
secret-bunker-iroh client add-identity --name web1 --id <id>
secret-bunker-iroh client grant --group myapp --identity web1 --perms r
```

If you manage the bunker declararitivly with a secrets file, put the id there and run
`secret-bunker-iroh apply` instead (see [docs/secrets.md](../docs/secrets.md)).
The `bunker-creds` keeps trying to connect until it is admitted.
It notices within a minute that it has been registered and syncs. Units that
are still waiting then start, and units that have timed out are started
again.

### Create the key before installing

If the key exists before the host does, you can register it up front and
the host works from its first boot. Create one with
`secret-bunker-iroh keygen-endpoint --out web1.key` and register the id
that the command prints. `secret-bunker-iroh apply` can also create these keys for you and
keep them in the bunker. That is described under "Host keys from the
bunker" in [docs/secrets.md](../docs/secrets.md).

The installer has to put the key at `/var/lib/bunker-creds/identity.key`.
When the service starts, `bunker-creds-keygen.service` encrypts that file
with `systemd-creds` and deletes the unencrypted copy. This also works on a
host that already has a key, which is then replaced. With nixos-anywhere
it looks like this:

```sh
install -D -m 600 web1.key extra/var/lib/bunker-creds/identity.key
nixos-anywhere --extra-files extra --flake .#web1 root@192.0.2.10
```

The drawback of `--extra-files` is that the key sits unencrypted on the new
disk until the machine has booted once. On a machine with a TPM you can
avoid that. nixos-anywhere boots an installer before it writes anything,
and the TPM can already be used from there, so the key can be encrypted
for the TPM before it is written. The following script does that and falls
back to the unencrypted file on a machine without a TPM:

```sh
target=root@192.0.2.10
nixos-anywhere --phases kexec,disko --flake .#web1 "$target"
ssh "$target" '
  umask 077
  dir=/mnt/var/lib/bunker-creds
  mkdir -p "$dir"
  if systemd-creds has-tpm2 > /dev/null 2>&1; then
    systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs= --name=identity.key - "$dir/identity.cred"
  else
    cat > "$dir/identity.key"
  fi' < web1.key
nixos-anywhere --phases install,reboot --flake .#web1 "$target"
```

The two options are needed because the key is encrypted in the installer
and decrypted later by the installed system.

`--with-key=tpm2` uses only the TPM. Without it, `systemd-creds` also
mixes in a key file from `/var/lib/systemd/`, and the installer's copy of
that file is gone after the reboot.

`--tpm2-pcrs=` with an empty value stops the TPM from checking how the
machine was booted. The installer boots differently from the installed
system, so such a check could fail later.
The disadvantage is that the key is bound to this machine's TPM but not to its boot state (secure boot).

### Combining it with other secret solutions

If you use a different secret manager like sops-nix or agenix,
you can also point the service at the unencrypted file with `services.bunker-creds.identityKeyFile`.
A key that you encrypted yourself with `systemd-creds encrypt --name=identity.key`
goes to `/var/lib/bunker-creds/identity.cred`, where the service looks for it.

### Replacing a key

A new key means a new id, so the bunker has to learn it.

1. Create a key with `secret-bunker-iroh keygen-endpoint --out web1.key`.
2. Copy it to `/var/lib/bunker-creds/identity.key` on the host and restart
   `bunker-creds.service`.
3. Tell the bunker the new id. If you use a secrets file, change the id of the
   host and run `secret-bunker-iroh apply`. If you manage bunker by hand,
   run `remove-identity` and `add-identity` for the host and grant its groups again,
   because removing an identity also removes its grants.

Between step 2 and step 3 the bunker will refuse the host.
Its units keep running and units that start get their secrets from the local copy.

## Configuring systemd on non-nixos systems

The directory [`systemd/`](systemd/) contains
[`bunker-creds.socket`](systemd/bunker-creds.socket),
[`bunker-creds.service`](systemd/bunker-creds.service) and
[`bunker-creds-keygen.service`](systemd/bunker-creds-keygen.service).
The service reads its settings from `/etc/bunker-creds.env`:

| Setting | Required | Meaning |
|---|---|---|
| `BUNKER_ID` | yes | The id of the bunker. |
| `BUNKER_ADDR` | no | One or more `ip:port` addresses of the bunker, separated by commas. Only needed in networks where the bunker cannot be discovered by its id. |

For example:

```sh
BUNKER_ID=1a98…
BUNKER_ADDR=192.0.2.1:4433,[2001:db8::1]:4433
```

## NixOS

```nix
{
  imports = [ secret-bunker-iroh.nixosModules.bunker-creds ];
  services.bunker-creds = {
    enable = true;
    bunker = "1a98…";
    consumers.myapp = [ "db-password" ];   # adds LoadCredential= to myapp.service
  };
}
```

If you use a [secrets file](../docs/secrets.md#nix), set `services.bunker-creds.secrets` to its policy. The module then
takes everything about this host from there: the bunker and its addresses, the consumers and the files.
[In a flake](../docs/secrets.md#in-a-flake) shows a complete example.

### Secrets as files

Some programs cannot read a credential. `EnvironmentFile=` is read before the credentials exist, mount units have none,
and a service such as sshd has to start even when the bunker is unreachable. For these cases the module writes a secret to a file:

```nix
{
  services.bunker-creds.files.myapp-env = {
    owner = "myapp";
    restartUnits = [ "myapp" ];
  };
  systemd.services.myapp.serviceConfig.EnvironmentFile = "/run/bunker-files/myapp-env";
}
```

The service `bunker-file-myapp-env` loads the credential `value` and writes it to `/run/bunker-files/myapp-env`.
`myapp` starts after the file is written and is restarted when it changes.

Which secret ends up in the file depends on how you declare your secrets:

- **With a [secrets file](../docs/secrets.md#files)**, declare it there as `hosts.<host>.files.myapp-env`.
  The module knows the secret from the policy, and you only need the entry above to change an option such as `owner`.
- **Without one**, it is the secret `value` in the group `bunker-file-myapp-env`.
  Set `credentials = [ "env@myapp" ]` to use the secret `env` in the group `myapp` instead.

The service fails when its secrets do not arrive within 90 seconds, so that a missing secret does not hold up the boot.
It is started again when they arrive.

| Option | Default | Meaning |
|---|---|---|
| `path` | `/run/bunker-files/<name>` | Where the file is written. `install` in the secrets file sets it. |
| `owner`, `group`, `mode` | `root`, `root`, `0400` | Ownership and permissions. |
| `credentials` | `[ "value" ]` | The credentials that the file is made of. The secrets file sets them. |
| `content` | all credentials, one after the other | Shell code that prints the content. |
| `restartUnits` | `[ ]` | Services that read the file. |

### Pinned public values

A public value such as a CA certificate is sometimes needed when the configuration is evaluated, so it is committed as a file.
`pinned` names the credential that holds the same value:

```nix
{
  services.bunker-creds.pinned."ca.crt@myapp" = ./ca.crt;
}
```

A switch to the configuration is then refused when the file differs from the secret. Whitespace at the end of either is ignored.
A secret that the host does not have yet is reported and not compared. The host needs read access to the group, as for any credential with `@`.

## macOS

launchd cannot hand a credential to a service, so on a Mac every secret is a file. The daemon runs as `bunker-creds serve --files <list>` and keeps the files equal to their secrets.

```nix
{
  imports = [ bunker.darwinModules.bunker-creds ];
  services.bunker-creds = {
    enable = true;
    secrets = (bunker.lib.evalSecrets { modules = [ ./secrets.nix ]; }).policy;
    files.myapp-env = {
      owner = "myapp";
      restartDaemons = [ "myapp" ];
    };
  };
}
```

The secret is found in the same way as on [NixOS](#secrets-as-files): a secrets file declares it as `hosts.<host>.files.myapp-env`.
Without a secrets file, set `credential = "env@myapp"` to use the secret `env` in the group `myapp`.

| Linux | macOS |
|---|---|
| a unit names its credentials | only `files` |
| units are restarted or reloaded | `restartDaemons` restarts launchd daemons |
| the key is sealed with `systemd-creds` | the key is sealed with the Secure Enclave |
| `bunker-creds-keygen` can create the key | the key has to be placed |

launchd cannot order a daemon after a file. A daemon that starts before its file is written fails once. `restartDaemons` starts it again when the file arrives, which also covers the first write after a boot.

Place the key of the host as `/var/lib/bunker-creds/identity.key`, for example the one that [`provisionKey`](#create-the-key-before-installing) made. The daemon replaces it with `identity.sealed`, which only this Mac can open, and only from a launchd daemon: a root shell over ssh is refused by the enclave. A Mac without the enclave keeps the plain file. `sealIdentity = false` does the same on purpose.

## Commands

```
bunker-creds serve --bunker ID [--addr IP:PORT]...   run the daemon (needs socket activation)
bunker-creds keygen                                  create the host key
bunker-creds resolve UNIT CRED                       show where a credential comes from
bunker-creds print-grants                            print the `hosts` entry for the loaded units
```
