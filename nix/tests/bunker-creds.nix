# A bunker and three hosts that run bunker-creds. The secrets file is applied and
# its secrets are generated from the bunker container.
{ self }:
let
  # Fixed test keys. The ids have to be known when the test is evaluated.
  admin = {
    key = "4f359983ba2afc454b89f4913a6371a38268c12aca29836aa0339ca0848135f2";
    id = "75b15e41a9513f90492a905f713baae9785bb425f8e67fdb9d28dddb8506eba3";
  };
  server = {
    key = "626f62230abe7df7ee1f1023b3454204be05b944bebeb47c311bb29fd176a70b";
    id = "8b9196ea2185c970dedd809426a28e6832a89dab392ce1508aee4ca5c1c1fb20";
  };
  web2 = {
    key = "91c5793aa3c58fe697d23f471953da0f2ca82a8ed54e228f477376cb427c5515";
    id = "e54bb2590b8258d639582fe7605aaaac26ea53fef4bcf6189b71b06321ef38e8";
  };
  port = 4433;

  secretsFor =
    { pkgs, containers }:
    self.lib.evalSecrets {
      inherit pkgs;
      modules = [
        (
          {
            config,
            kinds,
            mkKind,
            ...
          }:
          {
            bunker = {
              inherit (server) id;
              addr = [ "${containers.bunker.networking.primaryIPAddress}:${toString port}" ];
            };
            identities.admin = {
              inherit (admin) id;
              serviceAdmin = true;
            };
            # web1 creates its key on first boot, so its id is not known yet.
            identities.web1 = { };
            groups.demo.secrets.pw = kinds.password { };
            hosts.web1.consumers.demo.pw = config.groups.demo.secrets.pw;
            hosts.web1.consumers.reloader.pw = kinds.password { };
            hosts.web1.consumers.reloader."pw@demo" = config.groups.demo.secrets.pw;
            hosts.web1.consumers.strict.pw = kinds.password { };
            # The host does not define this unit. A program installs it at run time.
            hosts.web1.consumers.runtime."pw@demo" = config.groups.demo.secrets.pw;
            hosts.web1.units.demo-twin.group = "demo";
            hosts.web1.consumers.demo-twin.pw = config.groups.demo.secrets.pw;
            hosts.web1.files.envfile = mkKind {
              inputs.token = kinds.password { };
              script = ''
                printf 'TOKEN=%s\n' "$(cat "$in/token")" > "$out/value"
              '';
            };
            # ssh-keygen only runs for a user that is in /etc/passwd,
            # which the sandbox of `apply` has to provide.
            shared.probe = kinds.sshKey { };
            # web2 is installed with a key that was made beforehand.
            identities.web2 = { inherit (web2) id; };
            hosts.web2.consumers."worker@a".token = kinds.random { };
            # The key of web3 is generated and kept in the bunker.
            identities.web3 = { };
            hosts.web3 = {
              provisionKey = true;
              consumers.demo.pw = config.groups.demo.secrets.pw;
            };
          }
        )
      ];
    };

  # The test starts the consumers itself. A unit that waits for its
  # credential would keep the container from finishing its boot.
  demo = {
    serviceConfig.RuntimeDirectory = "demo";
    # In these containers systemd sometimes fails a restart with "Failed
    # to spawn executor: No such file or directory".
    serviceConfig.Restart = "on-failure";
    serviceConfig.RestartSec = 1;
    script = ''
      cat "$CREDENTIALS_DIRECTORY/pw" > /run/demo/pw.tmp
      mv /run/demo/pw.tmp /run/demo/pw
      exec sleep infinity
    '';
  };
in
{
  name = "bunker-creds";

  containers.bunker =
    { pkgs, containers, ... }:
    let
      secrets = secretsFor { inherit pkgs containers; };
      connect = "--key /etc/admin.key --server ${server.id} --server-addr 127.0.0.1:${toString port}";
    in
    {
      imports = [ self.nixosModules.bunker ];
      services.bunker = {
        enable = true;
        inherit port;
        openFirewall = true;
        endpointKeyFile = "${pkgs.writeText "server.key" server.key}";
        extraArgs = [
          "--no-relay"
          "--no-mdns"
        ];
        init = {
          adminId = admin.id;
          backupPubkey = "age1cfkqahsuz40qwnzv06zl5rc0fny2yd72kuyg463ayhu96634y9ysz48y8e";
        };
      };
      environment.etc = {
        "admin.key" = {
          text = admin.key;
          mode = "0600";
        };
        "bunker/secrets.json".source = secrets.file;
      };
      environment.systemPackages = [
        pkgs.bubblewrap
        pkgs.jq
        (pkgs.writeShellScriptBin "bunker" ''
          exec secret-bunker-iroh client ${connect} "$@"
        '')
        (pkgs.writeShellScriptBin "bunker-apply" ''
          exec secret-bunker-iroh apply --key /etc/admin.key --no-prompt "$@"
        '')
      ];
    };

  containers.web1 =
    {
      config,
      pkgs,
      containers,
      ...
    }:
    {
      imports = [ self.nixosModules.bunker-creds ];
      services.bunker-creds = {
        enable = true;
        secrets = (secretsFor { inherit pkgs containers; }).policy;
      };
      systemd.services.demo = demo;
      services.bunker-creds.pinned."const@demo" = pkgs.writeText "const" "committed\n";
      environment.etc.pre-switch-checks.source = config.system.preSwitchChecksScript;
      services.bunker-creds.files.envfile = {
        owner = "nobody";
        restartUnits = [ "envreader" ];
      };
      # Like the other consumers, the test starts it itself.
      systemd.services.bunker-file-envfile.wantedBy = pkgs.lib.mkForce [ ];
      systemd.services.envreader = {
        serviceConfig.EnvironmentFile = "/run/bunker-files/envfile";
        serviceConfig.RuntimeDirectory = "envreader";
        script = ''
          echo "$TOKEN" > /run/envreader/token
          exec sleep infinity
        '';
      };
      # Unlike demo, this unit runs into a start timeout while it waits.
      systemd.services.strict = {
        serviceConfig.Type = "exec";
        serviceConfig.TimeoutStartSec = 5;
        script = "exec sleep infinity";
      };
      systemd.services.big = {
        serviceConfig.LoadCredential = "blob:/run/bunker-creds.sock";
        script = "exec sleep infinity";
      };
      systemd.services.demo-twin = {
        serviceConfig = {
          RuntimeDirectory = "demo-twin";
          inherit (demo.serviceConfig) Restart RestartSec;
        };
        script = ''
          cat "$CREDENTIALS_DIRECTORY/pw" > /run/demo-twin/pw
          exec sleep infinity
        '';
      };
      systemd.services.reloader = {
        serviceConfig.RefreshOnReload = "credentials";
        script = "exec sleep infinity";
      };
    };

  containers.web3 =
    { pkgs, containers, ... }:
    {
      imports = [ self.nixosModules.bunker-creds ];
      services.bunker-creds = {
        enable = true;
        secrets = (secretsFor { inherit pkgs containers; }).policy;
      };
      systemd.services.demo = demo;
    };

  containers.web2 =
    { pkgs, containers, ... }:
    {
      imports = [ self.nixosModules.bunker-creds ];
      services.bunker-creds = {
        enable = true;
        secrets = (secretsFor { inherit pkgs containers; }).policy;
        identityKeyFile = "${pkgs.writeText "web2.key" web2.key}";
      };
      systemd.services."worker@" = {
        serviceConfig.RuntimeDirectory = "worker-%i";
        script = ''
          cat "$CREDENTIALS_DIRECTORY/token" > /run/worker-"$1"/token
          exec sleep infinity
        '';
        scriptArgs = "%i";
      };
      systemd.targets.multi-user.wants = [ "worker@a.service" ];
    };

  testScript = ''
    import json
    import time

    def demo_pw():
        return web1.succeed("cat /run/demo/pw")

    def wait_for_demo_pw(check):
        web1.wait_until_succeeds(f"test -e /run/demo/pw && {check}", timeout=120)
        return demo_pw()

    bunker.start()
    web1.start()
    bunker.wait_for_unit("bunker.service")

    demo_pid = "systemctl show -p MainPID demo.service"
    apply = "bunker-apply --file /tmp/secrets.json"

    with subtest("units of an unregistered host wait for their credentials"):
        web1.succeed("systemctl start --no-block demo.service reloader.service strict.service")
        web1.wait_for_unit("bunker-creds.service")
        host_id = web1.succeed("cat /var/lib/bunker-creds/endpoint-id").strip()
        web1.wait_until_succeeds(
            "systemctl show -p StatusText bunker-creds.service | grep 'not registered'", timeout=60
        )
        web1.wait_until_succeeds("systemctl is-failed strict.service", timeout=60)
        web1.wait_until_succeeds("journalctl -u bunker-creds.service | grep 'gave up waiting'", timeout=30)
        waiting = web1.succeed(demo_pid)

    with subtest("waiting units do not notice a restart of the daemon"):
        # The new daemon reports the requests that it took over.
        took_over = "systemctl show -p StatusText bunker-creds.service | grep '[1-9] waiting'"
        web1.succeed("systemctl restart bunker-creds.service")
        web1.wait_until_succeeds(took_over, timeout=60)
        web1.succeed("test ! -e /run/demo/pw")
        web1.succeed("systemctl stop bunker-creds.service")
        web1.succeed("systemctl start bunker-creds.service")
        web1.wait_until_succeeds(took_over, timeout=60)
        web1.succeed("test ! -e /run/demo/pw")

    with subtest("apply registers the host"):
        # The first run also generates the values and the key of web3.
        print(bunker.succeed("bunker-apply --file /etc/bunker/secrets.json"))
        assert "web1" not in bunker.succeed("bunker list-identities")
        bunker.succeed(
            f"jq '.identities.web1.id = \"{host_id}\"' /etc/bunker/secrets.json > /tmp/secrets.json"
        )
        bunker.fail(f"{apply} --dry-run")
        print(bunker.succeed(apply))
        bunker.succeed(f"{apply} --dry-run")

    with subtest("the host delivers the generated value"):
        first = wait_for_demo_pw("test $(wc -c < /run/demo/pw) -eq 32")
        assert first == bunker.succeed("bunker get --group demo --name pw -q")
        # The unit was waiting and got the value without a restart. The
        # one that had failed is started again.
        # `wait_for_unit` would give up on seeing the failed state.
        web1.wait_until_succeeds("systemctl is-active strict.service", timeout=60)
        web1.wait_for_unit("reloader.service")
        time.sleep(2)
        assert web1.succeed(demo_pid) == waiting
        print(web1.succeed("bunker-creds resolve demo.service pw"))
        assert "demo" in json.loads(web1.succeed("bunker-creds print-grants"))["consumers"]

    with subtest("a unit that is installed at run time keeps its unit file"):
        web1.succeed(
            "printf '[Service]\\nRuntimeDirectory=runtime\\nEnvironment=PATH=/run/current-system/sw/bin\\nExecStart=/bin/sh -c \"echo $PATH > /run/runtime/path; cat $CREDENTIALS_DIRECTORY/pw@demo > /run/runtime/pw; exec sleep infinity\"\\n'"
            " > /run/systemd/system/runtime.service",
            "systemctl daemon-reload",
            "systemctl start runtime.service",
        )
        assert web1.wait_until_succeeds("cat /run/runtime/pw") == first
        assert web1.succeed("cat /run/runtime/path").strip() == "/run/current-system/sw/bin"

    with subtest("a host with a ready-made key needs no second step"):
        web2.start()
        web2.wait_for_unit("worker@a.service")
        token = web2.succeed("cat /run/worker-a/token")
        assert token == bunker.succeed("bunker get --group host-web2 --name worker@a.service/token -q")

    with subtest("a host is installed with its key from the bunker"):
        # The first apply made the key and registered its id.
        key = bunker.succeed("bunker get --group hostkeys --name web3 -q").strip()
        web3.start()
        web3.succeed("systemctl start bunker-creds.service")
        # An installer puts the key here before the first boot. On this
        # host it replaces the key that was generated at boot.
        web3.succeed(
            f"(umask 077; echo {key} > /var/lib/bunker-creds/identity.key)",
            "systemctl restart bunker-creds.service",
            "test ! -e /var/lib/bunker-creds/identity.key",
            "systemctl start demo.service",
        )
        assert bunker.succeed("bunker get --group hostkeys --name web3.id -q") == web3.succeed("cat /var/lib/bunker-creds/endpoint-id")
        web3.wait_until_succeeds(f"grep -qx '{first}' /run/demo/pw", timeout=120)

    with subtest("regenerating restarts the consumer"):
        bunker.succeed(apply)
        assert demo_pw() == first, "nothing was due"
        bunker.succeed(f"{apply} --regenerate demo/pw")
        second = wait_for_demo_pw(f"! grep -qx '{first}' /run/demo/pw")
        assert second == bunker.succeed("bunker get --group demo --name pw -q")
        web1.wait_until_succeeds(f"grep -qx '{second}' '/run/credentials/reloader.service/pw@demo'", timeout=60)

    with subtest("a unit reads the group of another unit"):
        web1.succeed("systemctl start demo-twin.service", timeout=60)
        assert web1.succeed("cat /run/demo-twin/pw") == second
        assert "demo/pw" in web1.succeed("bunker-creds resolve demo-twin.service pw | grep served")
        bunker.succeed(f"{apply} --regenerate demo/pw")
        third = wait_for_demo_pw(f"! grep -qx '{second}' /run/demo/pw")
        web1.wait_until_succeeds(f"grep -qx '{third}' /run/demo-twin/pw", timeout=60)

    with subtest("a file written from a credential restarts its reader"):
        token = "cat /run/envreader/token"
        web1.succeed("systemctl start envreader.service", timeout=120)
        web1.wait_until_succeeds("test -s /run/envreader/token", timeout=60)
        assert web1.succeed("stat -c '%U %a' /run/bunker-files/envfile").strip() == "nobody 400"
        before = web1.succeed(token).strip()
        assert f"TOKEN={before}\n" == bunker.succeed("bunker get --group host-web1 --name bunker-file-envfile.service/value -q")
        source = bunker.succeed(
            "jq -r '.secrets[] | select(.group == \"host-web1\" and .name == \"bunker-file-envfile.service/value\") | .inputs.token // empty' /tmp/secrets.json"
        ).strip()
        print(bunker.succeed(f"{apply} --regenerate {source}"))
        web1.wait_until_succeeds(f"test -s /run/envreader/token && ! grep -qx '{before}' /run/envreader/token", timeout=120)
        assert f"TOKEN={web1.succeed(token).strip()}\n" == bunker.succeed("bunker get --group host-web1 --name bunker-file-envfile.service/value -q")

    with subtest("a switch is refused when a committed file differs from its secret"):
        # A switch runs the checks without the tools of a login shell.
        check = "env -i /etc/pre-switch-checks /run/current-system test 2>&1"
        assert "was not compared" in web1.succeed(check)
        bunker.succeed("bunker put --group demo --name const --value other")
        web1.wait_until_fails(check, timeout=60)
        assert "differs from the secret const@demo" in web1.fail(check)
        # ssh-keygen ends a public key without a comment with a space, and
        # editors remove such a space from the committed file.
        bunker.succeed("bunker put --group demo --name const --value 'committed ' --expected-version 1")
        web1.wait_until_succeeds(check, timeout=60)
        assert web1.succeed(check) == ""

    with subtest("a unit that refreshes credentials on reload is not restarted"):
        current = "cat /run/credentials/reloader.service/pw"
        pid = "systemctl show -p MainPID reloader.service"
        before = (web1.succeed(current), web1.succeed(pid))
        bunker.succeed(f"{apply} --regenerate host-web1/reloader.service/pw")
        web1.wait_until_succeeds(f"! grep -qx '{before[0]}' /run/credentials/reloader.service/pw", timeout=120)
        assert web1.succeed(current) == bunker.succeed("bunker get --group host-web1 --name reloader.service/pw -q")
        assert web1.succeed(pid) == before[1]

    with subtest("the host group overrides the app group"):
        bunker.succeed("bunker put --group host-web1 --name demo.service/pw --value mine")
        wait_for_demo_pw("grep -qx mine /run/demo/pw")

    with subtest("systemd fails a unit whose secret is over its size limit"):
        bunker.succeed(
            "head -c 1048577 /dev/zero | bunker put --group host-web1 --name big.service/blob"
        )
        web1.wait_until_succeeds(
            "bunker-creds resolve big.service blob | grep -q served", timeout=120
        )
        web1.fail("systemctl start big.service")
        web1.succeed("journalctl -u big.service | grep 243/CREDENTIALS")
        web1.succeed("journalctl -u bunker-creds.service | grep 'exceeds systemd'")

    with subtest("the mirror serves while the bunker is down"):
        bunker.systemctl("stop bunker.service")
        web1.systemctl("restart bunker-creds.service")
        web1.succeed("rm /run/demo/pw")
        web1.systemctl("restart demo.service")
        wait_for_demo_pw("grep -qx mine /run/demo/pw")
        bunker.systemctl("start bunker.service")
        bunker.wait_for_unit("bunker.service")

    with subtest("a revoked grant is no longer served"):
        bunker.succeed(
            "jq '.hosts.web1 = {} | .groups = {demo: {}, \"host-web1\": {}}'"
            " /tmp/secrets.json > /tmp/revoked.json",
            "bunker-apply --file /tmp/revoked.json",
        )
        web1.wait_until_succeeds(
            "! bunker-creds resolve demo.service pw | grep -q served", timeout=120
        )
        web1.succeed("rm /run/demo/pw")
        web1.systemctl("restart --no-block demo.service")
        web1.wait_until_succeeds(
            "systemctl show -p StatusText bunker-creds.service | grep '1 waiting'"
        )
        web1.succeed("test ! -e /run/demo/pw")
  '';
}
