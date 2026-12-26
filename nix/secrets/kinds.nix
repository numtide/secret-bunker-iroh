# The built-in kinds. Every kind also accepts the arguments of mkKind, so
# `kinds.password { rotate = "90d"; }` works for all of them.
{
  lib,
  pkgs,
  mkKind,
}:
let
  ecKey = "openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256";
  kind =
    names: defaults: args:
    mkKind (defaults // removeAttrs args names);

  # A guessable secret is worse than none, because it looks like one.
  # Entropy is counted in thousandths of a bit, as Nix has no logarithm.
  minBits = 64;
  enough =
    what: count: millibits:
    lib.assertMsg (count * millibits >= minBits * 1000) ''
      ${what} has about ${
        toString (count * millibits / 1000)
      } bits of entropy, which is less than ${toString minBits}.
      Write the generator with mkKind if that is intended.
    '';
in
{
  # Random bytes, hex or base64 encoded.
  random =
    {
      bytes ? 32,
      format ? "hex",
      ...
    }@args:
    assert lib.assertOneOf "format" format [
      "hex"
      "base64"
    ];
    assert enough "random { bytes = ${toString bytes}; }" bytes 8000;
    kind [ "bytes" "format" ] {
      script = ''
        head -c ${toString bytes} /dev/urandom | ${
          if format == "hex" then "od -An -v -tx1 | tr -d ' \\n'" else "base64 -w0"
        } > "$out/value"
      '';
    } args;

  # Letters and digits.
  password =
    {
      length ? 32,
      ...
    }@args:
    assert enough "password { length = ${toString length}; }" length 5954;
    kind [ "length" ] {
      script = ''
        head -c ${toString (length * 4)} /dev/urandom | base64 -w0 | tr -dc 'A-Za-z0-9' \
          | cut -c1-${toString length} | tr -d '\n' > "$out/value"
        [ "$(wc -c < "$out/value")" -eq ${toString length} ]
      '';
    } args;

  # Words from the EFF list, for a secret that a person has to type.
  passphrase =
    {
      words ? 6,
      ...
    }@args:
    assert enough "passphrase { words = ${toString words}; }" words 12925;
    kind [ "words" ] {
      runtimeInputs = [ pkgs.xkcdpass ];
      # Without the length limits xkcdpass leaves out part of the list.
      script = ''
        xkcdpass --wordfile eff-long --min 1 --max 99 --delimiter - --numwords ${toString words} \
          | tr -d '\n' > "$out/value"
      '';
    } args;

  # The hash of the secret `password`, for a host that has to check the
  # password but should not know it.
  passwordHash =
    {
      password,
      ...
    }@args:
    kind [ "password" ] {
      inputs = { inherit password; };
      runtimeInputs = [ pkgs.mkpasswd ];
      script = ''
        mkpasswd --method=yescrypt --stdin < "$in/password" | tr -d '\n' > "$out/value"
      '';
    } args;

  sshKey =
    {
      type ? "ed25519",
      ...
    }@args:
    kind [ "type" ] {
      outputs = [
        "value"
        "public-key"
      ];
      runtimeInputs = [ pkgs.openssh ];
      script = ''
        ssh-keygen -q -t ${lib.escapeShellArg type} -N "" -C "" -f key
        mv key "$out/value"
        mv key.pub "$out/public-key"
      '';
    } args;

  ageKey = kind [ ] {
    outputs = [
      "value"
      "public-key"
    ];
    runtimeInputs = [ pkgs.age ];
    script = ''
      age-keygen -o "$out/value" 2>/dev/null
      age-keygen -y "$out/value" > "$out/public-key"
    '';
  };

  rsaKey =
    {
      bits ? 4096,
      ...
    }@args:
    kind [ "bits" ] {
      runtimeInputs = [ pkgs.openssl ];
      script = ''
        openssl genrsa -out "$out/value" ${toString bits}
      '';
    } args;

  wireguardKey = kind [ ] {
    outputs = [
      "value"
      "public-key"
    ];
    runtimeInputs = [ pkgs.wireguard-tools ];
    script = ''
      wg genkey > "$out/value"
      wg pubkey < "$out/value" > "$out/public-key"
    '';
  };

  # A certificate authority. `value` is the key, `cert` the certificate.
  tlsCa =
    {
      subject,
      days ? 3650,
      ...
    }@args:
    kind [ "subject" "days" ] {
      outputs = [
        "value"
        "cert"
      ];
      runtimeInputs = [ pkgs.openssl ];
      script = ''
        ${ecKey} -out "$out/value"
        openssl req -x509 -new -key "$out/value" -days ${toString days} \
          -subj ${lib.escapeShellArg "/CN=${subject}"} -out "$out/cert"
      '';
    } args;

  # A certificate for `names`, signed by the tlsCa instance `ca`.
  tlsCert =
    {
      ca,
      names,
      days ? 365,
      ...
    }@args:
    kind [ "ca" "names" "days" ] {
      outputs = [
        "value"
        "cert"
      ];
      inputs = { inherit ca; };
      validation = { inherit names days; };
      runtimeInputs = [ pkgs.openssl ];
      script = ''
        ${ecKey} -out "$out/value"
        openssl req -new -key "$out/value" -out csr \
          -subj ${lib.escapeShellArg "/CN=${lib.head names}"}
        echo ${lib.escapeShellArg "subjectAltName=${lib.concatMapStringsSep "," (n: "DNS:${n}") names}"} > ext
        openssl x509 -req -in csr -CA "$in/ca.cert" -CAkey "$in/ca" \
          -set_serial "0x$(openssl rand -hex 16)" -days ${toString days} \
          -extfile ext -out "$out/cert"
      '';
    } args;

  # An ES256 key pair for signing tokens.
  jwt = kind [ ] {
    outputs = [
      "value"
      "public-key"
    ];
    runtimeInputs = [ pkgs.openssl ];
    script = ''
      ${ecKey} -out "$out/value"
      openssl pkey -in "$out/value" -pubout -out "$out/public-key"
    '';
  };

  # A value that a person types in when `apply` runs.
  prompt =
    {
      description,
      ...
    }@args:
    kind [ "description" ] {
      prompts.value = { inherit description; };
      script = ''
        cat "$prompts/value" > "$out/value"
      '';
    } args;

  # A file for EnvironmentFile= with one line for each variable. A
  # variable is given as the secret that holds its value.
  envFile =
    vars:
    mkKind {
      inputs = vars;
      script = lib.concatMapStrings (name: ''
        printf '%s=%s\n' ${lib.escapeShellArg name} "$(cat "$in/${name}")" >> "$out/value"
      '') (lib.attrNames vars);
    };

  # A secret that is put into the bunker by other means. The host gets
  # access, but nothing is generated.
  external =
    { }:
    {
      _type = "bunker-instance";
      external = true;
      outputs = [ "value" ];
      inputs = { };
    };
}
