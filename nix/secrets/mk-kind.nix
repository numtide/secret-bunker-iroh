# Describes how one secret is generated. Kinds are functions that return
# the result of mkKind, for example `{ length ? 32 }: mkKind { ... }`.
{
  # Files the script writes to $out. The first one is the credential.
  outputs ? [ "value" ],
  # Outputs to copy into another group, as `<output> = "<group>"`. The copy
  # is named after the host (or the group, for a secret of a group).
  publish ? { },
  # Other instances the script reads, as `<name> = <instance>`. The script
  # finds the first output in $in/<name> and the others in
  # $in/<name>.<output>.
  inputs ? { },
  # Values a person has to type in, as `<name>.description = "..."`. The
  # script finds them in $prompts/<name>.
  prompts ? { },
  # Maximum age such as "90d", or null to never rotate.
  rotate ? null,
  # Any value. The secret is generated again when it changes. Use it for
  # arguments that end up in the secret, such as the names in a certificate.
  validation ? null,
  # Packages the script needs on PATH.
  runtimeInputs ? [ ],
  # Shell code that writes every output.
  script,
}:
{
  _type = "bunker-instance";
  external = false;
  inherit
    outputs
    publish
    inputs
    prompts
    rotate
    validation
    runtimeInputs
    script
    ;
}
