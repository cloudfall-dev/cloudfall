# Secrets guide

Cloudfall separates secrets into references and values. References —
`{scope, environment, path}` — live in declared state and are safe
anywhere. Values live **sops-encrypted with age** in a private repository
and are decrypted only on the controller, at render time, into one `0600`
environment file per component. A value never appears in state, receipts,
logs, output envelopes, or the agent surface.

This is the one place the record is deliberately incomplete. Cloudfall
keeps evidence for every decision an agent makes about your fleet, and
that record must be safe to read, share and keep for years. So it holds
key names and content hashes, enough to prove which secrets a release
carried and whether the installed file matches, and never a value. An
agent that runs the fleet gets the same view: it can render, deploy and
audit secrets without ever being able to read one.

## First: prefer secrets that don't exist

The best credential story is elimination. PostgreSQL uses peer
authentication over the local socket — the app connects as its application's
Linux user with `postgresql:///<db>?host=/var/run/postgresql`, no username
or password anywhere. Redis binds loopback-only with protected mode. Use
the secrets pipeline only for values that must exist: external API keys,
SMTP passwords, third-party tokens.

## One-time setup

Install [sops](https://github.com/getsops/sops) and
[age](https://github.com/FiloSottile/age), then create a key and tell sops
to use it:

```sh
age-keygen -o ~/.config/cloudfall/age.key
export SOPS_AGE_KEY_FILE=~/.config/cloudfall/age.key
```

Put a `.sops.yaml` at the root of your project so every secret
file encrypts to your key automatically:

```yaml
creation_rules:
  - path_regex: secrets/.*\.env$
    age: age1yourpublickeyhere...
```

## Layout: the directory mirrors the references

A reference `{environment: production, path: /crm/backend}` resolves from
`secrets/production/crm/backend.env`. The conventional tree:

```
secrets/
  production/
    shared.env        # platform scope, declared on the application
    crm.env           # application scope
    crm/
      backend.env     # component scope
```

Each file is a dotenv fragment, encrypted in place:

```sh
sops secrets/production/crm/backend.env
# opens your editor; write KEY=VALUE lines; sops encrypts on save
```

## Non-secret configuration: declare it in state

Feature flags, Redis database ids, and other plain configuration do not
belong in encrypted fragments — they belong in the component's declared
`environment` block, where changes are diffable, reviewable, and audited
like any other state:

```yaml
# components/crm-backend.yaml
spec:
  environment:
    FEATURE_SIGNUPS: "true"
    REDIS_URL: redis://127.0.0.1:6379/0
```

Rendering merges declared entries with the secret fragments into one
environment file. A key may live in **exactly one place**: if a declared
key also appears in a secret source, rendering fails fast with a
`secrets_key_conflict` naming the key and the offending file — no silent
shadowing in either direction.

## Declaring and rendering

Applications declare platform-scope references; components declare application and
component scope. Rendering merges them in that order — later scopes
override earlier keys:

```sh
uv run cloudfall secrets render crm-backend \
  --secrets-dir secrets
```

This writes `tmp/env/crm-backend.env` with mode `0600` and prints an
envelope carrying the key **names**, the file hash, and the resolved
references — never a value. Pass that file to `cloudfall deploy --yes
--env-file` or map it with `cloudfall migrate --component-env-file`; the deploy role installs it
into the release owned by the application user and the systemd unit loads it
with `EnvironmentFile=`.

A missing source fails fast with the exact expected path; a malformed line
fails with its line number; an unreadable value never half-renders a file.

## Database owner passwords

A PostgreSQL database owned by a declared role names its password with a
`passwordRef`, one key of one source in the same layout:

```yaml
# services/postgresql-billing.yaml (excerpt)
databases:
  - name: billing
    owner: billing
    passwordRef:
      environment: production
      path: /billing/postgresql
      key: BILLING_PASSWORD
```

Every path that runs `services.yml` (the `converge_services` MCP tool, the
`services` step of `cloudfall migrate`, `cloudfall operator approve` and
`operator run`, and `cloudfall-engine playbook run services.yml`) reads
`secrets/production/billing/postgresql.env` from its `--secrets-dir` (default
`secrets`) before any playbook starts. A missing file or key stops it with
`PRECONDITION`, naming the expected path and key.

The controller writes the password to a `0600` file in a private temp directory
outside the project; only that file's path reaches Ansible, and the file never
leaves the controller. The role reads the role's stored verifier from the host,
and computes on the controller the password's SCRAM-SHA-256 verifier
(PostgreSQL's stored format) with that verifier's salt and iteration count, or a
fresh salt and 4096 iterations when the role has none. When the two match, the
role changes nothing. Otherwise it copies the new verifier to the host as `0600`,
`psql` reads it there and sends it, PostgreSQL stores it as it is, and the file
is removed when the task ends. The password itself never reaches the host, so
it can't show in the PostgreSQL log or `pg_stat_activity`. Every task that sees
the password or a verifier runs with `no_log`; a stored password that is
neither a SCRAM-SHA-256 nor an md5 verifier stops the run. The answer's
`owned_roles` names the reference, the key, and the value's SHA-256 (an operator
proposal keeps them as `ownedRoles` in its receipt's `outcome`); a rotation is a
commit in the private repository and a services converge, and a converge with
the same password changes nothing.

## Secrets a workload requires

Some secrets belong to the platform rather than to an application: the Grafana
admin password of a `LoggingStack`, or the SMTP password its alert receiver
logs in with. Cloudfall derives them from the resource (`cloudfall requirements
show`) and keeps them in `secrets/<environment>/logging-stacks/<stack>.env`, one
key per secret:

```console
uv run cloudfall secrets generate
uv run cloudfall secrets input smtp-password-operations-email --owner operations
```

`generate` writes a random value for each secret Cloudfall may invent and the
store lacks. `input` asks for one value at a terminal with echo off; a script
passes it through `--value-from-file` or `--value-from-env` instead, never on
the command line. Off a terminal without either it exits 4 with
`INPUT_REQUIRED`. Neither overwrites a stored key unless `input` is given
`--replace`, and their answers name the key and the value's SHA-256, never the
value.

The GitHub token and the signing key an application's alert receivers name
are input secrets too, kept per application in
`secrets/<environment>/application-receivers/<application>.env` and stored
with `cloudfall secrets input <secret> --owner <application>` (see
[Application receivers](logging-service-guide.md#application-receivers)).

`--owner` takes the resource's id. When resources of two kinds share that id
and each requires a secret of that name, a bare id is refused with the kinds to
choose from; name the owner with its kind instead:

```console
uv run cloudfall secrets input github-issues-token --owner Application/crm
```

### Off-host backups: a target's login key

A server whose services copy backups to a `BackupTarget` needs the target's
SSH login key. Pass the private key file with `--value-from-file`:

```console
ssh-keygen -t ed25519 -N "" -C "backups tenant-acme" -f tenant-acme
uv run cloudfall secrets input backup-target-ssh-key --owner tenant-acme --value-from-file tenant-acme
```

The file must hold one OpenSSH private key, from `-----BEGIN OPENSSH PRIVATE
KEY-----` to `-----END OPENSSH PRIVATE KEY-----`; anything else (a public key,
two keys, a PEM key in another format) exits 4 with `secrets_value_invalid`
and stores nothing. So does a key protected by a passphrase: unattended
backups need a key without one (`-N ""`). The key is kept as `SSH_PRIVATE_KEY` in
`secrets/<environment>/backup-targets/<id>.env`, base64-encoded on one line.
Add `tenant-acme.pub` to the target's `authorized_keys`.

### Rotating a typed secret

A second `secrets input` for the same name and owner exits 6 with `CONFLICT`
(`secrets_key_exists`), so a value is never overwritten by accident. To rotate
one, type the new value with `--replace`:

```console
uv run cloudfall secrets input github-issues-token --owner Application/crm --replace
uv run cloudfall logging deploy --yes
```

The answer carries `replaced: true` and the new value's SHA-256, never the
value; the other keys of the file are kept, and the file is rewritten whole
or not at all. `--replace` for a name and owner with nothing stored exits 4
with `secrets_key_missing` and stores nothing, so a typo can't create a new
secret.

Then deploy what reads it. `logging deploy --yes` replaces an application
receiver's token or signing key, an alert channel's token for Alertmanager and
the outside watch URL on the backend, since the store is their source of
truth. It keeps
the other secret files of a `LoggingStack` already on a host, such as the
SMTP password, so a new value of one of those does not reach the host through
the deploy.

## Drift detection

Rendering writes an `EnvironmentReceipt` (component, content hash, key
names) alongside the file, and the inspect run captures the hash of the
env file actually installed on each server. `cloudfall audit` compares
them: a tampered, stale, or missing installed file surfaces as
`environment.file[<component>]` drift, and a render that was never
deployed shows the same way. Components without a receipt are skipped —
nothing rendered means nothing to compare.

The receipt is the record's entry for the secret: it answers "which keys
did this release carry, and is that still what is installed" without
answering "what were they". A rotation therefore shows up twice, as a
commit in the private repository and as a hash change in the next
receipt, and the audit proves the new file reached the server.

## Through an agent

`cloudfall mcp serve` exposes `secrets_render`, with the secrets directory
fixed by the server's `--secrets-dir`. The agent sees key names and hashes only; the decrypted file
stays on the controller. Rotation is a git commit in the private
repository — which means rotation has history.

The agent is the brain and it decides when to render and deploy; it is
never a party to the values. `secrets_render` is annotated as a mutating
tool because it writes a file, and its envelope is what lands in the
record. Nothing an agent can call returns a secret, and
a tool that did would be a bug against the [manifesto](../MANIFESTO.md).

## Other backends

The provider boundary is deliberately small (`fetch(reference) → pairs`).
A managed backend such as Infisical can implement the same interface later
without touching state, references, or the render surface.

Under the [brownfield design](brownfield-design.md), where the team's own
Ansible inventory is the config, the same rule holds: the `cloudfall` key
in their `group_vars` and `host_vars` carries references, never values.
A team that already keeps secrets in ansible-vault or sops-encrypted vars
keeps them there; reading them through the same provider boundary is a
backend, not a migration. None of that is built yet.
