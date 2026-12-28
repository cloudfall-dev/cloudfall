# Deploy the first Cloudfall observability service

Status: implemented parallel-migration slice; no production `LoggingStack` is
declared yet.

This workflow installs a single-node Loki and Prometheus backend,
loopback-only Grafana, an mTLS-only Nginx ingestion gateway, and Grafana
Alloy collectors that ship both logs and host metrics. It never stops,
disables, reconfigures, or removes Filebeat, Metricbeat, Elasticsearch,
Kibana, or Logstash.

Host metrics use Alloy's embedded `prometheus.exporter.unix`, so collectors
open no additional listening port; metrics are pushed through the same mTLS
gateway to Prometheus's remote-write receiver on the backend host.

This stack is where the operator's signals come from. Cloudfall is the
operator's record for self-hosted servers run by an AI agent, and the record
needs evidence to act on: a declared `AlertRule` firing here is what
triggers a proposal, the same gateway's read-only alerts route is what the
operator and the agent read, and an alert that stops firing is how an
approved remediation is verified (see the [operator
guide](operator-guide.md)). Without this stack the operator has nothing to
watch and nothing to verify against.

## Safety boundary

The v1 `LoggingStack` contract intentionally permits only:

- migration mode `parallel` with `preserveLegacyAgents: true` beside a legacy
  pipeline, or `none` on a host that has no legacy agents (`preserveLegacyAgents`
  is then rejected);
- Loki, Prometheus, and Grafana bound to `127.0.0.1`;
- a gateway that exposes only `/loki/api/v1/push`, `/api/v1/write`, the
  read-only `GET /api/v1/alerts` and, for a stack that declares a receivers
  bridge, `GET /api/v1/alerts/wait`, and requires a validated client
  certificate;
- TSDB schema v13 with bounded filesystem retention for logs, bounded
  Prometheus retention for metrics, and distinct backend listener ports; and
- pinned Debian package versions from Grafana's stable APT repository, with
  Prometheus installed from Debian (optionally pinned via
  `software.prometheusPackageVersion`).

The gateway does not expose Loki's or Prometheus's query, administration,
deletion, readiness, or self-metrics APIs. Grafana remains reachable only
through the backend host, for example with an SSH tunnel. This first slice is a proving deployment, not a
high-availability logging cluster. Filesystem storage must be on mirrored
storage and included in capacity monitoring and backup policy.

## 1. Prepare placement and names

Add the dedicated logging host as a `Server` and give it an accurate
`Baseline`. Do not use the capacity-constrained public proxy or a host with
an unresolved storage finding.

The logging host's baseline declares a storage pool (`storage.pools`): an
existing LVM volume group with its physical volumes. Loki's and Prometheus's
data volumes go there (S-014); with more than one pool, name it in
`backend.storage.pool` and `metrics.backend.storagePool`. `logging deploy`
creates each volume (`lv_loki`, `lv_prometheus`, linear on the pool's primary
physical volume), mounts it and makes the service wait for it; it stops
before changing anything when the group, the free space, an existing volume
or a mount path is not what it expects.

Choose an internal gateway name, such as `logs.internal.example`. It needs no
DNS record when the backend declares a `network` block or an IP `address`:
each collector pins the name to the backend's IPv4 in `/etc/hosts`, and to
loopback on the backend itself. Otherwise give the name an A/AAAA record
pointing at the logging host. The certificate Cloudfall signs carries that
name.

Before pinning versions, confirm that all packages exist for the target Debian
release:

```console
apt-cache policy loki grafana alloy
```

Use the complete APT version strings in state. Cloudfall deliberately fails rather
than silently replacing an unavailable pin with the newest package: each role
checks its pins with `apt-cache madison` before it installs or configures
anything, and names the versions the host offers when a pin is missing.

## 2. Secrets and mTLS files

Cloudfall state contains paths only, and `cloudfall logging deploy` provides
every file at those paths (S-011):

| Backend host | Collector hosts | Provided by |
| --- | --- | --- |
| `/etc/cloudfall/logging/server.crt` | `/etc/cloudfall/logging/client.crt` | the project CA, signed for the gateway name or the collector's hostname |
| `/etc/cloudfall/logging/server.key` | `/etc/cloudfall/logging/client.key` | made on the host; it never leaves it |
| `/etc/cloudfall/logging/client-ca.crt` | `/etc/cloudfall/logging/ca.crt` | the project CA's certificate |
| `/etc/cloudfall/logging/grafana-admin-password` | | generated into `secrets/` |
| each receiver's `authPasswordFile` | | `cloudfall secrets input` |
| `/etc/cloudfall/receivers/<application>/<secret>` | | `cloudfall secrets input`, for each secret an application's receivers name (see [Application receivers](#application-receivers)) |

The project CA is one per environment, created on first use, its key
sops-encrypted in `secrets/<environment>/pki/ca.env`. Each host makes its own
key and a signing request; the CA signs only the request's public key, for
the names and usage the stack implies, for 90 days, and a deploy renews a
certificate within 30 days of its expiry.

The management host that runs the operator is no collector, so a deploy gives
it no certificate: `cloudfall logging operator-certificate` issues its key and
a client certificate from the same CA and writes them outside the project,
under `~/.config/cloudfall/` beside the age key (see the
[operator guide](operator-guide.md#the-client-certificate)).

Files provided by hand keep working: a secret already on the host is kept,
and a certificate another CA signed is left as it is with its CA file. Do not
commit certificates, keys, or passwords to the repository yourself.

A gateway certificate provided by hand keeps its `client-ca.crt` as well, yet
the collector certificates the deploy signs come from the project CA. So when
the deploy would sign one and that file does not hold the project CA (or is
absent), `logging deploy --yes` stops before copying anything, with
`error.context.code` `logging_gateway_client_ca_untrusted`. Its message names
the server, the file, the project CA's subject and SHA-256 fingerprint, and the
command that prints the CA:

```console
sops --decrypt --extract '["CA_CERTIFICATE"]' \
  secrets/<environment>/pki/ca.env | base64 --decode
```

Append that certificate to the named file on the backend, keeping the CAs
already in it, reload nginx there (`systemctl reload nginx`) so the gateway
reads it, and deploy again. Collector certificates that are all provided
by hand need nothing signed, so the deploy does not check the file then.

Private keys and the password must not be world-readable. The roles verify all
files before installing packages, then apply the minimum service-readable
ownership and modes.

The gateway port needs no firewall entry by hand: `logging deploy` opens it on
the backend to each remote collector's addresses only, so a collector behind a
default-deny firewall needs an IP, as its `address` or a `network` block.

## 3. Declare the stack and sources

Copy the synthetic
[`operations` example](../config/examples/logging-stacks/operations.yaml) into
your project's `logging-stacks/`, then replace every example host, name,
version, path, and retention value.

Declare every journald collector host and every application file glob. A file
source can attach only the bounded labels `environment`, `server`, `source`,
`job`, `application`, and `component`; request IDs, user IDs, URLs, and other
unbounded values are not part of the state contract.

Alloy runs as the `alloy` account. Grant read and traversal access only to the
declared application paths. For example, after reviewing the path and owner:

```console
setfacl -m u:alloy:rx /var/log/crm /var/log/crm/backend
setfacl -m u:alloy:r /var/log/crm/backend/current.log
setfacl -d -m u:alloy:r /var/log/crm/backend
```

Do not recursively broaden unrelated `/var/log` permissions.

## 4. Validate and inspect the plan

```console
uv run cloudfall config validate
uv run cloudfall inventory show
uv run cloudfall requirements show
uv run cloudfall-engine inventory render \
  --output tmp/ansible-inventory.json
uv run ansible-inventory --inventory tmp/ansible-inventory.json \
  --graph cloudfall_logging_backends
uv run ansible-inventory --inventory tmp/ansible-inventory.json \
  --graph cloudfall_logging_collectors
```

`requirements show` lists what the stack needs from each server: the Loki and
Prometheus volumes, the gateway port open to remote collectors, the Grafana and
SMTP passwords, the gateway and collector certificates, the gateway name and the
package pins. Secrets carry their state, and `data.missing` names the ones a
person must supply. `uv run cloudfall secrets generate` stores the Grafana
password; `uv run cloudfall secrets input smtp-password-<receiver> --owner
<stack>` stores an SMTP password typed at a terminal. Both keep the value
sops-encrypted under `secrets/`, and `cloudfall logging deploy` copies it to
its host path; it makes the keys, requests and certificates as section 2 says.

Validation rejects missing servers, environment mismatches, duplicate stacks,
file sources outside component placement, secret paths outside
`/etc/cloudfall/logging`, and any attempt to disable the parallel-migration guard
(`parallel` without `preserveLegacyAgents: true`).

## 5. Check and deploy

Without `--yes` the command is the plan: every requirement with its state,
the secrets it would generate, `data.channels`, whether each receiver channel's
bot token is stored (never its value), and `data.missing`, the secrets a person
must supply first, an unstored channel token among them. With `--yes` it generates the missing generated secrets, stops
with exit 4 and `error.context.code` `INPUT_REQUIRED` while an input secret is
missing, then runs `logging.yml` with each stored secret staged in a `0600`
file on the controller. A secret file already on the host is kept, so one
provided by hand is never overwritten:

```console
uv run cloudfall logging deploy
uv run cloudfall logging deploy --yes
```

`task logging:check` and `task logging:deploy` still run the playbook directly,
without what Cloudfall provides; they need every file of section 2 on the host.

The deployment order is backend first and collectors second, one host at a
time. Loki, Prometheus, and Alloy configuration are validated with their
native binaries; Nginx is checked with `nginx -t`; services must then pass
readiness checks.

## 6. Verify end to end

A deploy that ran is not a stack that works; this section is the verify
step, and the deployment is not done until it passes. From a collector,
verify the mTLS gateway without exposing credentials in the command history
through environment variables:

```console
curl --fail --silent --show-error \
  --cacert "$CLOUDFALL_LOGGING_CA" \
  --cert "$CLOUDFALL_LOGGING_CERT" \
  --key "$CLOUDFALL_LOGGING_KEY" \
  "https://logs.internal.example:3101/loki/api/v1/push" \
  --request POST \
  --header 'Content-Type: application/json' \
  --data '{"streams":[]}'
```

Open Grafana through an SSH tunnel:

```console
ssh -L 3000:127.0.0.1:3000 cloudfall@logging-host
```

Then inspect `http://127.0.0.1:3000`, confirm the provisioned `Cloudfall Loki` data
source, and query each declared `server`, `source`, `job`, `application`, and
`component`. Compare counts, timestamps, multiline behavior, ingestion delay,
and alert coverage with the legacy Elastic path for the full proving window.

Confirm host metrics through the `Cloudfall Prometheus` data source: every
declared collector must report `node_cpu_seconds_total`,
`node_filesystem_avail_bytes`, and `node_memory_MemAvailable_bytes` series
labeled with its `server` and `environment` within two collection intervals.

## What the stack feeds

Once verified, the stack becomes an input to everything else Cloudfall
records:

- **Alert rules**: declare `AlertRule` resources (see the
  [`postgresql-down` example](../config/examples/alert-rules/postgresql-down.yaml));
  they render into the backend and fire through the gateway's
  `GET /api/v1/alerts` route, which requires the same client certificate
  as ingestion
- **The operator**: watches that route, writes a proposal receipt per
  firing alert with the alert labels as its trigger evidence, and verifies
  a remediation by seeing the alert stop
- **The agent**: reads what the operator recorded from that route through
  `cloudfall mcp serve` (`operator_list`, `operator_show`); it never queries
  Loki or Prometheus directly, and the gateway does not let it
- **The audit**: the running units, pinned versions and listener bindings
  declared here are checked by `cloudfall audit` like any other service,
  so the stack that produces the evidence is itself evidence
- **Application receivers**: an application's alerts open issues in its own
  repository and call its webhook, pushed and not polled; see
  [Application receivers](#application-receivers)
- **Heartbeats and the outside watch**: a watcher that stops checking in
  raises an alert, and so does the stack itself going silent; see
  [Heartbeats and the outside watch](#heartbeats-and-the-outside-watch)

## Application receivers

The stack's own receivers (`alerting.receivers` of the `LoggingStack`) get
every alert, and whoever runs Cloudfall declares them. An application can
declare receivers of its own: a GitHub repository where each of its alerts
opens one tracked issue, and a webhook that is called once the issue is
written. Nothing polls. Alertmanager pushes each notification to a small
program on the backend, the receivers bridge, and the bridge writes the issue
and makes the call.

Only the alerts of rules that name the application reach its receivers: an
`AlertRule` whose `spec.application` is the application, which then also
declares `measure` and `kind`. A rule about a host or a service has no
application and goes to the stack's own receivers alone.

The [`application-receivers`
example](../config/examples/application-receivers) is a small project that
declares everything this section describes: two servers, one application
with both kinds of receiver, two alert rules, a bridge and a host alert.

### Declare the receivers

```yaml
# applications/crm.yaml (excerpt)
spec:
  alerting:
    receivers:
      - id: incidents
        match:
          kind: [symptom, cause]
        githubIssue:
          repository: example/crm
          label: incident
          key: [error_class]
          issuesPerHour: 5
          tokenSecret: github-issues-token
      - id: wake
        match:
          severity: [critical]
        webhook:
          url: https://automation.example.com/hooks/cloudfall
          signingSecret: wake-signing-key
```

- `id` is unique within the application
- `match` routes on three labels of the rule: `measure`, `kind` (`symptom`
  or `cause`) and `severity` (`warning` or `critical`). Each given field lists
  the values that match and every given field must match; an omitted field,
  or no `match` at all, matches any value
- A receiver has exactly one of `githubIssue` and `webhook`
- `githubIssue.repository` is `<owner>/<name>` on github.com
- `githubIssue.label` (1 to 50 characters, no comma) is the label every issue
  gets, and the one the bridge lists open issues by
- `githubIssue.key` (optional) lists labels that join the issue's key after
  `environment`, `application` and `measure`: any of `error_class` and
  `component`. Without it, one measure of the application is one issue. With
  `error_class`, each error class of a log rule gets its own
- `githubIssue.issuesPerHour` (1 to 60, default 5) is the most issues the
  receiver opens in any 60 minutes
- `webhook.url` is `https` only, at most 500 characters, ASCII, with a host
  and no user, password, query or fragment
- `tokenSecret` and `signingSecret` name a secret and never hold one

Receivers work through a bridge, which the `LoggingStack` declares beside
its Alertmanager:

```yaml
# logging-stacks/operations.yaml (excerpt)
spec:
  alerting:
    alertmanager:
      listenAddress: 127.0.0.1
      port: 9093
    receivers:
      - id: operations-webhook
        webhook:
          url: https://hooks.example.internal/cloudfall
    bridge:
      listenAddress: 127.0.0.1
      port: 9095
    hostDown:
      afterSeconds: 180
```

`bridge` takes `listenAddress: 127.0.0.1` and a `port` from 1024 up that no
other listener of the stack declares. `hostDown` is described under [One
alert for a failed host](#one-alert-for-a-failed-host); neither block needs
the other. The stack's `environment` is the environment of every alert the
bridge sends and of the secrets below, and the bridge knows the application's
alert rules of that environment only.

`config validate` refuses, with `CONFIG_INVALID` and these
`error.context.code` values:

| Code | Refused |
| --- | --- |
| `application_receivers_without_bridge` | an application declares receivers and no `LoggingStack` declares `alerting.bridge` |
| `application_receiver_duplicated` | two receivers of one application with the same `id` |
| `application_receivers_id_reserved` | an application with the id `operator` that declares receivers: the bridge keeps that name for the operator's route |
| `application_receiver_url_invalid` | a webhook `url` the bridge would refuse when it starts |
| `logging_bridge_port_taken` | `bridge.port` equals another port the stack declares |
| `logging_host_down_after_too_short` | `hostDown.afterSeconds`, the default included, under twice `metrics.collection.intervalSeconds` |
| `logging_heartbeat_duplicated` | two `alerting.heartbeats` of one stack with the same `id` |
| `alert_rule_id_reserved` | an `AlertRule` with the id `host-down` in the environment of a stack that declares `hostDown`, `heartbeat` in that of a stack that declares `heartbeats`, or `watchdog` in that of a stack that declares `outsideWatch` |

### The token

A `tokenSecret` holds a GitHub fine-grained personal access token. Make it
with two settings that narrow it:

- **Repository access**: only the one repository the receiver declares
- **Repository permissions**: Issues, read and write, and nothing else

Issues are then written as the account that owns the token. That account
needs triage or push access to the repository. Without it GitHub still
accepts the issue, answers as if all went well and drops the label; the
bridge would never find that issue again by its label. The repository
owner's own token works.

GitHub gives no way to read a fine-grained token's permissions back, so
Cloudfall does not claim to have checked them. It checks two things it can:

- `logging deploy --yes` stops before any change, with `PRECONDITION` and
  `github_token_not_fine_grained`, when a stored token does not start with
  `github_pat_`. A classic token reaches every repository its owner can, and
  nothing narrows it. The plan (no `--yes`) reads key names only and does
  not look at the prefix
- the bridge checks GitHub's answer to every issue it opens for the declared
  label. When the label is missing it keeps that one issue, stops the
  receiver with the reason `label-not-applied` and opens nothing further. The
  stop is kept in the bridge's state, so it holds across restarts and
  deploys, until `cloudfall alerts test-receiver` opens a test issue that
  carries the label (see [Test a receiver](#test-a-receiver)). It belongs to
  the `githubIssue` receiver it was written for: a `webhook` receiver later
  declared under the same id is not held to it

### Store the secrets and deploy

Each `tokenSecret` and `signingSecret` is a secret requirement of the
logging backend that only a person can supply, owned by the application.
`requirements show` lists each as `needs-input` until it is stored:

```console
uv run cloudfall requirements show
uv run cloudfall secrets input github-issues-token --owner crm
uv run cloudfall secrets input wake-signing-key --owner crm
uv run cloudfall logging deploy
uv run cloudfall logging deploy --yes
```

`secrets input` asks for the value at a terminal with echo off and keeps it
sops-encrypted in
`secrets/<environment>/application-receivers/<application>.env`, under the
secret's name upper-cased with `-` turned to `_` (`GITHUB_ISSUES_TOKEN`).

A second `secrets input` of the same one exits with `CONFLICT` and
`secrets_key_exists`. To replace a token or a signing key, type the new one
with `--replace` and deploy, as [Rotating a typed
secret](secrets-guide.md#rotating-a-typed-secret) says:

```console
uv run cloudfall secrets input github-issues-token --owner crm --replace
uv run cloudfall logging deploy --yes
```

Removing the file and entering each of the application's secrets again
does the same.

The plan names a missing secret in `data.missing` as `<secret> of
<application>`. With `--yes` and one missing, the deploy stops before any
change, with `PRECONDITION` (exit 4) and `INPUT_REQUIRED` in
`error.context.code`. Otherwise it stages each value in a
`0600` file on the controller and copies it to
`/etc/cloudfall/receivers/<application>/<secret>` on the backend (`0640`,
`root` and the bridge's group). The store is the source of truth here: a
file already on the backend is replaced, and the bridge restarts when one
changed.

No token and no signing key appears in a command's answer, a receipt, the
rendered inventory, the bridge's configuration or a log line. The deploy's
answer lists each delivered secret under `data.delivered` with its path and
never the value. A token's or a signing key's entry carries no `sha256`,
since the digest of a short key is enough to find it; every other delivered
file's entry carries the SHA-256 of its content.

The deploy ends only once the bridge reports every receiver ready, and
otherwise fails naming the receivers that are not.

### What the bridge is

`cloudfall-receivers.service` on the logging backend runs
`/usr/local/lib/cloudfall/cloudfall-receivers.py`: one Python program that
uses the standard library alone, so it needs no package beyond the host's
`python3` (3.11 or later, as Debian 12 has).

| Path | Holds |
| --- | --- |
| `/etc/cloudfall/receivers/receivers.json` | its configuration: each application's receivers, components and alert rules (id, `measure`, `kind`, `severity`, `summary`), the stack's collector servers, and the name of each credential; no secret value |
| `/etc/cloudfall/receivers/<application>/<secret>` | one token or signing key |
| `/var/lib/cloudfall-receivers/state.json` | its state: when each receiver opened issues in the last hour, which alerts it has written about and to which issue, and a `label-not-applied` stop |

The unit is sandboxed:

- it runs as its own user and group, `cloudfall-receivers`, with no
  capabilities and `NoNewPrivileges`
- the file system is read-only to it (`ProtectSystem=strict`) except its
  state directory, and it sees no home directory and no devices
- it may open `AF_INET`, `AF_INET6` and `AF_UNIX` sockets only, and listens
  on the bridge's loopback port only
- each token and signing key reaches it through systemd `LoadCredential=`,
  never through its command line or its configuration

systemd restarts the bridge 5 seconds after it fails, except when it refuses
its configuration or command line (exit 2), which no restart cures: then the
unit stays stopped, and `journalctl -u cloudfall-receivers` names the fault.

The backend needs outbound HTTPS to `api.github.com` and to each declared
webhook host. The bridge uses no proxy and follows no redirect, so a token
reaches GitHub's API host alone.

With a bridge, Alertmanager's configuration keeps its top route and adds
three kinds of child route, each going on to the next:

- first, every alert to the stack's own receivers, grouped as before
- one route per application that declares receivers, matching
  `application="<id>"`, grouped by `environment`, `application`, `measure`
  and every label a `key` of its receivers names, to the bridge's
  `/v1/notify/<application>`
- last, every alert on its own and without delay to `/v1/notify/operator`,
  which only counts it: the operator's wake (see the [operator
  guide](operator-guide.md#woken-by-an-alert)). Alertmanager looks at this
  route's groups every 5 seconds (`group_interval`), so an alert that
  resolves and fires again wakes the operator within seconds; a recovery and
  a second firing inside one such look are one firing to it

An application's group waits 30 seconds before its first notification
(`group_wait`), is sent again at most every 5 minutes when it changed
(`group_interval`) and every 4 hours when it did not (`repeat_interval`). One
notification carries at most 50 alerts of a group.

So expect an issue some time after the alert's `startsAt`. Alertmanager can
hear of an alert up to one collection interval after its `startsAt`
(`metrics.collection.intervalSeconds`, which is also how often rules are
evaluated; under 10 seconds each scrape's timeout is the interval itself);
then come the 30 seconds of `group_wait` and GitHub's
answer. The [proving run](proving-runs/2026-12-05-debian-containers-s030.md)
saw 40 seconds at an interval of 10, a whole interval and the 30 seconds; at
an interval of 60 it can be up to 90. `intervalSeconds` is required and has
no default, so where an issue has to come within a minute of `startsAt`,
choose a short interval.

The bridge writes one line per event to its journal. A line holds ids,
counts and statuses, and a line about an issue also names its key, which
holds the checked `error_class` and `component` when the receiver's `key`
names them. Nothing else from a notification is written:

```console
journalctl -u cloudfall-receivers
```

### What reaches an issue

An agent may read the issue and act on it, so nothing a user or a third
party wrote may reach one. From a notification the bridge reads only, per
alert: its status, its start and end time, its `fingerprint` (the alert's
identity when it is hex, kept in the bridge's state and written to no issue,
comment or webhook body), and four labels, each checked before use:

| Read from the alert | Accepted when | Otherwise |
| --- | --- | --- |
| `cloudfall_rule` | it is an alert rule of this application in `receivers.json` | the alert is dropped; one journal line gives the count |
| `server` | it is a collector server of the stack | left out |
| `component` | it is a component of the application | left out |
| `error_class` | it is 1 to 100 letters, digits, `_`, `.`, `:` and `-` | replaced by `unreadable-` and the first 12 hex digits of its SHA-256 |

An alert the bridge cannot read at all (its status, a time or a label of the
wrong form) is dropped too, with one `alerts-unreadable` journal line per
reason giving the count, and the rest of its notification is handled.
Alertmanager does not send a notification again after a `4xx`, so the bridge
answers `400` only for a notification none of whose alerts it can read.

Everything else comes from the declaration, by the rule's id: `environment`,
`application`, `measure`, `kind`, `severity` and the rule's `summary`. Times
are parsed and written again in UTC. No annotation, no other label, no log
line and no URL from a notification is written anywhere: not to an issue, a
comment, a webhook body or the journal.

`error_class` is the one value that starts in the application's own output.
Declaring `errorClassField` is the application's statement that the field
holds a class and not a message; the pattern bounds what a wrong statement
can leak.

### One issue per key

The key of an issue is `environment`, `application`, `measure` and the
values of the receiver's `key` labels. The issue's title is
`[<environment>] <application>: <measure>` with the key values after it, and
its body carries the key as a marker line:

```markdown
<!-- cloudfall:alert environment=production application=crm measure=error-class error_class=PaymentDeclined -->
```

The bridge finds the open issue of a key by listing the repository's open
issues with the declared label and matching the marker, so do not edit the
marker or remove the label. It handles one notification at a time per
repository and key, so two notifications never both open an issue.

- **Firing, no open issue**: opens one with the declared label. Its body
  holds the marker and, per rule, the rule's id and summary, its kind and
  severity, and one line per firing alert with its start time, `server`,
  `component` and `error_class`
- **Firing, an open issue**: comments with the alerts that are new since the
  bridge last wrote about that key. A repeat with the same alerts writes
  nothing and makes no request. Alertmanager tells a group again at most
  once per `group_interval`, 5 minutes on an application's route: an alert
  that resolves and fires again before its recovery was told is not told
  again, so no comment follows that second firing, and a firing soon after
  a recovery was told can wait up to 5 minutes for its comment
- **Resolved**: comments on the open issue that the alerts it wrote about
  resolved, with their end times, and leaves it open. A recovery too is told
  at the group's next look, so its comment can come up to 5 minutes after
  it. Closing an issue is a person's or the product's own call. With no open
  issue it writes nothing
- **A closed issue** is not looked for: a key whose issue was closed gets a
  new issue on its next new firing, and none while the same alerts keep
  firing
- **The limit**: when the receiver already opened `issuesPerHour` issues in
  the last 60 minutes, the bridge opens none, writes one `issue-held-back`
  journal line and tries again on the key's next notification, which
  Alertmanager sends when the group changes, or after 4 hours when it does
  not. Comments are not limited by it. The count survives a restart. An
  issue is counted before the call that opens it, so a bridge that stops
  right after GitHub opened one still counts it. A call GitHub answers with
  an error opened nothing and is not counted; one that gets no answer, or
  an answer the bridge cannot read, stays counted, so the hour may count an
  issue that never opened
- **A GitHub error** is written to the journal with its status and the
  repository, and the notification is answered `503`, so Alertmanager sends
  it again. A `401` or `403` stops the receiver (`github-refused`) until the
  unit restarts

### The webhook

After the application's `githubIssue` receivers ran, each matching `webhook`
receiver gets one `POST` per notification (one per `measure`, `kind` and
`severity` in it, which is one unless two rules share a measure). Its JSON
body holds:

- `environment`, `application`, `measure`, `kind`, `severity`
- `status`: `firing` while any alert in it fires, else `resolved`
- `issues`: the `number` and `url` of each issue the application's
  `githubIssue` receivers wrote about those alerts
- `alerts`: each with `rule`, `startsAt`, `endsAt` when resolved, and
  `server`, `component` and `error_class` when it has them, all checked as
  above
- `sentAt`

The header `X-Cloudfall-Signature` is `sha256=` and the hex HMAC-SHA256 of
the body's bytes, keyed by the signing key. Verify it over the raw body
before parsing it:

```python
expected = "sha256=" + hmac.new(signing_key, body, hashlib.sha256).hexdigest()
if not hmac.compare_digest(expected, request.headers["X-Cloudfall-Signature"]):
    raise PermissionError("bad signature")
```

The bridge trims the spaces, tabs and line breaks around a token or a
signing key when it reads one, so it signs with the key's bytes without
them. Give the receiving side the key as trimmed: a key stored with a
leading space or a trailing newline signs with other bytes than one that
keeps them.

A call that does not answer `2xx` within 10 seconds is retried three times,
then written to the journal as `webhook-failed`. It never changes the answer
to Alertmanager, so a slow automation cannot cause a second issue.

A webhook is called only for a notification the bridge answered `200`, which
means every matching `githubIssue` receiver of the application succeeded or
held back on its limit. So while a `githubIssue` receiver of the application
is stopped or GitHub fails, the webhooks stay silent for every notification
that receiver matches; the delivery that succeeds later calls them once and
names every issue written for its alerts. An application with `webhook`
receivers alone has each webhook called for every notification the bridge
could read and the webhook's `match` accepts, as long as its signing key
was loaded.

### One alert for a failed host

Without `hostDown`, a server that fails sends one message per alert on it.
With it, the stack sends one alert for the host and silences the rest:

```yaml
spec:
  alerting:
    hostDown:
      afterSeconds: 180
```

The rule file gains one built-in rule, `cloudfall_host_down`. It reads
`node_uname_info`, the host metric Alloy on every collector server sends,
and fires for each collector server of the stack that reported in the last
24 hours and not in the last `afterSeconds` (60 to 3600, default 120). The
rule then waits one evaluation more (its `for` is
`metrics.collection.intervalSeconds`), so the alert fires `afterSeconds`
plus one to two collection intervals after the server's last report. Its
labels are `server`, `environment`, `severity: critical`, `kind: cause`,
`measure: host-down` and `cloudfall_rule: host-down`, and no `application`.

- `afterSeconds` must be at least twice `metrics.collection.intervalSeconds`:
  under that, the window would not hold two reports of a server that still
  reports, so a late or lost report could fire the host alert and silence
  the server's other alerts. `config validate` refuses it with
  `logging_host_down_after_too_short` and names the smallest delay that
  passes. The default of 120 is refused the same way for an interval above 60
- The wait of one evaluation is for the backend's own outage: when
  Prometheus was away for longer than `afterSeconds`, its first evaluation
  may come before the collectors sent what they held, and would find every
  server silent. It covers one evaluation and no more: if the gateway stays
  unreachable for longer while Prometheus runs, the host alert fires for
  every server
- A restart of the backend's Prometheus while a server is down can show
  the host alert as recovered and then firing again. Alertmanager holds an
  alert as firing until four times the larger of one minute and the
  collection interval after Prometheus last sent it, and a restarted
  Prometheus starts the rule's wait again, so the alert fires one to two
  collection intervals after the start. When the outage and that wait leave
  a gap longer than the hold (at an interval of 60, an outage of more than
  about one to two minutes), Alertmanager reads the host alert as resolved,
  then as a new firing with a new `startsAt`. The stack's own receivers may
  be told the recovery and the new firing, as for any alert that resolves
  and fires again, and with a bridge the operator is woken by each. The host
  alert reaches no application's receivers, but between the two nothing
  silences the server's other alerts: one that Alertmanager holds as firing
  then is told to its receivers, an application's issue and webhook
  included. This is traced in the rendered configuration and Prometheus'
  defaults, not seen in a run
- A server that never reported is not watched, and neither is one taken out
  of `collectors.servers`
- The alert resolves when the server reports again. It also resolves by
  itself after 24 hours of silence: from then on nothing says the server is
  down, and its other alerts are silenced no longer

While `cloudfall_host_down` fires for a server, Alertmanager silences:

- every other alert that carries that `server` label
- every alert of an application whose components all run on that server and
  on no other, whatever labels the alert carries

An alert of an application that also runs on a second server, and names no
server, still notifies. The silence holds for every receiver, the stack's
own included: that is the one change `hostDown` makes to what they get.

The host alert reaches the stack's own receivers and, with a bridge, the
operator's wake. It has no `application`, so it opens no issue and calls no
application's webhook.

Alertmanager silences an alert only while the host alert already fires. A
rule that fires on missing data should therefore wait longer (its `for`)
than `afterSeconds` plus two collection intervals, or its alert goes out
before the host alert exists to silence it.

### Test a receiver

A deploy that passed says each credential loaded. It does not say GitHub
accepts the token or that the webhook answers. The verify step of a receiver
is:

```console
uv run cloudfall alerts test-receiver crm
uv run cloudfall alerts test-receiver crm --yes
uv run cloudfall alerts test-receiver crm --receiver incidents --yes
```

Without `--yes` the command is the plan: each receiver with its repository,
or its webhook URL's host (never the URL's path, which may be a secret of
its own), and what `--yes` would write. With `--yes` the bridge tests each
receiver, or the one `--receiver` names, with the credential it already
holds:

- each `githubIssue` receiver opens one issue titled `Cloudfall receiver
  test: <application>/<receiver>` with the declared label and a fixed body,
  checks GitHub's answer for the label and closes the issue at once. The
  test issue does not count toward `issuesPerHour`. One that carries the
  label ends a `label-not-applied` stop; one that does not starts one
- each `webhook` receiver gets one signed `POST`, tried once, whose body
  holds `environment`, `application`, `status: test`, empty `issues` and
  `alerts`, and `sentAt`

The bridge tests only the configuration the test was planned from. The
command sends the digest of the bridge's configuration as the declaration
gives it, the one the `alerting.bridge` audit check compares, and a bridge
that loaded another configuration refuses the call before any request to
GitHub or a webhook. The command then exits 4 with
`receivers_bridge_not_deployed`: `error.context.declared` and
`error.context.running` hold the two digests, and the message says that
nothing was opened or called and names `cloudfall logging deploy`. So after
changing anything that file holds (a receiver, an alert rule or a component
of an application with receivers, the stack's collector servers), deploy
first, then test. An application or a receiver that is declared and not yet
deployed gets the same refusal.

The answer lists each receiver under `data.receivers` with `ok`; an issue
receiver adds the issue's `number` and `url`, `label_applied` and `closed`,
and a webhook its `http_status`. When GitHub answers a call of the test `401`
or `403`, the receiver's entry also carries `stopped: github-refused`,
whatever its `fault`: the receiver is stopped until the bridge restarts, and
the failure's message says so. A receiver that is not `ok` has a `fault`:

| `fault` | Means |
| --- | --- |
| `credential-missing`, `credential-unreadable`, `credential-empty`, `credential-unusable` | the bridge has no usable credential for the receiver; nothing was called |
| `github-refused` | GitHub answered the token `401` or `403` earlier; nothing was called. Store a token GitHub accepts and deploy, which restarts the bridge |
| `github-error` | the call that opens the issue failed; `github_status` gives the status |
| `label-not-applied` | the issue was opened without the declared label: give the token's account triage or push access, then test again |
| `issue-not-closed` | the test issue was opened and labelled, and stays open: close it by hand |
| `webhook-not-2xx`, `webhook-no-answer` | the webhook answered outside `2xx`, or not within 10 seconds |

| Exit | When |
| --- | --- |
| 0 | the plan, or every receiver passed |
| 90 `NOT_VERIFIED` | a receiver failed: `error.context.code` is `receiver_test_failed`, `error.context.failed` names the receivers, and the answer still lists what was opened |
| 5 `NOT_FOUND` | no such application (`application_undeclared`), or it declares no such receiver (`application_receiver_undeclared`) |
| 4 `PRECONDITION` | the application declares no receivers (`application_receivers_undeclared`), no stack declares a bridge (`receivers_bridge_undeclared`), or the bridge runs another configuration than the declaration gives (`receivers_bridge_not_deployed`) |
| 87 `ENGINE_STEP_FAILED` | the playbook failed, or the bridge's answer could not be read; `error.context.issues` then holds every issue number and URL that answer carried, since the test may have left one open |

`cloudfall alerts test <server>` stays what it was: the test of a server's
own alert channel.

### Inspect and audit

`inspect` records, on a backend whose stack declares a bridge, whether
`cloudfall-receivers.service` runs and what the bridge's loopback `GET
/v1/status` reports: the SHA-256 of the configuration it loaded and, per
receiver, whether it is ready and why not. `cloudfall audit` adds the check
`alerting.bridge`:

- **compliant**: the unit runs, the loaded configuration's digest equals the
  one the declaration gives, and every receiver is ready
- **drift**: the unit is stopped, the digest differs (a declaration changed
  and was not deployed), or a receiver is not ready; the message names each
  with its reason
- **unknown**: the bridge was not read

Compliant says each credential loaded, not that GitHub accepts a token: see
[Things to know](#things-to-know). A stack without a bridge has no such
check.

### Things to know

- **The first deploy with a bridge repeats firing alerts once.** It moves
  the stack's own receivers under a new route, which Alertmanager treats as
  new groups, so every alert that fires at that moment is sent to the
  stack's own receivers once more
- **Ready is not accepted.** The bridge reports a receiver ready when its
  credential loaded, and a restart forgets `github-refused`. So after any
  restart of the bridge a receiver reads ready, and `audit`'s
  `alerting.bridge` reads compliant, even with a token GitHub refuses, until
  the first delivery or an `alerts test-receiver`. Every deploy restarts a
  bridge that reports a receiver not ready: the deploy then passes with a
  token GitHub still refuses, and the next alert stops the receiver again.
  `alerts test-receiver` is what shows GitHub accepts the token
- **A receiver that is not ready fails the deploy.** One stopped for
  `label-not-applied` stays stopped through the restart, so every `logging
  deploy --yes` fails on the backend, before the collectors, until a test
  issue carries the label. The failure names the command to run
- **The backend is the trust boundary.** The bridge's routes ask for
  nothing but loopback. A test issue counts toward no hourly limit, and
  neither does a comment, so any process on the logging backend can have the
  bridge open test issues, and through the notify route write comments,
  without bound
- **Docker.** In a Docker container that runs systemd (a disposable test
  host), `LoadCredential=` works only once `/run` is a shared mount: run
  `mount --make-rshared /run` in the container after `docker run` and before
  the deploy. Without it the bridge starts without its credentials and `GET
  /v1/status` reports `credential-missing` for each receiver. After a
  restart of the container, share `/run` again and then restart
  `cloudfall-receivers.service`
- **Downgrade.** The bridge refuses a state file with members it does not
  know and exits 3. After installing an older Cloudfall release than the one
  that wrote the file, remove `/var/lib/cloudfall-receivers/state.json` and
  restart the unit. The bridge then no longer knows what it wrote: it
  comments once more on the open issue of each firing key, counts the hour
  from zero and forgets a `label-not-applied` stop

### Remove the bridge

Taking a receiver or an application out of the declaration removes its
credentials from the backend on the next deploy. Taking `alerting.bridge`
out, which validates only once no application declares receivers, removes
the bridge itself on the next `logging deploy --yes`: Alertmanager stops
routing to the bridge and the gateway stops serving the wait route, then the
deploy stops and disables `cloudfall-receivers.service` and removes its unit,
`/usr/local/lib/cloudfall/cloudfall-receivers.py`, every token and signing
key under `/etc/cloudfall/receivers` and its state under
`/var/lib/cloudfall-receivers`. On a backend that never had a bridge it
changes nothing. The `cloudfall-receivers` user and group stay.

Revoke the tokens on GitHub as well: removing a file from the backend does
not end the token.

## Heartbeats and the outside watch

An alert fires only when something is there to fire it. When the operator,
or an agent that acts on alerts, stops, no round runs and no alert says so;
when Prometheus, Alertmanager or the backend host stops, the alerting path
is the thing that is down. Two optional blocks of the stack's `alerting`
cover both:

```yaml
spec:
  alerting:
    bridge:
      listenAddress: 127.0.0.1
      port: 9095
    heartbeats:
      - id: operator
        periodSeconds: 300
    outsideWatch:
      everySeconds: 300
```

### Heartbeats

Each entry of `heartbeats` names a watcher that must check in:

- `id` names the watcher, unique within the stack
- `periodSeconds` (30 to 86400) is how often it checks in
- `missedPeriods` (2 to 10, default 3) is how many periods may pass without
  a check-in. The watcher's silence is `periodSeconds` × `missedPeriods`
- `severity` is `warning` or `critical` (default `critical`)
- `heartbeats` needs `bridge`: the bridge takes the check-ins

A watcher checks in with one `POST` to the gateway, with a client
certificate the gateway trusts, such as the one
`cloudfall logging operator-certificate` issues:

```shell
curl --cacert ca.crt --cert operator.crt --key operator.key -X POST \
  https://logs.example.com:8443/api/v1/heartbeats/operator
```

The answer is `204`; an id the stack does not declare is `404`, another
method `405`. Any client the gateway trusts may check in for any heartbeat,
as any may read every alert. The operator checks in by itself with
`--heartbeat` (see the [operator guide](operator-guide.md#checking-in)).

The bridge reports each heartbeat's last check-in to Prometheus as
`cloudfall_heartbeat_last_seconds{heartbeat="<id>"}`, keeps it across
restarts, and lists it in its `GET /v1/status`. A heartbeat it has never
heard from counts from the deploy that added it, so a new heartbeat gets one
silence of grace.

The rule `cloudfall_heartbeat_missed` fires when a heartbeat's last check-in
is older than its silence, or when Prometheus could not read the bridge for
the whole silence, and waits one collection interval more: the alert fires
one to two collection intervals after the silence ran out. The stack's own
receivers hear of the first missed heartbeat of an environment 30 seconds
later (`group_wait`). A second one missed while the first one's group is open
joins it and is told at the group's next look, up to 5 minutes after it
fires (`group_interval`). The operator's wake is told at once. The alert's
labels are `heartbeat`, `environment`, `severity`, `kind: cause`,
`measure: heartbeat` and `cloudfall_rule: heartbeat`, and it has no `application` and no
`server`, so it goes to the stack's own receivers and, with a bridge, to the
operator's wake, and to no application's receivers. The operator acts on no
heartbeat alert. A check-in resolves it.

To choose the numbers:

- `periodSeconds` is how often the watcher really checks in, at least its
  loop's interval plus the longest round it runs. The operator refuses an
  `--interval` above `periodSeconds`
- `missedPeriods` is how many check-ins in a row may be lost before anyone
  is told. 3 rides out a slow round or a gateway restart; 2 alerts sooner and
  more often for nothing
- the stack's own receivers are then told `periodSeconds` × `missedPeriods`
  plus one to two collection intervals plus 30 seconds after the last
  check-in. With 300, 3 and an interval of 60, that is 16.5 to 17.5 minutes;
  for a second heartbeat missed meanwhile, up to 22

### The outside watch

Nothing inside the stack can report the stack itself down. `outsideWatch`
declares one URL outside it that expects a call every `everySeconds` (60 to
3600, default 300) and tells its owner when the calls stop: a hosted
dead-man's-switch check, such as one of Healthchecks.io, or one the owner
runs on a host outside the fleet.

The stack then fires one alert, `cloudfall_watchdog`, always, while
Prometheus evaluates rules, and Alertmanager sends it to the URL every
`everySeconds` and to nothing else: not to the stack's own receivers, an
application's receivers or the operator's wake. When Prometheus stops
evaluating, Alertmanager stops, the backend host stops or loses its outbound
network, the calls stop and the check, which runs elsewhere, notifies its
owner. A stopped bridge or gateway is caught inside the stack by the
heartbeat rules.

Set up the check where it lives:

1. Create the check with a period of `everySeconds` and a grace of at least
   one more `everySeconds`, so one late call does not page anyone. With 300,
   the owner hears within 10 minutes of the last call
2. Have it notify an address outside the stack, such as an inbox or a pager
   that does not depend on the fleet
3. Store its URL, which is a secret: whoever knows it can call it and hide an
   outage. It must be an `https` URL of at most 500 characters

```console
uv run cloudfall secrets input outside-watch-url --owner operations
uv run cloudfall logging deploy --yes
```

`secrets input` keeps it in `secrets/<environment>/logging-stacks/<id>.env`
as `OUTSIDE_WATCH_URL`. With it missing, `logging deploy --yes` stops before
any change with `PRECONDITION` (exit 4) and `INPUT_REQUIRED`; with a value
that is not such a URL, with `outside_watch_url_invalid`, naming the secret
and not its value. The deploy writes it to
`/etc/cloudfall/logging/outside-watch-url` (`0640`, `root:prometheus`) and
replaces the file when the stored value changed, so a URL replaced with
`secrets input --replace` takes effect on the next deploy.

The backend needs Alertmanager 0.26 or later, and outbound HTTPS to the URL's
host. The check learns the environment's name and Alertmanager's external
URL from each call, and nothing about any application.

### Inspect and audit heartbeats

`cloudfall audit` adds two checks to a stack that declares the blocks:

- `alerting.heartbeats`: compliant when Prometheus has one healthy
  `cloudfall_heartbeat_missed` rule per declared heartbeat and the bridge
  lists exactly the declared heartbeats. A late heartbeat is no drift: its
  alert says so
- `alerting.outsideWatch`: compliant when Alertmanager lists
  `cloudfall_watchdog` active and not silenced and the URL file exists. It
  says the watchdog is being sent, not that the check received it: the
  check's own page shows that

`config validate` refuses two heartbeats with the same `id`
(`logging_heartbeat_duplicated`) and an `AlertRule` named `heartbeat` or
`watchdog` beside the block that uses the name (`alert_rule_id_reserved`).

## Application telemetry and log rules

A stack collects every collector's journal and host metrics on its own. What an
application gives out besides, its metrics endpoint and the log lines that name
an error, it declares in its own `spec.telemetry` (S-029), as the
[`crm` example](../config/examples/applications/crm.yaml) does:

```yaml
spec:
  components: [crm-backend]
  telemetry:
    metrics:
      prometheus:
        - component: crm-backend
          port: 9464
          path: /metrics
    logs:
      - component: crm-backend
        format: json
        errorClassField: error.fingerprint
      - file: crm-backend
        format: text
```

On every server that runs a declared component, the collector then:

- scrapes `http://127.0.0.1:<port><path>` (default path `/metrics`) at the
  stack's collection interval, and labels every series `application` and
  `component` beside `environment` and `server`. An endpoint that does not
  answer shows as `up{application="crm", component="crm-backend"} == 0`
- labels the journal lines of the component's unit (`<service.name>.service`)
  `application` and `component`; the lines of every other unit keep the labels
  they had
- for a `json` source with `errorClassField`, journal or file, copies that field's
  value (a dotted path of one to eight segments, such as `error.fingerprint` or
  a top-level `error`) into Loki structured metadata `error_class`. It is never
  a stream label, so a new error class makes no new stream; a line that is not
  JSON, or has no such field, passes as it was

A `logs` entry names exactly one of `component` (its journal) and `file` (the
id of a `collectors.files` entry whose `application` is this one). A component
named in `telemetry` must be in the application's `spec.components` and belong
to it (its own `spec.application`): an application that only lists another's
component cannot declare its telemetry, as a second scrape of the same endpoint
would stop Alloy. Every server of a component named in `telemetry` must be in a
stack's `collectors.servers`.
`config validate` refuses the rest: `telemetry_component_not_in_application`,
`telemetry_component_duplicated`, `telemetry_log_file_missing` and
`telemetry_server_not_collected`. Queries over application telemetry use
`application`, `component`, `environment`, `server` and, for logs,
`error_class`:

```logql
sum by (error_class) (count_over_time({application="crm"} | error_class != "" [5m]))
```

### Log rules

An `AlertRule` with `source: logs` is a LogQL metric query, evaluated by Loki's
ruler instead of Prometheus (see the
[`crm-payment-declined` example](../config/examples/alert-rules/crm-payment-declined.yaml)).
The backend renders the environment's log rules into
`<backend.storage.path>/rules/fake/cloudfall.yaml` and adds a `ruler` block to
Loki's configuration that sends their alerts to the stack's Alertmanager, so
they reach the same receivers as a metric rule's. Both exist only while the
environment has a log rule: a stack without one renders Loki's configuration
as before, and removing the last log rule removes the file. A log rule needs a
stack with `alerting` (`alert_rule_logs_without_alerting`).

`cloudfall audit` checks a log rule under the same `alerting.rules[<id>]` as a
metric rule: compliant when Loki's ruler lists it with health `ok`, drift when
it is missing, unhealthy, or Loki's rules could not be read.

The operator reads Prometheus' alerts through the gateway, so it does not see a
log rule's alert yet; Alertmanager delivers it to the receivers.

### The label set

Every rule, metric or log, can carry one bounded label set, and a log rule must.
It is what a receiver, a router and the operator match on, so none of them has
to read an alert's summary:

| Label | Values | Declared as | Required |
| --- | --- | --- | --- |
| `application` | the id of a declared `Application` | `spec.application` | on a rule about an application; absent on a rule about a host or a service |
| `measure` | a slug of what is measured, such as `request-errors`, `latency`, `error-class` or `saturation` | `spec.measure` | with `kind` |
| `kind` | `symptom` (users feel it now) or `cause` (something that leads to a symptom) | `spec.kind` | with `measure` |
| `severity` | `warning` or `critical` | `spec.severity` | yes |

The rule's fields render as labels of the same names, beside `environment` and
`cloudfall_rule`, and replace a label of the same name on the series its
expression returns; other series labels, such as `server` or `error_class`,
pass through to the alert. `measure` and `kind` come together, and
`application` needs both. A metric rule without them still validates and
renders as before, with one `ALERT_RULE_UNLABELLED` warning from
`config validate` naming it (see the
[`crm-request-errors` example](../config/examples/alert-rules/crm-request-errors.yaml)
for a labelled one).

## Roll back the pilot

Because Filebeat remains active, collector rollback is limited to Alloy:

```console
systemctl disable --now alloy.service
```

Do not delete Loki data or remove the legacy logging path during the proving
window. Diagnose and correct the declared source or role, rerun validation, and
deploy again. Legacy retirement remains a separate approved migration gate.
