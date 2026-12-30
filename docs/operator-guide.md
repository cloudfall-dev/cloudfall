# Operator guide

The operator is the always-on half of Cloudfall and the part that writes
the record: a management-host process that watches declared alerts and
audited drift, writes evidence-backed remediation proposals, executes them
only after an approval it does not grant itself, and verifies the result
before calling it done. It is deliberately deterministic — it never invents
actions, only maps declared triggers onto the engine entry points you
already use. The deciding is left to you or to your agent; the operator's
job is that every decision is gated, verified and on the record.

## Prerequisites

- A deployed logging stack with an `alerting` block (see the
  [logging service guide](logging-service-guide.md)) and at least one
  declared `AlertRule`
- The gateway's read-only alerts route, included automatically when the
  backend role runs: `GET /api/v1/alerts` over the same mTLS gateway that
  receives logs and metrics
- The management host's client certificate, issued by
  `cloudfall logging operator-certificate` (below); the operator is just
  another mTLS client of the gateway

## The client certificate

```sh
uv run cloudfall logging operator-certificate
```

It makes the management host's key on that host and has the stack's project
CA, the one that signs collector certificates, sign it for client use for 90
days. It writes `ca.crt`, `operator.crt` and `operator.key` (mode `0600`)
outside the project, beside the age key (see the
[secrets guide](secrets-guide.md)), in
`~/.config/cloudfall/operator/<environment>/<logging stack>/`, so no checkout
ever holds the key (`--directory` to choose another place). It answers with
the three absolute paths, as `gateway_ca`, `gateway_cert` and `gateway_key`,
for the options below, never with key material. The
CA must exist already: `cloudfall logging deploy --yes` creates it. A key
already there is kept and the command refused; `--replace` issues a new key
and certificate in its place, which is also how to renew it before it
expires.

The examples below use a stack `operations` in `production`:

```sh
PKI=~/.config/cloudfall/operator/production/operations
```

## Watching

One pass (fetch alerts, propose, exit):

```sh
uv run cloudfall operator run \
  --gateway-ca $PKI/ca.crt \
  --gateway-cert $PKI/operator.crt \
  --gateway-key $PKI/operator.key
```

Always-on with audited drift checks every 15 minutes:

```sh
uv run cloudfall operator run \
  --gateway-ca $PKI/ca.crt \
  --gateway-cert $PKI/operator.crt \
  --gateway-key $PKI/operator.key \
  --interval 30 --drift-interval 900
```

The alerts endpoint is derived from the declared gateway
(`https://<serverName>:<port>/api/v1/alerts`); pass `--gateway-url` to
override. Drift checks run the read-only `inspect.yml` playbook, refresh
observations under `--observed`, and audit them; drifted checks become
proposals split by remediation: the service roles' checks
(`services.bind[...]`, `elasticsearch.*`, `kibana.*`, `mariadb.*`,
`rabbitmq.*`, `clickhouse.*`) propose `services.yml`; the checks of the
roles `baseline.yml` runs (`firewall.*`, `alerting.channel`, and
`packages.required[...]` for a package the bootstrap role installs, when
the Baseline pins no version of it) propose `baseline.yml`; any other
check gets no proposal. No playbook the operator runs installs the
logging stack's pinned packages, its dashboards, the receivers bridge,
the alert rules or Alertmanager's configuration, so drift of
`logging.packages[...]`, `logging.dashboards`, `alerting.bridge`,
`alerting.heartbeats`, `alerting.outsideWatch` and `alerting.rules[...]`
is for `cloudfall logging deploy`. Nor does one repair `baseline.id`,
`os.*`, `storage.*`, any other `packages.required[...]`,
`packages.forbidden[...]`, `services.required[...]`, `certificate.*`,
`volume.*`, `environment.file[...]` or `configuration.files[...]`, so
their drift is for a person. The drift pass's line lists such drift
under `data.manual` instead, one entry per server and repair:

```json
{"server": "h1", "checks": ["alerting.bridge"], "repair": "logging-deploy", "command": "cloudfall logging deploy"}
```

`repair` is `logging-deploy` when `cloudfall logging deploy` repairs the
checks, and `person` with a `null` command when a deploy does not: a
watchdog silenced in Alertmanager stays silenced until a person removes
the silence, and the families above and a check of an unknown family
need a person too. A line
with nothing to list has no `manual` key.

Each pass is one JSON line on stdout, written as the pass ends:
`data.pass` says which pass it was (`alerts`, `drift`, `autonomy`) and
`data.effect` what it did (`created` when it wrote proposals, `updated` when
it ran licensed ones, `noop` otherwise). A one-pass run ends with a closing
line carrying `meta.end`; stopping a watcher (Ctrl-C or SIGTERM) ends it
with a `CANCELLED` line and exit 130 or 143.

### Woken by an alert

With `--interval` the operator does not sleep between rounds. It waits on
the gateway's wait route, `GET /api/v1/alerts/wait`, and starts the next
round as soon as Alertmanager notified an alert, so its reaction does not
wait for the next tick. A gateway serves the route when its stack declares
`alerting.bridge` (see [Application
receivers](logging-service-guide.md#application-receivers)): the receivers
bridge counts every notification Alertmanager sends to its operator route,
and the wait route answers with that count, `{"sequence": <n>}`, and
nothing else.

- The route is the alerts URL plus `/wait`, behind the same client
  certificate; with `--gateway-url` it is that URL's path plus `/wait`
- Before the first round the operator asks once for the current sequence,
  which is no wake
- After each round it asks with the sequence it knows. The route holds the
  request for up to 55 seconds and answers at once when its sequence
  differs. With nothing new the operator asks again, at most once a second,
  until `--interval` seconds have passed since the round ended. A round
  therefore still starts every `--interval` at the latest, as the reconcile
- A sequence that differs starts the next round, no sooner than one second
  after the wait began. A smaller sequence counts too: the bridge restarted
  and counts from zero
- Rounds never overlap. The route is asked only between rounds, so a
  notification that arrives during a round starts exactly one more round
  after it

The wake grants nothing and carries no alert. A woken round is the same
round as any other: it reads `GET /api/v1/alerts` itself and proposes behind
the same gate. That route lists Prometheus's alerts, while the wake comes
for every notification, so a round woken by a log rule's alert (Loki's ruler
evaluates those) or by an alert that resolved may find nothing to propose.

Alertmanager looks at the operator's route every 5 seconds, so an alert that
resolves and fires again wakes the operator within seconds. A recovery and a
second firing inside one such look are one firing to the route: they do not
wake it again.

When the route cannot wake it, the operator says so once and runs on
`--interval` alone:

- A gateway without the route (it answers `404`, as a stack without a bridge
  does) is not asked again in that run
- A route that cannot be reached, answers another status, or answers
  anything but a sequence is asked again in the next wait; the warning is
  repeated only after an ask succeeded in between

The warning is one JSON line on stderr with the code
`OPERATOR_WAKE_UNAVAILABLE` and the reason in `context.reason`
(`operator_wake_route_missing` or `operator_wake_route_unavailable`); the
per-pass lines on stdout stay as they are. Without `--interval`, and with an
`--interval` of one second or less, the route is never asked.

With a bridge, `--interval` can be minutes instead of seconds: rounds start
on alerts, and the interval is only the reconcile.

### Checking in

A stopped operator writes no proposal and raises no alert by itself. Declare
a heartbeat for it on the stack and run it with `--heartbeat`, so its
silence raises one (see [Heartbeats and the outside
watch](logging-service-guide.md#heartbeats-and-the-outside-watch)):

```yaml
# logging-stacks/operations.yaml (excerpt)
spec:
  alerting:
    heartbeats:
      - id: operator
        periodSeconds: 300
```

```sh
uv run cloudfall operator run \
  --gateway-ca $PKI/ca.crt \
  --gateway-cert $PKI/operator.crt \
  --gateway-key $PKI/operator.key \
  --interval 30 --heartbeat operator
```

After each round the operator sends one `POST` to the gateway's
`/api/v1/heartbeats/operator`, beside the alerts URL and with the same client
certificate. A round that fails stops the loop, so it checks in no more, and
`cloudfall_heartbeat_missed{heartbeat="operator"}` fires once the
heartbeat's silence ran out.

- `--heartbeat` needs `--interval`: without it the command is refused as a
  usage error
- Declare a `periodSeconds` at least the `--interval`. A longer
  `--interval` exits `PRECONDITION` with `operator_heartbeat_period_short`
  before the first round, since the operator would be reported late while it
  runs as asked
- An id the stack does not declare among its heartbeats exits
  `PRECONDITION` with `operator_heartbeat_undeclared` before the first round;
  with `--gateway-url` the project's stack is still the one checked
- A check-in that gets no `204` writes one `OPERATOR_HEARTBEAT_UNAVAILABLE`
  warning on stderr per outage, naming the status or the error, and the
  rounds go on. The missing check-ins raise the alert inside the stack

Every proposal is a schema-validated receipt in `--proposals`
(default `record/operator/proposals`): the trigger evidence (alert labels or
drifted checks), a diagnosis, the exact operation, and later its outcome.
An open, running, executed or failed proposal blocks duplicates for the
same trigger — a failed remediation deliberately stays visible until a
human looks at it. A proposal closed as `interrupted` (see
[A run that died midway](#a-run-that-died-midway)) does not.

## The record

The proposal store is the audit log. Each receipt answers "why did the
operator do that" without anyone writing a note:

- **What it saw**: the alert labels or the drifted checks that triggered it
- **What it proposed**: the diagnosis and the exact engine operation
- **Who approved**: a person running `operator approve` from a shell, or a
  declared `OperatorPolicy` (`approval.mode: autonomous` with the policy
  id)
- **What happened**: `verified` or `failed`, with timestamps, from the
  verify step below, never from the playbook's exit code

`operator list` and `operator show` read the record; the dashboard renders
it. Autonomy in the next section is computed from it. The
[brownfield design](brownfield-design.md) generalises this entry to every
declared operation as a decision record with the fleet snapshot and the
check-mode diff, and `cloudfall why` queries those records by host,
operation or time window; for a decision an agent asked for through
`agent investigate`, it also tells the turn and the model's reasoning
there. The operator's receipts here are the older
form of the same entry and are not yet read by `cloudfall why`.

### Where the record lives

A project keeps the record in `record/`, which is committed like
`decisions/`: the operator's proposals in `record/operator/proposals/`, and
the receipts of deploys, releases, backups, data migrations and rendered
environments in `record/deployments/`, `record/releases/`,
`record/backups/`, `record/data-migrations/` and `record/env-receipts/`.
`tmp/` keeps only what can be rebuilt (observations, rendered inventory,
built artifacts, rendered environment files) and is ignored by git. No
record holds a secret value: an environment receipt names keys and a hash,
and a proposal names the hash of an owner password, never the password.
A decision's check diff and run logs are raw Ansible output, so they stay
in `tmp/output/decisions/` (`0600`) and the decision record names each
file with its SHA-256 and size; `decisions approve` refuses a proposal
whose diff is not on the machine.
A release command's output is the application's own and may print a
secret, so its last 2000 characters stay in
`tmp/output/releases/<component>.<release>.log` (`0600`) and the release
receipt names that file and its SHA-256 under `releaseCommand.output`. The
file is not committed: on another host, or after `tmp/` is cleared, it is
gone, and a file there whose SHA-256 differs is not that run's output.

A project from before 0.8.0 kept its receipts and proposals under `tmp/`.
Run `cloudfall config upgrade` once: it moves each file into `record/`,
reports every move, drops a file whose identical copy is already there, and
refuses, naming both paths and moving nothing, when a different file is.
An old release receipt that holds `releaseCommand.outputTail` has the tail
moved to its file under `tmp/output/releases/` on the way, whether it is
still under `tmp/` or already in `record/`. A second run changes nothing. A `--proposals`, `--deployments` or other
receipt path you pass explicitly keeps working as before.

Commit `record/` after each run that wrote to it, so the record survives
losing the management host. A management host with no git remote can sync
the directory to another machine or to object storage instead, for example
from a systemd timer:

```bash
rsync -a /opt/my-project/record/ backup-host:/srv/cloudfall-record/my-project/
# or
rclone copy /opt/my-project/record remote:cloudfall-record/my-project
```

Both only add and update files (no `rsync --delete`, no `rclone sync`), so
a record lost on the host is not deleted from the copy too.

To run persistently, wrap the command in a systemd service on the
management host, with `--heartbeat` (see [Checking in](#checking-in)) so a
stopped unit raises an alert:

```ini
[Unit]
Description=Cloudfall operator (propose mode)
After=network-online.target

[Service]
WorkingDirectory=/opt/my-project
Environment=CLOUDFALL_PROJECT=/opt/my-project
Environment=PKI=%h/.config/cloudfall/operator/production/operations
ExecStart=/usr/local/bin/uv run cloudfall operator run \
  --gateway-ca ${PKI}/ca.crt --gateway-cert ${PKI}/operator.crt \
  --gateway-key ${PKI}/operator.key --interval 30 --drift-interval 900 \
  --heartbeat operator
Restart=on-failure
# `systemctl stop` sends SIGTERM, which the operator answers with exit 143.
SuccessExitStatus=143

[Install]
WantedBy=multi-user.target
```

## Reviewing and approving

```sh
uv run cloudfall operator list
uv run cloudfall operator show op-20260910t150000-abcdef1234567890
uv run cloudfall operator approve op-... \
  --gateway-ca $PKI/ca.crt --gateway-cert $PKI/operator.crt \
  --gateway-key $PKI/operator.key
```

`operator show` is the preview. `operator approve` asks you to type the
proposal id at your terminal before it runs anything, and no flag answers
that, `--yes` included. Off a terminal, as from an agent's shell, a script
or a pipe, it exits 4 with `PERSON_REQUIRED`; a mistyped id exits 4 with
`ATTESTATION_MISMATCH`. Either way the proposal stays `proposed`. The
receipt records the approval as `approval.via: terminal`; a person's
approval written before reads as `via: unknown`. This is a speed bump
against an agent with a shell, not a boundary: a process running as the
same OS user can fake a terminal.

Approval executes the proposal's engine playbook and then verifies the
trigger actually resolved: an alert-triggered proposal must see its alert
stop firing, a drift-triggered proposal must see its drifted checks audit
compliant again (`--verify-timeout`, default 180 s). The receipt records
`verified` or `failed` with timestamps either way — the operator never
reports success it cannot prove. A playbook that ran is not an outcome; the
verify step is. A verify step that cannot check (the alert feed or the
audit errors) records `failed` with that error, and the command fails with
it. Gateway TLS flags are only needed when approving
alert-triggered proposals; drift approvals verify through the audit.

A proposal names one server, and its run touches that server alone: every
playbook it starts, a converge's Elasticsearch node preparation included,
runs with `--limit <server>`, and a drift proposal's verify step inspects
that server only. The receipt names the owner passwords set on that server,
not those of services elsewhere.

## A run that died midway

An approval is on the record before anything runs: the receipt turns
`running` with its approval, then the engine playbook starts. A receipt
that stays `running` after the process that approved it ended was
interrupted (killed, a lost SSH session, a power loss), and nobody knows
what it changed. `operator approve` refuses it, and it keeps blocking new
proposals for the same alert or drift, so a half-applied change is never
run again on its own.

The way out is a person's call. Check the server, make sure the
`operator approve` or `operator run` process that started it is gone,
then close the receipt:

```sh
uv run cloudfall operator mark-interrupted op-20260910t150000-abcdef1234567890 \
  --confirm-dead
```

Without `--confirm-dead` nothing is written. Only a `running` receipt, or an
`executed` one whose verification never recorded an outcome, can be closed
this way. The receipt turns `interrupted` and records
`interruption.confirmedBy` (`--by`, default the `USER` environment
variable) and `interruption.confirmedAt`; the approval stays as it was.
Nothing runs on the servers. On its next pass the operator proposes again
for the same trigger if it still fires or still drifts, and that new
proposal waits for an approval like any other.

A decision record from `decisions approve` works the same way: a run that
died midway stays `running`, and `cloudfall decisions mark-interrupted
<decision-id> --confirm-dead` closes it as `interrupted`, after which the
operation can be proposed again. `cloudfall why` tells who confirmed it and
when.

## Graduated autonomy

Declaring an `OperatorPolicy` licenses the daemon to execute routine
proposals without asking — that declaration *is* the consent, and its
absence means propose-only forever:

```yaml
apiVersion: cloudfall/v1
kind: OperatorPolicy
metadata:
  id: production-operator
spec:
  environment: production
  autonomy:
    operations:
      - kind: converge-services
        requiredVerifiedRuns: 3
      - kind: converge-baseline
        requiredVerifiedRuns: 5
    maxAutonomousPerHour: 4
    quietHours:
      start: "01:00"
      end: "05:00"
```

Autonomy is earned, bounded, and revocable:

- **Earned by receipts**: an operation kind executes autonomously only after
  `requiredVerifiedRuns` verified receipts for that kind exist in the
  proposal store — human-approved runs build the trust history
- **Earned per environment**: only the receipts of servers in the policy's
  environment count, so verified runs on any staging server build the
  staging policy's history and never the production one's. A receipt of a
  server no longer declared counts for no environment
- **Suspended on failure**: if the most recent receipt for a kind in the
  policy's environment failed, or was closed as `interrupted` because its
  run died midway, autonomy for that kind there is withheld until a
  human-approved run verifies again; a failure on staging leaves production
  as it was
- **Rate-limited and time-bounded**: at most `maxAutonomousPerHour`
  autonomous executions, and none during declared quiet hours; an
  autonomous run closed as `interrupted` counts from when it was confirmed
  dead. Withheld proposals stay open for normal human approval
- **Structurally confined**: the policy schema can only grant the
  convergence operations. DNS cutover, data deletion, and database
  promotion are not grantable — confirm forever, by construction

Every autonomous execution is receipted with `approval.mode: autonomous`
and the licensing policy's id, verified exactly like a human-approved run,
and visible in `operator list`. When a policy is declared, the running
daemon adds an autonomy pass after each watch pass and reports which
proposals it executed and which it withheld, with reasons.

## Through an agent

`cloudfall mcp serve` exposes the record, not the approval:

- `operator_list` and `operator_show` (read-only): the receipts with
  trigger, diagnosis, and outcome

Approval is not a tool. A person approves a proposal by running
`cloudfall operator approve` from a shell, as in
[Reviewing and approving](#reviewing-and-approving); an agent that could
call it would run and verify the change it proposed itself. The same holds
for `cloudfall release approve`: the `deploy` tool deploys a release of an
application that declares `approval: manual` only once a person approved
it at a terminal, and no tool writes that approval. Closing a `running`
receipt as interrupted is not a tool either: only a person can tell the
run is dead. The watch loop is not a tool: it runs until stopped, as the
service above.

The agent is the brain here and the operator is the record. The agent can
read the proposals, relay the diagnosis and recommend one; a person
decides, or a declared `OperatorPolicy` does for the operations it
licenses. Whichever way a proposal is approved, the receipt is the same.
