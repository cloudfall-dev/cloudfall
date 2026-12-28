# S-032: Silence from a watcher or the alerting stack raises an alert

status: built
serves: G-1

## Problem

Nothing notices when the watchers stop (cloudfall-dev/cloudfall#651, from the request
cloudfall-dev/cloudfall#641). An alert fires only when something is there to fire it, so
when the watcher itself goes silent, silence reads as health:

- **The operator.** `cloudfall operator run --interval <seconds>` (`watch` in
  `sdk/src/cloudfall/operator.py`) reads the gateway's alerts each round. When its process
  dies, its host stops or its gateway client certificate expires, no round runs, no proposal
  is written, and no alert says so
- **An automation layer that consumes alerts.** A product's agent woken by an S-030
  `webhook` receiver, or polling the gateway on its own tick, can stop the same way, and
  Cloudfall has no way to hear that it stopped
- **The stack itself.** Every alert goes through one host: Prometheus evaluates the rules,
  Alertmanager routes them, the S-030 bridge and the gateway pass them on. S-030's
  `cloudfall_host_down` watches the collector servers from that host. When Prometheus,
  Alertmanager or the backend host stops, or loses its network, the alerting path is the
  thing that is down, so nothing inside the stack can report it

S-030 left "an alert when the bridge, Alertmanager or the backend itself is down" to this
work. An agent that operates 10 to 100 applications from one management host (G-1) can only
be trusted to sleep through the night when a quiet night means a healthy fleet.

## Behaviour

Adds: `alerting.heartbeats`, `periodSeconds`, `missedPeriods`, `alerting.outsideWatch`
Adds: `everySeconds`, `outside-watch-url`, `OUTSIDE_WATCH_URL`
Adds: `/etc/cloudfall/logging/outside-watch-url`, `cloudfall-outside-watch`
Adds: `cloudfall_heartbeat_missed`, `cloudfall_heartbeat_last_seconds`, `cloudfall_watchdog`
Adds: `cloudfall-heartbeat`, `cloudfall-watchdog`, `/api/v1/heartbeats/<id>`
Adds: `/v1/heartbeat/<id>`, `/v1/metrics`, `operator run --heartbeat`
Adds: `OPERATOR_HEARTBEAT_UNAVAILABLE`, `operator_heartbeat_undeclared`
Adds: `operator_heartbeat_period_short`, `logging_heartbeat_duplicated`
Adds: `outside_watch_url_invalid`, `alerting.heartbeats` (audit), `alerting.outsideWatch` (audit)

Two parts, each optional and each declared on the project's `LoggingStack`
(`config/schemas/v1/logging-stack.schema.json`): heartbeats, so that a watcher that stops
checking in raises an alert inside the stack, and an outside watch, so that the stack going
silent reaches its owner through something that shares no fate with it.

```yaml
apiVersion: cloudfall/v1
kind: LoggingStack
metadata:
  id: platform-logs
spec:
  environment: production
  # ... as today
  alerting:
    alertmanager: {listenAddress: 127.0.0.1, port: 9093}
    receivers:
      - id: operations
        channel: operations
    bridge: {listenAddress: 127.0.0.1, port: 9095}
    heartbeats:
      - id: operator
        periodSeconds: 300
      - id: crm-agent
        periodSeconds: 900
        missedPeriods: 2
        severity: warning
    outsideWatch:
      everySeconds: 300
```

### Heartbeats

`LoggingStack.alerting.heartbeats` (optional) lists the watchers that must check in:

- `id` is a resource id, unique within the stack. It names the watcher, not a host or an
  application
- `periodSeconds` (30 to 86400) is how often the watcher checks in
- `missedPeriods` (2 to 10, default 3) is how many periods may pass without a check-in
  before the alert fires. The watcher is late after `periodSeconds` × `missedPeriods`
  seconds, its silence
- `severity` (`warning` or `critical`, default `critical`) is the alert's severity
- `heartbeats` needs `alerting.bridge`: the bridge is what takes the check-ins

### The check-in route

The S-030 bridge (`engine/ansible/roles/cloudfall_logging_backend/files/cloudfall-receivers.py`)
gains three things, all on its loopback port:

- `POST /v1/heartbeat/<id>`: records the moment as the heartbeat's last check-in and answers
  `204`. The body is not read. An id the bridge's configuration does not list is `404`, another method
  `405`. The bridge writes no journal line per check-in; a late heartbeat shows as the
  `cloudfall_heartbeat_missed` alert
- `GET /v1/metrics`: Prometheus' text format, one sample per declared heartbeat,
  `cloudfall_heartbeat_last_seconds{heartbeat="<id>"}`, the Unix time of its last check-in.
  A heartbeat the bridge has never heard from reports the moment the bridge first loaded it,
  so a new heartbeat gets one silence of grace after `logging deploy` and does not fire at
  once
- the last check-ins live in its state file under an optional `heartbeats` member, so a
  restart of the unit neither forgets a check-in nor grants a new grace. A state file
  written before this spec still loads

The bridge's configuration (`templates/receivers.json.j2`) gains a `heartbeats` list of the declared
ids, rendered only when the stack declares heartbeats. The bridge's `GET /v1/status` adds
`heartbeats`, each with its `id` and `lastCheckIn` (UTC), only when the configuration lists
any. The bridge stays the one sandboxed unit S-030 made (D-10); it gains no write access,
no address family and no outbound call.

The gateway (`templates/nginx-loki-gateway.conf.j2`) adds
`location ~ ^/api/v1/heartbeats/([a-z0-9-]+)$`, `POST` only, behind the same mTLS as
`/api/v1/alerts`, proxied to the bridge's `/v1/heartbeat/<id>`. A watcher checks in with the
gateway client certificate it already uses to read alerts:

```shell
curl --cacert ca.pem --cert agent.pem --key agent.key -X POST \
  https://logs.example.com:8443/api/v1/heartbeats/crm-agent
```

Every client the gateway trusts may check in for any heartbeat. That is the trust the
gateway already gives: the same client may read every alert.

### The rule per heartbeat

Prometheus (`templates/prometheus.yaml.j2`) gains a scrape job `cloudfall-receivers` of the
bridge's `/v1/metrics` at the collection interval, with the `environment` and `server` labels
the `prometheus` job has. The rule file (`templates/prometheus-rules.yaml.j2`) gains a group
`cloudfall-heartbeat` with one rule per heartbeat, every one named
`cloudfall_heartbeat_missed`. For a heartbeat `<id>` whose silence is `<s>` seconds:

```promql
(time() - max by (heartbeat) (max_over_time(cloudfall_heartbeat_last_seconds{heartbeat="<id>"}[<s>s]))) > <s>
or absent_over_time(cloudfall_heartbeat_last_seconds{heartbeat="<id>"}[<s>s])
```

with a `for:` of one collection interval, as `cloudfall_host_down` has. The scrape job's
target labels (`server`, `environment`, `job`, `instance`) are on the series, and a rule's
`labels:` cannot take a label away, so the `max by (heartbeat)` drops them: both halves give
`heartbeat` alone, and the rule adds the rest. The first half fires
for a watcher that stopped checking in; the second for a bridge Prometheus could not scrape
for the whole silence, since then no watcher can check in either. Its labels are
`heartbeat: <id>`, `environment`, the declared `severity`, `kind: cause`,
`measure: heartbeat` and `cloudfall_rule: heartbeat`, and no `application`, `server`,
`service`, `job` or `instance`. Its summary is `Heartbeat <id> sent no check-in for <s> seconds`.

The alert goes where every alert without an `application` goes today: to the stack's own
receivers and, with a bridge, to the operator's wake. The stack's own receivers hear of the
first missed heartbeat of an environment after the top route's `group_wait` of 30 seconds.
That route groups by `alertname` and `environment`, so a second heartbeat missed while the
first one's group is open is told at the group's next look, up to its `group_interval` of 5
minutes after it fires. The operator's wake waits for neither. The operator acts on no heartbeat
alert: it reads only alerts that name a `server` and a `service` (`_actionable_alert`).

`cloudfall_rule: heartbeat` is reserved: an `AlertRule` with the id `heartbeat` in the
environment of a stack that declares heartbeats fails validation with
`alert_rule_id_reserved`, as `host-down` does.

### The operator checks in

`cloudfall operator run` (`sdk/src/cloudfall/app_operator.py`) gains
`--heartbeat <id>`. With it, after each round (alerts, then drift when due, then autonomy),
the operator sends one `POST` to the gateway's `/api/v1/heartbeats/<id>`, built from the
alert feed's URL as the wake route is (`gateway_wake_route`), with the same TLS material.
A round that fails stops the loop as today, so it checks in no more.

- `--heartbeat` needs `--interval`: without it the command is refused as a usage error
- an `<id>` the stack behind the feed does not declare among its heartbeats exits
  `PRECONDITION` with `operator_heartbeat_undeclared` before the first round. With
  `--gateway-url` the project's stack is still the one checked
- an `--interval` above the heartbeat's `periodSeconds` exits `PRECONDITION` with
  `operator_heartbeat_period_short` before the first round: the operator would be reported
  late while it runs as asked
- a check-in that gets no `204` writes one `OPERATOR_HEARTBEAT_UNAVAILABLE` warning, naming
  the status or the error, per outage, and the rounds go on. The warning does not stand in
  for the alert: the missing check-ins raise it inside the stack

`docs/operator-guide.md` says to run the operator's unit with `--heartbeat` and to declare a
`periodSeconds` at least its `--interval`.

### The outside watch

`LoggingStack.alerting.outsideWatch` (optional) declares one URL outside the stack that
expects to be called every `everySeconds` (60 to 3600, default 300) and alarms its owner when
it is not: a hosted dead-man's-switch check, such as one of Healthchecks.io, or one the
owner runs on a host outside the fleet. Cloudfall calls it and does nothing else with it:
the check's period, its grace and whom it notifies are set where the check lives.

With it:

- the rule file gains a group `cloudfall-watchdog` with one rule, `cloudfall_watchdog`,
  `expr: vector(1)`, always firing while Prometheus evaluates rules, with the labels
  `environment`, `severity: none` and `cloudfall_rule: watchdog`
- Alertmanager's configuration (`templates/alertmanager.yaml.j2`) gains a first child route,
  before every route S-030 adds, matching `alertname="cloudfall_watchdog"` and
  `cloudfall_rule="watchdog"`, with `group_wait: 0s`, `group_interval` of `everySeconds`
  and `repeat_interval` of half of it, and without `continue`. Alertmanager sends again
  only when `repeat_interval` has passed since the last call was answered, so with the two
  equal it leaves out every second call (seen in the proving run). Its receiver is
  `cloudfall-outside-watch`, one `webhook_configs` entry with
  `url_file: /etc/cloudfall/logging/outside-watch-url` and `send_resolved: false`. So the
  watchdog alert reaches the URL every `everySeconds` and never the stack's own receivers,
  an application's route or the operator's wake
- the URL is a secret: whoever knows it can call it and hide an outage. It is an S-011
  secret requirement (`sdk/src/cloudfall/requirements.py`) of the logging backend,
  `outside-watch-url`, source `input`, owned by the stack, kept in
  `secrets/<environment>/logging-stacks/<id>.env` as `OUTSIDE_WATCH_URL`. A person sets it
  once with `cloudfall secrets input outside-watch-url --owner platform-logs`.
  `logging deploy` (`sdk/src/cloudfall/logging_deploy.py`) stages it to
  `/etc/cloudfall/logging/outside-watch-url` for Alertmanager to read. It leaves
  `secret_files`, which stages a stack's secrets `0600` as `root` and never replaces a file
  already there, and goes the way `channel_token_files` stages an S-015 channel's token:
  `0640`, `root` and the group `prometheus`, replacing the file when the stored value
  differs, so a rotated URL takes effect on the next deploy and Alertmanager reloads. With it
  missing from the store, `logging deploy --yes` stops with
  exit 4 and `INPUT_REQUIRED` before any change; with a stored value that is not an `https`
  URL of at most 500 characters, it stops with `PRECONDITION` and
  `outside_watch_url_invalid`, naming the secret and not its value
- the role requires Alertmanager 0.26 or later before it writes the configuration, as it does
  for S-015's `bot_token_file`
- the backend needs outbound HTTPS to the URL's host. The check learns the environment's
  name and Alertmanager's external URL from the body, and nothing about any application

What the outside watch catches: Prometheus stopped or not evaluating (the watchdog alert
resolves and is sent no more), Alertmanager stopped, the backend host stopped, and the
backend's outbound network gone. Each makes the calls stop, and the check, which runs
elsewhere, notifies its owner. A stopped bridge or gateway is caught inside the stack by the
heartbeat rules, since Prometheus and Alertmanager still run.

Why a URL and not more: it is the smallest shape that shares no fate with the stack. A
second watching host inside the fleet would share the fleet's provider and network, need its
own deployment, client certificate and sender, and grow into a second monitoring stack, which
is fleet-wide high availability (N-2) in small; placing it with another provider is the
multi-provider topology N-3 rules out. A URL adds no host, no unit and no topology to the
project. Cloudfall runs nothing on the other side, so the owner chooses there what they trust.

### Verify and audit

- `inspect` (`engine/ansible/roles/cloudfall_inspect`) records the bridge's `heartbeats`
  from `GET /v1/status` beside what S-030 records, and, on a stack with an outside watch,
  whether Alertmanager's `/api/v2/alerts` lists `cloudfall_watchdog` active and not
  silenced, and whether `/etc/cloudfall/logging/outside-watch-url` exists (never its
  content)
- `audit` (`sdk/src/cloudfall/audit.py`) adds `alerting.heartbeats`: compliant when
  Prometheus has one `cloudfall_heartbeat_missed` rule loaded with health `ok` per declared
  heartbeat and the bridge lists exactly the declared heartbeats; drift otherwise; unknown
  when either was not read. A heartbeat that is late is not drift: its alert says so
- `audit` adds `alerting.outsideWatch`: compliant when the watchdog is active and not
  silenced in Alertmanager and the URL file exists; drift otherwise; unknown when
  Alertmanager was not read. It says the watchdog is being sent and does not claim the check
  received it (Q-1): the check's own page shows that

### Validation

`config validate` (the schema above and `sdk/src/cloudfall/validation.py`) refuses with
`CONFIG_INVALID` and these `error.context.code` values:

- `logging_heartbeat_duplicated`: two heartbeats of one stack with the same id
- `alert_rule_id_reserved`: an `AlertRule` with the id `heartbeat` in the environment of a
  stack with heartbeats, or `watchdog` in that of a stack with an outside watch
- schema errors for the rest: `heartbeats` in a stack without `alerting.bridge`,
  `periodSeconds` outside 30 to 86400, `missedPeriods` outside 2 to 10, a `severity` outside
  `warning` and `critical`, an empty `heartbeats`, and `everySeconds` outside 60 to 3600

The typed inventory (`sdk/src/cloudfall/inventory.py`) carries the heartbeats and the outside
watch as value objects on `LoggingAlerting`, and `as_dict()` emits a key only when it is set.

### Compatibility

Every new field is optional (Q-3, D-14). A project with no `heartbeats` and no
`outsideWatch` validates and renders the Alertmanager configuration, the rule file, the
Prometheus configuration, the gateway configuration and the bridge's configuration byte for byte as
today, needs no new secret, and its operator runs as today. Heartbeats without an outside
watch change no route of Alertmanager, and an outside watch without heartbeats changes
neither the gateway, the bridge nor Prometheus' scrape jobs.

`docs/logging-service-guide.md` gains a section on heartbeats and the outside watch: how a
watcher checks in, how to choose `periodSeconds` and `missedPeriods`, and how to set up a
hosted check whose period is `everySeconds` and whose grace is at least one more
`everySeconds`.

## Acceptance criteria

Declaration and secrets:

- S-032-1: A `LoggingStack` with the example's `bridge`, two heartbeats and `outsideWatch`
  passes `config validate` with exit 0, and the validated config carries both heartbeats
  with `missedPeriods` 3 and `severity` `critical` for the one that leaves them out, and
  `outsideWatch` with `everySeconds` 300; a stack without the new fields serializes exactly
  as before
- S-032-2: `config validate` exits `CONFIG_INVALID` with `error.context.code`
  `logging_heartbeat_duplicated` for two heartbeats named `operator`, and
  `alert_rule_id_reserved` for an `AlertRule` `heartbeat` beside heartbeats and one named
  `watchdog` beside an outside watch; and with a schema error for `heartbeats` without
  `bridge`, `periodSeconds: 10`, `missedPeriods: 1`, `severity: info`, `heartbeats: []` and
  `everySeconds: 30`
- S-032-3: `requirements show` lists `outside-watch-url` as `needs-input` on the logging
  backend, owned by the stack, and `met` after `secrets input`; `logging deploy --yes` with
  it missing exits 4 with `INPUT_REQUIRED`, and with a stored `http://` URL exits
  `PRECONDITION` with `outside_watch_url_invalid`; neither runs a playbook or changes a file
  of the project
- S-032-4: A project with none of the new fields renders the Alertmanager configuration, the
  rule file, the Prometheus configuration, the gateway configuration and the bridge's
  configuration byte-identical to the default branch before this spec

What `logging deploy` puts on the backend:

- S-032-5: With the example's heartbeats, the rendered rule file has a `cloudfall-heartbeat`
  group with one `cloudfall_heartbeat_missed` rule per heartbeat, whose expression uses 900
  seconds for `operator` and 1800 for `crm-agent` and aggregates `by (heartbeat)`, with the
  labels named above and the declared severity; the Prometheus configuration scrapes the bridge's `/v1/metrics` as
  `cloudfall-receivers`; the bridge's configuration lists both ids; and the gateway serves
  `/api/v1/heartbeats/<id>` for `POST` only, behind client-certificate verification
- S-032-6: With `outsideWatch`, the rendered rule file has `cloudfall_watchdog` with
  `vector(1)`; the Alertmanager configuration's first child route matches it, has
  a `group_interval` of 300 seconds, a `repeat_interval` of 150 and no `continue`, and goes to
  `cloudfall-outside-watch`, whose webhook has `url_file` set to
  `/etc/cloudfall/logging/outside-watch-url` and `send_resolved: false`; `logging deploy`
  stages `outside-watch-url` once, outside `secret_files`, as a file `0640` with the group
  `prometheus` that replaces the one there; a second deploy after `secrets input` stored
  another URL leaves the new URL in the file and reloads Alertmanager; and an Alertmanager
  older than 0.26 stops the role before the configuration is written
- S-032-7: With a sentinel stored as the outside watch's URL, it appears in no
  `ansible-playbook` argv, rendered inventory, rendered Alertmanager configuration, command
  answer, receipt or observation of `requirements show`, `logging deploy` and `audit`, each
  as a plan and with `--yes` where the command has one (a sentinel test as S-015-6)

The bridge and the rule:

- S-032-8: The bridge, run as its own process, answers `POST /v1/heartbeat/operator` with
  `204` and then reports that moment in `GET /v1/metrics` and `GET /v1/status`; it answers an
  undeclared id `404` and a `GET` on the route `405`; a heartbeat never heard from reports the
  bridge's first load of it; after a restart the bridge reports the same last check-in; and a
  state file without `heartbeats` loads
- S-032-9: Rule tests (`promtool test rules`, where `promtool` is installed) of the rendered
  heartbeat rule fire `cloudfall_heartbeat_missed{heartbeat="operator"}` once 900 seconds and
  one collection interval passed since the last check-in and not before, and fire it when the
  bridge's series is absent for 900 seconds, in both cases with `heartbeat` and the rule's
  labels and no `server`, `job` or `instance`, though the input series carries them; a
  check-in resolves it

The operator:

- S-032-10: `cloudfall operator run --interval 60 --heartbeat operator` against a gateway
  stand-in sends one `POST` to `/api/v1/heartbeats/operator` after each round, with the
  feed's client certificate; a check-in that fails writes one
  `OPERATOR_HEARTBEAT_UNAVAILABLE` warning per outage and the rounds go on
- S-032-11: `--heartbeat` without `--interval` is refused as a usage error; an id the stack
  does not declare exits `PRECONDITION` with `operator_heartbeat_undeclared`; and
  `--interval 600` with a `periodSeconds` of 300 exits `PRECONDITION` with
  `operator_heartbeat_period_short`; none of the three runs a round or sends a request

Audit and the proving run:

- S-032-12: `audit` reports `alerting.heartbeats` compliant after `logging deploy`, drift when
  a heartbeat's rule is missing or unhealthy or the bridge lists another set, and unknown when
  either was not read; it reports `alerting.outsideWatch` compliant when the watchdog is active
  and the URL file exists, drift when the watchdog is silenced or absent or the file is
  missing, and unknown when Alertmanager was not read; a stack without the fields has neither
  check
- S-032-13: On a disposable Debian host with a deployed stack and a stand-in for the outside
  check, the stand-in gets a call every `everySeconds`, the stack's own receivers and the
  bridge's `/v1/notify/operator` get no watchdog alert, and the calls stop within
  `everySeconds` of `systemctl stop prometheus-alertmanager`
- S-032-14: A proving-run record under `docs/proving-runs/` shows, from a deployed stack, an
  operator run with `--heartbeat` and a real hosted check, each with its times: stopping the
  operator raised `cloudfall_heartbeat_missed{heartbeat="operator"}` at the stack's own
  receiver within the heartbeat's silence plus two collection intervals plus the receiver's
  `group_wait` of 30 seconds of its last check-in, no other heartbeat of the environment being
  missed, and resolved it after the operator was started again; and stopping Alertmanager
  made the hosted check go down once its period and grace had passed since the last call, and
  then notify the owner's receiver, an address outside the stack

## Out of scope

- The operator reacting to an alert, a heartbeat alert included: cloudfall-dev/cloudfall#649
- Drills that stop parts of the stack on a schedule to prove these alerts still fire:
  cloudfall-dev/cloudfall#652. This spec's proving run stops them once, by hand
- A second watching host, a second Alertmanager or a clustered stack: fleet-wide high
  availability, N-2. A watch from another provider or region that Cloudfall deploys: N-3
- Setting up the hosted check, its period or whom it notifies: done where the check lives;
  the guide says how
- An alert when one of the stack's own receivers fails to deliver (a revoked bot token, a
  refused email): Alertmanager keeps trying and logs it; a later spec
- A heartbeat routed to an application's receivers, and a credential per heartbeat so that
  only one watcher may check in for it: later specs once a product needs them
- Probes and service levels, the other requests of the same ring:
  cloudfall-dev/cloudfall#647 and cloudfall-dev/cloudfall#648
- More than one `LoggingStack` in a project, as S-030 leaves out
- Declaring heartbeats in a team's own Ansible inventory (G-4): a later spec once the project
  form has been used

## Decisions relied on

- D-10: the check-ins land in the sandboxed bridge unit S-030 made, which gains no access;
  no container and no new unit
- D-14: every new field is optional, so no validating config stops validating or renders
  differently
- D-16: no record holds the outside watch's URL; the rendered configuration names the file
  it is read from

## Issues

- cloudfall-dev/cloudfall#742: S-032-1, S-032-2
- cloudfall-dev/cloudfall#743: S-032-4, S-032-5, S-032-8, S-032-9
- cloudfall-dev/cloudfall#744: S-032-3, S-032-6, S-032-7
- cloudfall-dev/cloudfall#745: S-032-10, S-032-11
- cloudfall-dev/cloudfall#746: S-032-12
- cloudfall-dev/cloudfall#747: S-032-13, S-032-14

## Verification

Checked on the default branch with the build parts merged (#742 in #751, #743 in #754, #744 in
#753, #745 in #752, #746 in #782, and #747 in #831, #847, #849 and the pull request that sets
this status) and on one disposable Debian 13 host, a privileged systemd container on `aarch64`
([proving run](../proving-runs/2026-12-27-debian-container-s032.md)). Each test named here was
read against its criterion. CI ran them on Python 3.14 with none skipped. Per criterion:

- S-032-1: `test_s032_1_*` in `sdk/tests/test_s032_heartbeats_declared.py` run `cloudfall config
  validate` on the examples with the bridge, both heartbeats and the outside watch (exit 0) and
  read them back from the validated config and the typed inventory with the defaults (3,
  `critical`, 300). They hold a stack without the fields to what it serialized to before. Those
  in `engine/tests/test_s032_heartbeats_argument_spec.py` hold the role's argument spec to the
  same stack. Holds
- S-032-2: `test_s032_2_*` in the same SDK file check both codes and every schema error the
  criterion lists through `config validate`'s `CONFIG_INVALID`. Holds
- S-032-3: `test_s032_3_*` in `sdk/tests/test_s032_outside_watch.py` run the installed CLI, with
  stand-ins for `sops` and `ansible-playbook`: `needs-input` and then `met` on `h1`, exit 4 with
  `INPUT_REQUIRED`, and `PRECONDITION` with `outside_watch_url_invalid`. After both refusals no
  playbook ran and the project's files are as before. The proving run's first deploy also exited
  4 with `INPUT_REQUIRED`. For the `http://` URL the test asserts the codes and that the exit is
  not 0, not which one. Holds
- S-032-4: `test_s032_4_a_project_without_the_fields_renders_as_before_the_spec` in
  `engine/tests/test_s032_heartbeat_render.py` compares the renders of two example projects with
  golden copies. The copies came in with the change they guard, so they were checked again for
  this section: the templates of 03ec8975, the commit before that change, render the same nine
  files byte for byte. Holds
- S-032-5: `test_s032_5_*` in the same file read the rules, the scrape job, the bridge's
  configuration and the gateway's location from the rendered files, and the one in
  `engine/tests/test_s032_heartbeat_bridge.py` starts the bridge on the rendered configuration.
  On the proving-run host the operator checked in through the gateway with its client
  certificate. That the gateway refuses another method or a client without a certificate is read
  from its configuration; the record has no request that tried it. Holds
- S-032-6: `test_s032_6_*` in `sdk/tests/test_s032_outside_watch.py` read the watchdog rule, the
  route and the receiver from the rendered files, run `logging deploy --yes` twice with a
  stand-in for `ansible-playbook` to see each URL staged once and the second replace the first,
  read the role's delivery task, and run its version gate against 0.25 and 0.26. On the
  proving-run host the file was `0640`, `root:prometheus`, and a deploy after
  `secrets input --replace` replaced it and restarted Alertmanager. No host had an Alertmanager
  older than 0.26. Holds
- S-032-7: `test_s032_7_*` in the same file stores a sentinel, runs the three commands, and finds
  it in no argv, inventory, rendered Alertmanager configuration or answer, nor in any file of the
  project outside its secrets. `audit` reads observations made beforehand there, so what `inspect`
  records rests on S-032-12's tests: it only stats the URL's file, and an observation with a field
  for the URL is refused. The record has no such search of the host. Holds
- S-032-8: `test_s032_8_*` in `engine/tests/test_s032_heartbeat_bridge.py` run
  `cloudfall-receivers.py` as its own process for each statement of the criterion. The restart
  test checks in during a later second than the one the bridge loaded the heartbeat in, and
  restarts it in a later one still, so the moment it reads back is the saved check-in and
  neither load's: with the save taken out of `State.check_in` it fails. Holds
- S-032-9: `test_s032_9_promtool_passes_its_cases_on_the_rendered_rule` in
  `engine/tests/test_s032_heartbeat_render.py` runs `promtool` on the rendered rule: nothing 930
  seconds after the last check-in, the alert at 990, resolved after a check-in; for an absent
  series nothing after 840 seconds and the alert after 1080, with no sample between them.
  `promtool` compares the labels exactly. CI installs `promtool` 2.53.3 and sets
  `CLOUDFALL_REQUIRE_PROMTOOL`, with which a missing `promtool` fails the test; elsewhere the
  test is skipped without it. Holds
- S-032-10: `test_s032_10_*` in `sdk/tests/test_s032_operator_heartbeat.py` run `cloudfall
  operator run --interval 60 --heartbeat operator` against a TLS gateway stand-in: one `POST`
  after each round with the client certificate the alerts are read with, and one warning for each
  of two outages with every round run. The stand-in's movements start the rounds, so the test
  does not wait the 60 seconds. Holds
- S-032-11: `test_s032_11_*` in the same file check the three refusals: a usage error (exit 2)
  and the two `PRECONDITION` codes, each with no round reported and no request at the stand-in.
  For the two they assert the codes and that the exit is not 0, not which one. Holds
- S-032-12: `test_s032_12_*` in `engine/tests/test_s032_heartbeat_audit.py` give `audit` evidence
  for each compliant, drift and unknown case, and for a stack without the fields. The compliant
  case takes the answer of a running bridge through the role's own task; the heartbeat drift
  cases use a bridge status written by hand. Prometheus' answer is made from the rendered rules,
  and Alertmanager's answers are stand-ins the role's own task reads. On the proving-run host `cloudfall audit` reported both checks compliant. For the
  seconds between a restart of Prometheus and its first evaluation the rule's health is `unknown`
  and `alerting.heartbeats` reports drift, as the run saw once. Holds
- S-032-13: on the proving-run host, with `everySeconds: 60`, the stand-in was called every 60
  seconds for 21 minutes and not once in the 200 seconds after
  `systemctl stop prometheus-alertmanager`. `test_s032_13_*` in
  `engine/tests/test_s032_proving_run.py` works both out again from the times the record quotes.
  That no other receiver got the watchdog rests on the record's packet capture, which no test
  reads. It took the run's fix to S-032-6: before it the calls came every 120 seconds. Other
  values of `everySeconds` were not run. Holds
- S-032-14: the record has both halves, and `test_s032_14_*` in the same file read them from it.
  - The operator: on a sound clock the alert reached the stack's receiver 238.9 seconds after the
    last check-in, where the criterion allows 270 (a silence of 120, two collection intervals of
    60 and the `group_wait`), and its recovery followed the operator's start. That is one trial;
    the longer end was not measured. Of two trials on a clock that was being set back, one took
    248.8 seconds and one 324.9, past the limit
  - The hosted check: a Healthchecks.io check with a period and a grace of one minute went down
    two minutes after the last call, and the mail reached its owner's inbox in that same minute.
    The owner read both times; the mail's is known to the minute. It is one stop of Alertmanager,
    with one service and one kind of receiver

  The criterion was reworded twice to say what the stack and such a check do: #846 added the
  `group_wait`, and the pull request that set this status changed "within the check's period and
  grace of the last call", since a check notifies only after they have passed. Holds, as reworded

Where the build departs from the Behaviour's words, or adds to them:

- **A changed URL** restarts Alertmanager, where the Behaviour and S-032-6 say it reloads
- **The outside watch's URL** is also refused, with the same code, when its host or port cannot
  be read or it holds a space or a control character
- **`audit`** also reports drift for a `cloudfall_heartbeat_missed` rule of a heartbeat the stack
  does not declare
