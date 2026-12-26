# S-031: An application's own checks and actions run on its alerts, within approved classes

status: approved
serves: G-1

## Problem

The operator acts only through Cloudfall's own playbooks. `propose_for_alert`
(`sdk/src/cloudfall/operator.py`) maps a firing alert onto `converge-services` for the
service the alert names, and `_actionable_alert` passes over any alert without a `service`
label. An alert about an application (S-029's `application`, `measure`, `kind` and
`severity`) therefore raises no proposal at all, and its owner, told by S-030's receivers,
has to act by hand. The application cannot say what to look at first or what is safe to do
about it: a restart, a rollback to the release before, a reset of demo data
(cloudfall-dev/cloudfall#649, from the request cloudfall-dev/cloudfall#639).

`OperatorPolicy` already grants operation classes per environment (`restart` and `rollback`
among them since S-018), with a verified history per environment (D-19), a rate limit and
quiet hours. Nothing lets an application's alert reach those grants.

### Who decides

The direction's non-goal N-5 holds: the agent decides; Cloudfall gates, verifies and
records. In this spec the application's declaration chooses the action, in its own order, by
the alert's labels, and the `OperatorPolicy` of the environment approves its class. Cloudfall
picks nothing: it runs the declared checks, writes the declared action as a proposal, runs
it only when the policy grants its class and the action's own bounds allow, verifies that the
alert cleared, and records every attempt. Nothing in it ranks actions, reads an alert's text,
or reads a check's output to choose.

## Behaviour

Adds: `spec.reactions`, `reactions.checks`, `reactions.actions`, `pauseSeconds`, `attempts`
Adds: `data-reset`, `reaction.yml`, `cloudfall-reaction-`
Adds: `engine/ansible/roles/cloudfall_deploy/tasks/reaction_command.yml`
Adds: `spec.diagnosis.checks`, `spec.operation.reaction`, `spec.trigger.alert.application`
Adds: `outputFile`, `outputSha256`, `outputSize`, `tmp/operator/checks/<proposal>/<check>.log`
Adds: `spec.trigger.alert.measure`, `spec.trigger.alert.kind`, `spec.trigger.alert.component`
Adds: `reaction_component_not_in_application`, `reaction_id_duplicated`
Adds: `reaction_measure_undeclared`, `reaction_command_required`
Adds: `OperationKind.DATA_RESET`, `ApplicationInventory.reactions`

### What an application declares

`Application.spec.reactions` (optional, in `config/schemas/v1/application.schema.json`)
lists the application's read-only checks and its actions:

```yaml
apiVersion: cloudfall/v1
kind: Application
metadata:
  id: crm
spec:
  linuxUser: crm
  approval: manual
  components: [crm-api, crm-worker]
  reactions:
    checks:
      - id: status
        component: crm-api
        command: [bin/crm, status]
        timeoutSeconds: 30
    actions:
      - id: roll-back
        class: rollback
        component: crm-api
        match:
          measure: [request-errors]
        attempts: 1
        pauseSeconds: 300
      - id: reset-demo
        class: data-reset
        component: crm-worker
        command: [bin/crm, demo, reset]
        timeoutSeconds: 120
        match:
          measure: [demo-data]
```

- `id` is a resource id, unique across the application's checks and actions
- `component` is a component in the application's `spec.components`
- `command` is a non-empty list of non-empty strings, as S-009's command health check: a
  relative first element resolves against `<installRoot>/current/`. `timeoutSeconds` is 1
  to 300, default 30
- `checks` holds at most 5 checks. A check is read-only by declaration and by its sandbox
  (below); it runs without asking
- `actions` holds at most 10 actions. `class` is one of `restart`, `rollback` and
  `data-reset`, the class an `OperatorPolicy` grants. An action of class `restart` or
  `rollback` without `command` runs Cloudfall's own restart or rollback of its component; with
  `command` it runs the application's command instead. `data-reset` requires `command`
- `match` takes `measure` and `severity`, in the shape of S-030's receiver `match`: every
  given field must match, and an omitted field, or an omitted `match`, matches any value. An
  action never matches a `kind: cause` alert: a cause is looked at, not acted on
- `attempts` (1 to 5, default 1) is the most autonomous runs of the action on one server in
  any 24 hours. `pauseSeconds` (60 to 3600, default 300) is how long the operator waits for
  the alert to clear after a run, and the least time between the end of one run of the
  action on a server and the start of the next

The class `data-reset` is a new value of `OperationKind`, of
`spec.autonomy.operations[].kind` in `config/schemas/v1/operator-policy.schema.json` and of
`spec.operation.kind` in `config/schemas/v1/operator-proposal.schema.json`. `restart` and
`rollback` are S-018's values: one grant of `rollback` in an environment covers an agent's
gated `rollback` call and an application's rollback action alike, and both count in the same
D-19 history.

### Which alert, which action, which server

The alert pass (`run_once`, `_actionable_alert` and `propose_for_alert` in
`sdk/src/cloudfall/operator.py`) reads an alert that carries `application` and no `service`
when that application declares `reactions`, and needs `alertname`, `cloudfall_rule`,
`severity`, `environment`, `application`, `measure` and `kind` on it. An alert of an
application that declares no `reactions` is passed over as today: no proposal and no
`skipped` entry. For an alert it reads:

- the action is the first of the application's `actions`, in declared order, whose `match`
  accepts the alert's `measure` and `severity`. With none, the alert is `skipped` with the
  reason that no declared action matches it, and no check runs
- the server is the alert's `server` label when it is one of the action component's
  `deployment.servers`, or else the component's one server. A component on several servers
  and an alert without a usable `server` is `skipped` with that reason: an action reaches
  one application and one server
- for an action of class `rollback` without `command`, the target is the `previousRelease`
  of that server's entry in the component's release receipt
  (`record/releases/<component>.json`, D-13). With no entry or a `null` previous release
  the alert is `skipped` with that reason. A second rollback of the same deploy targets the
  same release again, so a run never goes further back than one release

Then the operator runs the application's checks whose `component` runs on that server, in
declared order, and saves one proposal. The proposal's fingerprint is the alert's, as today,
so an open, running, executed or failed proposal for the alert blocks a second one, and a
verified one does not.

### How a check runs

`reaction.yml` (`engine/ansible/playbooks`) includes
`engine/ansible/roles/cloudfall_deploy/tasks/reaction_command.yml` on the one server, which
runs the command in a transient unit built like S-009's (`systemd-run --wait --collect`)
named `cloudfall-reaction-<application>-<id>`, with the application's `linuxUser`, working
directory `<installRoot>/current`, the `EnvironmentFile=` of the release `current` points to
(D-21) and `RuntimeMaxSec=` of `timeoutSeconds`. Every reaction unit, a check's and an
action's, keeps D-10's sandbox: `NoNewPrivileges=true`, `PrivateTmp=true`,
`ProtectSystem=strict`, `ProtectHome=read-only`, `ProtectProc=invisible` and an empty
`CapabilityBoundingSet=`. A check gets no write access beyond its private `/tmp`.

Unlike S-009, whose unit runs without `--pipe` so that its output stays in the journal
(`command_health_check.yml`), a check's unit runs with `--pipe`: its output is the evidence
the proposal exists to carry, so it has to reach the controller. An action's unit runs
without `--pipe`, as S-009's does. The task is `no_log: true`, so a check's output never
reaches the `ansible-playbook` output. The operator gets back the exit code, whether the
run timed out, and the check's stdout and stderr together, its first 64 KiB, marking the
cut. A check that fails or times out is evidence like any other and stops nothing.

The output is the application's own and may print a secret, so it stays out of git as D-24
keeps a declared operation's logs: the operator writes it raw to
`tmp/operator/checks/<proposal>/<check>.log` under the project (`0600`, in the ignored
tmp directory), and the committed proposal keeps only that file's name, sha256 and size.
D-16 says the tmp directory keeps only what can be rebuilt, and a check's output cannot be
rebuilt: this extends D-24's exception, made for decision logs, to a proposal's check
output, which is the maintainer's choice to confirm.

### The proposal

The proposal is an `OperatorProposal` with `trigger.kind: alert`. The schema gains,
additively:

- `spec.trigger.alert.application`, `measure`, `kind` and `component` (the alert's
  `component` label, when it is a component of the application). `service` stays required
  for an alert without `application`, and a record written before this spec validates as it
  is
- `spec.operation.kind` the action's class, `spec.operation.server` the one server, and
  `spec.operation.reaction`: `application`, `action` (its id), `component`, and `release`
  (the rollback target, for a rollback without `command`). `spec.operation.command` is the
  declared command, or `cloudfall-engine playbook rollback.yml` or `restart.yml`
- `spec.diagnosis.checks`: one entry per check that ran, with `id`, `server`, `exitCode`
  (`null` when it timed out), `timedOut`, and `outputFile` (the output's path relative to
  the project), `outputSha256` and `outputSize` (in bytes). No entry holds the output's
  text. `spec.diagnosis.evidence` names the alert, its labels, and one line per check with
  its id and exit code

A reaction proposal names no `service` and one server, so `operator list`,
`operator approve` and `operator mark-interrupted` read it unchanged. `operator show`
(`sdk/src/cloudfall/app_operator.py`) adds, per check, the output read from its
`outputFile` when the file is there and its sha256 equals `outputSha256`; otherwise it says
the output is missing, naming the file and whether it is absent or its sha256 differs.
D-24's refusal of `approve` when a decision's raw diff is missing is not carried over: a
missing output changes nothing else, and the proposal can still be approved. A check's
output is evidence for the person reading the proposal, not what an approval binds; what
an approval binds is the operation, as D-20 binds a decision to its playbook.

### Running an action

The executor (`engine_executor`) runs a reaction proposal on its one server under the
component's lock: `rollback.yml` with the recorded `release`, or `restart.yml`, limited to
that server, each behind the component's health gate; or `reaction.yml` with the declared
command, whose exit 0 is a finished run. The action's unit keeps the sandbox above and, as
the application's `linuxUser`, gets write access only through `ReadWritePaths=` naming the
action component's `<installRoot>/shared`, the application's own state. An action's output
stays in the server's journal and reaches no record. The verifier is the alert's: the run
is `verified` once the alert's fingerprint stops firing within the action's
`pauseSeconds`, and `failed` when it still fires then, when the health gate fails, or when
the command exits non-zero or times out.

Today both `operator approve --verify-timeout` (default 180) and the autonomous pass
(`ApproveOptions.verify_timeout_seconds`, 180) wait 180 seconds for a trigger to resolve.
For a reaction proposal the action's `pauseSeconds` wins over both, `--verify-timeout`
included; every other proposal keeps 180 seconds, or the flag's value.

`cloudfall operator approve <id>` runs a reaction proposal the same way, at a person's
word, whatever its `attempts` and `pauseSeconds` say.

The autonomous pass (`autonomous_pass`) takes a reaction proposal through `grant_decision`
unchanged: the environment's policy must grant the class, with its `requiredVerifiedRuns`,
its suspension after a `failed` or `interrupted` run of the class in the environment, its
quiet hours and `maxAutonomousPerHour`. Then it applies the action's own bounds and withholds
the run, leaving the proposal `proposed` for a person, with one of these reasons:

- **attempts**: the proposals of the same application, action and server approved
  `autonomous` with an `executedAt` in the last 24 hours already number `attempts`
- **pause**: the last such run settled less than `pauseSeconds` ago

So a run that does not clear the alert ends `failed`, which suspends the class in that
environment until a person-approved run verifies: the operator stops instead of trying
again.

### Validation

`config validate` (the two schemas above and `sdk/src/cloudfall/validation.py`) refuses
with `CONFIG_INVALID` and these `error.context.code` values:

- `reaction_component_not_in_application`: a check or an action names a component that is
  not in the application's `spec.components`
- `reaction_id_duplicated`: two checks or actions of one application with the same id
- `reaction_measure_undeclared`: an action's `match.measure` names a measure no
  `AlertRule` of this application declares
- `reaction_command_required`: an action of class `data-reset` without `command`
- schema errors for the rest: a `class` outside the three, `attempts` outside 1 to 5,
  `pauseSeconds` outside 60 to 3600, `timeoutSeconds` outside 1 to 300, an empty `command`,
  a `kind` in `match`, more than 5 checks or 10 actions, and an `OperatorPolicy` operation
  kind outside the ten

The typed inventory (`sdk/src/cloudfall/inventory.py`) carries the checks and actions as
value objects on `ApplicationInventory.reactions`, and `as_dict()` emits the key only when
it is set.

### Compatibility

Every new field is optional (Q-3, D-14), and `data-reset` is a new enum value. A project
with no `reactions` validates as before, its operator writes the same proposals and the same
`operator run` output, and every `OperatorPolicy` and `OperatorProposal` in
`config/examples` and the S-017-11 fixtures still validates.

`docs/operator-guide.md` gains a section on reactions: the declaration, who decides (above),
how a class is granted, and where a check's output is kept.

## Acceptance criteria

Declaration:

- S-031-1: An `Application` with the checks and actions of the example above, in a project
  with `AlertRule`s of `crm` declaring the measures `request-errors` and `demo-data`, passes
  `config validate` with exit 0, the validated config carries the reactions with the
  defaults filled, and an application without `reactions` serializes exactly as before
- S-031-2: `config validate` exits `CONFIG_INVALID` with `error.context.code`
  `reaction_component_not_in_application`, `reaction_id_duplicated`,
  `reaction_measure_undeclared` and `reaction_command_required`, each for the case named in
  Validation, and with a schema error for `class: delete`, `attempts: 0`,
  `pauseSeconds: 30`, `command: []` and `kind` in an action's `match`
- S-031-3: `operator-policy.schema.json` and `operator-proposal.schema.json` accept
  `data-reset`; every `OperatorPolicy` and `OperatorProposal` in `config/examples` and in
  the S-017-11 fixtures still validates

The alert pass:

- S-031-4: An alert with `application="crm"`, `measure="request-errors"`,
  `kind="symptom"` and the server of `crm-api` makes one `operator run` round write one
  proposal that validates against the schema, with `operation.kind: rollback`,
  `operation.server` that server, `operation.reaction` naming `crm`, `roll-back`, `crm-api`
  and the receipt's `previousRelease`, and `diagnosis.checks` holding the `status` check's
  exit code, `outputFile`, `outputSha256` and `outputSize`, and no output text; the file
  is in the project's tmp directory, mode `0600`, and its sha256 and size equal the recorded ones
- S-031-5: An alert of the same application with `kind="cause"`, one whose `measure` no
  action matches, one for a component on two servers without a `server` label, and a
  rollback alert for a server with no previous release in the receipt are each `skipped`
  with their reason, and no check runs and no proposal is written for them
- S-031-6: With two actions whose `match` both accept an alert, the proposal names the first
  in declared order; an alert of an application without `reactions` gives no proposal and no
  `skipped` entry
- S-031-7: A check that prints a sentinel value of the release's environment file leaves
  it in its file in the project's tmp directory, in no file of its record directory and in
  no `ansible-playbook`
  output; a check that prints more than 64 KiB is cut there with the mark; and a check that
  tries to write a file outside `/tmp` fails on a Debian host

Running an action:

- S-031-8: The executor runs a rollback reaction proposal as `rollback.yml` with the
  recorded release limited to its one server, and a restart one as `restart.yml` limited the
  same way; a `data-reset` proposal runs `reaction.yml` with the declared command; another
  server of the component is not touched
- S-031-9: A run after which the alert stops firing within `pauseSeconds` ends `verified`;
  one whose alert still fires after `pauseSeconds`, whose health gate fails, or whose
  command exits non-zero ends `failed`
- S-031-10: With a policy granting `rollback` and its verified history met, the autonomous
  pass runs a reaction proposal with `approval.mode: autonomous`; without the class granted
  it withholds it with the policy's reason and the proposal stays `proposed`
- S-031-11: With `attempts: 1`, a second reaction proposal of the same action and server
  within 24 hours of a verified autonomous run is withheld with the attempts reason and runs
  nothing; within `pauseSeconds` of a run with `attempts: 2`, it is withheld with the pause
  reason; `cloudfall operator approve` still runs it at a person's word
- S-031-12: After a `failed` reaction run of class `rollback` in an environment, the next
  reaction proposal of that class there is withheld as suspended until a person-approved run
  verifies

Reading a proposal, compatibility and the proving run:

- S-031-13: A project with no `reactions` gives the same proposals and the same
  `operator run` output for the same alerts as the default branch before this spec
- S-031-14: A proving-run record under `docs/proving-runs/` shows, from a disposable Debian
  host with a deployed stack and an application declaring a check and a rollback action:
  after a release that fails its symptom rule, the operator's proposal whose
  `diagnosis.checks` names the check's output file with its sha256 and size, that file's
  sha256 computed again and equal, and the check's output as `operator show` prints it from
  that file; the application rolled back to the previous release by that action with
  `approval.mode: autonomous` under a policy granting `rollback`, and the proposal
  `verified`; and after a second failing release, the next proposal withheld with the
  attempts reason and the bad release still serving
- S-031-15: `operator show <id>` on a reaction proposal prints each check's output when its
  `outputFile` is there with the recorded sha256; with the file removed, or changed, it
  exits 0 and says that check's output is missing, naming the file and whether it is
  absent or its sha256 differs
- S-031-16: The `systemd-run` command
  `engine/ansible/roles/cloudfall_deploy/tasks/reaction_command.yml` renders for a check and for an
  action sets the application's `linuxUser`, `NoNewPrivileges=true`, `PrivateTmp=true`,
  `ProtectSystem=strict`, `ProtectHome=read-only`, `ProtectProc=invisible` and an empty
  `CapabilityBoundingSet=`; the action's adds `ReadWritePaths=` naming the component's
  `<installRoot>/shared` and no other path, the check's has no `ReadWritePaths=`, and only
  the check's has `--pipe`
- S-031-17: A reaction run waits the action's `pauseSeconds` for the alert to clear, in the
  autonomous pass and under `operator approve --verify-timeout 30` alike, while an alert or
  drift proposal without a reaction still waits 180 seconds, or the flag's value

## Out of scope

- Running checks on an alert that no action takes, a `kind: cause` alert among them, as
  cloudfall-dev/cloudfall#639 proposes: a record of a diagnosis with no operation is a new
  record shape. A later spec once a product asks to see it
- Marking an alert as not remediated for its receivers after the last failed attempt: S-030's
  receivers already get every alert when it fires, and the operator writes nothing back to
  them
- A `match` on an `irreversible` label, which S-030 left to this work: S-029's label set
  stays closed, and the class an `OperatorPolicy` does not grant is the bound that keeps an
  action from running without a person
- The operator seeing a log rule's alert: its round still reads Prometheus' alerts, which
  list none. A later spec, with the gateway reading Loki's ruler beside Prometheus
- Choosing among actions by a check's output, an alert's text, or a model: N-5
- An action over more than one server, a rollback further back than one release, and
  keeping an action command's output in the record
- Heartbeats and an alert when the alerting path itself is down: cloudfall-dev/cloudfall#651.
  A failure drill: cloudfall-dev/cloudfall#652. Probes and service levels:
  cloudfall-dev/cloudfall#647 and cloudfall-dev/cloudfall#648
- Declaring reactions in a team's own Ansible inventory (G-4)

## Decisions relied on

- D-6: a check's output keeps its start and marks the cut
- D-10: a check and an action run in a sandboxed transient systemd unit, with no container
- D-13: the rollback target is read from the component's one release receipt
- D-14: every new field is optional, so no validating config stops validating
- D-16: proposals live in the committed `record/`, and no record holds a secret value
- D-19: a reaction's class is earned, and suspended, per environment
- D-21: a check and an action read the environment file of the release `current` points to
- D-24: a check's raw output is kept under the ignored `tmp/`, and the committed proposal
  keeps only its file's sha256 and size

## Issues

## Verification
