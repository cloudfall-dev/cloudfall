# S-030: Alerts pushed to receivers the application declares

status: built
serves: G-1

## Problem

The reaction to an alert waits on polling. The operator reads the gateway's
`GET /api/v1/alerts` every `--interval` seconds (`watch` in `sdk/src/cloudfall/operator.py`),
and a product's agents would have to poll the same route on their own tick, which may be
minutes or not running at all. The receivers a `LoggingStack` has today are a webhook, an
email or an S-015 channel: whoever runs Cloudfall declares them, each gets every alert, and
none opens a tracked item for the product that owns the application
(cloudfall-dev/cloudfall#650, from the request cloudfall-dev/cloudfall#640). When a host
fails, a person gets one message per alert on it instead of one for the host.

S-029 gave every application alert one bounded label set (`application`, `measure`, `kind`,
`severity`). Nothing routes on it yet: Alertmanager has one route to one receiver.

The first user is waiting. A bot's download failures are JSON log lines that name an error
class, and its owner wants each new class to open one issue in the bot's repository with no
person and no polling loop in between (romamo/ydtb#19). Its repository is worked by agents
that read issues, so it asks four things of whatever writes them (romamo/ydtb#32): a token
that writes issues in the declared repository only, a limit per hour, one open issue per
key, and a test that no user-supplied or third-party text reaches an issue.

## Behaviour

Adds: `spec.alerting.receivers`, `githubIssue`, `tokenSecret`, `issuesPerHour`
Adds: `signingSecret`, `alerting.bridge`, `alerting.hostDown`, `afterSeconds`
Adds: `cloudfall-receivers.py`, `cloudfall-receivers.service`, `receivers.json`
Adds: `cloudfall alerts test-receiver`, `/api/v1/alerts/wait`, `cloudfall_host_down`
Adds: `application_receivers_without_bridge`, `application_receiver_duplicated`
Adds: `logging_bridge_port_taken`
Adds: `alert_rule_id_reserved`, `github_token_not_fine_grained`, `alerting.bridge` (audit)
Adds: `X-Cloudfall-Signature`, `application_receivers_undeclared`

### What an application declares

`Application.spec.alerting.receivers` (optional, in
`config/schemas/v1/application.schema.json`) lists where the application's alerts go:

```yaml
apiVersion: cloudfall/v1
kind: Application
metadata:
  id: crm
spec:
  linuxUser: crm
  approval: manual
  components: [crm-api, crm-worker]
  alerting:
    receivers:
      - id: incidents
        match:
          kind: [symptom, cause]
        githubIssue:
          repository: acme/crm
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

- `id` is a resource id, unique within the application
- `match` routes on three labels of S-029's set: `measure`, `kind` and `severity`. Each
  given field lists the values that match; every given field must match; an omitted field,
  or an omitted `match`, matches any value. `kind` and `severity` take S-029's values, and
  `measure` takes slugs
- A receiver has exactly one of `githubIssue` and `webhook`
- `githubIssue.repository` is `<owner>/<name>` on github.com. `githubIssue.label` is the
  label every issue gets and the one the receiver looks for (1 to 50 characters, no comma
  and no control characters)
- `githubIssue.key` (optional) lists labels that join the issue's key after `environment`,
  `application` and `measure`: any of `error_class` and `component`. Without it, one
  measure of the application in one environment is one issue. With `error_class`, each
  error class of an S-029 log rule gets its own
- `githubIssue.issuesPerHour` (1 to 60, default 5) is the most issues the receiver opens in
  any 60 minutes
- `webhook.url` is `https` only, at most 500 characters
- `tokenSecret` and `signingSecret` name a secret and never hold one (Q-4). Each is an S-011
  secret requirement (`sdk/src/cloudfall/requirements.py`) of the logging backend server,
  source `input`, owned by the application, kept in
  `secrets/<environment>/application-receivers/<application>.env` under the name upper-cased
  with `-` turned to `_` (`GITHUB_ISSUES_TOKEN`). A person sets it once with
  `cloudfall secrets input github-issues-token --owner crm`
- Cloudfall knows nothing of a product beyond this declaration

Receivers work through the project's `LoggingStack`, the one `logging deploy` deploys, once
it declares a bridge (below); its `environment` is the environment of every alert it sends
and of the secrets above.

### The token

A `tokenSecret` holds a GitHub fine-grained personal access token whose repository access
is that one repository and whose only repository permission is Issues, read and write.
Issues are then written as the account that owns the token.

GitHub gives no way to read a fine-grained token's permissions back, so Cloudfall does not
claim to have checked them (Q-1). It refuses what cannot be narrowed: `logging deploy`
(`sdk/src/cloudfall/logging_deploy.py`) stops before any change, with `PRECONDITION` and
`github_token_not_fine_grained`, when a stored token does not start with `github_pat_` (a
classic token reaches every repository its owner can). `docs/logging-service-guide.md` says
how to make the token and which two settings narrow it.

### The bridge

`LoggingStack.alerting` (`config/schemas/v1/logging-stack.schema.json`) gains an optional
`bridge` block, `{listenAddress: 127.0.0.1, port}`, in the shape of its `alertmanager`
block. With it, the `cloudfall_logging_backend` role
(`engine/ansible/roles/cloudfall_logging_backend`) installs
`/usr/local/lib/cloudfall/cloudfall-receivers.py`, one standard-library Python 3 program,
and runs it as `cloudfall-receivers.service` on the backend:

- sandboxed as D-10 asks: its own user, no write access outside its state directory
  `/var/lib/cloudfall-receivers`, address families limited to `AF_INET`, `AF_INET6` and
  `AF_UNIX`
- listening on the bridge's loopback port only
- configured by `/etc/cloudfall/receivers/receivers.json`, which holds each application's
  receivers and the id, `measure`, `kind`, `severity` and declared `summary` of each of its
  alert rules in this environment, and no secret value
- given each token and signing key through systemd `LoadCredential=` from
  `/etc/cloudfall/receivers/<application>/<secret>` (`0640`, `root` and the unit's group),
  staged by `logging deploy` from the store as S-015 stages a bot token. With one missing
  from the store, `logging deploy` stops with exit 4 and `INPUT_REQUIRED` before any change

The backend needs outbound HTTPS to `api.github.com` and to each declared webhook host.

### Routing and grouping

Alertmanager's configuration (`templates/alertmanager.yaml.j2`) keeps today's top route and
its `cloudfall` receiver. With a bridge it adds child routes, each with `continue: true`:

- first, a route with no matchers to `cloudfall`, so the stack's own receivers still get
  every alert Alertmanager notifies, grouped as today
- one route per application that declares receivers, matching
  `application="<id>"`, grouped by `environment`, `application`, `measure` and every label
  its receivers' `key` lists name, with `group_wait: 30s`, `group_interval: 5m` and
  `repeat_interval: 4h`, to `http://127.0.0.1:<port>/v1/notify/<application>` with
  `send_resolved: true`
- last, a route with no matchers, every alert its own group and `group_wait: 0s`, to
  `http://127.0.0.1:<port>/v1/notify/operator` with `send_resolved: true`: the operator's
  wake (below)

For each notification the bridge splits the alerts by each matching receiver's key, runs
the `githubIssue` receivers, then the `webhook` receivers, and answers Alertmanager `200`
once every `githubIssue` receiver succeeded or held back on its limit, and `503` otherwise,
so Alertmanager retries.

### What reaches an issue

An agent may read the issue and act on it, so nothing a user or a third party wrote may
reach one. From a notification the bridge reads only, per alert: its status, `startsAt`,
`endsAt`, and four labels, each checked before use:

| Read from the alert | Accepted when | Otherwise |
|---|---|---|
| `cloudfall_rule` | it is a rule `receivers.json` lists for this application | the alert is dropped and one journal line names the count |
| `server` | it is a collector server of the stack | left out |
| `component` | it is a component of the application | left out |
| `error_class` | it matches `^[A-Za-z0-9_.:-]{1,100}$` | replaced by `unreadable-` and the first 12 hex digits of its SHA-256 |

`environment`, `application`, `measure`, `kind`, `severity` and the summary come from
`receivers.json` by the rule's id, never from the alert. Times are parsed and written again
in UTC. No annotation, no other label, no log line and no URL from the notification is
written anywhere: not to an issue, a comment, a webhook body or the journal.

`error_class` is the one value that starts in the application's own output. Declaring
`errorClassField` (S-029) is the application's statement that the field holds a class and
not a message; the pattern bounds what a wrong statement can leak.

### The github-issue receiver

The key of an issue is `environment`, `application`, `measure` and the values of the `key`
labels. The issue carries it as a marker in its body:

```markdown
<!-- cloudfall:alert environment=production application=crm measure=error-class error_class=PaymentDeclined -->
```

The bridge finds the open issue of a key by listing the repository's open issues with the
declared label through the REST API and matching the marker. It does not use the search
API, whose index lags a firing seconds later. It handles one notification at a time per
repository and key, so two notifications never both open an issue.

- **Firing, no open issue**: opens one, titled `[<environment>] <application>: <measure>`
  with the `key` values after it, labelled with the declared label. Its body holds the
  marker, the rule's id and declared summary, `kind` and `severity`, and one line per
  firing alert with its start time, `server`, `component` and `error_class`
- **Firing, an open issue**: comments with the alerts that are new since the bridge last
  wrote about that key. A repeat with the same alerts writes nothing and makes no request
- **Resolved**: comments on the open issue that the alerts resolved, with their end times,
  and leaves it open. With no open issue it writes nothing
- **A closed issue** is not looked for: a key whose issue was closed gets a new issue on
  its next new firing, and none while the same alerts keep firing
- **The limit**: when opening an issue would be the receiver's `issuesPerHour` plus one
  within 60 minutes, the bridge opens none, writes one journal line naming the receiver and
  the key, and tries again on the key's next notification. Comments are not limited by it;
  Alertmanager's `group_interval` bounds them to one per key in five minutes. The count
  survives a restart of the unit
- The token goes in the `Authorization` header only: never in `argv`, a journal line,
  `receivers.json` or a command answer. A GitHub error is logged with its status and the
  repository and answered `503`. A `401` or `403` marks the receiver not ready until the
  unit restarts with a token GitHub accepts

### The wake receiver

After the `githubIssue` receivers ran, each matching `webhook` receiver gets one `POST`, a
JSON body with `environment`, `application`, `measure`, `kind`, `severity`, `status`
(`firing` or `resolved`), `issues` (the number and URL of each issue the notification
opened or commented on), `alerts` (each with the rule's id, start and end time, `server`,
`component` and `error_class`, all as checked above) and `sentAt`. The header
`X-Cloudfall-Signature: sha256=<hex HMAC-SHA256 of the body>` is keyed by `signingSecret`.
The bridge follows no redirect. A call that does not answer `2xx` within 10 seconds is
retried three times, then logged; it never makes the bridge answer `503`, so a slow
automation cannot cause a second issue.

### One alert for a failed host

`LoggingStack.alerting` gains an optional `hostDown` block, `{afterSeconds}` (60 to 3600,
default 120). With it:

- the rule file (`templates/prometheus-rules.yaml.j2`) gains one built-in rule,
  `cloudfall_host_down`, firing for each of the stack's collector servers whose host
  metrics reached Prometheus in the last 24 hours and not in the last `afterSeconds`. Its
  labels are `server`, `environment`, `severity: critical`, `kind: cause`,
  `measure: host-down` and `cloudfall_rule: host-down`, and no `application`. A server taken
  out of `collectors.servers` stops being watched
- Alertmanager gets `inhibit_rules`: while `cloudfall_host_down` fires for a server, every
  other alert with that `server` label is silenced, and so is every alert of an application
  whose components all run on that server only, whatever labels it carries. An alert of an
  application that also runs elsewhere, and names no server, still notifies
- an `AlertRule` with the id `host-down` in that environment fails validation with
  `alert_rule_id_reserved`

The host alert reaches the stack's own receivers and the operator's wake. It has no
`application`, so no issue opens for it. The inhibition holds for every receiver, the
stack's own included: that is the one change `hostDown` makes to what they get. Alertmanager silences an alert only while the host
alert already fires, so a rule over missing data should wait longer than `afterSeconds`;
the guide says so.

### The operator is woken

The bridge counts the notifications it gets on `/v1/notify/operator` and serves
`GET /v1/wait?after=<n>`, which answers `{"sequence": <m>}` as soon as `m > n`, or after 55
seconds. The gateway (`templates/nginx-loki-gateway.conf.j2`) adds
`location = /api/v1/alerts/wait`, `GET` only, behind the same mTLS as `/api/v1/alerts`,
proxied to it. The answer carries no alert.

`cloudfall operator run --interval <seconds>` (`sdk/src/cloudfall/app.py`, `watch` in
`sdk/src/cloudfall/operator.py`) waits on that route between rounds instead of sleeping,
for at most `--interval`, and starts the next round as soon as the sequence moves. The
round is today's: it reads `GET /api/v1/alerts` itself, so the wake grants nothing and
carries nothing, and a round every `--interval` stays as the reconcile. Rounds never
overlap: a wake during a round starts the next one right after it. When the route answers
`404` (a stack without a bridge) or cannot be reached, the operator writes one warning line
and sleeps as today. Without `--interval` it never calls the route.

### Verify and audit

- `cloudfall alerts test-receiver <application> [--receiver <id>]` is the verify step of a
  receiver. Without `--yes` it shows the plan: each receiver, its repository or its URL's
  host. With it, each `githubIssue` receiver opens one issue titled
  `Cloudfall receiver test: <application>/<receiver>`, labelled with the declared label,
  and closes it at once, and each `webhook` receiver gets one signed `POST` with
  `status: test`. The answer names each issue's URL and each webhook's status. A test issue
  does not count toward `issuesPerHour`. An application without receivers is refused with
  `application_receivers_undeclared`. `cloudfall alerts test <server>` stays as it is
- `inspect` (`engine/ansible/roles/cloudfall_inspect`) records whether
  `cloudfall-receivers.service` is active and what its loopback `GET /v1/status` reports:
  the SHA-256 of its loaded configuration and, per receiver, whether it is ready. `audit`
  (`sdk/src/cloudfall/audit.py`) adds `alerting.bridge`: compliant when the unit is active,
  the digest equals the one the declaration gives, and every receiver is ready; drift
  otherwise; unknown when it was not read

### Validation

`config validate` (the two schemas above and `sdk/src/cloudfall/validation.py`) refuses
with `CONFIG_INVALID` and these `error.context.code` values:

- `application_receivers_without_bridge`: an application declares receivers and the
  project has no `LoggingStack` that declares `alerting.bridge`
- `application_receiver_duplicated`: two receivers of one application with the same id
- `logging_bridge_port_taken`: `bridge.port` equals another port the stack declares
- `alert_rule_id_reserved`: as above
- schema errors for the rest: a receiver with both or neither of `githubIssue` and
  `webhook`, a repository that is not `<owner>/<name>`, an `http` webhook URL, a `match`
  value outside its enum, a `key` label outside `error_class` and `component`,
  `issuesPerHour` outside 1 to 60, `afterSeconds` outside 60 to 3600, and a `bridge` or
  `hostDown` block in a stack without `alerting.alertmanager`

The typed inventory (`sdk/src/cloudfall/inventory.py`) carries the receivers, the bridge
and `hostDown` as value objects, and `as_dict()` emits a key only when it is set.

### Compatibility

Every new field is optional (Q-3, D-14). A project with no `alerting.receivers`, no
`bridge` and no `hostDown` validates and renders the Alertmanager configuration, the rule
file and the gateway configuration byte for byte as today and installs no bridge, and its
operator sleeps between rounds as today. A `bridge` without `hostDown` renders the rule
file as today, and `hostDown` without a `bridge` adds the rule and the inhibition only.

`docs/logging-service-guide.md` gains a section on application receivers, the token, the
bridge and the host alert, and `docs/operator-guide.md` says how the operator is woken.

## Acceptance criteria

Declaration and secrets:

- S-030-1: An `Application` with the two receivers of the example above, in a project whose
  `LoggingStack` declares `alerting.bridge`, passes `config validate` with exit 0, and the
  validated config carries the receivers, the bridge and a declared `hostDown`; an
  application and a stack without the new fields serialize exactly as before
- S-030-2: `config validate` exits `CONFIG_INVALID` with `error.context.code`
  `application_receivers_without_bridge`, `application_receiver_duplicated`,
  `logging_bridge_port_taken` and `alert_rule_id_reserved`, each for the case named in
  Validation, and with a schema error for a receiver with both `githubIssue` and `webhook`,
  a repository `acme`, an `http` webhook URL, `kind: other` in `match`, `key: [server]` and
  `issuesPerHour: 0`
- S-030-3: `requirements show` lists each `tokenSecret` and `signingSecret` as `needs-input`
  on the logging backend, owned by the application, and `met` after `secrets input`;
  `logging deploy` with one missing exits 4 with `INPUT_REQUIRED`, and with a stored token
  that does not start with `github_pat_` it exits `PRECONDITION` with
  `github_token_not_fine_grained`; both change nothing
- S-030-4: A project with none of the new fields renders the Alertmanager configuration,
  the rule file and the gateway configuration byte-identical to the default branch before
  this spec, and the role installs no bridge

What `logging deploy` puts on the backend:

- S-030-5: With a bridge and the example application, the rendered Alertmanager
  configuration keeps a route to the `cloudfall` receiver for every alert, has one route
  for `application="crm"` grouped by `environment`, `application`, `measure` and
  `error_class` to `/v1/notify/crm`, and a last route to `/v1/notify/operator`; the role
  installs `cloudfall-receivers.service` with the sandbox settings named above and each
  secret as a `LoadCredential=`; `receivers.json` holds the application's receivers and
  rules; and the rendered gateway configuration serves `/api/v1/alerts/wait` for `GET`
  only, behind client-certificate verification, and only when a bridge is declared
- S-030-6: With sentinel values stored as the token and the signing key, neither appears
  in any `ansible-playbook` argv, rendered inventory, `receivers.json`, command answer,
  receipt or observation of `requirements show`, `logging deploy` and
  `alerts test-receiver`, each as a plan and with `--yes` (a sentinel test as S-015-6)

The bridge:

- S-030-7: A firing notification for a key with no open issue opens exactly one issue in
  the declared repository, with the declared label, the marker and the title above; two
  notifications for the same key handled at the same moment still open one
- S-030-8: A second firing of the same key comments on the open issue and opens none; a
  repeat with the same alerts makes no request to GitHub; a resolved notification comments
  on the open issue and leaves it open, and writes nothing when no issue is open; a key
  whose issue was closed gets a new issue on a new firing
- S-030-9: With `key: [error_class]`, alerts of one rule with two error classes open two
  issues, one per class; without `key` they open one
- S-030-10: With `issuesPerHour: 2`, a third new key within 60 minutes opens no issue, the
  bridge answers `200` and writes one journal line, a comment on an already open issue
  still goes out, the third key's issue opens on its next notification after the window,
  and the count is the same after a restart of the bridge
- S-030-11: A notification that carries a sentinel string in an annotation, in a label
  outside the four read, in `generatorURL`, in an `error_class` that fails the pattern and
  in a `server` and a `component` that are not declared produces requests to GitHub and to
  a webhook whose titles, bodies and comments contain no sentinel, and no journal line
  contains it; an alert whose `cloudfall_rule` is not one of the application's rules
  produces no request
- S-030-12: A receiver whose `match` does not accept a group's `measure`, `kind` or
  `severity` gets no request for it, while another receiver of the same application whose
  `match` accepts it does
- S-030-13: A GitHub answer of `500` makes the bridge answer `503` and log the status and
  the repository; a `401` makes it report that receiver not ready on `GET /v1/status`; a
  sentinel token appears in the `Authorization` header and in no journal line and no
  answer of the bridge
- S-030-14: A matching `webhook` receiver gets one `POST` per notification that carries the
  issue's URL and an `X-Cloudfall-Signature` that verifies against `signingSecret`; a
  redirect is not followed; a webhook that fails is tried four times in all, and the
  notification is still answered `200` and opens no second issue
- S-030-15: The bridge's `GET /v1/wait?after=<n>` answers at once when a notification
  arrived on `/v1/notify/operator` since `n`, and otherwise when one arrives or after 55
  seconds, and its answer holds the sequence alone

One alert for a failed host:

- S-030-16: With `hostDown`, the rendered rule file has `cloudfall_host_down` with the
  labels named above over the stack's collector servers only, and the rendered
  Alertmanager configuration has an inhibit rule on equal `server` and, for a server that
  is the only one of two applications, an inhibit rule naming both applications; an
  application that also runs on a second server is in neither; without `hostDown` neither
  file has them
- S-030-17: On a disposable Debian host with a deployed stack, while `cloudfall_host_down`
  fires for a server, an alert of an application placed only on that server and an alert
  carrying that `server` label reach neither the bridge's application route nor the stack's
  own receivers, and the host alert reaches the stack's own receivers once

The operator:

- S-030-18: With a wait route, `cloudfall operator run --interval 300` starts a round
  within 10 seconds of the route's sequence moving; with no movement it runs a round every
  `--interval`; a movement during a round starts exactly one more round after it
- S-030-19: Against a gateway whose wait route answers `404`, or that cannot be reached,
  the operator writes one warning line and runs rounds every `--interval` as today; without
  `--interval` it makes no request to the route

Verify, audit and the proving run:

- S-030-20: `cloudfall alerts test-receiver crm` shows the plan without `--yes`; with it,
  the answer names the URL of one closed test issue per `githubIssue` receiver and the
  status of each webhook, and the test issue does not count toward `issuesPerHour`; an
  application without receivers exits `PRECONDITION` with
  `application_receivers_undeclared`
- S-030-21: `audit` reports `alerting.bridge` compliant after `logging deploy`, drift when
  the unit is stopped, the loaded configuration's digest differs from the declaration's or
  a receiver is not ready, and unknown when it was not read; a stack without a bridge has
  no such check
- S-030-22: A proving-run record under `docs/proving-runs/` shows, from a deployed stack
  and a real repository, and links the issue: a symptom alert of an application opened
  exactly one issue in the repository the application declares, with the alert's `startsAt`
  and the issue's creation time less than a minute apart; a second firing of that alert
  commented on the same issue and opened no second one; stopping a host that runs two
  applications gave one `cloudfall_host_down` alert to the stack's own receivers and no
  alert per application; and `operator run --interval 300` wrote its proposal for a pushed
  alert before 300 seconds had passed, with the alert's and the proposal's times

## Out of scope

- A `match` on an `irreversible` label, as cloudfall-dev/cloudfall#640 proposes: no rule
  carries that label, and S-029 keeps the label set closed. It comes with the operator's
  reactions, cloudfall-dev/cloudfall#649
- The operator acting on an application's alert, a log rule's included:
  cloudfall-dev/cloudfall#649. S-029's Out of scope left the operator seeing a log rule's
  alert to this work; it moves on to that one, since the operator acts only on a declared
  service's alert today. Its round still reads Prometheus' alerts, which list no log
  rule's alert, and the wake comes for every alert
- A GitHub App in place of a personal access token: issues written as a bot, at the cost of
  a private key on the backend and a signing dependency. A later spec, once a product needs
  issues that are not written as a person
- Closing an alert's issue, assigning it, or any write to a product beyond an issue, a
  comment and a wake call; the verify step's own test issue is the one issue Cloudfall
  closes
- Receivers other than a GitHub issue and a webhook (GitLab, Linear, a pager), GitHub
  Enterprise Server, and S-015 channels as application receivers: later specs
- An alert when the bridge, Alertmanager or the backend itself is down:
  cloudfall-dev/cloudfall#651
- Probes, service levels and drills: the other requests of the same ring,
  cloudfall-dev/cloudfall#647, cloudfall-dev/cloudfall#648 and cloudfall-dev/cloudfall#652
- Changing S-015's channels, which receivers a stack has, or S-029's label set
- More than one `LoggingStack` in a project, and with it a receiver per environment:
  `logging deploy` deploys one stack today
- Declaring receivers in a team's own Ansible inventory (G-4): a later spec once the
  project form has been used

## Decisions relied on

- D-10: the bridge is a sandboxed systemd unit on the backend, with no container
- D-14: every new field is optional, so no validating config stops validating or renders
  differently
- D-16: no record holds a secret value; the bridge's configuration and every answer name
  secrets only

## Issues

- cloudfall-dev/cloudfall#680: S-030-1, S-030-2
- cloudfall-dev/cloudfall#681: S-030-7, S-030-8, S-030-9, S-030-10, S-030-11, S-030-12, S-030-13, S-030-14, S-030-15
- cloudfall-dev/cloudfall#682: S-030-3, S-030-4, S-030-5, S-030-6
- cloudfall-dev/cloudfall#683: S-030-16
- cloudfall-dev/cloudfall#684: S-030-18, S-030-19
- cloudfall-dev/cloudfall#685: S-030-20, S-030-21
- cloudfall-dev/cloudfall#686: S-030-17, S-030-22

## Verification

Checked on the default branch with the build parts merged (#680 in #687 and #688, #681 in
#690, #682 in #691, #683 in #692, #684 in #689 and #685 in #693; this pull request, for
#686, adds the guides, an example project, the proving-run record and their tests) and on
two disposable Debian 13 hosts, privileged systemd containers on `aarch64`
([proving run](../proving-runs/2026-12-05-debian-containers-s030.md)). The bridge's tests
run `cloudfall-receivers.py` itself, as its own process, against stand-ins for GitHub and
for a webhook; the render tests use the example project, whose application is `crm`. Per
criterion:

- S-030-1: `test_s030_1_*` in `sdk/tests/test_s030_application_receivers.py` run
  `cloudfall config validate` on the example's two receivers in a project whose stack
  declares a bridge and a `hostDown` (exit 0), read all three back from the validated
  config and the typed inventory, check the defaults (`issuesPerHour` 5, `afterSeconds`
  120), and check that the examples without the new fields serialize as before.
  `engine/tests/test_s030_receivers_example.py` holds
  `config/examples/application-receivers`, a project with both receivers, a bridge and a
  host alert, to `config validate`, and the proving run's project validated. Holds
- S-030-2: `test_s030_2_*` in the same file check each code through `config validate`'s
  `CONFIG_INVALID`: `application_receivers_without_bridge` (with a stack that has no
  bridge and with no stack), `application_receiver_duplicated`,
  `logging_bridge_port_taken` and `alert_rule_id_reserved`, and the schema errors for a
  receiver with both kinds, the repository `acme`, an `http` URL, `kind: other`,
  `key: [server]`, `issuesPerHour: 0` and a `bridge` or `hostDown` without
  `alerting.alertmanager`. Holds
- S-030-3: `test_s030_3_*` in `sdk/tests/test_s030_receivers_deploy.py` read each secret
  from `requirements show` as `needs-input` on the backend, owned by the application, and
  `met` once `secrets input` stored it.
  `test_s030_3_a_missing_secret_stops_the_deploy_before_anything_changes` runs
  `logging deploy --yes` with one missing: exit 4, `PRECONDITION`, `error.context.code`
  `INPUT_REQUIRED` and the names the plan gave in `data.missing`.
  `test_s030_3_a_token_that_is_not_fine_grained_stops_the_deploy` stores a token that
  does not start with `github_pat_`: the plan exits 0 with nothing missing, and `--yes`
  is refused with `PRECONDITION` and `github_token_not_fine_grained`. After both
  refusals the project's files are as before and no playbook ran. The second test does
  not assert the exit code: it is 4 in the code, where the command raises
  `Exit.PRECONDITION`. Both refusals belong to `--yes`: the plan, without it, exits 0
  and names a missing secret in `data.missing`. That the plan does not read the token
  is true in the code (`preview_logging_deploy` asks the store for key names only) and
  asserted by no test. Holds, for `logging deploy --yes`
- S-030-4: `test_s006_12_examples_render_byte_identical` in
  `engine/tests/test_examples_render_unchanged.py` compares the examples' Alertmanager
  configuration, rule file and gateway configuration with golden copies; those of the
  Alertmanager and gateway files were captured from the templates before this spec
  changed them (the first commit of #691). `test_s030_4_*` in
  `engine/tests/test_s030_receivers_role.py` check that a project without a bridge
  renders no receivers variable, no child route and no wait route, and that no task of
  the role that names the bridge runs. Holds
- S-030-5: `test_s030_5_*` in `engine/tests/test_s030_receivers_role.py` render the three
  kinds of child route in order (to `cloudfall`, `application="crm"` grouped by
  `environment`, `application`, `measure` and `error_class` to `/v1/notify/crm`, and the
  operator's last), the unit with its sandbox settings and one `LoadCredential=` per
  secret, `receivers.json` with the application's receivers and rules, which the program
  then loads, and the gateway's `location = /api/v1/alerts/wait` for `GET` behind the
  client-certificate check, absent without a bridge. They also check that the role
  restarts the unit on a change, writes a credential `0640` only where it is declared and
  removes one no receiver declares. On the proving-run hosts `logging deploy --yes`
  installed the bridge and `GET /v1/status` listed all three receivers ready. Holds
- S-030-6: `test_s030_6_the_token_and_the_key_reach_no_argv_inventory_answer_or_record`
  in `sdk/tests/test_s030_receivers_deploy.py` and
  `test_the_token_and_the_key_reach_no_argv_inventory_answer_or_file_of_a_test` in
  `engine/tests/test_s030_test_receiver.py` store sentinels as the token and the key and
  find neither in any `ansible-playbook` argv, rendered inventory, `receivers.json`,
  answer or file the project keeps outside its secrets, for `requirements show`,
  `logging deploy` and `alerts test-receiver`, each as a plan and with `--yes`. The
  proving run searched both hosts, the project and its evidence for the real token and
  both signing keys, before `alerts test-receiver --yes` and again after it, and found
  each in its credential file alone. Holds
- S-030-7: `test_s030_7_*` in `engine/tests/test_s030_receivers_bridge.py` open one issue
  with the declared label, the marker and the title for a first firing, and one for two
  notifications of the same key sent at the same moment. Holds
- S-030-8: `test_s030_8_*` comment on the open issue for a second firing and make no
  request for a repeat, comment for a resolved notification and leave the issue open,
  write nothing when none is open, and open a new issue for a new firing after the first
  was closed. On the proving-run hosts a second firing and both recoveries commented on
  the one issue. Holds
- S-030-9: `test_s030_9_*` open two issues for two error classes with `key: [error_class]`
  and one without a `key`. Holds
- S-030-10: `test_s030_10_limit_holds_a_third_key_back_until_the_window_passes` holds a
  third key back with `200` and one `issue-held-back` journal line, still comments on an
  open issue, keeps the count across a restart and opens the third key's issue on its
  next notification once 60 minutes have passed. Holds
- S-030-11: `test_s030_11_*` send the sentinel in an annotation, in labels outside the
  four read, in `generatorURL`, in an `error_class` that fails the pattern and in an
  undeclared `server` and `component`, and find it in no request to GitHub or the
  webhook and in no journal line; an alert of a rule the application does not declare
  makes no request. Holds
- S-030-12: `test_s030_12_receiver_whose_match_refuses_the_group_gets_no_request` sends
  a group one receiver's `match` refuses and another's accepts. Holds
- S-030-13: `test_s030_13_*` answer `503` to a GitHub `500` and log the status with the
  repository, report the receiver not ready on `GET /v1/status` after a `401`, and find a
  sentinel token in the `Authorization` header and in no journal line or answer. Holds
- S-030-14: `test_s030_14_*` send one signed `POST` that names the issue's URL and
  verifies against the signing key, follow no redirect, and try a failing webhook four
  times while the notification is answered `200` and no second issue opens. On the
  proving-run hosts each of the application's four notifications gave its webhook one
  signed call that named the issue. Holds
- S-030-15: `test_s030_15_*` answer at once when a notification arrived since `n`, when
  one arrives while the request is held, and after the hold (55 seconds unless the
  program is told otherwise), with the sequence alone. Holds
- S-030-16: `test_s030_16_*` in `engine/tests/test_s030_host_down_render.py` and
  `sdk/tests/test_s030_host_down.py` render `cloudfall_host_down` with its labels over
  the collector servers only, the inhibit rule on equal `server` and one naming both
  applications of a server that is their only one, neither for an application on a second
  server, and none of it without `hostDown`. The rule's cases are also written for
  `promtool`, which runs them where it is installed. Holds
- S-030-17: on the proving-run hosts, while `cloudfall_host_down` fired for `apphost`,
  the alerts of both applications placed only there and an alert carrying
  `server=apphost` stayed suppressed; the packet capture shows no request to
  `/v1/notify/shop` or `/v1/notify/blog` and none of them at the stack's webhook, which
  got the host alert once. The record quotes the capture's requests of that part and
  what the stack's webhook kept, and
  `test_s030_17_the_record_shows_a_failed_host_silencing_its_alerts` in
  `engine/tests/test_s030_proving_run.py` reads them: no request to an application's
  route, and one firing `cloudfall_host_down` at `/stack`. The test holds the record,
  and the record holds the hosts. Holds
- S-030-18: `test_s030_18_*` in `sdk/tests/test_s030_operator_wake.py` start the next
  round when the sequence moves, run one every `--interval` without a movement, and
  start exactly one more round for a movement during a round;
  `test_s030_18_operator_run_starts_a_round_within_ten_seconds_of_a_movement` runs
  `cloudfall operator run --interval 300` against a gateway stand-in. On the proving-run
  hosts the operator printed its round 14 milliseconds after Alertmanager's push. Holds
- S-030-19: `test_s030_19_*` run rounds every `--interval` with one warning for a route
  that answers `404` and for one that cannot be reached, and make no request to the
  route without `--interval`. Holds
- S-030-20: `test_s030_20_*` in `engine/tests/test_s030_test_receiver.py` run the command
  on the example project against the running bridge: the plan names each receiver and
  calls nothing, `--yes` names the URL of one closed test issue per `githubIssue`
  receiver and each webhook's status, and an application without receivers exits
  `PRECONDITION` with `application_receivers_undeclared`. `test_s030_20_*` in
  `engine/tests/test_s030_receivers_bridge.py` check the bridge's test route, and that a
  test issue is not counted; those in `sdk/tests/test_s030_test_receiver_answer.py`
  check how the command reads the bridge's answer. On the proving-run hosts
  `cloudfall alerts test-receiver shop --yes` exited 0 with a labelled test issue opened
  and closed a second later and the webhook answering `200`. Holds
- S-030-21: `test_s030_21_*` in `engine/tests/test_s030_bridge_inspect.py` record what
  the running bridge reports and a unit that does not run, and those in
  `sdk/tests/test_s030_bridge_audit.py` audit `alerting.bridge` compliant, drift for a
  stopped unit, another digest or a receiver that is not ready, unknown when the bridge
  was not read, and no check without a bridge. On the proving-run hosts
  `cloudfall audit` reported `alerting.bridge` compliant after the deploy and again after
  the timed parts. Holds
- S-030-22: the record links the issue and shows a symptom alert of `shop` opening it 40
  seconds after the alert's `startsAt`, as the only open issue with the label; a second
  firing commenting on it with no second issue; `docker kill` of the host of both
  applications giving one `cloudfall_host_down` alert to the stack's webhook and none per
  application; and `operator run --interval 300` writing its proposal 61 seconds after
  its first round, with the alert's `startsAt` and the proposal's `createdAt`.
  `test_s030_22_the_record_shows_the_four_parts_with_their_times` in
  `engine/tests/test_s030_proving_run.py` holds the record to that. Holds

Where the build departs from the Behaviour's words, or adds to them:

- **The token check** runs in `logging deploy --yes` only; the plan reads key names and
  not the token (`require_fine_grained_tokens` in `sdk/src/cloudfall/logging_deploy.py`)
- **`receivers.json`** also holds the stack's `environment`, its collector `servers`,
  each application's `components` and the name of each credential. GitHub's API address
  is not in it: it is the program's option `--github-api`, `https://api.github.com`
  unless given, which the unit does not pass
- **A label GitHub drops**: when GitHub answers an opened issue without the declared
  label (the token's account lacks triage or push access), the bridge stops that
  receiver with the reason `label-not-applied` and keeps the stop in its state across
  restarts, until a test issue carries the label
- **A refused token**: a `401` or `403` stops the receiver until the unit restarts,
  whatever token it then holds; the Behaviour says "with a token GitHub accepts".
  `logging deploy` waits for the bridge to report every receiver ready, restarts a
  bridge that is not ready once, and fails naming the receivers that still are not
- **`GET /v1/status`** gives a `reason` beside a receiver that is not ready, and a
  credential that is missing, unreadable, empty or unusable also makes one not ready
- **The webhook** is called only for a notification the bridge answers `200`, once per
  `measure`, `kind` and `severity` in it, and its `issues` also name the issue an earlier
  delivery wrote for alerts that still fire
- **What the bridge reads**: beside an alert's status, its times and the four labels,
  it reads the alert's `fingerprint`, as the alert's identity when it is hex
  (`_identity` in `cloudfall-receivers.py`), where the Behaviour says it reads "only"
  those. The identity is kept in the bridge's state and written to no issue, comment
  or webhook body
- **Answers to a notification**: beside `200` and `503`, the bridge answers `400` when
  an alert in the notification cannot be read (`notify-rejected` in the journal) and
  `404` for an application its configuration does not hold. Alertmanager does not
  retry a `400`, so such a notification is lost whole
- **Resolved**: the comment names only the alerts the bridge wrote about, and 50 full
  pages of open issues with the label are treated as a GitHub error
- **Alertmanager**: an application's webhook sends at most 50 alerts a notification
  (`max_alerts`), and the operator's route has `group_interval: 5s`, where the Behaviour
  gives it no interval of its own
- **The host alert** reads one host metric, `node_uname_info`, and has a `for:` of one
  collection interval, so it fires `afterSeconds` plus one to two intervals after the
  last report. An application is silenced as a whole only for a collector server
- **The wait route** answers when the sequence differs from `after` in either direction
  (a restarted bridge counts from zero), where the Behaviour says `m > n`, and
  `after=-1` reads the sequence at once
- **The operator** asks once for the sequence before its first round, starts a woken
  round no sooner than one second after the wait began, never asks a route that
  answered `404` again in that run, warns once per outage of a route that cannot be
  reached and asks it again, and with an `--interval` of one second or less never asks.
  The warning is `OPERATOR_WAKE_UNAVAILABLE` on stderr
- **`alerts test-receiver`** tests only the configuration it was planned from: the
  bridge's test route takes `{"configSha256": ...}`, answers `400` without it and `409`
  with its own digest when the two differ, and the command then exits `PRECONDITION`
  with `receivers_bridge_not_deployed`. A receiver that fails its test exits
  `NOT_VERIFIED` (90) with `receiver_test_failed`; an entry whose call GitHub refused
  carries `stopped: github-refused`; an unknown application or receiver exits
  `NOT_FOUND`, and a project without a bridge `PRECONDITION` with
  `receivers_bridge_undeclared`. The test's webhook call is tried once
- **Refusals outside the Validation list**: `application_receivers_id_reserved` (an
  application called `operator` that declares receivers),
  `application_receiver_url_invalid` (a webhook URL the bridge would refuse, such as one
  with a user, a query or a fragment) and `logging_host_down_after_too_short`
  (`afterSeconds` under twice `metrics.collection.intervalSeconds`)
