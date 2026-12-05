# S-029: Application telemetry, log rules and one label set on every rule

status: built
serves: G-1

## Problem

A `LoggingStack` collects every server's journal and host metrics, the metrics of declared
PostgreSQL, Redis, Elasticsearch and MariaDB services, and the files listed in
`collectors.files`. An `Application` cannot say what it gives out itself
(cloudfall-dev/cloudfall#646, from the request cloudfall-dev/cloudfall#636):

- **Metrics.** Alloy scrapes the host and the service exporters only. An application that
  serves `/metrics` is never scraped, so a rule over its request errors has no data to read
- **Logs.** A component's journal lines carry `unit`, `server` and `environment`, never
  `application` or `component`, and nothing reads the field of a JSON log line that names an
  error class. A rule cannot count "this error class appeared in the last five minutes"
- **Log rules.** `AlertRule` is PromQL evaluated by Prometheus. Loki evaluates no rules, so
  no rule can be written over logs at all
- **Labels.** A rule renders with `severity`, `environment` and `cloudfall_rule` only. Nothing
  says which application a firing alert belongs to, what it measures, or whether it is a
  symptom users feel or a cause behind one. The operator and any router would have to read
  the alert's summary text to decide what to do

An agent that operates many applications on one fleet (G-1) has to tell from labels alone
which application an alert is about. The first user is waiting: a bot whose download
failures are JSON lines in its journal, each naming its error class in one field, and whose
owner wants a rule keyed by that class (romamo/ydtb#19).

## Behaviour

Adds: `spec.telemetry`, `telemetry.metrics.prometheus`, `telemetry.logs`, `errorClassField`
Adds: `spec.source`, `spec.application`, `spec.measure`, `spec.kind`, `loki-rules.yaml.j2`
Adds: `ALERT_RULE_UNLABELLED`, `telemetry_component_not_in_application`
Adds: `telemetry_component_duplicated`, `telemetry_log_file_missing`
Adds: `telemetry_server_not_collected`, `alert_rule_application_missing`
Adds: `alert_rule_logs_without_alerting`

### What an application declares

`Application.spec.telemetry` (optional, in `config/schemas/v1/application.schema.json`)
declares what the application gives out:

```yaml
apiVersion: cloudfall/v1
kind: Application
metadata:
  id: crm
spec:
  linuxUser: crm
  approval: manual
  components: [crm-api, crm-worker]
  telemetry:
    metrics:
      prometheus:
        - component: crm-api
          port: 9464
          path: /metrics
    logs:
      - component: crm-api
        format: json
        errorClassField: error.fingerprint
      - file: crm-worker-log
        format: text
```

- `metrics.prometheus`: a list, one entry per component, each with `component` (a component
  in `spec.components`), `port` (1 to 65535) and `path` (starts with `/`, no control
  characters, at most 200 characters, default `/metrics`). Alloy on every server in that
  component's `deployment.servers` scrapes `http://127.0.0.1:<port><path>` at the stack's
  `metrics.collection.intervalSeconds`. A component appears at most once
- `logs`: a list of log sources, each naming exactly one of `component` (that component's
  journal, unit `<service.name>.service`) or `file` (the id of a `LoggingStack`
  `collectors.files` entry whose `application` is this application). `format` is `json` or
  `text`. `errorClassField` (only with `json`) is the dotted path of the field that carries
  the error class, such as `error.fingerprint` or a top-level `error`: one to eight
  segments of letters, digits and `_`, joined by `.`. A component or a file appears at most
  once
- `telemetry` needs at least one of `metrics` and `logs`. With no `telemetry`, nothing
  about the application is collected beyond today

### How it is collected

The collector role (`engine/ansible/roles/cloudfall_logging_collector`,
`templates/config.alloy.j2`, rendered on a host as `/etc/alloy/cloudfall.alloy`) renders,
per server, only what the applications with a component on that server declare. The
engine's inventory (`engine/src/cloudfall_engine/ansible_inventory.py`) hands the role that
server's telemetry entries beside the stack it already hands over:

- **Prometheus scrape.** One `prometheus.scrape` per declared component on the server,
  through a `prometheus.relabel` that sets `application` and `component`, into the existing
  `prometheus.remote_write.cloudfall`, which adds `environment` and `server`. A target that
  does not answer shows as `up{application, component} == 0`
- **Journal labels.** For each `logs` entry with `component`, the `loki.relabel "journal"`
  rules add `application` and `component` to lines whose `__journal__systemd_unit` is that
  component's unit. Lines of every other unit keep exactly the labels they have today
- **Error class.** For each `json` source with `errorClassField`, a `loki.process` stage
  parses the line as JSON and copies the field's value into Loki structured metadata named
  `error_class`, never into an indexed label, so a new error class creates no new stream. A
  line that is not JSON, or has no such field, passes unchanged with no `error_class`. This
  holds for a journal source and for a file source alike; a `collectors.files` entry already
  carries its `application` and `component` labels. Loki already allows structured metadata
  (`allow_structured_metadata: true` in `loki.yaml.j2`)

Every query over application telemetry then uses `application`, `component`, `environment`,
`server` and, for logs, `error_class`:

```logql
sum by (error_class) (count_over_time({application="crm"} | error_class != "" [5m]))
```

### Log rules

`AlertRule.spec` (`config/schemas/v1/alert-rule.schema.json`) gains an optional `source`:
`metrics` (the default, today's behaviour) or `logs`. With `logs`, `expr` is a LogQL metric
query and the rule is evaluated by Loki's ruler, not Prometheus:

```yaml
apiVersion: cloudfall/v1
kind: AlertRule
metadata:
  id: crm-payment-declined
spec:
  environment: production
  source: logs
  expr: 'sum by (error_class) (count_over_time({application="crm"} | error_class="PaymentDeclined" [5m])) > 0'
  for: 0m
  severity: warning
  summary: Payments are being declined
  application: crm
  measure: error-class
  kind: cause
```

The backend role (`engine/ansible/roles/cloudfall_logging_backend`) then:

- renders the environment's log rules into `<backend.storage.path>/rules/fake/cloudfall.yaml`
  (`fake` is Loki's tenant when `auth_enabled` is `false`) from a new `loki-rules.yaml.j2`,
  in the same shape as `prometheus-rules.yaml.j2`. Metric rules stay in
  `/etc/prometheus/cloudfall-rules.yaml`, and a log rule never appears there
- adds a `ruler` block to `loki.yaml.j2`: the rules read from the existing `rules`
  directory, evaluated every `metrics.collection.intervalSeconds`, and sent to the stack's
  Alertmanager at `alerting.alertmanager.listenAddress` and `port`. The block and the rules
  file are rendered only when the stack's environment has at least one log rule, so a stack
  without one renders its Loki configuration byte for byte as today, and removing the last
  log rule removes the rules file

A log rule's alert reaches the same Alertmanager, and so the same receivers (S-015), as a
metric rule's.

`inspect` (`engine/ansible/roles/cloudfall_inspect`) reads Loki's
`/prometheus/api/v1/rules` beside Prometheus' `/api/v1/rules`, and `audit`
(`sdk/src/cloudfall/audit.py`) checks each log rule under the same `alerting.rules[<id>]`
id as a metric rule: compliant when Loki has it loaded with health `ok`, and drift when it
is missing, unhealthy, or Loki's rules could not be read, as a metric rule reads today when
Prometheus does not answer.

### The label set

Every alert rule, metric or log, can carry one bounded label set, and every log rule must.
It is the contract a router, a receiver and the operator match on, so none of them reads an
alert's summary to decide anything:

| Label | Values | Declared as | Required |
|---|---|---|---|
| `application` | the id of a declared `Application` | `spec.application` | on a rule about an application; absent on a rule about a host or a service |
| `measure` | a slug naming what is measured, in the `resourceId` pattern of `common.schema.json` (lowercase letters, digits and single `-`, at most 63 characters): `request-errors`, `latency`, `error-class`, `saturation` | `spec.measure` | with `kind` |
| `kind` | `symptom` (users feel it now: errors, latency, unavailability) or `cause` (something that leads to a symptom: an error class, a full disk, a dependency that is down) | `spec.kind` | with `measure` |
| `severity` | `warning` or `critical`, unchanged | `spec.severity` | yes, as today |

- The field is the label: `spec.application`, `spec.measure` and `spec.kind` render as
  labels of the same names in `prometheus-rules.yaml.j2` and `loki-rules.yaml.j2`, beside
  the `severity`, `environment` and `cloudfall_rule` they render today. A rule renders no
  label for a field it leaves out
- A rule's labels replace labels of the same name on the series its expression returns
  (the rule semantics of Prometheus and of Loki's ruler), so an expression cannot change
  the set. Other series labels, such as `server` or `error_class`, pass through to the alert
- `AlertRule` has no free `labels` map, and this spec adds none: the set stays bounded
- `measure` and `kind` come together: one without the other fails validation, and
  `application` needs both
- A log rule needs `measure` and `kind`. It is a new kind of rule, so requiring them breaks
  no config that validates today
- A metric rule without `measure` and `kind` still validates and renders as today, with one
  `ALERT_RULE_UNLABELLED` warning from `config validate` naming the rule and the two fields

### Validation

`config validate` (the two schemas above and `sdk/src/cloudfall/validation.py`) refuses
with `CONFIG_INVALID` and these `error.context.code` values:

- `telemetry_component_not_in_application`: a `prometheus` or `logs` entry names a
  component that is not in the application's `spec.components`
- `telemetry_component_duplicated`: a component in two `prometheus` entries, or a component
  or a file in two `logs` entries
- `telemetry_log_file_missing`: a `logs` entry names a `collectors.files` id that does not
  exist, or whose `application` is another application or absent
- `telemetry_server_not_collected`: a server of a component named in `telemetry` is in no
  `LoggingStack`'s `collectors.servers`, so nothing would collect it
- `alert_rule_application_missing`: `spec.application` names no declared `Application`
- `alert_rule_logs_without_alerting`: a log rule in an environment whose `LoggingStack` has
  no `alerting`, since there is nowhere to send its alert
- schema errors for the rest: `errorClassField` with `format: text`, a `logs` entry with
  both or neither of `component` and `file`, an empty `telemetry`, a `source` outside
  `metrics` and `logs`, a `kind` outside `symptom` and `cause`, a `measure` that is not a
  slug, `measure` without `kind` or the reverse, `application` without `measure`, and a log
  rule without `measure` and `kind`

The typed inventory (`sdk/src/cloudfall/inventory.py`) carries the new fields as value
objects: the application's telemetry, and `source`, `application`, `measure` and `kind` on
`AlertRuleInventory`. `as_dict()` emits a key only when it is set, so an application and a
rule without them serialize as today.

### Compatibility

Every new field is optional (Q-3). A project with no `telemetry` and no new `AlertRule`
field validates as before and renders `/etc/alloy/cloudfall.alloy`, the Loki configuration
and `/etc/prometheus/cloudfall-rules.yaml` byte for byte as before. The only new output is the
`ALERT_RULE_UNLABELLED` warning, a new warning code, additive under S-017.

`docs/logging-service-guide.md` gains a section on application telemetry and log rules,
with the label set table, and `config/examples` gains an application with `telemetry`, a
labelled metric rule and a log rule.

## Acceptance criteria

- S-029-1: An `Application` with `telemetry.metrics.prometheus` and `telemetry.logs` as in
  the example above, whose components run on collector servers of a `LoggingStack`, passes
  `config validate` with exit 0, and the validated config's application carries the declared
  telemetry; an application without `telemetry` serializes exactly as before
- S-029-2: `config validate` exits `CONFIG_INVALID` with `error.context.code`
  `telemetry_component_not_in_application`, `telemetry_component_duplicated`,
  `telemetry_log_file_missing` and `telemetry_server_not_collected`, each for the case named
  in Validation, and with a schema error for `errorClassField` under `format: text`, a
  `logs` entry with both `component` and `file`, a `port` of 0 and an empty `telemetry`
- S-029-3: An `AlertRule` with `application`, `measure: request-errors` and
  `kind: symptom` validates, and so does a rule with `source: logs`, `measure` and `kind`;
  `kind: other`, `measure: Request_Errors`, `source: traces`, `measure` without `kind`,
  `kind` without `measure`, `application` without `measure`, and a log rule without
  `measure` and `kind` each fail with `CONFIG_INVALID`; an `application` that is not
  declared fails with `alert_rule_application_missing`, and a log rule in an environment
  whose stack has no `alerting` fails with `alert_rule_logs_without_alerting`
- S-029-4: A project with no new field renders `/etc/alloy/cloudfall.alloy`, the Loki
  configuration and `/etc/prometheus/cloudfall-rules.yaml` byte-identical to the default
  branch before this spec;
  `config validate` on it exits 0 with one `ALERT_RULE_UNLABELLED` warning per metric rule
  without `measure` and `kind`, naming the rule, and no warning for a rule that has both
- S-029-5: For the example application, the rendered `/etc/alloy/cloudfall.alloy` on a
  server of `crm-api` has a `prometheus.scrape` of `127.0.0.1:9464` with path `/metrics`
  whose series get `application="crm"` and `component="crm-api"` and go to
  `prometheus.remote_write.cloudfall`; a server with no component of the application
  renders as without `telemetry`
- S-029-6: On a server of `crm-api`, the rendered `/etc/alloy/cloudfall.alloy` adds
  `application="crm"` and `component="crm-api"` to journal lines of the component's unit
  only, and copies the JSON field `error.fingerprint` of those lines into structured
  metadata `error_class`, with no `error_class` among the stream labels; a `json` file
  source with `errorClassField` gets the same stage, and a `text` source gets none
- S-029-7: `/etc/prometheus/cloudfall-rules.yaml` renders `application`, `measure` and
  `kind` beside `severity`, `environment` and `cloudfall_rule` for a labelled metric rule,
  none of the three for an unlabelled one, and no log rule
- S-029-8: With a log rule declared, the rendered Loki configuration has a `ruler` block
  that reads the `rules` directory and names the stack's Alertmanager, and the rendered
  rules file for `<backend.storage.path>/rules/fake/cloudfall.yaml` holds the example log
  rule above with its `expr`, `for`, summary and its six labels (`application`, `measure`,
  `kind`, `severity`, `environment`, `cloudfall_rule`); with no log rule, the Loki configuration has
  no `ruler` block and the role leaves no rules file
- S-029-9: `audit` reports `alerting.rules[<id>]` compliant for a log rule that the
  observed Loki rules list with health `ok`, and drift when the rule is absent from them,
  unhealthy, or Loki's rules were not read; metric rules audit exactly as before
- S-029-10: On a disposable Debian host with a deployed stack and the declared application:
  a series scraped from its `/metrics` endpoint is queryable in Prometheus with
  `application`, `component`, `environment` and `server`; a JSON line carrying the declared
  error-class field, written by the component's unit, is returned by
  `{application="<id>", component="<id>"} | error_class="<class>"` in Loki, its stream has
  no `error_class` label, and a line of an undeclared unit carries no `application` label
- S-029-11: A proving-run record under `docs/proving-runs/` shows, from that host: the
  `Application` resource with its metrics and logs declared in `spec.telemetry`; a metric
  rule over its request errors (`measure: request-errors`, `kind: symptom`) and a log rule
  over one of its error classes (`measure: error-class`, `kind: cause`), each firing after
  the application was made to fail; and Alertmanager's `/api/v2/alerts` listing both, each
  with the time it fired (`startsAt`) and the labels `application`, `measure`, `kind` and
  `severity` with the declared values

## Out of scope

- An OTLP intake on the stack for applications instrumented with OpenTelemetry, the other
  way cloudfall-dev/cloudfall#636 proposes to declare metrics: a later spec.
  `telemetry.metrics` is an object with `prometheus` inside so that an `otlp` key can join it
  without a change to what this spec adds
- Receivers an application declares, routing by these labels, a `github-issue` receiver, and
  alerts pushed to the operator: cloudfall-dev/cloudfall#650. Alertmanager's route stays as
  today, and the operator, which reads Prometheus' alerts, does not see a log rule's alert
  until that work
- Probes run from another host, service levels and burn-rate alerts, reactions, heartbeats
  and drills: the other requests of the same ring, cloudfall-dev/cloudfall#635 to
  cloudfall-dev/cloudfall#642, each its own opportunity
- Making `measure` and `kind` required on existing metric rules: that stops configs that
  validate today (D-14) and is left to a later decision, after the warning has been out
- Scraping an address other than `127.0.0.1`, and scraping over TLS or with authentication
- Bundled application dashboards in Grafana (S-016 stays as it is)
- Declaring telemetry in a team's own Ansible inventory (G-4): a later spec once the project
  form has been used

## Decisions relied on

- D-10: the scrape adds no container, runtime or network boundary of its own: Alloy reads
  the endpoint on loopback, where other components of the same server can read it too, so
  a team that places different trust levels on one server accepts that with the placement,
  as D-10 says
- D-14: nothing here makes a validating config stop validating or render differently; a
  required label set on existing rules would be such a change and is left out

## Issues

- cloudfall-dev/cloudfall#664: S-029-1, S-029-2
- cloudfall-dev/cloudfall#665: S-029-3, S-029-4, S-029-7
- cloudfall-dev/cloudfall#666: S-029-5, S-029-6
- cloudfall-dev/cloudfall#667: S-029-8, S-029-9
- cloudfall-dev/cloudfall#668: S-029-10, S-029-11

## Verification

Checked on the default branch with the five build parts merged (#664 to #667 in #670,
#671, #677 and #678; #668 adds docs, examples and tests) and on a disposable Debian 13
host, the converge harness's privileged systemd container on `aarch64`
([proving run](../proving-runs/2026-12-05-debian-container-s029.md)). The render tests use
the example project, whose application is `crm` with the component `crm-backend`; the
Behaviour's example names it `crm-api`. Per criterion:

- S-029-1: `test_s029_1_*` in `sdk/tests/test_s029_application_telemetry.py` run
  `cloudfall config validate` on an application with metrics and logs declared (exit 0)
  and read the telemetry back from the validated config, the path defaulting to
  `/metrics`; an application without `telemetry` serializes as before.
  `cloudfall config validate --project config/examples` exits 0 with the example
  application's telemetry, and the proving run's `probe` application validated. Holds
- S-029-2: `test_s029_2_*` check each code, `telemetry_component_not_in_application`
  (for a component outside `spec.components` and for one whose `spec.application` is
  another application), `telemetry_component_duplicated`, `telemetry_log_file_missing` and
  `telemetry_server_not_collected`, through `config validate`'s `CONFIG_INVALID`, and the
  schema errors for `errorClassField` under `text`, `component` with `file`, `port: 0` and
  an empty `telemetry`. A stack naming a server that does not exist is reported as
  `resource_reference_missing` before any telemetry refusal. Holds
- S-029-3: `test_s029_3_*` in `sdk/tests/test_s029_alert_rule_labels.py` validate a
  labelled metric rule and a log rule, and refuse each listed shape with `CONFIG_INVALID`,
  an undeclared `application` with `alert_rule_application_missing` and a log rule where
  the stack has no `alerting` with `alert_rule_logs_without_alerting`. Holds
- S-029-4: `test_s029_4_examples_without_its_fields_render_as_before_it` renders the
  examples with every S-029 field taken out and compares the inventory, Loki's
  configuration, the Prometheus rules and both collectors' `cloudfall.alloy` with the
  renders of the default branch before this spec, byte for byte; `test_s029_4_*` check
  one `ALERT_RULE_UNLABELLED` per unlabelled metric rule, naming it, and none for a
  labelled one. Holds
- S-029-5: `test_s029_5_*` in `engine/tests/test_s029_collector_telemetry.py` render the
  scrape of `127.0.0.1:9464` at `/metrics` with `application` and `component` into
  `prometheus.remote_write.cloudfall`, and a server without the component renders as
  without telemetry. On the proving-run host the series arrived in Prometheus with
  `application`, `component`, `environment` and `server`. Holds
- S-029-6: `test_s029_6_*` render the two journal relabel rules for the component's
  unit only, the JSON stage copying `error.fingerprint` into structured metadata
  `error_class` and no stage writing labels, the same stage for a `json` file source and
  none for a `text` one, a `json` file source's process named `file__<id>` so that it
  never meets the journal's. On the host the component's journal lines and the lines of
  its `json` file source carried `application` and `component` and answered by
  `error_class`, an undeclared unit's did not, and `error_class` was not a stream label.
  Holds
- S-029-7: `test_s029_7_*` in `engine/tests/test_s029_rule_labels.py` render the three
  labels for a labelled metric rule, none for an unlabelled one, and no log rule. On the
  host Prometheus loaded the metric rule with all six labels and not the log rule. Holds
- S-029-8: `test_s029_8_*` in `engine/tests/test_s029_loki_ruler.py` render the `ruler`
  block with the stack's Alertmanager and the rules file with the log rule's six labels,
  and none of either without a log rule, the role's tasks removing the file. On the host
  Loki's ruler loaded the file and sent its alert to Alertmanager; with the log rule
  taken out, `logging deploy` removed the file and the `ruler` block. Holds
- S-029-9: `test_s029_9_*` in `sdk/tests/test_s029_log_rule_audit.py` audit a log rule
  compliant when Loki lists it healthy and drift when it is absent, unhealthy or Loki's
  rules were not read, and metric rules as before. On the host `cloudfall observe` and
  `cloudfall audit` exited 0 with both rules compliant, firing, and with the metric rule
  only once the log rule was taken out. An earlier run on the parts before they merged
  found the inspect role refusing the log rules it is handed (fixed in #678) and
  `cloudfall_inspect_rabbitmq_services` (fixed in #673); this run needed no workaround.
  Holds
- S-029-10: on the proving-run host, `http_requests_total` of the declared endpoint was in
  Prometheus with `application`, `component`, `environment` and `server`; the component's
  JSON line came back from
  `{application="probe", component="probe-web"} | error_class="PaymentDeclined"`, its
  stream without an `error_class` label; and an undeclared unit's line had no
  `application` label. The component's unit was installed by hand, as `cloudfall deploy`
  supports only `x86_64`. Holds
- S-029-11: the proving-run record shows the `Application` with `spec.telemetry`, the
  metric rule (`request-errors`, `symptom`) and the log rule (`error-class`, `cause`)
  firing after the application was made to fail, and Alertmanager's `/api/v2/alerts`
  listing both with `startsAt` and `application`, `measure`, `kind` and `severity` at
  the declared values. Holds
