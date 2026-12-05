# Proving run: S-029 application telemetry and log rules on a disposable Debian 13 host

| | |
| --- | --- |
| **Date** | 2026-12-05 |
| **Scope** | S-029-10 and S-029-11: an application's metrics and logs collected, a metric rule and a log rule firing with the label set |
| **Code** | `main` at 148f6b9 (#677), which holds every part of spec 029 that changes the product (#664 to #667), with #668's branch on top; that branch changes only docs, examples and tests |
| **Host** | Privileged Debian 13 (trixie) systemd container, `aarch64`, SSH on 2242, built from `engine/tests/converge/Dockerfile` |
| **Verdict** | Both criteria met. No workaround in the product's code; what was done by hand is in Caveats |

## Method

The host was the converge harness's image (`engine/tests/converge/Dockerfile`) with SSH
on 2242 and the packages the harness lacks for a logging stack (`chrony`, `lvm2`,
`e2fsprogs`, `curl`), started privileged with systemd as PID 1 on Docker Desktop on an
Apple silicon Mac, so `aarch64`. Its project, in the run's `tmp/` and not kept, declared
one server (`prove029`) with a baseline whose storage pool is the volume group
`vg_prove029`, one `LoggingStack` (`operations`) with that server as backend and only
collector, Alertmanager with one webhook receiver, a collection interval of 15 seconds,
a `collectors.files` entry `probe-audit` (`/var/log/probe/audit.log`, application
`probe`, component `probe-web`), and these resources of spec 029:

```yaml
apiVersion: cloudfall/v1
kind: Application
metadata:
  id: probe
spec:
  linuxUser: probe
  approval: automatic
  components:
    - probe-web
  telemetry:
    metrics:
      prometheus:
        - component: probe-web
          port: 9464
          path: /metrics
    logs:
      - component: probe-web
        format: json
        errorClassField: error.fingerprint
      - file: probe-audit
        format: json
        errorClassField: error.fingerprint
---
apiVersion: cloudfall/v1
kind: AlertRule
metadata:
  id: probe-request-errors
spec:
  environment: production
  expr: 'sum(rate(http_requests_total{application="probe", code=~"5.."}[1m])) > 0'
  for: 0m
  severity: critical
  summary: The probe application answers requests with server errors
  application: probe
  measure: request-errors
  kind: symptom
---
apiVersion: cloudfall/v1
kind: AlertRule
metadata:
  id: probe-payment-declined
spec:
  environment: production
  source: logs
  expr: >-
    sum by (error_class) (count_over_time({application="probe"}
    | error_class="PaymentDeclined" [5m])) > 0
  for: 0m
  severity: warning
  summary: The probe application logs declined payments
  application: probe
  measure: error-class
  kind: cause
```

`probe-web` was a standard-library HTTP server: `/health` answers 200; `/pay` answers
500 and writes one JSON line to stdout (the journal),
`{"level": "error", "msg": "payment declined", "error": {"fingerprint": "PaymentDeclined"}}`;
`/refund` answers 409 and appends the same shape with `RefundRefused` to
`/var/log/probe/audit.log`, the file source; and port 9464 serves `http_requests_total`
by status code.

The run used the public entry points: `cloudfall config validate`,
`cloudfall-engine inventory render`, `cloudfall-engine playbook run bootstrap`,
`cloudfall baseline converge --yes`, `cloudfall logging deploy --yes` (which made the
volumes, the project CA, the certificates and the Grafana password), then
`cloudfall observe` and `cloudfall audit`; every one exited 0. The application was made
to fail from 20:37:09Z: a loop requested `/pay` every 3 seconds, `/refund` was requested
three times, and a second unit, `other-writer.service`, declared nowhere, wrote the
`PaymentDeclined` line to its journal.

## Results

- **Deploy**: `logging deploy --yes` exited 0 in 3 minutes: Loki 3.7.2, Alloy 1.17.1-1,
  Grafana 13.1.0, Prometheus 2.53.3 and Alertmanager 0.28.1 active, `lv_loki` and
  `lv_prometheus` made in `vg_prove029` and mounted. The collector's `cloudfall.alloy`
  held the component's journal relabel rules and its `stage.json` process, the scrape
  `component__probe_web` of `127.0.0.1:9464`, and the file source `probe_audit`
  forwarding to `loki.process "file__probe_audit"` with the same `error_class` stage.
  Loki's configuration had the `ruler` block (local storage in
  `/var/lib/loki-cloudfall/rules`, `alertmanager_url: http://127.0.0.1:9093`,
  `enable_api: true`), `/var/lib/loki-cloudfall/rules/fake/cloudfall.yaml` held the log
  rule with its six labels, and Prometheus' rules held only the metric rule
- **Both rules loaded**: Loki's `/prometheus/api/v1/rules` listed
  `probe_payment_declined` and Prometheus' `/api/v1/rules` listed
  `probe_request_errors`, each with health `ok` and the labels `application`,
  `measure`, `kind`, `severity`, `environment` and `cloudfall_rule`
- **S-029-10, metrics**: at 20:38:09Z Prometheus answered `http_requests_total` with
  `{application="probe", component="probe-web", environment="production", server="prove029", code="500", instance="127.0.0.1:9464", job="probe-web"} 17`,
  and `up{application="probe"}` was 1 with the same labels
- **S-029-10, logs**: Loki answered
  `{application="probe", component="probe-web"} | error_class="PaymentDeclined"` with
  the component's journal lines, and
  `{application="probe", component="probe-web"} | error_class="RefundRefused"` with the
  file's lines (`source="file"`, `job="probe-audit"`). The streams' labels, from
  `/loki/api/v1/series` and `/loki/api/v1/labels`, were `application`, `component`,
  `environment`, `job`, `server`, `service_name`, `source` and `unit` (journal) or
  `filename` (file): no `error_class` among them, which the query result shows from
  structured metadata only. The line of `other-writer.service` came back
  with `unit`, `server`, `environment`, `source` and `job`, and no `application`,
  `component` or `error_class`
- **S-029-11, alerts**: Alertmanager's `/api/v2/alerts` listed both, active:

  | Alert | `startsAt` | `application` | `measure` | `kind` | `severity` |
  | --- | --- | --- | --- | --- | --- |
  | `probe_payment_declined` | 2026-12-05T20:37:23.887Z | `probe` | `error-class` | `cause` | `warning` |
  | `probe_request_errors` | 2026-12-05T20:37:45.833Z | `probe` | `request-errors` | `symptom` | `critical` |

  Each also carried `environment="production"` and its `cloudfall_rule`, and the log
  rule's alert carried `error_class="PaymentDeclined"` from its `sum by`. The log rule
  fired 15 seconds after the first failure, at its first evaluation; the metric rule 37
  seconds after, once the scrapes saw the counter grow
- **S-029-9 on a live host**: `cloudfall observe` then `cloudfall audit` exited 0 with
  24 checks compliant, among them `alerting.rules[probe-payment-declined]` and
  `alerting.rules[probe-request-errors]`, each observed `loaded`, health `ok`, state
  `firing`
- **S-029-8 on a live host**: with `probe-payment-declined` taken out of the project,
  `logging deploy --yes` exited 0 and removed both the rules file and Loki's `ruler`
  block; Prometheus kept the metric rule, and `observe` then `audit` exited 0 with 23
  checks compliant

## Findings

None new. The run of 2026-12-04 on the parked branches had found two failures of
`cloudfall observe`, both since fixed on `main`: the inspect role did not declare
`cloudfall_inspect_log_rules` (fixed in #678, which built #667) nor
`cloudfall_inspect_rabbitmq_services` (#672, fixed in #673). This run's `observe` needed
neither workaround.

## Caveats

What the container is not, and what was done to the host by hand:

- **`aarch64`, and the component installed by hand.** The deploy role supports only
  `x86_64` hosts, so `cloudfall deploy` was not run. `probe-web.service`, the unit the
  component's `service.name` names, was written to `/etc/systemd/system` by hand,
  running `app.py` as the `probe` account bootstrap made, with
  `LogsDirectory=probe`. What spec 029 reads, the unit's journal lines, the file and the
  port, is the same as a deployed release's; the deploy itself was not exercised
- **Host preparation the harness does not do.** `chrony` is in the image, because
  `systemd-timesyncd` does not start in a container and the baseline waits for
  synchronized time. The volume group `vg_prove029` was made on a 40 GB sparse file
  attached to `/dev/loop5`, with `udev_sync = 0`, `udev_rules = 0` and a device filter
  in `/etc/lvm/lvmlocal.conf`, because the container has no udev and the Docker Desktop
  VM's loop devices are shared with other containers. Docker bind-mounts `/etc/hosts`,
  which cannot be replaced by a rename, so the line the collector role pins
  (`127.0.0.1 logs.prove029.internal # cloudfall logging gateway`) was written into it
  first and the role found it in place. `systemd-binfmt` is masked in the image so the
  privileged container leaves the VM's `binfmt_misc` alone
- **The rules fire fast on purpose.** The run's rules use `for: 0m` and, for the metric
  rule, a one-minute rate window, where the examples use `for: 5m` and five minutes
- `other-writer.service` first wrote the line through an inline `sh -c`, whose quoting
  systemd split; it was rewritten to run a script and wrote the exact line. Both of its
  lines came back without `application`
- **Not exercised live**: a `text` log source (covered by render tests); delivery to a
  receiver (spec 030's); the operator, which does not read a log rule's alert yet (out
  of the spec's scope)
- Every service ran on one host, so the gateway was reached on loopback only. The
  project was in format 0 (`PROJECT_FORMAT_OLD` warning on every command)

## Reproduce

From a project declaring the resources above, with the container started and its SSH
reachable as `.github/workflows/converge.yml` does, the volume group and the
`/etc/hosts` line prepared as in Caveats, and `probe-web.service` running:

```console
uv run cloudfall config validate --project .
uv run cloudfall-engine inventory render --project . --output tmp/ansible-inventory.json
uv run cloudfall-engine playbook run bootstrap
uv run cloudfall baseline converge --project . --yes
uv run cloudfall logging deploy --project . --yes
ssh -p 2242 root@127.0.0.1 'while true; do curl -s -o /dev/null http://127.0.0.1:8100/pay; sleep 3; done'
ssh -p 2242 root@127.0.0.1 'curl -s http://127.0.0.1:8100/refund'
ssh -p 2242 root@127.0.0.1 'curl -s http://127.0.0.1:9093/api/v2/alerts'
uv run cloudfall observe --project .
uv run cloudfall audit --project .  # expect exit 0
```
