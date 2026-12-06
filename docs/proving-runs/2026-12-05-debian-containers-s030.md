# Proving run: S-030 application receivers on two disposable Debian 13 hosts

| | |
| --- | --- |
| **Date** | 2026-12-05 |
| **Scope** | S-030-22: an application's symptom alert opens one issue in the repository it declares, a second firing joins that issue, a host failure gives one alert instead of one per application, and a pushed alert wakes the operator before its polling interval ends |
| **Code** | `main` at b803436 with the four parts of spec 030 that were then open merged in (#691, #689, #692 and #693). Its files under `engine/ansible`, `engine/src`, `sdk/src` and `config/schemas` have the same git tree ids as `main` at FINAL_MAIN, where all four have landed |
| **Hosts** | Two privileged Debian 13 (trixie) systemd containers on one Docker network, `aarch64`: `backend` (the stack's backend, a collector, Redis `redis-cache`) and `apphost` (a collector and both applications) |
| **Issue** | [romamo/cloudfall-receivers-test#2](https://github.com/romamo/cloudfall-receivers-test/issues/2), in a private repository: only its owner and the people the owner lets in can open it |
| **Verdict** | All four parts met. One change in the product's code, for the hosts' architecture, and what was done by hand are in Caveats |

## Method

Both hosts' images were built from one Dockerfile (Debian 13 with systemd as PID 1, SSH,
`chrony`, `lvm2`, `e2fsprogs`) and started privileged on Docker Desktop on an Apple
silicon Mac.
The project, made with `cloudfall init` in the run's `tmp/` and not kept, declared the
two servers, a `LoggingStack` (`operations`) with `backend` as its backend and both
servers as collectors, a collection interval of 10 seconds, and this alerting block:

```yaml
alerting:
  alertmanager:
    listenAddress: 127.0.0.1
    port: 9093
  receivers:
    - id: operations-webhook
      webhook:
        url: http://127.0.0.1:9099/stack
  bridge:
    listenAddress: 127.0.0.1
    port: 9095
  hostDown:
    afterSeconds: 60
```

Two applications ran on `apphost` and nowhere else, each one component with a metrics
endpoint. `blog` declared one `webhook` receiver. `shop` declared:

```yaml
alerting:
  receivers:
    - id: incidents
      match:
        kind: [symptom, cause]
      githubIssue:
        repository: romamo/cloudfall-receivers-test
        label: incident
        issuesPerHour: 5
        tokenSecret: github-issues-token
    - id: wake
      webhook:
        url: https://hooks.prove650.localhost:9443/shop
        signingSecret: wake-signing-key
```

The token was a fine-grained personal access token of the repository's owner (a
deploy refuses any other kind), which the owner was asked to limit to that repository
with Issues read and write and typed at
`cloudfall secrets input github-issues-token --owner shop`; the run could not read
its permissions back. The webhooks' URLs named a
small HTTPS server on `backend` that kept every request with its signature header; the
stack's own webhook was a second such server over plain HTTP on the loopback.

The alert rules the results name, each `for: 0s` (a sixth declared rule, `blog-failing`,
never fired):

| Rule | Fires when | Labels |
| --- | --- | --- |
| `shop-failing` | `max(app_failing{application="shop"}) > 0`, set by `GET /fail` on the application and cleared by `GET /recover` | `application=shop`, `measure=availability`, `kind=symptom`, no `server` |
| `shop-silent`, `blog-silent` | the application sent no metric for 150 seconds | `application`, `measure=telemetry`, `kind=symptom` |
| `apphost-load-silent` | `apphost` sent no load average for 150 seconds | `server=apphost`, no `application` |
| `redis-down` | `redis_up{service="redis-cache"} == 0` | `server=backend`, `service=redis-cache` |
| `cloudfall_host_down`, built in | a collector server sent no host metric for 60 seconds | `server`, `measure=host-down`, `kind=cause` |

The stack was built from nothing with the public entry points, every one exit 0:
`cloudfall config validate`, `cloudfall-engine inventory render`,
`cloudfall-engine playbook run bootstrap`, `cloudfall baseline converge --yes`,
`cloudfall-engine playbook run services`, `cloudfall requirements show`,
`cloudfall logging deploy` and `--yes`, `cloudfall deploy shop-web --yes` and
`blog-web`, `cloudfall health` for both, then `cloudfall observe` and `cloudfall audit`.
The two releases deployed (`20261205T184913Z-4dfb930` of `shop-web` and
`20261205T184915Z-4dfb930` of `blog-web`) were not built in this run: the rehearsal
built them with `cloudfall-engine artifact build`, before the hosts were rebuilt, and
`artifact build` is not among this run's commands.

Every request Alertmanager made to the bridge (`127.0.0.1:9095`) and to the stack's
webhook (`127.0.0.1:9099`) was recorded by a packet capture on the backend's loopback,
so a route that was not called is shown by the capture and not by a silent log. Times
are UTC, from the backend's clock (`chrony`); an issue's and a comment's time are
GitHub's.

## Results

- **Deploy**: `logging deploy --yes` exited 0 in 3 minutes (22:30:57Z to 22:34:03Z).
  `cloudfall-receivers.service` started once at 22:32:51Z and was never restarted in the
  run (`NRestarts=0`). `GET /v1/status` listed `blog/wake`, `shop/incidents` and
  `shop/wake`, each `ready: true`. `cloudfall audit` exited 0 with 46 of 46 checks
  compliant on both servers, `alerting.bridge` among them, before the timed parts and
  again after them
- **A symptom alert opens one issue within a minute**: `GET /fail` on `shop` at
  22:39:34Z. Prometheus' alert `shop_failing` has `activeAt` and Alertmanager's
  `startsAt` 22:39:45.833Z. Alertmanager called `POST /v1/notify/shop` at 22:40:25.831Z,
  after its `group_wait` of 30 seconds, and the bridge's journal says
  `issue-opened application=shop receiver=incidents repository=romamo/cloudfall-receivers-test number=2 key="environment=production application=shop measure=availability"`
  at 22:40:27.049Z. GitHub reports issue 2, `[production] shop: availability`, label
  `incident`, `createdAt` 22:40:26Z: 40 seconds after `startsAt`. It was the only open
  issue with the label. The application's `wake` webhook was called once at
  22:40:27.054Z, answered 200, signed, and its body named the issue's number and URL
- **A second firing joins that issue**: `GET /recover` at 22:40:48Z; the recovery was
  told to the bridge at 22:45:25.809Z and it commented (`issue-commented ... number=2`,
  GitHub's comment at 22:45:26Z, "Alerts resolved"). `GET /fail` again at 22:46:13Z,
  `startsAt` 22:46:25.833Z; `POST /v1/notify/shop` at 22:50:25.798Z and a second comment
  on issue 2 (GitHub's at 22:50:26Z, "More alerts are firing"). The journal has no second
  `issue-opened`, and the repository's list had issue 2 as the one open issue. The third
  comment, at 22:55:26Z, is the recovery after the last `GET /recover`
- **A host failure gives one alert, not one per application**: `docker kill` of
  `apphost` at 22:56:00Z. `cloudfall_host_down{server="apphost"}` has `activeAt`
  22:56:54.742Z and `startsAt` 22:57:04.742Z (the rule waits one evaluation, 10
  seconds). The capture from the kill to the end of the part holds, for this failure,
  `POST /v1/notify/operator` with that alert at 22:57:14.668Z, `POST /stack` with it at
  22:57:44.673Z, and their recoveries after the host returned (23:01:14.826Z and
  23:02:44.656Z). `shop-silent`, `blog-silent` and `apphost-load-silent` fired on their
  own at 22:58:25.833Z and stayed `suppressed`, each `inhibitedBy` the host alert
  (`8962877d8e05f55a`, the fingerprint of that alert's label set). Four
  alerts were also put into Alertmanager by hand at 22:57:53Z: one of `shop`, one of
  `blog` and one with `server=apphost` stayed suppressed, and a control with
  `server=backend` reached the operator's route and the stack's webhook. There was no
  `POST /v1/notify/shop` and none to `/v1/notify/blog`, no line in the bridge's journal,
  no call to the applications' webhooks, no new issue and no new comment. Every request
  the capture holds to the bridge (`:9095`) and to the stack's webhook (`:9099`) from
  the kill to the end of the part, the `GET /v1/wait` of the run's own watcher left
  out (the two `GET /v1/status` are the run's):

  ```text
  22:57:14.668Z :9095 POST /v1/notify/operator notification=firing alerts=[cloudfall_host_down{server=apphost}]
  22:57:44.673Z :9099 POST /stack notification=firing alerts=[cloudfall_host_down{server=apphost}]
  22:57:53.776Z :9095 POST /v1/notify/operator notification=firing alerts=[prove650_control{server=backend}]
  22:58:23.776Z :9099 POST /stack notification=firing alerts=[prove650_control{server=backend}]
  23:00:27.256Z :9095 GET /v1/status notification=- alerts=[]
  23:00:28.848Z :9095 POST /v1/notify/operator notification=resolved alerts=[prove650_control{server=backend}]
  23:01:14.826Z :9095 POST /v1/notify/operator notification=resolved alerts=[cloudfall_host_down{server=apphost}]
  23:02:44.656Z :9099 POST /stack notification=resolved alerts=[cloudfall_host_down{server=apphost}]
  23:03:21.317Z :9095 GET /v1/status notification=- alerts=[]
  ```

  What the stack's webhook kept of that time, one line per request:

  ```text
  {"time":"2026-12-05T22:57:44.674+00:00","path":"/stack","signature":null,"status":"firing","alerts":[{"alertname":"cloudfall_host_down","rule":"host-down","server":"apphost"}],"issues":null}
  {"time":"2026-12-05T22:58:23.777+00:00","path":"/stack","signature":null,"status":"firing","alerts":[{"alertname":"prove650_control","rule":"prove650-control","server":"backend"}],"issues":null}
  {"time":"2026-12-05T23:02:44.657+00:00","path":"/stack","signature":null,"status":"resolved","alerts":[{"alertname":"cloudfall_host_down","rule":"host-down","server":"apphost"}],"issues":null}
  ```
- **A pushed alert wakes the operator**: `cloudfall operator run --interval 300`
  started at 23:03:43.812Z and printed its first round (`effect: noop`) at
  23:03:44.904Z, so its next poll was due at 23:08:44Z. Redis was stopped on `backend`
  at 23:04:24.314Z; `redis_down` has `startsAt` 23:04:35.833Z. Alertmanager called
  `POST /v1/notify/operator` at 23:04:45.731Z, and the operator printed a round with
  `effect: created` at 23:04:45.745Z: 61 seconds after its first round and 14
  milliseconds after the push. The proposal `op-20261205230445-78382e22c6b78dda`
  (`converge-services` for `redis-cache` on `backend`) has `createdAt` 23:04:45Z, ten
  seconds after `startsAt` and 239 seconds before the poll was due
- **The receivers' own test**: after the timed parts
  `cloudfall alerts test-receiver shop --yes` exited 0: issue 3,
  `Cloudfall receiver test: shop/incidents`, opened with the label at 23:06:35Z and
  closed at 23:06:36Z, and the webhook answered 200. Issue 1 is the same test from the
  rehearsal's stack, 21:04:15Z
- **No secret value outside the credential files**: a search for the token and for
  both signing keys in every evidence file, the rendered inventory, the project's
  record and, on both hosts, the whole journal, `/var/log` (the packet captures and the
  webhooks' logs included), `/etc`, the bridge's state and its program ran twice. The
  first, at 23:05:57Z, came before the last `observe` and `audit` and before the
  receivers' test above. The second, at 00:23:45Z on 2026-12-06, came after them, so it
  covers every evidence file of the run and both hosts' journals and the webhooks' logs
  after `alerts test-receiver --yes`. Both found the token in one place, a credential
  file of the bridge on `backend`, and each signing key in one credential file of the
  bridge and nowhere else. The search read the token from the project's store through a
  pipe and never printed it

## Findings

- **The minute holds at a short collection interval**: an issue opens `group_wait` (30
  seconds) after Alertmanager first hears of the alert, and `startsAt` can lie up to one
  evaluation interval before that. With `metrics.collection.intervalSeconds: 10` the
  issue came 40 seconds after `startsAt`; with an interval of 60 it can come up to 90
  seconds after. In this run `startsAt` lay one whole interval before Alertmanager's
  first notification of the alert every time, never a part of one (22:39:45.833Z and
  22:39:55.832Z, 22:46:25.833Z and 22:46:35.801Z, 22:57:04.742Z and 22:57:14.668Z,
  23:04:35.833Z and 23:04:45.731Z, each second time a `POST /v1/notify/operator`, whose
  route does not wait). The record's reviewer reads that as these hosts' clock and not
  the rule or the interval; no second host has shown it either way
- **A second firing can be told minutes later**: Alertmanager looks at a group it
  already notified every `group_interval` (5 minutes), so the second firing reached the
  bridge 4 minutes after its `startsAt`, and each recovery up to 5 minutes after it
  happened. A firing that starts before the recovery of the one before was told is not
  told at all: the alert never left the group. That case was seen in the rehearsal, on the parts
  before they merged; this run did not repeat it
- **The operator's route is not delayed that way**: its `group_interval` is 5 seconds,
  so the control alert's recovery reached the bridge within two seconds of being resolved
- **A stopped receiver stays stopped by design**: a receiver GitHub refuses stays not
  ready until the bridge restarts, and `logging deploy --yes` restarts a bridge that is
  not ready. Ready just after a restart means the credential was loaded, not that GitHub
  accepts it; `alerts test-receiver` is the proof of that

## Caveats

- **The deploy role supports `x86_64` only** and the hosts were `aarch64`, so two
  files of the run's checkout carried an uncommitted change:
  `engine/ansible/roles/cloudfall_deploy/tasks/main.yml` accepted `aarch64` and took the
  uv binary's path from the architecture, and `defaults/main.yml` held uv's checksum for
  both. It touches `cloudfall deploy` of the two applications and nothing of the
  logging stack or the bridge
- **Done by hand on the hosts**, because they were containers: `/run` made a shared
  mount on `backend` (without it the bridge, a unit with `LoadCredential=`, starts
  without its credentials and reports every receiver `credential-missing`), a
  resolver in `/etc/resolv.conf` (the baseline's firewall flushes the NAT rules Docker's
  own resolver needs), the volume group for the baseline's storage pool on a sparse
  file, the `/etc/hosts` lines of the gateway and of the webhooks' name, and the
  webhooks' throwaway CA in the backend's trust store
- **The two telemetry rules were deployed with `for: 10m` first** and set back to
  `for: 0s` with a second `logging deploy --yes` once both applications reported. A
  fresh stack evaluates `shop-silent` before the application is deployed, which would
  have opened an issue of its own before the timed part
- **The operator's client certificate** was issued by hand from the project CA; no
  command issues one
- **Local Docker, not a fleet node**: both hosts shared one kernel and one clock, the
  network between them was a Docker bridge, and stopping a host was `docker kill`. The
  run spent no money and touched no production host
- **The issue's repository is private**, so the link above opens for its owner and the
  people the owner lets in. The times and titles quoted here are GitHub's own answers
  (`gh issue view` and `gh issue list`) taken during the run
- **The token** is to be revoked by its owner, and the hosts, their volumes and the
  project are removed once this record has landed
