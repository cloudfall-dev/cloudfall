# Proving run: S-032 heartbeats and the outside watch on a disposable Debian 13 host

| | |
| --- | --- |
| **Date** | 2026-12-27, and the hosted check on 2026-12-28 (UTC) |
| **Scope** | S-032-13, and S-032-14: a stopped operator raises an alert inside the stack, and a stopped Alertmanager is noticed from outside it |
| **Code** | `main` at 769b6e07, which holds every build part of spec 032 (#742 to #746), then the same with this pull request's fix of the watchdog route, deployed at 05:20Z |
| **Host** | One privileged Debian 13 (trixie) systemd container, `aarch64`, built from `engine/tests/converge/Dockerfile`: the stack's backend and its only collector |
| **Verdict** | S-032-13 is met with the fix and was not met before it. S-032-14, operator half: the alert and its recovery reached the stack's receiver in each of three trials, but inside the criterion's time in only one of three; the time leaves out the receiver's 30 seconds of `group_wait`. S-032-14, hosted half: a hosted check went down when its period and grace ran out and then told its owner's inbox. The criterion asked for the notice within that time, which such a check cannot give (see Findings) |

## Method

The image was the converge harness's with the packages it lacks for a logging stack
(`chrony`, `lvm2`, `e2fsprogs`, `curl`, `openssl`, `tcpdump`), started privileged on Docker
Desktop on an Apple silicon Mac, its SSH and the gateway published on 127.0.0.1 alone. The
project, made with `cloudfall init` in the run's `tmp/` and not kept, declared one server
(`backend`) and one `LoggingStack` (`operations`): the stack of
`config/examples/application-receivers` with a collection interval of 60 seconds and this
alerting block:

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
  heartbeats:
    - id: operator
      periodSeconds: 60
      missedPeriods: 2
  outsideWatch:
    everySeconds: 60
```

So the heartbeat's silence is 120 seconds, and S-032-14 allows 240 seconds from the last
check-in to the stack's receiver. The run used the public entry points: `cloudfall add
ssh-key`, `cloudfall config validate`, `cloudfall-engine inventory render`,
`cloudfall-engine playbook run bootstrap`, `cloudfall baseline converge --yes`,
`cloudfall secrets input outside-watch-url`, `cloudfall logging deploy --yes`, `cloudfall
logging operator-certificate`, `cloudfall operator run`, `cloudfall observe` and
`cloudfall audit`.

Two small servers on the host kept the time of every request: the stand-in for the
outside check, HTTPS on 127.0.0.1:9443, whose URL was stored as `outside-watch-url`, and
the stack's webhook, HTTP on 127.0.0.1:9099. A packet capture on the loopback recorded
every request to the bridge (`:9095`) and to that webhook, so a route that was not called
is shown by the capture. Times are UTC from the host's clock; a check-in's time is the
bridge's own, in whole seconds.

## Results

- **Deploy**: `logging deploy --yes` without the stored URL exited 4 with
  `INPUT_REQUIRED`, naming `outside-watch-url` and the command that stores it. With it,
  the deploy exited 0 in 2 minutes: Prometheus 2.53.3, Alertmanager 0.28.1, Loki 3.7.2,
  Grafana 13.1.0 and Alloy 1.17.1. `/etc/cloudfall/logging/outside-watch-url` was `0640`,
  `root:prometheus`. `cloudfall audit` later exited 0 with 25 of 25 checks compliant,
  `alerting.heartbeats` and `alerting.outsideWatch` among them. An audit about a minute earlier,
  seconds after Prometheus was restarted at 05:33Z, had exited 83: Prometheus had not
  evaluated the heartbeat's rule yet, and `alerting.heartbeats` reports its health `unknown`
  as drift
- **S-032-13, the calls**: before the fix the stand-in was called every 120 seconds, not
  every 60 (see Findings). Calls before the fix:

  ```text
  05:08:15.872Z
  05:10:15.868Z
  05:12:15.851Z
  05:14:15.844Z
  05:16:15.823Z
  05:18:15.814Z
  05:20:15.799Z
  ```

  With the fix deployed at 05:20Z and Prometheus last restarted for this part at
  05:22:07Z, the stand-in was called every 60 seconds. Calls after the fix:

  ```text
  05:22:15.897Z
  05:23:15.876Z
  05:24:15.877Z
  05:25:15.890Z
  05:26:15.885Z
  05:27:15.915Z
  05:28:15.912Z
  05:29:15.917Z
  05:30:15.924Z
  05:31:15.932Z
  05:32:15.930Z
  05:33:16.884Z
  05:34:16.229Z
  05:35:16.228Z
  05:36:16.254Z
  05:37:16.253Z
  05:38:16.256Z
  05:39:16.263Z
  05:40:16.269Z
  05:41:16.280Z
  05:42:16.280Z
  05:43:16.286Z
  ```

- **S-032-13, no other receiver**: from the deploy to 05:44Z the capture holds six
  requests to `/v1/notify/operator` and six to the stack's `/stack`, each with
  `cloudfall_heartbeat_missed` alone. None carried `cloudfall_watchdog`
- **S-032-13, the stop**: `systemctl stop prometheus-alertmanager` returned at
  05:43:33.885Z, 18 seconds after the last call. The next call was due at 05:44:16Z and
  did not come: the stand-in was watched until 05:46:54.122Z, 200 seconds, and got none
- **S-032-14, the operator**: `cloudfall operator run --interval 30 --heartbeat operator`
  ran on the controller, through the gateway, and was stopped with SIGTERM once per trial.
  "Told" is when the stack's webhook got `cloudfall_heartbeat_missed{heartbeat="operator"}`:

  | Trial | Last check-in | `startsAt` | Told | After the last check-in | Within 240 s | Operator started | Recovery told |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | 1 | 05:10:54Z | 05:14:02.898Z | 05:15:02.841Z | 248.8 s | no | 05:15:03.788Z | 05:20:02.820Z |
  | 2 | 05:22:38Z | 05:27:02.898Z | 05:28:02.909Z | 324.9 s | no | 05:28:03.727Z | 05:33:02.926Z |
  | 3 | 05:34:34Z | 05:38:02.898Z | 05:38:32.924Z | 238.9 s | yes | 05:38:33.181Z | 05:43:32.935Z |

  Trials 1 and 2 also carry the test host's clock fault (see Findings); trial 3 ran
  without it. A fourth trial is left out: the Mac under the container went to sleep in the
  middle of it, so its times say nothing
- **S-032-14, the hosted check**: on 2026-12-28 the owner created a check at
  Healthchecks.io with a period and a grace of one minute, notifying an inbox of their own,
  and stored its URL with `cloudfall secrets input outside-watch-url --replace`.
  `logging deploy --yes` exited 0, replaced the URL's file and restarted Alertmanager at
  00:37:25Z. Alertmanager's own counters, read every half second, then showed five calls and
  no failed one. Calls to the hosted check:

  ```text
  00:38:58.102Z
  00:39:58.169Z
  00:40:58.222Z
  00:41:58.304Z
  00:42:57.829Z
  ```

  `systemctl stop prometheus-alertmanager` had returned by 00:43:09.989Z. The check's page
  counts five pings and says it went down at 00:44:57Z, two minutes after the last call:
  its period and its grace. The owner reports the mail at 00:44Z, to the minute: it followed the
  check going down, after the period and the grace had run out, in what was left of that minute

## Findings

- **The outside watch was called every second time only**, fixed in this pull request.
  The watchdog route had `group_interval` and `repeat_interval` both at `everySeconds`,
  as the spec said. Alertmanager looks at the group every `group_interval` and sends
  again when `repeat_interval` has passed since the last call was answered; that moment
  lies a few milliseconds after the last look, so at the next look it had not passed. A
  hosted check with a period and a grace of `everySeconds`, as the spec advises, would
  have been at the edge of its deadline at every call of a healthy stack.
  `repeat_interval` is now half of `everySeconds`
- **S-032-14's time cannot be kept every time** (#846). The rule is evaluated every collection
  interval and waits one more (`for:`), so the alert fires one to two intervals after
  the silence ran out, and the stack's own receivers then wait Alertmanager's
  `group_wait` of 30 seconds. The receiver is told after the silence plus one to two
  intervals plus 30 seconds: here 210 to 270 seconds after the last check-in, depending
  on where the check-in falls between two evaluations. Trial 3 was 1.1 seconds inside the
  criterion's 240; no trial on a sound clock measured the longer end, which follows from the
  rule and the route. The operator's wake
  (`/v1/notify/operator`), whose route does not wait, was told 30 seconds earlier in
  trial 3 (05:38:02.916Z). After the run #846 added those 30 seconds to the criterion, which
  now allows 270 here: trials 1 and 3 are inside it and trial 2 is not. The times and the
  240 above are as the run was judged
- **A hosted check tells its owner after its period and grace, not within them.** It goes down
  at the end of that time, and only then sends its mail. S-032-14 asked for the notice "within
  the check's period and grace of the last call" when the run was made; the pull request that
  set spec 032 to `built` rewrote it to say what such a check does
- **The recovery is told up to 5 minutes later**, at the stack's `group_interval`:
  Prometheus resolved trial 3's alert at 05:40:02.898Z and the receiver heard at
  05:43:32.935Z
- **A clock set back makes Prometheus evaluate one interval late.** Prometheus 2.53 times
  its evaluations with a ticker and works out each one's timestamp from the wall clock. When
  the wall clock was set back by as little as half a millisecond after its start, every
  evaluation carried the timestamp before its own, and in trial 2 one was skipped
  (`prometheus_rule_group_iterations_missed_total` 1). That made trial 1's
  notification 30 seconds later and trial 2's 90. It is a likely cause of what the S-030
  record saw, each `startsAt` one whole interval before the first notification

## Caveats

- **The host's clock was corrected by hand.** The container's `chrony` and Docker Desktop's
  own time synchronization both set the one kernel clock, and Docker set it back by 3 to 6
  milliseconds about every 30 seconds. From 05:20Z `chrony` ran with `-x`, which leaves the
  clock alone, and from 05:27Z the kernel's frequency was set 230 ppm slow, so that Docker's
  corrections only went forward; Prometheus was restarted at 05:21Z, 05:22Z and 05:33Z to
  start its evaluations again. The calls after the fix ran from the second restart on, and
  trial 3 after the last
- **Done by hand on the host**, because it was a container: `/run` made a shared mount, a
  resolver in `/etc/resolv.conf`, the volume group on a 40 GB sparse file, the `/etc/hosts`
  lines of the gateway and the stand-in, and the stand-in's throwaway certificate in the
  trust store
- **The stand-in ran on the backend itself.** It shows what Alertmanager sends and when it
  stops; that a check elsewhere hears of it is what the hosted check shows
- **The hosted check's page and the mail were read by the owner**, who gave their times; the
  run saw neither. The mail's time is known to the minute only. The time of each call is when
  Alertmanager's counter was seen to change, up to half a second late
- **Alertmanager 0.28.1 warns at its start** that the watchdog route's `repeat_interval` is
  less than its `group_interval` and that it will repeat at the next `group_interval`. That is
  what the route is meant to do
- **The heartbeat's numbers are short on purpose**: 60 and 2, where the examples use 300
  and 3
- **Local Docker, not a fleet node**: one host, one kernel, `aarch64`, no money spent and
  no production host touched. The host, its volumes and the project are removed after the
  run
