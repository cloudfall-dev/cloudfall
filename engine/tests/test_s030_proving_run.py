"""S-030-17, S-030-22: the proving-run record carries what the live hosts showed.

The record is prose with the times the run measured. These tests hold it to
what the two criteria ask a record to show: the issue it links, the minute
between an alert's ``startsAt`` and its issue, the second firing on the same
issue, the one host alert in place of one per application, and the proposal
the operator wrote before its polling interval ended.

They hold the record, and the record holds the hosts: nothing here ran on
one. For the host failure the record quotes the packet capture's request
list and the lines the stack's webhook kept, and the test reads those, so
the claim that no application's route was called is checked against the
quoted requests and not against a sentence.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).parents[2]
RECORD = ROOT / "docs" / "proving-runs" / "2026-12-05-debian-containers-s030.md"
RUN_DATE = datetime(2026, 12, 5, tzinfo=UTC)
TIME = r"(\d{2}):(\d{2}):(\d{2})(?:\.(\d{3}))?Z"
ISSUE_LINK = re.compile(
    r"\[(?P<repository>[\w.-]+/[\w.-]+)#(?P<number>\d+)\]"
    r"\(https://github\.com/(?P=repository)/issues/(?P=number)\)"
)


def _record() -> str:
    return RECORD.read_text(encoding="utf-8")


REQUEST = re.compile(
    rf"{TIME} :(?P<port>\d+) (?P<method>GET|POST) (?P<path>/\S*)"
    r" notification=(?P<notification>firing|resolved|-) alerts=\[(?P<alerts>.*)\]"
)
BRIDGE_PORT, STACK_WEBHOOK_PORT = "9095", "9099"


def _item(title: str) -> str:
    """Return one item of Results, by its bold title, as it is written."""
    results = _record().split("## Results\n", 1)[1].split("\n## ", 1)[0]
    (item,) = [
        part for part in results.split("\n- **") if part.startswith(f"{title}**")
    ]
    return item


def _result(title: str) -> str:
    """Return one item of Results, by its bold title, as one line of text."""
    return " ".join(_item(title).split())


def _blocks(title: str) -> list[list[str]]:
    """Return the lines of each fenced block of one item of Results."""
    blocks: list[list[str]] = []
    inside = False
    for line in _item(title).splitlines():
        if line.strip().startswith("```"):
            inside = not inside
            if inside:
                blocks.append([])
        elif inside:
            blocks[-1].append(line.strip())
    assert not inside, title
    return blocks


def _time_of_day(hours: str, minutes: str, seconds: str, milliseconds: str) -> datetime:
    return RUN_DATE + timedelta(
        hours=int(hours),
        minutes=int(minutes),
        seconds=int(seconds),
        milliseconds=int(milliseconds),
    )


def _time_after(text: str, words: str) -> datetime:
    """Return the first time of day the record gives after ``words``."""
    found = re.search(re.escape(words) + r"\D*?" + TIME, text)
    assert found is not None, words
    return _time_of_day(*found.groups(default="0"))


def test_s030_17_the_record_shows_a_failed_host_silencing_its_alerts() -> None:
    record = " ".join(_record().split())
    host = _result("A host failure gives one alert, not one per application")

    # Two disposable Debian hosts with a deployed stack
    assert "Two privileged Debian 13 (trixie) systemd containers" in record
    assert "`logging deploy --yes` exited 0" in _result("Deploy")
    # The applications' own alerts and one carrying the server's label fired
    # and stayed silenced while the host alert fired
    assert (
        "`shop-silent`, `blog-silent` and `apphost-load-silent` fired on their own"
        in host
    )
    assert "stayed `suppressed`, each `inhibitedBy` the host alert" in host
    assert (
        "one of `shop`, one of `blog` and one with `server=apphost` stayed suppressed"
        in host
    )
    assert "no call to the applications' webhooks" in host

    # The capture's requests from the kill to the end of the part, as the
    # record quotes them: every line reads as a request, in the order of time
    captured, kept = _blocks("A host failure gives one alert, not one per application")
    requests = [REQUEST.fullmatch(line) for line in captured]
    assert all(requests), captured
    read = [found for found in requests if found is not None]
    times = [_time_of_day(*found.groups(default="0")[:4]) for found in read]
    assert times == sorted(times)
    killed = _time_after(host, "`docker kill` of `apphost` at")
    assert killed < times[0]
    # Neither application's route was called: the bridge got notifications
    # on the operator's route alone, and no request carried an alert of an
    # application
    notified = [
        found["path"] for found in read if found["path"].startswith("/v1/notify/")
    ]
    assert notified
    assert set(notified) == {"/v1/notify/operator"}
    assert not [line for line in captured if "shop" in line or "blog" in line]
    assert not [found for found in read if "application=" in found["alerts"]]
    # Exactly one firing host alert reached the stack's own receivers, after
    # it began to fire and at the time the record's sentence gives
    host_alert = "cloudfall_host_down{server=apphost}"
    told = [
        found
        for found in read
        if found["port"] == STACK_WEBHOOK_PORT
        and found["path"] == "/stack"
        and found["notification"] == "firing"
        and "cloudfall_host_down" in found["alerts"]
    ]
    assert [found["alerts"] for found in told] == [host_alert]
    assert {found["port"] for found in read} == {BRIDGE_PORT, STACK_WEBHOOK_PORT}
    told_at = _time_of_day(*told[0].groups(default="0")[:4])
    assert _time_after(host, "`startsAt`") < told_at
    assert told_at == _time_after(host, "`POST /stack` with it at")

    # What the stack's webhook kept agrees: one firing host alert, for the
    # server that was killed, and no alert that names an application
    sunk = [json.loads(line) for line in kept]
    firing = [
        each
        for each in sunk
        if each["status"] == "firing"
        and [alert["alertname"] for alert in each["alerts"]] == ["cloudfall_host_down"]
    ]
    (only,) = firing
    assert only["path"] == "/stack"
    assert only["alerts"][0]["server"] == "apphost"
    assert abs(datetime.fromisoformat(only["time"]) - told_at) < timedelta(seconds=1)
    assert not [
        alert for each in sunk for alert in each["alerts"] if "application" in alert
    ]


def test_s030_22_the_record_shows_the_four_parts_with_their_times() -> None:
    record = _record()
    linked = ISSUE_LINK.search(record)
    assert linked is not None
    number = linked["number"]

    # One issue for a symptom alert, less than a minute after its startsAt
    opened = _result("A symptom alert opens one issue within a minute")
    assert f"number={number}" in opened
    assert "kind=symptom" in " ".join(record.split())
    starts_at = _time_after(opened, "`startsAt`")
    created_at = _time_after(opened, "`createdAt`")
    assert timedelta(0) <= created_at - starts_at < timedelta(minutes=1)
    assert "It was the only open issue with the label" in opened

    # A second firing commented on that issue and opened no second one
    second = _result("A second firing joins that issue")
    assert f"a second comment on issue {number}" in second
    assert "The journal has no second `issue-opened`" in second
    assert f"had issue {number} as the one open issue" in second

    # One host alert to the stack's own receivers, none per application
    host = _result("A host failure gives one alert, not one per application")
    assert '`cloudfall_host_down{server="apphost"}`' in host
    assert host.count("`POST /stack` with it") == 1
    assert "no new issue and no new comment" in host

    # A proposal for a pushed alert before the 300 seconds had passed
    woken = _result("A pushed alert wakes the operator")
    assert "`cloudfall operator run --interval 300`" in woken
    first_round = _time_after(woken, "printed its first round (`effect: noop`) at")
    alert_started = _time_after(woken, "has `startsAt`")
    pushed = _time_after(woken, "`POST /v1/notify/operator` at")
    proposed = _time_after(woken, "`effect: created` at")
    proposal_created = _time_after(woken, "has `createdAt`")
    assert first_round < alert_started <= pushed <= proposed
    assert proposed - first_round < timedelta(seconds=300)
    assert timedelta(0) <= proposal_created - alert_started.replace(microsecond=0)
    assert proposal_created - first_round < timedelta(seconds=300)
