"""S-030-17, S-030-22: the proving-run record carries what the live hosts showed.

The record is prose with the times the run measured. These tests hold it to
what the two criteria ask a record to show: the issue it links, the minute
between an alert's ``startsAt`` and its issue, the second firing on the same
issue, the one host alert in place of one per application, and the proposal
the operator wrote before its polling interval ended.
"""

from __future__ import annotations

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


def _result(title: str) -> str:
    """Return one item of Results, by its bold title, as one line of text."""
    results = _record().split("## Results\n", 1)[1].split("\n## ", 1)[0]
    (item,) = [
        part for part in results.split("\n- **") if part.startswith(f"{title}**")
    ]
    return " ".join(item.split())


def _time_after(text: str, words: str) -> datetime:
    """Return the first time of day the record gives after ``words``."""
    found = re.search(re.escape(words) + r"\D*?" + TIME, text)
    assert found is not None, words
    hours, minutes, seconds, milliseconds = found.groups(default="0")
    return RUN_DATE + timedelta(
        hours=int(hours),
        minutes=int(minutes),
        seconds=int(seconds),
        milliseconds=int(milliseconds),
    )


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
    # Neither the bridge's application routes nor the applications' webhooks
    # were called, and the stack's own receivers got the host alert once
    assert "There was no `POST /v1/notify/shop` and none to `/v1/notify/blog`" in host
    assert "no call to the applications' webhooks" in host
    assert host.count("`POST /stack` with it") == 1
    fired = _time_after(host, "`startsAt`")
    assert fired < _time_after(host, "`POST /stack` with it at")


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
