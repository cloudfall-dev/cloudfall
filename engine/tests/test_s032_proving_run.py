"""The proving-run record of spec 032 carries what the live host showed.

The record is prose with the times the run measured. These tests read the
stand-in's calls and the operator's trials it quotes and work the claims out
again from those lines. They hold the record, and the record holds the host:
nothing here ran on one.

The record judged the operator's trials by the 240 seconds S-032-14 allowed
then; #846 added the receiver's ``group_wait`` of 30 seconds.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path

ROOT = Path(__file__).parents[2]
RECORD = ROOT / "docs" / "proving-runs" / "2026-12-27-debian-container-s032.md"
EVERY = timedelta(seconds=60)
SILENCE = timedelta(seconds=120)
COLLECTION = timedelta(seconds=60)
GROUP_WAIT = timedelta(seconds=30)
TRIAL = re.compile(
    r"^ *\| (?P<trial>\d) \| (?P<last>[\d:]+)Z \| (?P<starts>[\d:.]+)Z "
    r"\| (?P<told>[\d:.]+)Z \| (?P<after>[\d.]+) s \| (?P<met>yes|no) "
    r"\| (?P<started>[\d:.]+)Z \| (?P<resolved>[\d:.]+)Z \|$",
    re.MULTILINE,
)


def _record() -> str:
    return RECORD.read_text(encoding="utf-8")


def _at(time_of_day: str) -> datetime:
    return datetime.fromisoformat(f"2026-12-27T{time_of_day}").replace(tzinfo=UTC)


def _calls(title: str) -> list[datetime]:
    """Return the times of the calls quoted in the block after ``title``."""
    block = _record().split(title, 1)[1].split("```text\n", 1)[1].split("```", 1)[0]
    return [_at(line.removesuffix("Z")) for line in block.split()]


def _time_after(words: str) -> datetime:
    """Return the first time of day the record gives after ``words``."""
    text = " ".join(_record().split())
    found = re.search(re.escape(words) + r"\D*?(\d\d:\d\d:\d\d\.\d{3})Z", text)
    assert found is not None, words
    return _at(found[1])


def test_s032_13_the_record_shows_a_call_every_period_until_the_stop() -> None:
    # The calls and the stop only: that no other receiver got the watchdog
    # rests on the record's packet capture, which no test reads
    calls = _calls("Calls after the fix")
    gaps = [after - before for before, after in pairwise(calls)]

    assert len(calls) > 10
    assert all(abs(gap - EVERY) < timedelta(seconds=1) for gap in gaps)
    # The last call came before the stop, and the next one was due inside the
    # time the record watched and did not come
    stopped = _time_after("`systemctl stop prometheus-alertmanager` returned at")
    watched_until = _time_after("the stand-in was watched until")
    assert timedelta(0) < stopped - calls[-1] < EVERY
    assert watched_until - stopped > 3 * EVERY


def test_the_record_shows_the_defect_the_run_found() -> None:
    calls = _calls("Calls before the fix")
    gaps = [after - before for before, after in pairwise(calls)]

    assert all(abs(gap - 2 * EVERY) < timedelta(seconds=1) for gap in gaps)


def test_s032_14_the_record_shows_the_operator_told_in_time_and_resolved() -> None:
    # Trial 3 is the one on a sound clock; the record says so of 1 and 2
    assert "trial 3 ran without it" in " ".join(_record().split())
    (sound,) = [t for t in TRIAL.finditer(_record()) if t["trial"] == "3"]

    after = _at(sound["told"]) - _at(sound["last"])
    assert SILENCE < after <= SILENCE + 2 * COLLECTION + GROUP_WAIT
    assert _at(sound["told"]) < _at(sound["started"]) < _at(sound["resolved"])


def test_s032_14_the_record_shows_the_hosted_check_down_at_its_deadline() -> None:
    calls = _calls("Calls to the hosted check")
    text = " ".join(_record().split())
    down = re.search(r"says it went down at (\d\d:\d\d:\d\d)Z", text)
    assert down is not None

    assert all(
        abs(after - before - EVERY) < timedelta(seconds=1)
        for before, after in pairwise(calls)
    )
    stopped = _time_after("`systemctl stop prometheus-alertmanager` had returned by")
    assert timedelta(0) < stopped - calls[-1] < EVERY
    # A period and a grace of one minute each, from the last call
    assert abs(_at(down[1]) - calls[-1] - 2 * EVERY) < timedelta(seconds=1)


def test_the_record_reports_each_trial_of_the_operator_as_measured() -> None:
    trials = list(TRIAL.finditer(_record()))
    assert [trial["trial"] for trial in trials] == ["1", "2", "3"]

    for trial in trials:
        after = _at(trial["told"]) - _at(trial["last"])
        assert f"{after.total_seconds():.1f}" == trial["after"]
        assert (after <= SILENCE + 2 * COLLECTION) == (trial["met"] == "yes")
        assert _at(trial["told"]) < _at(trial["started"]) < _at(trial["resolved"])
