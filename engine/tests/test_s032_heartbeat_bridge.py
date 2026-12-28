"""S-032-8: the receivers bridge takes check-ins and reports them (S-032).

``cloudfall-receivers.py`` runs as its own process, as the unit runs it
(``receivers_bridge.Bridge``), with a configuration that lists the spec's two
heartbeats and no application, so it calls nothing out.
"""

from __future__ import annotations

import datetime as dt
import http.client
import json
import math
import re
import time
import urllib.parse
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from backend_render import BRIDGE, backend_files
from receivers_bridge import Bridge, Reply, call, credentials
from test_s032_heartbeat_render import heartbeats_project

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

HEARTBEATS = ["operator", "crm-agent"]
CONFIG: dict[str, Any] = {
    "environment": "production",
    "servers": ["h1"],
    "applications": {},
    "heartbeats": HEARTBEATS,
}
WITHOUT_HEARTBEATS = {key: CONFIG[key] for key in CONFIG if key != "heartbeats"}
SAMPLE = re.compile(
    r'cloudfall_heartbeat_last_seconds\{heartbeat="([a-z0-9-]+)"\} (\d+)'
)
METRICS_TYPE ="text/plain; version=0.0.4; charset=utf-8"


def _utc(seconds: int) -> str:
    moment = dt.datetime.fromtimestamp(seconds, tz=dt.UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _metrics(bridge: Bridge) -> dict[str, int]:
    """Read ``GET /v1/metrics``: each heartbeat's reported Unix time."""
    address = urllib.parse.urlsplit(bridge.url)
    connection = http.client.HTTPConnection(
        cast("str", address.hostname), address.port, timeout=30
    )
    try:
        connection.request("GET", "/v1/metrics")
        response = connection.getresponse()
        text = response.read().decode("utf-8")
        assert response.status == 200
        assert response.getheader("Content-Type") == METRICS_TYPE
    finally:
        connection.close()
    lines = text.splitlines()
    assert lines[:2] == [
        (
            "# HELP cloudfall_heartbeat_last_seconds"
            " Unix time of the heartbeat's last check-in."
        ),
        "# TYPE cloudfall_heartbeat_last_seconds gauge",
    ]
    samples = [SAMPLE.fullmatch(line) for line in lines[2:]]
    assert all(samples), lines
    return {found[1]: int(found[2]) for found in samples if found is not None}


def _status_heartbeats(bridge: Bridge) -> list[dict[str, str]] | None:
    answer = bridge.get("/v1/status")
    assert answer.status == 200
    return cast("list[dict[str, str]] | None", answer.json().get("heartbeats"))


def _post_without_length(bridge: Bridge, path: str) -> Reply:
    """``POST`` with no body and no ``Content-Length``, as ``curl -X POST`` does."""
    address = urllib.parse.urlsplit(bridge.url)
    connection = http.client.HTTPConnection(
        cast("str", address.hostname), address.port, timeout=30
    )
    try:
        connection.putrequest("POST", path)
        connection.endheaders()
        response = connection.getresponse()
        return Reply(status=response.status, body=response.read())
    finally:
        connection.close()


@pytest.fixture
def bridge(tmp_path: Path) -> Iterator[Bridge]:
    """Start the bridge with the two heartbeats; stop it after the test."""
    started = Bridge(tmp_path, CONFIG, {})
    yield started
    started.stop()


def _between(moment: int, before: float, after: float) -> bool:
    return math.floor(before) <= moment <= after


def _wait_past(moment: int) -> None:
    """Wait until the clock shows a later second than ``moment``."""
    deadline = time.monotonic() + 30
    while int(time.time()) <= moment:
        assert time.monotonic() < deadline, "the clock did not move on"
        time.sleep(0.01)


def test_s032_8_a_check_in_is_answered_204_and_reported_in_metrics_and_status(
    tmp_path: Path,
) -> None:
    bridge = Bridge(tmp_path, CONFIG, {})
    loading = time.time()
    bridge.start()
    loaded = time.time()
    try:
        before = time.time()
        answer = bridge.post("/v1/heartbeat/operator", b"")
        after = time.time()

        assert (answer.status, answer.body) == (204, b"")
        reported = _metrics(bridge)
        assert list(reported) == HEARTBEATS
        assert _between(reported["operator"], before, after)
        # crm-agent never checked in: it reports the bridge's first load of it
        assert _between(reported["crm-agent"], loading, loaded)
        assert _status_heartbeats(bridge) == [
            {"id": "operator", "lastCheckIn": _utc(reported["operator"])},
            {"id": "crm-agent", "lastCheckIn": _utc(reported["crm-agent"])},
        ]
        # A check-in writes no journal line
        assert [line.split()[0] for line in bridge.journal()] == ["listening"]
    finally:
        bridge.stop()


def test_s032_8_a_check_in_needs_no_body_and_ignores_one(bridge: Bridge) -> None:
    bridge.start()

    # As nginx passes on a POST with no body, and with a body read for nothing
    assert _post_without_length(bridge, "/v1/heartbeat/crm-agent").status == 204
    assert bridge.post("/v1/heartbeat/crm-agent", b'{"any": "thing"}').status == 204
    assert bridge.post("/v1/heartbeat/crm-agent", b"not json").status == 204


def test_s032_8_an_undeclared_id_is_404_and_another_method_405(bridge: Bridge) -> None:
    bridge.start()
    reported = _metrics(bridge)

    assert bridge.post("/v1/heartbeat/billing-agent", b"").status == 404
    assert _post_without_length(bridge, "/v1/heartbeat/billing-agent").status == 404
    assert bridge.post("/v1/heartbeat/operator/again", b"").status == 404
    assert bridge.post("/v1/heartbeat/", b"").status == 404
    for method in ("GET", "PUT", "DELETE"):
        assert call(bridge.url, method, "/v1/heartbeat/operator").status == 405, method
    # A POST on the metrics route is no check-in either
    assert bridge.post("/v1/metrics", b"").status == 405
    # None of them was taken as a check-in
    assert _metrics(bridge) == reported
    answer = bridge.post("/v1/heartbeat/billing-agent", b"")
    # The answer repeats nothing the client sent
    assert answer.json() == {"error": "Not Found"}


def test_s032_8_a_restart_reports_the_same_last_check_in(bridge: Bridge) -> None:
    bridge.start()
    loaded = _metrics(bridge)
    # Moments are whole seconds: a check-in in the second of the load would
    # read the same whether the bridge saved it or only the load
    _wait_past(max(loaded.values()))
    assert bridge.post("/v1/heartbeat/operator", b"").status == 204
    reported = _metrics(bridge)
    assert reported["operator"] > loaded["operator"]
    assert reported["crm-agent"] == loaded["crm-agent"]
    status = _status_heartbeats(bridge)
    # A restart in a later second would report another first load, were it to
    # grant a new grace
    _wait_past(reported["operator"])
    bridge.stop()

    bridge.start()

    assert _metrics(bridge) == reported
    assert _status_heartbeats(bridge) == status
    assert bridge.state()["heartbeats"] == {
        heartbeat: _utc(reported[heartbeat]) for heartbeat in sorted(HEARTBEATS)
    }


def test_s032_8_a_state_file_without_heartbeats_loads(bridge: Bridge) -> None:
    """A file written before the bridge knew heartbeats, by the S-030 bridge."""
    stored = {
        "version": 1,
        "receivers": {"crm/incidents": {"opened": [], "keys": {}}},
    }
    (bridge.state_dir / "state.json").write_text(json.dumps(stored), "utf-8")
    loading = time.time()

    bridge.start()

    loaded = time.time()
    reported = _metrics(bridge)
    assert all(_between(each, loading, loaded) for each in reported.values())
    assert set(bridge.state()) == {"version", "receivers", "heartbeats"}


def test_s032_8_a_heartbeat_no_longer_declared_is_forgotten(tmp_path: Path) -> None:
    (tmp_path / "first").mkdir()
    (tmp_path / "later").mkdir()
    first = Bridge(tmp_path / "first", CONFIG, {})
    first.start()
    try:
        assert first.post("/v1/heartbeat/operator", b"").status == 204
    finally:
        first.stop()
    stored = first.state()
    stored["heartbeats"]["billing-agent"] = "2026-12-05T10:00:00Z"
    later = Bridge(tmp_path / "later", {**CONFIG, "heartbeats": ["operator"]}, {})
    (later.state_dir / "state.json").write_text(json.dumps(stored), "utf-8")

    later.start()
    try:
        assert list(_metrics(later)) == ["operator"]
        assert _metrics(later)["operator"] == _metrics_of(stored, "operator")
        assert later.state()["heartbeats"] == {
            "operator": stored["heartbeats"]["operator"]
        }
    finally:
        later.stop()


def _metrics_of(stored: dict[str, Any], heartbeat: str) -> int:
    return int(dt.datetime.fromisoformat(stored["heartbeats"][heartbeat]).timestamp())


def test_s032_8_without_heartbeats_the_bridge_takes_no_check_in(tmp_path: Path) -> None:
    bridge = Bridge(tmp_path, WITHOUT_HEARTBEATS, {})
    bridge.start()
    try:
        assert bridge.post("/v1/heartbeat/operator", b"").status == 404
        assert _metrics(bridge) == {}
        status = bridge.get("/v1/status").json()
        assert set(status) == {"configSha256", "receivers"}
        # The state file has the form it had before heartbeats
        assert set(bridge.state()) == {"version", "receivers"}
    finally:
        bridge.stop()


@pytest.mark.parametrize(
    "heartbeats",
    [[], ["operator", "operator"], ["Operator"], "operator", [7]],
)
def test_s032_8_a_configuration_with_unusable_heartbeats_is_refused(
    tmp_path: Path, heartbeats: object
) -> None:
    refused = Bridge(tmp_path, {**CONFIG, "heartbeats": heartbeats}, {}).run_to_exit()

    assert refused.returncode == 2
    assert refused.stderr.startswith("cloudfall-receivers: configuration: heartbeats")


@pytest.mark.parametrize(
    "heartbeats",
    [[], {"operator": "yesterday"}, {"Operator": "2026-12-05T10:00:00Z"}],
)
def test_s032_8_a_state_file_with_unreadable_heartbeats_is_refused(
    tmp_path: Path, heartbeats: object
) -> None:
    bridge = Bridge(tmp_path, CONFIG, {})
    stored = {"version": 1, "receivers": {}, "heartbeats": heartbeats}
    (bridge.state_dir / "state.json").write_text(json.dumps(stored), "utf-8")

    refused = bridge.run_to_exit()

    assert refused.returncode == 3
    assert "state.json is malformed" in refused.stderr


def test_s032_5_the_bridge_starts_on_the_configuration_the_role_renders(
    tmp_path: Path,
) -> None:
    rendered = yaml.safe_load(backend_files(heartbeats_project(tmp_path / "p"))[BRIDGE])
    (tmp_path / "bridge").mkdir()
    bridge = Bridge(tmp_path / "bridge", rendered, credentials(rendered))
    bridge.start()
    try:
        assert list(_metrics(bridge)) == HEARTBEATS
        assert bridge.post("/v1/heartbeat/crm-agent", b"").status == 204
        assert bridge.get("/v1/status").json()["configSha256"] == bridge.digest
    finally:
        bridge.stop()
