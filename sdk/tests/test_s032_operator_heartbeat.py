"""S-032: the operator checks in for its heartbeat after each round.

The gateway's check-in route is a contract here: the bridge and the
gateway's nginx route are other parts of the spec. ``operator run`` runs
against a local stand-in for the gateway that asks for the operator's client
certificate, serves the alerts and the wake route, and records every
check-in.
"""

from __future__ import annotations

import itertools
import json
import ssl
import threading
import time
from dataclasses import dataclass, field
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, cast
from urllib.parse import parse_qs, urlsplit

import pytest
from cloudfall.cli import main
from cloudfall.domain import ResourceId
from cloudfall.operator import (
    ERROR_HEARTBEAT_PERIOD_SHORT,
    ERROR_HEARTBEAT_UNAVAILABLE,
    ERROR_HEARTBEAT_UNDECLARED,
    AutonomyReport,
    CheckIn,
    GatewayAlertFeed,
    GatewayHeartbeat,
    HeartbeatCheckInError,
    OperatorAlert,
    OperatorError,
    PassKind,
    ProposalStore,
    declared_heartbeat,
    gateway_heartbeat,
    watch,
)
from cloudfall.validation import SchemaCatalog
from examples_project import copy_examples
from gateway_material import Material, issue_material, server_context
from receivers_project import BRIDGE, SCHEMAS, declare_in_alerting, inventory_of

if TYPE_CHECKING:
    import socket
    import socketserver
    from collections.abc import Callable, Iterator
    from pathlib import Path

    type _Serve = Callable[[_Gateway], _Gateway]

HEARTBEATS = """    heartbeats:
      - id: operator
        periodSeconds: 300
      - id: crm-agent
        periodSeconds: 900
"""
_NO_ALERTS = json.dumps({"status": "success", "data": {"alerts": []}})
_UNREADABLE_ALERTS = "the stand-in ends the run here"
_WARNING = "OPERATOR_HEARTBEAT_UNAVAILABLE"
_CHECKED_IN = 204
_DROPPED = 0
"""A check-in answer that closes the connection without a status."""


@pytest.fixture(scope="module")
def material(tmp_path_factory: pytest.TempPathFactory) -> Material:
    return issue_material(tmp_path_factory.mktemp("gateway-material"))


def _project(tmp_path: Path) -> Path:
    """Copy the examples; declare a bridge and the heartbeats of ``HEARTBEATS``."""
    declared = copy_examples(tmp_path / "config")
    declare_in_alerting(declared, BRIDGE + HEARTBEATS)
    return declared


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return _project(tmp_path)


# A local stand-in for the gateway


@dataclass(frozen=True)
class _CheckInSeen:
    """One check-in the stand-in got."""

    method: str
    path: str
    client: str
    rounds_before: int


@dataclass
class _Gateway:
    """What the stand-in serves, and what it was asked.

    ``alerts`` are the alerts route's answers in turn, the last one repeated.
    The wake route holds an ask and moves its sequence shortly after, so the
    next round starts at once rather than an interval later. ``check_ins``
    are the check-in route's statuses in turn, ``_DROPPED`` closing the
    connection instead, and ``204`` once the list ran out.
    """

    alerts: list[str]
    check_ins: list[int] = field(default_factory=list)
    port: int = 0
    sequence: int = 0
    fetched: int = 0
    asked: int = 0
    seen: list[_CheckInSeen] = field(default_factory=list)
    changed: threading.Condition = field(default_factory=threading.Condition)

    @property
    def alerts_url(self) -> str:
        return f"https://127.0.0.1:{self.port}/api/v1/alerts"

    @property
    def requests(self) -> int:
        return self.fetched + self.asked + len(self.seen)

    def next_alerts(self) -> str:
        with self.changed:
            self.fetched += 1
            return self.alerts[min(self.fetched, len(self.alerts)) - 1]

    def move(self) -> None:
        with self.changed:
            self.sequence += 1
            self.changed.notify_all()

    def held(self, after: int) -> int:
        with self.changed:
            self.asked += 1
            if self.sequence <= after:
                threading.Timer(0.1, self.move).start()
            self.changed.wait_for(lambda: self.sequence > after, timeout=55.0)
            return self.sequence

    def checked_in(self, method: str, path: str, client: str) -> int:
        with self.changed:
            self.seen.append(_CheckInSeen(method, path, client, self.fetched))
            index = len(self.seen) - 1
            return self.check_ins[index] if index < len(self.check_ins) else 204


def _client_name(peer: object) -> str:
    """Return the common name of the client certificate the stand-in verified."""
    assert isinstance(peer, dict)
    subject = cast("tuple[tuple[tuple[str, str], ...], ...]", peer["subject"])
    names = [value for rdn in subject for key, value in rdn if key == "commonName"]
    return names[0]


class _GatewayHandler(BaseHTTPRequestHandler):
    """Answers one request to a stand-in gateway."""

    def __init__(
        self,
        gateway: _Gateway,
        request: socket.socket,
        client_address: tuple[str, int],
        server: socketserver.BaseServer,
    ) -> None:
        self.gateway = gateway
        super().__init__(request, client_address, server)

    def do_GET(self) -> None:
        target = urlsplit(self.path)
        if target.path == "/api/v1/alerts":
            self._answer(200, self.gateway.next_alerts())
        elif target.path == "/api/v1/alerts/wait":
            after = int(parse_qs(target.query)["after"][0])
            self._answer(200, json.dumps({"sequence": self.gateway.held(after)}))
        else:
            self._answer(404, "not found")

    def do_POST(self) -> None:
        connection = self.connection
        assert isinstance(connection, ssl.SSLSocket)
        peer = connection.getpeercert()
        status = self.gateway.checked_in("POST", self.path, _client_name(peer))
        if status == _DROPPED:
            self.close_connection = True
            return
        if status == _CHECKED_IN:
            self.send_response(status)
            self.end_headers()
            return
        self._answer(status, "unavailable")

    def _answer(self, status: int, body: str) -> None:
        payload = body.encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except OSError:
            # The operator ended a held ask itself: nobody reads the answer.
            self.close_connection = True

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Keep the stand-in off the test's stderr."""


@pytest.fixture
def serve(material: Material) -> Iterator[_Serve]:
    """Start stand-in gateways that ask for the operator's client certificate."""
    servers: list[tuple[ThreadingHTTPServer, _Gateway]] = []

    def start(gateway: _Gateway) -> _Gateway:
        server = ThreadingHTTPServer(
            ("127.0.0.1", 0), partial(_GatewayHandler, gateway)
        )
        server.socket = server_context(material).wrap_socket(
            server.socket, server_side=True
        )
        gateway.port = server.server_address[1]
        threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        servers.append((server, gateway))
        return gateway

    yield start
    for server, gateway in servers:
        with gateway.changed:
            # Release every ask still held, so no handler outlives the test.
            gateway.sequence += 1_000_000
            gateway.changed.notify_all()
        server.shutdown()
        server.server_close()


def _operator_run(
    project: Path,
    tmp_path: Path,
    gateway: _Gateway,
    material: Material,
    *flags: str,
) -> list[str]:
    return [
        "operator",
        "run",
        *("--project", str(project), "--schemas", str(SCHEMAS)),
        *("--proposals", str(tmp_path / "proposals")),
        *("--gateway-url", gateway.alerts_url),
        *("--gateway-ca", str(material.ca)),
        *("--gateway-cert", str(material.certificate)),
        *("--gateway-key", str(material.key)),
        *flags,
    ]


def _alert_passes(out: str) -> list[dict[str, object]]:
    lines = [json.loads(line) for line in out.splitlines()]
    return [line for line in lines if line.get("pass") == PassKind.ALERTS.value]


def _warnings(err: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in err.splitlines() if _WARNING in line]


# S-032-10: one check-in after each round, with the feed's client certificate


def test_s032_10_operator_run_checks_in_after_each_round_with_the_feed_certificate(
    project: Path,
    tmp_path: Path,
    material: Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # The third round's unreadable alerts end the run, which would otherwise
    # watch until stopped; that round checks in no more.
    gateway = serve(_Gateway(alerts=[_NO_ALERTS, _NO_ALERTS, _UNREADABLE_ALERTS]))
    started = time.monotonic()

    exit_code = main(
        _operator_run(
            project,
            tmp_path,
            gateway,
            material,
            *("--interval", "60", "--heartbeat", "operator"),
        )
    )

    captured = capsys.readouterr()
    assert exit_code == 1
    assert len(_alert_passes(captured.out)) == 2
    assert time.monotonic() - started < 60.0
    assert gateway.fetched == 3
    # One POST to the heartbeat's route after each round, before the next one,
    # with the client certificate the alerts are read with.
    assert gateway.seen == [
        _CheckInSeen("POST", "/api/v1/heartbeats/operator", "operator", 1),
        _CheckInSeen("POST", "/api/v1/heartbeats/operator", "operator", 2),
    ]
    assert _warnings(captured.err) == []


def test_s032_10_a_failing_check_in_warns_once_per_outage_and_the_rounds_go_on(
    project: Path,
    tmp_path: Path,
    material: Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Two outages: a 503 and then a dropped connection, a check-in that gets
    # through, and then a 500.
    gateway = serve(
        _Gateway(
            alerts=[*[_NO_ALERTS] * 5, _UNREADABLE_ALERTS],
            check_ins=[503, _DROPPED, 204, 500, 500],
        )
    )

    exit_code = main(
        _operator_run(
            project,
            tmp_path,
            gateway,
            material,
            *("--interval", "60", "--heartbeat", "operator"),
        )
    )

    captured = capsys.readouterr()
    # Every round ran and reported as without the heartbeat: the run ends on
    # the sixth round's alerts, not on a check-in.
    assert exit_code == 1
    passes = _alert_passes(captured.out)
    assert len(passes) == 5
    assert all(line["status"] == "ok" for line in passes)
    assert [seen.rounds_before for seen in gateway.seen] == [1, 2, 3, 4, 5]
    # One warning per outage, naming the status, on stderr.
    warnings = _warnings(captured.err)
    assert [warning["code"] for warning in warnings] == [_WARNING, _WARNING]
    assert [warning["context"] for warning in warnings] == [
        {"reason": ERROR_HEARTBEAT_UNAVAILABLE},
        {"reason": ERROR_HEARTBEAT_UNAVAILABLE},
    ]
    assert "503" in str(warnings[0]["message"])
    assert "500" in str(warnings[1]["message"])


@pytest.mark.parametrize(
    ("alerts_suffix", "heartbeat_suffix"),
    [
        ("", "/heartbeats/operator"),
        ("/", "/heartbeats/operator"),
        ("?tenant=a", "/heartbeats/operator?tenant=a"),
    ],
    ids=["plain", "trailing-slash", "query"],
)
def test_s032_10_the_check_in_route_is_built_from_the_alerts_url_with_its_material(
    alerts_suffix: str, heartbeat_suffix: str, material: Material
) -> None:
    feed = GatewayAlertFeed(
        url=f"https://logs.example.com:8443/api/v1/alerts{alerts_suffix}",
        ca_path=material.ca,
        certificate_path=material.certificate,
        key_path=material.key,
    )

    assert gateway_heartbeat(feed, ResourceId("operator")) == GatewayHeartbeat(
        url=f"https://logs.example.com:8443/api/v1{heartbeat_suffix}",
        ca_path=material.ca,
        certificate_path=material.certificate,
        key_path=material.key,
    )


def test_s032_10_a_check_in_that_cannot_be_reached_is_a_failed_check_in(
    material: Material,
) -> None:
    # Nothing listens on the discard port of this machine.
    route = GatewayHeartbeat(
        url="https://127.0.0.1:9/api/v1/heartbeats/operator",
        ca_path=material.ca,
        certificate_path=material.certificate,
        key_path=material.key,
    )

    with pytest.raises(HeartbeatCheckInError) as caught:
        route.check_in()

    assert caught.value.code == ERROR_HEARTBEAT_UNAVAILABLE
    assert "unreachable" in caught.value.message


@dataclass
class _ScriptedRoute:
    """A check-in route that fails where ``failing`` says, by check-in."""

    failing: list[bool]
    events: list[str]

    def check_in(self) -> None:
        index = self.events.count("check-in")
        self.events.append("check-in")
        if self.failing[index]:
            raise HeartbeatCheckInError(ERROR_HEARTBEAT_UNAVAILABLE, "answered 503")


@dataclass
class _ScriptedFeed:
    events: list[str]

    def fetch(self) -> tuple[OperatorAlert, ...]:
        self.events.append("alerts")
        return ()


def test_s032_10_the_watch_checks_in_after_a_rounds_last_pass(
    project: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    warned: list[HeartbeatCheckInError] = []

    def autonomy() -> AutonomyReport:
        events.append("autonomy")
        return AutonomyReport(executed=(), withheld=())

    passes = watch(
        _ScriptedFeed(events),
        inventory_of(project),
        ProposalStore(directory=tmp_path / "proposals", catalog=SchemaCatalog(SCHEMAS)),
        drift=None,
        autonomy=autonomy,
        interval_seconds=60.0,
        sleep=lambda _seconds: None,
        heartbeat=CheckIn(
            _ScriptedRoute([True, True, False, True], events), warned.append
        ),
    )
    reports = list(itertools.islice(passes, 9))

    # The check-in after the fourth round is not reached: nothing asked for it.
    assert [report.kind for report in reports] == [
        PassKind.ALERTS,
        PassKind.AUTONOMY,
    ] * 4 + [PassKind.ALERTS]
    assert events == [
        *["alerts", "autonomy", "check-in"] * 4,
        "alerts",
    ]
    # Two outages, one warning each.
    assert len(warned) == 2


# S-032-11: refused before the first round, with no request sent


def test_s032_11_heartbeat_without_an_interval_is_a_usage_error(
    project: Path,
    tmp_path: Path,
    material: Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gateway = serve(_Gateway(alerts=[_NO_ALERTS]))

    exit_code = main(
        _operator_run(
            project, tmp_path, gateway, material, *("--heartbeat", "operator")
        )
    )

    captured = capsys.readouterr()
    document = json.loads(captured.out.splitlines()[-1])
    assert exit_code == 2
    assert "--heartbeat needs --interval" in document["error"]["message"]
    assert _alert_passes(captured.out) == []
    assert gateway.requests == 0


@dataclass(frozen=True)
class _Refusal:
    """The heartbeat and interval asked for, and the refusal's code."""

    heartbeat: str
    interval: str
    code: str


@pytest.mark.parametrize(
    "refusal",
    [
        # A heartbeat the stack does not declare.
        _Refusal("watcher", "60", ERROR_HEARTBEAT_UNDECLARED),
        # An interval above the heartbeat's periodSeconds of 300.
        _Refusal("operator", "600", ERROR_HEARTBEAT_PERIOD_SHORT),
    ],
    ids=["undeclared", "period-short"],
)
def test_s032_11_a_heartbeat_the_operator_cannot_keep_exits_precondition(
    refusal: _Refusal,
    tmp_path: Path,
    material: Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gateway = serve(_Gateway(alerts=[_NO_ALERTS]))

    exit_code = main(
        _operator_run(
            _project(tmp_path),
            tmp_path,
            gateway,
            material,
            *("--interval", refusal.interval, "--heartbeat", refusal.heartbeat),
        )
    )

    captured = capsys.readouterr()
    document = json.loads(captured.out.splitlines()[-1])
    assert exit_code != 0
    assert document["error"]["code"] == "PRECONDITION"
    assert document["error"]["context"]["code"] == refusal.code
    assert _alert_passes(captured.out) == []
    assert gateway.requests == 0
    assert not (tmp_path / "proposals").exists()


def test_s032_11_a_stack_without_heartbeats_declares_none(tmp_path: Path) -> None:
    # The examples declare no heartbeats; the stack is the one checked even
    # when the alerts are read from another URL.
    examples = copy_examples(tmp_path / "config")

    with pytest.raises(OperatorError) as caught:
        declared_heartbeat(inventory_of(examples), ResourceId("operator"), 60.0)

    assert caught.value.code == ERROR_HEARTBEAT_UNDECLARED


def test_s032_11_an_interval_equal_to_the_period_is_kept(project: Path) -> None:
    heartbeat = declared_heartbeat(
        inventory_of(project), ResourceId("operator"), 300.0
    )

    assert heartbeat.period_seconds.value == 300
