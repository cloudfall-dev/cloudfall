"""S-030: the operator is woken through the gateway's wait route between rounds.

The route is a contract here: the bridge and the gateway's nginx route are
other parts of the spec. ``watch`` is proven against a scripted route on a
clock the test moves, and the real client and ``operator run`` against a
local stand-in for the gateway that asks for the same client certificate.
"""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import itertools
import json
import ssl
import threading
import time
from dataclasses import dataclass, field
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, cast
from urllib.parse import parse_qs, urlsplit

import jsonschema
import pytest
from cloudfall.cli import main
from cloudfall.commands import snake_case_keys
from cloudfall.domain import ResourceId
from cloudfall.inventory import PlatformInventory
from cloudfall.operator import (
    ERROR_GATEWAY_MATERIAL_INVALID,
    ERROR_WAKE_ROUTE_MISSING,
    ERROR_WAKE_ROUTE_UNAVAILABLE,
    AutonomyReport,
    GatewayAlertFeed,
    GatewayWakeRoute,
    ManualDrift,
    ManualRepair,
    OperatorAlert,
    OperatorError,
    PassKind,
    PassReport,
    ProposalStore,
    RunReport,
    Wake,
    WakeRouteError,
    WakeSequence,
    gateway_wake_route,
    parse_wake_answer,
    watch,
)
from cloudfall.record_files import UnreadableRecord
from cloudfall.validation import SchemaCatalog, validate_config
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

if TYPE_CHECKING:
    import socket
    import socketserver
    from collections.abc import Callable, Iterator

    type _Serve = Callable[[_Gateway], _Gateway]

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
EXAMPLES = ROOT / "config" / "examples"

_NO_ALERTS = json.dumps({"status": "success", "data": {"alerts": []}})
_UNREADABLE_ALERTS = "the stand-in ends the run here"
_WARNING = "OPERATOR_WAKE_UNAVAILABLE"


# A clock the test moves, and a route scripted on it


@dataclass
class _Timeline:
    """A clock that only a sleep, a round or a held ask moves."""

    now: float = 0.0
    slept: list[float] = field(default_factory=list)

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        assert seconds > 0
        self.slept.append(seconds)
        self.now += seconds


@dataclass
class _TimedFeed:
    """An alert feed with nothing firing; a round takes ``round_seconds``."""

    timeline: _Timeline
    round_seconds: float = 0.0
    started: list[float] = field(default_factory=list)

    def fetch(self) -> tuple[OperatorAlert, ...]:
        self.started.append(self.timeline.now)
        self.timeline.now += self.round_seconds
        return ()


@dataclass(frozen=True)
class _Ask:
    """One ask the loop made of the route."""

    at: float
    after: int | None
    patience_seconds: float


@dataclass
class _ScriptedRoute:
    """A wait route whose sequence changes at scripted moments.

    ``moves`` maps a moment of the timeline to the sequence from then on.
    An ask is held as the contract says: until the sequence differs, for
    ``hold_seconds``, or for the caller's patience. Between ``down`` moments
    the route gives no answer, ``missing`` is a gateway without it, and a
    ``restless`` route has counted one more notification at every ask.
    """

    start: int = 0
    moves: dict[float, int] = field(default_factory=dict)
    hold_seconds: float = 55.0
    down: tuple[tuple[float, float], ...] = ()
    missing: bool = False
    restless: bool = False
    timeline: _Timeline = field(default_factory=_Timeline)
    asks: list[_Ask] = field(default_factory=list)

    def _sequence(self) -> WakeSequence:
        if self.restless:
            return WakeSequence(len(self.asks))
        value = self.start
        for moment, sequence in sorted(self.moves.items()):
            if moment <= self.timeline.now:
                value = sequence
        return WakeSequence(value)

    def wait(self, after: WakeSequence | None, patience_seconds: float) -> WakeSequence:
        now = self.timeline.now
        self.asks.append(
            _Ask(now, None if after is None else after.value, patience_seconds)
        )
        if self.missing:
            raise WakeRouteError(ERROR_WAKE_ROUTE_MISSING, "no wake route (404)")
        if any(start <= now < end for start, end in self.down):
            raise WakeRouteError(ERROR_WAKE_ROUTE_UNAVAILABLE, "wake route unreachable")
        if after is None or self._sequence() != after:
            return self._sequence()
        released = now + min(self.hold_seconds, patience_seconds)
        moved = [moment for moment in self.moves if now < moment <= released]
        self.timeline.now = min(moved, default=released)
        return self._sequence()


def _inventory() -> PlatformInventory:
    return PlatformInventory.from_state(validate_config(EXAMPLES, SCHEMAS))


def _store(tmp_path: Path) -> ProposalStore:
    return ProposalStore(
        directory=tmp_path / "proposals", catalog=SchemaCatalog(SCHEMAS)
    )


@dataclass
class _Loop:
    """A watch loop on a moved clock, with the route it waits on."""

    route: _ScriptedRoute
    feed: _TimedFeed
    warnings: list[WakeRouteError] = field(default_factory=list)

    @property
    def timeline(self) -> _Timeline:
        return self.route.timeline

    def round_starts(
        self, tmp_path: Path, rounds: int, *, interval_seconds: float | None = 300.0
    ) -> list[float]:
        """Run ``rounds`` rounds and return when each of them started."""
        passes = watch(
            self.feed,
            _inventory(),
            _store(tmp_path),
            drift=None,
            autonomy=None,
            interval_seconds=interval_seconds,
            clock=self.timeline.clock,
            sleep=self.timeline.sleep,
            wake=Wake(self.route, self.warnings.append),
        )
        kinds = [report.kind for report in itertools.islice(passes, rounds)]
        assert set(kinds) <= {PassKind.ALERTS}
        return self.feed.started


def _loop(route: _ScriptedRoute, round_seconds: float = 0.0) -> _Loop:
    return _Loop(route, _TimedFeed(route.timeline, round_seconds))


# S-030-18: woken by a moved sequence, a round every interval otherwise


def test_s030_18_a_moved_sequence_starts_the_next_round_at_once(
    tmp_path: Path,
) -> None:
    loop = _loop(_ScriptedRoute(moves={100.0: 1}), round_seconds=2.0)

    starts = loop.round_starts(tmp_path, 3)

    # The second round starts when the sequence moves, the third an interval
    # after the second one ended: the interval is measured from a round's end.
    assert starts == [0.0, 100.0, 402.0]
    assert starts[1] - 100.0 < 10.0
    assert loop.warnings == []


def test_s030_18_without_a_movement_a_round_runs_every_interval(
    tmp_path: Path,
) -> None:
    loop = _loop(_ScriptedRoute(), round_seconds=2.0)

    starts = loop.round_starts(tmp_path, 4)

    assert starts == [0.0, 302.0, 604.0, 906.0]
    # One short ask before the first round learns the sequence; no ask
    # between rounds outlasts the interval.
    assert loop.route.asks[0] == _Ask(at=0.0, after=None, patience_seconds=5.0)
    assert all(ask.after == 0 for ask in loop.route.asks[1:])
    ends = [start + 2.0 for start in starts]
    for ask in loop.route.asks[1:]:
        ended = max(end for end in ends if end <= ask.at)
        assert ask.at + ask.patience_seconds <= ended + 300.0
    assert loop.warnings == []


def test_s030_18_a_movement_during_a_round_starts_exactly_one_more_round(
    tmp_path: Path,
) -> None:
    # The second round runs from 320 to 340, and two notifications arrive in it.
    loop = _loop(_ScriptedRoute(moves={325.0: 1, 330.0: 2}), round_seconds=20.0)

    starts = loop.round_starts(tmp_path, 4)

    # One more round right after it, then the interval again: rounds never
    # overlap, and two movements in one round are one wake.
    assert starts == [0.0, 320.0, 341.0, 661.0]


def test_s030_18_a_movement_during_the_first_round_starts_one_more_round(
    tmp_path: Path,
) -> None:
    # The first round runs from 0 to 20, and a notification arrives in it.
    loop = _loop(_ScriptedRoute(moves={5.0: 1}), round_seconds=20.0)

    starts = loop.round_starts(tmp_path, 3)

    # The sequence was learnt before the first round, so the first ask after
    # it sees the movement: the second round does not wait an interval.
    assert starts == [0.0, 21.0, 341.0]
    assert [ask.after for ask in loop.route.asks[:2]] == [None, 0]
    assert loop.route.asks[0].at == 0.0


def test_s030_18_the_first_answer_is_no_wake_and_a_restarted_bridge_is_one(
    tmp_path: Path,
) -> None:
    # The route already counted 7 when the operator started; its bridge
    # restarts at 150 and counts from 0 again.
    loop = _loop(_ScriptedRoute(start=7, moves={150.0: 0}))

    starts = loop.round_starts(tmp_path, 3)

    assert starts == [0.0, 150.0, 450.0]
    assert [ask.after for ask in loop.route.asks[:2]] == [None, 7]
    assert loop.route.asks[-1].after == 0


def test_s030_18_a_route_that_answers_at_once_is_not_asked_in_a_spin(
    tmp_path: Path,
) -> None:
    loop = _loop(_ScriptedRoute(hold_seconds=0.0))

    starts = loop.round_starts(tmp_path, 2, interval_seconds=30.0)

    # Nothing moved, so the round still waits its interval, and a route that
    # holds no ask is asked once a second at most.
    assert starts == [0.0, 30.0]
    assert len(loop.route.asks) <= 31
    moments = [ask.at for ask in loop.route.asks[1:]]
    assert all(later - earlier >= 1.0 for earlier, later in itertools.pairwise(moments))


def test_s030_18_a_route_that_always_moves_does_not_run_rounds_back_to_back(
    tmp_path: Path,
) -> None:
    loop = _loop(_ScriptedRoute(restless=True))

    starts = loop.round_starts(tmp_path, 6)

    # Every ask is a wake, and a woken round still starts no sooner than a
    # second after the round before it ended.
    assert starts == [0.0, 1.0, 2.0, 3.0, 4.0, 5.0]


# S-030-19: a gateway without the route, or one that cannot be reached


def test_s030_19_a_route_that_answers_404_warns_once_and_is_not_asked_again(
    tmp_path: Path,
) -> None:
    loop = _loop(_ScriptedRoute(missing=True))

    starts = loop.round_starts(tmp_path, 4)

    assert starts == [0.0, 300.0, 600.0, 900.0]
    assert loop.timeline.slept == [300.0, 300.0, 300.0]
    assert [warning.code for warning in loop.warnings] == [ERROR_WAKE_ROUTE_MISSING]
    assert len(loop.route.asks) == 1


def test_s030_19_an_unreachable_route_warns_once_an_outage_and_is_asked_again(
    tmp_path: Path,
) -> None:
    # Two outages with a working route between them, and a notification the
    # route counted while it worked.
    loop = _loop(
        _ScriptedRoute(down=((0.0, 700.0), (1100.0, 1700.0)), moves={1000.0: 1})
    )

    starts = loop.round_starts(tmp_path, 7)

    # Rounds every interval through an outage, and a woken round between them.
    assert starts == [0.0, 300.0, 600.0, 900.0, 1000.0, 1300.0, 1600.0]
    assert [warning.code for warning in loop.warnings] == [
        ERROR_WAKE_ROUTE_UNAVAILABLE,
        ERROR_WAKE_ROUTE_UNAVAILABLE,
    ]
    # The ask before the first round fails too. Each round of an outage then
    # asks once, for the sequence it never learnt, and sleeps the interval.
    assert [ask.at for ask in loop.route.asks[:4]] == [0.0, 0.0, 300.0, 600.0]
    assert all(ask.after is None for ask in loop.route.asks[:4])
    assert loop.timeline.slept[:3] == [300.0, 300.0, 300.0]


def test_s030_19_without_an_interval_the_route_is_never_asked(tmp_path: Path) -> None:
    loop = _loop(_ScriptedRoute())

    starts = loop.round_starts(tmp_path, 5, interval_seconds=None)

    assert starts == [0.0]
    assert loop.route.asks == []
    assert loop.timeline.slept == []


# A local stand-in for the gateway: the alerts route and the wait route


@dataclass(frozen=True)
class _Material:
    """The files of one CA, a gateway certificate and an operator certificate."""

    ca: Path
    certificate: Path
    key: Path
    gateway_certificate: Path
    gateway_key: Path


def _issue(
    name: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None,
) -> x509.Certificate:
    now = dt.datetime.now(dt.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    public = key.public_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if issuer is None else issuer[0].subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                public if issuer is None else issuer[1].public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=issuer is None,
                crl_sign=issuer is None,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if issuer is not None:
        address = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
        builder = builder.add_extension(
            x509.SubjectAlternativeName([address]), critical=False
        )
    return builder.sign(key if issuer is None else issuer[1], hashes.SHA256())


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> Path:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


def _write_certificate(path: Path, certificate: x509.Certificate) -> Path:
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return path


@pytest.fixture(scope="module")
def material(tmp_path_factory: pytest.TempPathFactory) -> _Material:
    directory = tmp_path_factory.mktemp("gateway-material")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _issue("stand-in ca", ca_key, None)
    gateway_key = ec.generate_private_key(ec.SECP256R1())
    operator_key = ec.generate_private_key(ec.SECP256R1())
    return _Material(
        ca=_write_certificate(directory / "ca.pem", ca),
        certificate=_write_certificate(
            directory / "operator.pem", _issue("operator", operator_key, (ca, ca_key))
        ),
        key=_write_key(directory / "operator.key", operator_key),
        gateway_certificate=_write_certificate(
            directory / "gateway.pem", _issue("gateway", gateway_key, (ca, ca_key))
        ),
        gateway_key=_write_key(directory / "gateway.key", gateway_key),
    )


@dataclass
class _Gateway:
    """What the stand-in serves, and what it was asked.

    ``wait`` is what the wait route does: ``serve`` holds an ask as the
    bridge would, ``missing`` answers 404 as a gateway without a bridge,
    ``dropped`` closes the connection, and anything else is sent as the
    answer. With ``moves_when_held`` the sequence moves shortly after an
    ask starts being held, as an alert notification would move it.
    """

    alerts: list[str]
    wait: str = "serve"
    hold_seconds: float = 55.0
    moves_when_held: bool = False
    port: int = 0
    sequence: int = 0
    fetched: list[float] = field(default_factory=list)
    asked: list[str] = field(default_factory=list)
    moved_at: list[float] = field(default_factory=list)
    changed: threading.Condition = field(default_factory=threading.Condition)

    @property
    def alerts_url(self) -> str:
        return f"https://127.0.0.1:{self.port}/api/v1/alerts"

    def move(self) -> None:
        with self.changed:
            self.sequence += 1
            self.moved_at.append(time.monotonic())
            self.changed.notify_all()

    def next_alerts(self) -> str:
        with self.changed:
            self.fetched.append(time.monotonic())
            return self.alerts[min(len(self.fetched), len(self.alerts)) - 1]

    def held(self, after: int) -> int:
        """Answer an ask as the bridge does: when the sequence is past ``after``."""
        with self.changed:
            if self.moves_when_held and self.sequence <= after:
                threading.Timer(0.2, self.move).start()
            self.changed.wait_for(
                lambda: self.sequence > after, timeout=self.hold_seconds
            )
            return self.sequence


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
        elif target.path != "/api/v1/alerts/wait":
            self._answer(404, "not found")
        else:
            with self.gateway.changed:
                self.gateway.asked.append(target.query)
            self._wait(int(parse_qs(target.query)["after"][0]))

    def _wait(self, after: int) -> None:
        wait = self.gateway.wait
        if wait == "serve":
            self._answer(200, json.dumps({"sequence": self.gateway.held(after)}))
        elif wait == "missing":
            self._answer(404, "not found")
        elif wait == "dropped":
            self.close_connection = True
        else:
            self._answer(200, wait)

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
def serve(material: _Material) -> Iterator[_Serve]:
    """Start stand-in gateways that ask for the operator's client certificate."""
    servers: list[tuple[ThreadingHTTPServer, _Gateway]] = []

    def start(gateway: _Gateway) -> _Gateway:
        handler = partial(_GatewayHandler, gateway)
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(material.gateway_certificate, material.gateway_key)
        context.load_verify_locations(material.ca)
        context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)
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
            gateway.hold_seconds = 0.0
            gateway.sequence += 1_000_000
            gateway.changed.notify_all()
        server.shutdown()
        server.server_close()


def _route(
    gateway: _Gateway, material: _Material, **options: float
) -> GatewayWakeRoute:
    return GatewayWakeRoute(
        url=f"{gateway.alerts_url}/wait",
        ca_path=material.ca,
        certificate_path=material.certificate,
        key_path=material.key,
        **options,
    )


# The real client against the stand-in


def test_s030_18_the_wait_route_is_the_alerts_url_plus_wait_with_its_material(
    material: _Material, serve: _Serve
) -> None:
    gateway = serve(_Gateway(alerts=[_NO_ALERTS], moves_when_held=True))
    feed = GatewayAlertFeed(
        url=gateway.alerts_url,
        ca_path=material.ca,
        certificate_path=material.certificate,
        key_path=material.key,
    )
    route = gateway_wake_route(feed)

    assert route == _route(gateway, material)
    # Without a sequence the route is asked for its current one, at once.
    known = route.wait(None, 5.0)
    assert known == WakeSequence(0)
    # With one, the ask is held until the sequence moves.
    asked = time.monotonic()
    moved = route.wait(known, 30.0)

    assert moved == WakeSequence(1)
    assert time.monotonic() - asked < 10.0
    assert gateway.asked == ["after=-1", "after=0"]
    assert feed.fetch() == ()


@pytest.mark.parametrize(
    ("alerts_suffix", "wait_suffix", "asked"),
    [
        ("/", "/wait", "after=-1"),
        ("?tenant=a", "/wait?tenant=a", "tenant=a&after=-1"),
        ("/?tenant=a", "/wait?tenant=a", "tenant=a&after=-1"),
    ],
    ids=["trailing-slash", "query", "trailing-slash-and-query"],
)
def test_s030_18_the_wait_url_is_built_from_the_parsed_alerts_url(
    alerts_suffix: str,
    wait_suffix: str,
    asked: str,
    material: _Material,
    serve: _Serve,
) -> None:
    gateway = serve(_Gateway(alerts=[_NO_ALERTS]))
    feed = GatewayAlertFeed(
        url=f"{gateway.alerts_url}{alerts_suffix}",
        ca_path=material.ca,
        certificate_path=material.certificate,
        key_path=material.key,
    )

    route = gateway_wake_route(feed)

    # `/wait` joins the path, never the query, and `after` joins the query.
    assert route.url == f"{gateway.alerts_url}{wait_suffix}"
    assert route.wait(None, 5.0) == WakeSequence(0)
    assert gateway.asked == [asked]


def test_s030_18_an_ask_cut_short_of_the_hold_means_nothing_moved(
    material: _Material, serve: _Serve
) -> None:
    gateway = serve(_Gateway(alerts=[_NO_ALERTS]))
    known = WakeSequence(0)

    # The loop never waits past its interval: it ends the ask itself, long
    # before the route's hold of 55 seconds would answer with the same sequence.
    asked = time.monotonic()
    assert _route(gateway, material).wait(known, 1.0) == known
    assert time.monotonic() - asked < 10.0
    # An ask given its whole timeout that still gets no answer is an outage.
    with pytest.raises(WakeRouteError) as caught:
        _route(gateway, material, timeout_seconds=1.0).wait(known, 30.0)

    assert caught.value.code == ERROR_WAKE_ROUTE_UNAVAILABLE
    assert gateway.asked == ["after=0", "after=0"]


@pytest.mark.parametrize(
    ("wait", "code"),
    [
        ("missing", ERROR_WAKE_ROUTE_MISSING),
        ("dropped", ERROR_WAKE_ROUTE_UNAVAILABLE),
        ("no json", ERROR_WAKE_ROUTE_UNAVAILABLE),
        (json.dumps({"sequence": 1, "alerts": []}), ERROR_WAKE_ROUTE_UNAVAILABLE),
        # An answer far longer than a sequence is not read to its end.
        (json.dumps({"sequence": 1}) + " " * 4096, ERROR_WAKE_ROUTE_UNAVAILABLE),
    ],
    ids=["missing", "dropped", "no-json", "more-than-a-sequence", "too-long"],
)
def test_s030_19_a_route_that_gives_no_sequence_is_missing_or_unavailable(
    wait: str, code: str, material: _Material, serve: _Serve
) -> None:
    gateway = serve(_Gateway(alerts=[_NO_ALERTS], wait=wait))

    with pytest.raises(WakeRouteError) as caught:
        _route(gateway, material).wait(None, 5.0)

    assert caught.value.code == code
    assert gateway.asked == ["after=-1"]


def test_s030_19_a_gateway_that_cannot_be_reached_is_unavailable(
    material: _Material,
) -> None:
    # Nothing listens on the discard port of this machine.
    nowhere = _Gateway(alerts=[], port=9)

    with pytest.raises(WakeRouteError) as caught:
        _route(nowhere, material).wait(None, 5.0)

    assert caught.value.code == ERROR_WAKE_ROUTE_UNAVAILABLE
    assert "unreachable" in caught.value.message


@pytest.mark.parametrize(
    "answer",
    [
        b"",
        b"\xff",
        b"[1]",
        b"1",
        b"{}",
        b'{"sequence": "1"}',
        b'{"sequence": 1.0}',
        b'{"sequence": true}',
        b'{"sequence": -1}',
        b'{"sequence": 1, "alerts": []}',
    ],
)
def test_s030_19_an_answer_that_is_not_the_sequence_alone_is_refused(
    answer: bytes,
) -> None:
    with pytest.raises(WakeRouteError) as caught:
        parse_wake_answer(answer)

    assert caught.value.code == ERROR_WAKE_ROUTE_UNAVAILABLE
    assert parse_wake_answer(b'{"sequence": 12}') == WakeSequence(12)


def test_s030_19_unreadable_tls_material_stops_the_run_as_it_stops_the_feed(
    tmp_path: Path, material: _Material, serve: _Serve
) -> None:
    gateway = serve(_Gateway(alerts=[_NO_ALERTS]))
    route = GatewayWakeRoute(
        url=f"{gateway.alerts_url}/wait",
        ca_path=material.ca,
        certificate_path=tmp_path / "missing.pem",
        key_path=material.key,
    )

    with pytest.raises(OperatorError) as caught:
        route.wait(None, 5.0)

    # Not a wake warning: the loop does not catch it, as it does not for the feed.
    assert not isinstance(caught.value, WakeRouteError)
    assert caught.value.code == ERROR_GATEWAY_MATERIAL_INVALID
    assert gateway.asked == []


# `cloudfall operator run` against the stand-in


def _operator_run(
    tmp_path: Path, gateway: _Gateway, material: _Material, *flags: str
) -> list[str]:
    return [
        "operator",
        "run",
        *("--project", str(EXAMPLES), "--schemas", str(SCHEMAS)),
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


def test_s030_18_operator_run_starts_a_round_within_ten_seconds_of_a_movement(
    tmp_path: Path,
    material: _Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Each held ask is followed by a movement; the third round's unreadable
    # alerts end the run, which would otherwise watch until stopped.
    gateway = serve(
        _Gateway(
            alerts=[_NO_ALERTS, _NO_ALERTS, _UNREADABLE_ALERTS], moves_when_held=True
        )
    )
    started = time.monotonic()

    exit_code = main(_operator_run(tmp_path, gateway, material, "--interval", "300"))

    captured = capsys.readouterr()
    assert exit_code == 1
    assert len(_alert_passes(captured.out)) == 2
    # Three rounds in far less than one interval, each within ten seconds of
    # the movement before it.
    assert time.monotonic() - started < 60.0
    assert len(gateway.fetched) == 3
    for moved, fetched in zip(gateway.moved_at, gateway.fetched[1:], strict=True):
        assert 0.0 <= fetched - moved < 10.0
    assert gateway.asked == ["after=-1", "after=0", "after=1"]
    assert _WARNING not in captured.out + captured.err


@dataclass(frozen=True)
class _Outage:
    """What the wait route does, the warning's reason, and the asks it gets."""

    wait: str
    reason: str
    asks: int


@pytest.mark.parametrize(
    "outage",
    [
        # A gateway without the route is asked once in the whole run.
        _Outage("missing", ERROR_WAKE_ROUTE_MISSING, asks=1),
        # A route that cannot be reached is asked before the first round and
        # again after every round.
        _Outage("dropped", ERROR_WAKE_ROUTE_UNAVAILABLE, asks=3),
    ],
    ids=lambda outage: outage.wait,
)
def test_s030_19_operator_run_warns_once_and_runs_a_round_every_interval(
    outage: _Outage,
    tmp_path: Path,
    material: _Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gateway = serve(
        _Gateway(
            alerts=[_NO_ALERTS, _NO_ALERTS, _UNREADABLE_ALERTS], wait=outage.wait
        )
    )

    exit_code = main(_operator_run(tmp_path, gateway, material, "--interval", "1.5"))

    captured = capsys.readouterr()
    assert exit_code == 1
    # The per-pass lines on stdout are as they were, and the warning is one
    # line on stderr.
    assert len(_alert_passes(captured.out)) == 2
    warnings = [line for line in captured.err.splitlines() if _WARNING in line]
    assert len(warnings) == 1
    warning = json.loads(warnings[0])
    assert warning["code"] == _WARNING
    assert warning["context"] == {"reason": outage.reason}
    # A round every interval, as without the route.
    gaps = [later - earlier for earlier, later in itertools.pairwise(gateway.fetched)]
    assert all(1.4 < gap < 10.0 for gap in gaps)
    assert len(gateway.asked) == outage.asks


def test_s030_19_operator_run_without_an_interval_never_asks_the_route(
    tmp_path: Path,
    material: _Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gateway = serve(_Gateway(alerts=[_NO_ALERTS]))

    exit_code = main(_operator_run(tmp_path, gateway, material))

    captured = capsys.readouterr()
    assert exit_code == 0
    assert len(_alert_passes(captured.out)) == 1
    assert len(gateway.fetched) == 1
    assert gateway.asked == []
    assert _WARNING not in captured.out + captured.err


# A credential-like value: base64 of 32 bytes, mixed case and digits.
_SECRET_LOOKING_NAME = base64.b64encode(bytes(range(7, 7 * 33, 7))).decode()


def test_operator_run_shows_the_pass_kind_unmasked_and_masks_the_rest(
    tmp_path: Path,
    material: _Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # An alert no declared service matches is skipped under its name, which
    # here looks like a credential.
    skipped = {
        "state": "firing",
        "activeAt": "2026-12-06T00:00:00Z",
        "labels": {
            "alertname": _SECRET_LOOKING_NAME,
            "cloudfall_rule": "ghost-rule",
            "severity": "critical",
            "environment": "production",
            "server": "ghost-server",
            "service": "ghost-service",
        },
    }
    alerts = json.dumps({"status": "success", "data": {"alerts": [skipped]}})
    gateway = serve(_Gateway(alerts=[alerts]))

    exit_code = main(_operator_run(tmp_path, gateway, material))

    captured = capsys.readouterr()
    assert exit_code == 0
    lines = [json.loads(text) for text in captured.out.splitlines()]
    (line,) = [line for line in lines if line.get("skipped")]
    # `pass` is a credential's name to the masking, but holds the pass's kind.
    assert line["pass"] == PassKind.ALERTS.value
    # Masking stays on for every other field without --unmask.
    (masked,) = line["skipped"]
    assert masked["name"].startswith("[BASE64:")
    assert _SECRET_LOOKING_NAME not in captured.out + captured.err
    # The masking warning on stderr names what it masked, and not `pass`.
    (masking,) = [
        json.loads(text)
        for text in captured.err.splitlines()
        if "HIGH_ENTROPY_MASKED" in text
    ]
    assert masking["context"]["paths"] == ["data.skipped[0].name"]


# The pass line against the output schema `operator run --schema` publishes (#870)


def _published_schema(capsys: pytest.CaptureFixture[str]) -> dict[str, object]:
    assert main(["operator", "run", "--schema"]) == 0
    schema: dict[str, object] = json.loads(capsys.readouterr().out)["data"][
        "output_schema"
    ]
    return schema


def test_operator_run_writes_a_pass_line_with_unreadable_receipts_the_schema_admits(
    tmp_path: Path,
    material: _Material,
    serve: _Serve,
    capsys: pytest.CaptureFixture[str],
) -> None:
    schema = _published_schema(capsys)
    proposals = tmp_path / "proposals"
    proposals.mkdir()
    (proposals / "broken.json").write_text("{not json", encoding="utf-8")
    gateway = serve(_Gateway(alerts=[_NO_ALERTS]))

    exit_code = main(_operator_run(tmp_path, gateway, material))

    captured = capsys.readouterr()
    assert exit_code == 0, captured.out + captured.err
    (line,) = _alert_passes(captured.out)
    assert line["unreadable"]
    # treaty numbers each streamed line; the rest is the command's data.
    data = {key: value for key, value in line.items() if key != "_seq"}
    jsonschema.validate(data, schema)


def test_every_key_a_pass_line_writes_is_in_the_published_schema(
    capsys: pytest.CaptureFixture[str],
) -> None:
    schema = _published_schema(capsys)
    properties = cast("dict[str, dict[str, object]]", schema["properties"])
    unreadable = (UnreadableRecord(Path("record/broken.json"), "not JSON"),)
    manual = (
        ManualDrift(
            ResourceId("h1"), ("alerting.bridge",), ManualRepair.LOGGING_DEPLOY
        ),
    )
    reports = (
        PassReport(
            PassKind.DRIFT,
            RunReport(
                proposed=("p1",),
                skipped=(),
                open_proposals=1,
                unreadable=unreadable,
                manual=manual,
            ),
        ),
        PassReport(
            PassKind.AUTONOMY,
            AutonomyReport(executed=(), withheld=(), unreadable=unreadable),
        ),
    )
    lines = [
        cast(
            "dict[str, object]",
            snake_case_keys({"status": "ok", "effect": "created", **report.as_dict()}),
        )
        for report in reports
    ]

    assert {"manual", "unreadable"} <= set(lines[0])
    for line in lines:
        assert set(line) <= set(properties)
        # Each key the line carries validates against its own schema.
        jsonschema.validate(line, {**schema, "required": list(line)})
