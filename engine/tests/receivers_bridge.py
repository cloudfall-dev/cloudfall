"""The receivers bridge under test, and stand-ins for what it calls (S-030).

``Bridge`` runs ``cloudfall-receivers.py`` as the unit will: its own
process, a configuration file, a state directory and a credentials
directory, with its stderr kept as the journal. ``GithubStandIn`` answers
the four REST calls the program makes (list open issues by label, open an
issue, comment on one, close one) from a list of issues a test can read and
change, and
``WebhookStandIn`` records what a webhook receiver is sent. Each listens on
a free loopback port, so the program reaches them where a deployed one
reaches ``api.github.com`` and the product's automation.

Neither stand-in is reached by changing a configuration the project
declares. GitHub's address is the program's ``--github-api``, which is no
part of its configuration. A webhook's address is: a test that writes a
configuration by hand puts the stand-in's ``http`` loopback address there,
and a test that declares a project declares the ``https`` address of a
stand-in that serves TLS (``write_tls``), whose authority the program is told
to trust the way any process is, by ``SSL_CERT_FILE``.
"""

from __future__ import annotations

import abc
import dataclasses
import datetime as dt
import hashlib
import http.client
import http.server
import importlib.util
import ipaddress
import json
import os
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self, cast

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

if TYPE_CHECKING:
    import types
    from collections.abc import Callable

PROGRAM = (
    Path(__file__).parents[1]
    / "ansible"
    / "roles"
    / "cloudfall_logging_backend"
    / "files"
    / "cloudfall-receivers.py"
)
# The interpreter the program runs on: the tests' own, or the one named here,
# which is how to run them on the oldest Python a backend has (3.11); name its
# version in CLOUDFALL_RECEIVERS_PYTHON_VERSION too, or the version test fails.
PYTHON = os.environ.get("CLOUDFALL_RECEIVERS_PYTHON", sys.executable)
# The version that interpreter reports, as ``3.11``: the tests' own, or the
# one named beside it, so a run meant for 3.11 fails on any other Python.
PYTHON_VERSION = os.environ.get(
    "CLOUDFALL_RECEIVERS_PYTHON_VERSION",
    f"{sys.version_info.major}.{sys.version_info.minor}",
)
TOKEN = "github_pat_stand_in_token"  # noqa: S105 - a test value
SIGNING_KEY = "stand-in-signing-key"
START_SECONDS = 20.0
CALL_SECONDS = 30.0


@dataclasses.dataclass(frozen=True)
class Recorded:
    """One request a stand-in received."""

    method: str
    path: str
    headers: dict[str, str]
    body: bytes

    def json(self) -> dict[str, Any]:
        """Read the request's body as a JSON object."""
        return cast("dict[str, Any]", json.loads(self.body))

    @property
    def text(self) -> str:
        """Everything the request carried, for a search of the whole of it."""
        headers = "\n".join(f"{name}: {value}" for name, value in self.headers.items())
        return f"{self.method} {self.path}\n{headers}\n\n{self.body.decode('utf-8')}"


@dataclasses.dataclass(frozen=True)
class Reply:
    """A status, headers and a body."""

    status: int
    body: bytes = b"{}"
    headers: tuple[tuple[str, str], ...] = ()

    @classmethod
    def of(cls, status: int, answer: object) -> Reply:
        """Answer with a JSON document."""
        return cls(status=status, body=json.dumps(answer).encode("utf-8"))

    def json(self) -> dict[str, Any]:
        """Read the body as a JSON object."""
        return cast("dict[str, Any]", json.loads(self.body))


@dataclasses.dataclass(frozen=True)
class Tls:
    """A stand-in's certificate and key, and the authority that signed it."""

    authority: Path
    """What a caller is told to trust, as ``SSL_CERT_FILE``."""
    certificate: Path
    key: Path


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def _usage(*, authority: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=authority,
        crl_sign=authority,
        encipher_only=False,
        decipher_only=False,
    )


def write_tls(directory: Path) -> Tls:
    """Write a test authority and its certificate for ``127.0.0.1``.

    With the extensions a strict verification asks for (Python 3.13 and
    later verify so by default), so the program verifies the stand-in as it
    verifies any host: nothing about its TLS is relaxed for a test.
    """
    now = dt.datetime.now(dt.UTC)
    authority_key = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    authority_id = x509.SubjectKeyIdentifier.from_public_key(authority_key.public_key())
    authority = (
        x509.CertificateBuilder()
        .subject_name(_name("cloudfall-test-authority"))
        .issuer_name(_name("cloudfall-test-authority"))
        .public_key(authority_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_usage(authority=True), critical=True)
        .add_extension(authority_id, critical=False)
        .sign(authority_key, hashes.SHA256())
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(_name("cloudfall-test-stand-in"))
        .issuer_name(authority.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_usage(authority=False), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(
                authority_id
            ),
            critical=False,
        )
        .sign(authority_key, hashes.SHA256())
    )
    directory.mkdir(parents=True, exist_ok=True)
    tls = Tls(
        authority=directory / "authority.crt",
        certificate=directory / "stand-in.crt",
        key=directory / "stand-in.key",
    )
    tls.authority.write_bytes(authority.public_bytes(serialization.Encoding.PEM))
    tls.certificate.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    tls.key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return tls


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    answer: Callable[[Recorded], Reply]


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Keep the test's output free of request lines."""

    def _serve(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        recorded = Recorded(
            method=self.command,
            path=self.path,
            headers={name.lower(): value for name, value in self.headers.items()},
            body=self.rfile.read(length),
        )
        reply = cast("_Server", self.server).answer(recorded)
        self.send_response(reply.status)
        for name, value in reply.headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(reply.body)))
        self.end_headers()
        self.wfile.write(reply.body)

    do_GET = _serve  # noqa: N815 - the base class names the methods.
    do_POST = _serve  # noqa: N815
    do_PATCH = _serve  # noqa: N815


class _StandIn(abc.ABC):
    """A loopback HTTP server that records every request it gets.

    Given ``tls``, it serves HTTPS with that certificate instead.
    """

    def __init__(self, tls: Tls | None = None) -> None:
        self._lock = threading.Lock()
        self._requests: list[Recorded] = []
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.answer = self._record_and_answer
        self._scheme = "http" if tls is None else "https"
        if tls is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(tls.certificate, tls.key)
            self._server.socket = context.wrap_socket(
                self._server.socket, server_side=True
            )
        # A short poll, so stopping a stand-in does not wait half a second.
        self._thread = threading.Thread(
            target=self._server.serve_forever, args=(0.01,), daemon=True
        )

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    @property
    def url(self) -> str:
        """Where the stand-in listens."""
        return f"{self._scheme}://127.0.0.1:{self._server.server_address[1]}"

    @property
    def requests(self) -> list[Recorded]:
        """Every request so far, in the order they arrived."""
        with self._lock:
            return list(self._requests)

    def _record_and_answer(self, request: Recorded) -> Reply:
        with self._lock:
            self._requests.append(request)
        return self._answer(request)

    @abc.abstractmethod
    def _answer(self, request: Recorded) -> Reply:
        """Answer one request as the stood-in service would."""


@dataclasses.dataclass
class Issue:
    """An issue, or a pull request, in the stand-in's repositories."""

    repository: str
    number: int
    title: str
    body: str
    labels: list[str]
    state: str = "open"
    pull_request: bool = False
    comments: list[str] = dataclasses.field(default_factory=list)

    def listed(self) -> dict[str, object]:
        """Its entry in a list of issues, as GitHub writes one."""
        listed: dict[str, object] = {
            "number": self.number,
            "title": self.title,
            "body": self.body,
            "state": self.state,
            "labels": [{"name": each} for each in self.labels],
            # Not github.com: the program builds an issue's URL itself.
            "html_url": f"https://stand-in.invalid/{self.repository}/{self.number}",
        }
        if self.pull_request:
            listed["pull_request"] = {"url": "https://stand-in.invalid/pull"}
        return listed


class GithubStandIn(_StandIn):
    """GitHub's REST API, as far as the bridge uses it."""

    def __init__(self) -> None:
        """Start with no issue and nothing wrong."""
        super().__init__()
        self.issues: list[Issue] = []
        # Answer every request with this status instead of serving it.
        self.fail_with: int | None = None
        # Hold each list of issues this long, so two notifications overlap.
        self.list_delay = 0.0
        # Answer a request to close an issue with this status, and leave it open.
        self.fail_close_with: int | None = None

    def seed(
        self,
        body: str,
        *,
        repository: str = "acme/crm",
        label: str = "incident",
        pull_request: bool = False,
    ) -> Issue:
        """Add an issue that was there before the bridge wrote anything."""
        with self._lock:
            issue = Issue(
                repository=repository,
                number=len(self.issues) + 1,
                title="Seeded",
                body=body,
                labels=[label],
                pull_request=pull_request,
            )
            self.issues.append(issue)
            return issue

    def issues_of(self, repository: str = "acme/crm") -> list[Issue]:
        """List the issues of a repository the stand-in holds, oldest first."""
        with self._lock:
            return [each for each in self.issues if each.repository == repository]

    def writes(self) -> list[Recorded]:
        """Every request that was not a read."""
        return [each for each in self.requests if each.method != "GET"]

    def _answer(self, request: Recorded) -> Reply:
        if self.fail_with is not None:
            return Reply.of(self.fail_with, {"message": "the stand-in fails"})
        parts = urllib.parse.urlsplit(request.path)
        segments = parts.path.strip("/").split("/")
        if segments[:1] != ["repos"] or segments[3:4] != ["issues"]:
            return Reply.of(404, {"message": "Not Found"})
        query = urllib.parse.parse_qs(parts.query)
        return self._issues("/".join(segments[1:3]), segments[4:], query, request)

    def _issues(
        self,
        repository: str,
        named: list[str],
        query: dict[str, list[str]],
        request: Recorded,
    ) -> Reply:
        match (request.method, named):
            case ("GET", []):
                time.sleep(self.list_delay)
                return self._list(repository, query)
            case ("POST", []):
                return self._open(repository, request.json())
            case ("POST", [number, "comments"]):
                return self._comment(repository, int(number), request.json())
            case ("PATCH", [number]):
                return self._update(repository, int(number), request.json())
        return Reply.of(404, {"message": "Not Found"})

    def _list(self, repository: str, query: dict[str, list[str]]) -> Reply:
        if query["state"] != ["open"]:
            return Reply.of(422, {"message": "the stand-in lists open issues only"})
        size = int(query["per_page"][0])
        page = int(query.get("page", ["1"])[0])
        # GitHub tells label names apart without regard to case.
        wanted = query["labels"][0].casefold()
        with self._lock:
            matching = [
                each.listed()
                for each in reversed(self.issues)
                if each.repository == repository
                and each.state == "open"
                and wanted in [label.casefold() for label in each.labels]
            ]
        return Reply.of(200, matching[(page - 1) * size : page * size])

    def _open(self, repository: str, sent: dict[str, Any]) -> Reply:
        with self._lock:
            issue = Issue(
                repository=repository,
                number=len(self.issues) + 1,
                title=sent["title"],
                body=sent["body"],
                labels=list(sent["labels"]),
            )
            self.issues.append(issue)
        return Reply.of(201, issue.listed())

    def _comment(self, repository: str, number: int, sent: dict[str, Any]) -> Reply:
        with self._lock:
            for issue in self.issues:
                if issue.repository == repository and issue.number == number:
                    issue.comments.append(sent["body"])
                    return Reply.of(201, {"id": len(issue.comments)})
        return Reply.of(404, {"message": "Not Found"})

    def _update(self, repository: str, number: int, sent: dict[str, Any]) -> Reply:
        if self.fail_close_with is not None:
            return Reply.of(self.fail_close_with, {"message": "the stand-in fails"})
        if sent != {"state": "closed"}:
            return Reply.of(422, {"message": "the stand-in only closes an issue"})
        with self._lock:
            for issue in self.issues:
                if issue.repository == repository and issue.number == number:
                    issue.state = "closed"
                    return Reply.of(200, issue.listed())
        return Reply.of(404, {"message": "Not Found"})


class WebhookStandIn(_StandIn):
    """A product's automation: it answers what the test tells it to."""

    def __init__(self, tls: Tls | None = None) -> None:
        """Start answering ``200``."""
        super().__init__(tls)
        self.status = 200

    def _answer(self, request: Recorded) -> Reply:  # noqa: ARG002
        if 300 <= self.status < 400:
            return Reply(self.status, headers=(("Location", f"{self.url}/elsewhere"),))
        return Reply(self.status)


class BridgeStandIn(_StandIn):
    """Something on the bridge's port that is not the bridge.

    It answers every request with ``reply``, for a test of how a caller reads
    an answer the program itself never gives.
    """

    def __init__(self, reply: Reply) -> None:
        """Start answering ``reply``."""
        super().__init__()
        self.reply = reply

    def _answer(self, request: Recorded) -> Reply:  # noqa: ARG002
        return self.reply


def program_module() -> types.ModuleType:
    """Load the program as a module, to read the words it names.

    Nothing of it runs: it starts only as ``__main__``.
    """
    spec = importlib.util.spec_from_file_location("cloudfall_receivers", PROGRAM)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # A dataclass looks its module up by name while its class is built
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def digest_of(configuration: dict[str, Any]) -> str:
    """Return the digest the program reports for a configuration it loaded."""
    canonical = json.dumps(configuration, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Configuration(dict[str, Any]):
    """A ``receivers.json`` written by hand, and the GitHub its bridge is to call.

    The API's address is no part of the file: ``Bridge`` gives it to the
    program as ``--github-api``.
    """

    def __init__(self, members: dict[str, Any], github_api: str) -> None:
        """Keep the file's members, and the address beside them."""
        super().__init__(members)
        self.github_api = github_api


def call(url: str, method: str, path: str, body: bytes | None = None) -> Reply:
    """Make one request to a loopback server and read its whole answer."""
    address = urllib.parse.urlsplit(url)
    connection = http.client.HTTPConnection(
        cast("str", address.hostname), address.port, timeout=CALL_SECONDS
    )
    try:
        connection.request(method, path, body=body)
        response = connection.getresponse()
        return Reply(status=response.status, body=response.read())
    finally:
        connection.close()


class Bridge:
    """``cloudfall-receivers.py`` as a process a test starts and stops."""

    def __init__(
        self,
        directory: Path,
        config: dict[str, Any],
        credentials: dict[str, str],
        *options: str,
        github_api: str | None = None,
        trust: Path | None = None,
    ) -> None:
        """Lay out the files the program reads; nothing runs yet.

        ``github_api`` becomes ``--github-api``; a ``Configuration`` names
        its own, and without either the program calls its default. ``trust``
        is the authority file the process verifies TLS against
        (``SSL_CERT_FILE``), for a webhook stand-in that serves HTTPS.
        """
        self.config = config
        self._trust = trust
        if github_api is None and isinstance(config, Configuration):
            github_api = config.github_api
        if github_api is not None:
            options = ("--github-api", github_api, *options)
        self.state_dir = directory / "state"
        self.credentials_dir = directory / "credentials"
        self._config_path = directory / "receivers.json"
        self._journal_path = directory / "journal.log"
        self._options = options
        self._process: subprocess.Popen[bytes] | None = None
        self.url = ""
        # Where the program learns its credentials directory: the option,
        # the unit's CREDENTIALS_DIRECTORY, or neither.
        self.credentials_from: Literal["option", "environment", "nowhere"] = "option"
        self.state_dir.mkdir()
        self.credentials_dir.mkdir()
        self._config_path.write_text(json.dumps(config), encoding="utf-8")
        for name, value in credentials.items():
            (self.credentials_dir / name).write_text(value + "\n", encoding="utf-8")

    @property
    def argv(self) -> list[str]:
        """The command line, as the unit will give it."""
        credentials_dir = ["--credentials-dir", str(self.credentials_dir)]
        return [
            PYTHON,
            str(PROGRAM),
            "--config",
            str(self._config_path),
            "--listen",
            "127.0.0.1:0",
            "--state-dir",
            str(self.state_dir),
            *(credentials_dir if self.credentials_from == "option" else []),
            "--webhook-backoff-seconds",
            "0.01",
            *self._options,
        ]

    @property
    def _environment(self) -> dict[str, str]:
        variable = "CREDENTIALS_DIRECTORY"
        environment = {
            name: value for name, value in os.environ.items() if name != variable
        }
        if self.credentials_from == "environment":
            environment[variable] = str(self.credentials_dir)
        if self._trust is not None:
            environment["SSL_CERT_FILE"] = str(self._trust)
        return environment

    def start(self) -> Self:
        """Start the program and wait until it listens."""
        started = len(self._listening())
        with self._journal_path.open("ab") as journal:
            self._process = subprocess.Popen(  # noqa: S603 - the program under test.
                self.argv,
                stdout=subprocess.DEVNULL,
                stderr=journal,
                env=self._environment,
            )
        deadline = time.monotonic() + START_SECONDS
        while len(self._listening()) == started:
            if self._process.poll() is not None or time.monotonic() > deadline:
                message = "the bridge did not start:\n" + "\n".join(self.journal())
                raise AssertionError(message)
            time.sleep(0.01)
        port = self._listening()[-1].rpartition("port=")[2]
        self.url = f"http://127.0.0.1:{port}"
        return self

    def stop(self) -> None:
        """Stop the program, as stopping the unit does."""
        if self._process is not None:
            self._process.terminate()
            self._process.wait(timeout=START_SECONDS)
            self._process = None

    def wait_for_exit(self) -> int:
        """Wait for the program to stop by itself; return its exit code."""
        process = cast("subprocess.Popen[bytes]", self._process)
        code = process.wait(timeout=START_SECONDS)
        self._process = None
        return code

    def run_to_exit(self) -> subprocess.CompletedProcess[str]:
        """Run the program expecting it to refuse to start."""
        return subprocess.run(  # noqa: S603 - the program under test.
            self.argv,
            check=False,
            capture_output=True,
            text=True,
            timeout=START_SECONDS,
            env=self._environment,
        )

    def _listening(self) -> list[str]:
        return [each for each in self.journal() if each.startswith("listening ")]

    def journal(self) -> list[str]:
        """Every line the program has written to stderr, across restarts."""
        if not self._journal_path.exists():
            return []
        return self._journal_path.read_text(encoding="utf-8").splitlines()

    def notify(self, application: str, *alerts: dict[str, Any]) -> Reply:
        """Post alerts as one Alertmanager notification for an application."""
        return self.post(f"/v1/notify/{application}", notification(*alerts))

    @property
    def digest(self) -> str:
        """The digest of the configuration the program was started with."""
        return digest_of(self.config)

    def test(
        self,
        application: str,
        receiver: str | None = None,
        *,
        planned_from: str | None = None,
    ) -> Reply:
        """Ask for a test of an application's receivers, or of the one named.

        As a caller that planned from the configuration the bridge runs,
        unless ``planned_from`` is the digest of another.
        """
        path = f"/v1/test/{application}"
        sent = {"configSha256": self.digest if planned_from is None else planned_from}
        return self.post(path if receiver is None else f"{path}/{receiver}", sent)

    def post(self, path: str, payload: object) -> Reply:
        """Post a JSON document, or the bytes given."""
        body = (
            payload
            if isinstance(payload, bytes)
            else json.dumps(payload).encode("utf-8")
        )
        return call(self.url, "POST", path, body)

    def get(self, path: str) -> Reply:
        """Read a route."""
        return call(self.url, "GET", path)

    def state(self) -> dict[str, Any]:
        """Read the state file."""
        text = (self.state_dir / "state.json").read_text(encoding="utf-8")
        return cast("dict[str, Any]", json.loads(text))


def config(
    github: GithubStandIn, *receivers: dict[str, Any], **rules: dict[str, str]
) -> Configuration:
    """Build the configuration of the spec's example, with these receivers."""
    return Configuration(
        {
            "environment": "production",
            "servers": ["h1", "h2"],
            "applications": {
                "crm": {
                    "components": ["crm-api", "crm-worker"],
                    "rules": {
                        "crm-payment-declined": {
                            "measure": "error-class",
                            "kind": "cause",
                            "severity": "warning",
                            "summary": "Payments are being declined",
                        },
                        **rules,
                    },
                    "receivers": list(receivers),
                }
            },
        },
        github.url,
    )


def issues_receiver(receiver: str = "incidents", **settings: object) -> dict[str, Any]:
    """Declare a github-issue receiver; ``match`` and the rest by keyword."""
    match = settings.pop("match", None)
    declared: dict[str, Any] = {
        "id": receiver,
        "githubIssue": {
            "repository": "acme/crm",
            "label": "incident",
            "key": ["error_class"],
            "issuesPerHour": 5,
            "tokenCredential": f"crm.{receiver}-token",
            **settings,
        },
    }
    if match is not None:
        declared["match"] = match
    return declared


def webhook_receiver(
    webhook: WebhookStandIn, receiver: str = "wake", match: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Declare a webhook receiver that calls the stand-in."""
    declared: dict[str, Any] = {
        "id": receiver,
        "webhook": {
            "url": f"{webhook.url}/hooks/cloudfall",
            "signingCredential": f"crm.{receiver}-signing-key",
        },
    }
    if match is not None:
        declared["match"] = match
    return declared


def credentials(configuration: dict[str, Any]) -> dict[str, str]:
    """Give every receiver of a configuration its stand-in credential."""
    values = {}
    for application in configuration["applications"].values():
        for receiver in application["receivers"]:
            if "githubIssue" in receiver:
                values[receiver["githubIssue"]["tokenCredential"]] = TOKEN
            if "webhook" in receiver:
                values[receiver["webhook"]["signingCredential"]] = SIGNING_KEY
    return values


def alert(
    fingerprint: str = "a1b2c3d4e5f60718",
    *,
    rule: str = "crm-payment-declined",
    resolved_at: str | None = None,
    starts_at: str = "2026-12-05T10:00:00.123456789+02:00",
    **labels: str,
) -> dict[str, Any]:
    """Build one alert of an Alertmanager notification (version 4)."""
    return {
        "status": "firing" if resolved_at is None else "resolved",
        "labels": {
            "alertname": "CloudfallApplicationAlert",
            "application": "crm",
            "cloudfall_rule": rule,
            **labels,
        },
        "annotations": {"summary": "Rendered by Alertmanager"},
        "startsAt": starts_at,
        "endsAt": resolved_at or "0001-01-01T00:00:00Z",
        "generatorURL": "http://prometheus.internal/graph?g0.expr=up",
        "fingerprint": fingerprint,
    }


def notification(*alerts: dict[str, Any]) -> dict[str, Any]:
    """Wrap alerts as Alertmanager's webhook payload (version 4)."""
    firing = any(each["status"] == "firing" for each in alerts)
    return {
        "version": "4",
        "groupKey": '{}/{application="crm"}:{measure="error-class"}',
        "truncatedAlerts": 0,
        "status": "firing" if firing else "resolved",
        "receiver": "cloudfall-application-crm",
        "groupLabels": {"application": "crm"},
        "commonLabels": {"application": "crm"},
        "commonAnnotations": {},
        "externalURL": "http://alertmanager.internal",
        "alerts": list(alerts),
    }
