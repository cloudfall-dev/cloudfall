"""Turn Alertmanager's notifications into issues and wake calls (S-030).

One standard-library program for Python 3.11 and later (Debian 12's
``python3``). Alertmanager posts each application's notifications to it; it
opens one GitHub issue per key, comments on it as alerts come and go, calls
each declared webhook, and lets the operator wait for the next alert. It also
takes the check-ins of the stack's heartbeats and reports each one's last
check-in to Prometheus (S-032).

Command line::

    cloudfall-receivers.py --config <path> --listen <host:port>
        --state-dir <dir> [--credentials-dir <dir>]
        [--github-api https://api.github.com]
        [--wait-seconds 55] [--webhook-backoff-seconds 1]

``--listen`` takes a loopback IP literal (``127.0.0.1:9095``, ``[::1]:9095``)
and nothing else; port ``0`` binds a free port. ``--credentials-dir`` defaults
to ``$CREDENTIALS_DIRECTORY`` (systemd ``LoadCredential=``). ``--github-api``
is where GitHub's REST API is called, ``https://api.github.com`` unless it is
given; the unit never gives it. It is no part of the configuration, so the
configuration and its digest hold what the project declares and nothing
else. ``--wait-seconds`` is how long ``GET /v1/wait`` holds a request, and
``--webhook-backoff-seconds`` the pause before a webhook's first retry (it
doubles for each later one); both exist so a test need not wait.

Exit codes: ``2`` for a bad argument, a malformed configuration or no
credentials directory; ``3`` for a state directory that cannot be read or
written, or a state file that is malformed; ``4`` when the address cannot be
bound. Each writes one line to stderr naming the fault; the unit restarts
the program on any of them but ``2``, which no restart cures. A running program
whose state can no longer be saved stops with ``3`` too, rather than forget
what it wrote. The program needs no root, writes nothing outside
``--state-dir``, and opens only ``AF_INET``, ``AF_INET6`` and ``AF_UNIX``
sockets (D-10).

Configuration (JSON, no secret value in it, unknown keys refused)::

    {"environment": "production",
     "servers": ["h1", "h2"],
     "applications": {"crm": {
       "components": ["crm-api", "crm-worker"],
       "rules": {"crm-payment-declined": {
         "measure": "error-class", "kind": "cause",
         "severity": "warning", "summary": "Payments are being declined"}},
       "receivers": [
         {"id": "incidents", "match": {"kind": ["symptom", "cause"]},
          "githubIssue": {"repository": "acme/crm", "label": "incident",
                          "key": ["error_class"], "issuesPerHour": 5,
                          "tokenCredential": "crm.github-issues-token"}},
         {"id": "wake", "match": {"severity": ["critical"]},
          "webhook": {"url": "https://automation.example.com/hooks/cloudfall",
                      "signingCredential": "crm.wake-signing-key"}}]}}}

A stack that declares heartbeats adds ``"heartbeats": ["operator",
"crm-agent"]``, the ids of the watchers that check in, at least one and each
once; without it the program takes no check-in.

``match`` and each of its fields (``measure``, ``kind``, ``severity``) are
optional, and an omitted one matches any value. ``key`` is optional and lists
any of ``error_class`` and ``component``. ``issuesPerHour`` (1 to 60) is
always given. ``tokenCredential`` and ``signingCredential`` name a file in the
credentials directory; its content, with surrounding whitespace stripped, is
the token or the HMAC key. ``--github-api`` and a webhook's ``url`` are
``https``; ``http`` is taken for a loopback IP literal only, which is how a
test points the program at a stand-in. No application may be called
``operator``: that name is the operator's route below. Calls out use no proxy
and follow no redirect, so a token reaches the API's host alone.

Routes (anything else is ``404``, a wrong method ``405``, a body over 1 MiB
``413``, which Alertmanager's ``max_alerts`` keeps a notification under; no
answer and no journal line repeats anything a client sent):

- ``POST /v1/notify/<application>``: Alertmanager's webhook payload, version
  4. From each alert the program reads ``status``, ``startsAt``, ``endsAt``,
  ``fingerprint`` (as the alert's identity when it is hex; otherwise one is
  derived from the checked labels) and four labels: ``cloudfall_rule`` (an
  alert whose rule the application does not declare is dropped and counted),
  ``server`` and ``component`` (left out unless declared) and ``error_class``
  (replaced by ``unreadable-<12 hex of its SHA-256>`` unless it matches
  ``[A-Za-z0-9_.:-]{1,100}``). Everything else about an alert comes from the
  configuration by the rule's id. An alert it cannot read (a wrong shape,
  status, time or label) is dropped and counted too, and the rest of the
  notification is handled. It answers ``200`` once every matching
  ``githubIssue`` receiver succeeded or held back on its limit, ``503``
  otherwise (Alertmanager retries), ``400`` for a payload that is not a list
  of alerts or none of whose alerts it can read, and ``404`` for an
  application the configuration does not list.
- ``POST /v1/notify/operator``: counts one notification; the body is not
  read for anything.
- ``POST /v1/heartbeat/<id>``: records the moment, to the second, as the
  heartbeat's last check-in, saves it and answers ``204`` with no body. The
  body is not read for anything, and none is needed. An id the
  configuration does not list is ``404``. No journal line is written for a
  check-in.
- ``GET /v1/metrics``: Prometheus' text format, one sample per heartbeat in
  declared order, ``cloudfall_heartbeat_last_seconds{heartbeat="<id>"}``,
  the Unix time of its last check-in. A heartbeat never heard from reports
  the moment the program first loaded it, so a new heartbeat gets one
  silence of grace and does not fire at once. Without heartbeats it holds
  no sample.
- ``GET /v1/wait?after=<n>`` (``n`` from ``-1`` up): answers
  ``{"sequence": <m>}`` as soon as ``m`` is not ``n``, or after
  ``--wait-seconds`` with the current ``m``. So ``-1`` reads the sequence at
  once, and a request is held only while ``m == n``. The sequence starts at 0
  with the process: an ``n`` above ``m`` is from before a restart and is
  answered at once, and the client takes that ``m`` as its new ``n``.
- ``GET /v1/status``: ``{"configSha256": "...", "receivers": [{"application":
  "...", "id": "...", "ready": true}]}``, applications by id and receivers in
  declared order. A configuration that lists heartbeats adds
  ``"heartbeats": [{"id": "...", "lastCheckIn": "<UTC time>"}]``, in
  declared order, with the moment ``GET /v1/metrics`` reports.
  ``configSha256`` is the SHA-256 of
  ``json.dumps(config, sort_keys=True, separators=(",", ":"))`` (Python's
  default ASCII escaping) of the loaded file. A receiver that is not ready
  also has a ``reason``, one of ``NOT_READY_REASONS``: its credential is
  missing, unreadable, empty or not usable as a header value
  (``credential-missing``, ``credential-unreadable``, ``credential-empty``,
  ``credential-unusable``), GitHub answered its token ``401`` or ``403``
  (``github-refused``), or GitHub opened its issue without the declared
  label (``label-not-applied``). A ready receiver has no ``reason``. One
  that is not ready writes nothing, and its notifications are answered
  ``503``. A restart reads the credentials again and forgets
  ``github-refused``; it does not forget ``label-not-applied``, which only
  a test that passes ends (below).
- ``POST /v1/test/<application>`` and ``POST /v1/test/<application>/<receiver
  id>``: test every receiver of the application, or the one named; the
  verify step of a receiver. The body is ``{"configSha256": "<64 hex>"}``,
  the digest of the configuration the caller planned the test from. Any
  other body, one that names the member twice included, is ``400``, and a
  digest that is not the one ``GET /v1/status`` reports is ``409`` with
  ``{"error": "Conflict", "configSha256": "<the loaded configuration's>"}``:
  the caller planned from another configuration
  than the one loaded, so nothing is tested and no request goes to GitHub
  or to a webhook. The digest is checked before the names are looked up. A
  github-issue receiver opens one issue titled ``Cloudfall receiver test:
  <application>/<receiver id>`` with the declared label and a fixed body (no
  marker, so it is never taken for a key's issue), checks GitHub's answer
  for the label and closes the issue at once. A webhook receiver gets one
  signed ``POST``, tried once, whose body holds ``environment``,
  ``application``, ``status`` (``test``), empty ``issues`` and ``alerts``,
  and ``sentAt``; it has no ``measure``, ``kind`` or ``severity``, since no
  rule fired. The answer is ``200`` with ``{"application": "...",
  "receivers": [...]}``, one entry per receiver in declared order, each with
  ``id``, ``type`` (``githubIssue`` or ``webhook``) and ``ok``. An issue
  receiver that opened its issue adds ``number``, ``url``, ``labelApplied``
  and ``closed``; a webhook that was called adds ``status``, the HTTP status
  or ``no-answer``. An entry that is not ``ok`` has a ``fault``: the
  ``reason`` of a receiver that is not ready (which makes no call, but for
  ``label-not-applied``), ``github-error`` (no issue was opened),
  ``label-not-applied``, ``issue-not-closed``, ``webhook-not-2xx`` or
  ``webhook-no-answer``; with ``githubStatus``, GitHub's status or the
  error's class name, when a call to GitHub failed, and with ``stopped``
  (``github-refused``) when that status is ``401`` or ``403``: the call
  stopped the receiver until the next start, whatever the ``fault`` is. A
  test issue is not counted toward ``issuesPerHour`` and writes no key into
  the state. One that carries the label ends a ``label-not-applied`` stop,
  and one that does not starts one. An unknown application or receiver is
  ``404``.

The github-issue receiver keys an issue by ``environment``, ``application``,
``measure`` and the receiver's ``key`` labels, and writes the key into the
issue's body as the marker line
``<!-- cloudfall:alert environment=... application=... measure=...
[error_class=...] [component=...] -->``. The issue's title is
``[<environment>] <application>: <measure>`` followed by the key values. It
finds a key's open issue by listing the repository's open issues with the
declared label (every page, pull requests skipped), handles one notification
at a time per repository and key, and writes only about alerts it has not
written about: an alert is new when its identity is, or when it fires with
another ``startsAt`` than the one written. An issue's URL is built as
``https://github.com/<repository>/issues/<number>``.

GitHub opens an issue without its labels, and still answers ``201``, for a
token whose account may not label issues. The list by label would never find
that issue, so the receiver checks the answer to each new issue for the
declared label (by name, whatever the case) and, when it is missing, keeps
the issue as written and counted, writes
``receiver-not-ready ... reason=label-not-applied`` and stops as above. The
stop is kept in the state file, so a restart with a token that still cannot
label opens no further unlabelled issue: the receiver goes on only once a
test through ``POST /v1/test/...`` opened an issue that carries the label.

The webhook receiver gets one ``POST`` per notification and per ``measure``,
``kind`` and ``severity`` in it (one, unless two rules share a measure), after
the github-issue receivers ran, and only for a delivery answered ``200``: one
answered ``503`` calls no webhook, and Alertmanager's retry, once it
succeeds, does. An application with webhook receivers alone is always
answered ``200`` and always called. Its JSON body holds
``environment``, ``application``, ``measure``, ``kind``, ``severity``,
``status`` (``firing`` while any alert in it fires, else ``resolved``),
``issues`` (``number`` and ``url`` of each issue the application's
github-issue receivers wrote about those alerts: the ones this delivery
opened or commented on, and the one recorded for each key whose alerts an
earlier delivery wrote about and that still fire), ``alerts`` (each ``rule``,
``startsAt``,
``endsAt`` when resolved, and ``server``, ``component`` and ``error_class``
when it has them) and ``sentAt``. ``X-Cloudfall-Signature`` is ``sha256=`` and
the hex HMAC-SHA256 of the body's bytes under the signing key. An answer
outside ``2xx``, or none in 10 seconds, is retried three times and then
logged; it never changes the answer to Alertmanager.

State: ``<state-dir>/state.json``, replaced atomically after each change::

    {"version": 1, "receivers": {"<application>/<receiver id>": {
      "opened": ["2026-12-05T10:00:00Z"],
      "keys": {"environment=... application=... measure=...": {
        "firing": {"<alert identity>": "<startsAt>"}, "issue": 12}},
      "stopped": "label-not-applied"}},
     "heartbeats": {"operator": "2026-12-05T10:00:00Z"}}

``heartbeats`` holds, for each heartbeat the configuration lists, the moment
``GET /v1/metrics`` reports: its last check-in, or when the program first
loaded it. So a restart neither forgets a check-in nor grants a new grace. It
is there only while the configuration lists heartbeats, and optional, so a
file written before the program knew them still loads; a heartbeat the
configuration no longer lists is forgotten.

``opened`` holds when the receiver opened each issue in the last 60 minutes,
which is what ``issuesPerHour`` counts. Each is written before the call that
opens the issue, so a process that dies after GitHub opened it still counts
it. It is taken off again when GitHub answers that call with a status other
than ``201``, which opened nothing, and kept when no answer came or a
``201`` could not be read; ``firing`` holds the alerts the
receiver has written about and that have not resolved since, and ``issue``
the number of the issue it last wrote them to. ``stopped`` is there only
while the receiver is stopped for ``label-not-applied``. ``issue`` and
``stopped`` are optional, so a file written before the program knew them
still loads.

Journal: one line per event on stderr, ``<event> key=value ...``. Values are
ids from the configuration, counts, statuses and checked label values; never
a token, a signing key, an annotation or anything else from a notification.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as dt
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import re
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn, cast

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence

PROGRAM = "cloudfall-receivers"
EXIT_USAGE = 2
EXIT_STATE = 3
EXIT_LISTEN = 4

OPERATOR = "operator"
MAX_BODY_BYTES = 1024 * 1024
MAX_GITHUB_ANSWER_BYTES = 64 * 1024 * 1024
ISSUES_PER_PAGE = 100
MAX_ISSUE_PAGES = 50
WINDOW_SECONDS = 3600
GITHUB_TIMEOUT_SECONDS = 20.0
WEBHOOK_TIMEOUT_SECONDS = 10.0
WEBHOOK_TRIES = 4
REQUEST_TIMEOUT_SECONDS = 30.0
DEFAULT_WAIT_SECONDS = 55.0
DEFAULT_WEBHOOK_BACKOFF_SECONDS = 1.0
DEFAULT_GITHUB_API = "https://api.github.com"
STATE_FILE = "state.json"
STATE_VERSION = 1
HEARTBEAT_METRIC = "cloudfall_heartbeat_last_seconds"
METRICS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

KINDS = ("symptom", "cause")
SEVERITIES = ("warning", "critical")
KEY_LABELS = ("error_class", "component")
MAX_ISSUES_PER_HOUR = 60
MAX_URL_LENGTH = 500

_ID = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
_MAX_ID_LENGTH = 63
_ERROR_CLASS = re.compile(r"[A-Za-z0-9_.:-]{1,100}")
_UNREADABLE = re.compile(r"unreadable-[0-9a-f]{12}")
_HEX = re.compile(r"[0-9a-fA-F]{1,64}")
_REPOSITORY = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}")
_CREDENTIAL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}")
_HEADER_VALUE = re.compile(r"[\x21-\x7e]{1,1024}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_AFTER = re.compile(r"-1|0|[1-9][0-9]{0,17}")
_LENGTH = re.compile(r"[0-9]{1,12}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_TIME = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?"
    r"(?:([Zz])|([+-])(\d{2}):(\d{2}))"
)
_JOURNAL_BARE = re.compile(r"[A-Za-z0-9_.:/-]+")
_MAX_LABEL_LENGTH = 50
_MAX_SUMMARY_LENGTH = 200

_HTTP_OK = 200
_HTTP_CREATED = 201
_HTTP_NO_CONTENT = 204
_HTTP_MULTIPLE_CHOICES = 300
_HTTP_BAD_REQUEST = 400
_HTTP_UNAUTHORIZED = 401
_HTTP_FORBIDDEN = 403
_HTTP_NOT_FOUND = 404
_HTTP_METHOD_NOT_ALLOWED = 405
_HTTP_CONFLICT = 409
_HTTP_LENGTH_REQUIRED = 411
_HTTP_TOO_LARGE = 413
_HTTP_NOT_IMPLEMENTED = 501
_HTTP_UNAVAILABLE = 503
_LAST_PORT = 65535
UNREADABLE_ANSWER = "unreadable-answer"
CREDENTIAL_MISSING = "credential-missing"
CREDENTIAL_UNREADABLE = "credential-unreadable"
CREDENTIAL_EMPTY = "credential-empty"
CREDENTIAL_UNUSABLE = "credential-unusable"
GITHUB_REFUSED = "github-refused"
LABEL_NOT_APPLIED = "label-not-applied"
# Every ``reason`` of a receiver that is not ready, on ``GET /v1/status`` and
# in the journal.
NOT_READY_REASONS = (
    CREDENTIAL_MISSING,
    CREDENTIAL_UNREADABLE,
    CREDENTIAL_EMPTY,
    CREDENTIAL_UNUSABLE,
    GITHUB_REFUSED,
    LABEL_NOT_APPLIED,
)
GITHUB_ERROR = "github-error"
ISSUE_NOT_CLOSED = "issue-not-closed"
WEBHOOK_NOT_2XX = "webhook-not-2xx"
WEBHOOK_NO_ANSWER = "webhook-no-answer"
NO_ANSWER = "no-answer"
# The body of a test issue: fixed, with no marker of a key and nothing from
# the request that asked for the test.
TEST_ISSUE_BODY = (
    "This issue tests a Cloudfall alert receiver. `cloudfall alerts"
    " test-receiver` opened it and closes it at once; no alert fired.\n"
)


class StartError(Exception):
    """A fault that stops the program before it serves, with its exit code."""

    def __init__(self, exit_code: int, message: str) -> None:
        """Keep the exit code beside the message."""
        super().__init__(message)
        self.exit_code = exit_code


class MalformedError(Exception):
    """A notification the program cannot read; ``reason`` is a fixed word."""

    def __init__(self, reason: str) -> None:
        """Keep the fixed word that names what was wrong."""
        super().__init__(reason)
        self.reason = reason


class UnreachableError(Exception):
    """A call out that got no answer; ``kind`` is the error's class name."""

    def __init__(self, kind: str) -> None:
        """Keep the class name of the error that ended the call."""
        super().__init__(kind)
        self.kind = kind


class GithubError(Exception):
    """GitHub answered a call with something other than what it asks for."""

    def __init__(self, operation: str, status: str) -> None:
        """Keep the call's name and the status (or the error's class name)."""
        super().__init__(f"{operation}: {status}")
        self.operation = operation
        self.status = status

    @property
    def refused(self) -> bool:
        """Whether GitHub refused the token (``401`` or ``403``)."""
        return self.status in {str(_HTTP_UNAUTHORIZED), str(_HTTP_FORBIDDEN)}

    @property
    def answered(self) -> bool:
        """Whether GitHub answered with a status other than the one asked for.

        Not so for a call that got no answer, or whose answer had the status
        asked for and a body that could not be read.
        """
        return self.status.isdigit()


class ReceiverStoppedError(Exception):
    """A receiver was marked not ready while a notification was under way."""


# --- The configuration -----------------------------------------------------


def _config_fault(path: str, expectation: str) -> NoReturn:
    message = f"configuration: {path}: {expectation}"
    raise StartError(EXIT_USAGE, message)


def _members(
    value: object, path: str, *, required: Sequence[str], optional: Sequence[str] = ()
) -> dict[str, object]:
    """Read a JSON object with exactly the named members."""
    if not isinstance(value, dict):
        _config_fault(path, "must be an object")
    for name in required:
        if name not in value:
            _config_fault(f"{path}.{name}", "is required")
    for name in value:
        if name not in required and name not in optional:
            _config_fault(path, "holds a member the program does not know")
    return cast("dict[str, object]", value)


def _resource_id(value: object, path: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > _MAX_ID_LENGTH
        or not _ID.fullmatch(value)
    ):
        _config_fault(path, "must be a resource id")
    return value


def _resource_ids(value: object, path: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        _config_fault(path, "must be a list of resource ids")
    ids = tuple(
        _resource_id(each, f"{path}[{index}]") for index, each in enumerate(value)
    )
    if len(set(ids)) != len(ids):
        _config_fault(path, "names an id twice")
    return ids


def _one_of(value: object, path: str, allowed: Sequence[str]) -> str:
    if not isinstance(value, str) or value not in allowed:
        _config_fault(path, "must be one of " + ", ".join(allowed))
    return value


def _printable(value: object, path: str, longest: int) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= longest
        or _CONTROL.search(value)
    ):
        _config_fault(
            path, f"must be 1 to {longest} characters with no control character"
        )
    return value


@dataclasses.dataclass(frozen=True)
class Url:
    """An ``https`` address, or an ``http`` one on a loopback IP literal."""

    secure: bool
    host: str
    port: int
    path: str

    @classmethod
    def parse(cls, value: object, path: str) -> Url:
        """Read a URL from the configuration, refusing what is not plain."""
        found = cls.read(value)
        if isinstance(found, str):
            _config_fault(path, found)
        return found

    @classmethod
    def read(cls, value: object) -> Url | str:  # noqa: PLR0911 - one per fault.
        """Read a URL; for one that is not plain, say what it must be instead."""
        if not isinstance(value, str) or not 1 <= len(value) <= MAX_URL_LENGTH:
            return f"must be a URL of at most {MAX_URL_LENGTH} characters"
        if _CONTROL.search(value) or " " in value or not value.isascii():
            return "must be an ASCII URL with no space or control"
        try:
            parts = urllib.parse.urlsplit(value)
            port = parts.port
        except ValueError:
            return "must be a URL"
        host = parts.hostname
        if not host or parts.username is not None or parts.password is not None:
            return "must name a host and no user"
        if parts.query or parts.fragment:
            return "must have no query and no fragment"
        if parts.scheme == "http":
            if not _is_loopback(host):
                return "must be https (http is for a loopback address)"
        elif parts.scheme != "https":
            return "must be https"
        secure = parts.scheme == "https"
        return cls(
            secure=secure,
            host=host,
            port=port if port is not None else (443 if secure else 80),
            path=parts.path,
        )


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclasses.dataclass(frozen=True)
class Rule:
    """An alert rule as the configuration declares it."""

    id: str
    measure: str
    kind: str
    severity: str
    summary: str

    @classmethod
    def parse(cls, rule_id: str, value: object, path: str) -> Rule:
        """Read one rule of an application."""
        members = _members(
            value, path, required=("measure", "kind", "severity", "summary")
        )
        return cls(
            id=_resource_id(rule_id, path),
            measure=_resource_id(members["measure"], f"{path}.measure"),
            kind=_one_of(members["kind"], f"{path}.kind", KINDS),
            severity=_one_of(members["severity"], f"{path}.severity", SEVERITIES),
            summary=_printable(
                members["summary"], f"{path}.summary", _MAX_SUMMARY_LENGTH
            ),
        )


@dataclasses.dataclass(frozen=True)
class Match:
    """Which rules a receiver takes; ``None`` matches any value."""

    measures: frozenset[str] | None = None
    kinds: frozenset[str] | None = None
    severities: frozenset[str] | None = None

    @classmethod
    def parse(cls, value: object, path: str) -> Match:
        """Read a receiver's ``match``."""
        members = _members(
            value, path, required=(), optional=("measure", "kind", "severity")
        )
        return cls(
            measures=cls._values(members, "measure", path, None),
            kinds=cls._values(members, "kind", path, KINDS),
            severities=cls._values(members, "severity", path, SEVERITIES),
        )

    @staticmethod
    def _values(
        members: Mapping[str, object],
        name: str,
        path: str,
        allowed: Sequence[str] | None,
    ) -> frozenset[str] | None:
        if name not in members:
            return None
        value = members[name]
        here = f"{path}.{name}"
        if not isinstance(value, list) or not value:
            _config_fault(here, "must be a list with at least one value")
        values = [
            _resource_id(each, f"{here}[{index}]")
            if allowed is None
            else _one_of(each, f"{here}[{index}]", allowed)
            for index, each in enumerate(value)
        ]
        if len(set(values)) != len(values):
            _config_fault(here, "names a value twice")
        return frozenset(values)

    def accepts(self, rule: Rule) -> bool:
        """Whether a rule's measure, kind and severity all match."""
        return (
            (self.measures is None or rule.measure in self.measures)
            and (self.kinds is None or rule.kind in self.kinds)
            and (self.severities is None or rule.severity in self.severities)
        )


def _credential_name(value: object, path: str) -> str:
    if not isinstance(value, str) or not _CREDENTIAL.fullmatch(value):
        _config_fault(path, "must be a file name in the credentials directory")
    return value


@dataclasses.dataclass(frozen=True)
class GithubIssue:
    """Where a receiver opens issues, and how many an hour."""

    repository: str
    label: str
    key: tuple[str, ...]
    issues_per_hour: int
    credential: str

    @classmethod
    def parse(cls, value: object, path: str) -> GithubIssue:
        """Read a receiver's ``githubIssue``."""
        members = _members(
            value,
            path,
            required=("repository", "label", "issuesPerHour", "tokenCredential"),
            optional=("key",),
        )
        repository = members["repository"]
        if (
            not isinstance(repository, str)
            or not _REPOSITORY.fullmatch(repository)
            # Neither part may be a path's own name for "here" or "up".
            or {".", ".."} & set(repository.split("/"))
        ):
            _config_fault(f"{path}.repository", "must be <owner>/<name>")
        label = _printable(members["label"], f"{path}.label", _MAX_LABEL_LENGTH)
        if "," in label:
            _config_fault(f"{path}.label", "must hold no comma")
        limit = members["issuesPerHour"]
        if type(limit) is not int or not 1 <= limit <= MAX_ISSUES_PER_HOUR:
            _config_fault(
                f"{path}.issuesPerHour",
                f"must be an integer from 1 to {MAX_ISSUES_PER_HOUR}",
            )
        return cls(
            repository=repository,
            label=label,
            key=cls._key(members.get("key", []), f"{path}.key"),
            issues_per_hour=limit,
            credential=_credential_name(
                members["tokenCredential"], f"{path}.tokenCredential"
            ),
        )

    @staticmethod
    def _key(value: object, path: str) -> tuple[str, ...]:
        if not isinstance(value, list):
            _config_fault(path, "must be a list")
        labels = tuple(
            _one_of(each, f"{path}[{index}]", KEY_LABELS)
            for index, each in enumerate(value)
        )
        if len(set(labels)) != len(labels):
            _config_fault(path, "names a label twice")
        return labels


@dataclasses.dataclass(frozen=True)
class Webhook:
    """Where a receiver posts, and the credential that signs the call."""

    url: Url
    credential: str

    @classmethod
    def parse(cls, value: object, path: str) -> Webhook:
        """Read a receiver's ``webhook``."""
        members = _members(value, path, required=("url", "signingCredential"))
        return cls(
            url=Url.parse(members["url"], f"{path}.url"),
            credential=_credential_name(
                members["signingCredential"], f"{path}.signingCredential"
            ),
        )


@dataclasses.dataclass(frozen=True)
class Receiver:
    """One receiver of an application: a GitHub repository or a webhook."""

    application: str
    id: str
    match: Match
    destination: GithubIssue | Webhook

    @classmethod
    def parse(cls, application: str, value: object, path: str) -> Receiver:
        """Read one receiver, which has exactly one destination."""
        members = _members(
            value, path, required=("id",), optional=("match", "githubIssue", "webhook")
        )
        if ("githubIssue" in members) == ("webhook" in members):
            _config_fault(path, "must have exactly one of githubIssue and webhook")
        destination: GithubIssue | Webhook
        if "githubIssue" in members:
            destination = GithubIssue.parse(
                members["githubIssue"], f"{path}.githubIssue"
            )
        else:
            destination = Webhook.parse(members["webhook"], f"{path}.webhook")
        return cls(
            application=application,
            id=_resource_id(members["id"], f"{path}.id"),
            match=(
                Match.parse(members["match"], f"{path}.match")
                if "match" in members
                else Match()
            ),
            destination=destination,
        )

    @property
    def name(self) -> str:
        """The receiver's name across applications."""
        return f"{self.application}/{self.id}"

    @property
    def fields(self) -> dict[str, str]:
        """What a journal line says of the receiver."""
        fields = {"application": self.application, "receiver": self.id}
        if isinstance(self.destination, GithubIssue):
            fields["repository"] = self.destination.repository
        return fields


@dataclasses.dataclass(frozen=True)
class Application:
    """An application: its components, its rules and its receivers."""

    id: str
    components: frozenset[str]
    rules: Mapping[str, Rule]
    receivers: tuple[Receiver, ...]

    @classmethod
    def parse(cls, application: str, value: object, path: str) -> Application:
        """Read one application."""
        members = _members(value, path, required=("components", "rules", "receivers"))
        rules = members["rules"]
        if not isinstance(rules, dict):
            _config_fault(f"{path}.rules", "must be an object")
        receivers = members["receivers"]
        if not isinstance(receivers, list):
            _config_fault(f"{path}.receivers", "must be a list")
        parsed = tuple(
            Receiver.parse(application, each, f"{path}.receivers[{index}]")
            for index, each in enumerate(receivers)
        )
        if len({each.id for each in parsed}) != len(parsed):
            _config_fault(f"{path}.receivers", "names a receiver id twice")
        return cls(
            id=application,
            components=frozenset(
                _resource_ids(members["components"], f"{path}.components")
            ),
            rules={
                rule_id: Rule.parse(rule_id, rule, f"{path}.rules.{rule_id}")
                for rule_id, rule in rules.items()
            },
            receivers=parsed,
        )


@dataclasses.dataclass(frozen=True)
class Config:
    """The loaded configuration and the digest ``/v1/status`` reports.

    ``github_api`` is the one member that is no part of the file, and so of
    the digest: the command line names it.
    """

    environment: str
    github_api: Url
    servers: frozenset[str]
    applications: Mapping[str, Application]
    sha256: str
    # The heartbeats that check in, in declared order; none without the member.
    heartbeats: tuple[str, ...] = ()

    @classmethod
    def load(cls, path: Path, github_api: Url) -> Config:
        """Read and check the configuration file; any fault stops the start."""
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            message = f"configuration: cannot read the file ({type(error).__name__})"
            raise StartError(EXIT_USAGE, message) from error
        try:
            loaded = json.loads(text, object_pairs_hook=_unique_members)
        except (ValueError, RecursionError) as error:
            message = "configuration: the file is not JSON with unique member names"
            raise StartError(EXIT_USAGE, message) from error
        members = _members(
            loaded,
            "configuration",
            required=("environment", "servers", "applications"),
            optional=("heartbeats",),
        )
        heartbeats: tuple[str, ...] = ()
        if "heartbeats" in members:
            heartbeats = _resource_ids(members["heartbeats"], "heartbeats")
            if not heartbeats:
                _config_fault("heartbeats", "must list at least one heartbeat")
        applications = members["applications"]
        if not isinstance(applications, dict):
            _config_fault("applications", "must be an object")
        if OPERATOR in applications:
            _config_fault(
                f"applications.{OPERATOR}", "is the name of the operator's route"
            )
        digest = hashlib.sha256(
            json.dumps(loaded, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return cls(
            environment=_resource_id(members["environment"], "environment"),
            github_api=github_api,
            servers=frozenset(_resource_ids(members["servers"], "servers")),
            applications={
                _resource_id(name, "applications"): Application.parse(
                    name, each, f"applications.{name}"
                )
                for name, each in applications.items()
            },
            sha256=digest,
            heartbeats=heartbeats,
        )

    @property
    def receivers(self) -> Iterator[Receiver]:
        """Every receiver, applications by id and receivers as declared."""
        for name in sorted(self.applications):
            yield from self.applications[name].receivers


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    members = dict(pairs)
    if len(members) != len(pairs):
        message = "a member is named twice"
        raise ValueError(message)
    return members


# --- Time ------------------------------------------------------------------


def utc_text(moment: dt.datetime) -> str:
    """Write a moment in UTC to the second, as every record here holds it."""
    utc = moment.astimezone(dt.UTC)
    return (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}"
        f"T{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}Z"
    )


def parse_time(value: object) -> dt.datetime | None:
    """Read an RFC 3339 time; ``None`` when ``value`` is not one."""
    if not isinstance(value, str):
        return None
    found = _TIME.fullmatch(value)
    if found is None:
        return None
    year, month, day, hour, minute, second = (int(found[each]) for each in range(1, 7))
    offset = dt.timedelta(0)
    if found[7] is None:
        offset = dt.timedelta(hours=int(found[9]), minutes=int(found[10]))
        if found[8] == "-":
            offset = -offset
    try:
        return dt.datetime(
            year,
            month,
            day,
            hour,
            minute,
            second,
            tzinfo=dt.timezone(offset),
        ).astimezone(dt.UTC)
    except (ValueError, OverflowError):
        return None


def _now() -> dt.datetime:
    return dt.datetime.fromtimestamp(time.time(), tz=dt.UTC)


# --- The journal -----------------------------------------------------------


class Journal:
    """One line per event on stderr; every value is checked before it gets here."""

    def __init__(self) -> None:
        """Start with the lock that keeps two threads' lines apart."""
        self._lock = threading.Lock()

    def write(self, event: str, **fields: str | int) -> None:
        """Write ``<event> key=value ...`` as one line."""
        parts = [event]
        for name, value in fields.items():
            text = str(value)
            if not _JOURNAL_BARE.fullmatch(text):
                text = json.dumps(text)
            parts.append(f"{name}={text}")
        with self._lock:
            sys.stderr.write(" ".join(parts) + "\n")
            sys.stderr.flush()


# --- A notification's alerts -----------------------------------------------


@dataclasses.dataclass(frozen=True)
class Alert:
    """What the program keeps of one alert, every value checked."""

    id: str
    rule: Rule
    firing: bool
    starts_at: str
    ends_at: str | None
    server: str | None
    component: str | None
    error_class: str | None

    @property
    def _labels(self) -> list[tuple[str, str]]:
        named = (
            ("server", self.server),
            ("component", self.component),
            ("error_class", self.error_class),
        )
        return [(name, value) for name, value in named if value is not None]

    def described(self) -> dict[str, str]:
        """Its form in a webhook's body."""
        described = {"rule": self.rule.id, "startsAt": self.starts_at}
        if self.ends_at is not None:
            described["endsAt"] = self.ends_at
        described.update(self._labels)
        return described

    def line(self) -> str:
        """Its line in an issue or a comment."""
        when = (
            f"firing since {self.starts_at}"
            if self.ends_at is None
            else f"resolved at {self.ends_at} (fired {self.starts_at})"
        )
        return "- " + ", ".join(
            [when, *(f"{name} `{value}`" for name, value in self._labels)]
        )


def checked_error_class(value: str) -> str:
    """Keep a class that reads as one; name any other by a digest."""
    if _ERROR_CLASS.fullmatch(value):
        return value
    digest = hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()
    return "unreadable-" + digest[:12]


def _malformed(reason: str) -> NoReturn:
    raise MalformedError(reason)


@dataclasses.dataclass(frozen=True)
class Alerts:
    """A notification's alerts, and those left out of it.

    ``dropped`` counts the alerts of a rule the application does not
    declare; ``unreadable`` holds the fixed word for each alert that could
    not be read.
    """

    alerts: list[Alert]
    dropped: int
    unreadable: list[str]


def read_alerts(config: Config, application: Application, payload: object) -> Alerts:
    """Read a notification's alerts, leaving out each one it cannot read.

    Alertmanager does not send a notification again on a ``4xx``, so one
    alert that cannot be read does not lose the others: it is dropped and
    counted. Only a payload that is not a list of alerts, or one none of
    whose alerts can be read, is refused.
    """
    if not isinstance(payload, dict):
        _malformed("payload")
    listed = payload.get("alerts")
    if not isinstance(listed, list):
        _malformed("alerts")
    alerts: dict[str, Alert] = {}
    dropped = 0
    unreadable: list[str] = []
    for each in listed:
        try:
            alert = _read_alert(config, application, each)
        except MalformedError as error:
            unreadable.append(error.reason)
            continue
        if alert is None:
            dropped += 1
        else:
            alerts[alert.id] = alert
    if unreadable and len(unreadable) == len(listed):
        _malformed(unreadable[0])
    return Alerts(alerts=list(alerts.values()), dropped=dropped, unreadable=unreadable)


def _label(labels: Mapping[str, object], name: str) -> str | None:
    value = labels.get(name)
    if value is not None and not isinstance(value, str):
        _malformed("label")
    return value


def _read_alert(config: Config, application: Application, each: object) -> Alert | None:
    """Read one alert; ``None`` when its rule is not the application's."""
    if not isinstance(each, dict):
        _malformed("alert")
    labels = each.get("labels")
    if not isinstance(labels, dict):
        _malformed("labels")
    rule = application.rules.get(_label(labels, "cloudfall_rule") or "")
    if rule is None:
        return None
    status = each.get("status")
    if status not in {"firing", "resolved"}:
        _malformed("status")
    started = parse_time(each.get("startsAt"))
    ended = parse_time(each.get("endsAt")) if status == "resolved" else None
    if started is None or (status == "resolved" and ended is None):
        _malformed("time")
    server = _label(labels, "server")
    component = _label(labels, "component")
    error_class = _label(labels, "error_class")
    alert = Alert(
        id="",
        rule=rule,
        firing=status == "firing",
        starts_at=utc_text(started),
        ends_at=None if ended is None else utc_text(ended),
        server=server if server in config.servers else None,
        component=component if component in application.components else None,
        error_class=None if error_class is None else checked_error_class(error_class),
    )
    return dataclasses.replace(alert, id=_identity(each.get("fingerprint"), alert))


def _identity(fingerprint: object, alert: Alert) -> str:
    """Alertmanager's fingerprint when it is hex, else one from checked values."""
    if isinstance(fingerprint, str) and _HEX.fullmatch(fingerprint):
        return fingerprint.lower()
    checked = (alert.rule.id, alert.server, alert.component, alert.error_class)
    return hashlib.sha256(
        "\x1f".join(part or "" for part in checked).encode("utf-8")
    ).hexdigest()[:16]


@dataclasses.dataclass(frozen=True)
class IssueKey:
    """What one issue is about: a measure of an application, and key labels."""

    environment: str
    application: str
    measure: str
    error_class: str | None = None
    component: str | None = None

    @property
    def text(self) -> str:
        """The key as the marker and the state file write it."""
        parts = [
            f"environment={self.environment}",
            f"application={self.application}",
            f"measure={self.measure}",
        ]
        if self.error_class is not None:
            parts.append(f"error_class={self.error_class}")
        if self.component is not None:
            parts.append(f"component={self.component}")
        return " ".join(parts)

    @property
    def marker(self) -> str:
        """The line that marks an issue as this key's."""
        return f"<!-- cloudfall:alert {self.text} -->"

    @property
    def title(self) -> str:
        """The issue's title."""
        values = [
            each for each in (self.error_class, self.component) if each is not None
        ]
        return " ".join(
            [f"[{self.environment}] {self.application}: {self.measure}", *values]
        )


def _in_order(alerts: Iterable[Alert]) -> list[Alert]:
    return sorted(alerts, key=lambda each: (each.starts_at, each.id))


def _rule_blocks(alerts: Iterable[Alert]) -> list[str]:
    """One block per rule: its id, summary, kind, severity and alert lines."""
    by_rule: dict[str, list[Alert]] = {}
    for alert in _in_order(alerts):
        by_rule.setdefault(alert.rule.id, []).append(alert)
    blocks = []
    for rule_id in sorted(by_rule):
        rule = by_rule[rule_id][0].rule
        blocks.append(
            "\n".join(
                [
                    f"Rule `{rule.id}`: {rule.summary}",
                    f"Kind: {rule.kind}. Severity: {rule.severity}.",
                    "",
                    *(each.line() for each in by_rule[rule_id]),
                ]
            )
        )
    return blocks


def issue_body(key: IssueKey, firing: Sequence[Alert]) -> str:
    """Write a new issue's body: the marker, then each rule and its alerts."""
    return "\n\n".join([key.marker, *_rule_blocks(firing)]) + "\n"


def comment_body(fired: Sequence[Alert], resolved: Sequence[Alert]) -> str:
    """Write a comment's body: the alerts that are new, and those resolved."""
    parts = []
    if fired:
        parts += ["More alerts are firing.", *_rule_blocks(fired)]
    if resolved:
        parts += ["Alerts resolved.", *_rule_blocks(resolved)]
    return "\n\n".join(parts) + "\n"


# --- Calls out -------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Request:
    """One call out."""

    method: str
    target: str
    headers: Mapping[str, str]
    body: bytes | None


@dataclasses.dataclass(frozen=True)
class Answer:
    """The status and the body of an answer to a call out."""

    status: int
    body: bytes


class Outbound:
    """Calls out: straight to the host, TLS verified, no redirect followed."""

    def __init__(self) -> None:
        """Build the one TLS context every call verifies with."""
        self._tls = ssl.create_default_context()

    def call(
        self, url: Url, request: Request, *, timeout: float, read_limit: int
    ) -> Answer:
        """Make one request; read up to ``read_limit`` bytes of its answer."""
        connection: http.client.HTTPConnection
        if url.secure:
            connection = http.client.HTTPSConnection(
                url.host, url.port, timeout=timeout, context=self._tls
            )
        else:
            connection = http.client.HTTPConnection(url.host, url.port, timeout=timeout)
        try:
            connection.request(
                request.method,
                request.target,
                body=request.body,
                headers=dict(request.headers),
            )
            response = connection.getresponse()
            data = response.read(read_limit + 1) if read_limit else b""
        except (OSError, http.client.HTTPException) as error:
            raise UnreachableError(type(error).__name__) from error
        finally:
            connection.close()
        if len(data) > read_limit:
            kind = "AnswerTooLarge"
            raise UnreachableError(kind)
        return Answer(status=response.status, body=data)


# --- The state -------------------------------------------------------------


@dataclasses.dataclass
class _ReceiverState:
    opened: list[dt.datetime] = dataclasses.field(default_factory=list)
    keys: dict[str, dict[str, str]] = dataclasses.field(default_factory=dict)
    # The issue each key's alerts were last written to, by the key's text.
    issues: dict[str, int] = dataclasses.field(default_factory=dict)
    # Stopped for ``label-not-applied``, until a test issue carries the label.
    stopped: bool = False


class State:
    """What each receiver wrote about, when it opened issues, a stop; on disk."""

    def __init__(
        self,
        directory: Path,
        receivers: Iterable[str],
        journal: Journal,
        heartbeats: Sequence[str] = (),
    ) -> None:
        """Load the state file, and prove the directory takes a new one.

        A heartbeat the file does not hold is given the moment of this load
        as its last check-in, and the file keeps it.
        """
        self._path = directory / STATE_FILE
        self._journal = journal
        self._lock = threading.Lock()
        self._receivers = {name: _ReceiverState() for name in receivers}
        self._declared_heartbeats = tuple(heartbeats)
        self._heartbeats: dict[str, dt.datetime] = {}
        try:
            if not directory.is_dir():
                message = "state: --state-dir is not a directory"
                raise StartError(EXIT_STATE, message)
            if self._path.exists():
                self._load(self._path.read_text(encoding="utf-8"))
            loaded_at = _now().replace(microsecond=0)
            for heartbeat in self._declared_heartbeats:
                self._heartbeats.setdefault(heartbeat, loaded_at)
            self._save()
        except (OSError, UnicodeDecodeError) as error:
            message = (
                "state: cannot read or write the state directory"
                f" ({type(error).__name__})"
            )
            raise StartError(EXIT_STATE, message) from error

    def _load(self, text: str) -> None:
        fault = StartError(EXIT_STATE, f"state: {STATE_FILE} is malformed")
        try:
            loaded = json.loads(text, object_pairs_hook=_unique_members)
        except (ValueError, RecursionError) as error:
            raise fault from error
        # ``heartbeats`` is newer than the file's first form, and optional.
        if (
            not isinstance(loaded, dict)
            or not {"version", "receivers"}
            <= set(loaded)
            <= {"version", "receivers", "heartbeats"}
            or loaded["version"] != STATE_VERSION
            or not isinstance(loaded["receivers"], dict)
        ):
            raise fault
        self._load_heartbeats(loaded.get("heartbeats", {}), fault)
        for name, stored in loaded["receivers"].items():
            # ``stopped`` is newer than the file's first form, and optional.
            if (
                not isinstance(stored, dict)
                or not {"opened", "keys"}
                <= set(stored)
                <= {"opened", "keys", "stopped"}
                or stored.get("stopped", LABEL_NOT_APPLIED) != LABEL_NOT_APPLIED
            ):
                raise fault
            keys, issues = self._keys(stored["keys"], fault)
            state = _ReceiverState(
                opened=self._opened(stored["opened"], fault),
                keys=keys,
                issues=issues,
                stopped="stopped" in stored,
            )
            # A receiver the configuration no longer declares is forgotten.
            if name in self._receivers:
                self._receivers[name] = state

    def _load_heartbeats(self, stored: object, fault: StartError) -> None:
        """Keep each declared heartbeat's moment; forget any other one."""
        if not isinstance(stored, dict):
            raise fault
        for heartbeat, written in stored.items():
            moment = parse_time(written)
            if not _ID.fullmatch(heartbeat) or moment is None:
                raise fault
            if heartbeat in self._declared_heartbeats:
                self._heartbeats[heartbeat] = moment

    @staticmethod
    def _opened(stored: object, fault: StartError) -> list[dt.datetime]:
        if not isinstance(stored, list):
            raise fault
        opened = []
        for each in stored:
            moment = parse_time(each)
            if moment is None:
                raise fault
            opened.append(moment)
        return opened

    @staticmethod
    def _keys(
        stored: object, fault: StartError
    ) -> tuple[dict[str, dict[str, str]], dict[str, int]]:
        if not isinstance(stored, dict):
            raise fault
        keys: dict[str, dict[str, str]] = {}
        issues: dict[str, int] = {}
        for key, entry in stored.items():
            # ``issue`` is newer than the file's first form, and optional.
            if not isinstance(entry, dict) or not (
                {"firing"} <= set(entry) <= {"firing", "issue"}
            ):
                raise fault
            firing = entry["firing"]
            if not isinstance(firing, dict) or not all(
                _HEX.fullmatch(identity) and parse_time(started) is not None
                for identity, started in firing.items()
            ):
                raise fault
            keys[key] = dict(firing)
            if "issue" in entry:
                number = entry["issue"]
                if type(number) is not int or number < 1:
                    raise fault
                issues[key] = number
        return keys, issues

    def _save(self) -> None:
        """Replace the state file atomically; the caller holds the lock."""
        horizon = _now() - dt.timedelta(seconds=WINDOW_SECONDS)
        receivers = {}
        for name in sorted(self._receivers):
            state = self._receivers[name]
            state.opened = [each for each in state.opened if each > horizon]
            state.keys = {key: firing for key, firing in state.keys.items() if firing}
            state.issues = {
                key: number for key, number in state.issues.items() if key in state.keys
            }
            keys: dict[str, dict[str, object]] = {}
            for key in sorted(state.keys):
                keys[key] = {"firing": dict(sorted(state.keys[key].items()))}
                if key in state.issues:
                    keys[key]["issue"] = state.issues[key]
            receivers[name] = {
                "opened": [utc_text(each) for each in state.opened],
                "keys": keys,
            }
            if state.stopped:
                receivers[name]["stopped"] = LABEL_NOT_APPLIED
        saved: dict[str, object] = {"version": STATE_VERSION, "receivers": receivers}
        if self._heartbeats:
            saved["heartbeats"] = {
                heartbeat: utc_text(self._heartbeats[heartbeat])
                for heartbeat in sorted(self._heartbeats)
            }
        text = json.dumps(saved, indent=1)
        scratch = self._path.with_name(STATE_FILE + ".new")
        scratch.touch(mode=0o600, exist_ok=True)
        with scratch.open("w", encoding="utf-8") as handle:
            handle.write(text + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        scratch.replace(self._path)
        directory = os.open(self._path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def check_in(self, heartbeat: str) -> None:
        """Keep now, to the second, as a declared heartbeat's last check-in."""
        moment = _now().replace(microsecond=0)
        with self._lock:
            self._heartbeats[heartbeat] = moment
            self._save_or_exit()

    def last_check_ins(self) -> list[tuple[str, dt.datetime]]:
        """Name each declared heartbeat's last check-in, in declared order."""
        with self._lock:
            return [
                (heartbeat, self._heartbeats[heartbeat])
                for heartbeat in self._declared_heartbeats
            ]

    def written_about(self, receiver: str, key: IssueKey) -> dict[str, str]:
        """Name the alerts of a key the receiver wrote about, and their starts."""
        with self._lock:
            return dict(self._receivers[receiver].keys.get(key.text, {}))

    def opened_in_window(self, receiver: str) -> int:
        """Count the issues the receiver opened in the last 60 minutes."""
        horizon = _now() - dt.timedelta(seconds=WINDOW_SECONDS)
        with self._lock:
            return sum(1 for each in self._receivers[receiver].opened if each > horizon)

    def issue_of(self, receiver: str, key: IssueKey, alerts: set[str]) -> int | None:
        """Name the issue recorded for a key, if the receiver wrote any of ``alerts``.

        ``alerts`` are identities; the key's issue counts only while one of
        them is among the alerts the receiver wrote about and that still fire.
        """
        with self._lock:
            state = self._receivers[receiver]
            if alerts.isdisjoint(state.keys.get(key.text, {})):
                return None
            return state.issues.get(key.text)

    def stopped(self, receiver: str) -> bool:
        """Whether the receiver is stopped for an issue left without its label."""
        with self._lock:
            return self._receivers[receiver].stopped

    def stop(self, receiver: str, *, stopped: bool) -> None:
        """Keep, or end, a receiver's stop for ``label-not-applied``, and save it."""
        with self._lock:
            state = self._receivers[receiver]
            if state.stopped is stopped:
                return
            state.stopped = stopped
            self._save_or_exit()

    def count_opening(self, receiver: str) -> dt.datetime:
        """Count an issue the receiver is about to open, save it; return when."""
        moment = _now()
        with self._lock:
            self._receivers[receiver].opened.append(moment)
            self._save_or_exit()
        return moment

    def uncount_opening(self, receiver: str, moment: dt.datetime) -> None:
        """Take back the count of an issue GitHub did not open, and save it."""
        with self._lock:
            opened = self._receivers[receiver].opened
            if moment in opened:
                opened.remove(moment)
                self._save_or_exit()

    def record(
        self,
        receiver: str,
        key: IssueKey,
        *,
        fired: Iterable[Alert] = (),
        resolved: Iterable[Alert] = (),
        number: int | None = None,
    ) -> None:
        """Keep what the receiver just wrote about a key, and save it.

        ``number`` is the issue it wrote to.
        """
        with self._lock:
            state = self._receivers[receiver]
            firing = state.keys.setdefault(key.text, {})
            for alert in fired:
                firing[alert.id] = alert.starts_at
            for alert in resolved:
                firing.pop(alert.id, None)
            if number is not None:
                state.issues[key.text] = number
            self._save_or_exit()

    def _save_or_exit(self) -> None:
        """Save the state; the caller holds the lock.

        A state that cannot be saved stops the program: after a restart it
        would write about the same alerts again, forget the hour's count and
        forget a stop, so it does not run on without it.
        """
        try:
            self._save()
        except OSError as error:
            self._journal.write("state-write-failed", error=type(error).__name__)
            os._exit(EXIT_STATE)


class KeyLocks:
    """One lock per repository and key, kept only while someone holds it."""

    def __init__(self) -> None:
        """Start with no lock."""
        self._guard = threading.Lock()
        self._locks: dict[tuple[str, str], tuple[threading.Lock, int]] = {}

    @contextlib.contextmanager
    def held(self, repository: str, key: IssueKey) -> Iterator[None]:
        """Hold the lock of a repository's key for the block."""
        name = (repository, key.text)
        with self._guard:
            lock, users = self._locks.get(name, (threading.Lock(), 0))
            self._locks[name] = (lock, users + 1)
        try:
            with lock:
                yield
        finally:
            with self._guard:
                lock, users = self._locks[name]
                if users == 1:
                    del self._locks[name]
                else:
                    self._locks[name] = (lock, users - 1)


# --- The github-issue receiver ---------------------------------------------


def issue_url(repository: str, number: int) -> str:
    """Build an issue's address from the declared repository, never GitHub's answer."""
    return f"https://github.com/{repository}/issues/{number}"


def test_issue_title(receiver: Receiver) -> str:
    """Title a receiver's test issue: ids from the configuration alone."""
    return f"Cloudfall receiver test: {receiver.name}"


@dataclasses.dataclass(frozen=True)
class Written:
    """An issue a delivery opened or commented on, by whom and for which alerts."""

    receiver: str
    number: int
    alerts: frozenset[str]

    @classmethod
    def of(cls, receiver: Receiver, number: int, alerts: Iterable[Alert]) -> Written:
        """Name an issue a receiver wrote to."""
        return cls(
            receiver=receiver.name,
            number=number,
            alerts=frozenset(each.id for each in alerts),
        )


class GithubCall:
    """The calls of one receiver to its repository, with its token."""

    def __init__(
        self, api: Url, outbound: Outbound, target: GithubIssue, token: str
    ) -> None:
        """Keep the token where it goes: the ``Authorization`` header."""
        self.target = target
        self._api = api
        self._outbound = outbound
        self._headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": PROGRAM,
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _call(
        self,
        operation: str,
        target: str,
        sent: object,
        expected: int,
        method: str | None = None,
    ) -> object:
        """``GET`` a repository's path, or send it ``sent`` (a ``POST`` by default)."""
        body = None
        headers = dict(self._headers)
        if sent is not None:
            body = json.dumps(sent).encode("utf-8")
            headers["Content-Type"] = "application/json"
        base = self._api.path.rstrip("/")
        request = Request(
            method=method or ("GET" if sent is None else "POST"),
            target=f"{base}/repos/{self.target.repository}{target}",
            headers=headers,
            body=body,
        )
        try:
            answer = self._outbound.call(
                self._api,
                request,
                timeout=GITHUB_TIMEOUT_SECONDS,
                read_limit=MAX_GITHUB_ANSWER_BYTES,
            )
        except UnreachableError as error:
            raise GithubError(operation, error.kind) from error
        if answer.status != expected:
            raise GithubError(operation, str(answer.status))
        try:
            return cast("object", json.loads(answer.body))
        except (ValueError, RecursionError) as error:
            raise GithubError(operation, UNREADABLE_ANSWER) from error

    def open_issue_of(self, key: IssueKey) -> int | None:
        """Find the lowest open issue whose body carries the key's marker."""
        operation = "list-issues"
        label = urllib.parse.quote(self.target.label, safe="")
        found: list[int] = []
        for page in range(1, MAX_ISSUE_PAGES + 1):
            listed = self._call(
                operation,
                f"/issues?state=open&labels={label}"
                f"&per_page={ISSUES_PER_PAGE}&page={page}",
                None,
                _HTTP_OK,
            )
            if not isinstance(listed, list):
                raise GithubError(operation, UNREADABLE_ANSWER)
            found += [
                _issue_number(each, operation)
                for each in listed
                if _carries(each, key.marker)
            ]
            if len(listed) < ISSUES_PER_PAGE:
                return min(found, default=None)
        raise GithubError(operation, "too-many-issues")

    def open(self, title: str, body: str) -> tuple[int, bool]:
        """Open an issue with the declared label.

        Return its number, and whether GitHub's answer carries the label:
        GitHub drops the labels of a new issue, and still answers ``201``,
        when the token's account may open issues but not label them.
        """
        operation = "open-issue"
        created = self._call(
            operation,
            "/issues",
            {"title": title, "body": body, "labels": [self.target.label]},
            _HTTP_CREATED,
        )
        return _issue_number(created, operation), _labelled(created, self.target.label)

    def comment(self, number: int, body: str) -> None:
        """Comment on an issue."""
        self._call(
            "comment", f"/issues/{number}/comments", {"body": body}, _HTTP_CREATED
        )

    def close(self, number: int) -> bool:
        """Close an issue; whether GitHub's answer says it is closed."""
        closed = self._call(
            "close-issue", f"/issues/{number}", {"state": "closed"}, _HTTP_OK, "PATCH"
        )
        return isinstance(closed, dict) and closed.get("state") == "closed"


def _carries(issue: object, marker: str) -> bool:
    """Whether a listed item is an issue (no pull request) with the marker."""
    if not isinstance(issue, dict):
        operation = "list-issues"
        raise GithubError(operation, UNREADABLE_ANSWER)
    if "pull_request" in issue:
        return False
    body = issue.get("body")
    if not isinstance(body, str):
        return False
    # A line ends at a line feed (after a carriage return, as GitHub's own
    # form writes it) and nowhere else: ``splitlines`` would also end one at
    # a form feed or U+2028, and take the marker out of the middle of a line.
    return marker in [line.removesuffix("\r") for line in body.split("\n")]


def _issue_number(issue: object, operation: str) -> int:
    number = issue.get("number") if isinstance(issue, dict) else None
    if type(number) is not int or number < 1:
        raise GithubError(operation, UNREADABLE_ANSWER)
    return number


def _labelled(issue: object, label: str) -> bool:
    """Whether an issue GitHub answered with has the label, by GitHub's rule.

    GitHub tells label names apart without regard to case.
    """
    labels = issue.get("labels") if isinstance(issue, dict) else None
    if not isinstance(labels, list):
        return False
    names = [each.get("name") if isinstance(each, dict) else each for each in labels]
    return any(
        isinstance(name, str) and name.casefold() == label.casefold() for name in names
    )


class GithubIssues:
    """Opens one issue per key and comments on it, through GitHub's REST API."""

    def __init__(
        self,
        config: Config,
        outbound: Outbound,
        state: State,
        journal: Journal,
        credentials: Credentials,
    ) -> None:
        """Keep what the receiver works with."""
        self._api = config.github_api
        self._outbound = outbound
        self._state = state
        self._journal = journal
        self._credentials = credentials
        self._locks = KeyLocks()
        # One new issue at a time per receiver: the answer to one decides
        # whether the receiver may open the next.
        self._opening = {each.name: threading.Lock() for each in config.receivers}

    def call(self, target: GithubIssue, token: str) -> GithubCall:
        """Prepare the calls of a receiver with its token."""
        return GithubCall(self._api, self._outbound, target, token)

    def handle(
        self, receiver: Receiver, call: GithubCall, key: IssueKey, alerts: list[Alert]
    ) -> Written | None:
        """Write what is new about a key; ``None`` when nothing was written.

        One notification at a time per repository and key, so two never both
        find no open issue and both open one.
        """
        repository = call.target.repository
        with self._locks.held(repository, key):
            if not self._credentials.ready(receiver):
                raise ReceiverStoppedError
            known = self._state.written_about(receiver.name, key)
            # New: not written about, or fired again since (another start).
            fired = [
                each
                for each in alerts
                if each.firing and known.get(each.id) != each.starts_at
            ]
            resolved = [each for each in alerts if not each.firing and each.id in known]
            if not fired and not resolved:
                return None
            number = call.open_issue_of(key)
            if number is None:
                if resolved:
                    # No open issue to tell: only forget that they fired.
                    self._state.record(receiver.name, key, resolved=resolved)
                firing = [each for each in alerts if each.firing]
                return self._open(receiver, call, key, firing) if fired else None
            call.comment(number, comment_body(fired, resolved))
            self._state.record(
                receiver.name, key, fired=fired, resolved=resolved, number=number
            )
            self._journal.write(
                "issue-commented", **receiver.fields, number=number, key=key.text
            )
            return Written.of(receiver, number, [*fired, *resolved])

    def _open(
        self, receiver: Receiver, call: GithubCall, key: IssueKey, firing: list[Alert]
    ) -> Written | None:
        """Open a key's issue, unless the receiver's limit holds it back.

        An issue GitHub left without the declared label stops the receiver:
        the list by label would never find it, so every later alert of the
        key would open one more. That issue is kept as written and counted,
        and the receiver writes nothing further until a test issue carries
        the label.
        """
        limit = call.target.issues_per_hour
        with self._opening[receiver.name]:
            if not self._credentials.ready(receiver):
                raise ReceiverStoppedError
            if self._state.opened_in_window(receiver.name) >= limit:
                self._journal.write(
                    "issue-held-back", **receiver.fields, limit=limit, key=key.text
                )
                return None
            # Counted before the call: a process that dies after GitHub's 201
            # has still counted the issue, so no hour opens one past the
            # limit. A call GitHub answered with another status opened
            # nothing and is taken off again, so Alertmanager's retries are
            # not held back; one with no answer, or an unreadable 201, may
            # have opened the issue and stays counted.
            counted = self._state.count_opening(receiver.name)
            try:
                number, labelled = call.open(key.title, issue_body(key, firing))
            except GithubError as fault:
                if fault.answered:
                    self._state.uncount_opening(receiver.name, counted)
                raise
            self._state.record(receiver.name, key, fired=firing, number=number)
            self._journal.write(
                "issue-opened", **receiver.fields, number=number, key=key.text
            )
            if not labelled:
                self._credentials.stop(receiver, LABEL_NOT_APPLIED)
        return Written.of(receiver, number, firing)

    def test(self, receiver: Receiver, target: GithubIssue) -> dict[str, object]:
        """Open one test issue, check its label and close it at once.

        Return what the test found, as the route answers it. The issue has
        no marker, is not counted toward the hour's limit and leaves no key
        in the state. It is opened under the receiver's own lock, so no
        notification opens an issue of the receiver at the same moment, and
        what it shows decides as a notification's issue would: an issue
        without the label stops the receiver, and one with it ends that stop.
        A receiver that is not ready for any other reason makes no call.
        """
        with self._opening[receiver.name]:
            reason = self._credentials.reason(receiver)
            if reason not in {None, LABEL_NOT_APPLIED}:
                self._journal.write("receiver-skipped", **receiver.fields)
                return {"fault": reason}
            call = self.call(target, self._credentials.value(receiver).decode("ascii"))
            try:
                number, labelled = call.open(
                    test_issue_title(receiver), TEST_ISSUE_BODY
                )
            except GithubError as fault:
                return {"fault": GITHUB_ERROR, **self._failed(receiver, fault)}
            if labelled:
                self._credentials.resume(receiver)
            else:
                self._credentials.stop(receiver, LABEL_NOT_APPLIED)
        found: dict[str, object] = {
            "number": number,
            "url": issue_url(target.repository, number),
            "labelApplied": labelled,
        }
        try:
            found["closed"] = call.close(number)
        except GithubError as fault:
            found["closed"] = False
            found.update(self._failed(receiver, fault))
        self._journal.write(
            "receiver-tested",
            **receiver.fields,
            number=number,
            labelled=str(labelled).lower(),
            closed=str(found["closed"]).lower(),
        )
        if not labelled:
            found["fault"] = LABEL_NOT_APPLIED
        elif not found["closed"]:
            found["fault"] = ISSUE_NOT_CLOSED
        return found

    def _failed(self, receiver: Receiver, fault: GithubError) -> dict[str, object]:
        """Write a failed call of a test to the journal; a refused token stops.

        Return what the test's answer says of the call: its ``githubStatus``,
        and ``stopped`` when the call stopped the receiver, so the one who
        asked for the test reads the stop in its answer.
        """
        self._journal.write(
            "github-error",
            **receiver.fields,
            operation=fault.operation,
            status=fault.status,
        )
        if not fault.refused:
            return {"githubStatus": fault.status}
        self._credentials.stop(receiver, GITHUB_REFUSED)
        return {"githubStatus": fault.status, "stopped": GITHUB_REFUSED}


# --- The webhook receiver --------------------------------------------------


class Webhooks:
    """Posts one signed body to a webhook, and tries again when it fails."""

    def __init__(self, outbound: Outbound, journal: Journal, backoff: float) -> None:
        """Keep the pause before the first retry."""
        self._outbound = outbound
        self._journal = journal
        self._backoff = backoff

    @staticmethod
    def _request(target: Webhook, signing_key: bytes, body: bytes) -> Request:
        """Build the signed ``POST`` of ``body``."""
        signature = hmac.new(signing_key, body, hashlib.sha256).hexdigest()
        return Request(
            method="POST",
            target=target.url.path or "/",
            headers={
                "Content-Type": "application/json",
                "User-Agent": PROGRAM,
                "X-Cloudfall-Signature": f"sha256={signature}",
            },
            body=body,
        )

    def test(
        self, receiver: Receiver, target: Webhook, signing_key: bytes, body: bytes
    ) -> int | None:
        """Post ``body`` once; return the status, ``None`` when none came."""
        try:
            answer = self._outbound.call(
                target.url,
                self._request(target, signing_key, body),
                timeout=WEBHOOK_TIMEOUT_SECONDS,
                read_limit=0,
            )
        except UnreachableError as error:
            self._journal.write(
                "webhook-test-failed", **receiver.fields, last=error.kind
            )
            return None
        self._journal.write("webhook-tested", **receiver.fields, status=answer.status)
        return answer.status

    def send(
        self, receiver: Receiver, target: Webhook, signing_key: bytes, body: bytes
    ) -> None:
        """Post ``body``; after the last failed try, write one journal line."""
        request = self._request(target, signing_key, body)
        last = ""
        for attempt in range(WEBHOOK_TRIES):
            if attempt:
                time.sleep(self._backoff * 2 ** (attempt - 1))
            try:
                answer = self._outbound.call(
                    target.url, request, timeout=WEBHOOK_TIMEOUT_SECONDS, read_limit=0
                )
            except UnreachableError as error:
                last = error.kind
                continue
            if _HTTP_OK <= answer.status < _HTTP_MULTIPLE_CHOICES:
                self._journal.write(
                    "webhook-delivered",
                    **receiver.fields,
                    status=answer.status,
                    tries=attempt + 1,
                )
                return
            last = f"status-{answer.status}"
        self._journal.write(
            "webhook-failed", **receiver.fields, tries=WEBHOOK_TRIES, last=last
        )


# --- The bridge ------------------------------------------------------------


class Wake:
    """The count of operator notifications, and those who wait for the next."""

    def __init__(self, seconds: float) -> None:
        """Start at 0, as every start of the program does."""
        self._changed = threading.Condition()
        self._sequence = 0
        self._seconds = seconds

    def notify(self) -> None:
        """Count one notification and let every waiter go."""
        with self._changed:
            self._sequence += 1
            self._changed.notify_all()

    def wait(self, after: int) -> int:
        """Return the sequence once it is not ``after``, or after the wait.

        Held only while the sequence equals ``after``. One above it is from
        before a restart, which set the sequence back to 0: the asker learns
        that at once, not after the whole wait.
        """
        with self._changed:
            self._changed.wait_for(
                lambda: self._sequence != after, timeout=self._seconds
            )
            return self._sequence


@dataclasses.dataclass(frozen=True)
class Pauses:
    """The two waits the command line sets, which a test shortens."""

    wait_seconds: float
    webhook_backoff_seconds: float


class Credentials:
    """Each receiver's credential, read once, and which receivers are ready."""

    def __init__(
        self, directory: Path, config: Config, journal: Journal, state: State
    ) -> None:
        """Read every receiver's credential; one that is missing is not ready.

        Nor is a github-issue receiver the state file holds stopped: the
        stop for an issue left without its label outlives a restart. A
        webhook receiver declared under a stopped receiver's id is not
        held to it: it opens no issue, so no test could end that stop.
        """
        self._journal = journal
        self._state = state
        self._lock = threading.Lock()
        self._values: dict[str, bytes] = {}
        self._unready: dict[str, str] = {}
        for receiver in config.receivers:
            reason = self._read(directory / receiver.destination.credential, receiver)
            if (
                reason is None
                and isinstance(receiver.destination, GithubIssue)
                and state.stopped(receiver.name)
            ):
                reason = LABEL_NOT_APPLIED
            if reason is not None:
                self._mark(receiver, reason)

    def _read(self, path: Path, receiver: Receiver) -> str | None:
        """Keep a credential; return why it cannot be used, if it cannot."""
        try:
            value = path.read_bytes().strip()
        except FileNotFoundError:
            return CREDENTIAL_MISSING
        except OSError:
            return CREDENTIAL_UNREADABLE
        if not value:
            return CREDENTIAL_EMPTY
        if isinstance(receiver.destination, GithubIssue) and not (
            _HEADER_VALUE.fullmatch(value.decode("latin-1"))
        ):
            return CREDENTIAL_UNUSABLE
        self._values[receiver.name] = value
        return None

    def _mark(self, receiver: Receiver, reason: str) -> None:
        with self._lock:
            self._unready[receiver.name] = reason
        self._journal.write("receiver-not-ready", **receiver.fields, reason=reason)

    def reason(self, receiver: Receiver) -> str | None:
        """Return why the receiver is not ready; ``None`` for a ready one."""
        with self._lock:
            return self._unready.get(receiver.name)

    def ready(self, receiver: Receiver) -> bool:
        """Whether the receiver has a credential and nothing stopped it."""
        return self.reason(receiver) is None

    def stop(self, receiver: Receiver, reason: str) -> None:
        """Mark a receiver not ready.

        ``reason`` is ``GITHUB_REFUSED`` (GitHub answered its token ``401``
        or ``403``), which holds until the next start, or
        ``LABEL_NOT_APPLIED`` (GitHub opened its issue without the declared
        label), which is kept in the state and holds until ``resume``.
        """
        if reason == LABEL_NOT_APPLIED:
            self._state.stop(receiver.name, stopped=True)
        self._mark(receiver, reason)

    def resume(self, receiver: Receiver) -> None:
        """End a stop for ``label-not-applied``: a test issue carried the label.

        Any other reason stays: a refused token is refused until a restart.
        """
        self._state.stop(receiver.name, stopped=False)
        with self._lock:
            resumed = self._unready.get(receiver.name) == LABEL_NOT_APPLIED
            if resumed:
                del self._unready[receiver.name]
        if resumed:
            self._journal.write("receiver-ready", **receiver.fields)

    def value(self, receiver: Receiver) -> bytes:
        """Return the receiver's credential."""
        return self._values[receiver.name]


class Bridge:
    """Everything the routes need: the configuration and the receivers."""

    def __init__(
        self,
        config: Config,
        credentials: Credentials,
        state: State,
        journal: Journal,
        pauses: Pauses,
    ) -> None:
        """Wire the receivers to one state and one journal."""
        outbound = Outbound()
        self.config = config
        self.wake = Wake(pauses.wait_seconds)
        self.journal = journal
        self._credentials = credentials
        self._state = state
        self._github = GithubIssues(config, outbound, state, journal, credentials)
        self._webhooks = Webhooks(outbound, journal, pauses.webhook_backoff_seconds)

    def status(self) -> dict[str, object]:
        """Answer ``GET /v1/status``; a receiver that is not ready says why."""
        receivers = []
        for each in self.config.receivers:
            reason = self._credentials.reason(each)
            reported: dict[str, object] = {
                "application": each.application,
                "id": each.id,
                "ready": reason is None,
            }
            if reason is not None:
                reported["reason"] = reason
            receivers.append(reported)
        status: dict[str, object] = {
            "configSha256": self.config.sha256,
            "receivers": receivers,
        }
        if self.config.heartbeats:
            status["heartbeats"] = [
                {"id": heartbeat, "lastCheckIn": utc_text(moment)}
                for heartbeat, moment in self._state.last_check_ins()
            ]
        return status

    def check_in(self, heartbeat: str) -> bool:
        """Take a heartbeat's check-in; whether the configuration lists it."""
        if heartbeat not in self.config.heartbeats:
            return False
        self._state.check_in(heartbeat)
        return True

    def metrics(self) -> str:
        """Answer ``GET /v1/metrics``: each heartbeat's last check-in."""
        lines = [
            f"# HELP {HEARTBEAT_METRIC} Unix time of the heartbeat's last check-in.",
            f"# TYPE {HEARTBEAT_METRIC} gauge",
            *(
                f'{HEARTBEAT_METRIC}{{heartbeat="{heartbeat}"}}'
                f" {int(moment.timestamp())}"
                for heartbeat, moment in self._state.last_check_ins()
            ),
        ]
        return "\n".join(lines) + "\n"

    def test(
        self, application: Application, receivers: Sequence[Receiver]
    ) -> dict[str, object]:
        """Answer ``POST /v1/test/...``: test each receiver, in the order given."""
        tested = []
        for receiver in receivers:
            target = receiver.destination
            if isinstance(target, GithubIssue):
                kind = "githubIssue"
                found = self._github.test(receiver, target)
            else:
                kind = "webhook"
                found = self._test_webhook(receiver, target)
            tested.append(
                {"id": receiver.id, "type": kind, "ok": "fault" not in found, **found}
            )
        return {"application": application.id, "receivers": tested}

    def _test_webhook(self, receiver: Receiver, target: Webhook) -> dict[str, object]:
        """Send a webhook receiver its one test call; return what came of it."""
        reason = self._credentials.reason(receiver)
        if reason is not None:
            self.journal.write("receiver-skipped", **receiver.fields)
            return {"fault": reason}
        body = {
            "environment": self.config.environment,
            "application": receiver.application,
            "status": "test",
            "issues": [],
            "alerts": [],
            "sentAt": utc_text(_now()),
        }
        status = self._webhooks.test(
            receiver,
            target,
            self._credentials.value(receiver),
            json.dumps(body).encode("utf-8"),
        )
        if status is None:
            return {"status": NO_ANSWER, "fault": WEBHOOK_NO_ANSWER}
        if _HTTP_OK <= status < _HTTP_MULTIPLE_CHOICES:
            return {"status": status}
        return {"status": status, "fault": WEBHOOK_NOT_2XX}

    def notify(self, application: Application, payload: object) -> int:
        """Handle one notification; return the status to answer with."""
        try:
            read = read_alerts(self.config, application, payload)
        except MalformedError as error:
            self.journal.write(
                "notify-rejected", application=application.id, reason=error.reason
            )
            return _HTTP_BAD_REQUEST
        alerts = read.alerts
        if read.dropped:
            self.journal.write(
                "alerts-dropped", application=application.id, count=read.dropped
            )
        for reason in sorted(set(read.unreadable)):
            self.journal.write(
                "alerts-unreadable",
                application=application.id,
                reason=reason,
                count=read.unreadable.count(reason),
            )
        matched = [
            (each, [alert for alert in alerts if each.match.accepts(alert.rule)])
            for each in application.receivers
        ]
        succeeded = True
        written: list[Written] = []
        for receiver, accepted in matched:
            target = receiver.destination
            if isinstance(target, GithubIssue) and accepted:
                succeeded &= self._issues(receiver, target, accepted, written)
        if not succeeded:
            # No wake for a delivery Alertmanager will send again: the one
            # that succeeds wakes once, and names every issue written for
            # its alerts, by that delivery or by one that failed before it.
            return _HTTP_UNAVAILABLE
        for receiver, accepted in matched:
            target = receiver.destination
            if isinstance(target, Webhook) and accepted:
                self._call_webhook(application, receiver, target, accepted, written)
        return _HTTP_OK

    def _key(self, receiver: Receiver, target: GithubIssue, alert: Alert) -> IssueKey:
        """Name the issue an alert belongs to for a github-issue receiver."""
        return IssueKey(
            environment=self.config.environment,
            application=receiver.application,
            measure=alert.rule.measure,
            error_class=alert.error_class if "error_class" in target.key else None,
            component=alert.component if "component" in target.key else None,
        )

    def _issues_about(
        self,
        application: Application,
        alerts: Sequence[Alert],
        written: Sequence[Written],
    ) -> list[dict[str, object]]:
        """Name each issue the application's receivers wrote about ``alerts``.

        The issues this delivery opened or commented on, and the one the
        state records for each key whose alerts an earlier delivery wrote
        about: a delivery that succeeds after one that failed part of the
        way writes only what was left, and still names them all.
        """
        identities = {each.id for each in alerts}
        issues: list[dict[str, object]] = []
        for receiver in application.receivers:
            target = receiver.destination
            if not isinstance(target, GithubIssue):
                continue
            numbers = {
                each.number
                for each in written
                if each.receiver == receiver.name and each.alerts & identities
            }
            keys = {
                key.text: key
                for key in (
                    self._key(receiver, target, alert)
                    for alert in alerts
                    if receiver.match.accepts(alert.rule)
                )
            }
            for key in keys.values():
                recorded = self._state.issue_of(receiver.name, key, identities)
                if recorded is not None:
                    numbers.add(recorded)
            for number in sorted(numbers):
                issue = {"number": number, "url": issue_url(target.repository, number)}
                if issue not in issues:
                    issues.append(issue)
        return issues

    def _issues(
        self,
        receiver: Receiver,
        target: GithubIssue,
        alerts: Sequence[Alert],
        written: list[Written],
    ) -> bool:
        """Run one github-issue receiver; whether every key succeeded.

        A receiver that is stopped on the way (GitHub refused its token, or
        left its new issue without the label) writes nothing about the keys
        left, so they count as not succeeded and Alertmanager is answered
        ``503``, as it is for every later notification until a restart.
        """
        if not self._credentials.ready(receiver):
            self.journal.write("receiver-skipped", **receiver.fields)
            return False
        call = self._github.call(
            target, self._credentials.value(receiver).decode("ascii")
        )
        groups: dict[str, tuple[IssueKey, list[Alert]]] = {}
        for alert in alerts:
            key = self._key(receiver, target, alert)
            groups.setdefault(key.text, (key, []))[1].append(alert)
        pending = sorted(groups)
        failed = False
        while pending and self._credentials.ready(receiver):
            try:
                issue = self._github.handle(receiver, call, *groups[pending.pop(0)])
            except GithubError as fault:
                failed = True
                self.journal.write(
                    "github-error",
                    **receiver.fields,
                    operation=fault.operation,
                    status=fault.status,
                )
                if fault.refused:
                    self._credentials.stop(receiver, GITHUB_REFUSED)
                continue
            except ReceiverStoppedError:
                failed = True
                self.journal.write("receiver-skipped", **receiver.fields)
                continue
            if issue is not None:
                written.append(issue)
        return not failed and not pending

    def _call_webhook(
        self,
        application: Application,
        receiver: Receiver,
        target: Webhook,
        alerts: Sequence[Alert],
        written: Sequence[Written],
    ) -> None:
        """Run one webhook receiver: one call per measure, kind and severity."""
        if not self._credentials.ready(receiver):
            self.journal.write("receiver-skipped", **receiver.fields)
            return
        groups: dict[tuple[str, str, str], list[Alert]] = {}
        for alert in _in_order(alerts):
            rule = alert.rule
            groups.setdefault((rule.measure, rule.kind, rule.severity), []).append(
                alert
            )
        for measure, kind, severity in sorted(groups):
            group = groups[measure, kind, severity]
            firing = any(each.firing for each in group)
            body = {
                "environment": self.config.environment,
                "application": receiver.application,
                "measure": measure,
                "kind": kind,
                "severity": severity,
                "status": "firing" if firing else "resolved",
                "issues": self._issues_about(application, group, written),
                "alerts": [each.described() for each in group],
                "sentAt": utc_text(_now()),
            }
            self._webhooks.send(
                receiver,
                target,
                self._credentials.value(receiver),
                json.dumps(body).encode("utf-8"),
            )


# --- The routes ------------------------------------------------------------


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    bridge: Bridge

    def server_bind(self) -> None:
        """Bind, without the base class's name lookup of its own address."""
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = port

    def handle_error(
        self,
        request: object,  # noqa: ARG002 - the hook's signature.
        client_address: object,  # noqa: ARG002 - the hook's signature.
    ) -> None:
        """Name a failed request by its error's class and line, nothing else.

        The default prints the traceback, whose message may repeat a value
        from a notification.
        """
        kind, _, trace = sys.exc_info()
        line = 0
        while trace is not None:
            if trace.tb_frame.f_code.co_filename == __file__:
                line = trace.tb_lineno
            trace = trace.tb_next
        self.bridge.journal.write(
            "request-failed", error=kind.__name__ if kind else "unknown", line=line
        )


class _Server6(_Server):
    address_family = socket.AF_INET6


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = PROGRAM
    sys_version = ""
    timeout = REQUEST_TIMEOUT_SECONDS
    # An answer leaves in one write, headers and body together.
    wbufsize = -1

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Write nothing: a request line is not a checked value."""

    def send_error(
        self,
        code: int,
        message: str | None = None,  # noqa: ARG002 - never repeated to a client.
        explain: str | None = None,  # noqa: ARG002 - never repeated to a client.
    ) -> None:
        """Answer an error with its standard phrase and nothing a client sent."""
        if code == _HTTP_NOT_IMPLEMENTED:
            code = _HTTP_METHOD_NOT_ALLOWED
        self._answer(code, {"error": http.HTTPStatus(code).phrase})

    def _answer(self, status: int, answer: Mapping[str, object]) -> None:
        body = json.dumps(answer).encode("utf-8") + b"\n"
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @property
    def _bridge(self) -> Bridge:
        return cast("_Server", self.server).bridge

    def _route(self) -> tuple[str, str]:
        """Name the route and what it takes from the URL; ``""`` for none."""
        parts = urllib.parse.urlsplit(self.path)
        if parts.path == "/v1/status" and not parts.query:
            return "status", ""
        if parts.path == "/v1/metrics" and not parts.query:
            return "metrics", ""
        if parts.path == "/v1/wait":
            return "wait", parts.query
        for route in ("notify", "test", "heartbeat"):
            prefix = f"/v1/{route}/"
            if parts.path.startswith(prefix) and not parts.query:
                return route, parts.path[len(prefix) :]
        return "", ""

    def do_GET(self) -> None:
        """Serve the status, the metrics and the wait routes."""
        route, rest = self._route()
        if route == "status":
            self._answer(_HTTP_OK, self._bridge.status())
        elif route == "metrics":
            body = self._bridge.metrics().encode("utf-8")
            self.send_response(_HTTP_OK)
            self.send_header("Content-Type", METRICS_CONTENT_TYPE)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif route == "wait":
            found = re.fullmatch("after=(.*)", rest)
            if found is None or not _AFTER.fullmatch(found[1]):
                self.send_error(_HTTP_BAD_REQUEST)
                return
            sequence = self._bridge.wake.wait(int(found[1]))
            self._answer(_HTTP_OK, {"sequence": sequence})
        else:
            self.send_error(_HTTP_METHOD_NOT_ALLOWED if route else _HTTP_NOT_FOUND)

    def do_POST(self) -> None:
        """Serve the notify, the test and the heartbeat routes."""
        route, name = self._route()
        if route == "heartbeat":
            self._check_in(name)
            return
        body = self._body()
        if body is None:
            return
        application = self._bridge.config.applications.get(name)
        if route == "test":
            self._test(name, body)
        elif route != "notify":
            self.send_error(_HTTP_METHOD_NOT_ALLOWED if route else _HTTP_NOT_FOUND)
        elif name == OPERATOR:
            self._bridge.wake.notify()
            self._answer(_HTTP_OK, {})
        elif application is None:
            self.send_error(_HTTP_NOT_FOUND)
        else:
            self._notify(application, body)

    def _test(self, named: str, body: bytes) -> None:
        """Test an application's receivers, or the one the path names.

        The caller says which configuration it planned the test from, by
        its digest. Unless that is the configuration loaded here, nothing is
        tested: the check comes first, and the configuration never changes
        while the program runs, so no call is ever made for a plan of
        another one. Both names are then looked up in the configuration
        before anything is called, and neither is repeated: an unknown one
        is ``404``.
        """
        planned = _planned_digest(body)
        if planned is None:
            self.send_error(_HTTP_BAD_REQUEST)
            return
        loaded = self._bridge.config.sha256
        if planned != loaded:
            self._bridge.journal.write("test-refused", reason="configuration")
            refused = {
                "error": http.HTTPStatus(_HTTP_CONFLICT).phrase,
                "configSha256": loaded,
            }
            self._answer(_HTTP_CONFLICT, refused)
            return
        application_id, slash, receiver_id = named.partition("/")
        application = self._bridge.config.applications.get(application_id)
        if application is None:
            self.send_error(_HTTP_NOT_FOUND)
            return
        receivers = [
            each
            for each in application.receivers
            if not slash or each.id == receiver_id
        ]
        if slash and not receivers:
            self.send_error(_HTTP_NOT_FOUND)
            return
        self._answer(_HTTP_OK, self._bridge.test(application, receivers))

    def _check_in(self, heartbeat: str) -> None:
        """Take a heartbeat's check-in, which needs no body.

        A body that is sent is drained, up to the limit, and read for
        nothing, so the answer is not lost to a connection closed with
        unread bytes.
        """
        length = self.headers.get("Content-Length")
        if (
            length is not None
            and _LENGTH.fullmatch(length)
            and int(length) <= MAX_BODY_BYTES
        ):
            self.rfile.read(int(length))
        if not self._bridge.check_in(heartbeat):
            self.send_error(_HTTP_NOT_FOUND)
            return
        self.send_response(_HTTP_NO_CONTENT)
        self.end_headers()

    def _notify(self, application: Application, body: bytes) -> None:
        try:
            payload = cast("object", json.loads(body))
        except (ValueError, RecursionError):
            self._bridge.journal.write(
                "notify-rejected", application=application.id, reason="json"
            )
            self.send_error(_HTTP_BAD_REQUEST)
            return
        status = self._bridge.notify(application, payload)
        if status == _HTTP_OK:
            self._answer(status, {})
        else:
            self.send_error(status)

    def _body(self) -> bytes | None:
        """Read the request's body; ``None`` once an error was answered."""
        length = self.headers.get("Content-Length")
        if length is None:
            self.send_error(_HTTP_LENGTH_REQUIRED)
            return None
        if not _LENGTH.fullmatch(length):
            self.send_error(_HTTP_BAD_REQUEST)
            return None
        if int(length) > MAX_BODY_BYTES:
            self.send_error(_HTTP_TOO_LARGE)
            return None
        body = self.rfile.read(int(length))
        if len(body) != int(length):
            self.send_error(_HTTP_BAD_REQUEST)
            return None
        return body


def _planned_digest(body: bytes) -> str | None:
    """Read the digest a test's caller planned from; ``None`` for any other body."""
    try:
        # Unique members, as the configuration and the state file are held to
        sent = cast("object", json.loads(body, object_pairs_hook=_unique_members))
    except (ValueError, RecursionError):
        return None
    if not isinstance(sent, dict) or set(sent) != {"configSha256"}:
        return None
    digest = sent["configSha256"]
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        return None
    return digest


# --- The command line ------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ListenAddress:
    """A loopback IP address and a port."""

    host: str
    port: int

    @classmethod
    def parse(cls, value: str) -> ListenAddress:
        """Read ``<host>:<port>``; the host is a loopback IP literal."""
        found = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[0-9.]+):([0-9]{1,5})", value)
        if found is None:
            message = "--listen: must be <loopback IP>:<port>"
            raise StartError(EXIT_USAGE, message)
        host = found[1].strip("[]")
        port = int(found[2])
        if not _is_loopback(host) or port > _LAST_PORT:
            message = "--listen: must be a loopback address and a port up to 65535"
            raise StartError(EXIT_USAGE, message)
        return cls(host=host, port=port)

    @property
    def is_ipv6(self) -> bool:
        """Whether the address is an IPv6 one."""
        return ":" in self.host


def _seconds(value: str) -> float:
    seconds = float(value)
    if not 0 <= seconds <= WINDOW_SECONDS:
        message = f"must be from 0 to {WINDOW_SECONDS}"
        raise argparse.ArgumentTypeError(message)
    return seconds


def _arguments(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=PROGRAM, allow_abbrev=False)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--listen", required=True)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--credentials-dir", type=Path)
    parser.add_argument("--github-api", default=DEFAULT_GITHUB_API)
    parser.add_argument("--wait-seconds", type=_seconds, default=DEFAULT_WAIT_SECONDS)
    parser.add_argument(
        "--webhook-backoff-seconds",
        type=_seconds,
        default=DEFAULT_WEBHOOK_BACKOFF_SECONDS,
    )
    return parser.parse_args(argv)


def serve(argv: Sequence[str]) -> None:
    """Check everything, then serve until the process is stopped."""
    arguments = _arguments(argv)
    address = ListenAddress.parse(arguments.listen)
    credentials_dir = arguments.credentials_dir
    if credentials_dir is None:
        named = os.environ.get("CREDENTIALS_DIRECTORY")
        if not named:
            message = "--credentials-dir: give it, or set CREDENTIALS_DIRECTORY"
            raise StartError(EXIT_USAGE, message)
        credentials_dir = Path(named)
    github_api = Url.read(arguments.github_api)
    if isinstance(github_api, str):
        message = f"--github-api: {github_api}"
        raise StartError(EXIT_USAGE, message)
    config = Config.load(arguments.config, github_api)
    journal = Journal()
    receivers = [each.name for each in config.receivers]
    state = State(arguments.state_dir, receivers, journal, config.heartbeats)
    bridge = Bridge(
        config,
        Credentials(credentials_dir, config, journal, state),
        state,
        journal,
        Pauses(
            wait_seconds=arguments.wait_seconds,
            webhook_backoff_seconds=arguments.webhook_backoff_seconds,
        ),
    )
    server_class = _Server6 if address.is_ipv6 else _Server
    try:
        server = server_class((address.host, address.port), _Handler)
    except OSError as error:
        message = f"--listen: cannot bind the address ({type(error).__name__})"
        raise StartError(EXIT_LISTEN, message) from error
    server.bridge = bridge
    journal.write("listening", address=address.host, port=server.server_address[1])
    server.serve_forever()


def main() -> None:
    """Run the program; a start fault is one line on stderr and its exit code."""
    try:
        serve(sys.argv[1:])
    except StartError as fault:
        sys.stderr.write(f"{PROGRAM}: {fault}\n")
        raise SystemExit(fault.exit_code) from fault


if __name__ == "__main__":
    main()
