"""``alerts test-receiver``: the verify step of an application's receivers (S-030).

The receivers bridge on the stack's backend tests a receiver itself, with the
credential it already holds: ``POST /v1/test/<application>[/<receiver>]`` on
loopback opens one labelled test issue per ``githubIssue`` receiver and closes
it at once, and sends each ``webhook`` receiver one signed call. This module
plans that call from the typed inventory, makes it through
``alerts-test-receiver.yml`` and reads what the bridge answered.

Nothing here reads or carries a secret value. A plan names a repository or a
webhook URL's host, never the URL's path, which may be a secret of its own;
the bridge's answer holds ids, issue numbers and statuses, and is read from a
scratch file outside the project that is removed once read.
"""

from __future__ import annotations

import json
import re
import tempfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn
from urllib.parse import urlsplit

from cloudfall.application_receivers import declared_bridge
from cloudfall.domain import HttpStatusCode, PositiveCount
from cloudfall.lifecycle import ERROR_EXECUTION_FAILED, run_engine_playbook
from cloudfall.lifecycle_error import LifecycleError

if TYPE_CHECKING:
    from collections.abc import Collection

    from cloudfall.domain import GithubRepository, HttpsWebhookUrl, ResourceId
    from cloudfall.inventory import (
        ApplicationReceiver,
        GithubIssueReceiver,
        PlatformInventory,
    )
    from cloudfall.lifecycle import EngineContext

PLAYBOOK = "alerts-test-receiver.yml"
ACTION = "alerts-test-receiver"
ERROR_APPLICATION_UNDECLARED = "application_undeclared"
ERROR_RECEIVERS_UNDECLARED = "application_receivers_undeclared"
ERROR_RECEIVER_UNDECLARED = "application_receiver_undeclared"
ERROR_BRIDGE_UNDECLARED = "receivers_bridge_undeclared"
ERROR_TEST_FAILED = "receiver_test_failed"
"""``error.context.code`` of a test that ran and found a receiver at fault."""

# How long the bridge may take: two calls to GitHub of 20 seconds each for an
# issue, one of 10 for a webhook (its own limits), and a notification that
# holds a receiver's lock ahead of the test.
_ISSUE_SECONDS = 40
_WEBHOOK_SECONDS = 10
_WAIT_SECONDS = 30
_NO_ANSWER = "no-answer"
_HTTP_OK = 200
_HTTP_MULTIPLE_CHOICES = 300
_CALL_STATUS_PATTERN = re.compile(r"[A-Za-z0-9-]{1,64}")


class ReceiverTestError(Exception):
    """A test that cannot be planned: what is asked for is not declared."""

    def __init__(self, code: str, detail: str) -> None:
        """Keep the code for ``error.context`` and the sentence for a person."""
        super().__init__(detail)
        self.code = code
        self.detail = detail


class ReceiverKind(StrEnum):
    """The two places an application's alerts go."""

    GITHUB_ISSUE = "githubIssue"
    WEBHOOK = "webhook"


class ReceiverFault(StrEnum):
    """Why a receiver failed its test, in the bridge's own words.

    The first six are the reasons a receiver is not ready, as ``GET
    /v1/status`` reports them; a receiver that is not ready for one of them is
    not called, except that ``label-not-applied`` is what a test may end. The
    rest are what a test call itself came to.
    """

    CREDENTIAL_MISSING = "credential-missing"
    CREDENTIAL_UNREADABLE = "credential-unreadable"
    CREDENTIAL_EMPTY = "credential-empty"
    CREDENTIAL_UNUSABLE = "credential-unusable"
    GITHUB_REFUSED = "github-refused"
    LABEL_NOT_APPLIED = "label-not-applied"
    GITHUB_ERROR = "github-error"
    ISSUE_NOT_CLOSED = "issue-not-closed"
    WEBHOOK_NOT_2XX = "webhook-not-2xx"
    WEBHOOK_NO_ANSWER = "webhook-no-answer"


NOT_READY_REASONS = (
    ReceiverFault.CREDENTIAL_MISSING,
    ReceiverFault.CREDENTIAL_UNREADABLE,
    ReceiverFault.CREDENTIAL_EMPTY,
    ReceiverFault.CREDENTIAL_UNUSABLE,
    ReceiverFault.GITHUB_REFUSED,
    ReceiverFault.LABEL_NOT_APPLIED,
)
"""The reasons the bridge gives for a receiver that is not ready, in its order."""
_NO_CREDENTIAL = frozenset(NOT_READY_REASONS[:4])


@dataclass(frozen=True, slots=True)
class GithubCallStatus:
    """What a failed call to GitHub came to: an HTTP status or the bridge's word."""

    value: str

    def __post_init__(self) -> None:
        """Accept digits, letters and hyphens only: a status, never GitHub's text."""
        if not _CALL_STATUS_PATTERN.fullmatch(self.value):
            message = "invalid GitHub call status"
            raise ValueError(message)

    @classmethod
    def from_boundary(cls, value: object) -> GithubCallStatus:
        """Coerce a boundary value into a call status."""
        if not isinstance(value, str):
            message = f"GitHub call status must be a string, got {type(value).__name__}"
            raise TypeError(message)
        return cls(value)


@dataclass(frozen=True, slots=True)
class IssueOpened:
    """The test issue a ``githubIssue`` receiver opened."""

    number: PositiveCount
    label_applied: bool
    closed: bool

    @property
    def fault(self) -> ReceiverFault | None:
        """Return what the issue shows to be wrong, the label first."""
        if not self.label_applied:
            return ReceiverFault.LABEL_NOT_APPLIED
        return None if self.closed else ReceiverFault.ISSUE_NOT_CLOSED


def kind_of(receiver: ApplicationReceiver) -> ReceiverKind:
    """Return which of its two kinds a receiver declares."""
    if receiver.github_issue is not None:
        return ReceiverKind.GITHUB_ISSUE
    return ReceiverKind.WEBHOOK


def issue_url(repository: GithubRepository, number: PositiveCount) -> str:
    """Return where a person reads an issue of a declared repository."""
    return f"https://github.com/{repository.value}/issues/{number.value}"


def webhook_host(url: HttpsWebhookUrl) -> str:
    """Return a webhook URL's host alone: its path may be a secret of its own."""
    host = urlsplit(url.value).hostname
    if host is None:
        message = "a webhook URL names a host"
        raise ValueError(message)
    return host


def _described(receiver: ApplicationReceiver) -> dict[str, object]:
    """Name a receiver and where it writes: a repository or a host."""
    described: dict[str, object] = {
        "id": receiver.resource_id.value,
        "type": kind_of(receiver).value,
    }
    if receiver.github_issue is not None:
        described["repository"] = receiver.github_issue.repository.value
    if receiver.webhook is not None:
        described["host"] = webhook_host(receiver.webhook.url)
    return described


def _would_do(receiver: ApplicationReceiver) -> str:
    if receiver.github_issue is not None:
        issue = receiver.github_issue
        return (
            f"open one issue labelled {issue.label.value} in "
            f"{issue.repository.value} and close it at once"
        )
    return "send one signed POST with status test"


@dataclass(frozen=True, slots=True)
class ReceiverTestPlan:
    """What ``alerts test-receiver`` would ask the bridge to test."""

    application: ResourceId
    server: ResourceId
    """The stack's backend, where the bridge listens on loopback."""
    receivers: tuple[ApplicationReceiver, ...]
    """Every receiver of the application, or the one ``--receiver`` names."""
    only: ResourceId | None
    """The receiver ``--receiver`` names; ``None`` tests them all."""

    @property
    def call_seconds(self) -> PositiveCount:
        """Return how long the bridge may take to answer for these receivers."""
        seconds = _WAIT_SECONDS + sum(
            _ISSUE_SECONDS if item.github_issue is not None else _WEBHOOK_SECONDS
            for item in self.receivers
        )
        return PositiveCount(seconds)

    def as_dict(self) -> dict[str, object]:
        """Serialize the plan: each receiver with its repository or its host."""
        repositories = sorted(
            {
                item.github_issue.repository.value
                for item in self.receivers
                if item.github_issue is not None
            }
        )
        writes = (
            f"; --yes writes to {', '.join(repositories)}: "
            "one issue opened and closed for each githubIssue receiver"
            if repositories
            else ""
        )
        return {
            "status": "plan",
            "action": ACTION,
            "application": self.application.value,
            "server": self.server.value,
            "receivers": [
                {**_described(item), "wouldDo": _would_do(item)}
                for item in self.receivers
            ],
            "wouldRun": (
                f"run {PLAYBOOK} on {self.server.value}: the receivers bridge "
                f"tests {len(self.receivers)} receiver(s) of "
                f"{self.application.value}{writes}"
            ),
        }


def plan_receiver_test(
    inventory: PlatformInventory,
    application_id: ResourceId,
    receiver_id: ResourceId | None,
) -> ReceiverTestPlan:
    """Plan the test from the declaration, refusing what it does not declare.

    Both ids reach a URL path on the backend, so each is matched against the
    declaration here, before an inventory is rendered or a server contacted.
    """
    application = next(
        (item for item in inventory.applications if item.resource_id == application_id),
        None,
    )
    if application is None:
        detail = f"no Application {application_id.value} is declared"
        raise ReceiverTestError(ERROR_APPLICATION_UNDECLARED, detail)
    if application.alerting is None:
        detail = (
            f"Application/{application_id.value} declares no alerting.receivers, "
            "so there is no receiver to test"
        )
        raise ReceiverTestError(ERROR_RECEIVERS_UNDECLARED, detail)
    receivers = application.alerting.receivers
    if receiver_id is not None:
        receivers = tuple(item for item in receivers if item.resource_id == receiver_id)
        if not receivers:
            declared = ", ".join(
                item.resource_id.value for item in application.alerting.receivers
            )
            detail = (
                f"Application/{application_id.value} declares no receiver "
                f"{receiver_id.value}; it declares {declared}"
            )
            raise ReceiverTestError(ERROR_RECEIVER_UNDECLARED, detail)
    # The stack ``logging deploy`` deploys: the one whose backend runs the bridge
    stack = next(iter(inventory.logging_stacks), None)
    if stack is None or declared_bridge(stack) is None:
        detail = (
            "no LoggingStack declares alerting.bridge, so no receivers bridge "
            "runs to test a receiver"
        )
        raise ReceiverTestError(ERROR_BRIDGE_UNDECLARED, detail)
    return ReceiverTestPlan(
        application=application_id,
        server=stack.backend.server_id,
        receivers=receivers,
        only=receiver_id,
    )


@dataclass(frozen=True, slots=True)
class ReceiverTested:
    """What the bridge found for one receiver."""

    receiver: ApplicationReceiver
    fault: ReceiverFault | None
    issue: IssueOpened | None = None
    """The test issue, when one was opened, whatever came after."""
    github_status: GithubCallStatus | None = None
    """What a failed call to GitHub came to."""
    http_status: HttpStatusCode | None = None
    """What the webhook answered, when it answered."""

    @property
    def ok(self) -> bool:
        """Whether the receiver passed its test."""
        return self.fault is None

    def as_dict(self) -> dict[str, object]:
        """Serialize the receiver's test; an opened issue is always named."""
        result: dict[str, object] = {**_described(self.receiver), "ok": self.ok}
        target = self.receiver.github_issue
        if self.issue is not None and target is not None:
            result["number"] = self.issue.number.value
            result["url"] = issue_url(target.repository, self.issue.number)
            result["labelApplied"] = self.issue.label_applied
            result["closed"] = self.issue.closed
        if self.github_status is not None:
            result["githubStatus"] = self.github_status.value
        if self.http_status is not None:
            result["httpStatus"] = self.http_status.value
        if self.fault is not None:
            result["fault"] = self.fault.value
        return result


@dataclass(frozen=True, slots=True)
class ReceiverTestResult:
    """What a test of an application's receivers came to."""

    plan: ReceiverTestPlan
    receivers: tuple[ReceiverTested, ...]

    @property
    def failed(self) -> tuple[ReceiverTested, ...]:
        """Return the receivers that did not pass, in declared order."""
        return tuple(item for item in self.receivers if not item.ok)

    @property
    def failure(self) -> str:
        """Name each failed receiver with the bridge's word for its fault."""
        named = ", ".join(
            f"{item.receiver.resource_id.value} ({item.fault.value})"
            for item in self.receivers
            if item.fault is not None
        )
        return f"receivers of {self.plan.application.value} failed their test: {named}"

    def as_dict(self) -> dict[str, object]:
        """Serialize every receiver's test, the failed ones included."""
        return {
            "status": "failed" if self.failed else "ok",
            "action": ACTION,
            "application": self.plan.application.value,
            "server": self.plan.server.value,
            "receivers": [item.as_dict() for item in self.receivers],
        }


def run_receiver_test(
    context: EngineContext, plan: ReceiverTestPlan
) -> ReceiverTestResult:
    """Have the bridge test the plan's receivers; return what it answered.

    The playbook runs on the stack's backend alone and hands the bridge's
    answer back to a scratch directory outside the project, removed with the
    answer in it as soon as the answer is read.
    """
    with tempfile.TemporaryDirectory(prefix="cloudfall-test-receiver-") as scratch:
        answer_file = Path(scratch) / "answer.json"
        run_engine_playbook(
            context,
            PLAYBOOK,
            {
                "cloudfall_receiver_test_application": plan.application.value,
                "cloudfall_receiver_test_receiver": (
                    "" if plan.only is None else plan.only.value
                ),
                "cloudfall_receiver_test_timeout_seconds": plan.call_seconds.value,
                "cloudfall_receiver_test_answer": str(answer_file),
            },
            limit=plan.server,
        )
        answer = _read_answer(answer_file)
    return read_answer(plan, answer)


def _refuse(what: str, cause: Exception | None = None) -> NoReturn:
    """Refuse the bridge's answer, naming which part is not as the route writes it.

    Never the answer's own text.
    """
    detail = f"the receivers bridge's answer to the test is malformed: {what}"
    raise LifecycleError(ERROR_EXECUTION_FAILED, detail) from cause


def _read_answer(path: Path) -> object:
    if not path.is_file():
        detail = f"{PLAYBOOK} reported success but handed back no answer"
        raise LifecycleError(ERROR_EXECUTION_FAILED, detail)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        _refuse("it is not JSON", error)


def _members(
    value: object,
    where: str,
    *,
    required: Collection[str],
    optional: Collection[str] = (),
) -> dict[str, object]:
    """Read a JSON object that has every required member and no unknown one."""
    if not isinstance(value, dict):
        _refuse(f"{where} is not an object")
    names = set(value)
    if not set(required) <= names or not names <= {*required, *optional}:
        _refuse(f"{where} does not have the members of the test route")
    return value


def _flag(members: dict[str, object], name: str, where: str) -> bool:
    value = members[name]
    if not isinstance(value, bool):
        _refuse(f"{where}.{name} is not true or false")
    return value


def read_answer(plan: ReceiverTestPlan, answer: object) -> ReceiverTestResult:
    """Read what the bridge's test route answered for the plan's receivers.

    Strictly: the application, each receiver in the order asked for, exactly
    the members the route writes, and a fault that agrees with what the entry
    shows. Anything else is refused whole, as an engine step that failed.
    """
    members = _members(answer, "it", required=("application", "receivers"))
    entries = members["receivers"]
    if members["application"] != plan.application.value:
        _refuse("it is about another application")
    if not isinstance(entries, list) or len(entries) != len(plan.receivers):
        _refuse("it does not list the receivers that were asked for")
    return ReceiverTestResult(
        plan=plan,
        receivers=tuple(
            _tested(receiver, entry)
            for receiver, entry in zip(plan.receivers, entries, strict=True)
        ),
    )


def _fault(members: dict[str, object], where: str) -> ReceiverFault | None:
    if "fault" not in members:
        return None
    named = members["fault"]
    if not isinstance(named, str) or named not in ReceiverFault:
        _refuse(f"{where}.fault is not a fault the bridge names")
    return ReceiverFault(named)


def _tested(receiver: ApplicationReceiver, entry: object) -> ReceiverTested:
    where = f"receivers[{receiver.resource_id.value}]"
    optional = (
        ("number", "url", "labelApplied", "closed", "githubStatus", "fault")
        if receiver.github_issue is not None
        else ("status", "fault")
    )
    members = _members(entry, where, required=("id", "type", "ok"), optional=optional)
    if members["id"] != receiver.resource_id.value:
        _refuse(f"{where} is another receiver, or out of the declared order")
    if members["type"] != kind_of(receiver).value:
        _refuse(f"{where}.type is not the declared kind")
    fault = _fault(members, where)
    if _flag(members, "ok", where) is not (fault is None):
        _refuse(f"{where}.ok and {where}.fault disagree")
    if receiver.github_issue is not None:
        return _tested_issue(receiver, receiver.github_issue, members, fault)
    return _tested_webhook(receiver, members, fault)


def _tested_issue(
    receiver: ApplicationReceiver,
    target: GithubIssueReceiver,
    members: dict[str, object],
    fault: ReceiverFault | None,
) -> ReceiverTested:
    where = f"receivers[{receiver.resource_id.value}]"
    try:
        status = (
            GithubCallStatus.from_boundary(members["githubStatus"])
            if "githubStatus" in members
            else None
        )
    except (TypeError, ValueError) as error:
        _refuse(f"{where}.githubStatus is not a status", error)
    opened = {"number", "url", "labelApplied", "closed"} & set(members)
    if not opened:
        # No issue: the receiver was not called, or GitHub refused the first call
        called = fault is ReceiverFault.GITHUB_ERROR
        not_called = fault in _NO_CREDENTIAL or fault is ReceiverFault.GITHUB_REFUSED
        if not (called or not_called) or called is (status is None):
            _refuse(f"{where} names no issue and no reason there is none")
        return ReceiverTested(receiver, fault, github_status=status)
    if len(opened) != len({"number", "url", "labelApplied", "closed"}):
        _refuse(f"{where} names part of an issue")
    try:
        number = PositiveCount.from_boundary(members["number"])
    except (TypeError, ValueError) as error:
        _refuse(f"{where}.number is not an issue number", error)
    if members["url"] != issue_url(target.repository, number):
        _refuse(f"{where}.url is not the issue's in the declared repository")
    issue = IssueOpened(
        number=number,
        label_applied=_flag(members, "labelApplied", where),
        closed=_flag(members, "closed", where),
    )
    if issue.fault is not fault or (status is not None and issue.closed):
        _refuse(f"{where}.fault is not what its issue shows")
    return ReceiverTested(receiver, fault, issue=issue, github_status=status)


def _tested_webhook(
    receiver: ApplicationReceiver,
    members: dict[str, object],
    fault: ReceiverFault | None,
) -> ReceiverTested:
    where = f"receivers[{receiver.resource_id.value}]"
    if "status" not in members:
        if fault not in _NO_CREDENTIAL:
            _refuse(f"{where} names no status and no reason there is none")
        return ReceiverTested(receiver, fault)
    if members["status"] == _NO_ANSWER:
        if fault is not ReceiverFault.WEBHOOK_NO_ANSWER:
            _refuse(f"{where}.fault is not what its status shows")
        return ReceiverTested(receiver, fault)
    try:
        status = HttpStatusCode.from_boundary(members["status"])
    except (TypeError, ValueError) as error:
        _refuse(f"{where}.status is not an HTTP status", error)
    delivered = _HTTP_OK <= status.value < _HTTP_MULTIPLE_CHOICES
    if fault is not (None if delivered else ReceiverFault.WEBHOOK_NOT_2XX):
        _refuse(f"{where}.fault is not what its status shows")
    return ReceiverTested(receiver, fault, http_status=status)
