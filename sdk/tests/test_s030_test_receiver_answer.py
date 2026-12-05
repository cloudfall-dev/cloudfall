"""S-030-20: how ``alerts test-receiver`` plans a test and reads the bridge's answer.

The plan comes from the typed inventory of the example project with the
spec's two receivers and a bridge. The answers are the documents the bridge's
test route writes, and ones it never writes: the command reads the first and
refuses the second whole, without quoting it. The command itself, against a
running bridge, is tested in ``engine/tests/test_s030_test_receiver.py``.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any

import pytest
from cloudfall.alerts_test_receiver import (
    ERROR_APPLICATION_UNDECLARED,
    ERROR_BRIDGE_NOT_DEPLOYED,
    ERROR_BRIDGE_UNDECLARED,
    ERROR_RECEIVER_UNDECLARED,
    ERROR_RECEIVERS_UNDECLARED,
    GithubIssueUrl,
    ReceiverTestError,
    ReceiverTestPlan,
    issues_named,
    plan_receiver_test,
    read_answer,
    read_handed_back,
)
from cloudfall.application_receivers import config_sha256, receivers_config
from cloudfall.domain import ResourceId, Sha256Digest
from cloudfall.lifecycle import ERROR_EXECUTION_FAILED
from cloudfall.lifecycle_error import LifecycleError
from receivers_project import add_application, inventory_of, receivers_project

if TYPE_CHECKING:
    from cloudfall.inventory import PlatformInventory

ISSUE_URL = "https://github.com/acme/crm/issues/1"
INCIDENTS = {"id": "incidents", "type": "githubIssue", "repository": "acme/crm"}
WAKE = {"id": "wake", "type": "webhook", "host": "automation.example.com"}
TESTED = {
    "id": "incidents",
    "type": "githubIssue",
    "ok": True,
    "number": 1,
    "url": ISSUE_URL,
    "labelApplied": True,
    "closed": True,
}
WOKEN = {"id": "wake", "type": "webhook", "ok": True, "status": 200}


@pytest.fixture(scope="module")
def inventory(tmp_path_factory: pytest.TempPathFactory) -> PlatformInventory:
    """Return the example project's inventory, ``billing`` without receivers."""
    project = receivers_project(tmp_path_factory.mktemp("receivers") / "project")
    add_application(project, "billing")
    return inventory_of(project)


def _plan(
    inventory: PlatformInventory, receiver: str | None = None
) -> ReceiverTestPlan:
    return plan_receiver_test(
        inventory, ResourceId("crm"), None if receiver is None else ResourceId(receiver)
    )


def _answer(*receivers: object) -> dict[str, Any]:
    return {"application": "crm", "receivers": list(receivers)}


def test_s030_20_plan_is_on_the_backend_for_every_receiver_or_the_one_named(
    inventory: PlatformInventory,
) -> None:
    plan = _plan(inventory)

    assert plan.server == ResourceId("h1")
    assert [item.resource_id.value for item in plan.receivers] == ["incidents", "wake"]
    assert plan.only is None
    # Two calls to GitHub, one to the webhook, and a wait for a held lock
    assert plan.call_seconds.value == 80
    assert plan.as_dict()["receivers"] == [
        {
            **INCIDENTS,
            "wouldDo": (
                "open one issue labelled incident in acme/crm and close it at once"
            ),
        },
        {**WAKE, "wouldDo": "send one signed POST with status test"},
    ]

    one = _plan(inventory, "wake")

    assert [item.resource_id.value for item in one.receivers] == ["wake"]
    assert one.only == ResourceId("wake")
    assert one.call_seconds.value == 40
    # Nothing of a webhook's URL but its host
    assert "hooks" not in str(one.as_dict())
    assert "acme/crm" not in str(one.as_dict())


@pytest.mark.parametrize(
    ("application", "receiver", "code"),
    [
        ("unknown", None, ERROR_APPLICATION_UNDECLARED),
        ("operator", "wake", ERROR_APPLICATION_UNDECLARED),
        ("billing", None, ERROR_RECEIVERS_UNDECLARED),
        ("billing", "wake", ERROR_RECEIVERS_UNDECLARED),
        ("crm", "unknown", ERROR_RECEIVER_UNDECLARED),
        ("crm", "crm", ERROR_RECEIVER_UNDECLARED),
    ],
)
def test_s030_20_what_is_not_declared_is_refused_by_its_code(
    inventory: PlatformInventory, application: str, receiver: str | None, code: str
) -> None:
    with pytest.raises(ReceiverTestError) as refused:
        plan_receiver_test(
            inventory,
            ResourceId(application),
            None if receiver is None else ResourceId(receiver),
        )

    assert refused.value.code == code
    assert application in refused.value.detail
    assert ERROR_RECEIVERS_UNDECLARED == "application_receivers_undeclared"


def test_s030_20_stack_without_a_bridge_has_nothing_to_test_with(
    inventory: PlatformInventory,
) -> None:
    (stack,) = inventory.logging_stacks
    assert stack.alerting is not None
    bridgeless = dataclasses.replace(
        stack, alerting=dataclasses.replace(stack.alerting, bridge=None)
    )

    for stacks in ((), (bridgeless,)):
        with pytest.raises(ReceiverTestError) as refused:
            _plan(dataclasses.replace(inventory, logging_stacks=stacks))

        assert refused.value.code == ERROR_BRIDGE_UNDECLARED


def test_s030_20_answer_names_each_issue_url_and_each_webhook_status(
    inventory: PlatformInventory,
) -> None:
    result = read_answer(_plan(inventory), _answer(TESTED, WOKEN))

    assert result.failed == ()
    assert result.as_dict() == {
        "status": "ok",
        "action": "alerts-test-receiver",
        "application": "crm",
        "server": "h1",
        "receivers": [
            {
                **INCIDENTS,
                "ok": True,
                "number": 1,
                "url": ISSUE_URL,
                "labelApplied": True,
                "closed": True,
            },
            {**WAKE, "ok": True, "httpStatus": 200},
        ],
    }

    one = read_answer(_plan(inventory, "wake"), _answer({**WOKEN, "status": 204}))

    assert one.as_dict()["receivers"] == [{**WAKE, "ok": True, "httpStatus": 204}]


SEVENTH = {
    "number": 7,
    "url": "https://github.com/acme/crm/issues/7",
    "labelApplied": True,
    "closed": False,
}


@pytest.mark.parametrize(
    ("said", "read"),
    [
        # GitHub refused or failed the call that opens the issue
        (
            {"fault": "github-error", "githubStatus": "500"},
            {"fault": "github-error", "githubStatus": "500"},
        ),
        (
            {"fault": "github-error", "githubStatus": "TimeoutError"},
            {"fault": "github-error", "githubStatus": "TimeoutError"},
        ),
        (
            {"fault": "github-error", "githubStatus": "unreadable-answer"},
            {"fault": "github-error", "githubStatus": "unreadable-answer"},
        ),
        # The receiver was not ready, so it was not called
        ({"fault": "github-refused"}, {"fault": "github-refused"}),
        ({"fault": "credential-missing"}, {"fault": "credential-missing"}),
        ({"fault": "credential-unreadable"}, {"fault": "credential-unreadable"}),
        ({"fault": "credential-empty"}, {"fault": "credential-empty"}),
        ({"fault": "credential-unusable"}, {"fault": "credential-unusable"}),
        # An issue was opened: it is named whatever came after
        (
            {**SEVENTH, "githubStatus": "502", "fault": "issue-not-closed"},
            {**SEVENTH, "githubStatus": "502", "fault": "issue-not-closed"},
        ),
        (
            {**SEVENTH, "fault": "issue-not-closed"},
            {**SEVENTH, "fault": "issue-not-closed"},
        ),
        (
            {**SEVENTH, "labelApplied": False, "fault": "label-not-applied"},
            {**SEVENTH, "labelApplied": False, "fault": "label-not-applied"},
        ),
        (
            {
                **SEVENTH,
                "labelApplied": False,
                "closed": True,
                "fault": "label-not-applied",
            },
            {
                **SEVENTH,
                "labelApplied": False,
                "closed": True,
                "fault": "label-not-applied",
            },
        ),
    ],
)
def test_s030_20_failed_issue_receiver_is_read_with_what_was_opened(
    inventory: PlatformInventory, said: dict[str, Any], read: dict[str, Any]
) -> None:
    entry = {"id": "incidents", "type": "githubIssue", "ok": False, **said}

    result = read_answer(_plan(inventory), _answer(entry, WOKEN))

    assert [item.receiver.resource_id.value for item in result.failed] == ["incidents"]
    assert result.as_dict()["status"] == "failed"
    assert result.as_dict()["receivers"] == [
        {**INCIDENTS, "ok": False, **read},
        {**WAKE, "ok": True, "httpStatus": 200},
    ]
    assert result.failure == (
        f"receivers of crm failed their test: incidents ({said['fault']})"
    )


@pytest.mark.parametrize(
    "said",
    [
        # GitHub refused the token on the call that opens the issue
        {"fault": "github-error", "githubStatus": "401"},
        {"fault": "github-error", "githubStatus": "403"},
        # ... or on the close of an issue that was opened, labelled or not
        {**SEVENTH, "githubStatus": "403", "fault": "issue-not-closed"},
        {
            **SEVENTH,
            "labelApplied": False,
            "githubStatus": "401",
            "fault": "label-not-applied",
        },
    ],
)
def test_s030_20_receiver_a_refused_call_stopped_is_said_to_be_stopped(
    inventory: PlatformInventory, said: dict[str, Any]
) -> None:
    entry = {
        "id": "incidents",
        "type": "githubIssue",
        "ok": False,
        **said,
        "stopped": "github-refused",
    }

    result = read_answer(_plan(inventory), _answer(entry, WOKEN))

    # The answer carries the stop beside the fault, and the sentence says it
    assert result.receivers[0].as_dict() == {
        **INCIDENTS,
        "ok": False,
        **said,
        "stopped": "github-refused",
    }
    assert result.failure == (
        f"receivers of crm failed their test: incidents ({said['fault']}; the "
        "receiver is now stopped as github-refused until the receivers bridge "
        "restarts)"
    )


def test_s030_20_failure_names_a_stop_for_the_receiver_it_belongs_to(
    inventory: PlatformInventory,
) -> None:
    stopped = {
        "id": "incidents",
        "type": "githubIssue",
        "ok": False,
        **SEVENTH,
        "githubStatus": "403",
        "fault": "issue-not-closed",
        "stopped": "github-refused",
    }
    unanswered = {**WOKEN, "ok": False, "status": 500, "fault": "webhook-not-2xx"}

    result = read_answer(_plan(inventory), _answer(stopped, unanswered))

    assert result.failure == (
        "receivers of crm failed their test: incidents (issue-not-closed; the "
        "receiver is now stopped as github-refused until the receivers bridge "
        "restarts), wake (webhook-not-2xx)"
    )
    [first, second] = result.receivers
    assert second.failure == "wake (webhook-not-2xx)"
    assert first.stopped is not None
    passed = read_answer(_plan(inventory), _answer(TESTED, WOKEN)).receivers[0]
    with pytest.raises(ValueError, match="passed its test"):
        _ = passed.failure


@pytest.mark.parametrize(
    ("said", "read"),
    [
        (
            {"status": 500, "fault": "webhook-not-2xx"},
            {"httpStatus": 500, "fault": "webhook-not-2xx"},
        ),
        (
            {"status": 302, "fault": "webhook-not-2xx"},
            {"httpStatus": 302, "fault": "webhook-not-2xx"},
        ),
        (
            {"status": "no-answer", "fault": "webhook-no-answer"},
            {"fault": "webhook-no-answer"},
        ),
        ({"fault": "credential-empty"}, {"fault": "credential-empty"}),
    ],
)
def test_s030_20_failed_webhook_receiver_is_read_with_its_status(
    inventory: PlatformInventory, said: dict[str, Any], read: dict[str, Any]
) -> None:
    entry = {"id": "wake", "type": "webhook", "ok": False, **said}

    result = read_answer(_plan(inventory), _answer(TESTED, entry))

    assert [item.receiver.resource_id.value for item in result.failed] == ["wake"]
    assert result.as_dict()["receivers"] == [
        {
            **INCIDENTS,
            "ok": True,
            "number": 1,
            "url": ISSUE_URL,
            "labelApplied": True,
            "closed": True,
        },
        {**WAKE, "ok": False, **read},
    ]


@pytest.mark.parametrize(
    "answer",
    [
        # Not the route's document at all
        [],
        "crm",
        {"receivers": [TESTED, WOKEN]},
        {"application": "crm"},
        {**_answer(TESTED, WOKEN), "more": 1},
        {"application": "billing", "receivers": [TESTED, WOKEN]},
        {"application": "crm", "receivers": {"incidents": TESTED}},
        # Not the receivers that were asked for, in their order
        _answer(),
        _answer(TESTED),
        _answer(TESTED, WOKEN, WOKEN),
        _answer(WOKEN, TESTED),
        _answer(TESTED, {**WOKEN, "id": "other"}),
        _answer({**TESTED, "type": "webhook"}, WOKEN),
        _answer(TESTED, "wake"),
        # An entry that says more, or less, than the route does
        _answer({**TESTED, "token": "x"}, WOKEN),
        _answer(TESTED, {**WOKEN, "number": 1}),
        _answer(TESTED, {"id": "wake", "ok": True}),
        _answer({**TESTED, "ok": "yes"}, WOKEN),
        _answer({**TESTED, "ok": 1}, WOKEN),
        # ok and fault that disagree, and a fault the bridge does not name
        _answer({**TESTED, "ok": False}, WOKEN),
        _answer({**TESTED, "fault": "label-not-applied"}, WOKEN),
        _answer(TESTED, {**WOKEN, "ok": False, "fault": "x"}),
        _answer(TESTED, {**WOKEN, "ok": False, "fault": None}),
        _answer(TESTED, {**WOKEN, "ok": False, "fault": ["webhook-not-2xx"]}),
        # A fault that is not what the entry shows
        _answer(TESTED, {**WOKEN, "ok": False, "fault": "webhook-not-2xx"}),
        _answer(TESTED, {**WOKEN, "ok": False, "fault": "github-refused"}),
        _answer(TESTED, {**WOKEN, "ok": False, "fault": "label-not-applied"}),
        _answer(TESTED, {**WOKEN, "status": 500}),
        _answer(TESTED, {**WOKEN, "status": "no-answer"}),
        _answer(TESTED, {"id": "wake", "type": "webhook", "ok": True}),
        _answer({**TESTED, "ok": False, "fault": "issue-not-closed"}, WOKEN),
        _answer({**TESTED, "ok": False, "fault": "webhook-not-2xx"}, WOKEN),
        _answer({**TESTED, "closed": False}, WOKEN),
        _answer({**TESTED, "labelApplied": False}, WOKEN),
        _answer({**TESTED, "githubStatus": "500"}, WOKEN),
        _answer({"id": "incidents", "type": "githubIssue", "ok": True}, WOKEN),
        _answer(
            {
                "id": "incidents",
                "type": "githubIssue",
                "ok": False,
                "fault": "github-error",
            },
            WOKEN,
        ),
        _answer(
            {
                "id": "incidents",
                "type": "githubIssue",
                "ok": False,
                "fault": "github-refused",
                "githubStatus": "401",
            },
            WOKEN,
        ),
        _answer(
            {
                "id": "incidents",
                "type": "githubIssue",
                "ok": False,
                "fault": "label-not-applied",
            },
            WOKEN,
        ),
        # A stop that is not what the call's status shows, or a refused call
        # without its stop
        _answer(
            {
                **TESTED,
                "ok": False,
                "closed": False,
                "githubStatus": "403",
                "fault": "issue-not-closed",
            },
            WOKEN,
        ),
        _answer(
            {
                **TESTED,
                "ok": False,
                "closed": False,
                "githubStatus": "500",
                "fault": "issue-not-closed",
                "stopped": "github-refused",
            },
            WOKEN,
        ),
        _answer(
            {
                **TESTED,
                "ok": False,
                "closed": False,
                "fault": "issue-not-closed",
                "stopped": "github-refused",
            },
            WOKEN,
        ),
        _answer(
            {
                **TESTED,
                "ok": False,
                "closed": False,
                "githubStatus": "403",
                "fault": "issue-not-closed",
                "stopped": "label-not-applied",
            },
            WOKEN,
        ),
        _answer(
            {
                **TESTED,
                "ok": False,
                "closed": False,
                "githubStatus": "401",
                "fault": "issue-not-closed",
                "stopped": True,
            },
            WOKEN,
        ),
        _answer({**TESTED, "stopped": "github-refused"}, WOKEN),
        _answer(
            {
                "id": "incidents",
                "type": "githubIssue",
                "ok": False,
                "fault": "github-refused",
                "stopped": "github-refused",
            },
            WOKEN,
        ),
        _answer(
            TESTED,
            {
                **WOKEN,
                "ok": False,
                "status": 403,
                "fault": "webhook-not-2xx",
                "stopped": "github-refused",
            },
        ),
        # An issue that is not the declared repository's, or not whole
        _answer({**TESTED, "url": "https://github.com/other/crm/issues/1"}, WOKEN),
        _answer({**TESTED, "url": "https://github.com/acme/crm/issues/2"}, WOKEN),
        _answer({**TESTED, "number": 0}, WOKEN),
        _answer({**TESTED, "number": True}, WOKEN),
        _answer({**TESTED, "number": "1"}, WOKEN),
        _answer({**TESTED, "labelApplied": 1}, WOKEN),
        _answer({**TESTED, "closed": "true"}, WOKEN),
        _answer(
            {"id": "incidents", "type": "githubIssue", "ok": True, "number": 1}, WOKEN
        ),
        # A status that is no status
        _answer({**TESTED, "closed": False, "githubStatus": "has a space"}, WOKEN),
        _answer({**TESTED, "closed": False, "githubStatus": 500}, WOKEN),
        _answer(TESTED, {**WOKEN, "status": "200"}),
        _answer(TESTED, {**WOKEN, "status": 99}),
        _answer(TESTED, {**WOKEN, "status": True}),
        _answer(TESTED, {**WOKEN, "status": None}),
    ],
)
def test_s030_20_answer_the_test_route_does_not_write_is_refused_whole(
    inventory: PlatformInventory, answer: object
) -> None:
    with pytest.raises(LifecycleError) as refused:
        read_answer(_plan(inventory), answer)

    assert refused.value.code == ERROR_EXECUTION_FAILED
    assert refused.value.detail.startswith(
        "the receivers bridge's answer to the test is malformed: "
    )


def test_s030_20_refusal_of_an_answer_quotes_nothing_of_it(
    inventory: PlatformInventory,
) -> None:
    said = "sentinel-said-by-something-else"
    answers = (
        {**_answer(TESTED, WOKEN), said: said},
        {"application": said, "receivers": [TESTED, WOKEN]},
        _answer({**TESTED, "id": said}, WOKEN),
        _answer({**TESTED, "type": said}, WOKEN),
        _answer({**TESTED, said: said}, WOKEN),
        _answer({**TESTED, "url": said}, WOKEN),
        _answer({**TESTED, "number": said}, WOKEN),
        _answer({**TESTED, "ok": False, "fault": said}, WOKEN),
        _answer({**TESTED, "closed": False, "githubStatus": said + " "}, WOKEN),
        _answer(TESTED, {**WOKEN, "status": said}),
    )

    for answer in answers:
        with pytest.raises(LifecycleError) as refused:
            read_answer(_plan(inventory), answer)

        assert said not in refused.value.detail
        assert said not in str(refused.value)
        assert said not in str(dict(refused.value.context))
        cause = refused.value.__cause__
        assert cause is None or said not in str(cause)


# --- A refused answer still names what the test opened -----------------------


def test_s030_20_refused_answer_keeps_every_issue_number_and_url_it_carried(
    inventory: PlatformInventory,
) -> None:
    left_open = {
        **TESTED,
        "ok": False,
        "number": 7,
        "url": "https://github.com/acme/other/issues/7",
        "closed": False,
        "fault": "issue-not-closed",
    }

    # Three entries where two were asked for
    with pytest.raises(LifecycleError) as refused:
        read_answer(_plan(inventory), _answer(TESTED, WOKEN, left_open))

    assert refused.value.code == ERROR_EXECUTION_FAILED
    assert refused.value.context == {
        "issues": [
            {"number": 1, "url": ISSUE_URL},
            {"number": 7, "url": "https://github.com/acme/other/issues/7"},
        ]
    }
    assert refused.value.detail == (
        "the receivers bridge's answer to the test is malformed: it does not list"
        f" the receivers that were asked for. It names {ISSUE_URL},"
        " https://github.com/acme/other/issues/7, which the test may have left open"
    )


@pytest.mark.parametrize(
    ("answer", "issues"),
    [
        # An issue in another repository than the declared one
        (
            _answer({**TESTED, "url": "https://github.com/other/crm/issues/1"}, WOKEN),
            [{"number": 1, "url": "https://github.com/other/crm/issues/1"}],
        ),
        # An entry the route never writes, about an application not asked for
        (
            {"application": "billing", "receivers": [{"number": 3}, TESTED]},
            [{"number": 3}, {"number": 1, "url": ISSUE_URL}],
        ),
        # A URL alone, and a number alone beside a URL that is no issue's
        (
            _answer({"url": ISSUE_URL}, {"number": 4, "url": "https://example.com/4"}),
            [{"url": ISSUE_URL}, {"number": 4}],
        ),
        # Nothing that is a number or an issue's URL is kept
        (
            _answer(
                {"number": 0, "url": "http://github.com/acme/crm/issues/1"},
                {"number": True, "url": "https://github.com/acme/crm/issues/0"},
                {"number": "5", "url": "https://github.com/acme/crm/issues/5?x=1"},
                {"number": -2, "url": "https://github.com/acme/crm/pull/5"},
                {"number": 1.5, "url": "https://github.com/acme/../issues/5"},
                {"number": None, "url": "https://github.com/acme/crm/issues/5\n"},
                {"number": [6], "url": ["https://github.com/acme/crm/issues/6"]},
                "incidents",
            ),
            [],
        ),
        # No answer of the route at all
        ([TESTED], []),
        ({"application": "crm", "receivers": {"incidents": TESTED}}, []),
        (None, []),
    ],
)
def test_s030_20_issues_of_a_refused_answer_are_numbers_and_github_urls_alone(
    inventory: PlatformInventory, answer: object, issues: list[dict[str, object]]
) -> None:
    assert [item.as_dict() for item in issues_named(answer)] == issues

    with pytest.raises(LifecycleError) as refused:
        read_answer(_plan(inventory), answer)

    assert refused.value.context == {"issues": issues}
    assert ("which the test may have left open" in refused.value.detail) is bool(issues)


@pytest.mark.parametrize(
    "value",
    [
        "https://github.com/acme/crm/issues/1",
        "https://github.com/a/b/issues/1234567890123456789",
        "https://github.com/Acme-Co/crm.api_v2/issues/42",
    ],
)
def test_github_issue_url_is_an_issue_address_on_github(value: str) -> None:
    assert GithubIssueUrl(value).value == value
    assert GithubIssueUrl.from_boundary(value) == GithubIssueUrl(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "http://github.com/acme/crm/issues/1",
        "https://github.com.example/acme/crm/issues/1",
        "https://example.com/acme/crm/issues/1",
        "https://github.com/acme/crm/issues/",
        "https://github.com/acme/crm/issues/0",
        "https://github.com/acme/crm/issues/01",
        "https://github.com/acme/crm/issues/1/",
        "https://github.com/acme/crm/issues/1#x",
        "https://github.com/acme/crm/issues/12345678901234567890",
        "https://github.com/acme/issues/1",
        "https://github.com/acme/crm/extra/issues/1",
        "https://github.com/acme/../issues/1",
        "https://github.com/acme/crm/pull/1",
        " https://github.com/acme/crm/issues/1",
        "https://github.com/acme/crm/issues/1\n",
    ],
)
def test_github_issue_url_refuses_anything_else_without_repeating_it(
    value: str,
) -> None:
    with pytest.raises(ValueError, match="invalid GitHub issue URL") as refused:
        GithubIssueUrl(value)

    assert str(refused.value) == "invalid GitHub issue URL"
    assert refused.value.__cause__ is None

    with pytest.raises(TypeError):
        GithubIssueUrl.from_boundary(7)


# --- The bridge runs the configuration the plan was made from, or nothing ----

RUNNING = "ab" * 32


def test_s030_20_plan_carries_the_digest_of_the_configuration_as_declared(
    inventory: PlatformInventory,
) -> None:
    (stack,) = inventory.logging_stacks
    declared = config_sha256(receivers_config(inventory, stack))

    # What audit's alerting.bridge holds the running bridge to, for every plan
    assert _plan(inventory).config_sha256 == Sha256Digest(declared)
    assert _plan(inventory, "wake").config_sha256 == Sha256Digest(declared)
    assert "githubApi" not in receivers_config(inventory, stack)


def test_s030_20_answer_handed_back_with_200_is_read_as_the_test_it_is(
    inventory: PlatformInventory,
) -> None:
    plan = _plan(inventory)
    handed = {"status": 200, "answer": _answer(TESTED, WOKEN)}

    assert read_handed_back(plan, handed) == read_answer(plan, _answer(TESTED, WOKEN))


def test_s030_20_bridge_that_runs_another_configuration_is_not_deployed(
    inventory: PlatformInventory,
) -> None:
    plan = _plan(inventory)
    refusal = {"error": "Conflict", "configSha256": RUNNING}

    with pytest.raises(LifecycleError) as refused:
        read_handed_back(plan, {"status": 409, "answer": refusal})

    declared = plan.config_sha256.value
    assert ERROR_BRIDGE_NOT_DEPLOYED == "receivers_bridge_not_deployed"
    assert refused.value.code == ERROR_BRIDGE_NOT_DEPLOYED
    assert refused.value.context == {"declared": declared, "running": RUNNING}
    assert refused.value.detail == (
        "the receivers bridge on h1 runs another configuration (abababababab) than"
        f" the declaration gives ({declared[:12]}): what is declared now was not"
        " deployed. Nothing was tested: no issue was opened and no webhook was"
        " called. Run `cloudfall logging deploy`, then test again"
    )


def _handed_back_malformed(declared: str) -> list[object]:
    tested = _answer(TESTED, WOKEN)
    return [
        # Not what the playbook hands back
        None,
        [],
        tested,
        {"status": 200},
        {"answer": tested},
        {"status": 200, "answer": tested, "more": 1},
        # A status the route does not answer a test with
        {"status": 201, "answer": tested},
        {"status": 404, "answer": {"error": "Not Found"}},
        {"status": "200", "answer": tested},
        {"status": True, "answer": tested},
        {"status": None, "answer": tested},
        # A refusal that is not the bridge's
        {"status": 409, "answer": tested},
        {"status": 409, "answer": {"error": "Conflict"}},
        {"status": 409, "answer": {"configSha256": RUNNING}},
        {"status": 409, "answer": {"error": "Conflict", "configSha256": "ab"}},
        {"status": 409, "answer": {"error": "Conflict", "configSha256": 7}},
        {"status": 409, "answer": {"error": "Conflict", "configSha256": None}},
        {
            "status": 409,
            "answer": {"error": "Conflict", "configSha256": RUNNING.upper()},
        },
        {
            "status": 409,
            "answer": {"error": "Conflict", "configSha256": RUNNING, "more": 1},
        },
        # A refusal of the very digest that was sent
        {"status": 409, "answer": {"error": "Conflict", "configSha256": declared}},
        # A test's answer that is malformed, as read_answer refuses it
        {"status": 200, "answer": _answer(TESTED)},
    ]


def test_s030_20_anything_else_handed_back_is_an_engine_step_that_failed(
    inventory: PlatformInventory,
) -> None:
    plan = _plan(inventory)

    for handed in _handed_back_malformed(plan.config_sha256.value):
        with pytest.raises(LifecycleError) as refused:
            read_handed_back(plan, handed)

        assert refused.value.code == ERROR_EXECUTION_FAILED, handed
        assert refused.value.detail.startswith(
            "the receivers bridge's answer to the test is malformed: "
        )
        assert RUNNING not in refused.value.detail
