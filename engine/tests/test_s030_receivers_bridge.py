"""S-030-7 to S-030-15: the receivers bridge, run as its own process.

Each test starts ``cloudfall-receivers.py`` against a stand-in for GitHub and
for a product's webhook (``receivers_bridge``), posts what Alertmanager
would, and reads what reached the stand-ins, the bridge's answers and its
journal.
"""

from __future__ import annotations

import ast
import datetime as dt
import hashlib
import hmac
import http.client
import json
import shutil
import subprocess
import sys
import threading
import time
from typing import TYPE_CHECKING, Any, Protocol

import pytest
from receivers_bridge import (
    PROGRAM,
    PYTHON,
    PYTHON_VERSION,
    SIGNING_KEY,
    START_SECONDS,
    TOKEN,
    Bridge,
    Configuration,
    GithubStandIn,
    Reply,
    WebhookStandIn,
    alert,
    config,
    credentials,
    digest_of,
    issues_receiver,
    notification,
    webhook_receiver,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from pathlib import Path

MARKER = (
    "<!-- cloudfall:alert environment=production application=crm"
    " measure=error-class error_class=PaymentDeclined -->"
)
TITLE = "[production] crm: error-class PaymentDeclined"
SENTINEL = "S3NT1NEL"
DECLINED = {"error_class": "PaymentDeclined", "server": "h1", "component": "crm-api"}
ISSUE_URL = "https://github.com/acme/crm/issues/1"


class Start(Protocol):
    """Start a bridge with a configuration, options and credential values."""

    def __call__(
        self, configuration: Configuration, *options: str, **values: str
    ) -> Bridge:
        """Return the bridge once it listens."""


@pytest.fixture
def github() -> Iterator[GithubStandIn]:
    with GithubStandIn() as stand_in:
        yield stand_in


@pytest.fixture
def webhook() -> Iterator[WebhookStandIn]:
    with WebhookStandIn() as stand_in:
        yield stand_in


@pytest.fixture
def prepare(tmp_path: Path) -> Iterator[Start]:
    """Lay out a bridge's files without starting it; stop it after the test."""
    bridges: list[Bridge] = []

    def _prepare(configuration: Configuration, *options: str, **values: str) -> Bridge:
        # A plain dict would name no GitHub, and the program would call the real one
        assert isinstance(configuration, Configuration)
        directory = tmp_path / f"bridge-{len(bridges)}"
        directory.mkdir()
        bridge = Bridge(
            directory, configuration, {**credentials(configuration), **values}, *options
        )
        bridges.append(bridge)
        return bridge

    yield _prepare
    for bridge in bridges:
        bridge.stop()


@pytest.fixture
def start(prepare: Start) -> Start:
    def _start(configuration: Configuration, *options: str, **values: str) -> Bridge:
        return prepare(configuration, *options, **values).start()

    return _start


def _mentions(text: str, *words: str) -> bool:
    return all(word in text for word in words)


# --- S-030-7 ---------------------------------------------------------------


def test_s030_7_first_firing_opens_one_issue_with_label_marker_and_title(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))

    answer = bridge.notify("crm", alert(**DECLINED))

    assert answer.status == 200
    [issue] = github.issues_of("acme/crm")
    assert issue.title == TITLE
    assert issue.labels == ["incident"]
    assert issue.body.splitlines() == [
        MARKER,
        "",
        "Rule `crm-payment-declined`: Payments are being declined",
        "Kind: cause. Severity: warning.",
        "",
        (
            "- firing since 2026-12-05T08:00:00Z, server `h1`, component `crm-api`,"
            " error_class `PaymentDeclined`"
        ),
    ]
    listed, opened = github.requests
    # The open issue is looked for in the repository's list, not the search API.
    assert (listed.method, listed.path) == (
        "GET",
        "/repos/acme/crm/issues?state=open&labels=incident&per_page=100&page=1",
    )
    assert (opened.method, opened.path) == ("POST", "/repos/acme/crm/issues")
    assert _mentions(
        "\n".join(bridge.journal()),
        "issue-opened application=crm receiver=incidents repository=acme/crm number=1",
    )


def test_s030_7_two_notifications_at_the_same_moment_open_one_issue(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    # Long enough for both notifications to be in the bridge before either
    # has an answer: without the lock both would list no issue and open one.
    github.list_delay = 0.5
    together = threading.Barrier(2)
    answers: list[Reply] = []

    def _notify() -> None:
        together.wait()
        answers.append(bridge.notify("crm", alert(**DECLINED)))

    threads = [threading.Thread(target=_notify) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert [each.status for each in answers] == [200, 200]
    [issue] = github.issues_of()
    assert issue.comments == []
    assert len(github.writes()) == 1


# --- S-030-8 ---------------------------------------------------------------


def test_s030_8_second_firing_comments_and_a_repeat_makes_no_request(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    first = alert("aa01", **DECLINED)
    second = alert(
        "aa02", starts_at="2026-12-05T10:07:00Z", **{**DECLINED, "server": "h2"}
    )
    assert bridge.notify("crm", first).status == 200

    assert bridge.notify("crm", first, second).status == 200

    [issue] = github.issues_of()
    assert issue.comments == [
        (
            "More alerts are firing.\n\n"
            "Rule `crm-payment-declined`: Payments are being declined\n"
            "Kind: cause. Severity: warning.\n\n"
            "- firing since 2026-12-05T10:07:00Z, server `h2`, component `crm-api`,"
            " error_class `PaymentDeclined`\n"
        )
    ]
    assert len(github.writes()) == 2

    before = len(github.requests)
    assert bridge.notify("crm", first, second).status == 200
    assert bridge.notify("crm", second).status == 200
    assert len(github.requests) == before


def test_s030_8_resolved_comments_and_leaves_the_issue_open(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    resolved = alert(resolved_at="2026-12-05T11:30:00+01:00", **DECLINED)
    assert bridge.notify("crm", resolved).status == 200

    [issue] = github.issues_of()
    assert issue.state == "open"
    assert issue.comments == [
        (
            "Alerts resolved.\n\n"
            "Rule `crm-payment-declined`: Payments are being declined\n"
            "Kind: cause. Severity: warning.\n\n"
            "- resolved at 2026-12-05T10:30:00Z (fired 2026-12-05T08:00:00Z),"
            " server `h1`, component `crm-api`, error_class `PaymentDeclined`\n"
        )
    ]
    # An issue, a comment, and nothing that closes or edits the issue.
    assert [(each.method, each.path) for each in github.writes()] == [
        ("POST", "/repos/acme/crm/issues"),
        ("POST", "/repos/acme/crm/issues/1/comments"),
    ]

    # Alertmanager sends a resolved alert once; a second time changes nothing.
    before = len(github.requests)
    assert bridge.notify("crm", resolved).status == 200
    assert len(github.requests) == before


def test_s030_8_resolved_with_no_open_issue_writes_nothing(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    assert bridge.notify("crm", alert(**DECLINED)).status == 200
    github.issues_of()[0].state = "closed"

    resolved = alert(resolved_at="2026-12-05T11:30:00Z", **DECLINED)
    assert bridge.notify("crm", resolved).status == 200

    assert len(github.writes()) == 1
    assert github.issues_of()[0].comments == []
    # A resolved alert the bridge never wrote about is not even looked up.
    before = len(github.requests)
    never = alert("ee05", resolved_at="2026-12-05T11:30:00Z", **DECLINED)
    assert bridge.notify("crm", never).status == 200
    assert len(github.requests) == before


def test_s030_8_closed_issue_gets_a_new_issue_on_a_new_firing_only(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    first = alert("aa01", **DECLINED)
    assert bridge.notify("crm", first).status == 200
    github.issues_of()[0].state = "closed"

    # The same alerts keep firing: no new issue, and no request at all.
    before = len(github.requests)
    assert bridge.notify("crm", first).status == 200
    assert len(github.requests) == before

    new = alert("aa02", starts_at="2026-12-05T12:00:00Z", **DECLINED)
    assert bridge.notify("crm", first, new).status == 200

    closed, opened = github.issues_of()
    assert (closed.state, closed.comments) == ("closed", [])
    assert (opened.state, opened.title) == ("open", TITLE)
    assert MARKER in opened.body.splitlines()
    # The new issue lists every alert of the key that fires.
    assert opened.body.count("- firing since ") == 2


def test_s030_8_alert_that_fires_again_with_another_start_is_new(
    github: GithubStandIn, start: Start
) -> None:
    # Its resolve never reached the bridge, so only the start tells the two
    # firings of one alert apart.
    bridge = start(config(github, issues_receiver()))
    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    again = alert(starts_at="2026-12-06T09:00:00Z", **DECLINED)
    assert bridge.notify("crm", again).status == 200

    [issue] = github.issues_of()
    [comment] = issue.comments
    assert "- firing since 2026-12-06T09:00:00Z" in comment


class _LabelDroppingGithub(GithubStandIn):
    """GitHub for an account without triage access: 201, and the label dropped."""

    def __init__(self) -> None:
        super().__init__()
        # Until the account is given triage access
        self.dropping = True

    def _open(self, repository: str, sent: dict[str, Any]) -> Reply:
        labels = [] if self.dropping else sent["labels"]
        return super()._open(repository, {**sent, "labels": labels})


def test_s030_8_issue_github_left_unlabelled_is_not_followed_by_another(
    start: Start,
) -> None:
    # GitHub drops `labels` silently for an account that can open issues but
    # has no triage access, and still answers 201. The label listing then never
    # finds the key's issue, so nothing but the bridge can stop the next one.
    with _LabelDroppingGithub() as github:
        bridge = start(config(github, issues_receiver()))
        bridge.notify("crm", alert("aa01", **DECLINED))

        bridge.notify("crm", alert("aa02", **{**DECLINED, "server": "h2"}))
        bridge.notify("crm", alert("aa03", **{**DECLINED, "server": "h3"}))

        assert len(github.issues_of()) == 1


class _RelabellingGithub(GithubStandIn):
    """GitHub that answers a new issue with the labels the test names."""

    def __init__(self, *labels: str) -> None:
        super().__init__()
        self._labels = labels

    def _open(self, repository: str, sent: dict[str, Any]) -> Reply:
        return super()._open(repository, {**sent, "labels": list(self._labels)})


def test_s030_8_unlabelled_issue_stops_the_receiver_and_is_kept_as_written(
    webhook: WebhookStandIn, start: Start
) -> None:
    with _LabelDroppingGithub() as github:
        receiver = issues_receiver(issuesPerHour=1)
        bridge = start(config(github, receiver, webhook_receiver(webhook)))
        first = alert("aa01", **DECLINED)

        # The issue exists, so the delivery is answered and the wake names it.
        assert bridge.notify("crm", first).status == 200
        assert webhook.requests[0].json()["issues"] == [{"number": 1, "url": ISSUE_URL}]

        assert bridge.get("/v1/status").json()["receivers"] == [
            {
                "application": "crm",
                "id": "incidents",
                "ready": False,
                "reason": "label-not-applied",
            },
            {"application": "crm", "id": "wake", "ready": True},
        ]
        assert (
            "receiver-not-ready application=crm receiver=incidents"
            " repository=acme/crm reason=label-not-applied"
        ) in bridge.journal()
        # Written and counted: a restart neither opens it again nor forgets it.
        state = bridge.state()["receivers"]["crm/incidents"]
        assert len(state["opened"]) == 1
        [firing] = [each["firing"] for each in state["keys"].values()]
        assert list(firing) == ["aa01"]
        # Until then the receiver makes no request, whatever arrives.
        before = len(github.requests)
        for alerts in (
            [first],
            [first, alert("aa02", **{**DECLINED, "server": "h2"})],
            [alert("aa01", resolved_at="2026-12-05T11:00:00Z", **DECLINED)],
            [alert("bb03", error_class="CardExpired")],
        ):
            assert bridge.notify("crm", *alerts).status == 503
        assert len(github.requests) == before
        line = "receiver-skipped application=crm receiver=incidents repository=acme/crm"
        assert bridge.journal().count(line) == 4
        # Nor does a delivery answered 503 wake anyone again.
        assert len(webhook.requests) == 1


def test_s030_8_unlabelled_issue_stops_the_keys_left_in_its_notification(
    start: Start,
) -> None:
    with _LabelDroppingGithub() as github:
        bridge = start(config(github, issues_receiver()))

        answer = bridge.notify(
            "crm",
            alert("aa01", error_class="PaymentDeclined"),
            alert("bb02", error_class="CardExpired"),
        )

        # One key was left unwritten, so Alertmanager is not told it is done.
        assert answer.status == 503
        assert len(github.issues_of()) == 1
        assert len(github.writes()) == 1


def test_s030_8_unlabelled_stop_outlives_a_restart_until_a_test_carries_the_label(
    start: Start,
) -> None:
    stopped = {
        "application": "crm",
        "id": "incidents",
        "ready": False,
        "reason": "label-not-applied",
    }
    with _LabelDroppingGithub() as github:
        bridge = start(config(github, issues_receiver()))
        first = alert("aa01", **DECLINED)
        assert bridge.notify("crm", first).status == 200
        [issue] = github.issues_of()
        assert bridge.state()["receivers"]["crm/incidents"]["stopped"] == (
            "label-not-applied"
        )

        # The unit restarts with a token that still cannot label: the stop is
        # remembered, so no second unlabelled issue opens.
        bridge.stop()
        bridge.start()
        assert bridge.get("/v1/status").json()["receivers"] == [stopped]
        before = len(github.requests)
        other = alert("bb02", error_class="CardExpired")
        assert bridge.notify("crm", other).status == 503
        assert len(github.requests) == before
        assert len(github.issues_of()) == 1

        # A test that still gets no label changes nothing but its own issue.
        tested = bridge.test("crm").json()["receivers"]
        assert tested == [
            {
                "id": "incidents",
                "type": "githubIssue",
                "ok": False,
                "number": 2,
                "url": "https://github.com/acme/crm/issues/2",
                "labelApplied": False,
                "closed": True,
                "fault": "label-not-applied",
            }
        ]
        assert bridge.get("/v1/status").json()["receivers"] == [stopped]
        bridge.stop()
        bridge.start()
        assert bridge.get("/v1/status").json()["receivers"] == [stopped]

        # The account gets triage access and someone labels the first issue:
        # the test that carries the label is what lets the receiver go on.
        github.dropping = False
        issue.labels = ["incident"]
        assert bridge.test("crm").json()["receivers"][0]["ok"] is True
        assert bridge.get("/v1/status").json()["receivers"] == [
            {"application": "crm", "id": "incidents", "ready": True}
        ]
        assert "stopped" not in bridge.state()["receivers"]["crm/incidents"]
        assert bridge.journal()[-1] == (
            "receiver-tested application=crm receiver=incidents"
            " repository=acme/crm number=3 labelled=true closed=true"
        )
        assert (
            "receiver-ready application=crm receiver=incidents repository=acme/crm"
        ) in bridge.journal()

        # It goes on where it stopped, and finds no duplicate.
        before = len(github.requests)
        assert bridge.notify("crm", first).status == 200
        assert len(github.requests) == before
        more = alert("aa02", **{**DECLINED, "server": "h2"})
        assert bridge.notify("crm", first, more).status == 200
        assert [each.state for each in github.issues_of()] == [
            "open",
            "closed",
            "closed",
        ]
        assert len(issue.comments) == 1
        # And stays ready across a restart.
        bridge.stop()
        bridge.start()
        assert bridge.get("/v1/status").json()["receivers"][0]["ready"] is True


def test_s030_8_label_github_answers_with_reaches_no_journal_line_or_answer(
    start: Start,
) -> None:
    with _RelabellingGithub(f"{SENTINEL}-label", "incident-2") as github:
        bridge = start(config(github, issues_receiver()))

        answers = [
            bridge.notify("crm", alert(**DECLINED)),
            bridge.get("/v1/status"),
        ]

        assert answers[1].json()["receivers"][0]["ready"] is False
        assert bridge.journal()[-1].endswith("reason=label-not-applied")
        for text in (*bridge.journal(), *(each.body.decode() for each in answers)):
            assert SENTINEL not in text


def test_s030_8_label_is_told_apart_as_github_does_without_regard_to_case(
    start: Start,
) -> None:
    with _RelabellingGithub("Incident") as github:
        bridge = start(config(github, issues_receiver()))

        assert bridge.notify("crm", alert("aa01", **DECLINED)).status == 200
        more = alert("aa02", **{**DECLINED, "server": "h2"})
        assert bridge.notify("crm", more).status == 200

        assert bridge.get("/v1/status").json()["receivers"][0]["ready"] is True
        [issue] = github.issues_of()
        assert len(issue.comments) == 1


def test_s030_8_open_issue_is_found_on_a_later_page_and_no_pull_request_is_taken(
    github: GithubStandIn, start: Start
) -> None:
    # Listed newest first, a hundred to a page: 150 other issues come before
    # the key's issue, and the items that carry its marker without being its
    # issue (a pull request, another label, another repository) are older.
    github.seed(f"{MARKER}\n", pull_request=True)
    github.seed(f"{MARKER}\n", label="other-label")
    github.seed(f"{MARKER}\n", repository="acme/other")
    mine = github.seed(f"Opened earlier.\n{MARKER}\n")
    for number in range(150):
        github.seed(f"Another incident, number {number}.")
    bridge = start(config(github, issues_receiver()))

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    assert len(mine.comments) == 1
    assert [each.path for each in github.writes()] == [
        f"/repos/acme/crm/issues/{mine.number}/comments"
    ]
    pages = [each.path.rpartition("&")[2] for each in github.requests[:-1]]
    assert pages == ["page=1", "page=2"]


@pytest.mark.parametrize(
    "separator", ["\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\r", " "]
)
def test_s030_8_marker_counts_only_as_a_whole_line_of_the_body(
    github: GithubStandIn, start: Start, separator: str
) -> None:
    # None of these ends a line, so the marker here is the middle of one: an
    # issue that quotes it is not the key's issue.
    quoting = github.seed(f"Someone wrote about it{separator}{MARKER}\n")
    bridge = start(config(github, issues_receiver()))

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    assert quoting.comments == []
    assert [each.title for each in github.issues_of()] == ["Seeded", TITLE]


def test_s030_8_marker_is_found_in_a_body_with_carriage_returns(
    github: GithubStandIn, start: Start
) -> None:
    # GitHub's own form writes a body's lines with a carriage return.
    mine = github.seed(f"Opened earlier.\r\n{MARKER}\r\nAnd edited since.\r\n")
    bridge = start(config(github, issues_receiver()))

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    assert len(mine.comments) == 1
    assert len(github.issues_of()) == 1


# --- S-030-9 ---------------------------------------------------------------


def test_s030_9_two_error_classes_open_two_issues_with_the_key(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(key=["error_class"])))

    answer = bridge.notify(
        "crm",
        alert("aa01", error_class="PaymentDeclined"),
        alert("bb02", error_class="CardExpired"),
    )

    assert answer.status == 200
    assert sorted(each.title for each in github.issues_of()) == [
        "[production] crm: error-class CardExpired",
        "[production] crm: error-class PaymentDeclined",
    ]
    for issue in github.issues_of():
        assert issue.body.count("- firing since ") == 1
        assert issue.body.splitlines()[0].endswith(
            f"error_class={issue.title.rpartition(' ')[2]} -->"
        )


def test_s030_9_two_error_classes_open_one_issue_without_a_key(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(key=[])))

    answer = bridge.notify(
        "crm",
        alert("aa01", error_class="PaymentDeclined"),
        alert("bb02", error_class="CardExpired"),
    )

    assert answer.status == 200
    [issue] = github.issues_of()
    assert issue.title == "[production] crm: error-class"
    assert issue.body.splitlines()[0] == (
        "<!-- cloudfall:alert environment=production application=crm"
        " measure=error-class -->"
    )
    assert issue.body.count("- firing since ") == 2
    assert _mentions(issue.body, "`PaymentDeclined`", "`CardExpired`")


def test_s030_9_component_joins_the_key_when_it_is_declared(
    github: GithubStandIn, start: Start
) -> None:
    receiver = issues_receiver(key=["component", "error_class"])
    bridge = start(config(github, receiver))

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    [issue] = github.issues_of()
    assert issue.title == f"{TITLE} crm-api"
    assert issue.body.splitlines()[0] == MARKER.replace(
        " -->", " component=crm-api -->"
    )


# --- S-030-10 --------------------------------------------------------------


def test_s030_10_limit_holds_a_third_key_back_until_the_window_passes(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(issuesPerHour=2)))
    third = alert("cc03", error_class="GatewayTimeout")
    for fingerprint, error_class in (
        ("aa01", "PaymentDeclined"),
        ("bb02", "CardExpired"),
    ):
        opening = alert(fingerprint, error_class=error_class)
        assert bridge.notify("crm", opening).status == 200
    assert len(github.issues_of()) == 2

    # A third new key within the hour: no issue, 200, one journal line.
    journal = len(bridge.journal())
    assert bridge.notify("crm", third).status == 200
    assert len(github.issues_of()) == 2
    [line] = bridge.journal()[journal:]
    assert _mentions(
        line,
        "issue-held-back",
        "application=crm",
        "receiver=incidents",
        "limit=2",
        "measure=error-class error_class=GatewayTimeout",
    )

    # A comment on an open issue is not limited.
    more = alert("aa04", error_class="PaymentDeclined")
    assert bridge.notify("crm", more).status == 200
    assert len(github.issues_of()[0].comments) == 1

    # The count survives a restart: the third key is still held back.
    bridge.stop()
    opened = bridge.state()["receivers"]["crm/incidents"]["opened"]
    assert len(opened) == 2
    bridge.start()
    assert bridge.state()["receivers"]["crm/incidents"]["opened"] == opened
    assert bridge.notify("crm", third).status == 200
    assert len(github.issues_of()) == 2

    # Sixty minutes after the two issues, its next notification opens it.
    bridge.stop()
    state = bridge.state()
    earlier = dt.datetime.now(tz=dt.UTC) - dt.timedelta(minutes=61)
    state["receivers"]["crm/incidents"]["opened"] = [
        earlier.strftime("%Y-%m-%dT%H:%M:%SZ")
    ] * 2
    (bridge.state_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
    bridge.start()
    assert bridge.notify("crm", third).status == 200
    assert [each.title for each in github.issues_of()][2:] == [
        "[production] crm: error-class GatewayTimeout"
    ]


def test_s030_10_alerts_written_about_are_remembered_after_a_restart(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    assert bridge.notify("crm", alert(**DECLINED)).status == 200
    bridge.stop()
    bridge.start()

    before = len(github.requests)
    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    assert len(github.requests) == before


class _FailingOpenGithub(GithubStandIn):
    """GitHub that answers the first calls that would open an issue with ``replies``.

    Once they are used up, it opens issues as GitHub does.
    """

    def __init__(self, *replies: Reply) -> None:
        super().__init__()
        self.replies = list(replies)

    def _open(self, repository: str, sent: dict[str, Any]) -> Reply:
        with self._lock:
            reply = self.replies.pop(0) if self.replies else None
        return super()._open(repository, sent) if reply is None else reply


def test_s030_10_an_open_call_whose_answer_cannot_be_read_is_counted(
    start: Start,
) -> None:
    """#708: GitHub may have opened the issue, so the count written before stays."""
    with _FailingOpenGithub(Reply(201, b"{not json")) as github:
        bridge = start(config(github, issues_receiver(issuesPerHour=1)))

        assert bridge.notify("crm", alert(**DECLINED)).status == 503

        assert len(bridge.state()["receivers"]["crm/incidents"]["opened"]) == 1
        # So the hour's one issue is spent: the next key is held back
        assert bridge.notify(
            "crm", alert("bb02", error_class="CardExpired")
        ).status == (200)
        assert bridge.journal()[-1].startswith(
            "issue-held-back application=crm receiver=incidents"
        )
        assert [each.method for each in github.writes()] == ["POST"]


def test_s030_10_an_open_call_github_refused_is_not_counted(start: Start) -> None:
    """#708: a status other than 201 opened nothing, so Alertmanager's retries go on.

    Counted, five 500s would spend the hour of the default limit, and the
    sixth retry would be held back with 200, ending the retries (S-030-13).
    """
    refused = Reply.of(500, {"message": "the stand-in fails"})
    with _FailingOpenGithub(*[refused] * 5) as github:
        bridge = start(config(github, issues_receiver()))

        for _ in range(5):
            assert bridge.notify("crm", alert(**DECLINED)).status == 503
            assert bridge.state()["receivers"]["crm/incidents"]["opened"] == []

        assert bridge.notify("crm", alert(**DECLINED)).status == 200

        [issue] = github.issues_of()
        assert issue.title == TITLE
        assert len(bridge.state()["receivers"]["crm/incidents"]["opened"]) == 1
        assert [each.method for each in github.writes()] == ["POST"] * 6


class _AnsweringLateGithub(GithubStandIn):
    """GitHub that opens an issue, then holds its answer until it is released."""

    def __init__(self) -> None:
        super().__init__()
        self.opened = threading.Event()
        self.release = threading.Event()

    def _open(self, repository: str, sent: dict[str, Any]) -> Reply:
        reply = super()._open(repository, sent)
        self.opened.set()
        self.release.wait(timeout=30)
        return reply


def test_s030_10_an_issue_github_opened_before_a_crash_is_counted(
    start: Start,
) -> None:
    """#708: a process that dies after GitHub's 201 still counts the issue."""
    with _AnsweringLateGithub() as github:
        bridge = start(config(github, issues_receiver(issuesPerHour=1)))
        failed: list[Exception] = []

        def deliver() -> None:
            try:
                bridge.notify("crm", alert(**DECLINED))
            except (http.client.HTTPException, OSError) as error:
                failed.append(error)

        delivery = threading.Thread(target=deliver)
        delivery.start()
        assert github.opened.wait(timeout=30)
        # The issue is open on GitHub; the process dies before it hears so
        bridge.stop()
        github.release.set()
        delivery.join()

        assert len(failed) == 1
        assert len(github.issues_of()) == 1
        assert len(bridge.state()["receivers"]["crm/incidents"]["opened"]) == 1
        # After the restart the hour's one issue is spent: none past the limit
        bridge.start()
        assert bridge.notify(
            "crm", alert("bb02", error_class="CardExpired")
        ).status == (200)
        assert len(github.issues_of()) == 1
        assert bridge.journal()[-1].startswith(
            "issue-held-back application=crm receiver=incidents"
        )


# --- S-030-11 --------------------------------------------------------------


def _sentinel_alert(fingerprint: str, **changes: object) -> dict[str, Any]:
    """Build an alert with the sentinel wherever the bridge must not read."""
    return {
        **alert(
            fingerprint,
            error_class=f"{SENTINEL} is <not> a class",
            server=f"{SENTINEL}-server",
            component=f"{SENTINEL}-component",
            instance=f"{SENTINEL}-instance",
            alertname=f"{SENTINEL}-alertname",
            severity=f"{SENTINEL}-severity",
        ),
        "annotations": {"summary": f"{SENTINEL} annotation", SENTINEL: SENTINEL},
        "generatorURL": f"http://prometheus.internal/{SENTINEL}",
        **changes,
    }


def test_s030_11_nothing_unchecked_reaches_an_issue_a_webhook_or_the_journal(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    receiver = issues_receiver(key=["error_class", "component"])
    bridge = start(config(github, receiver, webhook_receiver(webhook)))
    unreadable = (
        "unreadable-"
        + (hashlib.sha256(f"{SENTINEL} is <not> a class".encode()).hexdigest()[:12])
    )
    answers = []
    for alerts in (
        # Opens the issue; its fingerprint is not hex, so it is not used.
        [_sentinel_alert(f"{SENTINEL}-fingerprint")],
        # Comments on it: one more alert fires.
        [_sentinel_alert(f"{SENTINEL}-fingerprint"), _sentinel_alert("bb02")],
        # Comments again: that alert resolved.
        [_sentinel_alert("bb02", status="resolved", endsAt="2026-12-05T11:00:00Z")],
    ):
        payload = {
            **notification(*alerts),
            "groupKey": f"{SENTINEL}-group-key",
            "externalURL": f"http://alertmanager.internal/{SENTINEL}",
            "commonAnnotations": {"summary": f"{SENTINEL} annotation"},
            "commonLabels": {"instance": f"{SENTINEL}-instance"},
            "groupLabels": {"instance": f"{SENTINEL}-instance"},
            "receiver": f"{SENTINEL}-receiver",
        }
        answers.append(bridge.post("/v1/notify/crm", payload))

    assert [each.status for each in answers] == [200, 200, 200]
    [issue] = github.issues_of()
    assert issue.title == f"[production] crm: error-class {unreadable}"
    assert len(issue.comments) == 2
    assert len(github.writes()) == 3
    assert len(webhook.requests) == 3
    # The server and the component are not declared, so they are left out.
    assert "server" not in issue.body
    assert "component" not in issue.body
    assert set(webhook.requests[0].json()["alerts"][0]) == {
        "rule",
        "startsAt",
        "error_class",
    }
    for text in (
        *(each.text for each in github.requests),
        *(each.text for each in webhook.requests),
        *(each.body.decode("utf-8") for each in answers),
        *bridge.journal(),
        json.dumps(bridge.state()),
    ):
        assert SENTINEL not in text


def test_s030_11_an_error_class_with_a_line_break_is_not_taken_as_one(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    broken = "PaymentDeclined\n"

    assert bridge.notify("crm", alert(error_class=broken)).status == 200

    digest = hashlib.sha256(broken.encode("utf-8")).hexdigest()[:12]
    [issue] = github.issues_of()
    assert issue.title == f"[production] crm: error-class unreadable-{digest}"


def test_s030_11_alert_of_a_rule_the_application_does_not_declare_is_dropped(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))
    foreign = alert(rule=f"{SENTINEL}-rule", **DECLINED)
    unnamed = alert("bb02", **DECLINED)
    del unnamed["labels"]["cloudfall_rule"]

    answer = bridge.notify("crm", foreign, unnamed)

    assert answer.status == 200
    assert github.requests == []
    assert webhook.requests == []
    assert bridge.journal()[-1] == "alerts-dropped application=crm count=2"
    assert SENTINEL not in "\n".join(bridge.journal())


def test_s030_11_an_unreadable_alert_is_dropped_and_the_rest_handled(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    """#708: Alertmanager retries no 4xx, so one bad alert must not lose the rest."""
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))
    bad_status = alert("bb02", **DECLINED) | {"status": SENTINEL}
    bad_time = alert("cc03", **DECLINED) | {"startsAt": SENTINEL}
    bad_label = alert("dd04", **DECLINED)
    bad_label["labels"]["server"] = [SENTINEL]

    answer = bridge.notify("crm", bad_status, alert(**DECLINED), bad_time, bad_label)

    assert answer.status == 200
    [issue] = github.issues_of()
    assert issue.body.count("- firing since") == 1
    [wake] = webhook.requests
    assert len(wake.json()["alerts"]) == 1
    journal = bridge.journal()
    for reason in ("label", "status", "time"):
        assert f"alerts-unreadable application=crm reason={reason} count=1" in journal
    assert SENTINEL not in "\n".join(journal)
    assert SENTINEL not in "".join(each.text for each in github.requests)

    # With no alert it can read, the notification is refused as before
    before = len(github.requests)
    assert bridge.notify("crm", bad_status, bad_time).status == 400
    assert len(github.requests) == before
    assert len(webhook.requests) == 1
    assert bridge.journal()[-1] == "notify-rejected application=crm reason=status"


def test_s030_11_error_answers_and_their_journal_lines_repeat_nothing(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))

    answers = {
        "unknown application": bridge.post(f"/v1/notify/{SENTINEL}", notification()),
        "unknown path": bridge.post(f"/v1/{SENTINEL}", notification()),
        "not json": bridge.post("/v1/notify/crm", f"{{{SENTINEL}".encode()),
        "no alerts": bridge.post("/v1/notify/crm", {"alerts": SENTINEL}),
        "bad status": bridge.notify("crm", alert(**DECLINED) | {"status": SENTINEL}),
        "bad time": bridge.notify("crm", alert(**DECLINED) | {"startsAt": SENTINEL}),
        "bad wait": bridge.get(f"/v1/wait?after={SENTINEL}"),
        "bad method": call_with_method(bridge, SENTINEL),
    }

    assert {name: each.status for name, each in answers.items()} == {
        "unknown application": 404,
        "unknown path": 404,
        "not json": 400,
        "no alerts": 400,
        "bad status": 400,
        "bad time": 400,
        "bad wait": 400,
        "bad method": 405,
    }
    assert github.requests == []
    for answer in answers.values():
        assert SENTINEL not in answer.body.decode("utf-8")
    assert SENTINEL not in "\n".join(bridge.journal())
    assert "notify-rejected application=crm reason=status" in bridge.journal()


def call_with_method(bridge: Bridge, method: str) -> Reply:
    """Send a request whose method the bridge does not serve."""
    address = bridge.url.removeprefix("http://")
    connection = http.client.HTTPConnection(address, timeout=30)
    try:
        connection.request(method, "/v1/status")
        response = connection.getresponse()
        return Reply(status=response.status, body=response.read())
    finally:
        connection.close()


# --- S-030-12 --------------------------------------------------------------


@pytest.mark.parametrize(
    ("accepts", "refuses"),
    [
        ({"measure": ["error-class"]}, {"measure": ["request-errors"]}),
        ({"kind": ["symptom", "cause"]}, {"kind": ["symptom"]}),
        ({"severity": ["warning"]}, {"severity": ["critical"]}),
        ({}, {"measure": ["error-class"], "kind": ["cause"], "severity": ["critical"]}),
    ],
)
def test_s030_12_receiver_whose_match_refuses_the_group_gets_no_request(
    github: GithubStandIn,
    webhook: WebhookStandIn,
    start: Start,
    accepts: dict[str, list[str]],
    refuses: dict[str, list[str]],
) -> None:
    with WebhookStandIn() as asleep:
        bridge = start(
            config(
                github,
                issues_receiver("refused", match=refuses, repository="acme/other"),
                issues_receiver("taken", match=accepts),
                webhook_receiver(asleep, "asleep", match=refuses),
                webhook_receiver(webhook, "woken", match=accepts),
            )
        )

        answer = bridge.notify("crm", alert(**DECLINED))

        assert answer.status == 200
        assert len(github.issues_of("acme/crm")) == 1
        assert github.issues_of("acme/other") == []
        assert all(each.path.startswith("/repos/acme/crm/") for each in github.requests)
        assert len(webhook.requests) == 1
        assert asleep.requests == []


# --- S-030-13 --------------------------------------------------------------


def test_s030_13_github_500_is_answered_503_and_logged_with_the_repository(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    github.fail_with = 500

    answer = bridge.notify("crm", alert(**DECLINED))

    assert answer.status == 503
    assert bridge.journal()[-1] == (
        "github-error application=crm receiver=incidents repository=acme/crm"
        " operation=list-issues status=500"
    )
    # Alertmanager retries; once GitHub answers, the issue opens, once.
    github.fail_with = None
    assert bridge.notify("crm", alert(**DECLINED)).status == 200
    assert bridge.notify("crm", alert(**DECLINED)).status == 200
    assert len(github.issues_of()) == 1


def test_s030_13_github_401_marks_the_receiver_not_ready_on_status(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    configuration = config(github, issues_receiver(), webhook_receiver(webhook))
    bridge = start(configuration)
    ready = [
        {"application": "crm", "id": "incidents", "ready": True},
        {"application": "crm", "id": "wake", "ready": True},
    ]
    assert bridge.get("/v1/status").json() == {
        "configSha256": hashlib.sha256(
            json.dumps(configuration, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "receivers": ready,
    }

    github.fail_with = 401
    assert bridge.notify("crm", alert(**DECLINED)).status == 503

    refused = [{**ready[0], "ready": False, "reason": "github-refused"}, ready[1]]
    assert bridge.get("/v1/status").json()["receivers"] == refused
    assert _mentions(
        "\n".join(bridge.journal()),
        "repository=acme/crm operation=list-issues status=401",
        "receiver-not-ready application=crm receiver=incidents",
        "reason=github-refused",
    )
    # Not ready until the unit restarts: no call is made with the token.
    github.fail_with = None
    before = len(github.requests)
    assert bridge.notify("crm", alert(**DECLINED)).status == 503
    assert len(github.requests) == before
    bridge.stop()
    bridge.start()
    assert bridge.get("/v1/status").json()["receivers"] == ready
    assert bridge.notify("crm", alert(**DECLINED)).status == 200


def test_s030_13_token_is_in_the_authorization_header_and_nowhere_else(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    token = f"github_pat_{SENTINEL}_token"
    configuration = config(github, issues_receiver(), webhook_receiver(webhook))
    bridge = start(configuration, **{"crm.incidents-token": token})
    answers = [
        bridge.get("/v1/status"),
        bridge.notify("crm", alert("aa01", **DECLINED)),
        bridge.notify("crm", alert("aa01", **DECLINED), alert("aa02", **DECLINED)),
    ]
    for status in (500, 401):
        github.fail_with = status
        answers.append(bridge.notify("crm", alert("aa03", **DECLINED)))
    answers.append(bridge.get("/v1/status"))

    assert [each.status for each in answers] == [200, 200, 200, 503, 503, 200]
    assert len(github.requests) == 6
    for request in github.requests:
        assert request.headers["authorization"] == f"Bearer {token}"
        assert SENTINEL not in request.text.replace(f"Bearer {token}", "")
    for text in (
        *(each.body.decode("utf-8") for each in answers),
        *(each.text for each in webhook.requests),
        *bridge.journal(),
        json.dumps(bridge.state()),
        " ".join(bridge.argv),
    ):
        assert SENTINEL not in text
    # One wake for each delivery answered 200, none for the two answered 503.
    assert len(webhook.requests) == 2


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (None, "credential-missing"),
        ("", "credential-empty"),
        ("two words", "credential-unusable"),
    ],
)
def test_s030_13_receiver_without_a_usable_credential_is_not_ready(
    github: GithubStandIn, prepare: Start, content: str | None, reason: str
) -> None:
    bridge = prepare(config(github, issues_receiver()))
    credential = bridge.credentials_dir / "crm.incidents-token"
    if content is None:
        credential.unlink()
    else:
        credential.write_text(content, encoding="utf-8")
    bridge.start()

    assert bridge.get("/v1/status").json()["receivers"] == [
        {"application": "crm", "id": "incidents", "ready": False, "reason": reason}
    ]
    assert bridge.notify("crm", alert(**DECLINED)).status == 503
    assert github.requests == []
    assert (
        "receiver-not-ready application=crm receiver=incidents"
        f" repository=acme/crm reason={reason}"
    ) in bridge.journal()


# --- S-030-14 --------------------------------------------------------------


def _signature(body: bytes) -> str:
    key = SIGNING_KEY.encode("utf-8")
    return "sha256=" + hmac.new(key, body, hashlib.sha256).hexdigest()


def test_s030_14_webhook_gets_one_signed_post_with_the_issue_url(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    [request] = webhook.requests
    assert (request.method, request.path) == ("POST", "/hooks/cloudfall")
    assert request.headers["x-cloudfall-signature"] == _signature(request.body)
    body = request.json()
    sent_at = dt.datetime.strptime(body.pop("sentAt"), "%Y-%m-%dT%H:%M:%S%z")
    assert abs(dt.datetime.now(tz=dt.UTC) - sent_at) < dt.timedelta(minutes=1)
    assert body == {
        "environment": "production",
        "application": "crm",
        "measure": "error-class",
        "kind": "cause",
        "severity": "warning",
        "status": "firing",
        "issues": [{"number": 1, "url": ISSUE_URL}],
        "alerts": [
            {
                "rule": "crm-payment-declined",
                "startsAt": "2026-12-05T08:00:00Z",
                **DECLINED,
            }
        ],
    }

    # One per notification: the resolved one is a second call.
    resolved = alert(resolved_at="2026-12-05T09:00:00Z", **DECLINED)
    assert bridge.notify("crm", resolved).status == 200
    [_, second] = webhook.requests
    assert second.headers["x-cloudfall-signature"] == _signature(second.body)
    assert second.json()["status"] == "resolved"
    assert second.json()["issues"] == [{"number": 1, "url": ISSUE_URL}]
    assert second.json()["alerts"][0]["endsAt"] == "2026-12-05T09:00:00Z"


def test_s030_14_signing_key_is_used_without_its_surrounding_whitespace(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    """#708: a credential is trimmed when it is read, as the guide says."""
    bridge = start(
        config(github, issues_receiver(), webhook_receiver(webhook)),
        **{
            "crm.incidents-token": f"  {TOKEN}\t",
            "crm.wake-signing-key": f" \t{SIGNING_KEY} \r\n",
        },
    )

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    [wake] = webhook.requests
    # Signed with the key's bytes alone, as the receiving side holds them
    assert wake.headers["x-cloudfall-signature"] == _signature(wake.body)
    assert github.requests
    for request in github.requests:
        assert request.headers["authorization"] == f"Bearer {TOKEN}"


def test_s030_14_webhook_redirect_is_not_followed(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))
    webhook.status = 302

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    assert [each.path for each in webhook.requests] == ["/hooks/cloudfall"] * 4
    assert bridge.journal()[-1] == (
        "webhook-failed application=crm receiver=wake tries=4 last=status-302"
    )


def test_s030_14_failing_webhook_is_tried_four_times_and_opens_no_second_issue(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))
    webhook.status = 500

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    assert len(webhook.requests) == 4
    assert len({each.body for each in webhook.requests}) == 1
    failed = [each for each in bridge.journal() if each.startswith("webhook-failed")]
    assert failed == [
        "webhook-failed application=crm receiver=wake tries=4 last=status-500"
    ]
    # Alertmanager repeats the notification: still one issue, no comment.
    assert bridge.notify("crm", alert(**DECLINED)).status == 200
    [issue] = github.issues_of()
    assert issue.comments == []


def test_s030_14_webhook_is_called_once_by_the_delivery_that_succeeds(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))
    github.fail_with = 500

    # Alertmanager sends a notification again until it is answered 200; a
    # delivery answered 503 wakes nobody, or every retry would.
    for _ in range(5):
        assert bridge.notify("crm", alert(**DECLINED)).status == 503
    assert webhook.requests == []

    github.fail_with = None
    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    [request] = webhook.requests
    assert request.json()["issues"] == [{"number": 1, "url": ISSUE_URL}]
    assert request.headers["x-cloudfall-signature"] == _signature(request.body)


class _FailingOnceGithub(GithubStandIn):
    """GitHub that answers one request to open an issue, the n-th, with 500."""

    def __init__(self, failing: int) -> None:
        super().__init__()
        self._failing = failing
        self._opens = 0

    def _open(self, repository: str, sent: dict[str, Any]) -> Reply:
        self._opens += 1
        if self._opens == self._failing:
            return Reply.of(500, {"message": "the stand-in fails once"})
        return super()._open(repository, sent)


def test_s030_14_webhook_names_the_issues_an_earlier_failed_delivery_wrote(
    webhook: WebhookStandIn, start: Start
) -> None:
    with _FailingOnceGithub(2) as github:
        bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))
        both = (
            alert("aa01", error_class="CardExpired"),
            alert("bb02", error_class="PaymentDeclined"),
        )

        # One issue is written, the other fails: no wake, Alertmanager retries.
        assert bridge.notify("crm", *both).status == 503
        assert len(github.issues_of()) == 1
        assert webhook.requests == []

        # The retry writes only the issue that was left, and names both.
        assert bridge.notify("crm", *both).status == 200
        assert [each.title for each in github.issues_of()] == [
            "[production] crm: error-class CardExpired",
            "[production] crm: error-class PaymentDeclined",
        ]
        [request] = webhook.requests
        named = [
            {"number": number, "url": f"https://github.com/acme/crm/issues/{number}"}
            for number in (1, 2)
        ]
        assert request.json()["issues"] == named
        assert request.headers["x-cloudfall-signature"] == _signature(request.body)
        # Each key's issue is kept in the state, beside its alerts.
        keys = bridge.state()["receivers"]["crm/incidents"]["keys"]
        assert sorted(each["issue"] for each in keys.values()) == [1, 2]

        # A repeat that writes nothing still names them, also after a restart;
        # an alert no receiver wrote about names none.
        bridge.stop()
        bridge.start()
        before = len(github.requests)
        assert bridge.notify("crm", both[0]).status == 200
        assert len(github.requests) == before
        assert webhook.requests[-1].json()["issues"] == named[:1]


def test_s030_14_webhook_names_no_issue_for_an_alert_nobody_wrote_about(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    receiver = issues_receiver(issuesPerHour=1)
    bridge = start(config(github, receiver, webhook_receiver(webhook)))
    assert bridge.notify("crm", alert("aa01", error_class="CardExpired")).status == 200

    # Held back on the limit: no issue, so the wake names none.
    held = alert("bb02", error_class="PaymentDeclined")
    assert bridge.notify("crm", held).status == 200

    assert len(github.issues_of()) == 1
    assert [each.json()["issues"] for each in webhook.requests] == [
        [{"number": 1, "url": ISSUE_URL}],
        [],
    ]


def test_s030_14_webhook_is_not_called_while_another_receiver_is_not_ready(
    github: GithubStandIn, webhook: WebhookStandIn, prepare: Start
) -> None:
    bridge = prepare(config(github, issues_receiver(), webhook_receiver(webhook)))
    (bridge.credentials_dir / "crm.incidents-token").unlink()
    bridge.start()

    assert bridge.notify("crm", alert(**DECLINED)).status == 503

    assert webhook.requests == []
    assert github.requests == []


def test_s030_14_webhook_alone_never_makes_the_bridge_answer_503(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, webhook_receiver(webhook)))
    webhook.status = 503

    assert bridge.notify("crm", alert(**DECLINED)).status == 200

    assert len(webhook.requests) == 4
    assert github.requests == []


# --- S-030-15 --------------------------------------------------------------


def test_s030_15_wait_answers_at_once_when_a_notification_arrived_since(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()), "--wait-seconds", "30")
    started = time.monotonic()

    # -1 is below every sequence, so a client learns the current one at once.
    assert bridge.get("/v1/wait?after=-1").json() == {"sequence": 0}
    # The body is read for nothing: it need not even be a notification.
    assert bridge.post("/v1/notify/operator", SENTINEL.encode()).status == 200
    assert bridge.post("/v1/notify/operator", notification(alert())).status == 200

    for after in (0, 1):
        answer = bridge.get(f"/v1/wait?after={after}")
        # The sequence alone: no alert, no label, nothing else.
        assert (answer.status, answer.json()) == (200, {"sequence": 2})
    assert time.monotonic() - started < 15
    assert SENTINEL not in "\n".join(bridge.journal())
    assert github.requests == []


def test_s030_15_wait_answers_when_a_notification_arrives(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()), "--wait-seconds", "30")
    answers: list[Reply] = []
    waiters = [
        threading.Thread(target=lambda: answers.append(bridge.get("/v1/wait?after=0")))
        for _ in range(2)
    ]
    for waiter in waiters:
        waiter.start()
    time.sleep(0.5)
    assert answers == []

    started = time.monotonic()
    assert bridge.post("/v1/notify/operator", notification(alert())).status == 200
    for waiter in waiters:
        waiter.join()

    assert time.monotonic() - started < 15
    assert [each.json() for each in answers] == [{"sequence": 1}, {"sequence": 1}]


def test_s030_15_wait_answers_after_its_seconds_with_the_current_sequence(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()), "--wait-seconds", "1")
    assert bridge.post("/v1/notify/operator", notification()).status == 200

    started = time.monotonic()
    answer = bridge.get("/v1/wait?after=1")

    assert 0.9 < time.monotonic() - started < 15
    assert (answer.status, answer.json()) == (200, {"sequence": 1})


def test_s030_15_wait_answers_at_once_when_asked_from_before_a_restart(
    github: GithubStandIn, start: Start
) -> None:
    # The sequence starts at 0 with the program, so an operator that waited
    # after 7 before a restart is above it: held, it would sleep through
    # every alert until the sequence passed 7.
    bridge = start(config(github, issues_receiver()), "--wait-seconds", "30")
    assert bridge.post("/v1/notify/operator", notification()).status == 200
    started = time.monotonic()

    answer = bridge.get("/v1/wait?after=7")

    assert time.monotonic() - started < 15
    assert (answer.status, answer.json()) == (200, {"sequence": 1})


def test_s030_15_wait_holds_a_request_for_55_seconds_unless_told_otherwise() -> None:
    tree = ast.parse(PROGRAM.read_text(encoding="utf-8"))
    constants = {
        target.id: node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    defaults = {
        call.args[0].value: keyword.value.id
        for call in ast.walk(tree)
        if isinstance(call, ast.Call)
        and call.args
        and isinstance(call.args[0], ast.Constant)
        for keyword in call.keywords
        if keyword.arg == "default" and isinstance(keyword.value, ast.Name)
    }

    assert defaults["--wait-seconds"] == "DEFAULT_WAIT_SECONDS"
    assert constants["DEFAULT_WAIT_SECONDS"] == 55.0


# --- S-030-20 --------------------------------------------------------------

TEST_TITLE = "Cloudfall receiver test: crm/incidents"
TESTED_ISSUE = {
    "id": "incidents",
    "type": "githubIssue",
    "ok": True,
    "number": 1,
    "url": ISSUE_URL,
    "labelApplied": True,
    "closed": True,
}


def test_s030_20_test_opens_one_labelled_issue_closes_it_and_calls_the_webhook(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))

    answer = bridge.test("crm")

    assert answer.status == 200
    assert answer.json() == {
        "application": "crm",
        "receivers": [
            TESTED_ISSUE,
            {"id": "wake", "type": "webhook", "ok": True, "status": 200},
        ],
    }
    [issue] = github.issues_of()
    assert issue.title == TEST_TITLE
    assert issue.labels == ["incident"]
    assert issue.state == "closed"
    # A fixed body with no marker: no key's issue is ever taken for it.
    assert issue.body == (
        "This issue tests a Cloudfall alert receiver. `cloudfall alerts"
        " test-receiver` opened it and closes it at once; no alert fired.\n"
    )
    assert "cloudfall:alert" not in issue.body
    opened, closed = github.requests
    assert (opened.method, opened.path) == ("POST", "/repos/acme/crm/issues")
    assert (closed.method, closed.path) == ("PATCH", "/repos/acme/crm/issues/1")
    assert closed.json() == {"state": "closed"}
    # The webhook gets one signed call, built as a notification's, with no alert.
    [request] = webhook.requests
    assert (request.method, request.path) == ("POST", "/hooks/cloudfall")
    assert request.headers["x-cloudfall-signature"] == _signature(request.body)
    body = request.json()
    sent_at = dt.datetime.strptime(body.pop("sentAt"), "%Y-%m-%dT%H:%M:%S%z")
    assert abs(dt.datetime.now(tz=dt.UTC) - sent_at) < dt.timedelta(minutes=1)
    assert body == {
        "environment": "production",
        "application": "crm",
        "status": "test",
        "issues": [],
        "alerts": [],
    }
    tested, woken = bridge.journal()[-2:]
    assert tested == (
        "receiver-tested application=crm receiver=incidents repository=acme/crm"
        " number=1 labelled=true closed=true"
    )
    assert woken == "webhook-tested application=crm receiver=wake status=200"


def test_s030_20_test_issue_is_not_counted_and_writes_no_key(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(issuesPerHour=1)))

    for _ in range(3):
        assert bridge.test("crm").json()["receivers"][0]["ok"] is True

    # Three test issues within the hour, and the limit of one is untouched.
    assert bridge.state()["receivers"]["crm/incidents"] == {"opened": [], "keys": {}}
    assert bridge.notify("crm", alert("aa01", error_class="CardExpired")).status == 200
    assert [each.title for each in github.issues_of()][3:] == [
        "[production] crm: error-class CardExpired"
    ]
    assert len(bridge.state()["receivers"]["crm/incidents"]["opened"]) == 1
    # With the limit reached, a test still runs, and still counts for nothing.
    held = alert("bb02", error_class="PaymentDeclined")
    assert bridge.notify("crm", held).status == 200
    assert bridge.test("crm").json()["receivers"][0]["ok"] is True
    assert len(github.issues_of()) == 5
    assert len(bridge.state()["receivers"]["crm/incidents"]["opened"]) == 1
    # A closed test issue is not a key's issue: a firing never comments on one.
    assert all(each.comments == [] for each in github.issues_of())


def test_s030_20_test_of_one_receiver_leaves_the_others_alone(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))

    woken = bridge.test("crm", "wake")

    assert woken.json() == {
        "application": "crm",
        "receivers": [{"id": "wake", "type": "webhook", "ok": True, "status": 200}],
    }
    assert github.requests == []
    assert len(webhook.requests) == 1

    assert bridge.test("crm", "incidents").json()["receivers"] == [TESTED_ISSUE]
    assert len(webhook.requests) == 1


def test_s030_20_unknown_application_or_receiver_is_404_and_calls_nothing(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))

    answers = [
        bridge.test("billing"),
        bridge.test("operator"),
        bridge.test(SENTINEL),
        bridge.test("crm", "unknown"),
        bridge.test("crm", SENTINEL),
        bridge.test("crm", ""),
        bridge.test("crm", "incidents/more"),
        bridge.test("crm/../crm"),
    ]

    assert [each.status for each in answers] == [404] * 8
    assert github.requests == []
    assert webhook.requests == []
    for each in answers:
        assert SENTINEL not in each.body.decode("utf-8")
    assert bridge.journal()[-1].startswith("listening ")


def test_s030_20_test_planned_from_another_configuration_is_409_and_calls_nothing(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    configuration = config(github, issues_receiver(), webhook_receiver(webhook))
    bridge = start(configuration)
    # What a caller plans from once the label was changed and not deployed
    changed = config(github, issues_receiver(label="page"), webhook_receiver(webhook))
    other = digest_of(changed)

    answers = [
        bridge.test("crm", planned_from=other),
        bridge.test("crm", "incidents", planned_from=other),
        bridge.test("crm", "wake", planned_from=other),
        # Before the names are looked up: an application the bridge was not
        # deployed with is "not deployed", not "not found"
        bridge.test("billing", planned_from=other),
    ]

    assert other != bridge.digest
    assert [each.status for each in answers] == [409] * 4
    for each in answers:
        # Its own digest, for the caller to name beside the one it planned from
        assert each.json() == {"error": "Conflict", "configSha256": bridge.digest}
        assert other not in each.body.decode("utf-8")
    assert github.requests == []
    assert webhook.requests == []
    assert bridge.journal()[-4:] == ["test-refused reason=configuration"] * 4
    assert bridge.state()["receivers"]["crm/incidents"] == {"opened": [], "keys": {}}
    # The same caller, planning from what the bridge runs, is served
    assert bridge.test("crm").json()["receivers"][0]["ok"] is True


def test_s030_20_test_without_the_digest_is_400_and_nothing_remote_is_repeated(
    webhook: WebhookStandIn, start: Start
) -> None:
    token = f"github_pat_{SENTINEL}_token"
    with _RelabellingGithub("incident", f"{SENTINEL}-label") as github:
        configuration = config(github, issues_receiver(), webhook_receiver(webhook))
        bridge = start(configuration, **{"crm.incidents-token": token})
        planned = {"configSha256": bridge.digest}

        refused = [
            bridge.post("/v1/test/crm", {}),
            bridge.post("/v1/test/crm", {**planned, "title": SENTINEL}),
            bridge.post("/v1/test/crm", {"configSha256": SENTINEL}),
            bridge.post("/v1/test/crm", {"configSha256": bridge.digest.upper()}),
            bridge.post("/v1/test/crm", {"configSha256": [bridge.digest]}),
            bridge.post("/v1/test/crm", {"configSha256": None}),
            bridge.post("/v1/test/crm", [bridge.digest]),
            bridge.post("/v1/test/crm", json.dumps(bridge.digest).encode("utf-8")),
            bridge.post("/v1/test/crm", f"{{{SENTINEL}".encode()),
            bridge.post("/v1/test/crm", b""),
            bridge.post("/v1/test/crm/incidents", {}),
        ]

        assert [each.status for each in refused] == [400] * len(refused)
        assert github.requests == []
        assert webhook.requests == []

        answers = [bridge.test("crm"), bridge.test("crm")]

        assert [each.status for each in answers] == [200, 200]
        assert [each.json()["receivers"][0]["ok"] for each in answers] == [True, True]
        # The URL is built from the declared repository, not GitHub's html_url.
        assert answers[0].json()["receivers"][0]["url"] == ISSUE_URL
        assert len(github.requests) == 4
        answers = [*refused, *answers]
        for request in github.requests:
            assert request.headers["authorization"] == f"Bearer {token}"
            assert SENTINEL not in request.text.replace(f"Bearer {token}", "")
        for text in (
            *(each.body.decode("utf-8") for each in answers),
            *(each.text for each in webhook.requests),
            *bridge.journal(),
            json.dumps(bridge.state()),
            " ".join(bridge.argv),
        ):
            assert SENTINEL not in text
            assert "stand-in.invalid" not in text


def test_s030_20_test_body_naming_the_digest_twice_is_400(
    github: GithubStandIn, start: Start
) -> None:
    """#708: a test body is held to unique members, as the state file is."""
    bridge = start(config(github, issues_receiver()))
    other = "0" * 64

    bodies = [
        f'{{"configSha256":"{bridge.digest}","configSha256":"{bridge.digest}"}}',
        # Read by its last value, this one was the loaded digest
        f'{{"configSha256":"{other}","configSha256":"{bridge.digest}"}}',
    ]

    refused = [bridge.post("/v1/test/crm", each.encode("utf-8")) for each in bodies]

    assert [each.status for each in refused] == [400, 400]
    assert github.requests == []
    assert bridge.test("crm").status == 200


def test_s030_20_github_error_is_reported_for_its_receiver_alone(
    github: GithubStandIn, webhook: WebhookStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver(), webhook_receiver(webhook)))
    github.fail_with = 500

    answer = bridge.test("crm")

    # The route ran, so it answers 200; the fault is the receiver's.
    assert answer.status == 200
    assert answer.json()["receivers"] == [
        {
            "id": "incidents",
            "type": "githubIssue",
            "ok": False,
            "fault": "github-error",
            "githubStatus": "500",
        },
        {"id": "wake", "type": "webhook", "ok": True, "status": 200},
    ]
    assert github.issues_of() == []
    assert (
        "github-error application=crm receiver=incidents repository=acme/crm"
        " operation=open-issue status=500"
    ) in bridge.journal()
    # A 500 stops nothing.
    assert bridge.get("/v1/status").json()["receivers"][0]["ready"] is True


def test_s030_20_issue_that_cannot_be_closed_is_reported_with_what_was_opened(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    github.fail_close_with = 500

    answer = bridge.test("crm")

    assert answer.json()["receivers"] == [
        {
            **TESTED_ISSUE,
            "ok": False,
            "closed": False,
            "githubStatus": "500",
            "fault": "issue-not-closed",
        }
    ]
    assert github.issues_of()[0].state == "open"
    failed, tested = bridge.journal()[-2:]
    assert failed == (
        "github-error application=crm receiver=incidents repository=acme/crm"
        " operation=close-issue status=500"
    )
    assert tested == (
        "receiver-tested application=crm receiver=incidents repository=acme/crm"
        " number=1 labelled=true closed=false"
    )
    # The label was applied, so the receiver is not stopped.
    assert bridge.get("/v1/status").json()["receivers"][0]["ready"] is True


@pytest.mark.parametrize("status", [401, 403])
def test_s030_20_refused_close_says_in_the_answer_that_the_receiver_is_stopped(
    github: GithubStandIn, start: Start, status: int
) -> None:
    bridge = start(config(github, issues_receiver()))
    github.fail_close_with = status

    answer = bridge.test("crm")

    # The issue was opened with its label, so the fault is the close; the
    # refusal stopped the receiver, and the one who asked reads it here.
    assert answer.json()["receivers"] == [
        {
            **TESTED_ISSUE,
            "ok": False,
            "closed": False,
            "githubStatus": str(status),
            "fault": "issue-not-closed",
            "stopped": "github-refused",
        }
    ]
    assert bridge.get("/v1/status").json()["receivers"] == [
        {
            "application": "crm",
            "id": "incidents",
            "ready": False,
            "reason": "github-refused",
        }
    ]
    assert github.issues_of()[0].state == "open"


def test_s030_20_unlabelled_issue_whose_close_is_refused_names_both(
    start: Start,
) -> None:
    with _LabelDroppingGithub() as github:
        bridge = start(config(github, issues_receiver()))
        github.fail_close_with = 403

        [tested] = bridge.test("crm").json()["receivers"]

        # The fault is what the issue shows; the stop is what the call did.
        assert (tested["fault"], tested["stopped"]) == (
            "label-not-applied",
            "github-refused",
        )
        assert tested["githubStatus"] == "403"


class _NeverClosingGithub(GithubStandIn):
    """GitHub that answers a request to close an issue 200, and leaves it open."""

    def _update(self, repository: str, number: int, sent: dict[str, Any]) -> Reply:  # noqa: ARG002
        [issue] = [each for each in self.issues_of(repository) if each.number == number]
        return Reply.of(200, issue.listed())


def test_s030_20_issue_github_answers_as_still_open_is_not_reported_closed(
    start: Start,
) -> None:
    with _NeverClosingGithub() as github:
        bridge = start(config(github, issues_receiver()))

        [tested] = bridge.test("crm").json()["receivers"]

        assert (tested["ok"], tested["closed"]) == (False, False)
        assert tested["fault"] == "issue-not-closed"
        assert "githubStatus" not in tested


def test_s030_20_test_issue_without_the_label_fails_and_stops_the_receiver(
    start: Start,
) -> None:
    with _LabelDroppingGithub() as github:
        bridge = start(config(github, issues_receiver()))

        answer = bridge.test("crm")

        assert answer.json()["receivers"] == [
            {
                **TESTED_ISSUE,
                "ok": False,
                "labelApplied": False,
                "fault": "label-not-applied",
            }
        ]
        # A notification would open an issue the list by label never finds.
        assert bridge.get("/v1/status").json()["receivers"][0]["reason"] == (
            "label-not-applied"
        )
        before = len(github.requests)
        assert bridge.notify("crm", alert(**DECLINED)).status == 503
        assert len(github.requests) == before


@pytest.mark.parametrize(
    ("status", "tested"),
    [
        (204, {"ok": True, "status": 204}),
        (500, {"ok": False, "status": 500, "fault": "webhook-not-2xx"}),
        # A redirect is not followed: its own status is the answer.
        (302, {"ok": False, "status": 302, "fault": "webhook-not-2xx"}),
    ],
)
def test_s030_20_webhook_is_tried_once_and_its_status_reported(
    github: GithubStandIn,
    webhook: WebhookStandIn,
    start: Start,
    status: int,
    tested: dict[str, Any],
) -> None:
    bridge = start(config(github, webhook_receiver(webhook)))
    webhook.status = status

    answer = bridge.test("crm")

    assert answer.status == 200
    assert answer.json()["receivers"] == [{"id": "wake", "type": "webhook", **tested}]
    assert [each.path for each in webhook.requests] == ["/hooks/cloudfall"]
    assert bridge.journal()[-1] == (
        f"webhook-tested application=crm receiver=wake status={status}"
    )


def test_s030_20_webhook_that_does_not_answer_is_reported_by_a_fixed_word(
    github: GithubStandIn, start: Start
) -> None:
    with WebhookStandIn() as gone:
        configuration = config(github, webhook_receiver(gone))
    # The stand-in has stopped: nothing listens where the receiver points.
    bridge = start(configuration)

    answer = bridge.test("crm")

    assert answer.json()["receivers"] == [
        {
            "id": "wake",
            "type": "webhook",
            "ok": False,
            "status": "no-answer",
            "fault": "webhook-no-answer",
        }
    ]
    assert bridge.journal()[-1] == (
        "webhook-test-failed application=crm receiver=wake last=ConnectionRefusedError"
    )


def test_s030_20_receiver_without_a_credential_is_reported_and_makes_no_call(
    github: GithubStandIn, webhook: WebhookStandIn, prepare: Start
) -> None:
    bridge = prepare(config(github, issues_receiver(), webhook_receiver(webhook)))
    (bridge.credentials_dir / "crm.incidents-token").unlink()
    (bridge.credentials_dir / "crm.wake-signing-key").write_text("", encoding="utf-8")
    bridge.start()

    answer = bridge.test("crm")

    assert answer.json()["receivers"] == [
        {
            "id": "incidents",
            "type": "githubIssue",
            "ok": False,
            "fault": "credential-missing",
        },
        {"id": "wake", "type": "webhook", "ok": False, "fault": "credential-empty"},
    ]
    assert github.requests == []
    assert webhook.requests == []


def test_s030_20_refused_token_is_not_used_again_by_a_test(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    refused = {
        "id": "incidents",
        "type": "githubIssue",
        "ok": False,
        "fault": "github-refused",
    }

    # A 401 to a test stops the receiver as a 401 to a notification does,
    # and the answer says so, not only the status route.
    github.fail_with = 401
    assert bridge.test("crm").json()["receivers"] == [
        {
            **refused,
            "fault": "github-error",
            "githubStatus": "401",
            "stopped": "github-refused",
        }
    ]
    assert bridge.get("/v1/status").json()["receivers"][0]["reason"] == "github-refused"

    # Until the unit restarts, no call is made with that token, a test's included.
    github.fail_with = None
    before = len(github.requests)
    assert bridge.test("crm").json()["receivers"] == [refused]
    assert len(github.requests) == before
    bridge.stop()
    bridge.start()
    assert bridge.test("crm").json()["receivers"][0]["ok"] is True


class _SlowOpeningGithub(GithubStandIn):
    """GitHub that takes its time to open an issue, and counts who waits on it."""

    def __init__(self) -> None:
        super().__init__()
        self.opening = 0
        self.most_opening = 0

    def _open(self, repository: str, sent: dict[str, Any]) -> Reply:
        with self._lock:
            self.opening += 1
            self.most_opening = max(self.most_opening, self.opening)
        time.sleep(0.3)
        try:
            return super()._open(repository, sent)
        finally:
            with self._lock:
                self.opening -= 1


def test_s030_20_test_and_a_notification_open_one_issue_of_a_receiver_at_a_time(
    start: Start,
) -> None:
    with _SlowOpeningGithub() as github:
        bridge = start(config(github, issues_receiver()))
        answers: list[Reply] = []
        threads = [
            threading.Thread(
                target=lambda: answers.append(bridge.notify("crm", alert(**DECLINED)))
            ),
            threading.Thread(target=lambda: answers.append(bridge.test("crm"))),
            threading.Thread(target=lambda: answers.append(bridge.test("crm"))),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert [each.status for each in answers] == [200, 200, 200]
        assert len(github.issues_of()) == 3
        # The receiver's own lock: the answer to one decides on the next.
        assert github.most_opening == 1


def test_s030_20_other_methods_on_the_test_route_are_refused(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))

    assert bridge.get("/v1/test/crm").status == 405
    assert bridge.get("/v1/test/crm/incidents").status == 405
    assert github.requests == []


# --- The state file ----------------------------------------------------------


def test_s030_state_file_from_before_the_stop_and_the_issue_still_loads(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    assert bridge.notify("crm", alert(**DECLINED)).status == 200
    bridge.stop()
    # The file as the program wrote it before it knew `issue` and `stopped`.
    state = bridge.state()
    [key] = state["receivers"]["crm/incidents"]["keys"].values()
    assert key.pop("issue") == 1
    assert set(state["receivers"]["crm/incidents"]) == {"opened", "keys"}
    (bridge.state_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")

    bridge.start()

    assert bridge.get("/v1/status").json()["receivers"][0]["ready"] is True
    before = len(github.requests)
    assert bridge.notify("crm", alert(**DECLINED)).status == 200
    assert len(github.requests) == before
    assert bridge.state() == state


@pytest.mark.parametrize(
    "fault",
    [
        lambda receiver: receiver.update(stopped="github-refused"),
        lambda receiver: receiver.update(stopped=True),
        lambda receiver: receiver.update(reason="label-not-applied"),
        lambda receiver: next(iter(receiver["keys"].values())).update(issue=0),
        lambda receiver: next(iter(receiver["keys"].values())).update(issue=True),
        lambda receiver: next(iter(receiver["keys"].values())).update(issue="1"),
        lambda receiver: next(iter(receiver["keys"].values())).update(number=1),
    ],
)
def test_s030_state_file_with_a_malformed_stop_or_issue_is_a_non_zero_exit(
    github: GithubStandIn,
    start: Start,
    fault: Callable[[dict[str, Any]], object],
) -> None:
    bridge = start(config(github, issues_receiver()))
    assert bridge.notify("crm", alert(**DECLINED)).status == 200
    bridge.stop()
    state = bridge.state()
    fault(state["receivers"]["crm/incidents"])
    (bridge.state_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")

    done = bridge.run_to_exit()

    assert done.returncode == 3
    assert done.stderr == "cloudfall-receivers: state: state.json is malformed\n"


def test_s030_stop_of_a_receiver_the_configuration_dropped_is_forgotten(
    prepare: Start,
) -> None:
    with _LabelDroppingGithub() as github:
        bridge = prepare(config(github, issues_receiver()))
        bridge.start()
        assert bridge.notify("crm", alert(**DECLINED)).status == 200
        bridge.stop()
        state = bridge.state()
        assert state["receivers"]["crm/incidents"]["stopped"] == "label-not-applied"
        # Another receiver's entry: the configuration no longer declares it.
        state["receivers"]["crm/retired"] = state["receivers"]["crm/incidents"]
        (bridge.state_dir / "state.json").write_text(
            json.dumps(state), encoding="utf-8"
        )

        bridge.start()

        assert list(bridge.state()["receivers"]) == ["crm/incidents"]


def test_s030_stop_does_not_pass_to_a_webhook_receiver_of_the_same_id(
    prepare: Start, webhook: WebhookStandIn
) -> None:
    with _LabelDroppingGithub() as github:
        bridge = prepare(config(github, issues_receiver()))
        bridge.start()
        assert bridge.notify("crm", alert(**DECLINED)).status == 200
        bridge.stop()
        state = bridge.state()
        assert state["receivers"]["crm/incidents"]["stopped"] == "label-not-applied"

        # The same id declared again as a webhook: it opens no issue, so no
        # test could end a stop it was held to.
        again = prepare(config(github, webhook_receiver(webhook, "incidents")))
        (again.state_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
        again.start()

        assert again.get("/v1/status").json()["receivers"] == [
            {"application": "crm", "id": "incidents", "ready": True}
        ]
        assert again.test("crm").json()["receivers"] == [
            {"id": "incidents", "type": "webhook", "ok": True, "status": 200}
        ]


# --- The program itself ----------------------------------------------------


def test_s030_program_is_python_3_11_and_standard_library_only() -> None:
    # Debian 12's python3 is 3.11: no later syntax, and nothing to install.
    tree = ast.parse(PROGRAM.read_text(encoding="utf-8"), feature_version=(3, 11))
    imported = {
        name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for name in (
            [alias.name for alias in node.names]
            if isinstance(node, ast.Import)
            else [node.module or ""]
        )
    }

    assert imported <= sys.stdlib_module_names
    assert {"http", "ssl", "json"} <= imported


def test_s030_a_configuration_the_bridge_refuses_is_not_restarted(
    github: GithubStandIn, prepare: Start
) -> None:
    """#708: no restart every 5 seconds for an exit a restart cannot cure."""
    configuration = config(github, issues_receiver())
    configuration["environment"] = "Not An Id"
    unit = (
        (PROGRAM.parents[1] / "templates" / "cloudfall-receivers.service.j2")
        .read_text(encoding="utf-8")
        .splitlines()
    )

    done = prepare(configuration).run_to_exit()

    assert done.returncode == 2
    assert "configuration: environment: must be a resource id" in done.stderr
    assert {"Restart=on-failure", "RestartSec=5"} <= set(unit)
    # That exit alone: a state that cannot be saved or a port in use may pass
    assert [line for line in unit if line.startswith("RestartPrevent")] == [
        f"RestartPreventExitStatus={done.returncode}"
    ]


def test_s030_program_runs_on_the_python_named() -> None:
    # CI runs this file again with the bridge on 3.11, and names that version
    completed = subprocess.run(  # noqa: S603 - the interpreter the bridge runs on
        [PYTHON, "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=START_SECONDS,
    )

    assert completed.stdout.strip() == PYTHON_VERSION


def _crm(configuration: dict[str, Any]) -> dict[str, Any]:
    application: dict[str, Any] = configuration["applications"]["crm"]
    return application


def _receiver(configuration: dict[str, Any]) -> dict[str, Any]:
    receiver: dict[str, Any] = _crm(configuration)["receivers"][0]
    return receiver


@pytest.mark.parametrize(
    ("fault", "named"),
    [
        (lambda c: c.update(extra=1), "configuration: holds a member"),
        (lambda c: c.pop("servers"), "servers: is required"),
        (lambda c: c.update(environment="Production"), "environment: must be"),
        # GitHub's API is the command line's, no member of the file
        (
            lambda c: c.update(githubApi="https://api.github.com"),
            "configuration: holds a member the program does not know",
        ),
        (
            lambda c: c["applications"].update(operator=_crm(c)),
            "applications.operator: is the name of the operator's route",
        ),
        (
            lambda c: _crm(c)["rules"]["crm-payment-declined"].update(kind="other"),
            "rules.crm-payment-declined.kind: must be one of symptom, cause",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update(issuesPerHour=0),
            "receivers[0].githubIssue.issuesPerHour: must be an integer from 1 to 60",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update(issuesPerHour=True),
            "receivers[0].githubIssue.issuesPerHour: must be an integer",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update(key=["server"]),
            "receivers[0].githubIssue.key[0]: must be one of error_class, component",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update(repository="acme"),
            "receivers[0].githubIssue.repository: must be <owner>/<name>",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update(repository="acme/."),
            "receivers[0].githubIssue.repository: must be <owner>/<name>",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update(repository="acme/.."),
            "receivers[0].githubIssue.repository: must be <owner>/<name>",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update(repository="../crm"),
            "receivers[0].githubIssue.repository: must be <owner>/<name>",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update(tokenCredential="../token"),
            "receivers[0].githubIssue.tokenCredential: must be a file name",
        ),
        (
            lambda c: _receiver(c)["githubIssue"].update({"token": "github_pat_x"}),
            "receivers[0].githubIssue: holds a member the program does not know",
        ),
        (
            lambda c: _receiver(c).update(match={"kind": ["other"]}),
            "receivers[0].match.kind[0]: must be one of symptom, cause",
        ),
        (
            lambda c: _receiver(c).update(
                webhook={"url": "https://a.example/h", "signingCredential": "k"}
            ),
            "receivers[0]: must have exactly one of githubIssue and webhook",
        ),
        (
            lambda c: _receiver(c).pop("githubIssue"),
            "receivers[0]: must have exactly one of githubIssue and webhook",
        ),
        (
            lambda c: _crm(c)["receivers"].append(
                {
                    "id": "wake",
                    "webhook": {
                        "url": "http://automation.example.com/hook",
                        "signingCredential": "crm.wake-signing-key",
                    },
                }
            ),
            "receivers[1].webhook.url: must be https",
        ),
        (
            lambda c: _crm(c)["receivers"].append(_receiver(c)),
            "receivers: names a receiver id twice",
        ),
    ],
)
def test_s030_malformed_configuration_is_a_non_zero_exit_naming_the_fault(
    github: GithubStandIn,
    prepare: Start,
    fault: Callable[[dict[str, Any]], object],
    named: str,
) -> None:
    configuration = config(github, issues_receiver())
    fault(configuration)

    done = prepare(configuration).run_to_exit()

    assert done.returncode == 2
    assert done.stderr.startswith("cloudfall-receivers: configuration: ")
    assert named in done.stderr
    assert len(done.stderr.splitlines()) == 1
    assert github.requests == []


@pytest.mark.parametrize(
    ("address", "named"),
    [
        ("http://api.github.com", "must be https (http is for a loopback address)"),
        ("ftp://127.0.0.1", "must be https"),
        ("https://user@api.github.com", "must name a host and no user"),
        ("https://api.github.com/?page=2", "must have no query and no fragment"),
        ("", "must be a URL of at most 500 characters"),
    ],
)
def test_s030_github_api_that_is_not_a_plain_https_address_is_refused(
    github: GithubStandIn, tmp_path: Path, address: str, named: str
) -> None:
    bridge = Bridge(tmp_path, config(github, issues_receiver()), {}, github_api=address)

    done = bridge.run_to_exit()

    assert done.returncode == 2
    assert done.stderr == f"cloudfall-receivers: --github-api: {named}\n"
    assert github.requests == []


def test_s030_github_api_is_no_part_of_the_configuration_or_its_digest(
    github: GithubStandIn, prepare: Start
) -> None:
    configuration = config(github, issues_receiver())
    with GithubStandIn() as other:
        here = prepare(configuration).start()
        there = prepare(Configuration(dict(configuration), other.url)).start()

        # One file, so one digest, whichever API each was started to call
        assert "githubApi" not in configuration
        assert here.get("/v1/status").json()["configSha256"] == digest_of(configuration)
        assert there.get("/v1/status").json()["configSha256"] == here.digest
        assert there.notify("crm", alert(**DECLINED)).status == 200
        assert len(other.issues_of()) == 1
        assert github.requests == []


def test_s030_configuration_that_is_not_json_or_repeats_a_member_is_refused(
    github: GithubStandIn, tmp_path: Path
) -> None:
    for number, text in enumerate(("{", '{"environment": "a", "environment": "b"}')):
        directory = tmp_path / str(number)
        directory.mkdir()
        bridge = Bridge(directory, config(github), {})
        (directory / "receivers.json").write_text(text, encoding="utf-8")

        done = bridge.run_to_exit()

        assert done.returncode == 2
        assert "configuration: the file is not JSON" in done.stderr


def test_s030_state_directory_that_cannot_be_used_is_a_non_zero_exit(
    github: GithubStandIn, prepare: Start
) -> None:
    missing = prepare(config(github, issues_receiver()))
    missing.state_dir.rmdir()
    malformed = prepare(config(github, issues_receiver()))
    (malformed.state_dir / "state.json").write_text('{"version": 7}', encoding="utf-8")

    for bridge, named in (
        (missing, "state: --state-dir is not a directory"),
        (malformed, "state: state.json is malformed"),
    ):
        done = bridge.run_to_exit()
        assert done.returncode == 3
        assert done.stderr == f"cloudfall-receivers: {named}\n"


def test_s030_state_that_can_no_longer_be_saved_stops_the_program(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))
    shutil.rmtree(bridge.state_dir)

    # The bridge could not count the issue, so it stops before opening it.
    with pytest.raises((http.client.HTTPException, OSError)):
        bridge.notify("crm", alert(**DECLINED))

    assert bridge.wait_for_exit() == 3
    assert github.issues_of() == []
    assert [each.method for each in github.requests] == ["GET"]
    assert bridge.journal()[-1] == "state-write-failed error=FileNotFoundError"


def test_s030_listens_on_a_loopback_address_only(
    github: GithubStandIn, prepare: Start
) -> None:
    everywhere = "0.0.0.0:0"
    bridge = prepare(config(github, issues_receiver()), "--listen", everywhere)

    done = bridge.run_to_exit()

    assert done.returncode == 2
    assert "--listen: must be a loopback address" in done.stderr


def test_s030_credentials_directory_comes_from_the_unit_or_the_command_line(
    github: GithubStandIn, prepare: Start
) -> None:
    from_unit = prepare(config(github, issues_receiver()))
    from_unit.credentials_from = "environment"
    from_unit.start()

    assert "--credentials-dir" not in from_unit.argv
    assert from_unit.get("/v1/status").json()["receivers"][0]["ready"] is True

    nowhere = prepare(config(github, issues_receiver()))
    nowhere.credentials_from = "nowhere"
    done = nowhere.run_to_exit()

    assert done.returncode == 2
    assert done.stderr == (
        "cloudfall-receivers: --credentials-dir: give it,"
        " or set CREDENTIALS_DIRECTORY\n"
    )


def test_s030_other_paths_methods_and_large_bodies_are_refused(
    github: GithubStandIn, start: Start
) -> None:
    bridge = start(config(github, issues_receiver()))

    assert bridge.get("/").status == 404
    assert bridge.get("/v1/notify/crm").status == 405
    assert bridge.get("/v1/status?verbose=1").status == 404
    assert bridge.post("/v1/status", {}).status == 405
    assert bridge.post("/v1/wait?after=0", {}).status == 405
    assert bridge.get("/v1/test/crm").status == 405
    assert bridge.post("/v1/test/crm?receiver=incidents", {}).status == 404
    assert bridge.post("/v1/test", {}).status == 404
    assert bridge.get("/v1/wait").status == 400
    assert bridge.get("/v1/wait?after=0&after=1").status == 400
    assert call_with_method(bridge, "DELETE").status == 405

    connection = http.client.HTTPConnection(
        bridge.url.removeprefix("http://"), timeout=30
    )
    try:
        connection.putrequest("POST", "/v1/notify/crm")
        connection.putheader("Content-Length", str(1024 * 1024 + 1))
        connection.endheaders()
        assert connection.getresponse().status == 413
    finally:
        connection.close()
    assert github.requests == []
    assert bridge.journal()[-1].startswith("listening ")
