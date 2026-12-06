"""S-030-20 and the second half of S-030-6: ``cloudfall alerts test-receiver``.

Each test runs the installed ``cloudfall`` on the example project with the
spec's two receivers and a bridge. The real ``cloudfall-receivers.py`` runs
where the project declares the bridge, given the two credentials as the deploy
delivers them, with stand-ins for GitHub and for the product's automation.
In place of ``ansible-playbook`` runs ``receiver_test_playbook``, which
evaluates ``alerts-test-receiver.yml`` itself and makes its one call, so no
play runs (D-28) and the command still reads what the playbook hands back.

The bridge runs the very configuration the project declares
(``receivers_config``, byte for byte what the deploy writes), since it tests
nothing for a caller that planned from another. So the stand-ins are reached
without touching that configuration: the project declares the webhook at the
``https`` address of a stand-in that serves TLS, whose authority the bridge's
process trusts through ``SSL_CERT_FILE``, and GitHub's address is the
program's ``--github-api``, which is no part of the configuration.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import hmac
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from cloudfall.alerts_test_receiver import NOT_READY_REASONS, ReceiverFault
from cloudfall.ansible_data import unmarked
from cloudfall.application_receivers import config_sha256, receivers_config
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from cloudfall_engine.cli import main as engine_main
from receiver_test_playbook import stand_in_script
from receivers_bridge import (
    Bridge,
    BridgeStandIn,
    GithubStandIn,
    Reply,
    WebhookStandIn,
    alert,
    program_module,
    write_tls,
)
from receivers_project import (
    BRIDGE_PORT,
    add_application,
    inventory_of,
    receivers_project,
    replace_in,
)
from test_logging_deploy import FAKE_SOPS

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

CLOUDFALL = Path(sys.executable).with_name("cloudfall")
ENGINE = Path(__file__).parents[1]
PLAYBOOK = ENGINE / "ansible" / "playbooks" / "alerts-test-receiver.yml"
TOKEN = "github_pat_s030_6_test_route"  # noqa: S105 - a synthetic sentinel
SIGNING_KEY = "sentinel-s030-6-test-receiver-key"
SENTINELS = (TOKEN, SIGNING_KEY)
VALUES = {"CLOUDFALL_TEST_TOKEN": TOKEN, "CLOUDFALL_TEST_KEY": SIGNING_KEY}
ISSUE_URL = "https://github.com/acme/crm/issues/1"
INCIDENTS = {"id": "incidents", "type": "githubIssue", "repository": "acme/crm"}
# The declared webhook is the stand-in's own address, so its host is this one
WAKE = {"id": "wake", "type": "webhook", "host": "127.0.0.1"}
EXAMPLE_WEBHOOK = "https://automation.example.com/hooks/cloudfall"
HOOK_PATH = "/hooks/cloudfall"
NOT_FOUND = 5
ENGINE_STEP_FAILED = 87
NOT_VERIFIED = 90


class _LabelDroppingGithub(GithubStandIn):
    """GitHub for an account without triage access: 201, and the label dropped."""

    def _open(self, repository: str, sent: dict[str, Any]) -> Reply:
        return super()._open(repository, {**sent, "labels": []})


@dataclasses.dataclass
class Deployed:
    """The project, the bridge its stack declares and what the bridge calls."""

    project: Path
    environment: dict[str, str]
    bridge: Bridge
    github: GithubStandIn
    webhook: WebhookStandIn
    calls_file: Path
    scratch: Path

    def run(self, *argv: str) -> tuple[int, dict[str, Any], str]:
        """Run the CLI; return its exit code, its envelope and all it wrote."""
        done = subprocess.run(  # noqa: S603 - the installed CLI, fixed arguments
            [str(CLOUDFALL), *argv, "--project", str(self.project)],
            capture_output=True,
            text=True,
            check=False,
            env=self.environment,
            stdin=subprocess.DEVNULL,
            timeout=300,
        )
        envelope = json.loads(done.stdout)
        assert isinstance(envelope, dict)
        return done.returncode, envelope, done.stdout + done.stderr

    def test(self, *argv: str) -> tuple[int, dict[str, Any], str]:
        """Run ``alerts test-receiver`` with these arguments."""
        return self.run("alerts", "test-receiver", *argv)

    def calls(self) -> list[dict[str, Any]]:
        """Return every ``ansible-playbook`` call so far: its argv and inventory."""
        if not self.calls_file.exists():
            return []
        lines = self.calls_file.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    def declare_bridge_at(self, url: str) -> None:
        """Declare the stack's bridge where something else listens."""
        stack = self.project / "logging-stacks" / "operations.yaml"
        declared = yaml.safe_load(stack.read_text(encoding="utf-8"))
        port = declared["spec"]["alerting"]["bridge"]["port"]
        new = url.rpartition(":")[2]
        replace_in(stack, f"      port: {port}\n", f"      port: {new}\n")

    @property
    def application(self) -> Path:
        """The file that declares ``crm`` and its receivers."""
        return self.project / "applications" / "crm.yaml"

    def declared_digest(self) -> str:
        """Return the digest of the configuration the project declares now."""
        return config_sha256(_declared(self.project))

    def refused_as_not_deployed(self, *argv: str) -> dict[str, Any]:
        """Run a test the bridge must refuse; return the error it comes to."""
        calls = len(self.calls())
        running = self.bridge.get("/v1/status").json()["configSha256"]
        declared = self.declared_digest()
        assert declared != running

        code, envelope, output = self.test(*argv, "--yes")

        assert code != 0, output
        assert envelope["data"] is None
        error: dict[str, Any] = envelope["error"]
        assert error["code"] == "PRECONDITION"
        assert error["context"] == {
            "code": "receivers_bridge_not_deployed",
            "declared": declared,
            "running": running,
        }
        assert error["message"] == (
            f"The receivers bridge on h1 runs another configuration ({running[:12]})"
            f" than the declaration gives ({declared[:12]}): what is declared now"
            " was not deployed. Nothing was tested: no issue was opened and no"
            " webhook was called. Run `cloudfall logging deploy`, then test again."
        )
        # The play did run, and the bridge itself refused before any call
        assert len(self.calls()) == calls + 1
        assert self.bridge.journal()[-1] == "test-refused reason=configuration"
        return error


def _declared(project: Path) -> dict[str, Any]:
    """Build ``receivers.json`` as the project declares it, as the deploy does."""
    inventory = inventory_of(project)
    (stack,) = inventory.logging_stacks
    configuration: dict[str, Any] = json.loads(
        json.dumps(receivers_config(inventory, stack))
    )
    return configuration


@pytest.fixture
def deploy(tmp_path: Path) -> Iterator[Callable[..., Deployed]]:
    """Lay out the project and start the bridge it declares, on demand."""
    with contextlib.ExitStack() as running:

        def _deploy(github: GithubStandIn | None = None) -> Deployed:
            project = receivers_project(tmp_path / "project")
            add_application(project, "billing")
            (project / ".sops.yaml").write_text(
                "creation_rules:\n"
                "  - path_regex: secrets/.*\\.env$\n    age: age1example\n",
                encoding="utf-8",
            )
            github = running.enter_context(
                GithubStandIn() if github is None else github
            )
            tls = write_tls(tmp_path / "tls")
            webhook = running.enter_context(WebhookStandIn(tls))
            # The project declares the webhook where the stand-in listens
            replace_in(
                project / "applications" / "crm.yaml",
                EXAMPLE_WEBHOOK,
                f"{webhook.url}{HOOK_PATH}",
            )
            credentials = {
                "crm.github-issues-token": TOKEN,
                "crm.wake-signing-key": SIGNING_KEY,
            }
            (tmp_path / "bridge").mkdir()
            # The bridge runs what the project declares, and nothing else
            bridge = Bridge(
                tmp_path / "bridge",
                _declared(project),
                credentials,
                github_api=github.url,
                trust=tls.authority,
            )
            running.callback(bridge.stop)
            bridge.start()
            tools = tmp_path / "tools"
            tools.mkdir()
            for name, script in (
                ("sops", FAKE_SOPS),
                ("ansible-playbook", stand_in_script()),
            ):
                (tools / name).write_text(script, encoding="utf-8")
                (tools / name).chmod(0o755)
            scratch = tmp_path / "scratch"
            scratch.mkdir()
            deployed = Deployed(
                project=project,
                environment={
                    **os.environ,
                    **VALUES,
                    "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
                    "CLOUDFALL_TEST_CALLS": str(tmp_path / "calls.jsonl"),
                    # Where the command keeps the bridge's answer until it is read
                    "TMPDIR": str(scratch),
                },
                bridge=bridge,
                github=github,
                webhook=webhook,
                calls_file=tmp_path / "calls.jsonl",
                scratch=scratch,
            )
            deployed.declare_bridge_at(bridge.url)
            return deployed

        yield _deploy


def _tree(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _signature(body: bytes) -> str:
    digest = hmac.new(SIGNING_KEY.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


# --- S-030-20 --------------------------------------------------------------


def test_s030_20_without_yes_the_plan_names_each_receiver_and_nothing_runs(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()
    before = _tree(deployed.project)

    code, envelope, output = deployed.test("crm")

    assert code == 0, output
    assert envelope["data"] == {
        "status": "plan",
        "action": "alerts-test-receiver",
        "application": "crm",
        "server": "h1",
        "receivers": [
            {
                **INCIDENTS,
                "would_do": (
                    "open one issue labelled incident in acme/crm and close it at once"
                ),
            },
            {**WAKE, "would_do": "send one signed POST with status test"},
        ],
        "would_run": (
            "run alerts-test-receiver.yml on h1: the receivers bridge tests 2"
            " receiver(s) of crm; --yes writes to acme/crm: one issue opened and"
            " closed for each githubIssue receiver"
        ),
        "instruction": "review the plan and re-run with --yes to execute it",
        "effect": "would_update",
    }
    # A webhook is named by its host: the URL's path may be a secret of its own
    assert "hooks/cloudfall" not in output
    assert deployed.webhook.url not in output
    # Nothing ran and nothing was written
    assert deployed.calls() == []
    assert deployed.github.requests == []
    assert deployed.webhook.requests == []
    assert _tree(deployed.project) == before

    # One receiver's plan names that receiver alone, and no repository it
    # would not write to
    code, envelope, output = deployed.test("crm", "--receiver", "wake")
    assert code == 0, output
    assert [each["id"] for each in envelope["data"]["receivers"]] == ["wake"]
    assert envelope["data"]["would_run"] == (
        "run alerts-test-receiver.yml on h1: the receivers bridge tests 1"
        " receiver(s) of crm"
    )
    assert deployed.calls() == []


def test_s030_20_with_yes_the_answer_names_each_closed_issue_and_webhook_status(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()
    # Deployed as declared: the bridge runs the configuration the plan is from
    status = deployed.bridge.get("/v1/status").json()
    assert status["configSha256"] == deployed.declared_digest()

    code, envelope, output = deployed.test("crm", "--yes")

    assert code == 0, output
    assert envelope["data"] == {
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
                "label_applied": True,
                "closed": True,
            },
            {**WAKE, "ok": True, "http_status": 200},
        ],
        "would_run": None,
        "instruction": None,
        "effect": "updated",
    }
    # One issue, labelled as declared and closed at once
    [issue] = deployed.github.issues_of()
    assert issue.title == "Cloudfall receiver test: crm/incidents"
    assert issue.labels == ["incident"]
    assert issue.state == "closed"
    # One signed call to the webhook, with status test
    [request] = deployed.webhook.requests
    assert request.json()["status"] == "test"
    assert request.headers["x-cloudfall-signature"] == _signature(request.body)
    # One play, on the stack's backend alone
    [call] = deployed.calls()
    assert Path(call["argv"][-1]).name == "alerts-test-receiver.yml"
    assert call["argv"][call["argv"].index("--limit") + 1] == "h1"
    # The test issue does not count toward issuesPerHour, and writes no key
    assert deployed.bridge.state()["receivers"]["crm/incidents"] == {
        "opened": [],
        "keys": {},
    }
    assert deployed.bridge.notify("crm", alert(error_class="Declined")).status == 200
    assert len(deployed.bridge.state()["receivers"]["crm/incidents"]["opened"]) == 1


def test_s030_20_receiver_option_tests_that_receiver_alone(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()

    code, envelope, output = deployed.test("crm", "--receiver", "wake", "--yes")

    assert code == 0, output
    assert envelope["data"]["receivers"] == [{**WAKE, "ok": True, "http_status": 200}]
    assert deployed.github.requests == []
    assert len(deployed.webhook.requests) == 1

    code, envelope, output = deployed.test("crm", "--receiver", "incidents", "--yes")

    assert code == 0, output
    assert [each["id"] for each in envelope["data"]["receivers"]] == ["incidents"]
    assert envelope["data"]["receivers"][0]["url"] == ISSUE_URL
    assert len(deployed.webhook.requests) == 1


@pytest.mark.parametrize(
    ("deployed_text", "declared_text"),
    [
        # Another URL: the bridge would call the one it was deployed with
        (f"{HOOK_PATH}\n", "/hooks/other\n"),
        # Another label: the test issue would carry the deployed one
        ("label: incident\n", "label: page\n"),
        # Another repository: the test issue would open in the deployed one
        ("repository: acme/crm\n", "repository: acme/other\n"),
        # Another limit: nothing a test shows, and still not what was deployed
        ("issuesPerHour: 5\n", "issuesPerHour: 6\n"),
    ],
)
def test_s030_20_declaration_changed_since_the_deploy_is_not_tested(
    deploy: Callable[..., Deployed], deployed_text: str, declared_text: str
) -> None:
    deployed = deploy()
    replace_in(deployed.application, deployed_text, declared_text)

    # The bridge runs the configuration of the last deploy, so a test through
    # it would prove nothing about the receivers now declared. None runs: no
    # success is reported (Q-1) and nothing the plan did not show is written
    # (Q-2).
    deployed.refused_as_not_deployed("crm")

    assert deployed.github.requests == []
    assert deployed.webhook.requests == []
    assert list(deployed.scratch.glob("cloudfall-test-receiver-*")) == []

    # Declared again as it was deployed, the same bridge tests it
    replace_in(deployed.application, declared_text, deployed_text)
    code, envelope, output = deployed.test("crm", "--yes")
    assert code == 0, output
    assert envelope["data"]["status"] == "ok"


def test_s030_20_receiver_the_plan_does_not_name_is_not_tested(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()
    text = deployed.application.read_text(encoding="utf-8")
    start = text.index("      - id: incidents\n")
    end = text.index("      - id: wake\n")
    # Taken out of the declaration, and still in the bridge's configuration
    deployed.application.write_text(text[:start] + text[end:], encoding="utf-8")

    code, envelope, output = deployed.test("crm")

    assert code == 0, output
    assert [each["id"] for each in envelope["data"]["receivers"]] == ["wake"]
    assert "acme/crm" not in envelope["data"]["would_run"]

    deployed.refused_as_not_deployed("crm")
    deployed.refused_as_not_deployed("crm", "--receiver", "wake")

    # The plan named the webhook alone: no issue is opened in a repository
    # it did not name, and the webhook it did name is not called either
    assert deployed.github.requests == []
    assert deployed.webhook.requests == []


def test_s030_20_receiver_declared_and_not_deployed_is_not_tested(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()
    added = (
        "      - id: pages\n"
        "        githubIssue:\n"
        "          repository: acme/pages\n"
        "          label: page\n"
        "          tokenSecret: github-issues-token\n"
    )
    with deployed.application.open("a", encoding="utf-8") as declaration:
        declaration.write(added)

    # The bridge was never given this receiver: it is "not deployed", not an
    # answer about two receivers read as one about three
    deployed.refused_as_not_deployed("crm")
    deployed.refused_as_not_deployed("crm", "--receiver", "pages")

    assert deployed.github.requests == []
    assert deployed.webhook.requests == []


def test_s030_20_failed_receiver_is_named_and_what_was_opened_is_still_listed(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy(_LabelDroppingGithub())
    deployed.webhook.status = 500

    code, envelope, output = deployed.test("crm", "--yes")

    assert code == NOT_VERIFIED, output
    error = envelope["error"]
    assert error["code"] == "NOT_VERIFIED"
    assert error["context"] == {
        "code": "receiver_test_failed",
        "failed": ["incidents", "wake"],
    }
    assert error["message"] == (
        "Receivers of crm failed their test: incidents (label-not-applied),"
        " wake (webhook-not-2xx)"
    )
    # The issue the test opened is named, though its label was not applied
    assert envelope["data"]["status"] == "failed"
    assert envelope["data"]["receivers"] == [
        {
            **INCIDENTS,
            "ok": False,
            "number": 1,
            "url": ISSUE_URL,
            "label_applied": False,
            "closed": True,
            "fault": "label-not-applied",
        },
        {**WAKE, "ok": False, "http_status": 500, "fault": "webhook-not-2xx"},
    ]
    assert len(deployed.github.issues_of()) == 1

    # One receiver passing does not hide the other: only the failed is named
    deployed.webhook.status = 204
    code, envelope, output = deployed.test("crm", "--yes")
    assert code == NOT_VERIFIED, output
    assert envelope["error"]["context"]["failed"] == ["incidents"]
    assert envelope["data"]["receivers"][1] == {**WAKE, "ok": True, "http_status": 204}


def test_s030_20_test_that_stopped_the_receiver_says_so_in_its_answer(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()
    # GitHub opens the labelled issue and refuses the token on its close
    deployed.github.fail_close_with = 403

    code, envelope, output = deployed.test("crm", "--receiver", "incidents", "--yes")

    assert code == NOT_VERIFIED, output
    assert envelope["error"]["context"] == {
        "code": "receiver_test_failed",
        "failed": ["incidents"],
    }
    # The fault is the close, and the receiver now takes no alert: the one who
    # ran the test reads that here, without asking the bridge for its status
    assert envelope["error"]["message"] == (
        "Receivers of crm failed their test: incidents (issue-not-closed; the"
        " receiver is now stopped as github-refused until the receivers bridge"
        " restarts)."
    )
    assert envelope["data"]["receivers"] == [
        {
            **INCIDENTS,
            "ok": False,
            "number": 1,
            "url": ISSUE_URL,
            "label_applied": True,
            "closed": False,
            "github_status": "403",
            "fault": "issue-not-closed",
            "stopped": "github-refused",
        }
    ]
    [status] = [
        each
        for each in deployed.bridge.get("/v1/status").json()["receivers"]
        if each["id"] == "incidents"
    ]
    assert status == {
        "application": "crm",
        "id": "incidents",
        "ready": False,
        "reason": "github-refused",
    }


def test_s030_20_application_without_receivers_is_a_precondition(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()

    for argv in (("billing",), ("billing", "--yes"), ("billing", "--receiver", "x")):
        code, envelope, output = deployed.test(*argv)

        assert code != 0, output
        assert envelope["error"]["code"] == "PRECONDITION"
        assert envelope["error"]["context"] == {
            "code": "application_receivers_undeclared"
        }
        assert "billing" in envelope["error"]["message"]
    assert deployed.calls() == []
    assert deployed.github.requests == []


@pytest.mark.parametrize(
    ("argv", "code"),
    [
        (("unknown",), "application_undeclared"),
        (("unknown", "--yes"), "application_undeclared"),
        (("operator", "--yes"), "application_undeclared"),
        (("crm", "--receiver", "unknown"), "application_receiver_undeclared"),
        (("crm", "--receiver", "unknown", "--yes"), "application_receiver_undeclared"),
    ],
)
def test_s030_20_unknown_application_or_receiver_is_refused_before_any_call(
    deploy: Callable[..., Deployed], argv: tuple[str, ...], code: str
) -> None:
    deployed = deploy()

    exit_code, envelope, output = deployed.test(*argv)

    assert exit_code == NOT_FOUND, output
    assert envelope["error"]["code"] == "NOT_FOUND"
    assert envelope["error"]["context"] == {"code": code}
    assert deployed.calls() == []
    assert deployed.github.requests == []
    assert deployed.webhook.requests == []


@pytest.mark.parametrize(
    "argv",
    [
        ("crm/incidents", "--yes"),
        ("../crm", "--yes"),
        ("crm", "--receiver", "incidents/../wake", "--yes"),
        ("crm", "--receiver", "wake?x=1", "--yes"),
        ("crm", "--receiver", "", "--yes"),
    ],
)
def test_s030_20_id_that_is_no_resource_id_never_reaches_a_url(
    deploy: Callable[..., Deployed], argv: tuple[str, ...]
) -> None:
    deployed = deploy()

    code, envelope, output = deployed.test(*argv)

    assert code != 0, output
    assert envelope["ok"] is False
    assert deployed.calls() == []
    assert deployed.github.requests == []
    assert deployed.webhook.requests == []


def test_s030_20_bridge_that_does_not_answer_is_an_engine_step_failure(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()
    deployed.bridge.stop()

    code, envelope, output = deployed.test("crm", "--yes")

    assert code == ENGINE_STEP_FAILED, output
    assert envelope["error"]["code"] == "ENGINE_STEP_FAILED"
    assert envelope["data"] is None
    assert len(deployed.calls()) == 1
    assert list(deployed.scratch.glob("cloudfall-test-receiver-*")) == []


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
SAID = "sentinel-said-by-something-else"


@pytest.mark.parametrize(
    "reply",
    [
        # The route's own shape, about receivers that were not asked for
        Reply.of(200, {"application": "crm", "receivers": []}),
        Reply.of(200, {"application": "billing", "receivers": [TESTED, WOKEN]}),
        # An issue that is not the declared repository's
        Reply.of(
            200,
            {
                "application": "crm",
                "receivers": [
                    {**TESTED, "url": "https://github.com/other/crm/issues/1"},
                    WOKEN,
                ],
            },
        ),
        # Something that answers 200 and is no JSON at all
        Reply(200, SAID.encode("utf-8")),
        Reply.of(200, {"application": "crm", "receivers": [TESTED, WOKEN], SAID: SAID}),
        Reply.of(
            200, {"application": "crm", "receivers": [{**TESTED, "id": SAID}, WOKEN]}
        ),
    ],
)
def test_s030_20_answer_the_test_route_does_not_write_is_an_engine_step_failure(
    deploy: Callable[..., Deployed], reply: Reply
) -> None:
    # Every way an answer can be malformed is in the SDK's
    # test_s030_test_receiver_answer.py; here, what the command makes of one
    deployed = deploy()
    with BridgeStandIn(reply) as other:
        deployed.declare_bridge_at(other.url)

        code, envelope, output = deployed.test("crm", "--yes")

        assert len(other.requests) == 1
    assert code == ENGINE_STEP_FAILED, output
    assert envelope["error"]["code"] == "ENGINE_STEP_FAILED"
    assert envelope["data"] is None
    # What is not the bridge is never quoted
    assert SAID not in output
    assert list(deployed.scratch.glob("cloudfall-test-receiver-*")) == []


def test_s030_20_refused_answer_still_names_every_issue_it_carried(
    deploy: Callable[..., Deployed],
) -> None:
    # An answer about three receivers where two were asked for: refused, and
    # the issues it says were opened, one of them left open, are not lost
    deployed = deploy()
    left_open = {
        **TESTED,
        "ok": False,
        "number": 7,
        "url": "https://github.com/acme/other/issues/7",
        "closed": False,
        "fault": "issue-not-closed",
    }
    odd = {"id": SAID, "number": 9, "url": f"https://github.com/{SAID}"}
    answer = {"application": "crm", "receivers": [TESTED, WOKEN, left_open, odd]}
    with BridgeStandIn(Reply.of(200, answer)) as other:
        deployed.declare_bridge_at(other.url)

        code, envelope, output = deployed.test("crm", "--yes")

    assert code == ENGINE_STEP_FAILED, output
    error = envelope["error"]
    assert error["code"] == "ENGINE_STEP_FAILED"
    assert error["context"] == {
        "code": "lifecycle_execution_failed",
        "issues": [
            {"number": 1, "url": ISSUE_URL},
            {"number": 7, "url": "https://github.com/acme/other/issues/7"},
            # A number is kept; a URL that is no issue's address is not
            {"number": 9},
        ],
    }
    assert error["message"] == (
        "The receivers bridge's answer to the test is malformed: it does not list"
        f" the receivers that were asked for. It names {ISSUE_URL},"
        " https://github.com/acme/other/issues/7, issue 9, which the test may"
        " have left open."
    )
    assert SAID not in output


def test_s030_20_stand_in_for_the_bridge_that_refuses_is_read_as_not_deployed(
    deploy: Callable[..., Deployed],
) -> None:
    # The refusal as the command reads it, whatever sends it; the bridge's
    # own is in the tests of a changed declaration above
    deployed = deploy()
    running = "ab" * 32
    refusal = {"error": "Conflict", "configSha256": running}
    with BridgeStandIn(Reply.of(409, refusal)) as other:
        deployed.declare_bridge_at(other.url)

        code, envelope, output = deployed.test("crm", "--yes")

        [request] = other.requests
    assert code != 0, output
    assert envelope["error"]["code"] == "PRECONDITION"
    assert envelope["error"]["context"] == {
        "code": "receivers_bridge_not_deployed",
        "declared": deployed.declared_digest(),
        "running": running,
    }
    # The call carried the digest of the declaration, and nothing else
    assert request.json() == {"configSha256": deployed.declared_digest()}


def test_s030_20_answer_for_a_failed_call_is_read_with_what_was_opened(
    deploy: Callable[..., Deployed],
) -> None:
    # What the program answers when GitHub fails the close and nothing
    # answers the webhook, read without making either happen
    deployed = deploy()
    opened = {
        **TESTED,
        "ok": False,
        "number": 7,
        "url": "https://github.com/acme/crm/issues/7",
        "closed": False,
        "githubStatus": "502",
        "fault": "issue-not-closed",
    }
    silent = {**WOKEN, "ok": False, "status": "no-answer", "fault": "webhook-no-answer"}
    answer = {"application": "crm", "receivers": [opened, silent]}
    with BridgeStandIn(Reply.of(200, answer)) as other:
        deployed.declare_bridge_at(other.url)

        code, envelope, output = deployed.test("crm", "--yes")

    assert code == NOT_VERIFIED, output
    assert envelope["error"]["context"] == {
        "code": "receiver_test_failed",
        "failed": ["incidents", "wake"],
    }
    assert envelope["data"]["receivers"] == [
        {
            **INCIDENTS,
            "ok": False,
            "number": 7,
            "url": "https://github.com/acme/crm/issues/7",
            "label_applied": True,
            "closed": False,
            "github_status": "502",
            "fault": "issue-not-closed",
        },
        {**WAKE, "ok": False, "fault": "webhook-no-answer"},
    ]


def test_the_command_knows_every_fault_the_program_names() -> None:
    program = program_module()
    faults = (
        *program.NOT_READY_REASONS,
        program.GITHUB_ERROR,
        program.ISSUE_NOT_CLOSED,
        program.WEBHOOK_NOT_2XX,
        program.WEBHOOK_NO_ANSWER,
    )

    # Every word the test route may put in ``fault``, in the program's order
    assert [fault.value for fault in ReceiverFault] == list(faults)
    assert tuple(reason.value for reason in NOT_READY_REASONS) == (
        program.NOT_READY_REASONS
    )


# --- The playbook ------------------------------------------------------------


def _play() -> dict[str, Any]:
    [play] = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))
    assert isinstance(play, dict)
    return play


def test_the_playbook_makes_one_loopback_post_and_hands_the_answer_back() -> None:
    play = _play()
    check, call, back = play["tasks"]

    # On the stack's backend, with no privilege: the bridge listens on loopback
    assert play["hosts"] == "cloudfall_logging_backends"
    assert play["become"] is False
    assert play["gather_facts"] is False
    module = call["ansible.builtin.uri"]
    assert {name: value for name, value in module.items() if name != "url"} == {
        "method": "POST",
        # The digest of the configuration the test was planned from, alone
        "body": {"configSha256": "{{ cloudfall_receiver_test_config_sha256 }}"},
        "body_format": "json",
        # A test that ran, or the bridge's refusal to test another configuration
        "status_code": [200, 409],
        "return_content": True,
        "follow_redirects": "none",
        "use_proxy": False,
        "timeout": "{{ cloudfall_receiver_test_timeout_seconds }}",
    }
    # The answer goes to the controller alone, readable by its user alone,
    # with the status that tells a test from a refusal
    copy = back["ansible.builtin.copy"]
    assert {name: value for name, value in copy.items() if name != "content"} == {
        "dest": "{{ cloudfall_receiver_test_answer }}",
        "mode": "0600",
    }
    called = {"status": 409, "json": {"error": "Conflict", "configSha256": "ab" * 32}}
    templar = Templar(
        loader=DataLoader(), variables={"cloudfall_receiver_test_called": called}
    )
    handed = templar.template(trust_as_template(copy["content"]))
    assert json.loads(handed) == {"status": 409, "answer": called["json"]}
    assert back["delegate_to"] == "localhost"
    assert back["become"] is False
    # The ids are checked before the call
    assert "ansible.builtin.assert" in check
    assert [name for task in play["tasks"] for name in task if "." in name] == [
        "ansible.builtin.assert",
        "ansible.builtin.uri",
        "ansible.builtin.copy",
    ]


@pytest.fixture(scope="module")
def backend(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Return the backend's variables as the playbook sees them."""
    project = receivers_project(tmp_path_factory.mktemp("backend") / "project")
    add_application(project, "billing")
    rendered = render_ansible_inventory(inventory_of(project))
    # Read the values back as Ansible's loader does: an unsafe string is text.
    document = json.loads(json.dumps(rendered), object_hook=unmarked)
    groups = document["all"]["children"]
    assert list(groups["cloudfall_logging_backends"]["hosts"]) == ["h1"]
    host = groups["cloudfall_servers"]["hosts"]["h1"]
    assert isinstance(host, dict)
    return host


DIGEST = "5e" * 32


@pytest.mark.parametrize(
    ("application", "receiver", "digest", "path"),
    [
        ("crm", "", DIGEST, "/v1/test/crm"),
        ("crm", "incidents", DIGEST, "/v1/test/crm/incidents"),
        ("crm", "wake", DIGEST, "/v1/test/crm/wake"),
        # Not declared for this bridge: nothing is called
        ("billing", "", DIGEST, None),
        ("unknown", "", DIGEST, None),
        ("crm", "unknown", DIGEST, None),
        ("crm", "incidents/../wake", DIGEST, None),
        ("crm/incidents", "", DIGEST, None),
        ("", "", DIGEST, None),
        ("crm", 7, DIGEST, None),
        (["crm"], "", DIGEST, None),
        # No digest to hold the bridge to: nothing is called
        ("crm", "", "", None),
        ("crm", "", DIGEST.upper(), None),
        ("crm", "", DIGEST[:-1], None),
        ("crm", "", f"{DIGEST}\n", None),
        ("crm", "", 7, None),
        ("crm", "", [DIGEST], None),
    ],
)
def test_the_playbook_holds_both_ids_to_the_declaration_before_the_call(
    backend: dict[str, Any],
    application: object,
    receiver: object,
    digest: object,
    path: str | None,
) -> None:
    play = _play()
    check, call, _ = play["tasks"]
    variables = {
        **backend,
        **{name: trust_as_template(value) for name, value in play["vars"].items()},
        "cloudfall_receiver_test_application": application,
        "cloudfall_receiver_test_receiver": receiver,
        "cloudfall_receiver_test_config_sha256": digest,
    }
    templar = Templar(loader=DataLoader(), variables=variables)

    held = all(
        bool(templar.evaluate_conditional(trust_as_template(condition)))
        for condition in check["ansible.builtin.assert"]["that"]
    )

    assert held is (path is not None)
    if path is not None:
        module = call["ansible.builtin.uri"]
        url = templar.template(trust_as_template(module["url"]))
        assert url == f"http://127.0.0.1:{BRIDGE_PORT}{path}"
        sent = templar.template(trust_as_template(module["body"]["configSha256"]))
        assert sent == DIGEST
    message = templar.template(
        trust_as_template(check["ansible.builtin.assert"]["fail_msg"])
    )
    assert message == (
        "h1 declares no receivers bridge that serves the application and the"
        " receiver asked for; nothing was called"
    )


def test_the_playbook_calls_nothing_on_a_backend_without_a_bridge(
    tmp_path: Path,
) -> None:
    project = receivers_project(tmp_path / "project", receivers=None, bridge=False)
    rendered = render_ansible_inventory(inventory_of(project))
    document = json.loads(json.dumps(rendered), object_hook=unmarked)
    play = _play()
    variables = {
        **document["all"]["children"]["cloudfall_servers"]["hosts"]["h1"],
        **{name: trust_as_template(value) for name, value in play["vars"].items()},
        "cloudfall_receiver_test_application": "crm",
        "cloudfall_receiver_test_receiver": "",
    }
    templar = Templar(loader=DataLoader(), variables=variables)

    conditions = play["tasks"][0]["ansible.builtin.assert"]["that"]

    assert not bool(templar.evaluate_conditional(trust_as_template(conditions[0])))


def test_the_playbook_passes_the_syntax_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = receivers_project(tmp_path / "project")
    inventory = tmp_path / "inventory.json"
    assert (
        engine_main(
            [
                "inventory",
                "render",
                "--project",
                str(project),
                "--output",
                str(inventory),
            ]
        )
        == 0
    )
    capsys.readouterr()

    code = engine_main(
        [
            "playbook",
            "run",
            "alerts-test-receiver",
            "--engine",
            str(ENGINE),
            "--inventory",
            str(inventory),
            "--syntax-check",
        ]
    )

    assert code == 0
    assert json.loads(capsys.readouterr().out)["data"]["effect"] == "noop"


# --- S-030-6, the second half ------------------------------------------------


def _absent(texts: Iterable[str]) -> bool:
    """Whether neither sentinel is in any of the texts."""
    return not any(sentinel in text for text in texts for sentinel in SENTINELS)


def _handed_back(call: dict[str, Any]) -> Path:
    """Return where a recorded play was told to hand the bridge's answer back."""
    argv = call["argv"]
    extra = json.loads(argv[argv.index("--extra-vars") + 1])
    assert sorted(extra) == [
        "cloudfall_receiver_test_answer",
        "cloudfall_receiver_test_application",
        "cloudfall_receiver_test_config_sha256",
        "cloudfall_receiver_test_receiver",
        "cloudfall_receiver_test_timeout_seconds",
    ]
    return Path(extra["cloudfall_receiver_test_answer"])


# proves: S-030-6
def test_the_token_and_the_key_reach_no_argv_inventory_answer_or_file_of_a_test(
    deploy: Callable[..., Deployed],
) -> None:
    deployed = deploy()
    for name, variable in (
        ("github-issues-token", "CLOUDFALL_TEST_TOKEN"),
        ("wake-signing-key", "CLOUDFALL_TEST_KEY"),
    ):
        code, _, output = deployed.run(
            "secrets", "input", name, "--owner", "crm", "--value-from-env", variable
        )
        assert code == 0, output
    # The stand-in sops keeps values in clear, so the store does hold both
    store = deployed.project / "secrets/production/application-receivers/crm.env"
    assert all(sentinel in store.read_text(encoding="utf-8") for sentinel in SENTINELS)
    before = _tree(deployed.project)

    answers = []
    for argv in (
        ("crm",),
        ("crm", "--receiver", "incidents"),
        ("crm", "--yes"),
        ("crm", "--receiver", "wake", "--yes"),
    ):
        code, _, output = deployed.test(*argv)
        assert code == 0, (argv, output)
        answers.append(output)
    # A failed test's answer too
    deployed.webhook.status = 503
    code, _, output = deployed.test("crm", "--yes")
    assert code == NOT_VERIFIED, output
    answers.append(output)

    # The bridge did use both: the token as the bearer, the key to sign
    assert len(deployed.github.requests) == 4
    for request in deployed.github.requests:
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        assert _absent([request.text.replace(f"Bearer {TOKEN}", "")])
    assert len(deployed.webhook.requests) == 3
    for request in deployed.webhook.requests:
        assert request.headers["x-cloudfall-signature"] == _signature(request.body)
        assert _absent([request.text])
    # Neither is in an argv, a rendered inventory or an answer
    calls = deployed.calls()
    assert [Path(call["argv"][-1]).name for call in calls] == [
        "alerts-test-receiver.yml"
    ] * 3
    assert _absent(" ".join(call["argv"]) for call in calls)
    assert _absent(call["inventory"] for call in calls)
    assert _absent(answers)
    # The inventory names each credential and holds neither value
    assert all("crm.github-issues-token" in call["inventory"] for call in calls)
    # The bridge's answer was kept outside the project, and is gone
    for call in calls:
        handed_back = _handed_back(call)
        assert handed_back.parent.parent == deployed.scratch.resolve()
        assert handed_back.parent.name.startswith("cloudfall-test-receiver-")
        assert not handed_back.parent.exists()
    assert list(deployed.scratch.glob("cloudfall-test-receiver-*")) == []
    left = [each for each in deployed.scratch.rglob("*") if each.is_file()]
    assert _absent(each.read_text(encoding="utf-8", errors="replace") for each in left)
    # No receipt and no observation: the one file a test writes is the
    # inventory it rendered, and nothing outside the store holds a value
    after = _tree(deployed.project)
    assert set(after) - set(before) == {"tmp/ansible-inventory.json"}
    assert [name for name in before if before[name] != after[name]] == []
    assert _absent(
        content.decode("utf-8", errors="replace")
        for name, content in after.items()
        if not name.startswith("secrets/")
    )
    # Nor does the bridge's own journal or state
    assert _absent([*deployed.bridge.journal(), json.dumps(deployed.bridge.state())])
