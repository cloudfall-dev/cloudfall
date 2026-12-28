"""S-030-3 and S-030-6: the secrets an application's receivers name, and the deploy.

Each test runs the installed ``cloudfall`` on the example project with the
spec's two receivers and a bridge, with stand-ins for ``sops`` and
``ansible-playbook``: the first keeps values in clear, the second records
every call's argv and inventory and each staged file as the run sees it.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from receivers_project import RECEIVERS, add_application, receivers_project
from test_logging_deploy import FAKE_PLAYBOOK as LOGGING_PLAYBOOK
from test_logging_deploy import FAKE_SOPS
from test_s015_whole_spec import RECORDING_PLAYBOOK

CLOUDFALL = Path(sys.executable).with_name("cloudfall")
TOKEN = "github_pat_sentinel_s030_6_token"  # noqa: S105 - a synthetic sentinel
SIGNING_KEY = "sentinel-s030-6-signing-key"
CLASSIC_TOKEN = "ghp_sentinel_classic_s030_3"  # noqa: S105 - a synthetic sentinel
SMTP = "synthetic-smtp-value"
TOKEN_FILE = "/etc/cloudfall/receivers/crm/github-issues-token"  # noqa: S105 - a path
KEY_FILE = "/etc/cloudfall/receivers/crm/wake-signing-key"
VALUES = {
    "CLOUDFALL_TEST_TOKEN": TOKEN,
    "CLOUDFALL_TEST_KEY": SIGNING_KEY,
    "CLOUDFALL_TEST_CLASSIC": CLASSIC_TOKEN,
    "CLOUDFALL_TEST_SMTP": SMTP,
}
SENTINELS = (TOKEN, SIGNING_KEY, CLASSIC_TOKEN)
OPERATOR_ROUTE = """---
apiVersion: cloudfall/v1
kind: Application
metadata:
  id: operator
spec:
  linuxUser: operator
  approval: manual
  components:
    - operator-api
"""


def _project(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Lay out the receivers project, the stand-in tools and their environment."""
    project = receivers_project(tmp_path / "project")
    (project / ".sops.yaml").write_text(
        "creation_rules:\n  - path_regex: secrets/.*\\.env$\n    age: age1example\n",
        encoding="utf-8",
    )
    tools = tmp_path / "tools"
    tools.mkdir()
    for name, script in (
        ("sops", FAKE_SOPS),
        ("ansible-playbook", RECORDING_PLAYBOOK),
        ("answering-playbook", LOGGING_PLAYBOOK),
    ):
        (tools / name).write_text(script, encoding="utf-8")
        (tools / name).chmod(0o755)
    environment = {
        **os.environ,
        **VALUES,
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
        "CLOUDFALL_TEST_RECORD": str(tmp_path / "record.json"),
        "CLOUDFALL_TEST_CALLS": str(tmp_path / "calls.jsonl"),
    }
    return project, environment


def _run(project: Path, environment: dict[str, str], *argv: str) -> tuple[int, str]:
    """Run the CLI; return its exit code and everything it wrote."""
    done = subprocess.run(  # noqa: S603 - the installed CLI, fixed arguments
        [str(CLOUDFALL), *argv, "--project", str(project)],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        stdin=subprocess.DEVNULL,
        timeout=300,
    )
    return done.returncode, done.stdout + done.stderr


def _answer(project: Path, environment: dict[str, str], *argv: str) -> dict[str, Any]:
    """Run a command that must pass; return its ``data``."""
    code, output = _run(project, environment, *argv)
    assert code == 0, (argv, output)
    data = json.loads(output)["data"]
    assert isinstance(data, dict)
    return data


def _refusal(
    project: Path, environment: dict[str, str], *argv: str
) -> tuple[int, dict[str, Any], str]:
    """Run a command that must refuse; return its exit code, error and output."""
    code, output = _run(project, environment, *argv)
    assert code != 0, (argv, output)
    error = json.loads(output)["error"]
    assert isinstance(error, dict)
    return code, error, output


def _store(
    project: Path, environment: dict[str, str], name: str, owner: str, variable: str
) -> str:
    """Type one secret into the store; return the command's whole output."""
    code, output = _run(
        project,
        environment,
        "secrets",
        "input",
        name,
        "--owner",
        owner,
        "--value-from-env",
        variable,
    )
    assert code == 0, output
    return output


def _store_all(
    project: Path, environment: dict[str, str], issues: str = "CLOUDFALL_TEST_TOKEN"
) -> list[str]:
    """Store the stack's SMTP password and both secrets of ``crm``'s receivers."""
    return [
        _store(project, environment, *item)
        for item in (
            ("smtp-password-operations-email", "operations", "CLOUDFALL_TEST_SMTP"),
            ("github-issues-token", "crm", issues),
            ("wake-signing-key", "crm", "CLOUDFALL_TEST_KEY"),
        )
    ]


def _stored_values(project: Path) -> set[str]:
    """Return every value the stand-in store keeps in clear, typed or generated."""
    return {
        line.split("=", 1)[1]
        for path in (project / "secrets").rglob("*.env")
        for line in path.read_text(encoding="utf-8").splitlines()
        if "=" in line and not line.startswith("sops_")
    }


def _receiver_states(
    project: Path, environment: dict[str, str]
) -> dict[str, dict[tuple[str, str], str]]:
    """Return, by server, each Application-owned secret's state by owner and name."""
    servers = _answer(project, environment, "requirements", "show")["servers"]
    return {
        server["server"]: {
            (item["owner"]["id"], item["name"]): item["state"]
            for item in server["requirements"]
            if item["owner"]["kind"] == "Application"
        }
        for server in servers
    }


def _tree(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _calls(tmp_path: Path) -> list[dict[str, Any]]:
    """Return every ``ansible-playbook`` call so far: its argv and its inventory."""
    recorded = tmp_path / "calls.jsonl"
    if not recorded.exists():
        return []
    return [json.loads(line) for line in recorded.read_text("utf-8").splitlines()]


# --- S-030-3 ---------------------------------------------------------------


def test_s030_3_each_secret_needs_input_on_the_backend_and_is_met_once_typed(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    token, key = ("crm", "github-issues-token"), ("crm", "wake-signing-key")

    # On the logging backend (h1) alone, owned by the application
    assert _receiver_states(project, environment) == {
        "h1": {token: "needs-input", key: "needs-input"},
        "h2": {},
    }
    servers = _answer(project, environment, "requirements", "show")["servers"]
    (declared,) = [
        item
        for server in servers
        for item in server["requirements"]
        if item["name"] == "github-issues-token"
    ]
    assert declared["type"] == "secret"
    assert declared["owner"] == {"kind": "Application", "id": "crm"}
    assert declared["spec"]["source"] == "input"
    assert declared["spec"]["path"] == TOKEN_FILE

    _store(project, environment, "github-issues-token", "crm", "CLOUDFALL_TEST_TOKEN")

    assert _receiver_states(project, environment)["h1"] == {
        token: "met",
        key: "needs-input",
    }
    _store(project, environment, "wake-signing-key", "crm", "CLOUDFALL_TEST_KEY")
    assert _receiver_states(project, environment)["h1"] == {token: "met", key: "met"}
    # One store file per application, in the stack's environment
    store = project / "secrets" / "production" / "application-receivers" / "crm.env"
    assert f"GITHUB_ISSUES_TOKEN={TOKEN}" in store.read_text(encoding="utf-8")
    assert f"WAKE_SIGNING_KEY={SIGNING_KEY}" in store.read_text(encoding="utf-8")


def test_s030_3_two_applications_may_name_the_same_secret(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    add_application(project, "billing", RECEIVERS.replace("acme/crm", "acme/billing"))

    _store(
        project, environment, "github-issues-token", "billing", "CLOUDFALL_TEST_TOKEN"
    )

    assert _receiver_states(project, environment)["h1"] == {
        ("billing", "github-issues-token"): "met",
        ("billing", "wake-signing-key"): "needs-input",
        ("crm", "github-issues-token"): "needs-input",
        ("crm", "wake-signing-key"): "needs-input",
    }
    stored = project / "secrets" / "production" / "application-receivers"
    assert [path.name for path in stored.iterdir()] == ["billing.env"]


def test_s030_3_a_missing_secret_stops_the_deploy_before_anything_changes(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    _store(project, environment, "github-issues-token", "crm", "CLOUDFALL_TEST_TOKEN")

    plan = _answer(project, environment, "logging", "deploy")
    before = _tree(project)
    code, error, _ = _refusal(project, environment, "logging", "deploy", "--yes")

    assert code == 4
    assert error["code"] == "PRECONDITION"
    assert error["context"]["code"] == "INPUT_REQUIRED"
    assert error["context"]["missing"] == [
        "smtp-password-operations-email",
        "wake-signing-key of crm",
    ]
    assert error["context"]["missing"] == [item["name"] for item in plan["missing"]]
    assert "receivers bridge" in plan["would_run"]
    # Nothing was generated or written, and no playbook ran
    assert _tree(project) == before
    assert not (project / "secrets" / "production" / "logging-stacks").exists()
    assert _calls(tmp_path) == []
    assert not (tmp_path / "record.json").exists()


def test_s030_3_a_token_that_is_not_fine_grained_stops_the_deploy(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    _store_all(project, environment, issues="CLOUDFALL_TEST_CLASSIC")

    # The plan reads key names only, so it has nothing missing to name
    plan = _answer(project, environment, "logging", "deploy")
    before = _tree(project)
    _, error, output = _refusal(project, environment, "logging", "deploy", "--yes")

    assert plan["missing"] == []
    assert error["code"] == "PRECONDITION"
    assert error["context"]["code"] == "github_token_not_fine_grained"
    assert "github-issues-token of application crm" in error["message"]
    # The refusal names the secret, never its value or a part of it
    assert CLASSIC_TOKEN not in output
    assert "ghp_" not in output
    # Not even the stack's own generated secret was written
    assert _tree(project) == before
    stored = "".join(
        path.read_text(encoding="utf-8")
        for path in (project / "secrets").rglob("*.env")
    )
    assert "SMTP_PASSWORD" in stored
    assert "GRAFANA_ADMIN_PASSWORD" not in stored
    assert _calls(tmp_path) == []
    assert not (tmp_path / "record.json").exists()


def test_s030_3_the_deploy_stages_each_secret_for_the_bridge(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    _store_all(project, environment)

    answer = _answer(project, environment, "logging", "deploy", "--yes")

    record = json.loads((tmp_path / "record.json").read_text(encoding="utf-8"))
    assert record["playbook"].endswith("logging.yml")
    staged = {
        path: item
        for path, item in record["files"].items()
        if item["role"] == "receivers"
    }
    assert set(staged) == {f"h1:{TOKEN_FILE}", f"h1:{KEY_FILE}"}
    for path, value in ((TOKEN_FILE, TOKEN), (KEY_FILE, SIGNING_KEY)):
        item = staged[f"h1:{path}"]
        assert item["value"] == value
        # For the unit's group alone, replacing a file already there, and
        # staged on the controller for this user only
        assert (item["mode"], item["group"], item["force"]) == (
            "0640",
            "cloudfall-receivers",
            True,
        )
        assert item["staged_mode"] == "0o600"
        assert not Path(item["source"]).exists()
    # The answer names each credential by where it lands, never by a digest
    # that would let a short key be found (#709); other files keep theirs
    delivered = {item["path"]: item for item in answer["delivered"]}
    assert delivered[TOKEN_FILE] == {
        "server": "h1",
        "name": "application-receiver-crm.github-issues-token",
        "path": TOKEN_FILE,
        "replaces": True,
    }
    assert delivered[KEY_FILE] == {
        "server": "h1",
        "name": "application-receiver-crm.wake-signing-key",
        "path": KEY_FILE,
        "replaces": True,
    }
    # No credential file carries a digest either (#778): the stack's own
    # secrets, generated or typed, are named by path alone; a certificate,
    # which holds no secret, keeps its digest
    stored = _stored_values(project)
    assert {TOKEN, SIGNING_KEY, SMTP} <= set(stored)
    for value in stored:
        assert hashlib.sha256(value.encode("utf-8")).hexdigest() not in json.dumps(
            answer
        )
    credentials = {
        key.split(":", 1)[1]
        for key, item in record["files"].items()
        if item["value"] in stored
    }
    assert {TOKEN_FILE, KEY_FILE} < credentials
    assert set(delivered) - credentials
    for path, item in delivered.items():
        if path in credentials:
            assert "sha256" not in item
        else:
            assert len(str(item["sha256"])) == 64


def test_s030_3_a_bridge_no_application_uses_asks_for_no_secret(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    application = project / "applications" / "crm.yaml"
    application.write_text(
        application.read_text(encoding="utf-8").replace(RECEIVERS, ""),
        encoding="utf-8",
    )
    _store(
        project,
        environment,
        "smtp-password-operations-email",
        "operations",
        "CLOUDFALL_TEST_SMTP",
    )

    assert _receiver_states(project, environment) == {"h1": {}, "h2": {}}
    plan = _answer(project, environment, "logging", "deploy")
    _answer(project, environment, "logging", "deploy", "--yes")

    assert plan["missing"] == []
    assert "receivers bridge" not in plan["would_run"]
    record = json.loads((tmp_path / "record.json").read_text(encoding="utf-8"))
    assert not [
        item for item in record["files"].values() if item["role"] == "receivers"
    ]


# --- S-030-6 ---------------------------------------------------------------


def test_s030_6_the_token_and_the_key_reach_no_argv_inventory_answer_or_record(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    answers = _store_all(project, environment)

    for argv in (
        ("requirements", "show"),
        ("logging", "deploy"),
        ("logging", "deploy", "--yes"),
    ):
        code, output = _run(project, environment, *argv)
        assert code == 0, (argv, output)
        answers.append(output)

    calls = _calls(tmp_path)
    assert "logging.yml" in {Path(call["argv"][-1]).name for call in calls}
    # Both did reach the run, through a staged file only
    record = json.loads((tmp_path / "record.json").read_text(encoding="utf-8"))
    assert record["files"][f"h1:{TOKEN_FILE}"]["value"] == TOKEN
    assert record["files"][f"h1:{KEY_FILE}"]["value"] == SIGNING_KEY
    receivers_json = None
    for call in calls:
        assert call["inventory"] is not None
        for sentinel in SENTINELS:
            assert sentinel not in " ".join(call["argv"]), call["argv"][-1]
            assert sentinel not in call["inventory"], call["argv"][-1]
        hosts = json.loads(call["inventory"])["all"]["children"]["cloudfall_servers"]
        receivers_json = json.dumps(hosts["hosts"]["h1"]["cloudfall_logging_receivers"])
    # receivers.json names each credential and holds neither value
    assert receivers_json is not None
    assert "crm.github-issues-token" in receivers_json
    assert "crm.wake-signing-key" in receivers_json
    for answer in answers:
        for sentinel in SENTINELS:
            assert sentinel not in answer
    # The stand-in sops keeps values in clear, so the store is the one place
    store = project / "secrets" / "production" / "application-receivers" / "crm.env"
    assert TOKEN in store.read_text(encoding="utf-8")
    assert SIGNING_KEY in store.read_text(encoding="utf-8")
    written = [
        path
        for path in project.rglob("*")
        if path.is_file() and "secrets" not in path.relative_to(project).parts
    ]
    assert project / "tmp" / "ansible-inventory.json" in written
    for path in written:
        text = path.read_text(encoding="utf-8", errors="replace")
        for sentinel in SENTINELS:
            assert sentinel not in text, path


# --- An owner id two kinds share (#806) -------------------------------------

SHARED_ID_RECEIVER = """  alerting:
    receivers:
      - id: pager
        match:
          severity: [critical]
        webhook:
          url: https://automation.example.com/hooks/operations
          signingSecret: smtp-password-operations-email
"""


def test_each_suggested_command_supplies_its_input_when_kinds_share_an_id(
    tmp_path: Path,
) -> None:
    # 806: the LoggingStack and an Application are both `operations`, each
    # needing smtp-password-operations-email; a bare `--owner operations`
    # was refused with secrets_owner_ambiguous
    project, environment = _project(tmp_path)
    add_application(project, "operations", SHARED_ID_RECEIVER)

    code, error, _ = _refusal(project, environment, "logging", "deploy", "--yes")

    assert code == 4
    assert error["context"]["code"] == "INPUT_REQUIRED"
    commands = {item["name"]: item["command"] for item in error["context"]["inputs"]}
    assert commands["smtp-password-operations-email"] == (
        "cloudfall secrets input smtp-password-operations-email "
        "--owner LoggingStack/operations"
    )
    assert commands["smtp-password-operations-email of operations"] == (
        "cloudfall secrets input smtp-password-operations-email "
        "--owner Application/operations"
    )
    for command in commands.values():
        program, *argv = command.split()
        assert program == "cloudfall"
        code, output = _run(
            project, environment, *argv, "--value-from-env", "CLOUDFALL_TEST_TOKEN"
        )
        assert "secrets_owner_ambiguous" not in output
        assert code == 0, output
    assert _answer(project, environment, "logging", "deploy")["missing"] == []


# --- The operator's route ---------------------------------------------------


def test_an_application_named_operator_may_not_declare_receivers(
    tmp_path: Path,
) -> None:
    # /v1/notify/operator is the bridge's own route, so an application with
    # that id and receivers would take the operator's notifications
    project, environment = _project(tmp_path)
    add_application(project, "operator")
    (project / "applications" / "operator.yaml").write_text(
        OPERATOR_ROUTE, encoding="utf-8"
    )

    code, output = _run(project, environment, "config", "validate")
    assert code == 0, output

    (project / "applications" / "operator.yaml").write_text(
        OPERATOR_ROUTE + RECEIVERS, encoding="utf-8"
    )
    code, error, _ = _refusal(project, environment, "config", "validate")

    assert error["code"] == "CONFIG_INVALID"
    assert error["context"]["code"] == "application_receivers_id_reserved"
