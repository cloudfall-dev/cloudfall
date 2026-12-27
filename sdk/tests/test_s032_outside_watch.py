"""S-032: the outside watch, its secret URL, the watchdog rule and its route."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import cast

import pytest
import yaml
from cloudfall.domain import OutsideWatchUrl, ResourceKind
from cloudfall.requirements import OUTSIDE_WATCH_URL_PATH
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from examples_project import copy_examples
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from receivers_project import declare_in_alerting, inventory_of, receivers_project
from test_logging_deploy import FAKE_PLAYBOOK as LOGGING_PLAYBOOK
from test_logging_deploy import FAKE_SOPS
from test_s015_whole_spec import RECORDING_PLAYBOOK

ROOT = Path(__file__).parents[2]
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_logging_backend"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
CLOUDFALL = Path(sys.executable).with_name("cloudfall")
ANSIBLE_PLAYBOOK = Path(sys.executable).with_name("ansible-playbook")
OUTSIDE_WATCH = """    outsideWatch:
      everySeconds: 300
"""
URL_FILE = "/etc/cloudfall/logging/outside-watch-url"
FIRST_URL = "https://hc-ping.example.com/first-check"
SECOND_URL = "https://hc-ping.example.com/second-check"
SENTINEL = "https://hc-ping.example.com/sentinel-outside-watch-s032-7"
SMTP = "synthetic-smtp-value"
STORE = Path("secrets") / "production" / "logging-stacks" / "operations.env"


def _project(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Copy the examples with an outside watch; put stand-ins on the path."""
    project = copy_examples(tmp_path / "project")
    declare_in_alerting(project, OUTSIDE_WATCH)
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
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
        "CLOUDFALL_TEST_SMTP": SMTP,
        "CLOUDFALL_TEST_RECORD": str(tmp_path / "record.json"),
        "CLOUDFALL_TEST_CALLS": str(tmp_path / "calls.jsonl"),
    }
    return project, environment


def _answer(project: Path, environment: dict[str, str], *argv: str) -> tuple[int, str]:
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


def _input(project: Path, environment: dict[str, str], name: str, value: str) -> str:
    code, answer = _answer(
        project,
        {**environment, "CLOUDFALL_TEST_VALUE": value},
        "secrets",
        "input",
        name,
        "--owner",
        "operations",
        "--value-from-env",
        "CLOUDFALL_TEST_VALUE",
    )
    assert code == 0, answer
    return answer


def _tree(project: Path) -> dict[str, bytes]:
    return {
        path.relative_to(project).as_posix(): path.read_bytes()
        for path in sorted(project.rglob("*"))
        if path.is_file()
    }


def _calls(tmp_path: Path) -> list[dict[str, object]]:
    calls = tmp_path / "calls.jsonl"
    if not calls.exists():
        return []
    return [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]


def _url_states(project: Path, environment: dict[str, str]) -> dict[str, list[object]]:
    code, answer = _answer(project, environment, "requirements", "show")
    assert code == 0, answer
    return {
        server["server"]: [
            (item["state"], item["owner"])
            for item in server["requirements"]
            if item["name"] == "outside-watch-url"
        ]
        for server in json.loads(answer)["data"]["servers"]
    }


def test_s032_3_requirements_show_lists_the_url_until_secrets_input(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    owner = {"kind": ResourceKind.LOGGING_STACK.value, "id": "operations"}

    assert _url_states(project, environment) == {
        "h1": [("needs-input", owner)],
        "h2": [],
    }
    _input(project, environment, "outside-watch-url", FIRST_URL)

    assert _url_states(project, environment) == {"h1": [("met", owner)], "h2": []}


def test_s032_3_a_missing_url_stops_the_deploy_with_input_required(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    _input(project, environment, "smtp-password-operations-email", SMTP)
    before = _tree(project)

    code, plan = _answer(project, environment, "logging", "deploy")
    assert code == 0, plan
    planned = json.loads(plan)["data"]["missing"]
    code, answer = _answer(project, environment, "logging", "deploy", "--yes")

    assert [item["name"] for item in planned] == ["outside-watch-url"]
    assert code == 4, answer
    error = json.loads(answer)["error"]
    assert error["context"]["code"] == "INPUT_REQUIRED"
    assert error["context"]["missing"] == ["outside-watch-url"]
    assert _calls(tmp_path) == []
    assert _tree(project) == before


def test_s032_3_a_stored_http_url_stops_the_deploy_naming_the_secret_only(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    _input(project, environment, "smtp-password-operations-email", SMTP)
    plain = "http://hc-ping.example.com/plain-http-check"
    _input(project, environment, "outside-watch-url", plain)
    before = _tree(project)

    code, answer = _answer(project, environment, "logging", "deploy", "--yes")

    error = json.loads(answer)["error"]
    assert (error["code"], error["context"]["code"]) == (
        "PRECONDITION",
        "outside_watch_url_invalid",
    )
    assert code != 0
    assert "outside-watch-url" in error["message"]
    assert plain not in answer
    assert _calls(tmp_path) == []
    assert _tree(project) == before


@pytest.mark.parametrize(
    "url",
    [
        "https:///no-host",
        "https://hc-ping.example.com:99999/check",
        "https://#",
    ],
)
def test_s032_3_a_url_without_a_readable_host_or_port_is_refused(url: str) -> None:
    with pytest.raises(ValueError, match="outside watch URL") as refused:
        OutsideWatchUrl(url)

    assert url not in str(refused.value)
    assert OutsideWatchUrl(FIRST_URL).value == FIRST_URL


def test_s032_3_a_url_with_basic_auth_credentials_is_accepted() -> None:
    url = "https://user:pw@hc-ping.example.com/check"

    assert OutsideWatchUrl(url).value == url


def _render(project: Path, template: str) -> dict[str, object]:
    """Render a backend template as the role does, from the rendered inventory."""
    rendered = render_ansible_inventory(inventory_of(project))
    hosts = rendered["all"]["children"]["cloudfall_servers"]["hosts"]  # type: ignore[index]
    assert isinstance(hosts, dict)
    variables = cast("dict[str, object]", hosts["h1"])
    environment = Environment(  # noqa: S701 - renders YAML, not HTML
        loader=FileSystemLoader(ROLE / "templates"),
        undefined=StrictUndefined,
        keep_trailing_newline=True,
        trim_blocks=True,
    )
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text("utf-8"))
    text = environment.get_template(template).render(
        {
            **defaults,
            **variables,
            "cloudfall_logging_backend_stack": variables["cloudfall_logging_backend"],
        }
    )
    return cast("dict[str, object]", yaml.safe_load(text))


def test_s032_6_the_rule_file_has_the_always_firing_watchdog(tmp_path: Path) -> None:
    project, _ = _project(tmp_path)

    rules = _render(project, "prometheus-rules.yaml.j2")
    groups = cast("list[dict[str, object]]", rules["groups"])

    (watchdog,) = [group for group in groups if group["name"] == "cloudfall-watchdog"]
    assert watchdog["rules"] == [
        {
            "alert": "cloudfall_watchdog",
            "expr": "vector(1)",
            "labels": {
                "environment": "production",
                "severity": "none",
                "cloudfall_rule": "watchdog",
            },
            "annotations": {
                "summary": "The alerting stack is evaluating rules and sending alerts"
            },
        }
    ]


def _with_bridge(tmp_path: Path, *, outside_watch: bool) -> Path:
    project = receivers_project(tmp_path / ("watched" if outside_watch else "plain"))
    if outside_watch:
        declare_in_alerting(project, OUTSIDE_WATCH)
    return project


@pytest.mark.parametrize("bridged", [False, True], ids=["alone", "with-bridge"])
def test_s032_6_the_watchdog_goes_first_and_only_to_the_outside_watch(
    tmp_path: Path,
    bridged: bool,  # noqa: FBT001 - a parametrized case
) -> None:
    if bridged:
        project = _with_bridge(tmp_path, outside_watch=True)
        without = _render(
            _with_bridge(tmp_path, outside_watch=False), "alertmanager.yaml.j2"
        )
    else:
        project, _ = _project(tmp_path)
        without = _render(copy_examples(tmp_path / "plain"), "alertmanager.yaml.j2")

    config = _render(project, "alertmanager.yaml.j2")

    route = cast("dict[str, object]", config["route"])
    routes = cast("list[dict[str, object]]", route["routes"])
    assert routes[0] == {
        "receiver": "cloudfall-outside-watch",
        "matchers": ['alertname="cloudfall_watchdog"', 'cloudfall_rule="watchdog"'],
        "group_wait": "0s",
        "group_interval": "300s",
        # Shorter than group_interval: equal, Alertmanager left out every
        # second call, 600 seconds apart (seen live, #747)
        "repeat_interval": "150s",
    }
    assert "continue" not in routes[0]
    receivers = cast("list[dict[str, object]]", config["receivers"])
    assert receivers[-1] == {
        "name": "cloudfall-outside-watch",
        "webhook_configs": [{"url_file": URL_FILE, "send_resolved": False}],
    }
    assert OUTSIDE_WATCH_URL_PATH.value == URL_FILE
    # Every other route and receiver stays as it was without the outside watch
    without_route = cast("dict[str, object]", without["route"])
    assert routes[1:] == without_route.get("routes", [])
    assert {key: value for key, value in route.items() if key != "routes"} == {
        key: value for key, value in without_route.items() if key != "routes"
    }
    assert receivers[:-1] == without["receivers"]


def _delivered(call: dict[str, object]) -> list[dict[str, object]]:
    argv = cast("list[str]", call["argv"])
    extra = json.loads(argv[argv.index("--extra-vars") + 1])
    return [
        item
        for files in extra["cloudfall_logging_delivered_files"].values()
        for item in files
    ]


def _staged_url(tmp_path: Path) -> tuple[dict[str, object], str]:
    """Return the URL's one delivery in logging.yml's call, and its staged value."""
    (call,) = [
        call
        for call in _calls(tmp_path)
        if cast("list[str]", call["argv"])[-1].endswith("logging.yml")
    ]
    (item,) = [item for item in _delivered(call) if item["path"] == URL_FILE]
    record = json.loads((tmp_path / "record.json").read_text(encoding="utf-8"))
    return item, record["files"][f"h1:{URL_FILE}"]["value"]


def test_s032_6_deploy_stages_the_url_once_for_alertmanager_and_replaces_it(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    _input(project, environment, "smtp-password-operations-email", SMTP)
    _input(project, environment, "outside-watch-url", FIRST_URL)

    code, answer = _answer(project, environment, "logging", "deploy", "--yes")
    assert code == 0, answer
    item, value = _staged_url(tmp_path)

    # Outside secret_files: its own role, 0640 root:prometheus, replacing
    assert {key: item[key] for key in ("role", "mode", "group", "force")} == {
        "role": "outside-watch",
        "mode": "0640",
        "group": "prometheus",
        "force": True,
    }
    assert value == FIRST_URL
    assert not Path(cast("str", item["source"])).exists()

    # A person stores another URL: the stand-in sops keeps values in clear
    store = project / STORE
    store.write_text(
        "".join(
            f"{line}\n"
            for line in store.read_text(encoding="utf-8").splitlines()
            if not line.startswith("OUTSIDE_WATCH_URL=")
        ),
        encoding="utf-8",
    )
    _input(project, environment, "outside-watch-url", SECOND_URL)
    (tmp_path / "calls.jsonl").unlink()

    code, answer = _answer(project, environment, "logging", "deploy", "--yes")
    assert code == 0, answer
    item, value = _staged_url(tmp_path)

    assert (value, item["force"]) == (SECOND_URL, True)


def _tasks() -> list[dict[str, object]]:
    return cast(
        "list[dict[str, object]]",
        yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")),
    )


def test_s032_6_the_role_replaces_the_url_file_and_restarts_alertmanager() -> None:
    tasks = _tasks()
    names = [task["name"] for task in tasks]

    delivery = tasks[names.index("Deliver the outside watch's URL for Alertmanager")]
    copy = cast("dict[str, object]", delivery["ansible.builtin.copy"])

    assert {key: copy[key] for key in ("owner", "group", "mode", "force")} == {
        "owner": "root",
        "group": "prometheus",
        "mode": "0640",
        "force": True,
    }
    assert "selectattr('role', 'equalto', 'outside-watch')" in str(delivery["loop"])
    assert delivery["no_log"] is True
    assert delivery["notify"] == "Restart Alertmanager"
    handlers = yaml.safe_load(
        (ROLE / "handlers" / "main.yml").read_text(encoding="utf-8")
    )
    assert "Restart Alertmanager" in [handler["name"] for handler in handlers]
    # The common delivery never takes it: it delivers its own role's files only
    common = (
        ROLE.parent / "cloudfall_logging_common" / "tasks" / "deliver.yml"
    ).read_text(encoding="utf-8")
    assert "selectattr('role', 'equalto', cloudfall_logging_common_role)" in common
    # The group exists before the file is delivered, and the file before the
    # configuration that names it
    group = next(
        index
        for index, task in enumerate(tasks)
        if cast("dict[str, object]", task.get("ansible.builtin.group", {})).get("name")
        == "prometheus"
    )
    configuration = names.index(
        "Install declared Alertmanager configuration before package configuration"
    )
    assert group < names.index(delivery["name"]) < configuration


def _gate(tmp_path: Path, candidate: str, alerting: dict[str, object]) -> str:
    """Run the role's Alertmanager version gate alone, as the role runs it."""
    tasks = (ROLE / "tasks" / "main.yml").read_text(encoding="utf-8")
    start = tasks.index("- name: Require Alertmanager 0.26 or later")
    end = tasks.index("\n\n", start)
    (check,) = yaml.safe_load(tasks[start:end])
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "cloudfall_logging_backend_stack": {"alerting": alerting},
                        "cloudfall_logging_backend_alertmanager_policy": {
                            "stdout": (
                                "prometheus-alertmanager:\n"
                                "  Installed: (none)\n"
                                f"  Candidate: {candidate}\n"
                            )
                        },
                    },
                    "tasks": [check],
                }
            ]
        ),
        encoding="utf-8",
    )
    done = subprocess.run(  # noqa: S603 - the venv's ansible-playbook
        [
            str(ANSIBLE_PLAYBOOK),
            "--inventory",
            "localhost,",
            "--connection",
            "local",
            str(playbook),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    return f"{done.returncode}\n{done.stdout}"


def test_s032_6_alertmanager_older_than_0_26_stops_the_role_first(
    tmp_path: Path,
) -> None:
    alertmanager = {"listenAddress": "127.0.0.1", "port": 9093}
    watched = {"alertmanager": alertmanager, "outsideWatch": {"everySeconds": 300}}

    old = _gate(tmp_path, "0.25.0-3", watched)
    new = _gate(tmp_path, "0.26.0-1", watched)
    unwatched = _gate(tmp_path, "0.25.0-3", {"alertmanager": alertmanager})

    assert old.startswith("2\n"), old
    assert "the outside watch needs Alertmanager 0.26 or later" in old
    assert new.startswith("0\n"), new
    assert unwatched.startswith("0\n")
    assert "skipping: [localhost]" in unwatched
    names = [task["name"] for task in _tasks()]
    gate = next(
        index
        for index, name in enumerate(names)
        if str(name).startswith("Require Alertmanager 0.26 or later")
    )
    assert gate < names.index("Deliver the outside watch's URL for Alertmanager")
    assert gate < names.index(
        "Install declared Alertmanager configuration before package configuration"
    )


def test_s032_7_the_url_reaches_no_argv_inventory_configuration_answer_or_record(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    answers = [
        _input(project, environment, "smtp-password-operations-email", SMTP),
        _input(project, environment, "outside-watch-url", SENTINEL),
    ]
    observed = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observed)

    for argv in (
        ("requirements", "show"),
        ("logging", "deploy"),
        ("logging", "deploy", "--yes"),
        ("audit", "--observed", str(observed)),
    ):
        code, answer = _answer(project, environment, *argv)
        # audit answers with its compliance; the others succeed
        assert code == 0 or argv[0] == "audit", (argv, answer)
        assert json.loads(answer)["meta"], argv
        answers.append(answer)

    calls = _calls(tmp_path)
    playbooks = {Path(cast("list[str]", call["argv"])[-1]).name for call in calls}
    assert "logging.yml" in playbooks
    for call in calls:
        assert SENTINEL not in " ".join(cast("list[str]", call["argv"]))
        assert call["inventory"] is not None
        assert SENTINEL not in cast("str", call["inventory"])
    for answer in answers:
        assert SENTINEL not in answer
    # The URL did reach the run, through a staged file only, since removed
    item, value = _staged_url(tmp_path)
    assert value == SENTINEL
    assert not Path(cast("str", item["source"])).exists()
    # The rendered configuration names the file, never the URL
    configuration = json.dumps(_render(project, "alertmanager.yaml.j2"))
    assert URL_FILE in configuration
    assert SENTINEL not in configuration
    # The stand-in sops keeps values in clear, so the store is the one place
    assert SENTINEL in (project / STORE).read_text(encoding="utf-8")
    written = [
        path
        for path in project.rglob("*")
        if path.is_file() and "secrets" not in path.relative_to(project).parts
    ]
    assert project / "tmp" / "ansible-inventory.json" in written
    for path in [*written, *observed.rglob("*.json")]:
        assert SENTINEL not in path.read_text(encoding="utf-8", errors="replace"), path
