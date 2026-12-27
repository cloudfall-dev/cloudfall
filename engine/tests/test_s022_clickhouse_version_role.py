"""The ``cloudfall_clickhouse`` role's rolling change of version (S-022, #576).

A live change needs three Debian 13 hosts with two ClickHouse builds, so the
role's decisions are evaluated by ``ansible-playbook`` with the role's own
filters, its refusals run for real, and the health gates of each server's
turn run against the stand-in ``clickhouse-client``. What only live hosts
prove (the packages going from one build to the next, an insert loop that
retries on the other replica and loses no row) is listed in the pull request
as unverified.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from clickhouse_client import fresh_state, write_client
from test_s022_clickhouse_pair_role import (
    ROLE,
    _defaults,
    _service,
    _task,
    _tasks,
    _template,
    _variables,
)

if TYPE_CHECKING:
    from pathlib import Path
    from types import ModuleType

requires_ansible = pytest.mark.skipif(
    shutil.which("ansible-playbook") is None, reason="ansible-playbook is not on PATH"
)
OLD = "26.8.36.1"
NEW = "26.8.37.168"
NEXT_SERIES = "27.3.1.1"
# A build of the series that left the shipped table (#841), still installed
RETIRED_SERIES = "26.3.12.1"
BEFORE_RETIRED = "25.8.33.6"
# The table once the next LTS series joins it: a change between two accepted
# series is proved on it, whatever the shipped table holds
TWO_SERIES = ["26.8", "27.3"]
SERVERS = ("h1", "h2", "h3")
STEP = "Change the version of {{ cloudfall_clickhouse_version_server }}"
RUNNING_READ = "Read the build every server of the service runs"
KEEPER_READ = "Read the build the third voter's Keeper runs"
# The executable of the third voter's Keeper process as the kernel links it:
# the installed file, or the one a package install replaced since it started
KEEPER = "/usr/bin/clickhouse-keeper"
REPLACED = f"{KEEPER} (deleted)"


def _load() -> ModuleType:
    path = ROLE / "filter_plugins" / "clickhouse_version.py"
    spec = importlib.util.spec_from_file_location("clickhouse_version", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


VERSION = _load()
ACCEPTED = cast("list[str]", _defaults()["cloudfall_clickhouse_supported_series"])
RETIRED = cast("list[str]", _defaults()["cloudfall_clickhouse_retired_series"])
ONE: dict[str, object] = {"replicas": ["h1"], "keeper": {"servers": ["h1"]}}


def _installed(version: str) -> dict[str, object]:
    """Return what the role registers from ``dpkg-query`` for ``version``."""
    if not version:
        return {"rc": 1, "stdout": ""}
    return {"rc": 0, "stdout": f"installed|{version}"}


def _packages(versions: dict[str, str | None]) -> dict[str, object]:
    """Return the home's looped package read; ``None`` is an unreachable server."""
    return {
        "results": [
            {"item": server, "unreachable": True}
            if version is None
            else {"item": server, **_installed(version)}
            for server, version in versions.items()
        ]
    }


def _voter_runs(executable: str) -> dict[str, object]:
    """Return what the role registers from the third voter's Keeper process."""
    return {"results": [{"item": "h3", "rc": 0, "stdout": executable}]}


def _keeper_reader(directory: Path, executable: str) -> Path:
    """Write a stand-in of the voter's process read that prints ``executable``."""
    directory.mkdir(parents=True, exist_ok=True)
    reader = directory / "keeper-running"
    reader.write_text(f"#!{sys.executable}\nprint({executable!r})\n", encoding="utf-8")
    reader.chmod(0o755)
    return reader


def _play(
    tmp_path: Path,
    tasks: list[dict[str, Any]],
    variables: dict[str, object],
    *,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run ``tasks`` as ``cloudfall_server_id`` of an inventory of h1 to h3.

    Every host is this machine, so a task delegated to a server runs here.
    """
    tmp_path.mkdir(parents=True, exist_ok=True)
    inventory = tmp_path / "inventory.yml"
    inventory.write_text(
        yaml.safe_dump(
            {
                "all": {
                    "hosts": {
                        server: {
                            "ansible_connection": "local",
                            "ansible_python_interpreter": sys.executable,
                        }
                        for server in SERVERS
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    play = [
        {
            "name": "Replay version tasks of cloudfall_clickhouse",
            "hosts": str(variables.get("cloudfall_server_id", "h1")),
            "gather_facts": False,
            "vars": {
                **_defaults(),
                "cloudfall_server_id": "h1",
                "cloudfall_clickhouse_service": _service(),
                **variables,
            },
            "tasks": tasks,
        }
    ]
    playbook = tmp_path / "version-play.yml"
    playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
    binary = shutil.which("ansible-playbook")
    assert binary is not None
    return subprocess.run(  # noqa: S603 - fixed binary and arguments.
        [
            binary,
            *(["--check"] if check else []),
            "--inventory",
            str(inventory),
            str(playbook),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env={**os.environ, "ANSIBLE_FILTER_PLUGINS": str(ROLE / "filter_plugins")},
    )


def _evaluate(
    tmp_path: Path, expressions: dict[str, str], variables: dict[str, object]
) -> dict[str, object]:
    """Evaluate each expression on the server by ``ansible-playbook``."""
    out = tmp_path / "out"
    out.mkdir(parents=True)
    tasks = [
        {
            "name": f"Evaluate {name}",
            "ansible.builtin.copy": {
                "content": "{{ (" + expression + ") | to_json }}",
                "dest": str(out / f"{name}.json"),
                "mode": "0600",
            },
        }
        for name, expression in expressions.items()
    ]
    done = _play(tmp_path, tasks, variables)
    assert done.returncode == 0, done.stdout + done.stderr
    return {
        name: json.loads((out / f"{name}.json").read_text("utf-8"))
        for name in expressions
    }


def _step() -> dict[str, Any]:
    return _task(STEP, _tasks("version_server.yml"))


def _plain(name: str) -> list[dict[str, Any]]:
    """Return a task file as plain YAML, to write into a play."""
    tasks = yaml.safe_load((ROLE / "tasks" / name).read_text("utf-8"))
    assert isinstance(tasks, list)
    return cast("list[dict[str, Any]]", tasks)


# proves: S-022-13
@requires_ansible
def test_s022_13_the_voter_changes_first_then_the_other_replica_and_the_home_last(
    tmp_path: Path,
) -> None:
    order = {"order": "cloudfall_clickhouse_version_order"}
    found = _evaluate(tmp_path / "h1", order, {})
    assert found["order"] == ["h3", "h2", "h1"]
    # The home is spec.server wherever it is declared, not inventory order
    home = _service()
    home["server"] = "h2"
    found = _evaluate(
        tmp_path / "h2",
        order,
        {"cloudfall_server_id": "h2", "cloudfall_clickhouse_service": home},
    )
    assert found["order"] == ["h3", "h1", "h2"]
    # One replica is its own only step: a short stop of the service
    found = _evaluate(
        tmp_path / "one", order, {"cloudfall_clickhouse_service": _service(**ONE)}
    )
    assert found["order"] == ["h1"]
    # One at a time: each server's turn is delegated to it, in that order
    loop = _task(
        "Change the version of each server, the voter first and the home last",
        _tasks("version.yml"),
    )
    assert loop["ansible.builtin.include_tasks"] == "version_server.yml"
    assert loop["loop"] == "{{ cloudfall_clickhouse_version_order }}"
    assert loop["loop_control"]["loop_var"] == "cloudfall_clickhouse_version_server"
    assert _step()["delegate_to"] == "{{ cloudfall_clickhouse_version_server }}"
    read = _tasks("version_server.yml")[0]
    assert read["delegate_to"] == "{{ cloudfall_clickhouse_version_server }}"
    assert read["changed_when"] is False
    assert read["check_mode"] is False


# proves: S-022-13
def test_s022_13_a_server_stops_only_once_the_other_replica_is_healthy(
    tmp_path: Path,
) -> None:
    step = _step()
    assert [task["name"] for task in step["block"]] == [
        "Wait until the other replica is healthy before the server stops",
        "Install the declared packages under a released hold",
        "Restart the server with the declared version",
        "Wait until the replica answers with the declared version",
        "Wait until the third voter's Keeper listens again",
        "Wait until every replica is healthy before the next server",
    ]
    tasks = {task["name"]: task for task in step["block"]}
    before = tasks["Wait until the other replica is healthy before the server stops"]
    after = tasks["Wait until every replica is healthy before the next server"]
    for gate in (before, after):
        assert gate["delegate_to"] == "{{ item }}"
        assert gate["ansible.builtin.command"]["argv"][-1] == (
            "{{ cloudfall_clickhouse_unhealthy_query }}"
        )
        assert "stdout | trim == ''" in gate["until"]
    assert before["loop"] == "{{ cloudfall_clickhouse_step_others }}"
    assert after["loop"] == "{{ cloudfall_clickhouse_step_running }}"
    variables = _variables(tmp_path, cloudfall_clickhouse_version_servers=list(SERVERS))
    for server, others in (("h3", ["h1", "h2"]), ("h2", ["h1"]), ("h1", ["h2"])):
        scope = {**variables, "cloudfall_clickhouse_version_server": server}
        scope["cloudfall_clickhouse_step_running"] = _template(
            step["vars"]["cloudfall_clickhouse_step_running"], scope
        )
        assert scope["cloudfall_clickhouse_step_running"] == ["h1", "h2"]
        assert _template(step["vars"]["cloudfall_clickhouse_step_others"], scope) == (
            others
        )
    # One replica has no other: nothing to wait for before its short stop
    one = _variables(
        tmp_path,
        service=_service(**ONE),
        cloudfall_clickhouse_version_servers=["h1"],
    )
    scope = {**one, "cloudfall_clickhouse_version_server": "h1"}
    scope["cloudfall_clickhouse_step_running"] = _template(
        step["vars"]["cloudfall_clickhouse_step_running"], scope
    )
    assert _template(step["vars"]["cloudfall_clickhouse_step_others"], scope) == []
    # A replica answers with the new build before the next server stops
    answer = tasks["Wait until the replica answers with the declared version"]
    assert answer["ansible.builtin.command"]["argv"][-1] == "SELECT version()"
    assert "cloudfall_clickhouse_service.clickhouse.version" in answer["until"]


# proves: S-022-13
@requires_ansible
def test_s022_13_the_other_replica_must_be_healthy_before_and_after(
    tmp_path: Path,
) -> None:
    """Run the step's health gates against the stand-in on every host."""
    state = fresh_state()
    state["replicas"] = [
        {
            "database": "events",
            "table": "page_views",
            "is_readonly": True,
            "absolute_delay": 0,
            "queue_size": 0,
            "queue_age": 0,
        }
    ]
    client, state_path, log = write_client(tmp_path / "replica", state)
    config = tmp_path / "replica" / "cloudfall-client.xml"
    config.write_text("<config/>\n", encoding="utf-8")
    step = _task(STEP, _plain("version_server.yml"))
    gates = [
        {**task, "vars": step["vars"]}
        for task in step["block"]
        if task["name"].startswith("Wait until") and "healthy" in task["name"]
    ]
    variables: dict[str, object] = {
        "cloudfall_clickhouse_version_server": "h2",
        "cloudfall_clickhouse_client": str(client),
        "cloudfall_clickhouse_client_config_path": str(config),
        "cloudfall_clickhouse_healthy_retries": 1,
        "cloudfall_clickhouse_healthy_delay": 0,
        "cloudfall_clickhouse_service_packages": _packages(dict.fromkeys(SERVERS, OLD)),
    }

    done = _play(tmp_path / "readonly", gates, variables)

    # A read-only table on the other replica stops the turn before the stop
    assert done.returncode != 0
    assert "page_views" in done.stdout
    assert "Wait until every replica is healthy" not in done.stdout
    state = json.loads(state_path.read_text("utf-8"))
    state["replicas"][0]["is_readonly"] = False
    state_path.write_text(json.dumps(state), encoding="utf-8")
    log.write_text("", encoding="utf-8")

    done = _play(tmp_path / "healthy", gates, variables)

    assert done.returncode == 0, done.stdout + done.stderr
    queried = [json.loads(line) for line in log.read_text("utf-8").splitlines() if line]
    # Before: h1 alone, the replica that is not restarted; after: h1 and h2
    assert len([call for call in queried if "system.replicas" in call[-1]]) == 3


# proves: S-022-13
@requires_ansible
def test_s022_13_a_replica_with_no_package_yet_is_not_waited_for(
    tmp_path: Path,
) -> None:
    """A pair grown in the same converge: h2 installs on its own turn."""
    client, _, log = write_client(tmp_path / "replica", fresh_state())
    config = tmp_path / "replica" / "cloudfall-client.xml"
    config.write_text("<config/>\n", encoding="utf-8")
    step = _task(STEP, _plain("version_server.yml"))
    gates = [
        {**task, "vars": step["vars"]}
        for task in step["block"]
        if task["name"].startswith("Wait until") and "healthy" in task["name"]
    ]

    done = _play(
        tmp_path / "play",
        gates,
        {
            "cloudfall_clickhouse_version_server": "h1",
            "cloudfall_clickhouse_client": str(client),
            "cloudfall_clickhouse_client_config_path": str(config),
            "cloudfall_clickhouse_healthy_retries": 1,
            "cloudfall_clickhouse_healthy_delay": 0,
            "cloudfall_clickhouse_service_packages": _packages(
                {"h3": "", "h2": "", "h1": OLD}
            ),
        },
    )

    assert done.returncode == 0, done.stdout + done.stderr
    queried = [json.loads(line) for line in log.read_text("utf-8").splitlines() if line]
    # h2 runs no server yet: only h1, after its own restart, is read
    assert len([call for call in queried if "system.replicas" in call[-1]]) == 1


# proves: S-022-13
def test_s022_13_the_packages_are_released_installed_and_held_again(
    tmp_path: Path,
) -> None:
    step = _step()
    held = {task["name"]: task for task in step["block"]}[
        "Install the declared packages under a released hold"
    ]
    tasks = {task["name"]: task for task in held["block"]}
    # The packages are held again even when the install fails
    assert [task["name"] for task in held["always"]] == [
        "Hold the ClickHouse packages again"
    ]
    tasks |= {task["name"]: task for task in held["always"]}
    release = tasks["Release the hold of the ClickHouse packages"]
    assert release["ansible.builtin.dpkg_selections"]["selection"] == "install"
    hold = tasks["Hold the ClickHouse packages again"]
    assert hold["ansible.builtin.dpkg_selections"]["selection"] == "hold"
    install = tasks["Install the declared ClickHouse packages"]["ansible.builtin.apt"]
    # Nothing starts during the install; the restart below is the only one
    assert install["policy_rc_d"] == 101
    variables = _variables(tmp_path)
    for server, packages, unit in (
        ("h3", ["clickhouse-keeper"], "clickhouse-keeper.service"),
        (
            "h2",
            ["clickhouse-common-static", "clickhouse-client", "clickhouse-server"],
            "clickhouse-server.service",
        ),
    ):
        scope = {**variables, "cloudfall_clickhouse_version_server": server}
        # Each of the turn's variables in the order they name each other
        for name in (
            "cloudfall_clickhouse_step_replica",
            "cloudfall_clickhouse_step_packages",
            "cloudfall_clickhouse_step_unit",
        ):
            scope[name] = _template(step["vars"][name], scope)
        # The third voter changes its Keeper package alone
        assert _template(install["name"], scope) == [
            f"{package}={NEW}" for package in packages
        ]
        restart = {task["name"]: task for task in step["block"]}[
            "Restart the server with the declared version"
        ]
        assert _template(restart["ansible.builtin.systemd_service"]["name"], scope) == (
            unit
        )
    # Only a server whose package is not the declared one changes, or one
    # that still runs another build than the declared one
    assert step["when"] == [
        "cloudfall_clickhouse_step_version | length > 0",
        (
            "cloudfall_clickhouse_step_version != cloudfall_clickhouse_package_version"
            " or cloudfall_clickhouse_version_server"
            " in cloudfall_clickhouse_version_behind"
        ),
    ]
    # Its packages change only when they are not the declared ones
    assert held["when"] == (
        "cloudfall_clickhouse_step_version != cloudfall_clickhouse_package_version"
    )


# proves: S-022-13
@pytest.mark.parametrize(
    ("server", "versions", "due"),
    [
        pytest.param("h1", dict.fromkeys(SERVERS, NEW), False, id="nothing to change"),
        pytest.param(
            "h1", {"h3": NEW, "h2": NEW, "h1": OLD}, True, id="the home's package"
        ),
        pytest.param(
            "h1", {"h3": OLD, "h2": NEW, "h1": NEW}, True, id="the voter's package"
        ),
        pytest.param("h1", {"h3": "", "h2": NEW, "h1": NEW}, False, id="a new server"),
        # The other servers change from the home, which runs first
        pytest.param("h2", {}, False, id="not the home"),
    ],
)
@requires_ansible
def test_s022_13_the_change_is_due_only_on_the_home_and_only_once(
    tmp_path: Path, server: str, versions: dict[str, str], *, due: bool
) -> None:
    found = _evaluate(
        tmp_path,
        {"due": "cloudfall_clickhouse_version_change | bool"},
        {
            "cloudfall_server_id": server,
            "cloudfall_clickhouse_service_packages": _packages(dict(versions)),
        },
    )
    assert found["due"] is due


# proves: S-022-4
# proves: S-022-13
@requires_ansible
def test_s022_13_one_replica_at_its_version_changes_nothing(tmp_path: Path) -> None:
    found = _evaluate(
        tmp_path,
        {
            "due": "cloudfall_clickhouse_version_change | bool",
            "refused": "cloudfall_clickhouse_version_refused",
        },
        {
            "cloudfall_clickhouse_service": _service(**ONE),
            "cloudfall_clickhouse_service_packages": _packages({"h1": NEW}),
        },
    )
    assert found == {"due": False, "refused": ""}
    # The read every converge makes on the home changes nothing
    read = _task(
        "Read the installed ClickHouse package of every server of the service",
        _tasks("main.yml"),
    )
    assert read["changed_when"] is False
    assert read["check_mode"] is False
    assert read["when"] == "cloudfall_clickhouse_home | bool"


# proves: S-022-13
@pytest.mark.parametrize(
    ("voter", "replicas", "ok"),
    [
        pytest.param(NEW, {"h1": NEW, "h2": NEW}, True, id="every server"),
        pytest.param(OLD, {"h1": NEW, "h2": NEW}, False, id="the voter behind"),
        pytest.param(NEW, {"h1": NEW, "h2": OLD}, False, id="a replica behind"),
    ],
)
@requires_ansible
def test_s022_13_every_server_reports_the_new_version(
    tmp_path: Path, voter: str, replicas: dict[str, str], *, ok: bool
) -> None:
    require = _task(
        "Require the declared version on every server", _plain("version.yml")
    )
    done = _play(
        tmp_path,
        [require],
        {
            "cloudfall_clickhouse_replica_versions": {
                "results": [
                    {"item": server, "rc": 0, "stdout": f"{version}\n"}
                    for server, version in replicas.items()
                ]
            },
            "cloudfall_clickhouse_voter_versions": {
                "results": [{"item": "h3", **_installed(voter)}]
            },
            "cloudfall_clickhouse_voter_running": _voter_runs(KEEPER),
            "cloudfall_clickhouse_service_packages": _packages(
                dict.fromkeys(SERVERS, OLD)
            ),
        },
    )
    assert (done.returncode == 0) is ok, done.stdout + done.stderr


# proves: S-022-13
@pytest.mark.parametrize(("reported", "ok"), [(NEW, True), (OLD, False)])
@requires_ansible
def test_s022_13_the_role_reads_each_replicas_version_from_the_stand_in(
    tmp_path: Path, reported: str, *, ok: bool
) -> None:
    """Run the role's version reads against the stand-in, not only render them."""
    client, _, log = write_client(tmp_path / "replica", fresh_state(reported))
    config = tmp_path / "replica" / "cloudfall-client.xml"
    config.write_text("<config/>\n", encoding="utf-8")
    version = _plain("version.yml")
    step = _task(STEP, _plain("version_server.yml"))
    answer = {
        **_task(
            "Wait until the replica answers with the declared version", step["block"]
        ),
        "vars": step["vars"],
        "retries": 0,
    }
    tasks = [
        *([answer] if ok else []),
        _task("Read the version every replica reports", version),
        _task("Require the declared version on every server", version),
    ]

    done = _play(
        tmp_path / "play",
        tasks,
        {
            "cloudfall_clickhouse_version_server": "h2",
            "cloudfall_clickhouse_client": str(client),
            "cloudfall_clickhouse_client_config_path": str(config),
            "cloudfall_clickhouse_voter_versions": {
                "results": [{"item": "h3", **_installed(NEW)}]
            },
            "cloudfall_clickhouse_voter_running": _voter_runs(KEEPER),
            "cloudfall_clickhouse_service_packages": _packages(
                dict.fromkeys(SERVERS, OLD)
            ),
        },
    )

    assert (done.returncode == 0) is ok, done.stdout + done.stderr
    queried = [json.loads(line) for line in log.read_text("utf-8").splitlines() if line]
    # The turn's answer, then one read for each of the two replicas
    assert [call[-1] for call in queried] == ["SELECT version()"] * (3 if ok else 2)


# proves: S-022-13
@requires_ansible
def test_s022_13_a_server_with_no_package_yet_is_not_read_after_the_change(
    tmp_path: Path,
) -> None:
    """A pair grown in the same converge: h2 and h3 install on their own turn."""
    client, _, log = write_client(tmp_path / "replica", fresh_state(NEW))
    config = tmp_path / "replica" / "cloudfall-client.xml"
    config.write_text("<config/>\n", encoding="utf-8")
    version = _plain("version.yml")
    tasks = [
        _task("Read the version every replica reports", version),
        _task("Read the Keeper package of the third voter", version),
        _task(KEEPER_READ, version),
        _task("Require the declared version on every server", version),
    ]

    done = _play(
        tmp_path / "play",
        tasks,
        {
            "cloudfall_clickhouse_client": str(client),
            "cloudfall_clickhouse_client_config_path": str(config),
            "cloudfall_clickhouse_service_packages": _packages(
                {"h3": "", "h2": "", "h1": OLD}
            ),
        },
    )

    assert done.returncode == 0, done.stdout + done.stderr
    queried = [json.loads(line) for line in log.read_text("utf-8").splitlines() if line]
    assert [call[-1] for call in queried] == ["SELECT version()"]


# proves: S-022-4
# proves: S-022-13
@pytest.mark.parametrize(
    ("replicas", "voter", "behind"),
    [
        pytest.param(OLD, KEEPER, ["h1", "h2"], id="a replica left on its old build"),
        pytest.param(NEW, REPLACED, ["h3"], id="the voter left on its old Keeper"),
        pytest.param(NEW, KEEPER, [], id="every server runs the declared build"),
        pytest.param(None, "", [], id="no server running"),
    ],
)
@requires_ansible
def test_s022_13_an_interrupted_turn_makes_the_change_due_again(
    tmp_path: Path, replicas: str | None, voter: str, behind: list[str]
) -> None:
    """Run 1 installed every new package and stopped before a server restarted."""
    client, _, log = write_client(tmp_path / "replica", fresh_state(replicas or NEW))
    config = tmp_path / "replica" / "cloudfall-client.xml"
    if replicas is not None:
        config.write_text("<config/>\n", encoding="utf-8")
    reader = _keeper_reader(tmp_path / "voter", voter)
    out = tmp_path / "out"
    out.mkdir()
    read = _task(RUNNING_READ, _plain("main.yml"))
    decided = (
        "{{ {'due': cloudfall_clickhouse_version_change | bool,"
        " 'behind': cloudfall_clickhouse_version_behind} | to_json }}"
    )
    tasks = [
        read,
        {
            "name": "Write what the home decided",
            "ansible.builtin.copy": {
                "content": decided,
                "dest": str(out / "decided.json"),
                "mode": "0600",
            },
        },
    ]

    done = _play(
        tmp_path / "play",
        tasks,
        {
            "cloudfall_clickhouse_client": str(client),
            "cloudfall_clickhouse_client_config_path": str(config),
            "cloudfall_clickhouse_keeper_running_command": [str(reader)],
            "cloudfall_clickhouse_service_packages": _packages(
                dict.fromkeys(SERVERS, NEW)
            ),
        },
    )

    assert done.returncode == 0, done.stdout + done.stderr
    found = json.loads((out / "decided.json").read_text("utf-8"))
    # A build left running after its package changed makes the change due,
    # and a service that runs its declared version changes nothing
    assert found == {"due": bool(behind), "behind": behind}
    queried = [json.loads(line) for line in log.read_text("utf-8").splitlines() if line]
    # Each replica is asked the build its server runs
    assert [call[-1] for call in queried] == ["SELECT version()"] * 2
    # Read before any host changes, on the home alone, changing nothing
    assert read["changed_when"] is False
    assert read["check_mode"] is False
    assert read["ignore_unreachable"] is True
    assert read["when"] == "cloudfall_clickhouse_home | bool"
    names = [task["name"] for task in _tasks("main.yml")]
    assert names.index(RUNNING_READ) < names.index(
        "Refuse a version change a server of the service can't make"
    )


# proves: S-022-13
@pytest.mark.parametrize(
    ("server", "turn"),
    [
        pytest.param("h3", True, id="the voter's Keeper"),
        pytest.param("h2", True, id="the other replica's server"),
        pytest.param("h1", False, id="the home, on the declared build"),
    ],
)
@requires_ansible
def test_s022_13_a_server_still_on_its_old_build_takes_its_turn_again(
    tmp_path: Path, server: str, *, turn: bool
) -> None:
    """Every package is new; h3's Keeper and h2's server still run the old build."""
    step = _task(STEP, _plain("version_server.yml"))
    held = _task("Install the declared packages under a released hold", step["block"])
    out = tmp_path / "out"
    out.mkdir()
    tasks = [
        {
            "name": name,
            "vars": step["vars"],
            "when": when,
            "ansible.builtin.copy": {
                "content": name,
                "dest": str(out / name),
                "mode": "0600",
            },
        }
        for name, when in (
            ("turn", step["when"]),
            ("packages", [*step["when"], held["when"]]),
        )
    ]

    done = _play(
        tmp_path / "play",
        tasks,
        {
            "cloudfall_clickhouse_version_server": server,
            "cloudfall_clickhouse_step_installed": _installed(NEW),
            "cloudfall_clickhouse_service_packages": _packages(
                dict.fromkeys(SERVERS, NEW)
            ),
            "cloudfall_clickhouse_service_running": {
                "results": [
                    {"item": "h3", "rc": 0, "stdout": f"{REPLACED}\n"},
                    {"item": "h2", "rc": 0, "stdout": f"{OLD}\n"},
                    {"item": "h1", "rc": 0, "stdout": f"{NEW}\n"},
                ]
            },
        },
    )

    assert done.returncode == 0, done.stdout + done.stderr
    # The turn restarts the server inside its health gates
    assert (out / "turn").exists() is turn
    # Its packages are the declared ones already: they are left as they are
    assert not (out / "packages").exists()


# proves: S-022-13
@pytest.mark.parametrize(
    ("executable", "reported"),
    [
        pytest.param(KEEPER, "", id="the installed Keeper"),
        pytest.param(REPLACED, "a build replaced since it started", id="the old one"),
        pytest.param("", "and its servers report", id="no Keeper running"),
    ],
)
@requires_ansible
def test_s022_13_the_change_reads_the_keeper_the_voter_runs(
    tmp_path: Path, executable: str, reported: str
) -> None:
    """The voter's package is new; its Keeper may still run the build it replaced."""
    reader = _keeper_reader(tmp_path / "voter", executable)
    version = _plain("version.yml")
    read = _task(KEEPER_READ, version)
    tasks = [read, _task("Require the declared version on every server", version)]

    done = _play(
        tmp_path / "play",
        tasks,
        {
            "cloudfall_clickhouse_keeper_running_command": [str(reader)],
            "cloudfall_clickhouse_replica_versions": {
                "results": [
                    {"item": server, "rc": 0, "stdout": f"{NEW}\n"}
                    for server in ("h1", "h2")
                ]
            },
            "cloudfall_clickhouse_voter_versions": {
                "results": [{"item": "h3", **_installed(NEW)}]
            },
            "cloudfall_clickhouse_service_packages": _packages(
                dict.fromkeys(SERVERS, OLD)
            ),
        },
    )
    output = done.stdout + done.stderr

    assert (done.returncode == 0) is (not reported), output
    assert reported in output
    assert read["delegate_to"] == "{{ item }}"
    assert read["changed_when"] is False
    # The kernel's link to the executable the unit's main process started from
    command = _defaults()["cloudfall_clickhouse_keeper_running_command"]
    assert isinstance(command, list)
    assert "{{ cloudfall_clickhouse_keeper_unit }}" in command
    assert "MainPID" in " ".join(command)
    assert "/proc/$pid/exe" in " ".join(command)


def test_running_builds_reads_each_server_strictly() -> None:
    builds = VERSION.running_builds
    replicas = ["h1", "h2"]
    installed: dict[str, str | None] = {"h1": NEW, "h2": NEW, "h3": NEW}
    assert builds(
        [
            {"item": "h1", "rc": 0, "stdout": f"{NEW}\n"},
            {"item": "h2", "rc": 210, "stdout": ""},
            {"item": "h3", "rc": 0, "stdout": f"{REPLACED}\n"},
        ],
        replicas,
        installed,
    ) == {"h1": NEW, "h2": "", "h3": VERSION.REPLACED_BUILD}
    assert builds([{"item": "h3", "rc": 0, "stdout": KEEPER}], replicas, installed) == {
        "h3": NEW
    }
    assert builds([{"item": "h3", "unreachable": True}], replicas, installed) == {}
    for broken, packages in (
        ([{"rc": 0, "stdout": NEW}], installed),
        ([{"item": "h1", "rc": 0, "stdout": "26.8.37"}], installed),
        ([{"item": "h3", "rc": 1, "stdout": ""}], installed),
        ([{"item": "h3", "rc": 0, "stdout": KEEPER}], {**installed, "h3": ""}),
    ):
        with pytest.raises(VERSION.VersionReadError):
            builds(broken, replicas, packages)
    behind = VERSION.running_behind
    assert behind({"h1": NEW, "h2": "", "h3": VERSION.REPLACED_BUILD}, NEW) == ["h3"]
    assert behind({"h1": OLD, "h2": NEW}, NEW) == ["h1"]


# proves: S-022-13
def test_s022_13_the_change_comes_before_the_home_converges_its_settings() -> None:
    main = _tasks("main.yml")
    names = [task["name"] for task in main]
    change = names.index("Change the ClickHouse version of every server one at a time")
    assert names.index("Install ClickHouse's repository") < change
    assert change < names.index("Install the pinned ClickHouse packages")
    task = main[change]
    assert task["ansible.builtin.include_tasks"] == "version.yml"
    assert task["when"] == "cloudfall_clickhouse_version_change | bool"
    # The change restarts its servers itself; no handler waits for it
    restarting = {task["name"] for task in main if task.get("notify")}
    assert "Change the ClickHouse version of every server one at a time" not in (
        restarting
    )


# proves: S-022-14
def test_s022_14_a_downgrade_and_a_skipped_series_are_refused() -> None:
    refusal = VERSION.version_refusal
    # Inside a series, and to the next accepted one
    assert refusal([OLD], NEW, ACCEPTED, RETIRED) == ""
    assert refusal([NEW, NEXT_SERIES, ""], NEXT_SERIES, TWO_SERIES, RETIRED) == ""
    # An older version, and a series before the installed one
    assert "no way back" in refusal([NEW], OLD, ACCEPTED, RETIRED)
    assert "no way back" in refusal([NEXT_SERIES], NEW, TWO_SERIES, RETIRED)
    # A series past the next accepted one, and one no table names
    skipped = refusal([NEW], "27.8.1.1", [*TWO_SERIES, "27.8"], RETIRED)
    assert "nor of the next accepted series 27.3" in skipped
    unknown = refusal([NEW], "26.10.4.207", TWO_SERIES, RETIRED)
    assert "nor of the next accepted series 27.3" in unknown
    with pytest.raises(VERSION.VersionReadError):
        refusal(["26.8.37"], NEW, ACCEPTED, RETIRED)
    # The next accepted series is the role's one table, the SDK's (S-022-19)
    for name in (
        "cloudfall_clickhouse_version_refused",
        "cloudfall_clickhouse_version_previewed",
    ):
        assert "cloudfall_clickhouse_supported_series" in str(_defaults()[name])


# proves: S-022-14
def test_s022_14_a_series_that_left_the_table_still_orders_a_change() -> None:
    refusal = VERSION.version_refusal
    assert RETIRED == ["26.3"]
    assert not set(RETIRED) & set(ACCEPTED)
    # A server that has it installed moves to the next series, and no further
    assert refusal([RETIRED_SERIES, OLD, ""], NEW, ACCEPTED, RETIRED) == ""
    past = refusal([RETIRED_SERIES], NEXT_SERIES, TWO_SERIES, RETIRED)
    assert "nor of the next accepted series 26.8" in past
    # Dropping it makes no step of a skip: 25.8 to 26.8 passes over it
    skipped = refusal([BEFORE_RETIRED], NEW, ACCEPTED, RETIRED)
    assert "series 26.3 between them is one Cloudfall no longer installs" in skipped
    # Nobody goes back to it
    assert "no way back" in refusal([NEW], RETIRED_SERIES, ACCEPTED, RETIRED)


def test_installed_versions_reads_the_packages_strictly() -> None:
    read = VERSION.installed_versions
    assert read(_packages({"h1": NEW, "h2": "", "h3": None})["results"]) == {
        "h1": NEW,
        "h2": "",
        "h3": None,
    }
    assert read([{"item": "h1", "rc": 0, "stdout": "deinstall|26.8.37.168"}]) == {
        "h1": ""
    }
    for broken in (
        [{"rc": 0, "stdout": f"installed|{NEW}"}],
        [{"item": "h1", "rc": 0, "stdout": "installed|26.8.37"}],
    ):
        with pytest.raises(VERSION.VersionReadError):
            read(broken)
    assert VERSION.unreached({"h1": NEW, "h3": None}) == ["h3"]
    assert VERSION.version_due({"h1": NEW, "h3": None}, NEW) is False


def _refusals(tmp_path: Path, variables: dict[str, object]) -> tuple[bool, str]:
    """Run main.yml's two version refusals; return success and output."""
    main = _plain("main.yml")
    tasks = [
        _task("Refuse a version other than the installed one", main),
        _task("Refuse a version change a server of the service can't make", main),
        # Never reached after a refusal: no task after them changed a host
        {"name": "Change a package", "ansible.builtin.meta": "noop"},
    ]
    done = _play(tmp_path, tasks, variables)
    return done.returncode == 0, done.stdout + done.stderr


# proves: S-022-14
@pytest.mark.parametrize(
    ("server", "declared", "versions", "refused"),
    [
        pytest.param(
            "h1", NEXT_SERIES, dict.fromkeys(SERVERS, NEW), "", id="the next series"
        ),
        pytest.param(
            "h1",
            "27.8.1.1",
            dict.fromkeys(SERVERS, NEW),
            "nor of the next accepted series 27.3",
            id="a skipped series",
        ),
        pytest.param("h1", NEW, dict.fromkeys(SERVERS, OLD), "", id="a later patch"),
        pytest.param(
            "h1", OLD, dict.fromkeys(SERVERS, NEW), "no way back", id="an older version"
        ),
        pytest.param(
            "h1",
            NEW,
            dict.fromkeys(SERVERS, NEXT_SERIES),
            "no way back",
            id="the series before",
        ),
        pytest.param(
            "h1",
            OLD,
            {"h1": OLD, "h2": OLD, "h3": NEW},
            "no way back",
            id="the voter has a later one",
        ),
        pytest.param(
            "h1",
            NEW,
            {"h1": OLD, "h2": OLD, "h3": None},
            "h3 could not be read",
            id="a server out of reach",
        ),
        pytest.param(
            "h1",
            NEW,
            {"h1": NEW, "h2": NEW, "h3": None},
            "",
            id="out of reach, no change",
        ),
        pytest.param(
            "h2",
            NEW,
            dict.fromkeys(SERVERS, OLD),
            "changes from the home of the service, h1",
            id="not from the home",
        ),
        pytest.param(
            "h2", NEW, {"h1": NEW, "h2": "", "h3": NEW}, "", id="nothing installed"
        ),
        pytest.param("h2", NEW, dict.fromkeys(SERVERS, NEW), "", id="the same version"),
    ],
)
@requires_ansible
def test_s022_14_the_role_refuses_before_any_package_changes(
    tmp_path: Path,
    server: str,
    declared: str,
    versions: dict[str, str | None],
    refused: str,
) -> None:
    ok, output = _refusals(
        tmp_path,
        {
            "cloudfall_server_id": server,
            "cloudfall_clickhouse_service": _service(version=declared),
            "cloudfall_clickhouse_installed": _installed(versions[server] or ""),
            "cloudfall_clickhouse_supported_series": TWO_SERIES,
            **(
                {"cloudfall_clickhouse_service_packages": _packages(dict(versions))}
                if server == "h1"
                else {}
            ),
        },
    )

    assert ok is (not refused), output
    if refused:
        assert refused in output
        assert "Nothing changed" in output
        assert "Change a package" not in output


# proves: S-022-14
@pytest.mark.parametrize(
    ("home", "voter", "refused"),
    [
        pytest.param(RETIRED_SERIES, RETIRED_SERIES, "", id="the series that left"),
        pytest.param(
            BEFORE_RETIRED, BEFORE_RETIRED, "no longer installs", id="the one before it"
        ),
        # The home's own step is fine: only the read of every server refuses
        pytest.param(
            RETIRED_SERIES, BEFORE_RETIRED, "no longer installs", id="the voter alone"
        ),
    ],
)
@requires_ansible
def test_s022_14_the_shipped_tables_take_a_server_off_the_series_that_left(
    tmp_path: Path, home: str, voter: str, refused: str
) -> None:
    versions: dict[str, str | None] = {"h1": home, "h2": home, "h3": voter}
    ok, output = _refusals(
        tmp_path,
        {
            "cloudfall_clickhouse_service": _service(version=NEW),
            "cloudfall_clickhouse_installed": _installed(home),
            "cloudfall_clickhouse_service_packages": _packages(versions),
        },
    )

    assert ok is (not refused), output
    assert refused in output


# proves: S-022-14
@pytest.mark.parametrize(
    ("installed", "declared", "refused"),
    [
        pytest.param(OLD, NEW, "", id="a later patch"),
        pytest.param(NEW, NEXT_SERIES, "", id="the next series"),
        pytest.param(RETIRED_SERIES, NEW, "", id="from the series that left"),
        pytest.param(
            BEFORE_RETIRED, NEW, "no longer installs", id="over the series that left"
        ),
        pytest.param(NEW, OLD, "no way back", id="a downgrade"),
    ],
)
@requires_ansible
def test_s022_14_a_dry_run_previews_the_change_on_a_server_other_than_the_home(
    tmp_path: Path, installed: str, declared: str, refused: str
) -> None:
    # The home only previewed h2's turn, so h2 still holds the old packages
    main = _plain("main.yml")
    tasks = [
        _task("Refuse a version other than the installed one", main),
        _task("Install the pinned ClickHouse packages", main),
    ]
    done = _play(
        tmp_path,
        tasks,
        {
            "cloudfall_server_id": "h2",
            "cloudfall_clickhouse_service": _service(version=declared),
            "cloudfall_clickhouse_installed": _installed(installed),
            "cloudfall_clickhouse_supported_series": TWO_SERIES,
        },
        check=True,
    )
    output = done.stdout + done.stderr

    if refused:
        assert done.returncode != 0, output
        assert refused in output
        assert "Install the pinned ClickHouse packages" not in output
    else:
        assert done.returncode == 0, output
        install = output.split("Install the pinned ClickHouse packages", 1)[1]
        assert "skipping: [h2]" in install.splitlines()[1], output
    keeper = _task("Install the pinned ClickHouse Keeper package", _tasks("keeper.yml"))
    assert "cloudfall_clickhouse_version_previewed" in keeper["when"]


# proves: S-022-14
def test_s022_14_both_refusals_come_before_any_task_that_changes_a_host() -> None:
    names = [task["name"] for task in _tasks("main.yml")]
    first_change = names.index("Converge the third voter's Keeper")
    for step in (
        "Read the installed ClickHouse package of every server of the service",
        "Refuse a version other than the installed one",
        "Refuse a version change a server of the service can't make",
    ):
        assert names.index(step) < first_change
    assert names.index(
        "Read the installed ClickHouse package of every server of the service"
    ) < names.index("Refuse a version change a server of the service can't make")
    read = _task(
        "Read the installed ClickHouse package of every server of the service",
        _tasks("main.yml"),
    )
    # Every server of the service, the third voter's Keeper included
    assert read["loop"] == "{{ cloudfall_clickhouse_version_order }}"
    assert read["delegate_to"] == "{{ item }}"
    assert read["ignore_unreachable"] is True
    assert re.search(r"clickhouse-keeper", read["ansible.builtin.command"]["argv"][-1])
