"""Replacing a lost ClickHouse replica and rejoining an empty one (S-022, #577).

The Keeper side is replayed through the role's own filters and templates, as
the pair's growth is (#571): each server converges in turn, every voter's
configuration is followed, and the ensemble's leader applies each change of
it. The role's ensemble read and the retire of the lost voter run for real on
localhost against a stand-in ``clickhouse keeper-client``. The registration
side runs the role's tasks for real against the stand-in
``clickhouse-client``, whose state holds the registrations Keeper keeps for
each replica; the home's reads and drops run against the same state as the
converging replica's. What live servers alone can prove (Keeper applying each
change, h4 catching up, parts fetched with every row, inserts on h1
throughout) is listed in the pull request as unverified.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import filter_loader, init_plugin_loader
from ansible.template import Templar, trust_as_template
from clickhouse_client import fresh_state, write_client, write_keeper_client

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import ModuleType

init_plugin_loader()

ROOT = Path(__file__).parents[2]
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_clickhouse"
ADDRESSES = {
    "h1": "203.0.113.11",
    "h2": "203.0.113.12",
    "h3": "203.0.113.13",
    "h4": "203.0.113.14",
}
LOST = ADDRESSES["h2"]
PATH = "/clickhouse/databases/events"
EVENTS: dict[str, object] = {
    "name": "events",
    "owner": "events",
    "passwordRef": {
        "environment": "production",
        "path": "/services/clickhouse-main",
        "key": "EVENTS_PASSWORD",
    },
}
PAGE_VIEWS = {"name": "page_views", "engine": "ReplicatedMergeTree", "rows": 1200}
# What removes h2's registrations: its tables' first, then its database's
H2_DROPS = [
    "SYSTEM DROP REPLICA 'h2' FROM DATABASE events",
    (
        "SYSTEM DROP DATABASE REPLICA 'h2' FROM SHARD 'clickhouse-main' "
        "FROM DATABASE events"
    ),
]

requires_ansible = pytest.mark.skipif(
    shutil.which("ansible-playbook") is None, reason="ansible-playbook is not on PATH"
)


def _load(name: str) -> ModuleType:
    path = ROLE / "filter_plugins" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ENSEMBLE = _load("clickhouse_ensemble")
REPLICAS = _load("clickhouse_replicas")
# The role's filters, for its expressions templated here as Ansible does
filter_loader.add_directory(str(ROLE / "filter_plugins"))


def _service(replicas: Iterable[str], voters: Iterable[str]) -> dict[str, object]:
    return {
        "id": "clickhouse-main",
        "serviceKind": "clickhouse",
        "environment": "production",
        "server": "h1",
        "bind": {"address": "127.0.0.1", "port": 9000},
        "clickhouse": {
            "version": "26.8.37.168",
            "maxServerMemoryMb": 4096,
            "replicas": list(replicas),
            "keeper": {"servers": list(voters)},
            "databases": [EVENTS],
        },
    }


REPLACED = _service(("h1", "h4"), ("h1", "h4", "h3"))
PAIR = _service(("h1", "h2"), ("h1", "h2", "h3"))


def _voters(servers: Iterable[str]) -> list[dict[str, object]]:
    """Return the voters of cloudfall_clickhouse_cluster, as rendered."""
    return [
        {
            "id": index,
            "server": server,
            "hostname": f"{server}.example.internal",
            "address": ADDRESSES[server],
            "replica": server != "h3",
        }
        for index, server in enumerate(servers, start=1)
    ]


def _answer(running: dict[int, str]) -> str:
    """Return the home's answer for /keeper/config, as Keeper's client prints it."""
    return "".join(
        f"server.{voter}={address}:9234;participant;1\n"
        for voter, address in sorted(running.items())
    )


def _plan(
    servers: Iterable[str], running: dict[int, str], server: str
) -> dict[str, Any]:
    return cast(
        "dict[str, Any]",
        ENSEMBLE.keeper_plan(
            _voters(servers), ENSEMBLE.keeper_running(_answer(running)), server, "h1"
        ),
    )


def _members(voters: Iterable[dict[str, Any]]) -> dict[int, str]:
    return {int(voter["id"]): str(voter["address"]) for voter in voters}


def _tasks(name: str) -> list[dict[str, Any]]:
    tasks = DataLoader().load_from_file(str(ROLE / "tasks" / name))
    assert isinstance(tasks, list)
    return cast("list[dict[str, Any]]", tasks)


def _names(name: str) -> list[str]:
    return [task["name"] for task in _tasks(name)]


def _task(name: str, tasks: Iterable[dict[str, Any]]) -> dict[str, Any]:
    return next(task for task in tasks if task["name"] == name)


def _defaults() -> dict[str, object]:
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text("utf-8"))
    assert isinstance(defaults, dict)
    return cast("dict[str, object]", defaults)


def _template(expression: str, variables: dict[str, object]) -> object:
    templar = Templar(loader=DataLoader(), variables=variables)
    return templar.template(trust_as_template(expression))


def _ensemble_file(voters: list[dict[str, Any]], target: dict[str, Any]) -> ET.Element:
    text = (ROLE / "templates" / "95-cloudfall-ensemble.xml.j2").read_text("utf-8")
    variables: dict[str, object] = {
        "cloudfall_clickhouse_service": REPLACED,
        "cloudfall_clickhouse_ensemble_voters": voters,
        "cloudfall_clickhouse_ensemble_target": target,
        "cloudfall_clickhouse_node": {"raftPort": 9234, "keeperPort": 9281},
    }
    templar = Templar(loader=DataLoader(), variables=variables)
    rendered = str(
        templar.template(trust_as_template(text), overrides={"trim_blocks": True})
    )
    return ET.fromstring(rendered)  # noqa: S314 - the role's own file


CERTIFICATE = (
    "/etc/cloudfall/clickhouse/node.crt",
    "/etc/cloudfall/clickhouse/node.key",
    "/etc/cloudfall/clickhouse/ca.crt",
)
# Where the home's Keeper answers the other servers of the pair
HOME_KEEPER = f"{ADDRESSES['h1']}:9281"


class Voter:
    """A server of the pair whose ensemble tasks run on localhost.

    Its Keeper is stood in for by ``clickhouse keeper-client``, which answers
    the home's endpoint alone and refuses any call the role does not make.
    """

    def __init__(
        self,
        tmp_path: Path,
        running: dict[int, str],
        service: dict[str, object] = REPLACED,
    ) -> None:
        """Lay out the server's directories, the stand-in and the inventory."""
        self.tmp_path = tmp_path
        self.service = service
        self.servers = cast("dict[str, Any]", service["clickhouse"])["keeper"][
            "servers"
        ]
        self.data = tmp_path / "data"
        (self.data / "coordination").mkdir(parents=True)
        self.answers(running)
        local = {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
        }
        self.inventory = tmp_path / "keeper-inventory.yml"
        self.inventory.write_text(
            yaml.safe_dump({"all": {"hosts": dict.fromkeys(self.servers, local)}}),
            encoding="utf-8",
        )

    def answers(self, running: dict[int, str]) -> None:
        """Have the home's Keeper answer with this running ensemble."""
        self.keeper, self.log = write_keeper_client(
            self.tmp_path / "keeper", {HOME_KEEPER: _answer(running)}, CERTIFICATE
        )

    def asked(self) -> int:
        """Return how many times the stand-in was asked."""
        return len(self.log.read_text(encoding="utf-8").splitlines())

    def run(
        self, server: str, tasks: list[dict[str, Any]], **extra: object
    ) -> tuple[subprocess.CompletedProcess[str], int, dict[str, Any]]:
        """Run ``tasks`` on ``server``; return the run, its changes and its plans."""
        report = self.tmp_path / "plans.json"
        report.unlink(missing_ok=True)
        defaults = _defaults()
        play = [
            {
                "name": "Replay the role's Keeper ensemble tasks",
                "hosts": server,
                "gather_facts": False,
                "vars": {
                    **defaults,
                    **{
                        name: [
                            str(self.keeper),
                            *cast("list[str]", defaults[name])[1:],
                        ]
                        for name in (
                            "cloudfall_clickhouse_ensemble_command",
                            "cloudfall_clickhouse_ensemble_loopback_command",
                        )
                    },
                    "cloudfall_server_id": server,
                    "cloudfall_clickhouse_service": self.service,
                    "cloudfall_clickhouse_cluster": {
                        "clickhouse-main": {
                            "address": ADDRESSES[server],
                            "voters": _voters(self.servers),
                            "keeperPort": 9281,
                            "raftPort": 9234,
                            **dict(
                                zip(
                                    ("certificatePath", "keyPath", "caPath"),
                                    CERTIFICATE,
                                    strict=True,
                                )
                            ),
                        }
                    },
                    "cloudfall_clickhouse_installed_version": "26.8.37.168",
                    "cloudfall_clickhouse_data_path": str(self.data),
                    "cloudfall_clickhouse_config_directory": str(self.tmp_path),
                    "cloudfall_clickhouse_join_retries": 1,
                    "cloudfall_clickhouse_join_delay": 0,
                    **extra,
                },
                "tasks": [
                    *tasks,
                    {
                        "name": "Report the plans",
                        "ansible.builtin.copy": {
                            "content": (
                                "{{ {'read': cloudfall_clickhouse_ensemble_plan"
                                " | default(none), 'retire':"
                                " cloudfall_clickhouse_retire_plan | default(none),"
                                " 'voters': cloudfall_clickhouse_ensemble_voters"
                                " | default(none)} | to_json }}"
                            ),
                            "dest": str(report),
                            "mode": "0600",
                        },
                        "changed_when": False,
                    },
                ],
            }
        ]
        playbook = self.tmp_path / "keeper-play.yml"
        playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
        binary = shutil.which("ansible-playbook")
        assert binary is not None
        done = subprocess.run(  # noqa: S603 - fixed binary and arguments.
            [binary, "--inventory", str(self.inventory), str(playbook)],
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
            env={**os.environ, "ANSIBLE_FILTER_PLUGINS": str(ROLE / "filter_plugins")},
        )
        recap = re.search(rf"{server}\s+:\s+ok=\d+\s+changed=(\d+)", done.stdout)
        assert recap is not None, done.stdout + done.stderr
        plans: dict[str, Any] = (
            json.loads(report.read_text(encoding="utf-8")) if report.is_file() else {}
        )
        return done, int(recap[1]), plans


def _include(name: str) -> dict[str, Any]:
    return {
        "name": f"Run {name}",
        "ansible.builtin.include_tasks": str(ROLE / "tasks" / name),
    }


# proves: S-022-15
@pytest.mark.parametrize("order", [("h1", "h4", "h3"), ("h1", "h3", "h4")])
def test_s022_15_the_keeper_vote_moves_one_voter_at_a_time(
    order: tuple[str, ...],
) -> None:
    """Replay the converge that names h4 instead of the destroyed h2.

    Each server converges in the rollout order, the home first. A voter's
    configuration changes only by ensemble_join.yml (a voter that joins) or
    ensemble_retire.yml (the one that leaves), and the leader applies each
    change: never two in one step, and always with a majority of the
    configuration alive, h2 being gone.
    """
    declared = ("h1", "h4", "h3")
    running = {1: ADDRESSES["h1"], 2: LOST, 3: ADDRESSES["h3"]}
    configs = {"h1": dict(running), "h3": dict(running)}

    def apply(new: dict[int, str]) -> None:
        nonlocal running
        added = set(new.items()) - set(running.items())
        removed = set(running.items()) - set(new.items())
        # One voter a step; Keeper never sees an id move to another address
        assert len(added) + len(removed) == 1
        assert not {voter for voter, _ in added} & set(running)
        alive = [address for address in new.values() if address != LOST]
        assert len(alive) >= len(new) // 2 + 1
        running = new

    for server in order:
        plan = _plan(declared, running, server)
        voters = cast("list[dict[str, Any]]", plan["voters"])
        if plan["id"] not in running:
            # ensemble_join.yml: every voter the ensemble holds, never the
            # lost one, learns of the new one before it starts
            others = [
                str(voter["server"])
                for voter in voters
                if "leaving" not in voter and voter["server"] != server
            ]
            assert sorted(others) == sorted(configs)
            for other in others:
                configs[other] = _members(voters)
            apply(_members(voters))
        configs[server] = _members(voters)
        assert all(config == running for config in configs.values())
        # ensemble_retire.yml, once the server is held
        retire = _plan(declared, running, server)
        if retire["leaving"] and retire["complete"]:
            kept = [voter for voter in retire["voters"] if "leaving" not in voter]
            for voter in kept:
                configs[str(voter["server"])] = _members(kept)
            apply(_members(kept))
        assert all(config == running for config in configs.values())

    # Three voters, h2's address in none of them; h4 took an id of its own
    assert running == {1: ADDRESSES["h1"], 3: ADDRESSES["h3"], 4: ADDRESSES["h4"]}
    assert set(configs) == {"h1", "h3", "h4"}
    # A second converge finds every configuration as it is
    for server in declared:
        again = _plan(declared, running, server)
        assert again["leaving"] == []
        assert _members(again["voters"]) == running
        assert again["id"] == {"h1": 1, "h3": 3, "h4": 4}[server]


# proves: S-022-15
@requires_ansible
def test_s022_15_the_lost_voter_stays_in_raft_and_leaves_the_tables_client(
    tmp_path: Path,
) -> None:
    running = {1: ADDRESSES["h1"], 2: LOST, 3: ADDRESSES["h3"]}
    # ensemble_read.yml decides it so, from the home's answer
    voter = Voter(tmp_path, running)
    done, changed, plans = voter.run("h4", [_include("ensemble_read.yml")])
    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 0
    plan = cast("dict[str, Any]", plans["read"])
    assert plan == _plan(("h1", "h4", "h3"), running, "h4")
    assert plan["id"] == 4
    assert plan["leaving"] == [2]
    assert not plan["complete"]
    assert not plan["held"]
    voters = cast("list[dict[str, Any]]", plan["voters"])
    target = next(voter for voter in voters if voter["server"] == "h4")
    root = _ensemble_file(voters, target)
    raft = [
        item.text
        for item in root.findall("keeper_server/raft_configuration/server/hostname")
    ]
    tables = [item.text for item in root.findall("zookeeper/node/host")]
    # Raft keeps h2 until h4 is held; no table reaches for it
    assert raft == [ADDRESSES["h1"], LOST, ADDRESSES["h3"], ADDRESSES["h4"]]
    assert tables == [ADDRESSES["h1"], ADDRESSES["h3"], ADDRESSES["h4"]]
    # ensemble_join.yml gives the configuration to the held voters alone
    join = _task(
        "Give every voter of the ensemble the configuration that names this server",
        _tasks("ensemble_join.yml"),
    )
    given = cast(
        "list[dict[str, object]]",
        _template(
            join["loop"],
            {
                "cloudfall_clickhouse_ensemble_voters": voters,
                "cloudfall_server_id": "h4",
            },
        ),
    )
    assert [item["server"] for item in given] == ["h1", "h3"]


# proves: S-022-15
def test_s022_15_one_voter_is_replaced_at_a_time() -> None:
    # h2 and h3 both gone: two voters leave, nothing changes
    running = {1: ADDRESSES["h1"], 2: LOST, 3: ADDRESSES["h3"]}
    with pytest.raises(ENSEMBLE.EnsembleError, match="one voter at a time"):
        _plan(("h1", "h4"), {**running, 3: "203.0.113.99"}, "h1")
    # One leaves while two declared voters are not held
    with pytest.raises(ENSEMBLE.EnsembleError, match="one voter at a time"):
        _plan(("h1", "h4", "h3"), {1: ADDRESSES["h1"], 2: LOST}, "h1")
    # The running ensemble's configuration is read strictly, addresses too
    with pytest.raises(ENSEMBLE.EnsembleError):
        ENSEMBLE.keeper_running(_answer({1: LOST, 2: LOST}))


# proves: S-022-16
def test_s022_16_a_replica_that_comes_back_keeps_its_keeper_id() -> None:
    # Same server, same address, new volume: the ensemble holds it as it was
    running = {1: ADDRESSES["h1"], 2: ADDRESSES["h2"], 3: ADDRESSES["h3"]}
    plan = _plan(("h1", "h2", "h3"), running, "h2")
    assert plan["id"] == 2
    assert plan["leaving"] == []
    assert _members(plan["voters"]) == running


def _unprivileged(name: str) -> list[dict[str, Any]]:
    """Return a task file whose files are written as the user who runs the test.

    The role writes them root-owned on each server; here every server is this
    host. The role's template is named by its path, outside the role, and so
    is a task file it includes; a block's tasks are rewritten as well.
    """
    tasks = cast(
        "list[dict[str, Any]]",
        yaml.safe_load((ROLE / "tasks" / name).read_text("utf-8")),
    )
    _outside_the_role(tasks)
    return tasks


def _outside_the_role(tasks: list[dict[str, Any]]) -> None:
    for task in tasks:
        _outside_the_role(task.get("block", []))
        template = task.get("ansible.builtin.template")
        if template is not None:
            del template["owner"], template["group"]
            template["src"] = str(ROLE / "templates" / template["src"])
        included = task.get("ansible.builtin.include_tasks")
        if included is not None:
            task["ansible.builtin.include_tasks"] = str(ROLE / "tasks" / included)


# proves: S-022-16
@requires_ansible
def test_s022_16_a_replica_reinstalled_under_its_id_rejoins_by_one_converge(
    tmp_path: Path,
) -> None:
    """h2 was reinstalled from scratch: the ensemble still holds it (#854).

    The home converges first, while h2 has no package and no ``config.d``
    yet; then h2's own converge writes its configuration as a new server's
    and joins under the id the ensemble holds it as.
    """
    running = {1: ADDRESSES["h1"], 2: ADDRESSES["h2"], 3: ADDRESSES["h3"]}
    voter = Voter(tmp_path, running, PAIR)
    keeper = tmp_path / "keeper_config.d"
    keeper.mkdir()
    replicas = tmp_path / "config.d"
    steps = [_include("ensemble_read.yml"), *_unprivileged("ensemble_join.yml")]
    where = {"cloudfall_clickhouse_keeper_config_directory": str(keeper)}

    done, changed, plans = voter.run("h1", steps, **where)

    assert done.returncode == 0, done.stdout + done.stderr
    read = cast("dict[str, Any]", plans["read"])
    assert (read["id"], read["held"], read["leaving"]) == (1, True, [])
    # The third voter, installed, has the configuration; h2 got nothing
    assert changed == 1
    written = ET.parse(keeper / "95-cloudfall-ensemble.xml").getroot()  # noqa: S314 - the role's own file
    assert [
        (item.findtext("id"), item.findtext("hostname"))
        for item in written.findall("keeper_server/raft_configuration/server")
    ] == [(str(key), address) for key, address in sorted(running.items())]
    assert not replicas.exists()

    # A second converge of the home changes nothing
    done, changed, _ = voter.run("h1", steps, **where)
    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 0

    # h2's own converge created its configuration directories (main.yml)
    # and joins under the id the ensemble holds it as, with every voter
    replicas.mkdir()
    done, _, plans = voter.run("h2", steps, **where)
    assert done.returncode == 0, done.stdout + done.stderr
    read = cast("dict[str, Any]", plans["read"])
    assert (read["id"], read["held"], read["leaving"]) == (2, True, [])
    assert _members(plans["voters"]) == running
    done, changed, _ = voter.run("h2", steps, **where)
    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 0


def _registration(
    replica: str, active: int | None, table: str | None = None
) -> dict[str, object]:
    return {"database": "events", "table": table, "replica": replica, "active": active}


def _registrations(*replicas: tuple[str, int | None]) -> list[dict[str, object]]:
    return [
        row
        for replica, active in replicas
        for row in (
            _registration(replica, active),
            _registration(replica, active, "page_views"),
        )
    ]


class Server:
    """A replica of the pair, its server stood in for by ``clickhouse-client``."""

    def __init__(self, tmp_path: Path, state: dict[str, Any]) -> None:
        """Write the stand-in, its client configuration and the inventory."""
        self.tmp_path = tmp_path
        self.client, self.state_path, self.log = write_client(
            tmp_path / "server", state
        )
        self.config = tmp_path / "server" / "cloudfall-client.xml"
        self.config.write_text("<config/>\n", encoding="utf-8")
        self.reports = tmp_path / "reports"
        self.reports.mkdir()
        local = {
            "ansible_connection": "local",
            "ansible_python_interpreter": sys.executable,
        }
        self.inventory = tmp_path / "inventory.yml"
        self.inventory.write_text(
            yaml.safe_dump(
                {"all": {"hosts": dict.fromkeys(("h1", "h2", "h4"), local)}}
            ),
            encoding="utf-8",
        )

    def converge(
        self, server: str, service: dict[str, object], files: Iterable[str]
    ) -> tuple[subprocess.CompletedProcess[str], int]:
        """Run the role's task files on ``server``; return the run and its changes."""
        play = [
            {
                "name": "Replay the role's replica tasks",
                "hosts": server,
                "gather_facts": False,
                "vars": {
                    **_defaults(),
                    "cloudfall_server_id": server,
                    "cloudfall_clickhouse_service": service,
                    "cloudfall_clickhouse_client": str(self.client),
                    "cloudfall_clickhouse_client_config_path": str(self.config),
                    "cloudfall_clickhouse_healthy_retries": 1,
                    "cloudfall_clickhouse_healthy_delay": 0,
                    "cloudfall_clickhouse_report_directory": str(self.reports),
                    "cloudfall_clickhouse_replicating_retries": 1,
                    "cloudfall_clickhouse_replicating_delay": 0,
                    "cloudfall_clickhouse_cluster": {
                        "clickhouse-main": {
                            "voters": _voters(
                                cast("dict[str, Any]", service["clickhouse"])["keeper"][
                                    "servers"
                                ]
                            ),
                            "address": ADDRESSES[server],
                            "replicationPort": 9010,
                        }
                    },
                },
                "tasks": [
                    {
                        "name": f"Run {name}",
                        "ansible.builtin.include_tasks": str(ROLE / "tasks" / name),
                    }
                    for name in files
                ],
            }
        ]
        playbook = self.tmp_path / "play.yml"
        playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
        binary = shutil.which("ansible-playbook")
        assert binary is not None
        done = subprocess.run(  # noqa: S603 - fixed binary and arguments.
            [binary, "--inventory", str(self.inventory), str(playbook)],
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
            env={**os.environ, "ANSIBLE_FILTER_PLUGINS": str(ROLE / "filter_plugins")},
        )
        recap = re.search(rf"{server}\s+:\s+ok=\d+\s+changed=(\d+)", done.stdout)
        assert recap is not None, done.stdout + done.stderr
        return done, int(recap[1])

    def state(self) -> dict[str, Any]:
        """Return what the server and Keeper hold now."""
        return cast("dict[str, Any]", json.loads(self.state_path.read_text("utf-8")))

    def statements(self) -> list[str]:
        """Return each statement the stand-in was sent, in order."""
        calls = [
            cast("list[str]", json.loads(line))
            for line in self.log.read_text(encoding="utf-8").splitlines()
        ]
        return [call[call.index("--query") + 1] for call in calls if "--query" in call]


def _home(tmp_path: Path) -> Server:
    """Return h1 holding events, with h2 destroyed and h4 not joined yet."""
    state = cast("dict[str, Any]", fresh_state())
    state["replica"] = "h1"
    state["databases"].append(
        {"name": "events", "engine": "Replicated", "comment": "cloudfall-managed"}
    )
    state["tables"] = {"events": [dict(PAGE_VIEWS)]}
    state["registrations"] = _registrations(("h1", 1), ("h2", 0))
    return Server(tmp_path, state)


# proves: S-022-15
@requires_ansible
def test_s022_15_the_home_removes_the_lost_replicas_registration(
    tmp_path: Path,
) -> None:
    home = _home(tmp_path)

    done, changed = home.converge("h1", REPLACED, ["registrations.yml"])

    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 1
    drops = [item for item in home.statements() if item.startswith("SYSTEM DROP")]
    # The tables' registration first, then the database's
    assert drops == H2_DROPS
    state = home.state()
    assert {row["replica"] for row in state["registrations"]} == {"h1"}
    # h1 kept its table and its rows: nothing was dropped but h2's registration
    assert state["tables"] == {"events": [PAGE_VIEWS]}
    assert all(
        item.startswith(
            ("SELECT", "SYSTEM DROP REPLICA 'h2'", "SYSTEM DROP DATABASE REPLICA 'h2'")
        )
        for item in home.statements()
    )

    # A second converge changes nothing
    done, changed = home.converge("h1", REPLACED, ["registrations.yml"])
    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 0


# proves: S-022-15
def test_s022_15_a_declared_or_active_registration_is_never_removed() -> None:
    found = REPLICAS.registrations(
        [
            json.dumps(
                {
                    "cluster": "events",
                    "database_shard_name": "clickhouse-main",
                    "database_replica_name": replica,
                    "is_active": active,
                }
            )
            for replica, active in (("h1", 1), ("h2", 1), ("h4", 0), ("h5", None))
        ],
        [
            json.dumps(
                {
                    "database": "events",
                    "table": "page_views",
                    "replica_is_active": {"h1": 1, "h2": 1, "h4": 0, "h5": None},
                }
            )
        ],
    )
    # h2 answers, h4 is declared, Keeper does not report h5: none goes
    assert REPLICAS.undeclared_drops(found, ["h1", "h4"]) == []
    with pytest.raises(REPLICAS.RegistrationError):
        REPLICAS.registrations(
            [
                json.dumps(
                    {
                        "cluster": "events",
                        "database_shard_name": "s",
                        "database_replica_name": "h2' OR 1",
                        "is_active": 0,
                    }
                )
            ],
            [],
        )
    with pytest.raises(REPLICAS.RegistrationError):
        REPLICAS.registrations(
            [],
            [
                json.dumps(
                    {"database": "events", "table": "t", "replica_is_active": {"h2": 2}}
                )
            ],
        )


# proves: S-022-15
# proves: S-022-16
def test_the_replacement_steps_run_where_the_converge_needs_them() -> None:
    main = _names("main.yml")
    # The lost voter leaves after the server that converges is held
    assert main.index("Wait until the Keeper ensemble holds this server") < main.index(
        "Remove the replaced voter from the Keeper ensemble after this replica"
    )
    assert (
        main.index("Converge the third voter's Keeper")
        < main.index(
            "Remove the replaced voter from the Keeper ensemble after the third voter"
        )
        < main.index("Leave the role on the third voter")
    )
    # A replica that came back empty is handled before any database is created
    rejoin = main.index("Let a replica that came back empty join again")
    assert rejoin < main.index(
        "Converge the databases and their owners on the service's home"
    )
    assert rejoin < main.index("Join the declared databases on the other replica")
    # The home removes a lost replica's registration once its databases exist
    assert main.index(
        "Converge the databases and their owners on the service's home"
    ) < main.index("Remove the registrations of replicas that are no longer declared")
    # The lost voter is never a host the role reaches for
    (block,) = (task for task in _tasks("ensemble_retire.yml") if "block" in task)
    give = _task(
        "Give every declared voter the configuration without the voter that leaves",
        block["block"],
    )
    assert give["delegate_to"] == "{{ item.server }}"
    shrink = _task(
        "Name the declared voters alone in this server's Keeper ensemble",
        block["block"],
    )
    running = {1: ADDRESSES["h1"], 2: LOST, 3: ADDRESSES["h3"], 4: ADDRESSES["h4"]}
    plan = _plan(("h1", "h4", "h3"), running, "h4")
    assert plan["complete"]
    kept = cast(
        "list[dict[str, object]]",
        _template(
            shrink["ansible.builtin.set_fact"]["cloudfall_clickhouse_ensemble_voters"],
            {"cloudfall_clickhouse_retire_plan": plan},
        ),
    )
    assert [item["server"] for item in kept] == ["h1", "h3", "h4"]
    # Each replica reads it again while the lost voter is held, also when an
    # earlier converge already wrote the file: never only on a change
    reload = _task(
        "Have each replica given the configuration without it read it again",
        block["block"],
    )
    assert "selectattr('changed')" not in reload["loop"]
    assert [
        item["server"]
        for item in cast(
            "list[dict[str, object]]",
            _template(reload["loop"], {"cloudfall_clickhouse_retire_plan": plan}),
        )
    ] == ["h1", "h4"]


# proves: S-022-15
@requires_ansible
def test_s022_15_the_lost_voter_leaves_once_every_declared_voter_is_held(
    tmp_path: Path,
) -> None:
    """Run ensemble_retire.yml's own tasks after h4's wait, as main.yml does."""
    held = {1: ADDRESSES["h1"], 2: LOST, 3: ADDRESSES["h3"], 4: ADDRESSES["h4"]}
    left = {1: ADDRESSES["h1"], 3: ADDRESSES["h3"], 4: ADDRESSES["h4"]}
    # What ensemble_wait.yml registered once the ensemble held h4
    now = {"cloudfall_clickhouse_ensemble_now": {"rc": 0, "stdout": _answer(held)}}
    tasks = cast(
        "list[dict[str, Any]]",
        yaml.safe_load((ROLE / "tasks" / "ensemble_retire.yml").read_text("utf-8")),
    )
    (block,) = (task for task in tasks if "block" in task)
    # The tasks that read the other voters' directories, write their files and
    # reload them run as root on those servers; every other task of the file
    # runs here as it is
    steps = [
        tasks[0],
        *(
            task
            for task in block["block"]
            if "ansible.builtin.template" not in task
            and "ansible.builtin.include_tasks" not in task
            and "SYSTEM RELOAD CONFIG" not in str(task)
        ),
    ]
    assert len(steps) == 4
    assert block["when"] == [
        "cloudfall_clickhouse_retire_plan.leaving | length > 0",
        "cloudfall_clickhouse_retire_plan.complete | bool",
    ]

    voter = Voter(tmp_path, left)
    done, changed, plans = voter.run("h4", steps, **now)

    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 0
    retire = cast("dict[str, Any]", plans["retire"])
    assert (retire["leaving"], retire["complete"]) == ([2], True)
    assert [item["server"] for item in plans["voters"]] == ["h1", "h3", "h4"]
    assert voter.asked() == 1

    # The leader did not remove it: the converge stops, to resume later
    voter.answers(held)
    done, _, _ = voter.run("h4", steps, **now)
    assert done.returncode != 0
    assert "still holds voter 2" in " ".join(done.stdout.split())


# proves: S-022-15
@requires_ansible
def test_s022_15_no_voter_leaves_before_every_declared_one_is_held(
    tmp_path: Path,
) -> None:
    """The whole of ensemble_retire.yml changes nothing until its step comes."""
    before = {1: ADDRESSES["h1"], 2: LOST, 3: ADDRESSES["h3"]}
    after = {1: ADDRESSES["h1"], 3: ADDRESSES["h3"], 4: ADDRESSES["h4"]}
    voter = Voter(tmp_path, after)
    for server, running in (("h3", before), ("h4", after), ("h3", after)):
        done, changed, plans = voter.run(
            server,
            [_include("ensemble_retire.yml")],
            cloudfall_clickhouse_ensemble_now={"rc": 0, "stdout": _answer(running)},
        )
        assert done.returncode == 0, done.stdout + done.stderr
        assert changed == 0
        retire = cast("dict[str, Any]", plans["retire"])
        # h4 not held yet: h2 stays; h2 gone: nothing leaves
        assert retire["leaving"] == ([2] if running == before else [])
        assert retire["complete"] is (running == after)
    assert voter.asked() == 0


# A replica's ``clickhouse-client`` that answers the reload alone, and logs it
_RELOADING_CLIENT = """
import sys
from pathlib import Path

argv = sys.argv[1:]
if argv[-2:] != ["--query", "SYSTEM RELOAD CONFIG"]:
    sys.exit(f"the stand-in knows no call {argv}")
with Path(__LOG__).open("a", encoding="utf-8") as log:
    log.write(" ".join(argv) + "\\n")
"""


# proves: S-022-15, S-022-16
@requires_ansible
def test_s022_15_the_lost_voter_leaves_past_a_voter_reinstalled_under_its_id(
    tmp_path: Path,
) -> None:
    """h3 was reinstalled from scratch while h2 leaves: the ensemble holds it (#871).

    h4's converge removes h2: the installed voters are given the configuration
    without it and read it again; h3, with no package and no configuration
    directory yet, gets nothing until its own converge writes it.
    """
    held = {1: ADDRESSES["h1"], 2: LOST, 3: ADDRESSES["h3"], 4: ADDRESSES["h4"]}
    left = {1: ADDRESSES["h1"], 3: ADDRESSES["h3"], 4: ADDRESSES["h4"]}
    voter = Voter(tmp_path, left)
    replicas = tmp_path / "config.d"
    replicas.mkdir()
    keeper = tmp_path / "keeper_config.d"
    reloads = tmp_path / "reloads.log"
    client = tmp_path / "clickhouse-client"
    client.write_text(
        f"#!{sys.executable}\n"
        + _RELOADING_CLIENT.replace("__LOG__", repr(str(reloads))),
        encoding="utf-8",
    )
    client.chmod(0o755)
    where = {
        "cloudfall_clickhouse_ensemble_now": {"rc": 0, "stdout": _answer(held)},
        "cloudfall_clickhouse_keeper_config_directory": str(keeper),
        "cloudfall_clickhouse_client": str(client),
        "cloudfall_clickhouse_client_config_path": str(tmp_path / "client.xml"),
    }

    done, _, plans = voter.run("h4", _unprivileged("ensemble_retire.yml"), **where)

    assert done.returncode == 0, done.stdout + done.stderr
    retire = cast("dict[str, Any]", plans["retire"])
    assert (retire["leaving"], retire["complete"]) == ([2], True)
    # The replicas have the configuration without h2; h3 got nothing
    written = ET.parse(replicas / "95-cloudfall-ensemble.xml").getroot()  # noqa: S314 - the role's own file
    assert [
        (item.findtext("id"), item.findtext("hostname"))
        for item in written.findall("keeper_server/raft_configuration/server")
    ] == [(str(key), address) for key, address in sorted(left.items())]
    assert not keeper.exists()
    # Both installed replicas, h1 and h4, read it again
    assert len(reloads.read_text(encoding="utf-8").splitlines()) == 2

    # A replica reinstalled under its id has no server to ask either
    (block,) = (task for task in _tasks("ensemble_retire.yml") if "block" in task)
    reload = _task(
        "Have each replica given the configuration without it read it again",
        block["block"],
    )
    plan = _plan(("h1", "h4", "h3"), held, "h1")
    configured = ["h1", "h3"]
    asked = [
        item["server"]
        for item in cast(
            "list[dict[str, object]]",
            _template(reload["loop"], {"cloudfall_clickhouse_retire_plan": plan}),
        )
        if all(
            _template(
                f"{{{{ {condition} }}}}",
                {"item": item, "cloudfall_clickhouse_ensemble_configured": configured},
            )
            is True
            for condition in reload.get("when", [])
        )
    ]
    assert asked == ["h1"]


def _empty_replica(tmp_path: Path, **state: object) -> Server:
    """Return h2 back with an empty volume while Keeper still registers it."""
    fresh = fresh_state()
    fresh["replica"] = "h2"
    fresh["registrations"] = _registrations(("h1", 1), ("h2", 0))
    fresh["keeperTables"] = {PATH: [dict(PAGE_VIEWS)]}
    fresh.update(state)
    return Server(tmp_path, fresh)


# proves: S-022-16
@requires_ansible
def test_s022_16_an_empty_replica_joins_again_with_every_row(tmp_path: Path) -> None:
    replica = _empty_replica(tmp_path)

    # Without its old registration gone the server refuses the database
    done, _ = replica.converge("h2", PAIR, ["replica_join.yml"])
    assert done.returncode != 0
    assert "already exists" in done.stdout
    refused = len(replica.statements())

    done, changed = replica.converge(
        "h2", PAIR, ["replica_rejoin.yml", "replica_join.yml"]
    )

    assert done.returncode == 0, done.stdout + done.stderr
    statements = replica.statements()[refused:]
    drops = [item for item in statements if item.startswith("SYSTEM DROP")]
    assert drops == H2_DROPS
    create = next(item for item in statements if item.startswith("CREATE DATABASE"))
    assert statements.index(drops[-1]) < statements.index(create)
    # The removal and the creation, each one task
    assert changed == 2
    state = replica.state()
    # The table and its rows came from the other replica, by one converge
    assert state["tables"]["events"] == [PAGE_VIEWS]
    assert sorted(
        (row["replica"], row["table"] or "", row["active"])
        for row in state["registrations"]
    ) == [
        ("h1", "", 1),
        ("h1", "page_views", 1),
        ("h2", "", 1),
        ("h2", "page_views", 1),
    ]

    # A second converge changes nothing and drops nothing
    before = len(replica.statements())
    done, changed = replica.converge(
        "h2", PAIR, ["replica_rejoin.yml", "replica_join.yml"]
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 0
    assert not [
        item
        for item in replica.statements()[before:]
        if item.startswith(("SYSTEM DROP", "CREATE"))
    ]


# proves: S-022-16
@requires_ansible
def test_s022_16_a_replica_holding_a_table_stops_with_no_table_dropped(
    tmp_path: Path,
) -> None:
    logs = {"name": "access", "engine": "ReplicatedMergeTree", "rows": 40}
    replica = _empty_replica(tmp_path, tables={"logs": [dict(logs)]})
    replica_state = replica.state()
    replica_state["databases"].append(
        {"name": "logs", "engine": "Replicated", "comment": ""}
    )
    replica.state_path.write_text(json.dumps(replica_state), encoding="utf-8")

    done, _ = replica.converge("h2", PAIR, ["replica_rejoin.yml", "replica_join.yml"])

    assert done.returncode != 0
    assert "PRECONDITION service_clickhouse_replica_not_attachable" in done.stdout
    assert "logs.access" in done.stdout
    report = json.loads((replica.reports / "clickhouse-main.json").read_text("utf-8"))
    assert report["outcome"] == "refused"
    assert report["code"] == "service_clickhouse_replica_not_attachable"
    assert "No table was dropped" in report["message"]
    # Only reads were sent: no registration removed, nothing created
    assert all(item.startswith("SELECT") for item in replica.statements()), (
        replica.statements()
    )
    state = replica.state()
    assert state["tables"] == {"logs": [logs]}
    assert state["registrations"] == _registrations(("h1", 1), ("h2", 0))


# proves: S-022-16
def test_s022_16_an_active_or_unreported_registration_is_never_removed() -> None:
    local = {
        "server": "h2",
        "databases": ["events"],
        "databaseLines": [json.dumps({"name": "default"})],
        "tableLines": [],
    }
    for active in (True, None):
        found = [
            {
                "database": "events",
                "table": None,
                "shard": "clickhouse-main",
                "replica": "h2",
                "active": active,
            }
        ]
        plan = REPLICAS.rejoin_plan(found, local)
        assert plan["drop"] == []
        assert plan["refused"]
    # Another replica's registration is never this replica's to remove
    found = [
        {
            "database": "events",
            "table": None,
            "shard": "clickhouse-main",
            "replica": "h1",
            "active": False,
        }
    ]
    assert REPLICAS.rejoin_plan(found, local) == {"drop": [], "refused": []}
