"""A ClickHouse pair without a voter, Keeper's quorum or a replica (S-022, #575).

The role's quorum check runs for real on localhost against a stand-in
``clickhouse keeper-client``, whose Keeper can lose its quorum, and inspect's
pair tasks run against it, a stand-in ``clickhouse-client`` and ports the test
opens. Both roles must ask Keeper with the same call: the
stand-in refuses any other. What only live
servers show (inserts taken with one voter stopped and refused with two,
reads answered, and inserts and the missing rows coming back with no
converge) is listed in the pull request as unverified.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from ansible.parsing.dataloader import DataLoader
from clickhouse_client import fresh_state, write_client, write_keeper_client

if TYPE_CHECKING:
    from collections.abc import Iterator

ROOT = Path(__file__).parents[2]
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_clickhouse"
INSPECT = ROOT / "engine" / "ansible" / "roles" / "cloudfall_inspect"
ADDRESSES = {"h1": "203.0.113.11", "h2": "203.0.113.12", "h3": "203.0.113.13"}
ENSEMBLE = (
    "server.1=203.0.113.11:9234;participant;1\n"
    "server.2=203.0.113.12:9234;participant;1\n"
    "server.3=203.0.113.13:9234;participant;1"
)
# A service of one replica that has not grown yet: its only voter on loopback
ALONE = "server.1=127.0.0.1:9234;participant;1"
LOOPBACK_KEEPER = "127.0.0.1:9181"
CERTIFICATE = (
    "/etc/cloudfall/clickhouse/node.crt",
    "/etc/cloudfall/clickhouse/node.key",
    "/etc/cloudfall/clickhouse/ca.crt",
)
CERTIFICATE_PATHS = dict(
    zip(("certificatePath", "keyPath", "caPath"), CERTIFICATE, strict=True)
)
EVENTS: dict[str, object] = {
    "name": "events",
    "owner": "events",
    "passwordRef": {
        "environment": "production",
        "path": "/services/clickhouse-main",
        "key": "EVENTS_PASSWORD",
    },
}

requires_ansible = pytest.mark.skipif(
    shutil.which("ansible-playbook") is None, reason="ansible-playbook is not on PATH"
)


def _service() -> dict[str, object]:
    return {
        "id": "clickhouse-main",
        "serviceKind": "clickhouse",
        "environment": "production",
        "server": "h1",
        "bind": {"address": "127.0.0.1", "port": 9000},
        "clickhouse": {
            "version": "26.8.37.168",
            "maxServerMemoryMb": 4096,
            "replicas": ["h1", "h2"],
            "keeper": {"servers": ["h1", "h2", "h3"]},
            "databases": [EVENTS],
        },
    }


def _voters(addresses: dict[str, str]) -> list[dict[str, object]]:
    """Return the voters of cloudfall_clickhouse_cluster, as rendered."""
    return [
        {
            "id": index,
            "server": server,
            "hostname": f"{server}.example.internal",
            "address": addresses[server],
            "replica": server != "h3",
        }
        for index, server in enumerate(("h1", "h2", "h3"), start=1)
    ]


def _defaults(role: Path) -> dict[str, object]:
    defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text("utf-8"))
    assert isinstance(defaults, dict)
    return cast("dict[str, object]", defaults)


def _with_client(command: object, client: Path) -> list[str]:
    """Return a role's own keeper-client command, run by the stand-in."""
    argv = cast("list[str]", command)
    assert argv[0] == "/usr/bin/clickhouse"
    return [str(client), *argv[1:]]


def _tasks(name: str) -> list[dict[str, Any]]:
    tasks = DataLoader().load_from_file(str(ROLE / "tasks" / name))
    assert isinstance(tasks, list)
    return cast("list[dict[str, Any]]", tasks)


def _run(
    playbook: Path, inventory: str, *, filters: Path | None = None
) -> subprocess.CompletedProcess[str]:
    binary = shutil.which("ansible-playbook")
    assert binary is not None
    environment = dict(os.environ)
    if filters is not None:
        environment["ANSIBLE_FILTER_PLUGINS"] = str(filters)
    return subprocess.run(  # noqa: S603 - fixed binary and arguments.
        [binary, "--inventory", inventory, str(playbook)],
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env=environment,
    )


class Home:
    """The home h1 of a pair, its Keeper stood in for by ``clickhouse``."""

    def __init__(self, tmp_path: Path, keeper: dict[str, str]) -> None:
        """Write the stand-in; ``keeper`` holds what each Keeper endpoint answers."""
        self.tmp_path = tmp_path
        self.keeper, self.log = write_keeper_client(
            tmp_path / "home", keeper, CERTIFICATE
        )
        # A Keeper that ran left its state on the volume
        self.data = tmp_path / "data"
        (self.data / "coordination").mkdir(parents=True)
        self.reports = tmp_path / "reports"
        self.reports.mkdir()

    def converge(self) -> subprocess.CompletedProcess[str]:
        """Run the role's ensemble read on h1, then a task that would change it."""
        inventory = self.tmp_path / "inventory.yml"
        inventory.write_text(
            yaml.safe_dump(
                {
                    "all": {
                        "hosts": {
                            "h1": {
                                "ansible_connection": "local",
                                "ansible_python_interpreter": sys.executable,
                            }
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        defaults = _defaults(ROLE)
        play = [
            {
                "name": "Replay the role's Keeper ensemble read",
                "hosts": "h1",
                "gather_facts": False,
                "vars": {
                    **defaults,
                    **{
                        name: _with_client(defaults[name], self.keeper)
                        for name in (
                            "cloudfall_clickhouse_ensemble_command",
                            "cloudfall_clickhouse_ensemble_loopback_command",
                        )
                    },
                    "cloudfall_server_id": "h1",
                    "cloudfall_clickhouse_service": _service(),
                    "cloudfall_clickhouse_cluster": {
                        "clickhouse-main": {
                            "address": ADDRESSES["h1"],
                            "voters": _voters(ADDRESSES),
                            "keeperPort": 9281,
                            **CERTIFICATE_PATHS,
                        }
                    },
                    "cloudfall_clickhouse_installed_version": "26.8.37.168",
                    "cloudfall_clickhouse_data_path": str(self.data),
                    "cloudfall_clickhouse_config_directory": str(self.tmp_path),
                    "cloudfall_clickhouse_report_directory": str(self.reports),
                },
                "tasks": [
                    {
                        "name": "Read the running Keeper ensemble",
                        "ansible.builtin.include_tasks": str(
                            ROLE / "tasks" / "ensemble_read.yml"
                        ),
                    },
                    # Never reached while Keeper has no quorum
                    {"name": "Restart ClickHouse", "ansible.builtin.meta": "noop"},
                ],
            }
        ]
        playbook = self.tmp_path / "ensemble-play.yml"
        playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
        return _run(playbook, str(inventory), filters=ROLE / "filter_plugins")

    def asked(self) -> list[str]:
        """Return each host the stand-in was asked at, in order."""
        calls = [
            cast("list[str]", json.loads(line))
            for line in self.log.read_text(encoding="utf-8").splitlines()
        ]
        return [call[call.index("--host") + 1] for call in calls]


# proves: S-022-11
@requires_ansible
def test_s022_11_without_quorum_the_converge_stops_with_precondition(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path, {})

    done = home.converge()

    assert done.returncode != 0
    assert "PRECONDITION service_clickhouse_keeper_no_quorum" in done.stdout
    # Stopped before any task that could restart a replica
    assert "TASK [Restart ClickHouse]" not in done.stdout
    report = json.loads((home.reports / "clickhouse-main.json").read_text("utf-8"))
    assert report["outcome"] == "refused"
    assert report["code"] == "service_clickhouse_keeper_no_quorum"
    assert report["server"] == "h1"
    assert (
        "every replicated table is read-only and reads still work"
        in (report["message"])
    )
    assert "no replica was restarted" in report["message"]
    # What Keeper's client said is kept: it may be a certificate, not a voter
    assert "All connection tries failed" in report["message"]
    # Said only once no voter answered
    assert home.asked() == [
        ADDRESSES["h1"],
        "127.0.0.1",
        ADDRESSES["h2"],
        ADDRESSES["h3"],
    ]


# proves: S-022-11
@requires_ansible
def test_s022_11_with_a_quorum_the_converge_goes_on(tmp_path: Path) -> None:
    # One voter stopped leaves two of three: Keeper still has its leader
    home = Home(tmp_path, {f"{ADDRESSES['h1']}:9281": ENSEMBLE})

    done = home.converge()

    assert done.returncode == 0, done.stdout + done.stderr
    assert "TASK [Restart ClickHouse]" in done.stdout
    assert list(home.reports.iterdir()) == []


# proves: S-022-11
@requires_ansible
def test_s022_11_a_home_still_on_loopback_has_not_lost_its_quorum(
    tmp_path: Path,
) -> None:
    # One replica that grows: its only voter answers on loopback alone
    home = Home(tmp_path, {LOOPBACK_KEEPER: ALONE})

    done = home.converge()

    assert done.returncode == 0, done.stdout + done.stderr
    assert "TASK [Restart ClickHouse]" in done.stdout
    assert list(home.reports.iterdir()) == []


# proves: S-022-11
def test_s022_11_one_replica_is_never_asked_for_a_quorum() -> None:
    main = {task["name"]: task for task in _tasks("main.yml")}
    condition = main["Read the running Keeper ensemble"]["when"]
    assert "cloudfall_clickhouse_pair | bool" in str(condition)


@requires_ansible
def test_a_home_that_does_not_answer_is_not_a_lost_quorum(tmp_path: Path) -> None:
    # The home's server is down or cut off; h2 and h3 keep the quorum
    home = Home(tmp_path, {f"{ADDRESSES['h3']}:9281": ENSEMBLE})

    done = home.converge()

    assert done.returncode != 0
    assert "PRECONDITION" not in done.stdout
    assert "answers no Keeper ensemble" in done.stdout
    assert list(home.reports.iterdir()) == []


# proves: S-022-11
def test_s022_11_the_quorum_check_comes_before_any_change() -> None:
    main = _tasks("main.yml")
    names = [task["name"] for task in main]
    read = names.index("Read the running Keeper ensemble")
    # Everything before it reads or refuses; nothing changes the host
    for task in main[:read]:
        assert "ansible.builtin.assert" in task or (
            "ansible.builtin.command" in task and task["changed_when"] is False
        ), task["name"]
    ensemble = [task["name"] for task in _tasks("ensemble_read.yml")]
    refuse = ensemble.index("Refuse a converge while Keeper has no quorum")
    assert refuse < ensemble.index("Decide the voters of this server's Keeper ensemble")
    # The run is the converge's: the services playbook hands the role where
    # to report it, which the converge answers with PRECONDITION
    services = cast(
        "list[dict[str, Any]]",
        DataLoader().load_from_file(
            str(ROOT / "engine" / "ansible" / "playbooks" / "services.yml")
        ),
    )
    (role,) = (
        task
        for task in services[0]["tasks"]
        if task["name"] == "Deploy declared ClickHouse services"
    )
    assert (
        "cloudfall_services_mariadb_report_directory"
        in (role["vars"]["cloudfall_clickhouse_report_directory"])
    )


# proves: S-022-11
def test_s022_11_nothing_turns_a_table_writable_by_force() -> None:
    text = "\n".join(
        path.read_text(encoding="utf-8")
        for folder in ("tasks", "templates", "handlers", "filter_plugins")
        for path in sorted((ROLE / folder).glob("*"))
        if path.is_file()
    )
    # The statements and the flag that make a read-only replicated table
    # writable again without Keeper's data
    for forcing in ("RESTORE REPLICA", "RESTART REPLICA", "force_restore_data"):
        assert forcing not in text


@pytest.fixture
def listening() -> Iterator[int]:
    """Yield a port of 127.0.0.1 that takes connections, as a running voter's."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    try:
        yield int(server.getsockname()[1])
    finally:
        server.close()


def _inspect(
    tmp_path: Path, port: int, addresses: dict[str, str], keeper: dict[str, str]
) -> list[dict[str, object]]:
    """Run inspect's pair tasks on h1; return what it saw.

    ``addresses`` places each server; a stopped one is where nothing listens.
    ``keeper`` holds what each endpoint of its Keeper answers.
    """
    client, _, _ = write_client(tmp_path / "h1", fresh_state())
    keeper_client, _ = write_keeper_client(tmp_path / "h1", keeper, CERTIFICATE)
    config = tmp_path / "h1" / "cloudfall-client.xml"
    config.write_text("<config/>\n", encoding="utf-8")
    evidence = tmp_path / "evidence.json"
    node = {
        "address": addresses["h1"],
        "replica": True,
        "voters": _voters(addresses),
        "replicationPort": port,
        "keeperPort": port,
        "raftPort": port,
        **CERTIFICATE_PATHS,
    }
    defaults = _defaults(INSPECT)
    play = [
        {
            "name": "Replay inspect's ClickHouse pair tasks",
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {
                **{
                    key: value
                    for key, value in defaults.items()
                    if key.startswith("cloudfall_inspect_clickhouse_")
                },
                **{
                    name: _with_client(defaults[name], keeper_client)
                    for name in (
                        "cloudfall_inspect_clickhouse_keeper_command",
                        "cloudfall_inspect_clickhouse_keeper_loopback_command",
                    )
                },
                "cloudfall_inspect_clickhouse_client": str(client),
                "cloudfall_inspect_clickhouse_client_config_path": str(config),
                "cloudfall_inspect_clickhouse_cluster": {"clickhouse-main": node},
                "cloudfall_inspect_clickhouse_probe_timeout": 1,
            },
            "tasks": [
                {
                    "name": "Collect what each replica sees of its ClickHouse pair",
                    "ansible.builtin.include_tasks": str(
                        INSPECT / "tasks" / "clickhouse_cluster.yml"
                    ),
                    "loop": [_service()],
                    "loop_control": {"loop_var": "cloudfall_inspect_clickhouse_pair"},
                },
                {
                    "name": "Write the evidence",
                    "ansible.builtin.copy": {
                        "content": (
                            "{{ cloudfall_inspect_clickhouse_pair_evidence | to_json }}"
                        ),
                        "dest": str(evidence),
                        "mode": "0600",
                    },
                },
            ],
        }
    ]
    playbook = tmp_path / "inspect-play.yml"
    playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
    done = _run(playbook, "localhost,")
    assert done.returncode == 0, done.stdout + done.stderr
    return cast("list[dict[str, object]]", json.loads(evidence.read_text("utf-8")))


# Nothing listens on the IPv6 loopback at the test's port: a stopped server
RUNNING = "127.0.0.1"
STOPPED = "::1"


# proves: S-022-11
@requires_ansible
def test_s022_11_inspect_reads_keeper_without_quorum(
    tmp_path: Path, listening: int
) -> None:
    # h2 and h3 stopped: h1's server answers, its Keeper serves nothing
    addresses = {"h1": RUNNING, "h2": STOPPED, "h3": STOPPED}

    (seen,) = _inspect(tmp_path, listening, addresses, {})

    assert seen == {
        "service": "clickhouse-main",
        "available": True,
        "quorum": False,
        "voters": ["h1"],
        "replicas": ["h1"],
    }


# proves: S-022-12
@requires_ansible
def test_s022_12_inspect_reports_the_replica_it_can_not_reach(
    tmp_path: Path, listening: int
) -> None:
    # h2 stopped: h1 and h3 keep the quorum
    addresses = {"h1": RUNNING, "h2": STOPPED, "h3": RUNNING}

    (seen,) = _inspect(
        tmp_path, listening, addresses, {f"{RUNNING}:{listening}": ENSEMBLE}
    )

    assert seen == {
        "service": "clickhouse-main",
        "available": True,
        "quorum": True,
        "voters": ["h1", "h3"],
        "replicas": ["h1"],
    }


# proves: S-022-11
@requires_ansible
def test_s022_11_inspect_takes_any_voters_answer_as_the_quorum(
    tmp_path: Path, listening: int
) -> None:
    # h1's own Keeper lost the other two, which still have each other: its
    # server uses theirs, so its tables take inserts
    addresses = {"h1": "127.0.0.1", "h2": "localhost", "h3": "localhost"}

    (seen,) = _inspect(
        tmp_path, listening, addresses, {f"localhost:{listening}": ENSEMBLE}
    )

    assert seen["quorum"] is True
    assert seen["voters"] == ["h1", "h2", "h3"]


# proves: S-022-11
@requires_ansible
def test_s022_11_inspect_reads_a_home_that_has_not_grown_as_no_pair_yet(
    tmp_path: Path, listening: int
) -> None:
    addresses = dict.fromkeys(("h1", "h2", "h3"), STOPPED)

    (seen,) = _inspect(tmp_path, listening, addresses, {LOOPBACK_KEEPER: ALONE})

    assert seen == {"service": "clickhouse-main", "available": True, "formed": False}


# proves: S-022-12
@requires_ansible
def test_s022_12_the_inspect_playbook_reads_a_pair_from_each_replica(
    tmp_path: Path,
) -> None:
    """Evaluate the playbook's own choice of the services inspect reads as pairs."""
    playbook = ROOT / "engine" / "ansible" / "playbooks" / "inspect.yml"
    (inspect,) = yaml.safe_load(playbook.read_text("utf-8"))
    chosen = inspect["roles"][0]["cloudfall_inspect_clickhouse_pairs"]
    one = _service() | {
        "id": "clickhouse-one",
        "clickhouse": {"replicas": ["h1"], "keeper": {"servers": ["h1"]}},
    }
    play = [
        {
            "name": "Evaluate the playbook's pairs",
            "hosts": "all",
            "connection": "local",
            "gather_facts": False,
            "vars": {
                "ansible_python_interpreter": sys.executable,
                "cloudfall_server_id": "{{ inventory_hostname }}",
                "cloudfall_services": [
                    {"id": "redis-main", "serviceKind": "redis", "server": "h1"},
                    one,
                    _service(),
                ],
                # The inventory gives a pair's servers an entry, one replica none
                "cloudfall_clickhouse_cluster": {"clickhouse-main": {}},
                "pairs": chosen,
            },
            "tasks": [
                {
                    "name": "Write the pairs",
                    "ansible.builtin.copy": {
                        "content": "{{ pairs | map(attribute='id') | list | to_json }}",
                        "dest": f"{tmp_path}/{{{{ inventory_hostname }}}}.json",
                        "mode": "0600",
                    },
                }
            ],
        }
    ]
    path = tmp_path / "pairs-play.yml"
    path.write_text(yaml.safe_dump(play), encoding="utf-8")

    done = _run(path, "h1,h2,h3,")

    assert done.returncode == 0, done.stdout + done.stderr
    assert {
        server: json.loads((tmp_path / f"{server}.json").read_text("utf-8"))
        for server in ("h1", "h2", "h3")
    } == {"h1": ["clickhouse-main"], "h2": ["clickhouse-main"], "h3": []}
