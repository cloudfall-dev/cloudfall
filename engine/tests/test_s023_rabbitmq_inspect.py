"""What inspect reads of a RabbitMQ service: its accounts and its cluster (S-023).

The role's own RabbitMQ tasks, and those that write the observation, run for
real on localhost against a stand-in ``rabbitmqctl`` and
``rabbitmq-diagnostics``, in a play with the inspect playbook's own strategy
and its own choice of services. ``h1`` is the service's home and ``h2`` the
server after it, so a failure on the first shows whether the second is still
read. What was written is held to the observed-server schema. A live inspect of
three RabbitMQ nodes is listed in the pull request as unverified.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from cloudfall.observation import load_observations
from rabbitmq_node import fresh_state, write_ctl

ROOT = Path(__file__).parents[2]
INSPECT = ROOT / "engine" / "ansible" / "roles" / "cloudfall_inspect"
PLAYBOOK = ROOT / "engine" / "ansible" / "playbooks" / "inspect.yml"
OBSERVED = ROOT / "config" / "tests" / "observed" / "compliant"
SCHEMAS = ROOT / "config" / "schemas" / "v1"
SERVERS = ("h1", "h2")
NAMES = ["rabbit@h1", "rabbit@h2", "rabbit@h3"]
WRITES = (
    "Create controller observation directory",
    "Write observation snapshot on controller",
)

requires_ansible = pytest.mark.skipif(
    shutil.which("ansible-playbook") is None, reason="ansible-playbook is not on PATH"
)


def _yaml(path: Path) -> Any:  # noqa: ANN401 - a YAML document of any shape.
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _service(nodes: list[str] | None, name: str = "rabbitmq-main") -> dict[str, object]:
    return {
        "id": name,
        "serviceKind": "rabbitmq",
        "server": "h1",
        "rabbitmq": {
            "version": "4.4.1",
            **({} if nodes is None else {"nodes": nodes}),
        },
    }


def _tasks() -> list[dict[str, Any]]:
    """Return the role's RabbitMQ tasks and those that write the observation."""
    found = []
    for task in cast("list[dict[str, Any]]", _yaml(INSPECT / "tasks" / "main.yml")):
        if "RabbitMQ" not in task["name"] and task["name"] not in WRITES:
            continue
        included = task.get("ansible.builtin.include_tasks")
        if included is not None:
            task["ansible.builtin.include_tasks"] = str(INSPECT / "tasks" / included)
        found.append(task)
    return found


class Fleet:
    """h1 and h2, inspected one after the other."""

    def __init__(self, tmp_path: Path, cluster: dict[str, object] | None) -> None:
        """Write the stand-in, whose node does not run when ``cluster`` is None."""
        self.tmp_path = tmp_path
        self.observed = tmp_path / "observed"
        state = fresh_state()
        if cluster is not None:
            state["cluster"] = cluster
        self.ctl, _, self.log = write_ctl(tmp_path / "node", state)

    def inspect(
        self, services: list[dict[str, object]]
    ) -> subprocess.CompletedProcess[str]:
        """Run the tasks on both servers, as the inspect playbook runs its role."""
        (play,) = cast("list[dict[str, Any]]", _yaml(PLAYBOOK))
        (role,) = play.pop("roles")
        play |= {
            "become": False,
            "gather_facts": False,
            "vars": {
                **_yaml(INSPECT / "defaults" / "main.yml"),
                "cloudfall_inspect_rabbitmq_services": role[
                    "cloudfall_inspect_rabbitmq_services"
                ],
                "cloudfall_inspect_server_id": role["cloudfall_inspect_server_id"],
                "cloudfall_inspect_rabbitmq_ctl": str(self.ctl),
                "cloudfall_inspect_rabbitmq_diagnostics": str(self.ctl),
                "cloudfall_inspect_output_directory": str(self.observed),
                "cloudfall_services": services,
            },
            "tasks": _tasks(),
        }
        playbook = self.tmp_path / "inspect-play.yml"
        playbook.write_text(yaml.safe_dump([play]), encoding="utf-8")
        hosts = {
            server: {
                "ansible_connection": "local",
                "ansible_python_interpreter": sys.executable,
                "cloudfall_server_id": server,
                "cloudfall_inspect_snapshot": _yaml(OBSERVED / f"{server}.json"),
            }
            for server in SERVERS
        }
        inventory = self.tmp_path / "inventory.yml"
        inventory.write_text(
            yaml.safe_dump(
                {"all": {"children": {"cloudfall_servers": {"hosts": hosts}}}}
            ),
            encoding="utf-8",
        )
        binary = shutil.which("ansible-playbook")
        assert binary is not None
        return subprocess.run(  # noqa: S603 - fixed binary and arguments.
            [binary, "--inventory", str(inventory), str(playbook)],
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
        )

    def evidence(self) -> dict[str, object]:
        """Return each server's cluster evidence, held to the observed schema."""
        return {
            snapshot.server_id.value: snapshot.spec.get("rabbitmqCluster")
            for snapshot in load_observations(self.observed, SCHEMAS).snapshots
        }

    def accounts(self) -> object:
        """Return the account evidence of h1, the services' home."""
        snapshots = load_observations(self.observed, SCHEMAS).snapshots
        (home,) = (item for item in snapshots if item.server_id.value == "h1")
        return home.spec.get("rabbitmqAccounts")

    def asked_for_the_cluster(self) -> int:
        """Return how many times the cluster's members were read."""
        calls = self.log.read_text(encoding="utf-8").splitlines()
        return sum("cluster_status" in json.loads(call) for call in calls)


@pytest.mark.parametrize(
    "services",
    [
        pytest.param([], id="no-service"),
        pytest.param([_service(None)], id="nodes-not-declared"),
        pytest.param([_service(["h1"])], id="one-node"),
    ],
)
@requires_ansible
def test_a_server_without_a_rabbitmq_cluster_is_inspected_without_one(
    tmp_path: Path, services: list[dict[str, object]]
) -> None:
    fleet = Fleet(tmp_path, {"disk_nodes": NAMES[:1], "running_nodes": NAMES[:1]})

    done = fleet.inspect(services)

    assert done.returncode == 0, done.stdout + done.stderr
    assert fleet.evidence() == {"h1": None, "h2": None}
    assert fleet.asked_for_the_cluster() == 0


@requires_ansible
def test_a_cluster_of_three_is_read_on_its_home_and_the_next_server_follows(
    tmp_path: Path,
) -> None:
    # h3 is down; the service of one node beside the cluster has no evidence
    fleet = Fleet(
        tmp_path,
        {
            "disk_nodes": [NAMES[2], *NAMES[:2]],
            "ram_nodes": [],
            "running_nodes": [NAMES[1], NAMES[0]],
        },
    )

    done = fleet.inspect(
        [_service(["h1"], "rabbitmq-alone"), _service(["h1", "h2", "h3"])]
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert fleet.evidence() == {
        "h1": [
            {
                "service": "rabbitmq-main",
                "available": True,
                "members": NAMES,
                "running": NAMES[:2],
            }
        ],
        "h2": None,
    }
    assert fleet.asked_for_the_cluster() == 1
    read = {
        "available": True,
        "users": ["guest"],
        "usersWithoutPassword": [],
        "vhosts": ["/"],
        "vhostTags": ["/|"],
        "vhostQueueTypes": ["/|classic"],
    }
    assert fleet.accounts() == [
        {"service": "rabbitmq-alone", **read},
        {"service": "rabbitmq-main", **read},
    ]


@requires_ansible
def test_a_cluster_whose_home_does_not_answer_is_reported_as_not_read(
    tmp_path: Path,
) -> None:
    fleet = Fleet(tmp_path, None)
    # Both tools fail on a node that does not run
    fleet.ctl.write_text("#!/bin/sh\nexit 69\n", encoding="utf-8")

    done = fleet.inspect([_service(["h1", "h2", "h3"])])

    assert done.returncode == 0, done.stdout + done.stderr
    assert fleet.evidence() == {
        "h1": [{"service": "rabbitmq-main", "available": False}],
        "h2": None,
    }
    assert fleet.accounts() == [{"service": "rabbitmq-main", "available": False}]
