"""What inspect reads of each RabbitMQ node's inter-node mode (S-023, #550).

The role's RabbitMQ tasks and those that write the observation run for real
on localhost, as the inspect playbook runs them on ``h1`` and ``h2``, against
a stand-in ``systemctl`` and ``/proc`` that give the running node's process
and its arguments. What was written is held to the observed-server schema;
audit's reading of it is in ``sdk/tests/test_s023_rabbitmq_inter_node.py``.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from cloudfall.observation import load_observations
from rabbitmq_node import fresh_state, write_ctl
from test_s023_rabbitmq_inspect import (
    INSPECT,
    OBSERVED,
    PLAYBOOK,
    SCHEMAS,
    SERVERS,
    _service,
    _tasks,
    _yaml,
)

if TYPE_CHECKING:
    from pathlib import Path

requires_ansible = pytest.mark.skipif(
    shutil.which("ansible-playbook") is None, reason="ansible-playbook is not on PATH"
)
BEAM = "/usr/lib/erlang/erts-15/bin/beam.smp"


def _inspect(
    tmp_path: Path, services: list[dict[str, object]], arguments: list[str] | None
) -> dict[str, object]:
    """Inspect h1 and h2; return each one's inter-node evidence.

    ``arguments`` are the running node's, ``None`` for a node that does not
    run.
    """
    ctl, _, _ = write_ctl(tmp_path / "node", fresh_state())
    pid = "0" if arguments is None else "4242"
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(f"#!/bin/sh\necho {pid}\n", encoding="utf-8")
    systemctl.chmod(0o755)
    proc = tmp_path / "proc"
    if arguments is not None:
        (proc / pid).mkdir(parents=True)
        (proc / pid / "cmdline").write_bytes(
            b"".join(item.encode() + b"\0" for item in arguments)
        )
    observed = tmp_path / "observed"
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
            "cloudfall_inspect_rabbitmq_ctl": str(ctl),
            "cloudfall_inspect_rabbitmq_diagnostics": str(ctl),
            "cloudfall_inspect_rabbitmq_systemctl": str(systemctl),
            "cloudfall_inspect_rabbitmq_proc_directory": str(proc),
            "cloudfall_inspect_output_directory": str(observed),
            "cloudfall_services": services,
        },
        "tasks": _tasks(),
    }
    playbook = tmp_path / "inspect-play.yml"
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
    inventory = tmp_path / "inventory.yml"
    inventory.write_text(
        yaml.safe_dump({"all": {"children": {"cloudfall_servers": {"hosts": hosts}}}}),
        encoding="utf-8",
    )
    binary = shutil.which("ansible-playbook")
    assert binary is not None
    done = subprocess.run(  # noqa: S603 - fixed binary and arguments.
        [binary, "--inventory", str(inventory), str(playbook)],
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return {
        snapshot.server_id.value: snapshot.spec.get("rabbitmqInterNode")
        for snapshot in load_observations(observed, SCHEMAS).snapshots
    }


# proves: S-023-32
@pytest.mark.parametrize(
    ("arguments", "mode"),
    [
        pytest.param([BEAM, "-proto_dist", "inet_tls", "-sname", "rabbit"], "tls"),
        pytest.param([BEAM, "-sname", "rabbit"], "plain"),
    ],
    ids=["tls", "plain"],
)
@requires_ansible
def test_s023_32_inspect_records_each_nodes_running_mode(
    tmp_path: Path, arguments: list[str], mode: str
) -> None:
    # h1 and h2 are both nodes of the cluster; the service of one node has none
    evidence = _inspect(
        tmp_path,
        [_service(["h1"], "rabbitmq-alone"), _service(["h1", "h2", "h3"])],
        arguments,
    )

    entry = {"service": "rabbitmq-main", "available": True, "mode": mode}
    assert evidence == {"h1": [entry], "h2": [entry]}


@requires_ansible
def test_a_node_that_does_not_run_is_recorded_as_not_read(tmp_path: Path) -> None:
    evidence = _inspect(tmp_path, [_service(["h1", "h2", "h3"])], None)

    entry = {"service": "rabbitmq-main", "available": False}
    assert evidence == {"h1": [entry], "h2": [entry]}


@requires_ansible
def test_a_server_of_no_cluster_records_no_mode(tmp_path: Path) -> None:
    evidence = _inspect(tmp_path, [_service(["h1"])], [BEAM, "-sname", "rabbit"])

    assert evidence == {"h1": None, "h2": None}
