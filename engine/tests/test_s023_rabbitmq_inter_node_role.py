"""The ``cloudfall_rabbitmq`` role with ``interNodeTraffic`` (S-023, #550).

Three Debian 13 hosts are what a live cluster needs, so the role's decisions
are evaluated with Ansible's own templating and its settings rendered from
its templates; the refusal of a change of the mode runs for real on localhost
against a stand-in ``systemctl``, ``/proc`` and ``rabbitmq-diagnostics`` for
each of the three nodes. What only three live hosts
prove (a message published through ``h1`` and consumed through ``h3`` on
``plain``, a node with another cookie that does not join, the cluster taking
publishes while a change is refused) is listed in the pull request as
unverified.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from cloudfall.rabbitmq import RabbitmqInterNodeTraffic
from rabbitmq_node import fresh_state, write_ctl
from test_s023_rabbitmq_cluster_role import (
    ADDRESSES,
    THREE,
    _env_block,
    _rendered_cluster,
    _three,
    requires_ansible,
)
from test_s023_rabbitmq_cluster_role import CLUSTER as CLUSTER_FILTERS
from test_s023_rabbitmq_role import (
    JOBS,
    ROLE,
    _defaults,
    _holds,
    _render,
    _service,
    _settings,
    _task,
    _tasks,
    _template,
    _variables,
)

if TYPE_CHECKING:
    from pathlib import Path

ACCESS = {"allowedSources": ["10.0.0.0/24"]}
TLS_ARGS = "-proto_dist inet_tls"


def _plain_cluster(server: str) -> dict[str, object]:
    """Return what the inventory renders for ``server`` on plain: no TLS files."""
    rendered = cast("dict[str, dict[str, object]]", _rendered_cluster(server))
    entry = rendered["rabbitmq-main"]
    return {"rabbitmq-main": {"address": entry["address"], "nodes": entry["nodes"]}}


def _plain(server: str = "h1", **rabbitmq: object) -> dict[str, object]:
    return _three(
        server,
        cloudfall_rabbitmq_service=_service(
            JOBS, nodes=THREE, interNodeTraffic="plain", **rabbitmq
        ),
        cloudfall_rabbitmq_cluster=_plain_cluster(server),
    )


def _client_access(server: str) -> dict[str, object]:
    return {
        "rabbitmq-main": {
            "address": ADDRESSES[server],
            "port": 5671,
            "certificatePath": "/etc/rabbitmq/cloudfall/node.crt",
            "keyPath": "/etc/rabbitmq/cloudfall/node.key",
            "caPath": "/etc/rabbitmq/cloudfall/ca.crt",
        }
    }


def test_the_modes_are_the_sdks() -> None:
    assert _defaults()["cloudfall_rabbitmq_inter_node_modes"] == [
        mode.value for mode in RabbitmqInterNodeTraffic
    ]
    spec = yaml.safe_load(
        (ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8")
    )
    options = spec["argument_specs"]["main"]["options"]["cloudfall_rabbitmq_service"]
    traffic = options["options"]["rabbitmq"]["options"]["interNodeTraffic"]
    assert traffic["choices"] == ["tls", "plain"]
    assert traffic["required"] is False


def test_the_running_mode_is_read_from_the_nodes_arguments() -> None:
    mode = CLUSTER_FILTERS.distribution_mode
    assert mode("beam.smp\0-proto_dist\0inet_tls\0") == "tls"
    assert mode("beam.smp\0-sname\0rabbit\0") == "plain"
    # The words apart are not the flag
    assert mode("beam.smp\0-proto_dist\0inet_tcp\0inet_tls\0") == "plain"


# proves: S-023-9
def test_s023_9_tls_and_absent_render_the_cluster_as_before() -> None:
    absent = _three("h2")
    declared = _three(
        "h2",
        cloudfall_rabbitmq_service=_service(JOBS, nodes=THREE, interNodeTraffic="tls"),
    )
    for name in ("90-cloudfall-listeners.conf.j2", "inter_node_tls.config.j2"):
        assert _render(name, declared) == _render(name, absent)
    assert _env_block(declared) == _env_block(absent)
    assert TLS_ARGS in _env_block(absent)
    install = _task("Install the inter-node TLS options", _tasks("cluster.yml"))
    assert install["when"] == "cloudfall_rabbitmq_inter_node_tls | bool"
    assert _template(f"{{{{ {install['when']} }}}}", absent) is True


# proves: S-023-29
def test_s023_29_plain_nodes_speak_the_stock_distribution() -> None:
    for server in THREE:
        variables = _plain(server)

        assert _env_block(variables).splitlines() == [
            f"NODENAME=rabbit@{server}",
            f"ERL_EPMD_ADDRESS=127.0.0.1,{ADDRESSES[server]}",
        ]
        install = _task("Install the inter-node TLS options", _tasks("cluster.yml"))
        assert _template(f"{{{{ {install['when']} }}}}", variables) is False
        # No certificate is prepared without clientAccess
        assert _template("{{ cloudfall_rabbitmq_needs_certificate }}", variables) is (
            False
        )
        # The nodes still meet on their IPv4, by name, as a cluster of three
        settings = _settings(variables)
        assert settings["distribution.listener.interface"] == ADDRESSES[server]
        assert settings["listeners.ssl"] == "none"
        assert [
            settings[f"cluster_formation.classic_config.nodes.{index}"]
            for index in (1, 2, 3)
        ] == [f"rabbit@{node}" for node in THREE]
        assert _template("{{ cloudfall_rabbitmq_allowed_listeners }}", variables) == [
            f"{ADDRESSES[server]}:4369",
            f"{ADDRESSES[server]}:25672",
        ]
        # Every node still resolves the others at their IPv4, in both modes
        node = cast("dict[str, Any]", _plain_cluster(server)["rabbitmq-main"])
        assert len(str(CLUSTER_FILTERS.hosts_lines(node["nodes"])).splitlines()) == 3
        hosts = _task(
            "Resolve every node's hostname to its address", _tasks("cluster.yml")
        )
        assert "when" not in hosts
        for name in (
            "Validate RabbitMQ service target and declaration",
            "Require the node's rendered cluster",
        ):
            assert _holds(_task(name, _tasks("main.yml")), variables)


# proves: S-023-30
def test_s023_30_plain_with_client_access_serves_clients_with_a_certificate() -> None:
    for server in THREE:
        variables = {
            **_plain(server, clientAccess=ACCESS),
            "cloudfall_rabbitmq_client_access": _client_access(server),
        }

        needs = _template("{{ cloudfall_rabbitmq_needs_certificate }}", variables)
        assert needs is True
        assert (
            _template("{{ cloudfall_rabbitmq_certificate }}", variables)
            == (_client_access(server)["rabbitmq-main"])
        )
        settings = _settings(variables)
        assert settings["listeners.ssl.default"] == f"{ADDRESSES[server]}:5671"
        assert settings["ssl_options.certfile"] == "/etc/rabbitmq/cloudfall/node.crt"
        assert TLS_ARGS not in _env_block(variables)
        install = _task("Install the inter-node TLS options", _tasks("cluster.yml"))
        assert _template(f"{{{{ {install['when']} }}}}", variables) is False
        assert _template("{{ cloudfall_rabbitmq_allowed_listeners }}", variables) == [
            f"{ADDRESSES[server]}:4369",
            f"{ADDRESSES[server]}:25672",
            f"{ADDRESSES[server]}:5671",
        ]


VALIDATE = "Validate RabbitMQ service target and declaration"
REFUSE = "Refuse a change of interNodeTraffic on a running cluster"


def test_inter_node_traffic_without_profile_cluster_is_refused_by_the_role() -> None:
    validate = _task(VALIDATE, _tasks("main.yml"))
    simple = _service(JOBS, interNodeTraffic="plain")
    assert not _holds(validate, _variables(cloudfall_rabbitmq_service=simple))
    unknown = _service(JOBS, nodes=THREE, interNodeTraffic="none")
    assert not _holds(validate, _three(cloudfall_rabbitmq_service=unknown))


# proves: S-023-31
def test_s023_31_one_node_of_profile_cluster_converges_to_plain() -> None:
    one = _variables(
        cloudfall_rabbitmq_service=_service(
            JOBS, profile="cluster", interNodeTraffic="plain"
        )
    )
    assert _holds(_task(VALIDATE, _tasks("main.yml")), one)
    # One node has no link yet: the change is not refused, and nothing TLS
    refuse = _task(REFUSE, _tasks("main.yml"))
    assert "cloudfall_rabbitmq_clustered | bool" in refuse["when"]
    assert _template("{{ cloudfall_rabbitmq_clustered }}", one) is False
    assert _template("{{ cloudfall_rabbitmq_needs_certificate }}", one) is False
    # The two nodes that join meet it in the declared mode
    assert TLS_ARGS not in _env_block(_plain("h1"))


# proves: S-023-31
def test_s023_31_the_refusal_comes_before_any_change() -> None:
    names = [task["name"] for task in _tasks("main.yml")]
    refuse = names.index(REFUSE)
    assert names.index("Refuse a converge while the cluster has no majority") < refuse
    # Before the first task that changes a node: the version change, the
    # package, rabbitmq-env.conf, the managed settings, and the restart
    for name in (
        "Install the RabbitMQ repository and the Erlang of the Debian release",
        "Change the RabbitMQ version of every node one at a time",
        "Install the managed settings",
        "Keep the node's name and epmd on loopback",
        "Start the node with its settings",
    ):
        assert refuse < names.index(name)
    reads = _tasks("inter_node.yml")
    for name in (
        "Read the process of each node's RabbitMQ",
        "Read the arguments each running node started with",
        "Read the cluster each running node is a member of",
    ):
        task = _task(name, reads)
        assert task["failed_when"] is False
        # A node that is down adds no mode, as a stopped one
        assert task["ignore_unreachable"] is True
    assert _task("Read the process of each node's RabbitMQ", reads)["changed_when"] is (
        False
    )
    assert _defaults()["cloudfall_rabbitmq_inter_node_change_code"] == (
        "service_rabbitmq_inter_node_traffic_change"
    )


def _node_stand_ins(
    directory: Path, arguments: list[str] | None, cluster: dict[str, list[str]]
) -> dict[str, str]:
    """Write one node's stand-in systemctl, /proc and rabbitmq-diagnostics.

    ``None`` is a node that does not run: no process, and no cluster to report.
    """
    directory.mkdir(parents=True)
    pid = "0" if arguments is None else "4242"
    systemctl = directory / "systemctl"
    systemctl.write_text(f"#!/bin/sh\necho {pid}\n", encoding="utf-8")
    systemctl.chmod(0o755)
    proc = directory / "proc"
    state = fresh_state()
    if arguments is not None:
        (proc / pid).mkdir(parents=True)
        (proc / pid / "cmdline").write_bytes(
            b"".join(item.encode() + b"\0" for item in arguments)
        )
        state["cluster"] = cluster
    diagnostics, _, _ = write_ctl(directory / "diagnostics", state)
    return {
        "cloudfall_rabbitmq_systemctl": str(systemctl),
        "cloudfall_rabbitmq_proc_directory": str(proc),
        "cloudfall_rabbitmq_diagnostics": str(diagnostics),
    }


BEAM = "/usr/lib/erlang/erts-15/bin/beam.smp"
TLS_NODE = [BEAM, "-W", "w", "-proto_dist", "inet_tls"]
PLAIN_NODE = [BEAM, "-W", "w", "-sname", "rabbit"]
# Never reached when refused: the converge stopped before any change
CHANGES = [
    {
        "name": "Keep the node's name and epmd on loopback",
        "ansible.builtin.meta": "noop",
    },
    {"name": "Start the node with its settings", "ansible.builtin.meta": "noop"},
]


def _refusal_play(
    tmp_path: Path,
    declared: str,
    running: dict[str, list[str] | None],
    members: list[str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], int | None, Path]:
    """Run inter_node.yml on the home, ``h1``, of three nodes on localhost.

    ``running`` gives each node's arguments, ``None`` for one that does not
    run; every running node reports ``members`` (the three by default).
    """
    reports = tmp_path / "reports"
    reports.mkdir()
    names = [f"rabbit@{node}" for node in THREE]
    cluster = {
        "disk_nodes": names if members is None else members,
        "ram_nodes": [],
        "running_nodes": [
            f"rabbit@{node}" for node in THREE if running[node] is not None
        ],
    }
    inventory = tmp_path / "inventory.yml"
    inventory.write_text(
        yaml.safe_dump(
            {
                "all": {
                    "hosts": {
                        node: {
                            "cloudfall_hostname": f"{node}.example.internal",
                            "ansible_connection": "local",
                            "ansible_python_interpreter": sys.executable,
                            # Each node's own stand-ins, which the home's
                            # delegated reads find in the node's variables
                            **_node_stand_ins(tmp_path / node, running[node], cluster),
                        }
                        for node in THREE
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    tasks = yaml.safe_load((ROLE / "tasks" / "inter_node.yml").read_text("utf-8"))
    playbook = tmp_path / "inter-node-play.yml"
    playbook.write_text(
        yaml.safe_dump(
            [
                {
                    "name": "Replay inter_node.yml of cloudfall_rabbitmq",
                    "hosts": "h1",
                    "gather_facts": False,
                    "vars": {
                        **_defaults(),
                        "cloudfall_server_id": "h1",
                        "cloudfall_hostname": "h1.example.internal",
                        "cloudfall_rabbitmq_service": _service(
                            JOBS, nodes=THREE, interNodeTraffic=declared
                        ),
                        "cloudfall_rabbitmq_report_directory": str(reports),
                    },
                    "tasks": [*tasks, *CHANGES],
                }
            ]
        ),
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
        env={**os.environ, "ANSIBLE_FILTER_PLUGINS": str(ROLE / "filter_plugins")},
    )
    recap = re.search(r"h1\s+:\s+ok=\d+\s+changed=(\d+)", done.stdout)
    return done, None if recap is None else int(recap[1]), reports


def _refused(done: subprocess.CompletedProcess[str], reports: Path) -> dict[str, str]:
    assert done.returncode != 0
    assert "PRECONDITION service_rabbitmq_inter_node_traffic_change" in done.stdout
    for change in CHANGES:
        assert change["name"] not in done.stdout
    report = cast(
        "dict[str, str]",
        json.loads((reports / "rabbitmq-main.json").read_text("utf-8")),
    )
    assert report["outcome"] == "refused"
    assert report["code"] == "service_rabbitmq_inter_node_traffic_change"
    assert "no node was restarted" in report["message"]
    return report


# proves: S-023-31
@requires_ansible
def test_s023_31_tls_to_plain_on_a_running_cluster_stops_with_precondition(
    tmp_path: Path,
) -> None:
    done, _, reports = _refusal_play(tmp_path, "plain", dict.fromkeys(THREE, TLS_NODE))

    report = _refused(done, reports)
    assert "runs interNodeTraffic: tls on rabbit@h1" in report["message"]
    assert "its declaration says plain" in report["message"]


# proves: S-023-31
@requires_ansible
def test_s023_31_plain_to_tls_on_a_running_cluster_stops_with_precondition(
    tmp_path: Path,
) -> None:
    done, _, reports = _refusal_play(tmp_path, "tls", dict.fromkeys(THREE, PLAIN_NODE))

    report = _refused(done, reports)
    assert "runs interNodeTraffic: plain" in report["message"]
    assert "its declaration says tls" in report["message"]


# proves: S-023-31
@requires_ansible
def test_s023_31_a_stopped_home_refuses_from_its_running_peers(
    tmp_path: Path,
) -> None:
    # #907: the home's own reads find no process and no cluster, and h2 and
    # h3 run on tls as members of three: the home refuses before it changes
    done, _, reports = _refusal_play(
        tmp_path, "plain", {"h1": None, "h2": TLS_NODE, "h3": TLS_NODE}
    )

    report = _refused(done, reports)
    assert "runs interNodeTraffic: tls on rabbit@h2" in report["message"]
    assert "its declaration says plain" in report["message"]


# proves: S-023-31
@requires_ansible
def test_s023_31_the_declared_mode_a_stopped_cluster_or_one_member_goes_on(
    tmp_path: Path,
) -> None:
    def every(arguments: list[str] | None) -> dict[str, list[str] | None]:
        return dict.fromkeys(THREE, arguments)

    for name, declared, running, members in (
        ("same-tls", "tls", every(TLS_NODE), None),
        ("same-plain", "plain", every(PLAIN_NODE), None),
        ("stopped", "plain", every(None), None),
        # The one node of S-023-23, alone in its cluster, has no link yet
        ("one-member", "plain", {**every(None), "h1": TLS_NODE}, ["rabbit@h1"]),
    ):
        directory = tmp_path / name
        directory.mkdir()
        done, changed, reports = _refusal_play(directory, declared, running, members)

        assert done.returncode == 0, done.stdout + done.stderr
        assert changed == 0
        assert list(reports.iterdir()) == []
        for change in CHANGES:
            assert change["name"] in done.stdout


def test_member_modes_skip_a_node_that_does_not_run_or_is_down() -> None:
    def status(server: str, cmdline: str, members: list[str]) -> dict[str, object]:
        return {
            "rc": 0,
            "stdout": json.dumps(
                {"disk_nodes": members, "ram_nodes": [], "running_nodes": members}
            ),
            "item": {
                "content": base64.b64encode(cmdline.encode()).decode(),
                "item": {"item": server},
            },
        }

    three = [f"rabbit@{node}" for node in THREE]
    reads = [
        {"skipped": True, "item": {"skipped": True, "item": {"item": "h1"}}},
        status("h2", "beam.smp\0-proto_dist\0inet_tls\0", three),
        {"unreachable": True, "item": {"content": "", "item": {"item": "h3"}}},
    ]
    assert CLUSTER_FILTERS.member_modes(reads) == {"h2": "tls"}
    # A node alone in its cluster has no link yet
    alone = [status("h1", "beam.smp\0-sname\0rabbit\0", ["rabbit@h1"])]
    assert CLUSTER_FILTERS.member_modes(alone) == {}
    with pytest.raises(CLUSTER_FILTERS.ClusterStatusError):
        CLUSTER_FILTERS.member_modes([{**status("h2", "", three), "stdout": "x"}])
