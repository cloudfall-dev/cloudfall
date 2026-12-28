"""The ``cloudfall_rabbitmq`` role with ``interNodeTraffic`` (S-023, #550).

Three Debian 13 hosts are what a live cluster needs, so the role's decisions
are evaluated with Ansible's own templating and its settings rendered from
its templates; the refusal of a change of the mode runs for real on localhost
against a stand-in ``systemctl`` and ``/proc``. What only three live hosts
prove (a message published through ``h1`` and consumed through ``h3`` on
``plain``, a node with another cookie that does not join, the cluster taking
publishes while a change is refused) is listed in the pull request as
unverified.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast

import yaml
from cloudfall.rabbitmq import RabbitmqInterNodeTraffic
from test_s023_rabbitmq_cluster_role import (
    ADDRESSES,
    THREE,
    _env_block,
    _play,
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


READ_ERLANG = "Read where Erlang keeps its TLS distribution"


# proves: S-023-9
def test_tls_keeps_the_managed_file_byte_for_byte() -> None:
    for variables in (
        _three("h2"),
        _three(
            "h2",
            cloudfall_rabbitmq_service=_service(
                JOBS, nodes=THREE, interNodeTraffic="tls"
            ),
        ),
    ):
        assert _render("90-cloudfall-listeners.conf.j2", variables).splitlines() == [
            "# Managed by Cloudfall: replaced on every converge (S-023)",
            "# Clients on loopback only, in plain text",
            "listeners.tcp.default = 127.0.0.1:5672",
            "listeners.ssl = none",
            (
                "# A node of three: the inter-node port on the node's IPv4,"
                " over TLS, open to"
            ),
            "# the other nodes only",
            "distribution.listener.interface = 203.0.113.12",
            "distribution.listener.port_range.min = 25672",
            "distribution.listener.port_range.max = 25672",
        ]
        read = _task(READ_ERLANG, _tasks("cluster.yml"))
        assert _template(f"{{{{ {read['when']} }}}}", variables) is True


# proves: S-023-29
def test_plain_says_and_does_nothing_tls_between_nodes() -> None:
    for server in THREE:
        variables = _plain(server)

        comments = [
            line
            for line in _render(
                "90-cloudfall-listeners.conf.j2", variables
            ).splitlines()
            if line.startswith("#")
        ]
        assert not [line for line in comments if "TLS" in line]
        assert "stock" in " ".join(comments)
        # The TLS-distribution read is skipped, and nothing reads its result
        read = _task(READ_ERLANG, _tasks("cluster.yml"))
        assert read["when"] == "cloudfall_rabbitmq_inter_node_tls | bool"
        assert _template(f"{{{{ {read['when']} }}}}", variables) is False
        skipped = {**variables, "cloudfall_rabbitmq_erl_ssl": {"skipped": True}}
        assert TLS_ARGS not in _env_block(skipped)
    # The task that imports cluster.yml names what runs in both modes
    imports = [
        task
        for task in _tasks("main.yml")
        if task.get("ansible.builtin.import_tasks") == "cluster.yml"
    ]
    assert len(imports) == 1
    assert "TLS" not in imports[0]["name"]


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
    assert "cloudfall_rabbitmq_membership.members | length > 1" in refuse["when"]
    assert _template("{{ cloudfall_rabbitmq_clustered }}", one) is False
    assert _template("{{ cloudfall_rabbitmq_needs_certificate }}", one) is False
    # The two nodes that join meet it in the declared mode
    assert TLS_ARGS not in _env_block(_plain("h1"))


# proves: S-023-31
def test_s023_31_the_refusal_comes_before_any_change() -> None:
    names = [task["name"] for task in _tasks("main.yml")]
    refuse = names.index(REFUSE)
    assert names.index("Refuse a converge while the cluster has no majority") < refuse
    assert refuse < names.index(
        "Install the RabbitMQ repository and the Erlang of the Debian release"
    )
    reads = _tasks("inter_node.yml")
    for name in (
        "Read the process of the running node",
        "Read the arguments the running node started with",
    ):
        task = _task(name, reads)
        assert task["failed_when"] is False
    assert _task("Read the process of the running node", reads)["changed_when"] is False
    assert _defaults()["cloudfall_rabbitmq_inter_node_change_code"] == (
        "service_rabbitmq_inter_node_traffic_change"
    )


def _running_node(tmp_path: Path, arguments: list[str] | None) -> dict[str, str]:
    """Write a stand-in systemctl and /proc; ``None`` is a node that does not run."""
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
    return {
        "cloudfall_rabbitmq_systemctl": str(systemctl),
        "cloudfall_rabbitmq_proc_directory": str(proc),
    }


BEAM = "/usr/lib/erlang/erts-15/bin/beam.smp"
TLS_NODE = [BEAM, "-W", "w", "-proto_dist", "inet_tls"]
PLAIN_NODE = [BEAM, "-W", "w", "-sname", "rabbit"]


def _refusal_play(
    tmp_path: Path, declared: str, arguments: list[str] | None
) -> tuple[Any, int | None, Path]:
    reports = tmp_path / "reports"
    reports.mkdir()
    tasks = yaml.safe_load((ROLE / "tasks" / "inter_node.yml").read_text("utf-8"))
    done, changed = _play(
        tmp_path,
        [
            *tasks,
            # Never reached when refused: the converge stopped before any change
            {"name": "Change the node", "ansible.builtin.meta": "noop"},
        ],
        {
            "cloudfall_server_id": "h1",
            "cloudfall_hostname": "h1.example.internal",
            "cloudfall_rabbitmq_service": _service(
                JOBS, nodes=THREE, interNodeTraffic=declared
            ),
            "cloudfall_rabbitmq_report_directory": str(reports),
            **_running_node(tmp_path, arguments),
        },
    )
    return done, changed, reports


# proves: S-023-31
@requires_ansible
def test_s023_31_tls_to_plain_on_a_running_cluster_stops_with_precondition(
    tmp_path: Path,
) -> None:
    done, _, reports = _refusal_play(tmp_path, "plain", TLS_NODE)

    assert done.returncode != 0
    assert "PRECONDITION service_rabbitmq_inter_node_traffic_change" in done.stdout
    assert "Change the node" not in done.stdout
    report = json.loads((reports / "rabbitmq-main.json").read_text("utf-8"))
    assert report["outcome"] == "refused"
    assert report["code"] == "service_rabbitmq_inter_node_traffic_change"
    assert "runs interNodeTraffic: tls" in report["message"]
    assert "its declaration says plain" in report["message"]
    assert "no node was restarted" in report["message"]


# proves: S-023-31
@requires_ansible
def test_s023_31_plain_to_tls_on_a_running_cluster_stops_with_precondition(
    tmp_path: Path,
) -> None:
    done, _, reports = _refusal_play(tmp_path, "tls", PLAIN_NODE)

    assert done.returncode != 0
    report = json.loads((reports / "rabbitmq-main.json").read_text("utf-8"))
    assert report["code"] == "service_rabbitmq_inter_node_traffic_change"
    assert "runs interNodeTraffic: plain" in report["message"]
    assert "its declaration says tls" in report["message"]


# proves: S-023-31
@requires_ansible
def test_s023_31_the_declared_mode_or_a_stopped_node_goes_on(tmp_path: Path) -> None:
    for name, declared, arguments in (
        ("same-tls", "tls", TLS_NODE),
        ("same-plain", "plain", PLAIN_NODE),
        ("stopped", "plain", None),
    ):
        directory = tmp_path / name
        directory.mkdir()
        done, changed, reports = _refusal_play(directory, declared, arguments)

        assert done.returncode == 0, done.stdout + done.stderr
        assert changed == 0
        assert list(reports.iterdir()) == []
