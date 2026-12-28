"""``interNodeTraffic``: TLS between the nodes as the owner's choice (S-023, #550).

The declaration, its refusals and warning, what the controller derives for
``plain`` (no node certificate without ``clientAccess``, the same port rules),
the services converge's answer to a change of the mode on a running cluster,
and audit's report of each node's running mode are checked here; the role's
own decisions are in ``engine/tests/test_s023_rabbitmq_inter_node_role.py``.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from cloudfall.audit import AuditStatus, audit_inventory
from cloudfall.cli import main
from cloudfall.elasticsearch_converge import RABBITMQ_DELIVERED_VARIABLE
from cloudfall.lifecycle import LifecycleError
from cloudfall.observation import load_observations
from cloudfall.rabbitmq import RabbitmqInterNodeTraffic
from cloudfall.requirements import (
    CertificateRequirement,
    PortRequirement,
    requirements_of,
)
from rabbitmq_project import (
    CLUSTER,
    SCHEMAS,
    edit_server,
    rabbitmq_service,
    write_project,
)
from test_s023_rabbitmq_cluster import (
    ADDRESSES,
    COMPLIANT,
    V6,
    Recorder,
    _converge,
    _hosts,
    _inventory,
    _nftables,
)

if TYPE_CHECKING:
    from pathlib import Path

ONE_NODE = ("h1",)
WARNING = "RABBITMQ_INTER_NODE_UNENCRYPTED"


def _validate(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any]]:
    exit_code = main(
        ["config", "validate", "--project", str(project), "--schemas", str(SCHEMAS)]
    )
    document: dict[str, Any] = json.loads(capsys.readouterr().out)
    return exit_code, document


def _warnings(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [item for item in document["warnings"] if item["code"] == WARNING]


def _plain() -> dict[str, object]:
    return rabbitmq_service(clientAccess=None, interNodeTraffic="plain")


def _placed(project: Path) -> dict[str, list[object]]:
    return {
        item.server_id.value: [requirement.spec for requirement in item.requirements]
        for item in requirements_of(_inventory(project))
    }


def test_the_modes_are_tls_and_plain_tls_when_absent() -> None:
    assert [mode.value for mode in RabbitmqInterNodeTraffic] == ["tls", "plain"]
    assert RabbitmqInterNodeTraffic.from_boundary(None) is RabbitmqInterNodeTraffic.TLS
    with pytest.raises(ValueError, match="none"):
        RabbitmqInterNodeTraffic.from_boundary("none")
    with pytest.raises(TypeError):
        RabbitmqInterNodeTraffic.from_boundary(1)


# proves: S-023-27
@pytest.mark.parametrize(
    ("declared", "rendered"),
    [(None, "tls"), ("tls", "tls"), ("plain", "plain")],
    ids=["absent", "tls", "plain"],
)
def test_s023_27_the_inventory_carries_the_mode_tls_when_absent(
    tmp_path: Path, declared: str | None, rendered: str
) -> None:
    project = write_project(
        tmp_path / "project",
        rabbitmq_service(clientAccess=None, interNodeTraffic=declared),
    )

    hosts = _hosts(project)

    for node in CLUSTER:
        (service,) = (
            item
            for item in hosts[node]["cloudfall_services"]
            if item["id"] == "rabbitmq-main"
        )
        assert service["rabbitmq"]["interNodeTraffic"] == rendered


# proves: S-023-27
def test_s023_27_a_service_on_simple_renders_no_mode(tmp_path: Path) -> None:
    project = write_project(
        tmp_path / "project",
        rabbitmq_service(nodes=None, clientAccess=None),
        servers=ONE_NODE,
    )

    (service,) = _inventory(project).services

    block = service.as_dict()["rabbitmq"]
    assert isinstance(block, dict)
    assert block["profile"] == "simple"
    assert "interNodeTraffic" not in block


# proves: S-023-27
def test_s023_27_inter_node_traffic_none_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = write_project(
        tmp_path / "project", rabbitmq_service(interNodeTraffic="none")
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 80, document
    assert document["error"]["code"] == "CONFIG_INVALID"


# proves: S-023-27
@pytest.mark.parametrize("mode", ["plain", "tls"])
@pytest.mark.parametrize("profile", ["simple", None], ids=["simple", "absent"])
def test_s023_27_inter_node_traffic_without_profile_cluster_is_refused(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    profile: str | None,
) -> None:
    project = write_project(
        tmp_path / "project",
        rabbitmq_service(
            nodes=None, clientAccess=None, profile=profile, interNodeTraffic=mode
        ),
        servers=ONE_NODE,
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 80, document
    assert document["error"]["code"] == "CONFIG_INVALID"
    context = document["error"]["context"]
    assert context["code"] == "service_rabbitmq_inter_node_traffic"
    assert context["field"] == "spec.rabbitmq.interNodeTraffic"
    assert "no link between nodes" in context["message"]


# proves: S-023-28
def test_s023_28_plain_validates_with_one_warning_naming_what_is_left(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The spec's declaration, clientAccess included, on plain
    project = write_project(
        tmp_path / "project", rabbitmq_service(interNodeTraffic="plain")
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 0, document
    (warning,) = _warnings(document)
    assert warning["context"]["service"] == "rabbitmq-main"
    message = warning["message"]
    for words in (
        "full control of a node",
        "the whole cluster",
        "port rules",
        "Erlang cookie",
        "internet",
    ):
        assert words in message


# proves: S-023-28
def test_s023_28_plain_warns_outside_production_and_on_one_node(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = write_project(
        tmp_path / "project",
        rabbitmq_service(
            environment="staging",
            nodes=None,
            clientAccess=None,
            profile="cluster",
            interNodeTraffic="plain",
        ),
        servers=ONE_NODE,
    )
    edit_server(project, "h1", environment="staging")

    exit_code, document = _validate(project, capsys)

    assert exit_code == 0, document
    (warning,) = _warnings(document)
    assert warning["context"]["service"] == "rabbitmq-main"


# proves: S-023-28
@pytest.mark.parametrize("declared", ["tls", None], ids=["tls", "absent"])
def test_s023_28_tls_and_absent_give_no_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], declared: str | None
) -> None:
    project = write_project(
        tmp_path / "project", rabbitmq_service(interNodeTraffic=declared)
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 0, document
    assert _warnings(document) == []


# proves: S-023-29
def test_s023_29_plain_needs_the_ports_from_the_other_two_and_no_certificate(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", _plain())

    placed = _placed(project)
    hosts = _hosts(project)

    for node in CLUSTER:
        others = [item for item in CLUSTER if item != node]
        ports = {
            spec.port.value: [source.value for source in spec.sources]
            for spec in placed[node]
            if isinstance(spec, PortRequirement)
        }
        assert ports == {4369: others, 25672: others}
        assert not [
            spec for spec in placed[node] if isinstance(spec, CertificateRequirement)
        ]
        assert "cloudfall_certificates" not in hosts[node]
        # The nodes meet on their IPv4 and by name, with no certificate paths
        cluster = hosts[node]["cloudfall_rabbitmq_cluster"]["rabbitmq-main"]
        assert cluster["address"] == ADDRESSES[node]
        assert [item["name"] for item in cluster["nodes"]] == [
            f"rabbit@{item}" for item in CLUSTER
        ]
        assert set(cluster) == {"address", "nodes"}


# proves: S-023-29
def test_s023_29_each_ruleset_admits_4369_and_25672_from_the_other_nodes_only(
    tmp_path: Path,
) -> None:
    hosts = _hosts(write_project(tmp_path / "project", _plain()))

    for node in CLUSTER:
        rules = _nftables(hosts[node]["cloudfall_firewall"]).splitlines()
        for port in (4369, 25672):
            admitted = sorted(
                line.strip() for line in rules if f"dport {port} " in line
            )
            assert all("saddr" in line for line in admitted)
            assert {line.split()[2] for line in admitted} == {
                address
                for other in CLUSTER
                if other != node
                for address in (f"{ADDRESSES[other]}/32", V6[other])
            }


# proves: S-023-29
def test_s023_29_the_converge_issues_no_node_certificate(tmp_path: Path) -> None:
    project = write_project(tmp_path / "project", _plain())
    recorder = Recorder()

    _converge(project, recorder)

    assert recorder.delivered.get(RABBITMQ_DELIVERED_VARIABLE, {}) == {}
    assert not any(owner == "rabbitmq" for _, owner in recorder.nodes.keys)
    # The cookie is generated and staged as under tls
    assert "synthetic-cookie" not in json.dumps(recorder.services)


# proves: S-023-30
def test_s023_30_client_access_gives_each_node_its_certificate(
    tmp_path: Path,
) -> None:
    project = write_project(
        tmp_path / "project",
        rabbitmq_service(
            clientAccess={"allowedSources": ["10.0.0.0/24"]}, interNodeTraffic="plain"
        ),
    )

    placed = _placed(project)
    hosts = _hosts(project)

    for node in CLUSTER:
        (certificate,) = (
            spec for spec in placed[node] if isinstance(spec, CertificateRequirement)
        )
        # The names a client reaches the node at
        assert [name.value for name in certificate.subject_names] == [
            f"{node}.example.internal",
            ADDRESSES[node],
        ]
        assert [item["name"] for item in hosts[node]["cloudfall_certificates"]] == [
            "rabbitmq"
        ]
        access = hosts[node]["cloudfall_rabbitmq_client_access"]["rabbitmq-main"]
        assert access["address"] == ADDRESSES[node]
        assert access["port"] == 5671
        rules = _nftables(hosts[node]["cloudfall_firewall"]).splitlines()
        assert any(
            "ip saddr 10.0.0.0/24 tcp dport 5671 accept" in line for line in rules
        )
        # The cluster entry still names no certificate: no inter-node TLS
        cluster = hosts[node]["cloudfall_rabbitmq_cluster"]["rabbitmq-main"]
        assert set(cluster) == {"address", "nodes"}


# proves: S-023-31
@pytest.mark.parametrize(
    ("declared", "running"), [("plain", "tls"), ("tls", "plain")]
)
def test_s023_31_a_change_of_the_mode_answers_precondition(
    tmp_path: Path, declared: str, running: str
) -> None:
    project = write_project(
        tmp_path / "project",
        rabbitmq_service(clientAccess=None, interNodeTraffic=declared),
    )
    message = (
        f"RabbitMQ service rabbitmq-main runs interNodeTraffic: {running} on "
        f"rabbit@h1, and its declaration says {declared}"
    )
    recorder = Recorder(
        refusal={
            "service": "rabbitmq-main",
            "server": "h1",
            "outcome": "refused",
            "code": "service_rabbitmq_inter_node_traffic_change",
            "message": message,
        }
    )

    with pytest.raises(LifecycleError) as error:
        _converge(project, recorder)

    assert error.value.code == "service_rabbitmq_inter_node_traffic_change"
    assert error.value.detail == message
    assert error.value.context["server"] == "h1"


def _audit(
    tmp_path: Path,
    service: dict[str, object],
    evidence: dict[str, list[dict[str, object]] | None],
) -> dict[str, list[dict[str, object]]]:
    project = write_project(tmp_path / "project", service)
    observations = tmp_path / "observed"
    observations.mkdir()
    for node, entries in evidence.items():
        document = json.loads((COMPLIANT / "h1.json").read_text(encoding="utf-8"))
        document["metadata"]["id"] = node
        document["spec"]["server"] = node
        if entries is not None:
            document["spec"]["rabbitmqInterNode"] = entries
        (observations / f"{node}.json").write_text(
            json.dumps(document), encoding="utf-8"
        )
    report = audit_inventory(
        _inventory(project), load_observations(observations, SCHEMAS)
    )
    return {
        server.server_id: [
            {
                "status": check.status,
                "desired": check.desired,
                "observed": check.observed,
                "message": check.message,
            }
            for check in server.checks
            if check.check == "rabbitmq.interNode[rabbitmq-main]"
        ]
        for server in report.servers
    }


def _mode(mode: str) -> list[dict[str, object]]:
    return [{"service": "rabbitmq-main", "available": True, "mode": mode}]


# proves: S-023-32
@pytest.mark.parametrize("declared", ["tls", "plain"])
def test_s023_32_audit_reports_each_nodes_mode_beside_the_declared(
    tmp_path: Path, declared: str
) -> None:
    found = _audit(
        tmp_path,
        rabbitmq_service(clientAccess=None, interNodeTraffic=declared),
        {node: _mode(declared) for node in CLUSTER},
    )

    for node in CLUSTER:
        (check,) = found[node]
        assert check["status"] is AuditStatus.COMPLIANT
        assert check["desired"] == {
            "node": f"rabbit@{node}",
            "interNodeTraffic": declared,
        }
        assert check["observed"] == {
            "node": f"rabbit@{node}",
            "interNodeTraffic": declared,
        }


# proves: S-023-32
def test_s023_32_a_node_restarted_without_tls_is_drift_naming_it(
    tmp_path: Path,
) -> None:
    found = _audit(
        tmp_path,
        rabbitmq_service(clientAccess=None),
        {"h1": _mode("tls"), "h2": _mode("plain"), "h3": _mode("tls")},
    )

    (h2,) = found["h2"]
    assert h2["status"] is AuditStatus.DRIFT
    message = str(h2["message"])
    assert message.startswith(
        "rabbit@h2 runs interNodeTraffic plain, and tls is declared"
    )
    assert h2["observed"] == {"node": "rabbit@h2", "interNodeTraffic": "plain"}
    assert found["h1"][0]["status"] is AuditStatus.COMPLIANT
    assert found["h3"][0]["status"] is AuditStatus.COMPLIANT


def test_audit_is_unknown_when_the_mode_was_not_read(tmp_path: Path) -> None:
    found = _audit(
        tmp_path,
        rabbitmq_service(clientAccess=None),
        {
            "h1": [{"service": "rabbitmq-main", "available": False}],
            "h2": None,
        },
    )

    assert found["h1"][0]["status"] is AuditStatus.UNKNOWN
    assert found["h2"][0]["status"] is AuditStatus.UNKNOWN


def test_one_node_has_no_inter_node_check(tmp_path: Path) -> None:
    found = _audit(
        tmp_path,
        rabbitmq_service(
            nodes=None, clientAccess=None, profile="cluster", interNodeTraffic="plain"
        ),
        {"h1": None},
    )

    assert found["h1"] == []
