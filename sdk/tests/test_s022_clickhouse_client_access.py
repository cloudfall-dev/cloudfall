"""What the controller derives for a ClickHouse ``clientAccess`` (S-022, #570).

Each replica's certificate, its TLS client ports in one source-restricted
rule over a port set, the rendered ruleset, and audit's reading of that set
are checked here; the role's own decisions are in
``engine/tests/test_s022_clickhouse_client_access_role.py``.
"""

from __future__ import annotations

import datetime as dt
import json
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import pytest
from clickhouse_project import SCHEMAS, clickhouse_service, write_project
from cloudfall.audit import audit_inventory
from cloudfall.clickhouse_access import CA_PATH, CERTIFICATE_PATH, KEY_PATH
from cloudfall.domain import IpNetworkCidr, NetworkProtocol, ResourceId, TcpPort
from cloudfall.elasticsearch_converge import (
    CLICKHOUSE_DELIVERED_VARIABLE,
    DELIVERED_VARIABLE,
)
from cloudfall.inventory import PlatformInventory, SourceRestrictedFirewallRule
from cloudfall.lifecycle import EngineContext, ExecutionStep, converge_services
from cloudfall.observation import load_observations
from cloudfall.pki import certificate_names, load_or_create_ca
from cloudfall.requirements import (
    CertificateRequirement,
    CertificateUsage,
    PortRequirement,
    requirements_of,
)
from cloudfall.secret_store import SecretStore
from cloudfall.secrets import SopsSecretProvider
from cloudfall.validation import validate_config
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from cryptography import x509
from elasticsearch_hosts import FakeNodes
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).parents[2]
ENGINE = ROOT / "engine"
FIREWALL = ENGINE / "ansible" / "roles" / "cloudfall_firewall" / "templates"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
ADDRESSES = {"h1": "203.0.113.11", "h2": "203.0.113.12"}
SECRETS = (
    "EVENTS_PASSWORD=synthetic-events-value\n"
    "CLOUDFALL_PASSWORD=synthetic-cloudfall-value\n"
)
CLICKHOUSE_PORTS = (9000, 8123, 9440, 8443, 9010, 9181, 9281, 9234, 9363)
RULE = "ip saddr 10.0.0.0/24 tcp dport { 8443, 9440 } accept"


def _one(*, reachable: bool = True) -> dict[str, object]:
    """One replica on h1, with the spec's clientAccess unless told otherwise."""
    if reachable:
        return clickhouse_service(
            replicas=["h1"], keeper={"servers": ["h1"]}, maxServerMemoryMb=4096
        )
    return clickhouse_service(
        replicas=["h1"],
        keeper={"servers": ["h1"]},
        maxServerMemoryMb=4096,
        clientAccess=None,
    )


def _inventory(project: Path) -> PlatformInventory:
    return PlatformInventory.from_state(validate_config(project, SCHEMAS))


def _hosts(project: Path) -> dict[str, dict[str, Any]]:
    rendered = json.loads(json.dumps(render_ansible_inventory(_inventory(project))))
    return cast(
        "dict[str, dict[str, Any]]",
        rendered["all"]["children"]["cloudfall_servers"]["hosts"],
    )


def _nftables(ruleset: dict[str, object]) -> str:
    environment = Environment(
        loader=FileSystemLoader(FIREWALL),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - configuration files are not HTML.
        keep_trailing_newline=True,
        trim_blocks=True,
    )
    return environment.get_template("nftables.conf.j2").render(
        cloudfall_firewall_ruleset=ruleset
    )


# proves: S-022-20
def test_s022_20_each_ruleset_admits_the_tls_ports_from_allowed_sources_only(
    tmp_path: Path,
) -> None:
    # The spec's declaration: two replicas, each with the rule
    hosts = _hosts(write_project(tmp_path / "project", clickhouse_service()))

    for replica in ("h1", "h2"):
        rules = _nftables(hosts[replica]["cloudfall_firewall"]).splitlines()
        clickhouse = [
            line.strip()
            for line in rules
            if any(f"{port}" in line for port in CLICKHOUSE_PORTS) and "dport" in line
        ]
        clients = [line for line in clickhouse if "8443" in line or "9440" in line]
        assert clients == [f'{RULE} comment "clickhouse-main clientAccess"']
        # Every other ClickHouse rule is the pair's own (S-022-9)
        assert all(
            line.endswith(
                (
                    '"clickhouse-main replication"',
                    '"clickhouse-main Keeper client"',
                    '"clickhouse-main Keeper Raft"',
                )
            )
            for line in clickhouse
            if line not in clients
        )
        # No plain port is opened, nor a ClickHouse port from every address
        assert not any(
            f"dport {port} " in line for line in rules for port in (9000, 8123)
        )
        assert all("saddr" in line for line in clickhouse)
        access = hosts[replica]["cloudfall_clickhouse_client_access"]
        assert access["clickhouse-main"] == {
            "address": ADDRESSES[replica],
            "nativePort": 9440,
            "httpsPort": 8443,
            "certificatePath": CERTIFICATE_PATH.value,
            "keyPath": KEY_PATH.value,
            "caPath": CA_PATH.value,
        }
    # The third voter holds no replica, so it takes no client
    assert "cloudfall_clickhouse_client_access" not in hosts["h3"]
    voter = _nftables(hosts["h3"]["cloudfall_firewall"])
    assert "8443" not in voter
    assert "9440" not in voter


# proves: S-022-20
def test_s022_20_each_replica_needs_a_certificate_its_clients_verify(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", _one(), servers=("h1",))

    (server,) = requirements_of(_inventory(project))
    specs = [item.spec for item in server.requirements]

    (certificate,) = (
        spec for spec in specs if isinstance(spec, CertificateRequirement)
    )
    assert certificate.usage is CertificateUsage.SERVER_AND_CLIENT
    assert [name.value for name in certificate.subject_names] == [
        "h1.example.internal",
        ADDRESSES["h1"],
    ]
    assert (
        certificate.certificate_path,
        certificate.key_path,
        certificate.ca_path,
    ) == (CERTIFICATE_PATH, KEY_PATH, CA_PATH)
    # The sources are networks, not servers: the firewall alone opens them
    assert not any(isinstance(spec, PortRequirement) for spec in specs)


# proves: S-022-20
def test_s022_20_a_pair_with_client_access_has_one_certificate_per_server(
    tmp_path: Path,
) -> None:
    # The spec's declaration: two replicas, a third voter, and clientAccess
    project = write_project(tmp_path / "project", clickhouse_service())

    certificates = {
        server.server_id.value: [
            item.spec
            for item in server.requirements
            if isinstance(item.spec, CertificateRequirement)
            and item.spec.name.value == "clickhouse"
        ]
        for server in requirements_of(_inventory(project))
    }

    # The pair's certificate serves the clients of clientAccess too: one each
    assert {server: len(specs) for server, specs in certificates.items()} == {
        "h1": 1,
        "h2": 1,
        "h3": 1,
    }
    for server, (certificate,) in certificates.items():
        assert certificate.usage is CertificateUsage.SERVER_AND_CLIENT
        assert certificate.subject_names[0].value == f"{server}.example.internal"
        assert (
            certificate.certificate_path,
            certificate.key_path,
            certificate.ca_path,
        ) == (CERTIFICATE_PATH, KEY_PATH, CA_PATH)


# proves: S-022-3
def test_s022_3_without_client_access_nothing_is_opened_or_issued(
    tmp_path: Path,
) -> None:
    project = write_project(
        tmp_path / "project", _one(reachable=False), servers=("h1",)
    )

    hosts = _hosts(project)

    assert "cloudfall_clickhouse_client_access" not in hosts["h1"]
    assert "cloudfall_certificates" not in hosts["h1"]
    assert all(
        "ports" not in rule
        for rule in hosts["h1"]["cloudfall_firewall"]["allowedInbound"]
    )


def test_a_port_set_renders_and_serializes_only_when_given() -> None:
    sources = (IpNetworkCidr("10.0.0.0/24"),)
    single = SourceRestrictedFirewallRule(
        TcpPort(5432), NetworkProtocol.TCP, sources, "postgresql-main remoteAccess"
    )
    # Every single-port rule serializes as it did
    assert single.as_dict() == {
        "port": 5432,
        "protocol": "tcp",
        "sources": ["10.0.0.0/24"],
        "description": "postgresql-main remoteAccess",
    }
    both = SourceRestrictedFirewallRule(
        TcpPort(8443),
        NetworkProtocol.TCP,
        sources,
        "clickhouse-main clientAccess",
        ports=(TcpPort(8443), TcpPort(9440)),
    )
    assert both.as_dict()["ports"] == [8443, 9440]
    for ports in (
        (TcpPort(8443),),
        (TcpPort(9440), TcpPort(8443)),
        (TcpPort(8443), TcpPort(8443)),
        (TcpPort(9000), TcpPort(9440)),
    ):
        with pytest.raises(ValueError, match="port set"):
            SourceRestrictedFirewallRule(
                TcpPort(8443), NetworkProtocol.TCP, sources, "x", ports=ports
            )


def _set_rule(handle: int, right: object, op: str = "==") -> dict[str, object]:
    """One accepted rule as ``nft -j`` prints ``ip saddr 10.0.0.0/24 tcp dport X``."""
    return {
        "rule": {
            "family": "inet",
            "table": "cloudfall",
            "chain": "input",
            "handle": handle,
            "comment": "clickhouse-main clientAccess",
            "expr": [
                {
                    "match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                        "right": {"prefix": {"addr": "10.0.0.0", "len": 24}},
                    }
                },
                {
                    "match": {
                        "op": op,
                        "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                        "right": right,
                    }
                },
                {"accept": None},
            ],
        }
    }


def _allowed(tmp_path: Path, rule: dict[str, object]) -> tuple[list[str], list[str]]:
    """Return audit's desired and observed inbound labels for h1."""
    project = write_project(tmp_path / "project", _one(), servers=("h1",))
    observations = tmp_path / "observed"
    observations.mkdir()
    document = json.loads((COMPLIANT / "h1.json").read_text(encoding="utf-8"))
    table = json.loads(document["spec"]["firewall"]["managedTableJson"])
    table["nftables"].append(rule)
    document["spec"]["firewall"]["managedTableJson"] = json.dumps(table)
    (observations / "h1.json").write_text(json.dumps(document), encoding="utf-8")
    report = audit_inventory(
        _inventory(project), load_observations(observations, SCHEMAS)
    )
    (server,) = (item for item in report.servers if item.server_id == "h1")
    (check,) = (
        item for item in server.checks if item.check == "firewall.allowedInbound"
    )
    return cast("list[str]", check.desired), cast("list[str]", check.observed)


# proves: S-022-20
def test_s022_20_audit_reads_the_port_set_as_rendered(tmp_path: Path) -> None:
    desired, observed = _allowed(tmp_path, _set_rule(40, {"set": [8443, 9440]}))

    label = "tcp/{ 8443, 9440 } from 10.0.0.0/24"
    assert label in desired
    assert label in observed
    # Single-port rules keep their labels
    assert "tcp/22" in desired


@pytest.mark.parametrize(
    ("right", "op"),
    [
        pytest.param({"set": [8443]}, "==", id="one port"),
        pytest.param({"set": [8443, 8443, 9440]}, "==", id="a repeated port"),
        pytest.param({"set": [8443, "9440"]}, "==", id="a non-integer port"),
        pytest.param({"set": [8443, True]}, "==", id="a boolean"),
        pytest.param({"set": [8443, 9440, 9000]}, "==", id="another port"),
        pytest.param({"set": [8443, {"range": [9440, 9441]}]}, "==", id="a range"),
        pytest.param({"set": [8443, 9440]}, "!=", id="a negation"),
        pytest.param({"set": [8443, 9440], "extra": 1}, "==", id="another key"),
        pytest.param({"set": [0, 9440]}, "==", id="port zero"),
    ],
)
def test_a_malformed_port_set_is_drift(
    tmp_path: Path, right: dict[str, object], op: str
) -> None:
    desired, observed = _allowed(tmp_path, _set_rule(40, right, op))

    label = "tcp/{ 8443, 9440 } from 10.0.0.0/24"
    assert label in desired
    assert label not in observed


@dataclass(frozen=True)
class Finished:
    """A step that exited 0 and printed nothing."""

    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


@dataclass
class Recorder:
    """Run each step against fake hosts; keep what services.yml copies."""

    nodes: FakeNodes = field(default_factory=FakeNodes)
    delivered: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)

    def __call__(self, step: ExecutionStep) -> Finished:
        """Answer a provider playbook, or read what services.yml copies."""
        if "--extra-vars" not in step.argv:
            return Finished()
        extra = json.loads(step.argv[step.argv.index("--extra-vars") + 1])
        self.nodes.answer(Path(step.argv[-1]).name, extra)
        if not step.argv[-1].endswith("services.yml"):
            return Finished()
        for variable in (DELIVERED_VARIABLE, CLICKHOUSE_DELIVERED_VARIABLE):
            found = self.delivered.setdefault(variable, {})
            for server, files in extra.get(variable, {}).items():
                for item in files:
                    source = Path(item["source"])
                    assert stat.S_IMODE(source.stat().st_mode) == 0o600
                    found[f"{server}:{item['path']}"] = (
                        source.read_text(encoding="utf-8"),
                        item["mode"],
                    )
        return Finished()


def _plaintext(source: Path) -> str:
    """Stand in for sops: the test's secret files are not encrypted."""
    return source.read_text(encoding="utf-8")


# proves: S-022-20
def test_s022_20_the_project_ca_signs_the_replica_its_clients_verify(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", _one(), servers=("h1",))
    secrets = project / "secrets" / "production" / "services"
    secrets.mkdir(parents=True)
    (secrets / "clickhouse-main.env").write_text(SECRETS, encoding="utf-8")
    store = SecretStore(
        project / "secrets", decrypt=_plaintext, encrypt=lambda _, text: text
    )
    ca, _ = load_or_create_ca(store, ResourceId("production"), dt.datetime.now(dt.UTC))
    recorder = Recorder()

    converge_services(
        EngineContext(
            project_directory=project,
            schema_directory=SCHEMAS,
            engine_directory=ENGINE,
            inventory_file=project / "tmp" / "ansible-inventory.json",
            run=recorder,
        ),
        SopsSecretProvider(secrets_directory=project / "secrets", decrypt=_plaintext),
    )

    delivered = recorder.delivered[CLICKHOUSE_DELIVERED_VARIABLE]
    # Handed to the ClickHouse role alone
    assert recorder.delivered[DELIVERED_VARIABLE] == {}
    pem, mode = delivered[f"h1:{CERTIFICATE_PATH.value}"]
    assert mode == "0644"
    assert delivered[f"h1:{CA_PATH.value}"] == (ca.certificate_pem, "0644")
    signed = x509.load_pem_x509_certificate(pem.encode())
    signed.verify_directly_issued_by(ca.certificate)
    assert certificate_names(signed) == {"h1.example.internal", ADDRESSES["h1"]}
    assert ("h1", "clickhouse") in recorder.nodes.keys
