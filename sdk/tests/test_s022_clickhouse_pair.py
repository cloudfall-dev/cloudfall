"""What the controller derives and stages for a ClickHouse pair (S-022, #571).

The inventory, each server's requirements and firewall rules, each server's
certificate from the project CA and the staged replication password are
checked here; the role's own decisions are in
``engine/tests/test_s022_clickhouse_pair_role.py``. The converge runs with a
recording step runner that answers the provider playbooks as fresh hosts
would (``elasticsearch_hosts``).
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
from cloudfall.clickhouse_cluster import CA_PATH, CERTIFICATE_PATH, KEY_PATH
from cloudfall.domain import ResourceId
from cloudfall.elasticsearch_converge import (
    CLICKHOUSE_DELIVERED_VARIABLE,
    DELIVERED_VARIABLE,
)
from cloudfall.inventory import PlatformInventory
from cloudfall.lifecycle import (
    ERROR_SERVICES_SECRET,
    EngineContext,
    ExecutionStep,
    LifecycleError,
    converge_services,
)
from cloudfall.pki import ProjectCa, certificate_names, load_or_create_ca
from cloudfall.requirements import (
    CertificateRequirement,
    CertificateUsage,
    PackageRequirement,
    PortRequirement,
    SecretRequirement,
    SecretSource,
    VolumePlacement,
    VolumeRequirement,
    requirements_of,
)
from cloudfall.secret_store import SecretStore
from cloudfall.secrets import CLICKHOUSE_FILES_VARIABLE, SopsSecretProvider
from cloudfall.validation import validate_config
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from elasticsearch_hosts import FakeNodes
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).parents[2]
ENGINE = ROOT / "engine"
FIREWALL = ENGINE / "ansible" / "roles" / "cloudfall_firewall" / "templates"
INTERSERVER_PASSWORD = "synthetic-interserver-value"  # noqa: S105 - grepped for
SECRETS = (
    "EVENTS_PASSWORD=synthetic-events-value\n"
    "CLOUDFALL_PASSWORD=synthetic-cloudfall-value\n"
    f"INTERSERVER_PASSWORD={INTERSERVER_PASSWORD}\n"
)
SERVERS = ("h1", "h2", "h3")
ADDRESSES = {"h1": "203.0.113.11", "h2": "203.0.113.12", "h3": "203.0.113.13"}
V6 = {"h1": "2001:db8:11::/64", "h2": "2001:db8:12::/64", "h3": "2001:db8:13::/64"}
REPLICATION, KEEPER, RAFT = 9010, 9281, 9234
CLICKHOUSE_PORTS = (9000, 8123, 9440, 8443, REPLICATION, KEEPER, RAFT, 9181, 9363)


def _pair(
    server: str = "h1",
    replicas: list[str] | None = None,
    keeper: dict[str, object] | None = None,
) -> dict[str, object]:
    return clickhouse_service(
        server=server,
        replicas=replicas if replicas is not None else ["h1", "h2"],
        keeper=keeper if keeper is not None else {"servers": ["h1", "h2", "h3"]},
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


def _placed(project: Path) -> dict[str, list[object]]:
    return {
        item.server_id.value: [requirement.spec for requirement in item.requirements]
        for item in requirements_of(_inventory(project))
    }


# proves: S-022-8
def test_s022_8_the_third_voter_needs_keeper_alone_on_its_own_volume(
    tmp_path: Path,
) -> None:
    placed = _placed(write_project(tmp_path / "project", _pair()))

    packages = {
        server: sorted(
            spec.package.value for spec in specs if isinstance(spec, PackageRequirement)
        )
        for server, specs in placed.items()
    }
    replica = ["clickhouse-client", "clickhouse-common-static", "clickhouse-server"]
    assert packages == {"h1": replica, "h2": replica, "h3": ["clickhouse-keeper"]}
    (keeper,) = (spec for spec in placed["h3"] if isinstance(spec, VolumeRequirement))
    assert keeper.name.value == "clickhouse-keeper"
    assert keeper.path.value == "/var/lib/clickhouse-keeper"
    assert keeper.minimum_size.value == 5 * 1024**3
    assert keeper.placement is VolumePlacement.EXPENDABLE
    assert [unit.value for unit in keeper.units] == ["clickhouse-keeper.service"]
    # The copy of the data is on the other replica
    for server in ("h1", "h2"):
        (volume,) = (
            spec for spec in placed[server] if isinstance(spec, VolumeRequirement)
        )
        assert volume.placement is VolumePlacement.EXPENDABLE
    # No password reaches the third voter, which runs no ClickHouse server
    assert not any(isinstance(spec, SecretRequirement) for spec in placed["h3"])


# proves: S-022-9
def test_s022_9_each_server_needs_its_ports_from_their_users_and_a_certificate(
    tmp_path: Path,
) -> None:
    placed = _placed(write_project(tmp_path / "project", _pair()))

    expected = {
        "h1": {REPLICATION: ["h2"], KEEPER: ["h2"], RAFT: ["h2", "h3"]},
        "h2": {REPLICATION: ["h1"], KEEPER: ["h1"], RAFT: ["h1", "h3"]},
        "h3": {KEEPER: ["h1", "h2"], RAFT: ["h1", "h2"]},
    }
    for server in SERVERS:
        ports = {
            spec.port.value: [source.value for source in spec.sources]
            for spec in placed[server]
            if isinstance(spec, PortRequirement)
        }
        assert ports == expected[server]
        (certificate,) = (
            spec for spec in placed[server] if isinstance(spec, CertificateRequirement)
        )
        assert certificate.usage is CertificateUsage.SERVER_AND_CLIENT
        assert [name.value for name in certificate.subject_names] == [
            f"{server}.example.internal",
            ADDRESSES[server],
        ]
        assert (
            certificate.certificate_path,
            certificate.key_path,
            certificate.ca_path,
        ) == (CERTIFICATE_PATH, KEY_PATH, CA_PATH)
    for server in ("h1", "h2"):
        secrets = {
            spec.name.value: spec
            for spec in placed[server]
            if isinstance(spec, SecretRequirement)
        }
        interserver = secrets["clickhouse-interserver-password"]
        assert interserver.source is SecretSource.GENERATE
        assert interserver.reference.key.value == "INTERSERVER_PASSWORD"
        assert interserver.path.value.startswith("/etc/clickhouse-server/config.d/")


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


# proves: S-022-9
def test_s022_9_each_ruleset_admits_each_port_from_the_servers_that_use_it(
    tmp_path: Path,
) -> None:
    hosts = _hosts(write_project(tmp_path / "project", _pair()))

    users = {
        "h1": {REPLICATION: ["h2"], KEEPER: ["h2"], RAFT: ["h2", "h3"]},
        "h2": {REPLICATION: ["h1"], KEEPER: ["h1"], RAFT: ["h1", "h3"]},
        "h3": {KEEPER: ["h1", "h2"], RAFT: ["h1", "h2"]},
    }
    labels = {REPLICATION: "replication", KEEPER: "Keeper client", RAFT: "Keeper Raft"}
    for server in SERVERS:
        rules = _nftables(hosts[server]["cloudfall_firewall"]).splitlines()
        for port in CLICKHOUSE_PORTS:
            admitted = sorted(
                line.strip() for line in rules if f"dport {port} " in line
            )
            comment = f'comment "clickhouse-main {labels.get(port, "")}"'
            assert admitted == sorted(
                rule
                for other in users[server].get(port, [])
                for rule in (
                    f"ip saddr {ADDRESSES[other]}/32 tcp dport {port} accept {comment}",
                    f"ip6 saddr {V6[other]} tcp dport {port} accept {comment}",
                )
            )
            # No rule admits a ClickHouse port from every address
            assert all("saddr" in line for line in admitted)


# proves: S-022-8
# proves: S-022-10
def test_s022_10_render_carries_every_voter_and_converges_the_home_first(
    tmp_path: Path,
) -> None:
    project = write_project(
        tmp_path / "project",
        _pair(
            server="h2", replicas=["h2", "h1"], keeper={"servers": ["h2", "h1", "h3"]}
        ),
    )

    hosts = _hosts(project)

    # The home runs first: it started the ensemble the others join
    assert next(iter(hosts)) == "h2"
    voters = [
        {
            "id": index,
            "server": server,
            "hostname": f"{server}.example.internal",
            "address": ADDRESSES[server],
            "replica": server != "h3",
        }
        for index, server in enumerate(("h2", "h1", "h3"), start=1)
    ]
    for server in SERVERS:
        node = hosts[server]["cloudfall_clickhouse_cluster"]["clickhouse-main"]
        assert node["address"] == ADDRESSES[server]
        assert node["replica"] is (server != "h3")
        assert node["voters"] == voters
        assert (node["replicationPort"], node["keeperPort"], node["raftPort"]) == (
            REPLICATION,
            KEEPER,
            RAFT,
        )
        assert node["caPath"] == CA_PATH.value
        names = [item["name"] for item in hosts[server]["cloudfall_certificates"]]
        assert names == ["clickhouse"]
        # The third voter converges the service too, as Keeper alone
        assert [item["id"] for item in hosts[server]["cloudfall_services"]] == [
            "clickhouse-main"
        ]


# proves: S-022-3
def test_s022_3_one_replica_renders_no_cluster_and_no_port(tmp_path: Path) -> None:
    hosts = _hosts(
        write_project(
            tmp_path / "project",
            _pair(replicas=["h1"], keeper={"servers": ["h1"]}),
            servers=("h1",),
        )
    )

    assert "cloudfall_clickhouse_cluster" not in hosts["h1"]
    assert "cloudfall_certificates" not in hosts["h1"]
    ports = {
        rule["port"] for rule in hosts["h1"]["cloudfall_firewall"]["allowedInbound"]
    }
    assert ports.isdisjoint(CLICKHOUSE_PORTS)


@dataclass(frozen=True)
class Finished:
    """A step that exited 0 and printed nothing."""

    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


@dataclass
class Recorder:
    """Run each step against fake hosts; keep what services.yml was handed."""

    nodes: FakeNodes = field(default_factory=FakeNodes)
    services: dict[str, Any] = field(default_factory=dict)
    steps: list[ExecutionStep] = field(default_factory=list)
    delivered: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)
    staged: dict[str, tuple[str, int]] = field(default_factory=dict)

    def __call__(self, step: ExecutionStep) -> Finished:
        """Answer a provider playbook, or read what services.yml copies."""
        self.steps.append(step)
        if "--extra-vars" not in step.argv:
            return Finished()
        extra = json.loads(step.argv[step.argv.index("--extra-vars") + 1])
        self.nodes.answer(Path(step.argv[-1]).name, extra)
        if not step.argv[-1].endswith("services.yml"):
            return Finished()
        self.services = extra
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
        for service, files in extra.get(CLICKHOUSE_FILES_VARIABLE, {}).items():
            for key in ("cloudfallPassword", "interserverPassword"):
                if key in files:
                    path = Path(files[key])
                    self.staged[f"{service}:{key}"] = (
                        path.read_text(encoding="utf-8"),
                        stat.S_IMODE(path.stat().st_mode),
                    )
        return Finished()


def _plaintext(source: Path) -> str:
    """Stand in for sops: the test's secret files are not encrypted."""
    return source.read_text(encoding="utf-8")


def _converge(project: Path, recorder: Recorder) -> ProjectCa:
    secrets = project / "secrets" / "production" / "services"
    secrets.mkdir(parents=True)
    (secrets / "clickhouse-main.env").write_text(SECRETS, encoding="utf-8")
    store = SecretStore(
        project / "secrets", decrypt=_plaintext, encrypt=lambda _, text: text
    )
    ca, _ = load_or_create_ca(store, ResourceId("production"), dt.datetime.now(dt.UTC))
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
    return ca


# proves: S-022-9
def test_s022_9_the_project_ca_signs_each_server_for_both_directions(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", _pair())
    recorder = Recorder()

    ca = _converge(project, recorder)

    assert recorder.nodes.hosts["logging-requests.yml"] == "h1:h2:h3"
    delivered = recorder.delivered[CLICKHOUSE_DELIVERED_VARIABLE]
    # Handed to the ClickHouse role alone
    assert recorder.delivered[DELIVERED_VARIABLE] == {}
    for server in SERVERS:
        pem, mode = delivered[f"{server}:{CERTIFICATE_PATH.value}"]
        assert mode == "0644"
        assert delivered[f"{server}:{CA_PATH.value}"] == (ca.certificate_pem, "0644")
        signed = x509.load_pem_x509_certificate(pem.encode())
        signed.verify_directly_issued_by(ca.certificate)
        usages = signed.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        assert set(usages.value) == {
            ExtendedKeyUsageOID.SERVER_AUTH,
            ExtendedKeyUsageOID.CLIENT_AUTH,
        }
        assert certificate_names(signed) == {
            f"{server}.example.internal",
            ADDRESSES[server],
        }
        # The key the server made never left it
        assert (server, "clickhouse") in recorder.nodes.keys
    assert "PRIVATE KEY" not in json.dumps(recorder.services)


# proves: S-022-6
# proves: S-022-9
def test_s022_9_the_replication_password_is_staged_and_shown_nowhere(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", _pair())
    recorder = Recorder()

    _converge(project, recorder)

    assert recorder.staged["clickhouse-main:interserverPassword"] == (
        INTERSERVER_PASSWORD,
        0o600,
    )
    files = recorder.services[CLICKHOUSE_FILES_VARIABLE]["clickhouse-main"]
    # Removed after the run, and never inside the project
    staged = Path(files["interserverPassword"])
    assert not staged.exists()
    assert project not in staged.parents
    # The third voter's Keeper volume is decided with the replicas'
    actions = recorder.services["cloudfall_volume_actions"]
    assert [item["name"] for item in actions["h3"]] == ["clickhouse-keeper"]
    inventory = json.dumps(render_ansible_inventory(_inventory(project)))
    assert INTERSERVER_PASSWORD not in inventory
    for step in recorder.steps:
        assert INTERSERVER_PASSWORD not in " ".join(step.argv)
        assert INTERSERVER_PASSWORD not in json.dumps(dict(step.environment))


def test_a_pair_without_its_replication_password_stops_before_any_playbook(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", _pair())
    secrets = project / "secrets" / "production" / "services"
    secrets.mkdir(parents=True)
    (secrets / "clickhouse-main.env").write_text(
        SECRETS.replace(f"INTERSERVER_PASSWORD={INTERSERVER_PASSWORD}\n", ""),
        encoding="utf-8",
    )
    recorder = Recorder()

    with pytest.raises(LifecycleError) as error:
        converge_services(
            EngineContext(
                project_directory=project,
                schema_directory=SCHEMAS,
                engine_directory=ENGINE,
                inventory_file=project / "tmp" / "ansible-inventory.json",
                run=recorder,
            ),
            SopsSecretProvider(
                secrets_directory=project / "secrets", decrypt=_plaintext
            ),
        )

    # The converge command answers it with PRECONDITION
    assert error.value.code == ERROR_SERVICES_SECRET
    assert "INTERSERVER_PASSWORD" in error.value.detail
    assert (
        "replication password of ClickHouse service clickhouse-main"
        in error.value.detail
    )
    assert recorder.steps == []
