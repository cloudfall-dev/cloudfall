"""What ``cloudfall audit`` reports of a RabbitMQ service (S-023, #512).

Each observation is the compliant example of ``h1`` with the evidence inspect
records for a node and for the service's home; the managed files are what
the role renders for the node, which ``engine/tests/test_s023_rabbitmq_audit_role.py``
holds to the role's own templates. How inspect reads the evidence is tested
there too.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, cast

from cloudfall.audit import AuditStatus, audit_inventory
from cloudfall.inventory import PlatformInventory
from cloudfall.observation import load_observations
from cloudfall.rabbitmq_settings import (
    ENABLED_PLUGINS,
    MANAGED_FILES,
    node_settings,
    parse_plugins,
    parse_settings,
)
from cloudfall.validation import validate_config
from rabbitmq_project import SCHEMAS, rabbitmq_service, write_project

if TYPE_CHECKING:
    from cloudfall.audit import AuditCheck

ROOT = Path(__file__).parents[2]
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
NAMES = ["rabbit@h1", "rabbit@h2", "rabbit@h3"]
SERVICE = "rabbitmq-main"


def _three() -> dict[str, object]:
    return rabbitmq_service(clientAccess=None)


def _simple() -> dict[str, object]:
    return rabbitmq_service(nodes=["h1"], clientAccess=None)


def _queue(
    name: str,
    queue_type: str,
    online: list[str],
    *,
    durable: bool = True,
    exclusive: bool = False,
) -> dict[str, object]:
    return {
        "vhost": "jobs",
        "name": name,
        "type": queue_type,
        "durable": durable,
        "exclusive": exclusive,
        "online": online,
    }


class Fleet:
    """A project, and an observation per server as a converge leaves it."""

    def __init__(self, tmp_path: Path, service: dict[str, object]) -> None:
        """Write the project with ``service`` on the servers it names."""
        rabbitmq = cast(
            "dict[str, object]", cast("dict[str, object]", service["spec"])["rabbitmq"]
        )
        nodes = cast("list[str]", rabbitmq["nodes"])
        self.tmp_path = tmp_path
        project = write_project(tmp_path / "project", service, servers=tuple(nodes))
        self.inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
        self.profile = str(rabbitmq.get("profile", "simple"))
        self.nodes = nodes
        self.documents = {node: self._document(node) for node in nodes if node != "h3"}

    def _document(self, server: str) -> dict[str, object]:
        source = COMPLIANT / f"{server}.json"
        document = json.loads(source.read_text(encoding="utf-8"))
        spec = document["spec"]
        (service,) = self.inventory.services
        servers = {item.resource_id.value: item for item in self.inventory.servers}
        rendered = node_settings(service, servers[server], self.inventory.servers)
        files: dict[str, str | None] = {
            name: "# Managed by Cloudfall\n"
            + "".join(f"{key} = {value}\n" for key, value in settings.items())
            for name, settings in rendered.files.items()
        }
        files[ENABLED_PLUGINS] = "[rabbitmq_prometheus].\n"
        spec["packages"].append(
            {
                "name": "rabbitmq-server",
                "version": "4.4.1-1",
                "source": "dpkg-query",
                "arch": "amd64",
            }
        )
        spec["services"]["rabbitmq-server.service"] = {
            "name": "rabbitmq-server.service",
            "state": "running",
            "status": "enabled",
            "source": "systemd",
        }
        spec["rabbitmqNodes"] = [{"service": SERVICE, "files": files}]
        if server == "h1":
            default = "quorum" if self.profile == "cluster" else "classic"
            spec["rabbitmqAccounts"] = [
                {
                    "service": SERVICE,
                    "available": True,
                    "users": ["jobs"],
                    "usersWithoutPassword": [],
                    "vhosts": ["jobs"],
                    "vhostTags": ["jobs|cloudfall-managed,cloudfall-owner:jobs"],
                    "vhostQueueTypes": [f"jobs|{default}"],
                }
            ]
            spec["rabbitmqQueues"] = [
                {"service": SERVICE, "available": True, "queues": []}
            ]
        return cast("dict[str, object]", document)

    def spec(self, server: str = "h1") -> dict[str, object]:
        """Return the observation of ``server``, to change before ``audit``."""
        return cast("dict[str, object]", self.documents[server]["spec"])

    def node_files(self, server: str = "h1") -> dict[str, str | None]:
        """Return the managed files ``server`` holds."""
        (entry,) = cast("list[dict[str, object]]", self.spec(server)["rabbitmqNodes"])
        return cast("dict[str, str | None]", entry["files"])

    def queues(self, *queues: dict[str, object]) -> None:
        """Make the home list ``queues``."""
        (entry,) = cast("list[dict[str, object]]", self.spec()["rabbitmqQueues"])
        entry["queues"] = list(queues)

    def audit(self, server: str = "h1") -> dict[str, AuditCheck]:
        """Return the RabbitMQ checks of ``server``, by name."""
        directory = self.tmp_path / "observed"
        directory.mkdir(exist_ok=True)
        for node, document in self.documents.items():
            (directory / f"{node}.json").write_text(
                json.dumps(document), encoding="utf-8"
            )
        report = audit_inventory(self.inventory, load_observations(directory, SCHEMAS))
        (found,) = (item for item in report.servers if item.server_id == server)
        return {
            check.check.removesuffix(f"[{SERVICE}]"): check
            for check in found.checks
            if check.check.startswith("rabbitmq.")
        }


# proves: S-023-20
def test_s023_20_a_node_as_the_converge_left_it_has_no_finding(tmp_path: Path) -> None:
    checks = Fleet(tmp_path, _three()).audit()

    assert {name: check.status for name, check in checks.items()} == {
        "rabbitmq.accounts": AuditStatus.COMPLIANT,
        "rabbitmq.version": AuditStatus.COMPLIANT,
        "rabbitmq.unit": AuditStatus.COMPLIANT,
        "rabbitmq.configuration": AuditStatus.COMPLIANT,
        # The Prometheus plugin, which the role enables, is no finding
        "rabbitmq.plugins": AuditStatus.COMPLIANT,
        "rabbitmq.series": AuditStatus.COMPLIANT,
        "rabbitmq.defaultQueueTypes": AuditStatus.COMPLIANT,
        "rabbitmq.queues": AuditStatus.COMPLIANT,
        # Read on the home only, and not in this observation
        "rabbitmq.cluster": AuditStatus.UNKNOWN,
    }


# proves: S-023-20
def test_s023_20_every_node_is_checked_and_the_cluster_once_on_the_home(
    tmp_path: Path,
) -> None:
    fleet = Fleet(tmp_path, _three())
    fleet.spec("h2")["packages"] = [
        item
        for item in cast("list[dict[str, object]]", fleet.spec("h2")["packages"])
        if item["name"] != "rabbitmq-server"
    ]

    checks = fleet.audit("h2")

    assert set(checks) == {
        "rabbitmq.version",
        "rabbitmq.unit",
        "rabbitmq.configuration",
        "rabbitmq.plugins",
    }
    assert checks["rabbitmq.version"].status is AuditStatus.DRIFT
    assert checks["rabbitmq.version"].observed is None


# proves: S-023-20
def test_s023_20_an_installed_version_other_than_the_declared_is_drift(
    tmp_path: Path,
) -> None:
    fleet = Fleet(tmp_path, _three())
    for package in cast("list[dict[str, object]]", fleet.spec()["packages"]):
        if package["name"] == "rabbitmq-server":
            package["version"] = "4.4.0-1"

    check = fleet.audit()["rabbitmq.version"]

    assert check.status is AuditStatus.DRIFT
    assert check.desired == {"version": "4.4.1"}
    assert check.observed == {"versions": ["4.4.0-1"]}


# proves: S-023-20
def test_s023_20_a_stopped_unit_is_drift(tmp_path: Path) -> None:
    fleet = Fleet(tmp_path, _three())
    services = cast("dict[str, dict[str, object]]", fleet.spec()["services"])
    services["rabbitmq-server.service"]["state"] = "stopped"

    check = fleet.audit()["rabbitmq.unit"]

    assert check.status is AuditStatus.DRIFT
    assert check.observed == {"state": "stopped", "status": "enabled"}


# proves: S-023-20
def test_s023_20_a_managed_file_changed_by_hand_is_drift(tmp_path: Path) -> None:
    fleet = Fleet(tmp_path, _three())
    limits = MANAGED_FILES[1]
    files = fleet.node_files()
    files[limits] = str(files[limits]).replace("2048MiB", "4096MiB")
    files[MANAGED_FILES[3]] = None

    check = fleet.audit()["rabbitmq.configuration"]

    assert check.status is AuditStatus.DRIFT
    assert check.message.startswith(
        "managed files that differ from the rendered ones, changed by hand or "
        f"missing: {limits}, {MANAGED_FILES[3]};"
    )
    observed = cast("dict[str, dict[str, str] | None]", check.observed)
    assert observed[limits] == {
        "vm_memory_high_watermark.absolute": "4096MiB",
        "disk_free_limit.absolute": "2GB",
    }
    assert observed[MANAGED_FILES[3]] is None


# proves: S-023-20
def test_s023_20_another_enabled_plugin_is_drift(tmp_path: Path) -> None:
    fleet = Fleet(tmp_path, _three())
    fleet.node_files()[ENABLED_PLUGINS] = "[rabbitmq_management,rabbitmq_prometheus].\n"

    check = fleet.audit()["rabbitmq.plugins"]

    assert check.status is AuditStatus.DRIFT
    assert check.message == "another plugin is enabled: rabbitmq_management"


# proves: S-023-20
def test_s023_20_a_stream_queue_is_drift(tmp_path: Path) -> None:
    fleet = Fleet(tmp_path, _three())
    fleet.queues(_queue("events", "stream", NAMES))

    check = fleet.audit()["rabbitmq.queues"]

    assert check.status is AuditStatus.DRIFT
    assert check.message == (
        "stream queues, which this kind does not support: jobs/events"
    )


# proves: S-023-20
def test_s023_20_a_quorum_queue_short_of_three_members_online_is_drift(
    tmp_path: Path,
) -> None:
    fleet = Fleet(tmp_path, _three())
    fleet.queues(
        _queue("orders", "quorum", NAMES),
        _queue("invoices", "quorum", NAMES[:2]),
    )

    check = fleet.audit()["rabbitmq.queues"]

    assert check.status is AuditStatus.DRIFT
    assert check.message == (
        "quorum queues with fewer than 3 members online: jobs/invoices (2 of 3)"
    )


def test_one_node_needs_its_one_member_online(tmp_path: Path) -> None:
    fleet = Fleet(tmp_path, _simple())
    fleet.queues(_queue("orders", "quorum", NAMES[:1]))

    assert fleet.audit()["rabbitmq.queues"].status is AuditStatus.COMPLIANT


# proves: S-023-25
def test_s023_25_a_durable_classic_queue_is_no_finding_on_simple(
    tmp_path: Path,
) -> None:
    fleet = Fleet(tmp_path, _simple())
    fleet.queues(_queue("before", "classic", NAMES[:1]))

    check = fleet.audit()["rabbitmq.queues"]

    assert check.status is AuditStatus.COMPLIANT
    assert "notCopied" not in cast("dict[str, object]", check.observed)


# proves: S-023-25
def test_s023_25_each_durable_classic_queue_is_reported_on_cluster(
    tmp_path: Path,
) -> None:
    fleet = Fleet(tmp_path, _three())
    fleet.queues(
        _queue("before", "classic", []),
        _queue("archive", "classic", []),
        # Neither copied nor kept: what those words ask for, no finding
        _queue("reply", "classic", [], durable=False),
        _queue("session", "classic", [], exclusive=True),
        _queue("orders", "quorum", NAMES),
    )

    check = fleet.audit()["rabbitmq.queues"]

    assert check.status is AuditStatus.DRIFT
    assert check.message == (
        "durable classic queues, not copied to another node: jobs/archive, jobs/before"
    )
    assert cast("dict[str, object]", check.observed)["notCopied"] == [
        "jobs/archive",
        "jobs/before",
    ]


# proves: S-023-25
def test_s023_25_one_node_on_cluster_reports_its_classic_queues_too(
    tmp_path: Path,
) -> None:
    fleet = Fleet(tmp_path, rabbitmq_service(nodes=["h1"], profile="cluster"))
    fleet.queues(_queue("before", "classic", []))

    assert fleet.audit()["rabbitmq.queues"].status is AuditStatus.DRIFT


# proves: S-023-25
def test_s023_25_a_default_queue_type_changed_by_hand_is_drift_on_either_profile(
    tmp_path: Path,
) -> None:
    for name, service, found, wanted in (
        ("simple", _simple(), "quorum", "classic"),
        ("cluster", _three(), "classic", "quorum"),
    ):
        fleet = Fleet(tmp_path / name, service)
        (accounts,) = cast("list[dict[str, object]]", fleet.spec()["rabbitmqAccounts"])
        accounts["vhostQueueTypes"] = [f"jobs|{found}"]

        check = fleet.audit()["rabbitmq.defaultQueueTypes"]

        assert check.status is AuditStatus.DRIFT, name
        assert check.desired == {"jobs": wanted}
        assert check.observed == {"jobs": found}
        assert check.message == (
            f"default queue type changed by hand, where profile {name} sets "
            f"{wanted}: jobs defaults to {found}; the next converge sets it back"
        )


# proves: S-023-26
def test_s023_26_audit_lists_before_as_not_copied_after_growing(
    tmp_path: Path,
) -> None:
    # The service of S-023-22 grown to three nodes on cluster: before stays a
    # classic queue on h1 with its messages, and no member elsewhere
    fleet = Fleet(tmp_path, _three())
    fleet.queues(_queue("before", "classic", ["rabbit@h1"]))

    check = fleet.audit()["rabbitmq.queues"]

    assert check.status is AuditStatus.DRIFT
    assert "jobs/before" in check.message
    assert "not copied" in check.message


def test_evidence_an_older_inspect_did_not_record_is_unknown(tmp_path: Path) -> None:
    fleet = Fleet(tmp_path, _three())
    spec = fleet.spec()
    del spec["rabbitmqNodes"]
    del spec["rabbitmqQueues"]
    (accounts,) = cast("list[dict[str, object]]", spec["rabbitmqAccounts"])
    del accounts["vhostQueueTypes"]

    checks = fleet.audit()

    for name in (
        "rabbitmq.configuration",
        "rabbitmq.plugins",
        "rabbitmq.defaultQueueTypes",
        "rabbitmq.queues",
    ):
        assert checks[name].status is AuditStatus.UNKNOWN, name


def test_the_queues_not_read_are_unknown(tmp_path: Path) -> None:
    fleet = Fleet(tmp_path, _three())
    fleet.spec()["rabbitmqQueues"] = [{"service": SERVICE, "available": False}]

    assert fleet.audit()["rabbitmq.queues"].status is AuditStatus.UNKNOWN


def test_a_settings_file_and_a_plugin_list_read_as_rabbitmq_reads_them() -> None:
    assert parse_settings("# comment\n\na = 1\n b = two words \na = 3\n") == {
        "a": "3",
        "b": "two words",
    }
    assert parse_settings("listeners.tcp\n") is None
    assert parse_plugins("[rabbitmq_prometheus].\n") == ("rabbitmq_prometheus",)
    assert parse_plugins("[ b , a ].") == ("a", "b")
    assert parse_plugins("[].") == ()
    assert parse_plugins("[a,,b].") is None
    assert parse_plugins("rabbitmq_prometheus") is None
