"""What audit reports of each server of a ClickHouse service (S-022-21, #581).

Each server's observation is the compliant one with the ClickHouse packages
and units that server holds; the third voter's is ``h2``'s under its own id.
"""

from __future__ import annotations

import copy
import json
from typing import TYPE_CHECKING, Any

from clickhouse_project import ROOT, SCHEMAS, clickhouse_service, write_project
from cloudfall.audit import AuditCheck, AuditStatus, audit_inventory
from cloudfall.inventory import PlatformInventory
from cloudfall.observation import load_observations
from cloudfall.validation import validate_config

if TYPE_CHECKING:
    from pathlib import Path

COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
CHECKS = ("clickhouse.version", "clickhouse.series", "clickhouse.unit")
VERSION = "26.8.37.168"
REPLICA_PACKAGES = (
    "clickhouse-server",
    "clickhouse-client",
    "clickhouse-common-static",
)


def _unit(name: str, state: str = "running", status: str = "enabled") -> dict[str, str]:
    return {"name": name, "state": state, "status": status, "source": "systemd"}


def _observation(server: str, *, replica: bool) -> dict[str, Any]:
    """Return ``server``'s compliant observation with what ClickHouse puts there."""
    source = "h2" if server == "h3" else server
    document: dict[str, Any] = json.loads(
        (COMPLIANT / f"{source}.json").read_text(encoding="utf-8")
    )
    document = copy.deepcopy(document)
    document["metadata"]["id"] = server
    document["spec"]["server"] = server
    packages = REPLICA_PACKAGES if replica else ("clickhouse-keeper",)
    document["spec"]["packages"] += [
        {"name": name, "version": VERSION, "source": "apt", "arch": "amd64"}
        for name in packages
    ]
    unit = "clickhouse-server.service" if replica else "clickhouse-keeper.service"
    document["spec"]["services"][unit] = _unit(unit)
    return document


def _audit(
    tmp_path: Path,
    documents: dict[str, dict[str, Any]],
    service: dict[str, object] | None = None,
) -> dict[str, dict[str, AuditCheck]]:
    """Audit the service, the pair by default; return each server's checks by name."""
    servers = tuple(sorted(documents))
    project = write_project(
        tmp_path / "project",
        clickhouse_service(clientAccess=None) if service is None else service,
        servers=("h1", "h2", "h3"),
    )
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    observations = tmp_path / "observed"
    observations.mkdir()
    for server in servers:
        (observations / f"{server}.json").write_text(
            json.dumps(documents[server]), encoding="utf-8"
        )
    report = audit_inventory(inventory, load_observations(observations, SCHEMAS))
    return {
        audit.server_id: {
            check.check: check
            for check in audit.checks
            if check.check.startswith(CHECKS)
        }
        for audit in report.servers
    }


def _pair() -> dict[str, dict[str, Any]]:
    return {
        "h1": _observation("h1", replica=True),
        "h2": _observation("h2", replica=True),
        "h3": _observation("h3", replica=False),
    }


def test_audit_finds_every_server_of_the_pair_as_declared(tmp_path: Path) -> None:
    checks = _audit(tmp_path, _pair())

    for server in ("h1", "h2", "h3"):
        assert set(checks[server]) == {
            "clickhouse.version[clickhouse-main]",
            "clickhouse.series[clickhouse-main]",
            "clickhouse.unit[clickhouse-main]",
        }
        assert all(
            check.status is AuditStatus.COMPLIANT for check in checks[server].values()
        ), checks[server]
    # The third voter holds Keeper alone
    assert checks["h3"]["clickhouse.version[clickhouse-main]"].desired == {
        "packages": {"clickhouse-keeper": VERSION}
    }
    assert checks["h3"]["clickhouse.unit[clickhouse-main]"].desired == {
        "unit": "clickhouse-keeper.service",
        "state": "running",
        "status": "enabled",
    }


# proves: S-022-21
def test_s022_21_audit_reports_a_server_on_another_version(tmp_path: Path) -> None:
    documents = _pair()
    for entry in documents["h2"]["spec"]["packages"]:
        if entry["name"] == "clickhouse-server":
            entry["version"] = "26.8.36.12"
    for entry in documents["h3"]["spec"]["packages"]:
        if entry["name"] == "clickhouse-keeper":
            entry["version"] = "26.8.36.12"

    checks = _audit(tmp_path, documents)

    assert checks["h1"]["clickhouse.version[clickhouse-main]"].status is (
        AuditStatus.COMPLIANT
    )
    for server in ("h2", "h3"):
        check = checks[server]["clickhouse.version[clickhouse-main]"]
        assert check.status is AuditStatus.DRIFT
        assert isinstance(check.observed, dict)
        assert "26.8.36.12" in json.dumps(check.observed)


# proves: S-022-21
def test_s022_21_audit_reports_a_missing_package_as_another_version(
    tmp_path: Path,
) -> None:
    documents = _pair()
    documents["h2"]["spec"]["packages"] = [
        entry
        for entry in documents["h2"]["spec"]["packages"]
        if entry["name"] != "clickhouse-client"
    ]

    check = _audit(tmp_path, documents)["h2"]["clickhouse.version[clickhouse-main]"]

    assert check.status is AuditStatus.DRIFT
    assert check.observed == {
        "packages": {
            "clickhouse-server": [VERSION],
            "clickhouse-client": [],
            "clickhouse-common-static": [VERSION],
        }
    }


# proves: S-022-21
def test_s022_21_audit_reports_a_stopped_unit(tmp_path: Path) -> None:
    documents = _pair()
    documents["h1"]["spec"]["services"]["clickhouse-server.service"] = _unit(
        "clickhouse-server.service", state="stopped"
    )
    del documents["h3"]["spec"]["services"]["clickhouse-keeper.service"]

    checks = _audit(tmp_path, documents)

    stopped = checks["h1"]["clickhouse.unit[clickhouse-main]"]
    assert stopped.status is AuditStatus.DRIFT
    assert stopped.observed == {"state": "stopped", "status": "enabled"}
    missing = checks["h3"]["clickhouse.unit[clickhouse-main]"]
    assert missing.status is AuditStatus.DRIFT
    assert missing.observed is None
    assert checks["h2"]["clickhouse.unit[clickhouse-main]"].status is (
        AuditStatus.COMPLIANT
    )


def test_audit_reports_a_series_past_its_end_of_support(tmp_path: Path) -> None:
    documents = _pair()
    for document in documents.values():
        document["spec"]["observedAt"] = "2027-08-30T00:00:00Z"

    checks = _audit(tmp_path, documents)

    check = checks["h1"]["clickhouse.series[clickhouse-main]"]
    assert check.status is AuditStatus.DRIFT
    assert check.message == (
        "the service runs an unsupported version: series 26.8 reached its end "
        "of support on 2027-08-30"
    )


def test_a_server_of_no_clickhouse_service_has_no_clickhouse_check(
    tmp_path: Path,
) -> None:
    one = clickhouse_service(replicas=["h1"], keeper=None, clientAccess=None)

    checks = _audit(tmp_path, _pair(), one)

    assert set(checks["h2"]) == set()
    assert set(checks["h3"]) == set()
    assert checks["h1"]["clickhouse.unit[clickhouse-main]"].status is (
        AuditStatus.COMPLIANT
    )
