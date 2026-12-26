"""A ClickHouse pair without a voter, Keeper's quorum or a replica (S-022, #575).

The converge's refusal while Keeper has no quorum and what audit makes of
what each replica sees are checked here; the role's and inspect's own tasks
are in ``engine/tests/test_s022_clickhouse_quorum_role.py``. What only live
servers show (inserts taken with one voter stopped, refused with two, reads
answered, and inserts and the missing rows coming back with no converge) is
listed in the pull request as unverified.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from clickhouse_project import SCHEMAS, clickhouse_service, write_project
from cloudfall.audit import AuditCheck, AuditStatus, audit_inventory
from cloudfall.domain import ResourceId
from cloudfall.inventory import PlatformInventory
from cloudfall.lifecycle import (
    EngineContext,
    ExecutionStep,
    LifecycleError,
    converge_services,
)
from cloudfall.mariadb_replication import REPORT_DIRECTORY_VARIABLE
from cloudfall.observation import load_observations
from cloudfall.pki import load_or_create_ca
from cloudfall.secret_store import SecretStore
from cloudfall.secrets import SopsSecretProvider
from cloudfall.validation import validate_config
from elasticsearch_hosts import FakeNodes

ROOT = Path(__file__).parents[2]
ENGINE = ROOT / "engine"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
SECRETS = (
    "EVENTS_PASSWORD=synthetic-events-value\n"
    "CLOUDFALL_PASSWORD=synthetic-cloudfall-value\n"
    "INTERSERVER_PASSWORD=synthetic-interserver-value\n"
)
NO_QUORUM = (
    "ClickHouse service clickhouse-main has no Keeper quorum: no voter answers "
    "a read, so every replicated table is read-only and reads still work. "
    "Nothing of the service on h1 changed and no replica was restarted; start "
    "the stopped voters of h1, h2, h3, and inserts work again with no converge"
)


def _pair() -> dict[str, object]:
    return clickhouse_service(clientAccess=None)


@dataclass(frozen=True)
class Finished:
    """A step that exited with ``returncode`` and printed nothing."""

    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


@dataclass
class Recorder:
    """Run each step against fake hosts; ``refusal`` is what the role reports.

    With ``refusal``, ``services.yml`` writes it to the report directory and
    fails, as the role does when Keeper has no quorum.
    """

    refusal: dict[str, str] | None = None
    nodes: FakeNodes = field(default_factory=FakeNodes)
    services: dict[str, Any] = field(default_factory=dict)

    def __call__(self, step: ExecutionStep) -> Finished:
        """Answer a provider playbook, or fail services.yml with the refusal."""
        if "--extra-vars" not in step.argv:
            return Finished()
        extra = json.loads(step.argv[step.argv.index("--extra-vars") + 1])
        self.nodes.answer(Path(step.argv[-1]).name, extra)
        if not step.argv[-1].endswith("services.yml"):
            return Finished()
        self.services = extra
        if self.refusal is None:
            return Finished()
        reports = Path(extra[REPORT_DIRECTORY_VARIABLE])
        (reports / f"{self.refusal['service']}.json").write_text(
            json.dumps(self.refusal), encoding="utf-8"
        )
        return Finished(returncode=2)


def _plaintext(source: Path) -> str:
    """Stand in for sops: the test's secret files are not encrypted."""
    return source.read_text(encoding="utf-8")


def _converge(project: Path, recorder: Recorder) -> None:
    secrets = project / "secrets" / "production" / "services"
    secrets.mkdir(parents=True)
    (secrets / "clickhouse-main.env").write_text(SECRETS, encoding="utf-8")
    store = SecretStore(
        project / "secrets", decrypt=_plaintext, encrypt=lambda _, text: text
    )
    load_or_create_ca(store, ResourceId("production"), dt.datetime.now(dt.UTC))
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


# proves: S-022-11
def test_s022_11_a_converge_without_quorum_answers_precondition(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", _pair())
    recorder = Recorder(
        refusal={
            "service": "clickhouse-main",
            "server": "h1",
            "outcome": "refused",
            "code": "service_clickhouse_keeper_no_quorum",
            "message": NO_QUORUM,
        }
    )

    with pytest.raises(LifecycleError) as error:
        _converge(project, recorder)

    # Not the failed playbook: the role's refusal, which the converge command
    # answers with PRECONDITION
    assert error.value.code == "service_clickhouse_keeper_no_quorum"
    assert error.value.detail == NO_QUORUM
    assert error.value.context["server"] == "h1"
    assert "synthetic" not in json.dumps(error.value.context)


def test_a_pair_hands_the_role_a_report_directory(tmp_path: Path) -> None:
    project = write_project(tmp_path / "project", _pair())
    recorder = Recorder()

    _converge(project, recorder)

    assert recorder.services[REPORT_DIRECTORY_VARIABLE]


def test_one_replica_runs_with_no_report_directory(tmp_path: Path) -> None:
    one = clickhouse_service(replicas=["h1"], keeper=None, clientAccess=None)
    project = write_project(tmp_path / "project", one, servers=("h1",))
    recorder = Recorder()

    _converge(project, recorder)

    assert REPORT_DIRECTORY_VARIABLE not in recorder.services


def _seen(**fields: object) -> dict[str, object]:
    return {
        "service": "clickhouse-main",
        "available": True,
        "quorum": True,
        "voters": ["h1", "h2", "h3"],
        "replicas": ["h1", "h2"],
        **fields,
    }


def _audit(
    tmp_path: Path, evidence: dict[str, dict[str, object] | None]
) -> dict[str, AuditCheck]:
    """Audit the pair with what each replica saw; ``None`` is no observation."""
    project = write_project(tmp_path / "project", _pair())
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    observations = tmp_path / "observed"
    observations.mkdir()
    for server, seen in evidence.items():
        if seen is None:
            continue
        document = json.loads(
            (COMPLIANT / f"{server}.json").read_text(encoding="utf-8")
        )
        document["spec"]["clickhouseCluster"] = [seen]
        (observations / f"{server}.json").write_text(
            json.dumps(document), encoding="utf-8"
        )
    report = audit_inventory(inventory, load_observations(observations, SCHEMAS))
    return {
        server.server_id: check
        for server in report.servers
        for check in server.checks
        if check.check == "clickhouse.cluster[clickhouse-main]"
    }


def test_audit_finds_the_whole_pair(tmp_path: Path) -> None:
    checks = _audit(tmp_path, {"h1": _seen(), "h2": _seen()})

    # Read from each replica, and from no third voter, which holds no data
    assert set(checks) == {"h1", "h2"}
    assert all(item.status is AuditStatus.COMPLIANT for item in checks.values())


# proves: S-022-11
def test_s022_11_audit_reports_a_missing_voter_with_the_quorum_kept(
    tmp_path: Path,
) -> None:
    checks = _audit(
        tmp_path,
        {"h1": _seen(voters=["h1", "h2"]), "h2": _seen(voters=["h1", "h2"])},
    )

    for check in checks.values():
        assert check.status is AuditStatus.DRIFT
        assert check.observed == {
            "quorum": True,
            "voters": ["h1", "h2"],
            "replicas": ["h1", "h2"],
            "missingVoters": ["h3"],
            "missingReplicas": [],
        }
        assert check.message == (
            "missing Keeper voters (their client port takes no connection): h3"
        )


# proves: S-022-11
def test_s022_11_audit_reports_keeper_without_quorum(tmp_path: Path) -> None:
    # h2 and h3 stopped: h1 alone answers, and Keeper serves no request
    checks = _audit(
        tmp_path,
        {"h1": _seen(quorum=False, voters=["h1"], replicas=["h1"]), "h2": None},
    )

    check = checks["h1"]
    assert check.status is AuditStatus.DRIFT
    assert check.observed is not None
    assert isinstance(check.observed, dict)
    assert check.observed["quorum"] is False
    assert check.observed["missingVoters"] == ["h2", "h3"]
    assert str(check.message).startswith(
        "Keeper has no quorum: every replicated table is read-only and reads still work"
    )
    # h2 sent no observation: its audit says only that
    assert "h2" not in checks


# proves: S-022-12
def test_s022_12_audit_reports_the_missing_replica(tmp_path: Path) -> None:
    # h2 stopped: h1 keeps a quorum with h3 and takes inserts
    checks = _audit(
        tmp_path,
        {"h1": _seen(voters=["h1", "h3"], replicas=["h1"]), "h2": None},
    )

    check = checks["h1"]
    assert check.status is AuditStatus.DRIFT
    assert isinstance(check.observed, dict)
    assert check.observed["quorum"] is True
    assert check.observed["missingReplicas"] == ["h2"]
    assert "missing replicas (their replication port takes no connection): h2" in (
        check.message
    )
    assert "fetches the rows it lacks with no converge" in check.message


# proves: S-022-11
def test_s022_11_audit_reports_no_drift_of_a_pair_that_has_not_formed(
    tmp_path: Path,
) -> None:
    # One replica declared a pair: its home still runs alone on loopback
    checks = _audit(
        tmp_path,
        {
            "h1": {"service": "clickhouse-main", "available": True, "formed": False},
            "h2": None,
        },
    )

    assert checks["h1"].status is AuditStatus.UNKNOWN
    assert "not formed yet" in checks["h1"].message
    assert "quorum" not in checks["h1"].message


def test_audit_can_not_say_without_the_replicas_answer(tmp_path: Path) -> None:
    checks = _audit(
        tmp_path,
        {"h1": {"service": "clickhouse-main", "available": False}, "h2": _seen()},
    )

    assert checks["h1"].status is AuditStatus.UNKNOWN
    assert checks["h1"].observed is None
    assert checks["h2"].status is AuditStatus.COMPLIANT


def test_the_observed_schema_refuses_an_unknown_server_list(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="clickhouseCluster"):
        _audit(tmp_path, {"h1": _seen(voters=["h1", "h1"]), "h2": _seen()})
