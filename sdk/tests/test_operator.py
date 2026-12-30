"""Operator propose-and-approve loop tests."""

from __future__ import annotations

import io
import itertools
import json
import shutil
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

import pytest
import yaml
from cloudfall.app import app
from cloudfall.audit import AuditCheck, AuditReport, AuditStatus, ServerAudit
from cloudfall.cli import main
from cloudfall.decision import ApprovalChannel
from cloudfall.domain import ResourceId
from cloudfall.inventory import PlatformInventory
from cloudfall.lifecycle import EngineContext, ExecutionStep, LifecycleError
from cloudfall.operator import (
    ApproveOptions,
    AutonomyReport,
    DriftCheck,
    GatewayAlertFeed,
    OperationKind,
    OperatorAlert,
    OperatorError,
    OperatorProposal,
    PassKind,
    ProposalStatus,
    ProposalStore,
    RunReport,
    SkippedAlert,
    TriggerKind,
    alert_resolution_verifier,
    approve,
    drift_pass,
    drift_resolution_verifier,
    engine_auditor,
    engine_executor,
    fingerprint_of,
    parse_prometheus_alerts,
    propose_for_drift,
    run_once,
    watch,
)
from cloudfall.operator import mark_interrupted as mark_proposal_interrupted
from cloudfall.secrets import SopsSecretProvider
from cloudfall.validation import SchemaCatalog, validate_config
from examples_project import copy_examples
from jsonschema.exceptions import ValidationError
from test_decision import _Terminal
from treaty import CommandPath

_FAST_APPROVE = ApproveOptions(
    verify_timeout_seconds=2.0,
    poll_interval_seconds=1.0,
    sleep=lambda _: None,
)

TERMINAL = ApprovalChannel.TERMINAL
ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
EXAMPLES = ROOT / "config" / "examples"
ENGINE = ROOT / "engine"

_LABELS = {
    "alertname": "postgresql_down",
    "cloudfall_rule": "postgresql-down",
    "severity": "critical",
    "environment": "production",
    "server": "h1",
    "service": "postgresql-main",
    "instance": "postgresql:///var/run/postgresql:5432/postgres",
    "job": "integrations/postgres",
}


def _alerts_payload(state: str = "firing") -> str:
    return json.dumps(
        {
            "status": "success",
            "data": {
                "alerts": [
                    {
                        "labels": _LABELS,
                        "annotations": {"summary": "postgres is down"},
                        "state": state,
                        "activeAt": "2026-09-10T14:45:45Z",
                        "value": "0e+00",
                    }
                ]
            },
        }
    )


@dataclass
class FakeFeed:
    """Scripted alert feed: one payload per fetch, last repeats."""

    payloads: list[str] = field(default_factory=list)
    fetches: int = 0

    def fetch(self) -> tuple[OperatorAlert, ...]:
        """Return the alerts parsed from the next scripted payload."""
        index = min(self.fetches, len(self.payloads) - 1)
        self.fetches += 1
        return parse_prometheus_alerts(self.payloads[index])


def _inventory() -> PlatformInventory:
    return PlatformInventory.from_state(validate_config(EXAMPLES, SCHEMAS))


def _store(tmp_path: Path) -> ProposalStore:
    return ProposalStore(
        directory=tmp_path / "proposals", catalog=SchemaCatalog(SCHEMAS)
    )


def test_parse_prometheus_alerts_returns_firing_actionable_alerts() -> None:
    alerts = parse_prometheus_alerts(_alerts_payload())

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.name == "postgresql_down"
    assert alert.cloudfall_rule.value == "postgresql-down"
    assert alert.server.value == "h1"
    assert alert.service.value == "postgresql-main"
    assert alert.fingerprint == fingerprint_of(_LABELS)


def test_parse_prometheus_alerts_ignores_pending_alerts() -> None:
    assert parse_prometheus_alerts(_alerts_payload(state="pending")) == ()


def test_parse_prometheus_alerts_rejects_invalid_payload() -> None:
    with pytest.raises(OperatorError) as caught:
        parse_prometheus_alerts("{}")
    assert caught.value.code == "operator_feed_invalid"


def test_gateway_feed_reports_missing_tls_material(tmp_path: Path) -> None:
    feed = GatewayAlertFeed(
        url="https://127.0.0.1:9/api/v1/alerts",
        ca_path=tmp_path / "ca.crt",
        certificate_path=tmp_path / "operator.crt",
        key_path=tmp_path / "operator.key",
    )

    with pytest.raises(OperatorError) as caught:
        feed.fetch()

    assert caught.value.code == "operator_gateway_material_invalid"


def test_run_once_writes_a_schema_valid_proposal(tmp_path: Path) -> None:
    store = _store(tmp_path)
    feed = FakeFeed(payloads=[_alerts_payload()])

    report = run_once(feed, _inventory(), store)

    assert isinstance(report, RunReport)
    assert len(report.proposed) == 1
    assert report.skipped == ()
    assert report.open_proposals == 1
    proposal = store.load(ResourceId.from_boundary(report.proposed[0]))
    assert proposal.status is ProposalStatus.PROPOSED
    assert proposal.alert is not None
    assert proposal.alert.service.value == "postgresql-main"
    assert proposal.operation_kind.value == "converge-services"
    assert "converging declared services" in proposal.diagnosis_summary


def test_run_once_does_not_duplicate_open_proposals(tmp_path: Path) -> None:
    store = _store(tmp_path)
    feed = FakeFeed(payloads=[_alerts_payload()])

    first = run_once(feed, _inventory(), store)
    second = run_once(feed, _inventory(), store)

    assert len(first.proposed) == 1
    assert second.proposed == ()
    assert len(store.list().records) == 1


def test_run_once_skips_undeclared_services(tmp_path: Path) -> None:
    labels = dict(_LABELS, service="mystery-db")
    payload = json.dumps(
        {
            "status": "success",
            "data": {
                "alerts": [
                    {
                        "labels": labels,
                        "state": "firing",
                        "activeAt": "2026-09-10T14:45:45Z",
                    }
                ]
            },
        }
    )
    store = _store(tmp_path)

    report = run_once(FakeFeed(payloads=[payload]), _inventory(), store)

    assert report.proposed == ()
    assert len(report.skipped) == 1
    assert isinstance(report.skipped[0], SkippedAlert)
    assert "not declared" in report.skipped[0].reason
    assert store.list().records == ()


def test_approve_executes_and_verifies_resolution(tmp_path: Path) -> None:
    store = _store(tmp_path)
    resolved = json.dumps({"status": "success", "data": {"alerts": []}})
    feed = FakeFeed(payloads=[_alerts_payload(), resolved])
    report = run_once(feed, _inventory(), store)
    executed: list[str] = []

    result = approve(
        store,
        ResourceId.from_boundary(report.proposed[0]),
        lambda proposal: executed.append(proposal.resource_id.value),
        alert_resolution_verifier(feed),
        _FAST_APPROVE,
        via=TERMINAL,
    )

    assert executed == [report.proposed[0]]
    assert result.status is ProposalStatus.VERIFIED
    assert result.outcome is not None
    assert result.outcome.result == "verified"
    reloaded = store.load(result.resource_id)
    assert reloaded.status is ProposalStatus.VERIFIED


def test_approve_marks_unresolved_alerts_failed(tmp_path: Path) -> None:
    store = _store(tmp_path)
    feed = FakeFeed(payloads=[_alerts_payload()])
    report = run_once(feed, _inventory(), store)

    result = approve(
        store,
        ResourceId.from_boundary(report.proposed[0]),
        lambda _proposal: None,
        alert_resolution_verifier(feed),
        _FAST_APPROVE,
        via=TERMINAL,
    )

    assert result.status is ProposalStatus.FAILED
    assert result.outcome is not None
    assert "unresolved" in result.outcome.detail


def test_approve_records_execution_failure(tmp_path: Path) -> None:
    store = _store(tmp_path)
    feed = FakeFeed(payloads=[_alerts_payload()])
    report = run_once(feed, _inventory(), store)
    proposal_id = ResourceId.from_boundary(report.proposed[0])

    def _boom(_proposal: object) -> None:
        code = "operator_test_boom"
        message = "engine unavailable"
        raise OperatorError(code, message)

    with pytest.raises(OperatorError):
        approve(
            store,
            proposal_id,
            _boom,
            alert_resolution_verifier(feed),
            _FAST_APPROVE,
            via=TERMINAL,
        )

    failed = store.load(proposal_id)
    assert failed.status is ProposalStatus.FAILED
    assert failed.outcome is not None
    assert "execution failed" in failed.outcome.detail


def test_approve_records_a_long_engine_failure_by_its_tail(tmp_path: Path) -> None:
    store = _store(tmp_path)
    feed = FakeFeed(payloads=[_alerts_payload()])
    report = run_once(feed, _inventory(), store)
    proposal_id = ResourceId.from_boundary(report.proposed[0])
    log = "TASK [Gathering Facts] " * 200 + "PLAY RECAP h1 unreachable=1"

    def _boom(_proposal: object) -> None:
        code = "lifecycle_execution_failed"
        message = f"run baseline.yml failed: {log}"
        raise LifecycleError(code, message)

    with pytest.raises(LifecycleError):
        approve(
            store,
            proposal_id,
            _boom,
            alert_resolution_verifier(feed),
            _FAST_APPROVE,
            via=TERMINAL,
        )

    failed = store.load(proposal_id)
    assert failed.status is ProposalStatus.FAILED
    assert failed.outcome is not None
    detail = failed.outcome.detail
    assert len(detail) == 1000
    assert detail.startswith("execution failed: lifecycle_execution_failed: ...")
    assert detail.endswith("PLAY RECAP h1 unreachable=1")


def test_approve_refuses_non_open_proposals(tmp_path: Path) -> None:
    store = _store(tmp_path)
    resolved = json.dumps({"status": "success", "data": {"alerts": []}})
    feed = FakeFeed(payloads=[_alerts_payload(), resolved])
    report = run_once(feed, _inventory(), store)
    proposal_id = ResourceId.from_boundary(report.proposed[0])
    approve(
        store,
        proposal_id,
        lambda _proposal: None,
        alert_resolution_verifier(feed),
        _FAST_APPROVE,
        via=TERMINAL,
    )

    with pytest.raises(OperatorError) as caught:
        approve(
            store,
            proposal_id,
            lambda _proposal: None,
            alert_resolution_verifier(feed),
            _FAST_APPROVE,
            via=TERMINAL,
        )
    assert caught.value.code == "operator_proposal_not_open"


class _KilledError(RuntimeError):
    """Stands in for the process dying while the executor runs."""


def test_an_execution_killed_midway_is_never_approved_again(tmp_path: Path) -> None:
    """The approval is on record before the executor runs (#217)."""
    store = _store(tmp_path)
    feed = FakeFeed(payloads=[_alerts_payload()])
    report = run_once(feed, _inventory(), store)
    proposal_id = ResourceId.from_boundary(report.proposed[0])
    seen: list[ProposalStatus] = []

    def _dies(_proposal: object) -> None:
        seen.append(store.load(proposal_id).status)
        message = "killed while the playbook ran"
        raise _KilledError(message)

    with pytest.raises(_KilledError):
        approve(
            store,
            proposal_id,
            _dies,
            alert_resolution_verifier(feed),
            _FAST_APPROVE,
            via=TERMINAL,
        )
    executed: list[str] = []
    with pytest.raises(OperatorError) as caught:
        approve(
            store,
            proposal_id,
            lambda proposal: executed.append(proposal.resource_id.value),
            alert_resolution_verifier(feed),
            _FAST_APPROVE,
            via=TERMINAL,
        )

    assert seen == [ProposalStatus.RUNNING]
    assert caught.value.code == "operator_proposal_run_interrupted"
    assert executed == []
    interrupted = store.load(proposal_id)
    assert interrupted.status is ProposalStatus.RUNNING
    assert interrupted.approval is not None
    assert interrupted.outcome is None
    assert store.blocking_fingerprints() == {interrupted.fingerprint}
    assert (
        f"cloudfall operator mark-interrupted {proposal_id.value} --confirm-dead"
        in caught.value.message
    )


def _killed(store: ProposalStore, proposal_id: ResourceId) -> OperatorProposal:
    """Approve one proposal whose execution dies midway; it stays running."""

    def _dies(_proposal: object) -> None:
        message = "killed while the playbook ran"
        raise _KilledError(message)

    with pytest.raises(_KilledError):
        approve(
            store,
            proposal_id,
            _dies,
            lambda _proposal: True,
            _FAST_APPROVE,
            via=TERMINAL,
        )
    return store.load(proposal_id)


def test_a_proposal_confirmed_dead_is_closed_and_proposed_again(
    tmp_path: Path,
) -> None:
    """A running receipt has a way out, and it stops blocking its trigger (#244)."""
    store = _store(tmp_path)
    feed = FakeFeed(payloads=[_alerts_payload()])
    report = run_once(feed, _inventory(), store)
    proposal_id = ResourceId.from_boundary(report.proposed[0])
    running = _killed(store, proposal_id)

    closed = mark_proposal_interrupted(
        store, proposal_id, "alice", lambda: "2026-09-10T16:00:00+00:00"
    )
    again = run_once(feed, _inventory(), store, now="2026-09-10T16:05:00+00:00")

    assert closed.status is ProposalStatus.INTERRUPTED
    assert closed.interruption is not None
    assert closed.interruption.confirmed_by == "alice"
    assert closed.interruption.confirmed_at == "2026-09-10T16:00:00+00:00"
    assert closed.approval == running.approval
    assert store.load(proposal_id) == closed
    assert len(again.proposed) == 1
    assert again.proposed[0] != proposal_id.value
    assert store.load(ResourceId.from_boundary(again.proposed[0])).fingerprint == (
        running.fingerprint
    )


def test_a_drift_proposal_confirmed_dead_is_proposed_again(tmp_path: Path) -> None:
    store = _store(tmp_path)
    auditor = lambda: _audit_report(  # noqa: E731
        ("packages.required[curl]", AuditStatus.DRIFT)
    )
    first = drift_pass(auditor, store, now="2026-09-10T15:00:00+00:00")
    proposal_id = ResourceId.from_boundary(first.proposed[0])
    _killed(store, proposal_id)
    blocked = drift_pass(auditor, store, now="2026-09-10T15:30:00+00:00")

    mark_proposal_interrupted(store, proposal_id, "alice")
    again = drift_pass(auditor, store, now="2026-09-10T16:00:00+00:00")

    assert blocked.proposed == ()
    assert len(again.proposed) == 1


def _feed_unreachable(_proposal: object) -> bool:
    code = "operator_feed_unreachable"
    message = "alert feed unreachable: connection refused"
    raise OperatorError(code, message)


def test_a_verifier_that_raises_settles_the_receipt_failed(tmp_path: Path) -> None:
    """An error from the verifier is an unverified run, never `executed` (#358)."""
    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    _seed_verified_drift(store, "packages.required[rsync]")
    failing = propose_for_drift(
        ResourceId.from_boundary("h1"),
        ("packages.required[acl]",),
        OperationKind.CONVERGE_BASELINE,
        "2026-09-10T11:00:00+00:00",
    )
    store.save(failing)

    with pytest.raises(OperatorError) as caught:
        approve(
            store,
            failing.resource_id,
            lambda _proposal: None,
            _feed_unreachable,
            _FAST_APPROVE,
            via=TERMINAL,
        )
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )
    from cloudfall.operator import autonomous_pass  # noqa: PLC0415 - test-local.

    report = autonomous_pass(
        store,
        _policied_inventory(),
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 12, 0, tzinfo=UTC),
    )

    assert caught.value.code == "operator_feed_unreachable"
    failed = store.load(failing.resource_id)
    assert failed.status is ProposalStatus.FAILED
    assert failed.approval is not None
    assert failed.outcome is not None
    assert failed.outcome.verified_at is None
    assert failed.outcome.detail == (
        "verification failed: operator_feed_unreachable: "
        "alert feed unreachable: connection refused"
    )
    assert report.executed == ()
    assert "receipt failed" in report.withheld[0][1]


def test_an_executed_receipt_confirmed_dead_is_closed_and_proposed_again(
    tmp_path: Path,
) -> None:
    """A receipt left `executed` by an older release has a way out (#358)."""
    store = _store(tmp_path)
    auditor = lambda: _audit_report(  # noqa: E731
        ("packages.required[curl]", AuditStatus.DRIFT)
    )
    first = drift_pass(auditor, store, now="2026-09-10T15:00:00+00:00")
    proposal_id = ResourceId.from_boundary(first.proposed[0])

    def _dies_verifying(_proposal: object) -> bool:
        message = "killed while the verifier ran"
        raise _KilledError(message)

    with pytest.raises(_KilledError):
        approve(
            store,
            proposal_id,
            lambda _proposal: None,
            _dies_verifying,
            _FAST_APPROVE,
            via=TERMINAL,
        )
    executed = store.load(proposal_id)
    blocked = drift_pass(auditor, store, now="2026-09-10T15:30:00+00:00")

    closed = mark_proposal_interrupted(
        store, proposal_id, "alice", lambda: "2026-09-10T16:00:00+00:00"
    )
    again = drift_pass(auditor, store, now="2026-09-10T16:05:00+00:00")

    assert executed.status is ProposalStatus.EXECUTED
    assert blocked.proposed == ()
    assert closed.status is ProposalStatus.INTERRUPTED
    assert closed.interruption is not None
    assert closed.interruption.confirmed_by == "alice"
    assert closed.approval == executed.approval
    assert closed.outcome == executed.outcome
    assert store.load(proposal_id) == closed
    assert len(again.proposed) == 1


@pytest.mark.parametrize("status", ["proposed", "interrupted"])
def test_only_a_running_proposal_is_closed_as_interrupted(
    tmp_path: Path, status: str
) -> None:
    store = _store(tmp_path)
    proposal_id = _drift_proposal(tmp_path)
    if status == "interrupted":
        _killed(store, proposal_id)
        mark_proposal_interrupted(store, proposal_id, "alice")
    recorded = store.load(proposal_id)

    with pytest.raises(OperatorError) as caught:
        mark_proposal_interrupted(store, proposal_id, "bob")

    assert caught.value.code == "operator_proposal_not_running"
    assert store.load(proposal_id) == recorded


def _operator_mark_interrupted(
    tmp_path: Path, proposal: str, *flags: str
) -> list[str]:
    return [
        *("operator", "mark-interrupted", proposal),
        *("--project", str(EXAMPLES), "--schemas", str(SCHEMAS)),
        *("--proposals", str(tmp_path / "proposals")),
        *flags,
    ]


def test_cli_operator_mark_interrupted_closes_only_once_confirmed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    proposal_id = _drift_proposal(tmp_path)
    _killed(store, proposal_id)

    unconfirmed = main(
        _operator_mark_interrupted(tmp_path, proposal_id.value, "--by", "alice")
    )
    refused = json.loads(capsys.readouterr().out)
    still = store.load(proposal_id).status
    confirmed = main(
        _operator_mark_interrupted(
            tmp_path, proposal_id.value, "--by", "alice", "--confirm-dead"
        )
    )
    closed = json.loads(capsys.readouterr().out)

    assert unconfirmed == 2, refused
    assert "--confirm-dead" in refused["error"]["message"]
    assert still is ProposalStatus.RUNNING
    assert confirmed == 0, closed
    spec = closed["data"]["proposal"]["spec"]
    assert spec["status"] == "interrupted"
    assert spec["interruption"]["confirmedBy"] == "alice"
    assert store.load(proposal_id).status is ProposalStatus.INTERRUPTED


def test_cli_operator_mark_interrupted_refuses_an_open_proposal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    proposal_id = _drift_proposal(tmp_path)

    exit_code = main(
        _operator_mark_interrupted(
            tmp_path, proposal_id.value, "--by", "alice", "--confirm-dead"
        )
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 4
    assert payload["error"]["code"] == "PRECONDITION"
    assert payload["error"]["context"]["code"] == "operator_proposal_not_running"
    _still_proposed(tmp_path, proposal_id)


def test_closing_a_proposal_as_interrupted_is_never_a_tool() -> None:
    command = app.commands[CommandPath("operator.mark-interrupted")]

    assert command.mcp is False


def test_a_pass_goes_on_past_an_unreadable_receipt_and_names_it(
    tmp_path: Path,
) -> None:
    """One truncated receipt no longer stops the operator (#218)."""
    store = _store(tmp_path)
    run_once(FakeFeed(payloads=[_alerts_payload()]), _inventory(), store)
    broken = tmp_path / "proposals" / "op-20260101000000-0000000000000000.json"
    broken.write_text('{"apiVersion": "cloudfall/v1", "ki', encoding="utf-8")

    report = run_once(FakeFeed(payloads=[_alerts_payload()]), _inventory(), store)
    listing = store.list()

    assert report.proposed == ()
    assert report.open_proposals == 1
    assert [record.path for record in report.unreadable] == [broken]
    assert report.as_dict()["unreadable"] == [
        {"path": str(broken), "reason": report.unreadable[0].reason}
    ]
    assert "not valid JSON" in report.unreadable[0].reason
    assert len(listing.records) == 1
    assert [record.path for record in listing.unreadable] == [broken]


def test_a_receipt_of_an_unknown_api_version_is_named_not_fatal(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    report = run_once(FakeFeed(payloads=[_alerts_payload()]), _inventory(), store)
    path = tmp_path / "proposals" / f"{report.proposed[0]}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["apiVersion"] = "cloudfall/v2"
    path.write_text(json.dumps(document), encoding="utf-8")

    listing = store.list()

    assert listing.records == ()
    [unreadable] = listing.unreadable
    assert "'cloudfall/v2' is not one this Cloudfall reads" in unreadable.reason


def test_a_new_receipt_names_the_cloudfall_version_that_wrote_it(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    report = run_once(FakeFeed(payloads=[_alerts_payload()]), _inventory(), store)
    path = tmp_path / "proposals" / f"{report.proposed[0]}.json"

    document = json.loads(path.read_text(encoding="utf-8"))

    assert document["spec"]["writerVersion"] == metadata.version("cloudfall")


def _audit_report(*checks: tuple[str, AuditStatus]) -> AuditReport:
    server_checks = tuple(
        AuditCheck(
            check=name,
            status=status,
            desired={"declared": True},
            observed=None,
            message="synthetic",
        )
        for name, status in checks
    )
    statuses = {check.status for check in server_checks}
    status = (
        AuditStatus.DRIFT
        if AuditStatus.DRIFT in statuses
        else AuditStatus.COMPLIANT
    )
    server = ServerAudit(
        server_id="h1",
        baseline_id="debian-application",
        status=status,
        observation="synthetic",
        observed_at="2026-09-10T15:00:00Z",
        checks=server_checks,
    )
    return AuditReport(
        status=status, servers=(server,), unmatched_observations=()
    )


def test_drift_pass_splits_service_and_baseline_proposals(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    report = drift_pass(
        lambda: _audit_report(
            ("services.bind[postgresql-main]", AuditStatus.DRIFT),
            ("packages.required[curl]", AuditStatus.DRIFT),
            ("os.distribution", AuditStatus.COMPLIANT),
        ),
        store,
    )

    assert len(report.proposed) == 2
    proposals = store.list().records
    kinds = {
        proposal.operation_kind.value: proposal for proposal in proposals
    }
    assert set(kinds) == {"converge-services", "converge-baseline"}
    services = kinds["converge-services"]
    assert services.trigger_kind is TriggerKind.DRIFT
    assert services.drift is not None
    assert services.drift.checks == ("services.bind[postgresql-main]",)
    baseline = kinds["converge-baseline"]
    assert baseline.drift is not None
    assert baseline.drift.checks == ("packages.required[curl]",)


def _routed(tmp_path: Path, check: str) -> tuple[str, ...]:
    """Return the operation kinds a drift pass proposes for one drifted check."""
    store = _store(tmp_path)
    drift_pass(lambda: _audit_report((check, AuditStatus.DRIFT)), store)
    return tuple(
        proposal.operation_kind.value for proposal in store.list().records
    )


@pytest.mark.parametrize(
    "check",
    [
        "services.bind[postgresql-main]",
        "elasticsearch.version[search]",
        "elasticsearch.unit[search]",
        "elasticsearch.line[search]",
        "elasticsearch.configuration[search]",
        "elasticsearch.users[search]",
        "kibana.version[board]",
        "kibana.unit[board]",
        "kibana.configuration[board]",
        "kibana.status[board]",
        "kibana.roles[board]",
        "kibana.users[board]",
        "kibana.keystore[board]",
        "mariadb.version[shop-db]",
        "mariadb.unit[shop-db]",
        "mariadb.series[shop-db]",
        "mariadb.configuration[shop-db]",
        "mariadb.role[shop-db]",
        "mariadb.lag[shop-db]",
        "mariadb.accounts[shop-db]",
        "rabbitmq.accounts[queue]",
        "rabbitmq.cluster[queue]",
        "clickhouse.accounts[events]",
        "clickhouse.cluster[events]",
    ],
)
def test_drift_pass_routes_a_service_role_check_to_converge_services(
    tmp_path: Path, check: str
) -> None:
    """Only services.yml runs the service roles (#873)."""
    assert _routed(tmp_path, check) == ("converge-services",)


def _bootstrap_packages() -> list[str]:
    """Return the packages baseline.yml's bootstrap role installs, as it lists them."""
    defaults = ENGINE / "ansible/roles/cloudfall_bootstrap/defaults/main.yml"
    document = yaml.safe_load(defaults.read_text(encoding="utf-8"))
    return list(document["cloudfall_bootstrap_packages"])


@pytest.mark.parametrize(
    "check",
    [
        "firewall.managedTable",
        "firewall.inputPolicy",
        "firewall.allowedInbound",
        "alerting.channel",
        *(f"packages.required[{package}]" for package in _bootstrap_packages()),
    ],
)
def test_drift_pass_routes_what_baseline_yml_repairs_to_converge_baseline(
    tmp_path: Path, check: str
) -> None:
    """baseline.yml runs the firewall, alerting and bootstrap roles (#888)."""
    assert _routed(tmp_path, check) == ("converge-baseline",)


def _manual(tmp_path: Path, check: AuditCheck) -> object:
    """Return the manual entries of a drift pass over one drifted check.

    The pass must propose nothing for it.
    """
    store = _store(tmp_path)
    audit = _audit_report()
    server = replace(audit.servers[0], checks=(check,), status=AuditStatus.DRIFT)

    report = drift_pass(lambda: replace(audit, servers=(server,)), store)

    assert report.proposed == ()
    assert store.list().records == ()
    return report.as_dict()["manual"]


def _drifted(check: str, desired: object = None) -> AuditCheck:
    return AuditCheck(
        check=check,
        status=AuditStatus.DRIFT,
        desired={"declared": True} if desired is None else desired,
        observed=None,
        message="synthetic",
    )


@pytest.mark.parametrize("check", ["logging.packages[alloy]", "logging.dashboards"])
def test_drift_pass_reports_logging_stack_drift_for_a_logging_deploy(
    tmp_path: Path, check: str
) -> None:
    """The logging roles install them, and baseline.yml runs neither (#888)."""
    assert _manual(tmp_path, _drifted(check)) == [
        {
            "server": "h1",
            "checks": [check],
            "repair": "logging-deploy",
            "command": "cloudfall logging deploy",
        }
    ]


@pytest.mark.parametrize(
    "check",
    [
        "baseline.id",
        "os.distribution",
        "os.majorVersion",
        "os.serviceManager",
        "storage.softwareRaid.level",
        "storage.softwareRaid.activeDevices",
        "storage.softwareRaid.usableBytes",
        "storage.mounts[/srv]",
        "packages.forbidden[telnetd]",
        "certificate.web",
        "volume.data",
        "environment.file[api]",
        "configuration.files[/etc/motd]",
        "services.required[ssh.service]",
        "services.required[apt-daily.timer]",
        "packages.required[nginx]",
        "packages.required[unattended-upgrades]",
    ],
)
def test_drift_pass_reports_what_no_operator_playbook_repairs_for_a_person(
    tmp_path: Path, check: str
) -> None:
    """A converge-baseline would leave it drifted and be proposed again (#888)."""
    assert _manual(tmp_path, _drifted(check)) == [
        {"server": "h1", "checks": [check], "repair": "person", "command": None}
    ]


def test_drift_pass_reports_a_pinned_bootstrap_package_for_a_person(
    tmp_path: Path,
) -> None:
    """The bootstrap role installs a package at any version, never at the pin (#888)."""
    check = _drifted("packages.required[curl]", {"version": "7.88.1-10"})

    assert _manual(tmp_path, check) == [
        {
            "server": "h1",
            "checks": ["packages.required[curl]"],
            "repair": "person",
            "command": None,
        }
    ]


def test_drift_pass_splits_required_packages_by_what_baseline_yml_installs(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)

    report = drift_pass(
        lambda: _audit_report(
            ("packages.required[curl]", AuditStatus.DRIFT),
            ("packages.required[nginx]", AuditStatus.DRIFT),
        ),
        store,
    )

    assert [
        (proposal.operation_kind.value, proposal.drift.checks)
        for proposal in store.list().records
        if proposal.drift is not None
    ] == [("converge-baseline", ("packages.required[curl]",))]
    assert report.as_dict()["manual"] == [
        {
            "server": "h1",
            "checks": ["packages.required[nginx]"],
            "repair": "person",
            "command": None,
        }
    ]


def test_drift_pass_reports_a_check_of_an_unknown_family_under_manual(
    tmp_path: Path,
) -> None:
    """No playbook is known to repair it, so nothing is proposed (#873)."""
    store = _store(tmp_path)

    report = drift_pass(
        lambda: _audit_report(("unheard.of[thing]", AuditStatus.DRIFT)), store
    )

    assert report.proposed == ()
    assert store.list().records == ()
    assert report.as_dict()["manual"] == [
        {
            "server": "h1",
            "checks": ["unheard.of[thing]"],
            "repair": "person",
            "command": None,
        }
    ]


def test_drift_pass_does_not_duplicate_open_proposals(tmp_path: Path) -> None:
    store = _store(tmp_path)
    auditor = lambda: _audit_report(  # noqa: E731
        ("packages.required[curl]", AuditStatus.DRIFT)
    )

    first = drift_pass(auditor, store)
    second = drift_pass(auditor, store)

    assert len(first.proposed) == 1
    assert second.proposed == ()


@pytest.mark.parametrize(
    "check",
    [
        "alerting.bridge",
        "alerting.heartbeats",
        "alerting.outsideWatch",
        "alerting.rules[api-errors]",
    ],
)
def test_drift_pass_reports_alerting_drift_for_a_logging_deploy(
    tmp_path: Path, check: str
) -> None:
    """No converge playbook runs the logging backend's role (#855)."""
    store = _store(tmp_path)

    report = drift_pass(lambda: _audit_report((check, AuditStatus.DRIFT)), store)

    assert report.proposed == ()
    assert store.list().records == ()
    assert report.as_dict()["manual"] == [
        {
            "server": "h1",
            "checks": [check],
            "repair": "logging-deploy",
            "command": "cloudfall logging deploy",
        }
    ]


def test_drift_pass_reports_a_silenced_watchdog_for_a_person(
    tmp_path: Path,
) -> None:
    """A deploy does not remove an Alertmanager silence (#855)."""
    store = _store(tmp_path)
    silenced = AuditCheck(
        check="alerting.outsideWatch",
        status=AuditStatus.DRIFT,
        desired={"watchdog": "active", "urlFileExists": True},
        observed={"watchdog": "silenced", "urlFileExists": True},
        message="the watchdog is silenced in Alertmanager",
    )
    audit = _audit_report(("alerting.bridge", AuditStatus.DRIFT))
    server = replace(audit.servers[0], checks=(*audit.servers[0].checks, silenced))

    report = drift_pass(lambda: replace(audit, servers=(server,)), store)

    assert report.proposed == ()
    assert report.as_dict()["manual"] == [
        {
            "server": "h1",
            "checks": ["alerting.bridge"],
            "repair": "logging-deploy",
            "command": "cloudfall logging deploy",
        },
        {
            "server": "h1",
            "checks": ["alerting.outsideWatch"],
            "repair": "person",
            "command": None,
        },
    ]


def test_drift_pass_keeps_converge_proposals_beside_alerting_drift(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)

    report = drift_pass(
        lambda: _audit_report(
            ("services.bind[postgresql-main]", AuditStatus.DRIFT),
            ("alerting.rules[api-errors]", AuditStatus.DRIFT),
            ("packages.required[curl]", AuditStatus.DRIFT),
            ("alerting.channel", AuditStatus.DRIFT),
        ),
        store,
    )

    assert len(report.proposed) == 2
    checks = {
        proposal.operation_kind.value: proposal.drift.checks
        for proposal in store.list().records
        if proposal.drift is not None
    }
    assert checks == {
        "converge-services": ("services.bind[postgresql-main]",),
        "converge-baseline": ("packages.required[curl]", "alerting.channel"),
    }
    assert report.as_dict()["manual"] == [
        {
            "server": "h1",
            "checks": ["alerting.rules[api-errors]"],
            "repair": "logging-deploy",
            "command": "cloudfall logging deploy",
        }
    ]


def test_a_pass_with_nothing_manual_writes_no_manual_key(tmp_path: Path) -> None:
    store = _store(tmp_path)

    report = drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)), store
    )

    assert "manual" not in report.as_dict()


def test_approve_drift_proposal_verifies_through_the_audit(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    report = drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )
    proposal_id = ResourceId.from_boundary(report.proposed[0])
    executed: list[str] = []

    result = approve(
        store,
        proposal_id,
        lambda proposal: executed.append(proposal.operation_kind.value),
        drift_resolution_verifier(
            lambda: _audit_report(
                ("packages.required[curl]", AuditStatus.COMPLIANT)
            )
        ),
        _FAST_APPROVE,
        via=TERMINAL,
    )

    assert executed == ["converge-baseline"]
    assert result.status is ProposalStatus.VERIFIED


def test_approve_drift_proposal_fails_when_drift_persists(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    auditor = lambda: _audit_report(  # noqa: E731
        ("packages.required[curl]", AuditStatus.DRIFT)
    )
    report = drift_pass(auditor, store)

    result = approve(
        store,
        ResourceId.from_boundary(report.proposed[0]),
        lambda _proposal: None,
        drift_resolution_verifier(auditor),
        _FAST_APPROVE,
        via=TERMINAL,
    )

    assert result.status is ProposalStatus.FAILED


def _two_environment_project(tmp_path: Path) -> Path:
    """Declare h1 in production and h2 in staging, each with one service."""
    project = tmp_path / "project"
    for kind in ("servers", "baselines", "services"):
        (project / kind).mkdir(parents=True)
    shutil.copy(EXAMPLES / "servers" / "h1.yaml", project / "servers" / "h1.yaml")
    staging = (EXAMPLES / "servers" / "h2.yaml").read_text(encoding="utf-8")
    (project / "servers" / "h2.yaml").write_text(
        staging.replace("environment: production", "environment: staging"),
        encoding="utf-8",
    )
    shutil.copy(
        EXAMPLES / "baselines" / "debian-application.yaml",
        project / "baselines" / "debian-application.yaml",
    )
    for server, environment in (("h1", "production"), ("h2", "staging")):
        service = {
            "apiVersion": "cloudfall/v1",
            "kind": "Service",
            "metadata": {"id": f"redis-{server}"},
            "spec": {
                "serviceKind": "redis",
                "environment": environment,
                "server": server,
                "bind": {"address": "127.0.0.1", "port": 6379},
                "redis": {"maxmemoryMb": 64, "appendOnly": True},
                "backup": {
                    "directory": f"/var/backups/cloudfall/redis-{server}",
                    "onCalendar": "*-*-* 02:00:00 UTC",
                    "retentionDays": 7,
                },
            },
        }
        (project / "services" / f"redis-{server}.yaml").write_text(
            yaml.safe_dump(service, sort_keys=False), encoding="utf-8"
        )
    return project


@dataclass
class _RecordingRunner:
    """Steps a run started; each exits 0 and prints nothing."""

    steps: list[ExecutionStep] = field(default_factory=list)

    def __call__(self, step: ExecutionStep) -> _Finished:
        """Record the step."""
        self.steps.append(step)
        return _Finished()


@dataclass(frozen=True)
class _Finished:
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


def _playbook_limits(runner: _RecordingRunner) -> dict[str, str | None]:
    """Name each playbook a run started and the server it was limited to."""
    limits: dict[str, str | None] = {}
    for step in runner.steps:
        if "--extra-vars" not in step.argv:
            continue
        argv = list(step.argv)
        limit = argv[argv.index("--limit") + 1] if "--limit" in argv else None
        limits[Path(argv[-1]).name] = limit
    return limits


@pytest.mark.parametrize(
    ("operation_kind", "playbook"),
    [
        (OperationKind.CONVERGE_SERVICES, "services.yml"),
        (OperationKind.CONVERGE_BASELINE, "baseline.yml"),
    ],
)
def test_a_staging_proposal_runs_and_verifies_on_its_server_alone(
    tmp_path: Path, operation_kind: OperationKind, playbook: str
) -> None:
    """A proposal for the staging server leaves production out of the run (#350)."""
    project = _two_environment_project(tmp_path)
    runner = _RecordingRunner()
    context = EngineContext(
        project_directory=project,
        schema_directory=SCHEMAS,
        engine_directory=ENGINE,
        inventory_file=project / "tmp" / "ansible-inventory.json",
        run=runner,
    )
    observed = project / "tmp" / "observed"
    observed.mkdir(parents=True)
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    store = _store(tmp_path)
    proposal = propose_for_drift(
        ResourceId("h2"),
        ("packages.required[curl]",),
        operation_kind,
        "2026-11-15T10:00:00Z",
    )
    store.save(proposal)

    approve(
        store,
        proposal.resource_id,
        engine_executor(
            context,
            SopsSecretProvider(secrets_directory=project / "secrets"),
        ),
        drift_resolution_verifier(
            engine_auditor(context, inventory, observed, proposal.operation_server)
        ),
        _FAST_APPROVE,
        via=TERMINAL,
    )

    assert _playbook_limits(runner) == {playbook: "h2", "inspect.yml": "h2"}


def test_cli_operator_list_emits_structured_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main(
        [
            "operator",
            "list",
            "--project",
            str(EXAMPLES),
            "--schemas",
            str(SCHEMAS),
            "--proposals",
            str(tmp_path / "proposals"),
        ]
    )

    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert exit_code == 0
    assert (document["ok"], document["error"]) == (True, None)
    # The examples carry no [tool.cloudfall] format, so they read as format 0.
    assert [warning["code"] for warning in document["warnings"]] == [
        "PROJECT_FORMAT_OLD"
    ]
    assert document["data"] == {"status": "ok", "proposals": []}


def _operator_show(tmp_path: Path, proposal: str) -> list[str]:
    return [
        "operator",
        "show",
        proposal,
        "--project",
        str(EXAMPLES),
        "--schemas",
        str(SCHEMAS),
        "--proposals",
        str(tmp_path / "proposals"),
    ]


def test_cli_operator_show_wraps_the_proposal_in_the_result_envelope(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = _store(tmp_path)
    report = run_once(FakeFeed(payloads=[_alerts_payload()]), _inventory(), store)
    proposal_id = report.proposed[0]

    exit_code = main(_operator_show(tmp_path, proposal_id))

    captured = capsys.readouterr()
    assert exit_code == 0
    document = json.loads(captured.out)
    assert document["data"] == {
        "status": "ok",
        "proposal": store.load(ResourceId.from_boundary(proposal_id)).as_document(),
    }


def test_cli_operator_errors_use_the_shared_error_envelope(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main(_operator_show(tmp_path, "ghost"))

    document = json.loads(capsys.readouterr().out)
    assert exit_code == 5
    assert (document["ok"], document["data"]) == (False, None)
    assert document["error"]["code"] == "NOT_FOUND"
    assert document["error"]["context"]["code"] == "operator_proposal_missing"


def test_watch_without_an_interval_runs_one_round(tmp_path: Path) -> None:
    feed = FakeFeed(payloads=[_alerts_payload()])
    slept: list[float] = []

    passes = list(
        watch(
            feed,
            _inventory(),
            _store(tmp_path),
            drift=None,
            autonomy=None,
            interval_seconds=None,
            sleep=slept.append,
        )
    )

    assert [report.kind for report in passes] == [PassKind.ALERTS]
    assert passes[0].changed
    assert passes[0].as_dict()["pass"] == PassKind.ALERTS.value
    assert (feed.fetches, slept) == (1, [])


def test_watch_runs_drift_when_due_and_autonomy_every_round(tmp_path: Path) -> None:
    store = _store(tmp_path)
    audits: list[int] = []

    def auditor() -> AuditReport:
        audits.append(len(audits))
        return _audit_report(("os.distribution", AuditStatus.COMPLIANT))

    ticks = itertools.count()
    passes = watch(
        FakeFeed(payloads=[_alerts_payload()]),
        _inventory(),
        store,
        drift=DriftCheck(auditor, interval_seconds=2),
        autonomy=lambda: AutonomyReport(executed=(), withheld=()),
        interval_seconds=1,
        clock=lambda: float(next(ticks)),
        sleep=lambda _: None,
    )

    kinds = [report.kind for report in itertools.islice(passes, 8)]

    assert kinds[:3] == [PassKind.ALERTS, PassKind.DRIFT, PassKind.AUTONOMY]
    assert kinds.count(PassKind.AUTONOMY) == kinds.count(PassKind.ALERTS)
    assert 1 < len(audits) < kinds.count(PassKind.ALERTS)


def test_cli_operator_run_refuses_unreadable_gateway_material(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing.pem"

    exit_code = main(
        [
            "operator",
            "run",
            "--project",
            str(EXAMPLES),
            "--schemas",
            str(SCHEMAS),
            "--proposals",
            str(tmp_path / "proposals"),
            "--gateway-url",
            "https://127.0.0.1:9/api/v1/alerts",
            "--gateway-ca",
            str(missing),
            "--gateway-cert",
            str(missing),
            "--gateway-key",
            str(missing),
        ]
    )

    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert exit_code == 4
    assert lines[-1]["error"]["code"] == "PRECONDITION"
    assert (
        lines[-1]["error"]["context"]["code"] == "operator_gateway_material_invalid"
    )


@pytest.mark.parametrize("flag", ["--interval", "--drift-interval"])
def test_cli_operator_run_refuses_a_non_positive_interval(
    flag: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code = main(
        [
            "operator",
            "run",
            "--project",
            str(EXAMPLES),
            *("--gateway-ca", "ca.pem", "--gateway-cert", "c.pem"),
            *("--gateway-key", "k.pem", flag, "0"),
            "--proposals",
            str(tmp_path / "proposals"),
        ]
    )

    document = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert exit_code == 2
    assert flag.removeprefix("--") in json.dumps(document["error"])


def _policied_inventory() -> PlatformInventory:
    inventory = _inventory()
    assert len(inventory.operator_policies) == 1
    return inventory


def _seed_verified_drift(
    store: ProposalStore,
    check: str,
    kind: str = "converge-baseline",
    *,
    server: str = "h1",
    verified: bool = True,
) -> None:
    from cloudfall.operator import (  # noqa: PLC0415 - test-local.
        OperationKind,
        propose_for_drift,
    )

    proposal = propose_for_drift(
        ResourceId.from_boundary(server),
        (check,),
        OperationKind(kind),
        "2026-09-10T10:00:00+00:00",
    )
    store.save(proposal)
    approve(
        store,
        proposal.resource_id,
        lambda _proposal: None,
        lambda _proposal: verified,
        _FAST_APPROVE,
        via=TERMINAL,
    )


def _staging_h3_inventory(tmp_path: Path) -> PlatformInventory:
    """Return the examples plus h3 in staging; only production has a policy."""
    project = copy_examples(tmp_path / "project")
    staging = (EXAMPLES / "servers" / "h2.yaml").read_text(encoding="utf-8")
    for old, new in (
        ("h2", "h3"),
        ("environment: production", "environment: staging"),
        ("203.0.113.12", "203.0.113.13"),
        ("2001:db8:12:", "2001:db8:13:"),
    ):
        staging = staging.replace(old, new)
    (project / "servers" / "h3.yaml").write_text(staging, encoding="utf-8")
    return PlatformInventory.from_state(validate_config(project, SCHEMAS))


def _autonomous_pass_on_h1(
    store: ProposalStore, inventory: PlatformInventory
) -> AutonomyReport:
    """Propose a production drift on h1 and run one autonomy pass over it."""
    from cloudfall.operator import autonomous_pass  # noqa: PLC0415 - test-local.

    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )
    return autonomous_pass(
        store,
        inventory,
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 12, 0, tzinfo=UTC),
    )


@pytest.mark.parametrize("server", ["h3", "h9"], ids=["staging", "undeclared"])
def test_history_of_another_environment_earns_no_production_autonomy(
    tmp_path: Path, server: str
) -> None:
    """Verified runs on staging, or on an undeclared server, do not count (#351)."""
    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]", server=server)
    _seed_verified_drift(store, "packages.required[rsync]", server=server)

    report = _autonomous_pass_on_h1(store, _staging_h3_inventory(tmp_path))

    assert report.executed == ()
    [(_proposal, reason)] = report.withheld
    assert reason == (
        "insufficient verified history for converge-baseline in production: "
        "0 of 2 required"
    )


def test_a_failed_staging_run_does_not_suspend_production(tmp_path: Path) -> None:
    """Production's own history still grants after a later staging failure (#351)."""
    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    _seed_verified_drift(store, "packages.required[rsync]")
    _seed_verified_drift(store, "packages.required[acl]", server="h3", verified=False)

    report = _autonomous_pass_on_h1(store, _staging_h3_inventory(tmp_path))

    assert report.withheld == ()
    [(_proposal, status)] = report.executed
    assert status == "verified"


def test_autonomy_withheld_without_verified_history(tmp_path: Path) -> None:
    from datetime import UTC, datetime  # noqa: PLC0415 - test-local.

    from cloudfall.operator import autonomous_pass  # noqa: PLC0415

    store = _store(tmp_path)
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )

    report = autonomous_pass(
        store,
        _policied_inventory(),
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 12, 0, tzinfo=UTC),
    )

    assert report.executed == ()
    assert len(report.withheld) == 1
    assert "insufficient verified history" in report.withheld[0][1]


def test_autonomy_executes_once_history_is_earned(tmp_path: Path) -> None:
    from datetime import UTC, datetime  # noqa: PLC0415 - test-local.

    from cloudfall.operator import autonomous_pass  # noqa: PLC0415

    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    _seed_verified_drift(store, "packages.required[rsync]")
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )
    executed: list[str] = []

    report = autonomous_pass(
        store,
        _policied_inventory(),
        lambda proposal: executed.append(proposal.operation_kind.value),
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 12, 0, tzinfo=UTC),
    )

    assert executed == ["converge-baseline"]
    assert len(report.executed) == 1
    proposal_id, status = report.executed[0]
    assert status == "verified"
    receipt = store.load(ResourceId.from_boundary(proposal_id))
    assert receipt.approval is not None
    assert receipt.approval.mode == "autonomous"
    assert receipt.approval.policy is not None
    assert receipt.approval.policy.value == "production-operator"


def test_autonomy_is_withheld_while_a_receipt_cannot_be_read(tmp_path: Path) -> None:
    """The unreadable receipt could be the failure that suspends autonomy (#218)."""
    from datetime import UTC, datetime  # noqa: PLC0415 - test-local.

    from cloudfall.operator import autonomous_pass  # noqa: PLC0415

    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    _seed_verified_drift(store, "packages.required[rsync]")
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )
    broken = tmp_path / "proposals" / "op-20260910110000-0000000000000000.json"
    broken.write_text("{", encoding="utf-8")
    executed: list[str] = []

    report = autonomous_pass(
        store,
        _policied_inventory(),
        lambda proposal: executed.append(proposal.operation_kind.value),
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 12, 0, tzinfo=UTC),
    )

    assert executed == []
    assert report.executed == ()
    [(_proposal, reason)] = report.withheld
    assert "cannot be read" in reason
    assert str(broken) in reason
    assert [record.path for record in report.unreadable] == [broken]


def _autonomous_receipt(tmp_path: Path) -> tuple[ProposalStore, Path]:
    from datetime import UTC, datetime  # noqa: PLC0415 - test-local.

    from cloudfall.operator import autonomous_pass  # noqa: PLC0415

    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    _seed_verified_drift(store, "packages.required[rsync]")
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )
    report = autonomous_pass(
        store,
        _policied_inventory(),
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 12, 0, tzinfo=UTC),
    )
    proposal_id, _status = report.executed[0]
    return store, tmp_path / "proposals" / f"{proposal_id}.json"


def test_an_autonomous_approval_is_written_and_loaded_without_a_channel(
    tmp_path: Path,
) -> None:
    store, path = _autonomous_receipt(tmp_path)

    document = json.loads(path.read_text(encoding="utf-8"))
    loaded = store.load(ResourceId.from_boundary(path.stem))

    assert "via" not in document["spec"]["approval"]
    assert loaded.approval is not None
    assert (loaded.approval.mode, loaded.approval.via) == ("autonomous", None)


@pytest.mark.parametrize("via", ["terminal", "unknown"])
def test_an_autonomous_approval_with_a_channel_is_refused_on_load(
    tmp_path: Path, via: str
) -> None:
    """A policy's approval has no channel; a receipt claiming one does not load."""
    store, path = _autonomous_receipt(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["spec"]["approval"]["via"] = via
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ValidationError) as caught:
        store.load(ResourceId.from_boundary(path.stem))

    assert list(caught.value.absolute_path) == ["spec", "approval"]


def test_autonomy_respects_quiet_hours(tmp_path: Path) -> None:
    from datetime import UTC, datetime  # noqa: PLC0415 - test-local.

    from cloudfall.operator import autonomous_pass  # noqa: PLC0415

    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    _seed_verified_drift(store, "packages.required[rsync]")
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )

    report = autonomous_pass(
        store,
        _policied_inventory(),
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 2, 30, tzinfo=UTC),
    )

    assert report.executed == ()
    assert "quiet hours" in report.withheld[0][1]


def test_autonomy_suspends_after_a_failed_receipt(tmp_path: Path) -> None:
    from datetime import UTC, datetime  # noqa: PLC0415 - test-local.

    from cloudfall.operator import (  # noqa: PLC0415 - test-local.
        OperationKind,
        autonomous_pass,
        propose_for_drift,
    )

    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    _seed_verified_drift(store, "packages.required[rsync]")
    failing = propose_for_drift(
        ResourceId.from_boundary("h1"),
        ("packages.required[acl]",),
        OperationKind.CONVERGE_BASELINE,
        "2026-09-10T11:00:00+00:00",
    )
    store.save(failing)
    approve(
        store,
        failing.resource_id,
        lambda _proposal: None,
        lambda _proposal: False,
        _FAST_APPROVE,
        via=TERMINAL,
    )
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )

    report = autonomous_pass(
        store,
        _policied_inventory(),
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 12, 0, tzinfo=UTC),
    )

    assert report.executed == ()
    assert "receipt failed" in report.withheld[0][1]


def test_autonomy_enforces_the_rate_limit(tmp_path: Path) -> None:
    from dataclasses import replace as dc_replace  # noqa: PLC0415
    from datetime import UTC, datetime  # noqa: PLC0415 - test-local.

    from cloudfall.domain import PositiveCount  # noqa: PLC0415
    from cloudfall.inventory import (  # noqa: PLC0415 - test-local.
        AutonomyGrant,
    )
    from cloudfall.operator import autonomous_pass  # noqa: PLC0415

    inventory = _policied_inventory()
    policy = dc_replace(
        inventory.operator_policies[0],
        grants=(
            AutonomyGrant(
                operation_kind="converge-baseline",
                required_verified_runs=PositiveCount.from_boundary(1),
            ),
        ),
        max_autonomous_per_hour=PositiveCount.from_boundary(1),
        quiet_hours=None,
    )
    inventory = dc_replace(inventory, operator_policies=(policy,))
    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
    )

    first = autonomous_pass(
        store,
        inventory,
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime.now(UTC),
    )
    drift_pass(
        lambda: _audit_report(("packages.required[unzip]", AuditStatus.DRIFT)),
        store,
    )
    second = autonomous_pass(
        store,
        inventory,
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime.now(UTC),
    )

    assert len(first.executed) == 1
    assert second.executed == ()
    assert "rate limit reached" in second.withheld[0][1]


def _dies_midway(_proposal: object) -> None:
    message = "killed while the playbook ran"
    raise _KilledError(message)


def _kill_an_autonomous_run(
    store: ProposalStore, inventory: PlatformInventory, now: datetime
) -> ResourceId:
    """Run one autonomous pass whose execution dies, and return its proposal."""
    from cloudfall.operator import autonomous_pass  # noqa: PLC0415

    with pytest.raises(_KilledError):
        autonomous_pass(
            store,
            inventory,
            _dies_midway,
            lambda _proposal: lambda _p: True,
            options=_FAST_APPROVE,
            now=now,
        )
    (running,) = (
        proposal
        for proposal in store.list().records
        if proposal.status is ProposalStatus.RUNNING
    )
    assert running.approval is not None
    assert running.approval.mode == "autonomous"
    return running.resource_id


def test_autonomy_suspends_after_an_interrupted_autonomous_run(
    tmp_path: Path,
) -> None:
    """What a killed run changed is unknown: it suspends autonomy (#258)."""
    from cloudfall.operator import autonomous_pass  # noqa: PLC0415

    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    _seed_verified_drift(store, "packages.required[rsync]")
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
        now="2026-09-10T11:00:00+00:00",
    )
    killed = _kill_an_autonomous_run(
        store, _policied_inventory(), datetime(2026, 9, 10, 11, 0, tzinfo=UTC)
    )
    mark_proposal_interrupted(
        store, killed, "alice", lambda: "2026-09-10T11:30:00+00:00"
    )
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
        now="2026-09-10T11:45:00+00:00",
    )
    executed: list[str] = []

    report = autonomous_pass(
        store,
        _policied_inventory(),
        lambda proposal: executed.append(proposal.resource_id.value),
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 14, 0, tzinfo=UTC),
    )

    assert executed == []
    assert report.executed == ()
    assert len(report.withheld) == 1
    assert "receipt was interrupted" in report.withheld[0][1]
    assert "autonomy suspended" in report.withheld[0][1]


def test_an_interrupted_autonomous_run_counts_toward_the_rate_limit(
    tmp_path: Path,
) -> None:
    """A killed autonomous run used its slot in the hour (#258)."""
    from dataclasses import replace as dc_replace  # noqa: PLC0415

    from cloudfall.domain import PositiveCount  # noqa: PLC0415
    from cloudfall.inventory import AutonomyGrant  # noqa: PLC0415
    from cloudfall.operator import (  # noqa: PLC0415 - test-local.
        OperationKind,
        autonomous_pass,
        propose_for_drift,
    )

    inventory = _policied_inventory()
    policy = dc_replace(
        inventory.operator_policies[0],
        grants=(
            AutonomyGrant(
                operation_kind="converge-baseline",
                required_verified_runs=PositiveCount.from_boundary(1),
            ),
        ),
        max_autonomous_per_hour=PositiveCount.from_boundary(1),
        quiet_hours=None,
    )
    inventory = dc_replace(inventory, operator_policies=(policy,))
    store = _store(tmp_path)
    _seed_verified_drift(store, "packages.required[git]")
    drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        store,
        now="2026-09-10T11:00:00+00:00",
    )
    killed = _kill_an_autonomous_run(
        store, inventory, datetime(2026, 9, 10, 11, 0, tzinfo=UTC)
    )
    mark_proposal_interrupted(
        store, killed, "alice", lambda: "2026-09-10T11:30:00+00:00"
    )
    # A person's verified run lifts the suspension the interruption caused,
    # so only the rate limit can withhold the next one.
    human = propose_for_drift(
        ResourceId.from_boundary("h1"),
        ("packages.required[acl]",),
        OperationKind.CONVERGE_BASELINE,
        "2026-09-10T11:35:00+00:00",
    )
    store.save(human)
    approve(
        store,
        human.resource_id,
        lambda _proposal: None,
        lambda _proposal: True,
        _FAST_APPROVE,
        via=TERMINAL,
    )
    drift_pass(
        lambda: _audit_report(("packages.required[unzip]", AuditStatus.DRIFT)),
        store,
        now="2026-09-10T11:40:00+00:00",
    )

    within = autonomous_pass(
        store,
        inventory,
        lambda _proposal: None,
        lambda _proposal: lambda _p: True,
        options=_FAST_APPROVE,
        now=datetime(2026, 9, 10, 12, 0, tzinfo=UTC),
    )

    assert within.executed == ()
    assert within.withheld
    assert all(
        "rate limit reached: 1 autonomous executions" in reason
        for _proposal_id, reason in within.withheld
    )


def _drift_proposal(tmp_path: Path) -> ResourceId:
    report = drift_pass(
        lambda: _audit_report(("packages.required[curl]", AuditStatus.DRIFT)),
        _store(tmp_path),
    )
    return ResourceId.from_boundary(report.proposed[0])


def _operator_approve(tmp_path: Path, proposal: str, *flags: str) -> list[str]:
    return [
        *("operator", "approve", proposal),
        *("--project", str(EXAMPLES), "--schemas", str(SCHEMAS)),
        *("--proposals", str(tmp_path / "proposals")),
        *flags,
    ]


def _approve_at(
    tmp_path: Path, proposal: str, typed: str, *, stdin_tty: bool, stdout_tty: bool
) -> tuple[int, dict[str, object]]:
    """Run ``operator approve`` with stdin and stdout each a terminal or not."""
    stdout = _Terminal() if stdout_tty else io.StringIO()
    stdin = _Terminal(f"{typed}\n") if stdin_tty else io.StringIO(f"{typed}\n")
    exit_code = app.run(
        _operator_approve(tmp_path, proposal, "--format", "json"),
        stdin=stdin,
        stdout=stdout,
        stderr=io.StringIO(),
    )
    return exit_code, json.loads(stdout.getvalue())


def _still_proposed(tmp_path: Path, proposal_id: ResourceId) -> None:
    loaded = _store(tmp_path).load(proposal_id)
    assert loaded.status is ProposalStatus.PROPOSED
    assert loaded.approval is None
    assert loaded.outcome is None


@pytest.mark.parametrize("flags", [["--yes"], []], ids=["yes", "bare"])
def test_cli_operator_approve_off_a_terminal_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], flags: list[str]
) -> None:
    """An agent's shell call cannot approve its own proposal, ``--yes`` or not (#35)."""
    proposal_id = _drift_proposal(tmp_path)

    exit_code = main(_operator_approve(tmp_path, proposal_id.value, *flags))

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 4
    assert payload["error"]["code"] == "PERSON_REQUIRED"
    assert payload["error"]["retryable"] is False
    _still_proposed(tmp_path, proposal_id)


def test_cli_operator_approve_raw_payload_cannot_approve_off_a_terminal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    proposal_id = _drift_proposal(tmp_path)
    payload_in = {
        "proposal": proposal_id.value,
        "project": str(EXAMPLES),
        "schemas": str(SCHEMAS),
        "proposals": str(tmp_path / "proposals"),
        "yes": True,
    }

    exit_code = main(["operator", "approve", "--raw-payload", json.dumps(payload_in)])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 4
    assert payload["error"]["code"] == "PERSON_REQUIRED"
    _still_proposed(tmp_path, proposal_id)


@pytest.mark.parametrize(
    ("stdin_tty", "stdout_tty"),
    [(True, False), (False, True)],
    ids=["stdin-only", "stdout-only"],
)
def test_cli_operator_approve_needs_a_whole_terminal(
    tmp_path: Path, *, stdin_tty: bool, stdout_tty: bool
) -> None:
    proposal_id = _drift_proposal(tmp_path)

    exit_code, payload = _approve_at(
        tmp_path,
        proposal_id.value,
        proposal_id.value,
        stdin_tty=stdin_tty,
        stdout_tty=stdout_tty,
    )

    error = payload["error"]
    assert isinstance(error, dict)
    assert exit_code == 4
    assert error["code"] == "PERSON_REQUIRED"
    _still_proposed(tmp_path, proposal_id)


def test_cli_operator_approve_with_a_mistyped_id_runs_nothing(tmp_path: Path) -> None:
    proposal_id = _drift_proposal(tmp_path)

    exit_code, payload = _approve_at(
        tmp_path, proposal_id.value, "yes", stdin_tty=True, stdout_tty=True
    )

    error = payload["error"]
    assert isinstance(error, dict)
    assert exit_code == 4
    assert error["code"] == "ATTESTATION_MISMATCH"
    _still_proposed(tmp_path, proposal_id)


def test_cli_operator_approve_runs_once_a_person_typed_the_id(tmp_path: Path) -> None:
    """The typed id lets the playbook run, and the receipt says it came by terminal.

    The example hosts do not resolve, so the run fails fast at the engine step;
    what matters is that it ran and that the approval was recorded.
    """
    proposal_id = _drift_proposal(tmp_path)

    exit_code, payload = _approve_at(
        tmp_path, proposal_id.value, proposal_id.value, stdin_tty=True, stdout_tty=True
    )

    error = payload["error"]
    assert isinstance(error, dict)
    assert exit_code != 4
    assert error["code"] == "ENGINE_STEP_FAILED"
    loaded = _store(tmp_path).load(proposal_id)
    assert loaded.status is ProposalStatus.FAILED
    assert loaded.approval is not None
    assert (loaded.approval.mode, loaded.approval.via) == ("human", TERMINAL)


def test_cli_operator_approve_keeps_its_gateway_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An alert proposal still names the gateway flags it needs, and takes them."""
    run_once(FakeFeed(payloads=[_alerts_payload()]), _inventory(), _store(tmp_path))
    (proposal,) = _store(tmp_path).list().records
    material = tmp_path / "material.pem"
    material.write_text("not a certificate\n", encoding="utf-8")

    missing = main(_operator_approve(tmp_path, proposal.resource_id.value))
    refused = json.loads(capsys.readouterr().out)
    given = main(
        _operator_approve(
            tmp_path,
            proposal.resource_id.value,
            *("--gateway-url", "https://127.0.0.1:9/api/v1/alerts"),
            *("--gateway-ca", str(material), "--gateway-cert", str(material)),
            *("--gateway-key", str(material)),
        )
    )
    asked = json.loads(capsys.readouterr().out)

    assert missing == 4
    assert refused["error"]["context"]["code"] == "operator_gateway_material_missing"
    assert given == 4
    assert asked["error"]["code"] == "PERSON_REQUIRED"
    _still_proposed(tmp_path, proposal.resource_id)


def test_the_operator_approval_command_is_a_persons() -> None:
    command = app.commands[CommandPath("operator.approve")]

    assert command.requires_person is True
    assert command.mcp is False


def test_a_human_approval_records_that_it_came_through_a_terminal(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    proposal_id = _drift_proposal(tmp_path)

    approve(
        store,
        proposal_id,
        lambda _proposal: None,
        lambda _proposal: True,
        _FAST_APPROVE,
        via=TERMINAL,
    )

    loaded = store.load(proposal_id)
    assert loaded.approval is not None
    assert (loaded.approval.mode, loaded.approval.via) == ("human", TERMINAL)
    on_disk = json.loads(
        (tmp_path / "proposals" / f"{proposal_id.value}.json").read_text(
            encoding="utf-8"
        )
    )
    assert on_disk["spec"]["approval"] == {"mode": "human", "via": "terminal"}


def test_a_human_approval_written_before_the_channel_reads_as_unknown(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path)
    proposal_id = _drift_proposal(tmp_path)
    approve(
        store,
        proposal_id,
        lambda _proposal: None,
        lambda _proposal: True,
        _FAST_APPROVE,
        via=TERMINAL,
    )
    path = tmp_path / "proposals" / f"{proposal_id.value}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    del document["spec"]["approval"]["via"]
    path.write_text(json.dumps(document), encoding="utf-8")

    loaded = store.load(proposal_id)

    assert loaded.approval is not None
    assert loaded.approval.via is ApprovalChannel.UNKNOWN


def test_a_new_operator_approval_names_how_it_arrived(tmp_path: Path) -> None:
    proposal_id = _drift_proposal(tmp_path)

    with pytest.raises(OperatorError) as caught:
        approve(
            _store(tmp_path),
            proposal_id,
            lambda _proposal: None,
            lambda _proposal: True,
            _FAST_APPROVE,
            via=ApprovalChannel.UNKNOWN,
        )

    assert caught.value.code == "operator_approval_channel_unknown"
    _still_proposed(tmp_path, proposal_id)


_PRE_BASELINE_CHECKS = ("server_type.id", "packages.required[curl]")
"""Drifted checks of a proposal recorded before the Baseline rename (D-11)."""


def _record_pre_baseline_proposal(tmp_path: Path) -> ResourceId:
    """Write a drift proposal as 0.7 recorded it, naming ``server_type.id``."""
    fingerprint = fingerprint_of(
        {
            "server": "h1",
            "operation": "converge-baseline",
            "checks": ",".join(sorted(_PRE_BASELINE_CHECKS)),
        }
    )
    proposal_id = f"op-20261101100000-{fingerprint}"
    document = {
        "apiVersion": "cloudfall/v1",
        "kind": "OperatorProposal",
        "metadata": {"id": proposal_id, "description": "Audit reports drift on h1"},
        "spec": {
            "createdAt": "2026-11-01T10:00:00+00:00",
            "status": "proposed",
            "trigger": {
                "kind": "drift",
                "fingerprint": fingerprint,
                "drift": {"server": "h1", "checks": list(_PRE_BASELINE_CHECKS)},
            },
            "diagnosis": {
                "summary": "Audit reports drift on h1",
                "evidence": [
                    f"audit check drifted: {check}" for check in _PRE_BASELINE_CHECKS
                ],
            },
            "operation": {
                "kind": "converge-baseline",
                "server": "h1",
                "command": ["cloudfall-engine", "playbook", "baseline.yml"],
            },
        },
    }
    directory = tmp_path / "proposals"
    directory.mkdir()
    (directory / f"{proposal_id}.json").write_text(
        json.dumps(document), encoding="utf-8"
    )
    return ResourceId.from_boundary(proposal_id)


# proves: S-017-11
@pytest.mark.parametrize(
    ("baseline_status", "expected"),
    [
        (AuditStatus.DRIFT, ProposalStatus.FAILED),
        (AuditStatus.COMPLIANT, ProposalStatus.VERIFIED),
    ],
)
def test_a_proposal_naming_server_type_id_verifies_on_baseline_id(
    tmp_path: Path, baseline_status: AuditStatus, expected: ProposalStatus
) -> None:
    """`server_type.id` became `baseline.id`; an old proposal waits on it (D-11).

    A recorded proposal is a record, read with no removal date (S-017-11).
    """
    proposal_id = _record_pre_baseline_proposal(tmp_path)
    auditor = lambda: _audit_report(  # noqa: E731
        ("baseline.id", baseline_status),
        ("packages.required[curl]", AuditStatus.COMPLIANT),
    )

    result = approve(
        _store(tmp_path),
        proposal_id,
        lambda _proposal: None,
        drift_resolution_verifier(auditor),
        _FAST_APPROVE,
        via=TERMINAL,
    )

    assert result.status is expected


def test_a_proposal_naming_server_type_id_blocks_its_baseline_id_twin(
    tmp_path: Path,
) -> None:
    """An old proposal's checks under their current ids are blocked (D-11).

    ``baseline.id`` is a person's repair since #888, so no pass proposes the
    twin any more; the store still reports it as covered.
    """
    _record_pre_baseline_proposal(tmp_path)

    blocking = _store(tmp_path).blocking_fingerprints()

    twin = fingerprint_of(
        {
            "server": "h1",
            "operation": "converge-baseline",
            "checks": "baseline.id,packages.required[curl]",
        }
    )
    assert twin in blocking
