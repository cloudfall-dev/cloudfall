"""S-032: a stack declares its heartbeats and its outside watch."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest
from cloudfall.cli import main
from cloudfall.domain import (
    AlertSeverity,
    HeartbeatMissedPeriods,
    HeartbeatPeriodSeconds,
    IpAddress,
    OutsideWatchEverySeconds,
    ResourceId,
    TcpPort,
)
from cloudfall.inventory import (
    AlertmanagerBackend,
    Heartbeat,
    LoggingAlerting,
    OutsideWatch,
    ReceiversBridge,
)
from examples_project import copy_examples
from receivers_project import ALERTMANAGER, BRIDGE, inventory_of, replace_in

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

# The heartbeats and the outside watch of the spec's example
HEARTBEATS = """    heartbeats:
      - id: operator
        periodSeconds: 300
      - id: crm-agent
        periodSeconds: 900
        missedPeriods: 2
        severity: warning
"""
OUTSIDE_WATCH = """    outsideWatch:
      everySeconds: 300
"""
# What the example stack's alerting serializes to on the default branch before this spec
EXAMPLE_STACK_ALERTING = {
    "alertmanager": {"listenAddress": "127.0.0.1", "port": 9093},
    "receivers": [
        {
            "id": "operations-webhook",
            "webhook": {"url": "https://hooks.example.internal/cloudfall"},
        },
        {
            "id": "operations-email",
            "email": {
                "smarthost": "smtp.example.internal:587",
                "from": "alerts@example.internal",
                "to": "oncall@example.internal",
                "authUsername": "alerts@example.internal",
                "authPasswordFile": "/etc/cloudfall/logging/smtp-password",
            },
        },
    ],
}
BRIDGE_DICT = {"listenAddress": "127.0.0.1", "port": 9095}


DECLARED = BRIDGE + HEARTBEATS + OUTSIDE_WATCH
# The operator heartbeat's id, so that its period opens its list item
OPERATOR_ID_LINE = "id: operator\n        "


def _project(tmp_path: Path, stack_alerting: str = DECLARED) -> Path:
    """Copy the examples and add ``stack_alerting`` to the stack's alerting."""
    project = copy_examples(tmp_path / "config")
    if stack_alerting:
        replace_in(
            project / "logging-stacks" / "operations.yaml",
            ALERTMANAGER,
            ALERTMANAGER + stack_alerting,
        )
    return project


def _refusal(project: Path, capsys: pytest.CaptureFixture[str]) -> tuple[str, str]:
    """Run ``config validate`` and return its error code and context code."""
    exit_code = main(["config", "validate", "--project", str(project)])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code != 0
    return payload["error"]["code"], payload["error"]["context"]["code"]


def _declare_rule(project: Path, rule_id: str) -> None:
    """Declare an ``AlertRule`` of the stack's environment with ``rule_id``."""
    rule = (project / "alert-rules" / "postgresql-down.yaml").read_text(
        encoding="utf-8"
    )
    assert "id: postgresql-down" in rule
    (project / "alert-rules" / f"{rule_id}.yaml").write_text(
        rule.replace("id: postgresql-down", f"id: {rule_id}"), encoding="utf-8"
    )


def test_s032_1_the_examples_heartbeats_and_outside_watch_validate_and_are_carried(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)

    assert main(["config", "validate", "--project", str(project)]) == 0
    capsys.readouterr()
    (stack,) = inventory_of(project).logging_stacks

    assert stack.as_dict()["alerting"] == {
        **EXAMPLE_STACK_ALERTING,
        "bridge": BRIDGE_DICT,
        "heartbeats": [
            {
                "id": "operator",
                "periodSeconds": 300,
                "missedPeriods": 3,
                "severity": "critical",
            },
            {
                "id": "crm-agent",
                "periodSeconds": 900,
                "missedPeriods": 2,
                "severity": "warning",
            },
        ],
        "outsideWatch": {"everySeconds": 300},
    }


def test_s032_1_the_typed_inventory_holds_value_objects(tmp_path: Path) -> None:
    (stack,) = inventory_of(_project(tmp_path)).logging_stacks

    assert stack.alerting is not None
    assert stack.alerting.heartbeats == (
        Heartbeat(
            resource_id=ResourceId("operator"),
            period_seconds=HeartbeatPeriodSeconds(300),
            missed_periods=HeartbeatMissedPeriods(3),
            severity=AlertSeverity.CRITICAL,
        ),
        Heartbeat(
            resource_id=ResourceId("crm-agent"),
            period_seconds=HeartbeatPeriodSeconds(900),
            missed_periods=HeartbeatMissedPeriods(2),
            severity=AlertSeverity.WARNING,
        ),
    )
    assert stack.alerting.outside_watch == OutsideWatch(
        every_seconds=OutsideWatchEverySeconds(300)
    )


def test_s032_1_the_outside_watchs_default_lives_in_the_typed_model(
    tmp_path: Path,
) -> None:
    (stack,) = inventory_of(
        _project(tmp_path, "    outsideWatch: {}\n")
    ).logging_stacks

    assert stack.alerting is not None
    assert stack.alerting.outside_watch == OutsideWatch(
        every_seconds=OutsideWatchEverySeconds(300)
    )
    assert stack.alerting.heartbeats is None
    assert stack.alerting.as_dict() == {
        **EXAMPLE_STACK_ALERTING,
        "outsideWatch": {"everySeconds": 300},
    }


@pytest.mark.parametrize(
    ("stack_alerting", "declared"),
    [
        ("", EXAMPLE_STACK_ALERTING),
        (BRIDGE, {**EXAMPLE_STACK_ALERTING, "bridge": BRIDGE_DICT}),
    ],
    ids=["example", "example-with-a-bridge"],
)
def test_s032_1_a_stack_without_the_new_fields_serializes_as_before(
    tmp_path: Path, stack_alerting: str, declared: dict[str, object]
) -> None:
    project = _project(tmp_path, stack_alerting)
    text = (project / "logging-stacks" / "operations.yaml").read_text(
        encoding="utf-8"
    )
    (stack,) = inventory_of(project).logging_stacks

    assert "heartbeats" not in text
    assert "outsideWatch" not in text
    assert stack.alerting is not None
    assert stack.alerting.heartbeats is None
    assert stack.alerting.outside_watch is None
    assert stack.as_dict()["alerting"] == declared


@pytest.mark.parametrize(
    "stack_alerting",
    [BRIDGE + HEARTBEATS, OUTSIDE_WATCH],
    ids=["heartbeats-alone", "outside-watch-alone"],
)
def test_s032_1_heartbeats_and_an_outside_watch_each_validate_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], stack_alerting: str
) -> None:
    project = _project(tmp_path, stack_alerting)

    assert main(["config", "validate", "--project", str(project)]) == 0
    capsys.readouterr()


def test_s032_2_two_heartbeats_named_operator_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    heartbeats = HEARTBEATS.replace("- id: crm-agent", "- id: operator")

    assert _refusal(_project(tmp_path, BRIDGE + heartbeats), capsys) == (
        "CONFIG_INVALID",
        "logging_heartbeat_duplicated",
    )


@pytest.mark.parametrize(
    ("rule_id", "stack_alerting"),
    [
        ("heartbeat", BRIDGE + HEARTBEATS),
        ("watchdog", OUTSIDE_WATCH),
    ],
    ids=["heartbeat-beside-heartbeats", "watchdog-beside-an-outside-watch"],
)
def test_s032_2_a_rule_with_a_built_in_rules_id_is_refused(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    rule_id: str,
    stack_alerting: str,
) -> None:
    project = _project(tmp_path, stack_alerting)
    _declare_rule(project, rule_id)

    assert _refusal(project, capsys) == ("CONFIG_INVALID", "alert_rule_id_reserved")


@pytest.mark.parametrize(
    ("rule_id", "stack_alerting"),
    [
        ("heartbeat", OUTSIDE_WATCH),
        ("watchdog", BRIDGE + HEARTBEATS),
        ("heartbeat", ""),
        ("watchdog", ""),
    ],
    ids=[
        "heartbeat-beside-an-outside-watch-alone",
        "watchdog-beside-heartbeats-alone",
        "heartbeat-without-either",
        "watchdog-without-either",
    ],
)
def test_s032_2_a_rule_named_heartbeat_or_watchdog_stays_valid_without_its_block(
    tmp_path: Path, rule_id: str, stack_alerting: str
) -> None:
    project = _project(tmp_path, stack_alerting)
    _declare_rule(project, rule_id)

    rules = inventory_of(project).alert_rules

    assert rule_id in {rule.resource_id.value for rule in rules}


@pytest.mark.parametrize(
    "stack_alerting",
    [
        HEARTBEATS,
        BRIDGE + HEARTBEATS.replace("periodSeconds: 300", "periodSeconds: 10"),
        BRIDGE + HEARTBEATS.replace("periodSeconds: 300", "periodSeconds: 29"),
        BRIDGE + HEARTBEATS.replace("periodSeconds: 300", "periodSeconds: 86401"),
        BRIDGE + HEARTBEATS.replace("missedPeriods: 2", "missedPeriods: 1"),
        BRIDGE + HEARTBEATS.replace("missedPeriods: 2", "missedPeriods: 11"),
        BRIDGE + HEARTBEATS.replace("severity: warning", "severity: info"),
        BRIDGE + "    heartbeats: []\n",
        BRIDGE + HEARTBEATS.replace("        periodSeconds: 300\n", ""),
        BRIDGE + HEARTBEATS.replace(OPERATOR_ID_LINE, ""),
        BRIDGE + HEARTBEATS.replace("- id: operator", "- id: Operator"),
        BRIDGE + HEARTBEATS + "        silenceSeconds: 600\n",
        OUTSIDE_WATCH.replace("everySeconds: 300", "everySeconds: 30"),
        OUTSIDE_WATCH.replace("everySeconds: 300", "everySeconds: 59"),
        OUTSIDE_WATCH.replace("everySeconds: 300", "everySeconds: 3601"),
        OUTSIDE_WATCH + "      url: https://hc-ping.example.com/check\n",
    ],
    ids=[
        "heartbeats-without-bridge",
        "period-seconds-10",
        "period-seconds-under-30",
        "period-seconds-over-86400",
        "missed-periods-1",
        "missed-periods-over-10",
        "severity-info",
        "heartbeats-empty",
        "heartbeat-without-period-seconds",
        "heartbeat-without-id",
        "heartbeat-id-not-a-slug",
        "heartbeat-unknown-field",
        "every-seconds-30",
        "every-seconds-under-60",
        "every-seconds-over-3600",
        "outside-watch-unknown-field",
    ],
)
def test_s032_2_heartbeat_and_outside_watch_schema_errors_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], stack_alerting: str
) -> None:
    project = _project(tmp_path, stack_alerting)

    assert _refusal(project, capsys) == ("CONFIG_INVALID", "schema_validation_failed")


@pytest.mark.parametrize(
    ("value_object", "value"),
    [
        (HeartbeatPeriodSeconds, 29),
        (HeartbeatPeriodSeconds, 86401),
        (HeartbeatMissedPeriods, 1),
        (HeartbeatMissedPeriods, 11),
        (OutsideWatchEverySeconds, 59),
        (OutsideWatchEverySeconds, 3601),
    ],
)
def test_s032_2_the_bounded_value_objects_refuse_what_the_schema_refuses(
    value_object: Callable[[int], object], value: int
) -> None:
    with pytest.raises(ValueError, match="must be"):
        value_object(value)


@pytest.mark.parametrize(
    "value_object",
    [HeartbeatPeriodSeconds, HeartbeatMissedPeriods, OutsideWatchEverySeconds],
)
def test_s032_2_the_bounded_value_objects_refuse_a_boolean(
    value_object: Callable[..., object],
) -> None:
    with pytest.raises(TypeError, match="integer"):
        value_object(value=True)


def test_s032_2_the_typed_model_refuses_malformed_heartbeats() -> None:
    alertmanager = AlertmanagerBackend(
        listen_address=IpAddress("127.0.0.1"), port=TcpPort(9093), package_version=None
    )
    bridge = ReceiversBridge(listen_address=IpAddress("127.0.0.1"), port=TcpPort(9095))
    heartbeat = Heartbeat(
        resource_id=ResourceId("operator"),
        period_seconds=HeartbeatPeriodSeconds(300),
        missed_periods=HeartbeatMissedPeriods(3),
        severity=AlertSeverity.CRITICAL,
    )

    with pytest.raises(ValueError, match="twice"):
        LoggingAlerting(
            alertmanager=alertmanager,
            receivers=(),
            bridge=bridge,
            heartbeats=(heartbeat, heartbeat),
        )
    with pytest.raises(ValueError, match="at least one"):
        LoggingAlerting(
            alertmanager=alertmanager, receivers=(), bridge=bridge, heartbeats=()
        )
    with pytest.raises(ValueError, match="bridge"):
        LoggingAlerting(
            alertmanager=alertmanager, receivers=(), heartbeats=(heartbeat,)
        )
