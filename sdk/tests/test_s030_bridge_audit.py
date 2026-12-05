"""S-030-21: audit reads the receivers bridge an observation recorded.

The observations are the compliant fixtures with the evidence inspect writes
for a bridge put on ``h1``, the stack's backend, and are held to the
observed-server schema as they load. What inspect itself records, from the
running program, is in ``engine/tests/test_s030_bridge_inspect.py``.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from cloudfall.application_receivers import config_sha256, receivers_config
from cloudfall.audit import AuditCheck, AuditStatus, audit_inventory
from cloudfall.observation import load_observations
from examples_project import copy_examples
from receivers_project import inventory_of, receivers_project

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
OTHER_DIGEST = "cd" * 32
READY = [
    {"application": "crm", "id": "incidents", "ready": True},
    {"application": "crm", "id": "wake", "ready": True},
]


def _digest(project: Path) -> str:
    """Return the digest the declaration gives, from the one builder."""
    inventory = inventory_of(project)
    (stack,) = inventory.logging_stacks
    return config_sha256(receivers_config(inventory, stack))


def _evidence(project: Path, **changed: object) -> dict[str, Any]:
    """Return what inspect records of a healthy bridge, with these changes."""
    return {
        "unitActive": True,
        "statusAvailable": True,
        "configSha256": _digest(project),
        "receivers": READY,
        **changed,
    }


def _checks(
    tmp_path: Path, project: Path, bridge: dict[str, Any] | None
) -> dict[str, list[AuditCheck]]:
    """Audit the project; return each server's checks, ``bridge`` put on ``h1``."""
    observations = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observations)
    h1 = observations / "h1.json"
    content = json.loads(h1.read_text(encoding="utf-8"))
    if bridge is not None:
        content["spec"]["alerting"]["bridge"] = bridge
    h1.write_text(json.dumps(content), encoding="utf-8")
    report = audit_inventory(
        inventory_of(project), load_observations(observations, SCHEMAS)
    )
    return {server.server_id: list(server.checks) for server in report.servers}


def _bridge_check(
    tmp_path: Path, project: Path, bridge: dict[str, Any] | None
) -> AuditCheck:
    (check,) = [
        check
        for check in _checks(tmp_path, project, bridge)["h1"]
        if check.check == "alerting.bridge"
    ]
    return check


@pytest.fixture
def bridged(tmp_path: Path) -> Path:
    """Return the example project with the spec's receivers and a bridge."""
    return receivers_project(tmp_path / "project")


def test_s030_21_bridge_that_runs_the_declaration_with_ready_receivers_is_compliant(
    tmp_path: Path, bridged: Path
) -> None:
    check = _bridge_check(tmp_path, bridged, _evidence(bridged))

    assert check.status is AuditStatus.COMPLIANT
    assert check.as_dict() == {
        "check": "alerting.bridge",
        "status": "compliant",
        "desired": {
            "unitActive": True,
            "configSha256": _digest(bridged),
            "notReady": [],
        },
        "observed": {
            "unitActive": True,
            "configSha256": _digest(bridged),
            "notReady": [],
        },
        "message": (
            "the bridge runs the declared configuration and every receiver is ready"
        ),
    }


def test_s030_21_bridge_no_application_uses_is_compliant_with_no_receiver(
    tmp_path: Path,
) -> None:
    project = receivers_project(tmp_path / "project", receivers=None)

    check = _bridge_check(tmp_path, project, _evidence(project, receivers=[]))

    assert check.status is AuditStatus.COMPLIANT


@pytest.mark.parametrize(
    ("changed", "message"),
    [
        # The unit is stopped: nothing answers, or the status is an old one
        (
            {
                "unitActive": False,
                "statusAvailable": False,
                "configSha256": None,
                "receivers": [],
            },
            "cloudfall-receivers.service is not running",
        ),
        ({"unitActive": False}, "cloudfall-receivers.service is not running"),
        # The bridge runs a configuration the declaration no longer gives
        (
            {"configSha256": OTHER_DIGEST},
            "the bridge loaded another configuration than the declaration gives",
        ),
        # A receiver is not ready: which, and the bridge's word for why
        (
            {
                "receivers": [
                    {**READY[0], "ready": False, "reason": "label-not-applied"},
                    READY[1],
                ]
            },
            "not ready: crm/incidents (label-not-applied)",
        ),
        (
            {
                "receivers": [
                    {**READY[0], "ready": False, "reason": "github-refused"},
                    {**READY[1], "ready": False, "reason": "credential-missing"},
                ]
            },
            "not ready: crm/incidents (github-refused), crm/wake (credential-missing)",
        ),
        # A bridge from before the reason was reported
        (
            {"receivers": [READY[0], {**READY[1], "ready": False}]},
            "not ready: crm/wake",
        ),
        # Every fault is named, not the first alone
        (
            {
                "unitActive": False,
                "configSha256": OTHER_DIGEST,
                "receivers": [
                    {**READY[0], "ready": False, "reason": "credential-empty"},
                    READY[1],
                ],
            },
            (
                "cloudfall-receivers.service is not running; the bridge loaded"
                " another configuration than the declaration gives; not ready:"
                " crm/incidents (credential-empty)"
            ),
        ),
    ],
)
def test_s030_21_stopped_unit_other_digest_or_receiver_not_ready_is_drift(
    tmp_path: Path, bridged: Path, changed: dict[str, Any], message: str
) -> None:
    check = _bridge_check(tmp_path, bridged, _evidence(bridged, **changed))

    assert check.status is AuditStatus.DRIFT
    assert check.message == message
    assert check.desired == {
        "unitActive": True,
        "configSha256": _digest(bridged),
        "notReady": [],
    }


def test_s030_21_drift_names_the_receivers_that_are_not_ready_as_observed(
    tmp_path: Path, bridged: Path
) -> None:
    receivers = [{**READY[0], "ready": False, "reason": "label-not-applied"}, READY[1]]

    check = _bridge_check(tmp_path, bridged, _evidence(bridged, receivers=receivers))

    assert check.observed == {
        "unitActive": True,
        "configSha256": _digest(bridged),
        "notReady": [
            {"application": "crm", "id": "incidents", "reason": "label-not-applied"}
        ],
    }


@pytest.mark.parametrize(
    ("bridge", "message"),
    [
        # An observation from before the bridge was declared or read
        (None, "the observation carries no receivers bridge evidence"),
        # The unit runs and its status did not answer
        (
            {
                "unitActive": True,
                "statusAvailable": False,
                "configSha256": None,
                "receivers": [],
            },
            "the unit runs but its GET /v1/status was not read",
        ),
    ],
)
def test_s030_21_bridge_that_was_not_read_is_unknown(
    tmp_path: Path, bridged: Path, bridge: dict[str, Any] | None, message: str
) -> None:
    check = _bridge_check(tmp_path, bridged, bridge)

    assert check.status is AuditStatus.UNKNOWN
    assert check.message == message


def test_s030_21_stack_without_a_bridge_has_no_such_check(tmp_path: Path) -> None:
    plain = copy_examples(tmp_path / "plain")
    bridged = receivers_project(tmp_path / "bridged")
    without = receivers_project(tmp_path / "without", receivers=None, bridge=False)

    plain_checks = _checks(tmp_path / "a", plain, None)
    bridged_checks = _checks(tmp_path / "b", bridged, _evidence(bridged))
    # Evidence an earlier declaration left behind adds no check either
    without_checks = _checks(tmp_path / "c", without, _evidence(bridged))

    def names(checks: list[AuditCheck]) -> list[str]:
        return [check.check for check in checks]

    for checks in (plain_checks, without_checks):
        assert all("alerting.bridge" not in names(each) for each in checks.values())
    # The bridge adds one check, on the backend alone: every other check of
    # every server is the one it was, in its place. The log rule the receivers
    # project declares is the examples' own (S-029), so it adds no check
    assert names(plain_checks["h1"]).count("alerting.rules[crm-payment-declined]") == 1
    added = {"alerting.bridge"}
    assert set(names(bridged_checks["h1"])) - set(names(plain_checks["h1"])) == added
    assert [name for name in names(bridged_checks["h1"]) if name not in added] == names(
        plain_checks["h1"]
    )
    assert names(bridged_checks["h2"]) == names(plain_checks["h2"])
    assert names(without_checks["h2"]) == names(plain_checks["h2"])
    assert names(without_checks["h1"]) == names(plain_checks["h1"])
