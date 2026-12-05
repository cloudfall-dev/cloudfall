"""S-029-9: audit checks a log rule against Loki's ruler, a metric rule as before."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from cloudfall.audit import AuditCheck, AuditStatus, audit_inventory
from cloudfall.inventory import PlatformInventory
from cloudfall.observation import load_observations
from cloudfall.validation import validate_config
from examples_project import copy_examples

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
LOG_RULE = """---
apiVersion: cloudfall/v1
kind: AlertRule
metadata:
  id: crm-payment-declined
spec:
  environment: production
  source: logs
  expr: >-
    sum by (error_class) (count_over_time({application="crm"}
    | error_class="PaymentDeclined" [5m])) > 0
  for: 0m
  severity: warning
  summary: Payments are being declined
  application: crm
  measure: error-class
  kind: cause
"""


def _rules(*rules: tuple[str, str]) -> str:
    return json.dumps(
        {
            "status": "success",
            "data": {
                "groups": [
                    {
                        "name": "cloudfall",
                        "rules": [
                            {
                                "name": name,
                                "type": "alerting",
                                "state": "inactive",
                                "health": health,
                            }
                            for name, health in rules
                        ],
                    }
                ]
            },
        }
    )


def _checks(tmp_path: Path, loki: dict[str, object] | None) -> dict[str, AuditCheck]:
    project = copy_examples(tmp_path / "config")
    (project / "alert-rules" / "crm-payment-declined.yaml").write_text(
        LOG_RULE, encoding="utf-8"
    )
    observations = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observations)
    h1 = observations / "h1.json"
    content = json.loads(h1.read_text(encoding="utf-8"))
    alerting = content["spec"]["alerting"]
    if loki is None:
        # A snapshot taken before S-029, which never collected Loki's rules
        del alerting["lokiRulesAvailable"], alerting["lokiRulesJson"]
    else:
        alerting.update(loki)
    h1.write_text(json.dumps(content), encoding="utf-8")
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    report = audit_inventory(inventory, load_observations(observations, SCHEMAS))
    (server,) = (item for item in report.servers if item.server_id == "h1")
    return {
        check.check: check
        for check in server.checks
        if check.check.startswith("alerting.rules[")
    }


def test_s029_9_a_log_rule_loki_lists_healthy_is_compliant(tmp_path: Path) -> None:
    checks = _checks(
        tmp_path,
        {
            "lokiRulesAvailable": True,
            "lokiRulesJson": _rules(("crm_payment_declined", "ok")),
        },
    )

    assert checks["alerting.rules[crm-payment-declined]"].status is (
        AuditStatus.COMPLIANT
    )
    # The metric rule is still read from Prometheus, exactly as before
    assert checks["alerting.rules[postgresql-down]"].status is AuditStatus.COMPLIANT


@pytest.mark.parametrize(
    "loki",
    [
        {"lokiRulesAvailable": True, "lokiRulesJson": _rules()},
        {
            "lokiRulesAvailable": True,
            "lokiRulesJson": _rules(("crm_payment_declined", "err")),
        },
        {"lokiRulesAvailable": False, "lokiRulesJson": None},
        None,
    ],
    ids=["absent", "unhealthy", "not-read", "never-collected"],
)
def test_s029_9_a_log_rule_loki_does_not_list_healthy_is_drift(
    tmp_path: Path, loki: dict[str, object] | None
) -> None:
    checks = _checks(tmp_path, loki)

    assert checks["alerting.rules[crm-payment-declined]"].status is AuditStatus.DRIFT
    assert checks["alerting.rules[postgresql-down]"].status is AuditStatus.COMPLIANT


def test_s029_9_a_log_rule_prometheus_lists_is_still_drift(tmp_path: Path) -> None:
    project_rules = _rules(("postgresql_down", "ok"), ("crm_payment_declined", "ok"))
    checks = _checks(
        tmp_path,
        {
            "rulesJson": project_rules,
            "lokiRulesAvailable": True,
            "lokiRulesJson": _rules(),
        },
    )

    assert checks["alerting.rules[crm-payment-declined]"].status is AuditStatus.DRIFT
