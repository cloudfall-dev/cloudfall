"""S-029: an alert rule carries the label set, and a log rule is a source."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cloudfall.cli import main
from cloudfall.inventory import PlatformInventory
from cloudfall.validation import (
    ConfigValidationError,
    alert_rule_warnings,
    validate_config,
)
from examples_project import copy_examples

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
RULE = """---
apiVersion: cloudfall/v1
kind: AlertRule
metadata:
  id: {id}
spec:
  environment: production
  expr: '{expr}'
  for: 0m
  severity: warning
  summary: Something the operator should look at
{fields}"""
METRIC_EXPR = 'sum(rate(http_requests_total{application="crm",code=~"5.."}[5m])) > 0'
LOG_EXPR = (
    'sum by (error_class) (count_over_time({application="crm"}'
    ' | error_class="PaymentDeclined" [5m])) > 0'
)
LABELLED = "  application: crm\n  measure: request-errors\n  kind: symptom\n"
LOG_RULE = "  source: logs\n  application: crm\n  measure: error-class\n  kind: cause\n"


def _project(tmp_path: Path, fields: str, *, expr: str = METRIC_EXPR) -> Path:
    project = copy_examples(tmp_path / "config")
    (project / "alert-rules" / "crm-rule.yaml").write_text(
        RULE.format(id="crm-rule", expr=expr, fields=fields),
        encoding="utf-8",
    )
    return project


def _code(project: Path) -> str:
    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)
    return error.value.issue.code


def _rule(project: Path, rule_id: str = "crm-rule") -> dict[str, object]:
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    (rule,) = (
        rule for rule in inventory.alert_rules if rule.resource_id.value == rule_id
    )
    return rule.as_dict()


def test_s029_3_a_labelled_metric_rule_validates(tmp_path: Path) -> None:
    rule = _rule(_project(tmp_path, LABELLED))

    assert (rule["application"], rule["measure"], rule["kind"]) == (
        "crm",
        "request-errors",
        "symptom",
    )
    assert "source" not in rule


def test_s029_3_a_log_rule_with_measure_and_kind_validates(tmp_path: Path) -> None:
    rule = _rule(_project(tmp_path, LOG_RULE, expr=LOG_EXPR))

    assert rule["source"] == "logs"
    assert (rule["measure"], rule["kind"]) == ("error-class", "cause")


def test_s029_3_a_log_rule_without_application_validates(tmp_path: Path) -> None:
    fields = "  source: logs\n  measure: error-class\n  kind: cause\n"

    assert "application" not in _rule(_project(tmp_path, fields, expr=LOG_EXPR))


@pytest.mark.parametrize(
    "fields",
    [
        LABELLED.replace("kind: symptom", "kind: other"),
        LABELLED.replace("request-errors", "Request_Errors"),
        LABELLED + "  source: traces\n",
        "  measure: request-errors\n",
        "  kind: symptom\n",
        "  application: crm\n",
        "  application: crm\n  kind: symptom\n",
        "  source: logs\n",
        "  source: logs\n  application: crm\n",
    ],
    ids=[
        "kind-other",
        "measure-not-a-slug",
        "source-traces",
        "measure-without-kind",
        "kind-without-measure",
        "application-without-measure",
        "application-and-kind-without-measure",
        "log-rule-without-measure-and-kind",
        "log-rule-with-application-only",
    ],
)
def test_s029_3_a_rule_outside_the_label_set_is_refused(
    tmp_path: Path, fields: str
) -> None:
    assert _code(_project(tmp_path, fields)) == "schema_validation_failed"


def test_s029_3_a_refused_rule_exits_config_invalid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, "  measure: request-errors\n")

    exit_code = main(["config", "validate", "--project", str(project)])

    payload = json.loads(capsys.readouterr().out)
    assert exit_code != 0
    assert payload["error"]["code"] == "CONFIG_INVALID"


def test_s029_3_an_undeclared_application_is_refused(tmp_path: Path) -> None:
    project = _project(tmp_path, LABELLED.replace("crm", "billing"))

    assert _code(project) == "alert_rule_application_missing"


def test_s029_3_a_log_rule_where_the_stack_has_no_alerting_is_refused(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, LOG_RULE, expr=LOG_EXPR)
    stack = project / "logging-stacks" / "operations.yaml"
    text = stack.read_text(encoding="utf-8")
    start = text.index("  alerting:\n")
    end = text.index("  collectors:\n")
    stack.write_text(text[:start] + text[end:], encoding="utf-8")

    assert _code(project) == "alert_rule_logs_without_alerting"


def _warnings(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> list[dict[str, object]]:
    assert main(["config", "validate", "--project", str(project)]) == 0
    payload = json.loads(capsys.readouterr().out)
    return [
        warning
        for warning in payload["warnings"]
        if warning["code"] == "ALERT_RULE_UNLABELLED"
    ]


def test_s029_4_an_unlabelled_metric_rule_gets_one_warning_naming_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = copy_examples(tmp_path / "config")

    (warning,) = _warnings(project, capsys)

    assert warning["context"] == {"rule": "postgresql-down", "fields": "measure, kind"}
    assert "AlertRule/postgresql-down" in str(warning["message"])
    assert [
        found.code for found in alert_rule_warnings(validate_config(project, SCHEMAS))
    ] == ["ALERT_RULE_UNLABELLED"]


def test_s029_4_a_rule_with_measure_and_kind_gets_no_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, LABELLED)
    log_rule = RULE.format(id="crm-log-rule", expr=LOG_EXPR, fields=LOG_RULE)
    (project / "alert-rules" / "crm-log-rule.yaml").write_text(
        log_rule, encoding="utf-8"
    )

    warnings = _warnings(project, capsys)

    assert [warning["context"]["rule"] for warning in warnings] == [  # type: ignore[index]
        "postgresql-down"
    ]


def test_s029_4_a_rule_without_the_new_fields_serializes_as_before(
    tmp_path: Path,
) -> None:
    project = copy_examples(tmp_path / "config")

    assert _rule(project, "postgresql-down") == {
        "id": "postgresql-down",
        "environment": "production",
        "expr": 'pg_up{service="postgresql-main"} == 0',
        "for": "1m",
        "severity": "critical",
        "summary": "PostgreSQL postgresql-main is not answering its exporter",
    }
