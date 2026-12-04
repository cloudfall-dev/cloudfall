"""S-029-7: the Prometheus rules file renders the label set, never a log rule."""

from __future__ import annotations

from pathlib import Path
from typing import cast

import yaml
from cloudfall.inventory import PlatformInventory
from cloudfall.validation import validate_config
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from examples_project import copy_examples
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
BACKEND_TEMPLATES = (
    ROOT / "engine" / "ansible" / "roles" / "cloudfall_logging_backend" / "templates"
)
RULE = """---
apiVersion: cloudfall/v1
kind: AlertRule
metadata:
  id: {id}
spec:
  environment: production
  expr: '{expr}'
  for: 0m
  severity: {severity}
  summary: {summary}
{fields}"""


def _project(tmp_path: Path) -> Path:
    project = copy_examples(tmp_path / "config")
    rules = project / "alert-rules"
    (rules / "crm-request-errors.yaml").write_text(
        RULE.format(
            id="crm-request-errors",
            expr=(
                'sum(rate(http_requests_total{application="crm",code=~"5.."}[5m])) > 0'
            ),
            severity="critical",
            summary="The CRM API answers with server errors",
            fields="  application: crm\n  measure: request-errors\n  kind: symptom\n",
        ),
        encoding="utf-8",
    )
    (rules / "crm-payment-declined.yaml").write_text(
        RULE.format(
            id="crm-payment-declined",
            expr=(
                'sum by (error_class) (count_over_time({application="crm"}'
                ' | error_class="PaymentDeclined" [5m])) > 0'
            ),
            severity="warning",
            summary="Payments are being declined",
            fields=(
                "  source: logs\n  application: crm\n"
                "  measure: error-class\n  kind: cause\n"
            ),
        ),
        encoding="utf-8",
    )
    return project


def _backend_rules(project: Path) -> list[dict[str, object]]:
    state = validate_config(project, SCHEMAS)
    rendered = render_ansible_inventory(PlatformInventory.from_state(state))
    hosts = cast(
        "dict[str, dict[str, object]]",
        rendered["all"]["children"]["cloudfall_servers"]["hosts"],  # type: ignore[index]
    )
    return cast("list[dict[str, object]]", hosts["h1"]["cloudfall_alert_rules"])


def _render(rules: list[dict[str, object]]) -> dict[str, object]:
    environment = Environment(
        loader=FileSystemLoader(BACKEND_TEMPLATES),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - configuration files are not HTML.
        keep_trailing_newline=True,
        trim_blocks=True,
    )
    text = environment.get_template("prometheus-rules.yaml.j2").render(
        cloudfall_alert_rules=rules
    )
    return cast("dict[str, object]", yaml.safe_load(text))


def _labels(tmp_path: Path) -> dict[str, dict[str, str]]:
    rendered = _render(_backend_rules(_project(tmp_path)))
    (group,) = cast("list[dict[str, object]]", rendered["groups"])
    rules = cast("list[dict[str, object]]", group["rules"])
    return {
        str(rule["alert"]): cast("dict[str, str]", rule["labels"]) for rule in rules
    }


def test_s029_7_a_labelled_metric_rule_renders_its_three_labels(
    tmp_path: Path,
) -> None:
    labels = _labels(tmp_path)

    assert labels["crm_request_errors"] == {
        "severity": "critical",
        "environment": "production",
        "cloudfall_rule": "crm-request-errors",
        "application": "crm",
        "measure": "request-errors",
        "kind": "symptom",
    }


def test_s029_7_an_unlabelled_metric_rule_renders_none_of_them(
    tmp_path: Path,
) -> None:
    labels = _labels(tmp_path)

    assert labels["postgresql_down"] == {
        "severity": "critical",
        "environment": "production",
        "cloudfall_rule": "postgresql-down",
    }


def test_s029_7_a_log_rule_never_reaches_the_prometheus_rules(
    tmp_path: Path,
) -> None:
    labels = _labels(tmp_path)

    assert sorted(labels) == ["crm_request_errors", "postgresql_down"]


def test_s029_7_only_log_rules_render_no_prometheus_group(tmp_path: Path) -> None:
    project = _project(tmp_path)
    (project / "alert-rules" / "postgresql-down.yaml").unlink()
    (project / "alert-rules" / "crm-request-errors.yaml").unlink()

    assert _render(_backend_rules(project)) == {"groups": []}
