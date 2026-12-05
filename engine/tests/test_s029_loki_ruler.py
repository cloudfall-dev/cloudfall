"""S-029-8: Loki's ruler evaluates the log rules, only when there is one."""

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
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_logging_backend"
EXPR = (
    'sum by (error_class) (count_over_time({application="crm"}'
    ' | error_class="PaymentDeclined" [5m])) > 0'
)
LOG_RULE = f"""---
apiVersion: cloudfall/v1
kind: AlertRule
metadata:
  id: crm-payment-declined
spec:
  environment: production
  source: logs
  expr: '{EXPR}'
  for: 0m
  severity: warning
  summary: Payments are being declined
  application: crm
  measure: error-class
  kind: cause
"""


def _backend(tmp_path: Path, *, log_rule: bool) -> dict[str, object]:
    project = copy_examples(tmp_path / "config")
    # The examples declare this log rule since #668: written, or taken out
    rule = project / "alert-rules" / "crm-payment-declined.yaml"
    if log_rule:
        rule.write_text(LOG_RULE, encoding="utf-8")
    else:
        rule.unlink(missing_ok=True)
    state = validate_config(project, SCHEMAS)
    rendered = render_ansible_inventory(PlatformInventory.from_state(state))
    hosts = cast(
        "dict[str, dict[str, object]]",
        rendered["all"]["children"]["cloudfall_servers"]["hosts"],  # type: ignore[index]
    )
    return hosts["h1"]


def _render(name: str, variables: dict[str, object]) -> str:
    environment = Environment(
        loader=FileSystemLoader(ROLE / "templates"),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - configuration files are not HTML.
        keep_trailing_newline=True,
        trim_blocks=True,
    )
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text("utf-8"))
    context = {
        **defaults,
        **variables,
        "cloudfall_logging_backend_stack": variables["cloudfall_logging_backend"],
    }
    return environment.get_template(name).render(**context)


def test_s029_8_a_log_rule_adds_the_ruler_with_the_stacks_alertmanager(
    tmp_path: Path,
) -> None:
    loki = yaml.safe_load(_render("loki.yaml.j2", _backend(tmp_path, log_rule=True)))

    assert loki["ruler"] == {
        "storage": {
            "type": "local",
            "local": {"directory": "/var/lib/loki-cloudfall/rules"},
        },
        "rule_path": "/var/lib/loki-cloudfall/ruler",
        "alertmanager_url": "http://127.0.0.1:9093",
        "evaluation_interval": "60s",
        "enable_api": True,
    }


def test_s029_8_the_rules_file_holds_the_log_rule_and_its_six_labels(
    tmp_path: Path,
) -> None:
    host = _backend(tmp_path, log_rule=True)

    rules = yaml.safe_load(_render("loki-rules.yaml.j2", host))

    assert rules == {
        "groups": [
            {
                "name": "cloudfall",
                "rules": [
                    {
                        "alert": "crm_payment_declined",
                        "expr": EXPR,
                        "for": "0m",
                        "labels": {
                            "severity": "warning",
                            "environment": "production",
                            "cloudfall_rule": "crm-payment-declined",
                            "application": "crm",
                            "measure": "error-class",
                            "kind": "cause",
                        },
                        "annotations": {"summary": "Payments are being declined"},
                    }
                ],
            }
        ]
    }
    # Prometheus never gets it
    metric_rules = [rule["id"] for rule in host["cloudfall_alert_rules"]]  # type: ignore[attr-defined]
    assert "postgresql-down" in metric_rules
    assert "crm-payment-declined" not in metric_rules


def test_s029_8_without_a_log_rule_there_is_no_ruler_and_no_rules_file(
    tmp_path: Path,
) -> None:
    host = _backend(tmp_path, log_rule=False)

    loki = yaml.safe_load(_render("loki.yaml.j2", host))

    assert "ruler" not in loki
    assert "cloudfall_log_rules" not in host
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text("utf-8"))
    rules_file = "/rules/fake/cloudfall.yaml"
    by_name = {task["name"]: task for task in tasks}
    install = by_name["Install declared log rules for Loki's ruler"]
    remove = by_name["Remove the log rules file once no log rule is declared"]
    assert install["ansible.builtin.template"]["dest"].endswith(rules_file)
    assert install["when"] == "cloudfall_log_rules | default([]) | length > 0"
    assert remove["ansible.builtin.file"]["path"].endswith(rules_file)
    assert remove["ansible.builtin.file"]["state"] == "absent"
    assert remove["when"] == "cloudfall_log_rules | default([]) | length == 0"


def test_s029_9_the_inspect_role_declares_the_log_rules_the_playbook_hands_it() -> None:
    """The role checks its arguments, so an undeclared one stops ``observe``."""
    playbook = yaml.safe_load(
        (ROOT / "engine" / "ansible" / "playbooks" / "inspect.yml").read_text(
            encoding="utf-8"
        )
    )
    handed = str(playbook)
    specs = yaml.safe_load(
        ROOT.joinpath(
            "engine/ansible/roles/cloudfall_inspect/meta/argument_specs.yml"
        ).read_text(encoding="utf-8")
    )
    options = specs["argument_specs"]["main"]["options"]

    assert "cloudfall_inspect_log_rules" in handed
    assert options["cloudfall_inspect_log_rules"] == {
        "type": "list",
        "elements": "dict",
        "default": [],
        "description": (
            "The log rules Loki's ruler evaluates on this server, whose health is "
            "read (S-029)"
        ),
    }
