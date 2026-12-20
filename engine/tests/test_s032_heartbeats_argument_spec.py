"""S-032: the backend role still takes a stack that declares heartbeats.

Ansible validates the role's ``cloudfall_logging_backend_stack`` against its
argument spec before the first task, and refuses a key the spec does not
declare. The stack's heartbeats and outside watch are only declared so far
(#742), but the inventory carries them, so the spec declares them too.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import yaml
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from cloudfall.ansible_data import unmarked
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from examples_project import copy_examples
from receivers_project import ALERTMANAGER, BRIDGE, inventory_of, replace_in

ROLE = (
    Path(__file__).parents[2]
    / "engine"
    / "ansible"
    / "roles"
    / "cloudfall_logging_backend"
)
STACK_VARIABLE = "cloudfall_logging_backend_stack"
HEARTBEATS_AND_OUTSIDE_WATCH = """    heartbeats:
      - id: operator
        periodSeconds: 300
      - id: crm-agent
        periodSeconds: 900
        missedPeriods: 2
        severity: warning
    outsideWatch:
      everySeconds: 300
"""


def _stack(tmp_path: Path, stack_alerting: str) -> dict[str, Any]:
    """Return the backend's stack as ``logging.yml`` hands it to the role."""
    project = copy_examples(tmp_path / "config")
    if stack_alerting:
        replace_in(
            project / "logging-stacks" / "operations.yaml",
            ALERTMANAGER,
            ALERTMANAGER + stack_alerting,
        )
    rendered = render_ansible_inventory(inventory_of(project))
    document = json.loads(json.dumps(rendered), object_hook=unmarked)
    host = cast(
        "dict[str, Any]",
        document["all"]["children"]["cloudfall_servers"]["hosts"]["h1"],
    )
    return cast("dict[str, Any]", host["cloudfall_logging_backend"])


def _errors(stack: dict[str, Any]) -> list[str]:
    specs = yaml.safe_load(
        (ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8")
    )
    option = specs["argument_specs"]["main"]["options"][STACK_VARIABLE]
    validator = ArgumentSpecValidator({STACK_VARIABLE: option})
    return list(validator.validate({STACK_VARIABLE: stack}).error_messages)


def test_s032_1_the_argument_spec_accepts_a_stack_with_heartbeats(
    tmp_path: Path,
) -> None:
    stack = _stack(tmp_path, BRIDGE + HEARTBEATS_AND_OUTSIDE_WATCH)

    assert stack["alerting"]["heartbeats"][0] == {
        "id": "operator",
        "periodSeconds": 300,
        "missedPeriods": 3,
        "severity": "critical",
    }
    assert stack["alerting"]["outsideWatch"] == {"everySeconds": 300}
    assert _errors(stack) == []
    # The spec still refuses what it refused before
    heartbeat = stack["alerting"]["heartbeats"][0]
    assert _errors(
        {
            **stack,
            "alerting": {
                **stack["alerting"],
                "heartbeats": [{**heartbeat, "severity": "info"}],
            },
        }
    )
    assert _errors(
        {**stack, "alerting": {**stack["alerting"], "outsideWatch": {"url": "x"}}}
    )


def test_s032_1_a_stack_without_the_new_fields_has_neither_key(
    tmp_path: Path,
) -> None:
    stack = _stack(tmp_path, "")

    assert "heartbeats" not in stack["alerting"]
    assert "outsideWatch" not in stack["alerting"]
    assert _errors(stack) == []
