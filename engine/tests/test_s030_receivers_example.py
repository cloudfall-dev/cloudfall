"""The application receivers example validates and renders (S-030).

``config/examples/application-receivers`` is the small project the logging
service guide points at: one application with a ``githubIssue`` and a
``webhook`` receiver, two alert rules of it, and a stack with a bridge and a
host alert. It is held here to what the guide says of it: it passes
``config validate``, the bridge is given both receivers and both rules, and
the backend's files render the routes to the bridge, the host alert with
what it silences, and the gateway's wait route.

The shared examples stay without any of this, so they keep proving that a
project with none of the new fields renders as before (S-030-4).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from cloudfall.application_receivers import (
    declared_bridge,
    receiver_credentials,
    receivers_config,
)
from cloudfall.cli import main
from cloudfall.host_down import declared_host_down
from receivers_project import inventory_of
from test_examples_render_unchanged import render_examples

ROOT = Path(__file__).parents[2]
EXAMPLE = ROOT / "config" / "examples" / "application-receivers"
SCHEMAS = ROOT / "config" / "schemas" / "v1"
BRIDGE_URL = "http://127.0.0.1:9095"
HOST_DOWN_SOURCE = ['alertname="cloudfall_host_down"', 'cloudfall_rule="host-down"']


@pytest.fixture(scope="module")
def rendered(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """Render the example's inventory and the backend's files, by name."""
    return render_examples(tmp_path_factory.mktemp("rendered"), EXAMPLE)


def test_the_receivers_example_passes_config_validate(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(
        ["config", "validate", "--project", str(EXAMPLE), "--schemas", str(SCHEMAS)]
    )

    answer = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert answer["ok"] is True
    by_kind = answer["data"]["by_kind"]
    assert (by_kind["Application"], by_kind["AlertRule"]) == (1, 2)
    assert (by_kind["LoggingStack"], by_kind["Server"]) == (1, 2)


def test_the_receivers_example_gives_the_bridge_both_receivers_and_rules() -> None:
    inventory = inventory_of(EXAMPLE)
    (stack,) = inventory.logging_stacks

    assert declared_bridge(stack) is not None
    assert declared_host_down(stack) is not None
    config = cast("dict[str, Any]", receivers_config(inventory, stack))
    crm = config["applications"]["crm"]
    assert [
        (receiver["id"], "githubIssue" in receiver, "webhook" in receiver)
        for receiver in crm["receivers"]
    ] == [("incidents", True, False), ("wake", False, True)]
    assert sorted(crm["rules"]) == ["crm-payment-declined", "crm-request-errors"]
    # Each secret is a name and a path on the backend, never a value
    assert [item.as_dict() for item in receiver_credentials(inventory, stack)] == [
        {
            "name": "crm.github-issues-token",
            "path": "/etc/cloudfall/receivers/crm/github-issues-token",
        },
        {
            "name": "crm.wake-signing-key",
            "path": "/etc/cloudfall/receivers/crm/wake-signing-key",
        },
    ]


def test_the_receivers_example_routes_the_application_to_the_bridge(
    rendered: dict[str, str],
) -> None:
    alertmanager = yaml.safe_load(rendered["h1/cloudfall-alertmanager.yaml"])

    own, application, operator = alertmanager["route"]["routes"]
    assert own == {"receiver": "cloudfall", "continue": True}
    assert application["receiver"] == "cloudfall-application-crm"
    assert application["matchers"] == ['application="crm"']
    assert application["group_by"] == [
        "environment",
        "application",
        "measure",
        "error_class",
    ]
    assert operator["receiver"] == "cloudfall-operator"
    urls = {
        receiver["name"]: [item["url"] for item in receiver["webhook_configs"]]
        for receiver in alertmanager["receivers"]
    }
    assert urls == {
        "cloudfall": ["https://hooks.example.internal/cloudfall"],
        "cloudfall-application-crm": [f"{BRIDGE_URL}/v1/notify/crm"],
        "cloudfall-operator": [f"{BRIDGE_URL}/v1/notify/operator"],
    }


def test_the_receivers_example_sends_one_alert_for_a_failed_host(
    rendered: dict[str, str],
) -> None:
    rules = yaml.safe_load(rendered["h1/cloudfall-rules.yaml"])
    alertmanager = yaml.safe_load(rendered["h1/cloudfall-alertmanager.yaml"])

    groups = {group["name"]: group["rules"] for group in rules["groups"]}
    (host_down,) = groups["cloudfall-host"]
    assert host_down["alert"] == "cloudfall_host_down"
    assert 'server=~"h1|h2"' in host_down["expr"]
    assert "[180s]" in host_down["expr"]
    assert [rule["alert"] for rule in groups["cloudfall"]] == ["crm_request_errors"]
    # crm runs on h2 alone, so h2's failure silences every alert of it
    assert alertmanager["inhibit_rules"] == [
        {
            "source_matchers": HOST_DOWN_SOURCE,
            "target_matchers": ['cloudfall_rule!="host-down"'],
            "equal": ["server"],
        },
        {
            "source_matchers": [*HOST_DOWN_SOURCE, 'server="h2"'],
            "target_matchers": ['application=~"crm"'],
        },
    ]


def test_the_receivers_example_serves_the_wait_route(
    rendered: dict[str, str],
) -> None:
    gateway = rendered["h1/nginx-loki-gateway.conf"]

    assert "location = /api/v1/alerts/wait {" in gateway
    assert f"proxy_pass {BRIDGE_URL}/v1/wait$is_args$args;" in gateway
