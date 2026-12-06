"""S-030-16: one alert for a failed host, in the rule file and in Alertmanager.

The role's two templates are rendered with Ansible's own templar from the
host variables the SDK renders for the backend, and read back as YAML, so
nothing here runs a play (D-28). The example project places ``crm`` on
``h1`` and ``h2``; ``billing`` and ``shop`` are added on ``h2`` only.

Which alerts a rendered configuration silences, and which receivers an
alert reaches, are worked out here by Alertmanager's documented rules. The
same alerts were posted to a running Alertmanager 0.28 loaded with
``golden/host-down/cloudfall-alertmanager.yaml`` and gave the same answers,
and ``promtool test rules`` passes on ``golden/host-down``; both files are
held to the templates below.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from ansible.errors import AnsibleUndefinedVariable
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from cloudfall.ansible_data import unmarked
from cloudfall.host_down import HOST_DOWN_VARIABLE
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from examples_project import copy_examples
from host_down_project import (
    HOST_DOWN_DEFAULT,
    collect_h1_only,
    host_down_block,
    host_down_project,
    without_host_down,
)
from receivers_project import inventory_of, receivers_project, replace_in

ROLE = (
    Path(__file__).parents[2]
    / "engine"
    / "ansible"
    / "roles"
    / "cloudfall_logging_backend"
)
GOLDEN = Path(__file__).parent / "golden" / "host-down"
RULES = "prometheus-rules.yaml.j2"
ALERTMANAGER = "alertmanager.yaml.j2"
HOST_DOWN_LABELS = {
    "severity": "critical",
    "environment": "production",
    "cloudfall_rule": "host-down",
    "measure": "host-down",
    "kind": "cause",
}
# The host alert as Prometheus sends it: the rule's labels and the series' server
HOST_DOWN_H2 = {**HOST_DOWN_LABELS, "alertname": "cloudfall_host_down", "server": "h2"}
BY_SERVER = {
    "source_matchers": [
        'alertname="cloudfall_host_down"',
        'cloudfall_rule="host-down"',
    ],
    "target_matchers": ['cloudfall_rule!="host-down"'],
    "equal": ["server"],
}
H2_APPLICATIONS = {
    "source_matchers": [
        'alertname="cloudfall_host_down"',
        'cloudfall_rule="host-down"',
        'server="h2"',
    ],
    "target_matchers": ['application=~"billing|shop"'],
}
_MATCHER = re.compile(
    r'(?P<name>[a-z_]+)(?P<operator>=~|!~|!=|=)"(?P<value>(?:[^"\\]|\\.)*)"'
)
# CI installs promtool and sets CLOUDFALL_REQUIRE_PROMTOOL, so there a missing
# promtool fails the test instead of skipping it
requires_promtool = pytest.mark.skipif(
    shutil.which("promtool") is None
    and "CLOUDFALL_REQUIRE_PROMTOOL" not in os.environ,
    reason="promtool is not on PATH",
)


def _expression(servers: str, after_seconds: int) -> str:
    return (
        "group by (server) (present_over_time(node_uname_info{"
        f'environment="production",server=~"{servers}"}}[24h]))'
        " unless "
        "group by (server) (present_over_time(node_uname_info{"
        f'environment="production"}}[{after_seconds}s]))'
    )


def _context(project: Path) -> dict[str, Any]:
    """Return the backend's variables as the role sees them in ``logging.yml``."""
    rendered = render_ansible_inventory(inventory_of(project))
    # Read the values back as Ansible's loader does: an unsafe string is text.
    document = json.loads(json.dumps(rendered), object_hook=unmarked)
    host = cast(
        "dict[str, Any]",
        document["all"]["children"]["cloudfall_servers"]["hosts"]["h1"],
    )
    return {
        **host,
        "cloudfall_logging_backend_stack": host["cloudfall_logging_backend"],
    }


def _render(template: str, context: dict[str, Any]) -> str:
    text = (ROLE / "templates" / template).read_text(encoding="utf-8")
    rendered = Templar(loader=DataLoader(), variables=context).template(
        trust_as_template(text)
    )
    assert isinstance(rendered, str)
    return rendered


def _yaml(template: str, project: Path) -> dict[str, Any]:
    return cast("dict[str, Any]", yaml.safe_load(_render(template, _context(project))))


def _matches(matcher: str, labels: dict[str, str]) -> bool:
    """Apply one Alertmanager matcher: a missing label is the empty string."""
    found = _MATCHER.fullmatch(matcher)
    assert found is not None, matcher
    value = cast("str", json.loads(f'"{found["value"]}"'))
    actual = labels.get(found["name"], "")
    if found["operator"] in {"=", "!="}:
        return (actual == value) == (found["operator"] == "=")
    # Alertmanager anchors a regular expression at both ends
    return (re.fullmatch(value, actual) is not None) == (found["operator"] == "=~")


def _all(matchers: list[str], labels: dict[str, str]) -> bool:
    return all(_matches(matcher, labels) for matcher in matchers)


def _inhibited(
    configuration: dict[str, Any], alert: dict[str, str], firing: list[dict[str, str]]
) -> bool:
    """Say whether ``alert`` is silenced while ``firing`` fire, as Alertmanager does.

    A rule silences a target when a firing alert matches its source side and
    both carry the same value of every ``equal`` label, a missing label
    being the empty value. An alert that matches both sides of a rule is
    not silenced by a source that does too, itself included.
    """
    for rule in configuration.get("inhibit_rules", []):
        if not _all(rule["target_matchers"], alert):
            continue
        both = _all(rule["source_matchers"], alert)
        for source in firing:
            if (
                _all(rule["source_matchers"], source)
                and all(
                    source.get(label, "") == alert.get(label, "")
                    for label in rule.get("equal", [])
                )
                and not (both and _all(rule["target_matchers"], source))
            ):
                return True
    return False


def _reached(configuration: dict[str, Any], alert: dict[str, str]) -> list[str]:
    """Return the receivers an alert reaches, by Alertmanager's routing.

    Each child route whose matchers all match takes the alert, and the walk
    goes on only past a route with ``continue``; with no child that matches,
    the top route's own receiver takes it.
    """
    route = configuration["route"]
    reached: list[str] = []
    for child in route.get("routes", []):
        if _all(child.get("matchers", []), alert):
            reached.append(child["receiver"])
            if not child.get("continue", False):
                break
    return reached or [route["receiver"]]


@pytest.fixture
def host_down(tmp_path: Path) -> Path:
    """Return the example project with two applications on h2 and ``hostDown``."""
    return host_down_project(tmp_path / "host-down")


@pytest.fixture
def bridged(tmp_path: Path) -> Path:
    """Return that project with a bridge, and receivers on crm and billing."""
    return host_down_project(tmp_path / "bridged", bridge=True)


# --- the rule file ----------------------------------------------------------


def test_s030_16_the_rule_file_has_cloudfall_host_down_over_the_collectors(
    host_down: Path,
) -> None:
    rules = _yaml(RULES, host_down)

    declared, built_in = rules["groups"]
    # The declared rules render as they did, in their own group
    assert (
        declared == _yaml(RULES, copy_examples(host_down.parent / "plain"))["groups"][0]
    )
    assert built_in == {
        "name": "cloudfall-host",
        "rules": [
            {
                "alert": "cloudfall_host_down",
                # One series per failed server, carrying ``server`` alone
                "expr": _expression("h1|h2", 300),
                # One evaluation of the stack's Prometheus: the examples
                # collect, and so evaluate, every 60 seconds
                "for": "60s",
                # No ``application``: the alert is no application's
                "labels": HOST_DOWN_LABELS,
                "annotations": {
                    "summary": (
                        "Server {{ $labels.server }} sent no host metrics "
                        "for 300 seconds"
                    )
                },
            }
        ],
    }


@pytest.mark.parametrize(
    ("interval", "after_seconds"), [(10, 60), (30, 300), (60, 120), (300, 600)]
)
def test_s030_16_the_rule_waits_one_evaluation_of_the_stacks_prometheus(
    tmp_path: Path, interval: int, after_seconds: int
) -> None:
    """Prometheus away for longer than ``afterSeconds`` finds every server silent.

    Its first evaluation after it starts may come before the collectors
    sent what they held. The rule's ``for:`` is the interval the rendered
    Prometheus configuration evaluates at, so one such evaluation fires
    nothing, whatever interval the stack declares.
    """
    project = host_down_project(
        tmp_path / "project", host_down=host_down_block(after_seconds)
    )
    replace_in(
        project / "logging-stacks" / "operations.yaml",
        "    collection:\n      intervalSeconds: 60\n",
        f"    collection:\n      intervalSeconds: {interval}\n",
    )

    groups = _yaml(RULES, project)["groups"]
    (rule,) = groups[1]["rules"]
    prometheus = _yaml("prometheus.yaml.j2", project)

    assert rule["for"] == f"{interval}s"
    assert rule["for"] == prometheus["global"]["evaluation_interval"]
    # Neither group sets an interval of its own, so both evaluate at that one
    assert all("interval" not in group for group in groups)
    assert rule["expr"] == _expression("h1|h2", after_seconds)


def test_s030_16_a_server_out_of_the_collectors_is_in_neither_file(
    host_down: Path,
) -> None:
    """``h2`` leaves the collectors, and ``crm``'s telemetry with it.

    Validation refuses telemetry on a server no stack collects, so
    ``collect_h1_only`` drops the example's; ``crm`` still runs on ``h1``
    and ``h2``, and ``billing`` and ``shop`` on ``h2`` only.
    """
    collect_h1_only(host_down)

    (rule,) = _yaml(RULES, host_down)["groups"][1]["rules"]
    alertmanager = _yaml(ALERTMANAGER, host_down)

    # h2 runs crm, billing and shop, and the stack no longer collects it
    assert rule["expr"] == _expression("h1", 300)
    assert alertmanager["inhibit_rules"] == [BY_SERVER]


def test_s030_16_the_delay_is_120_seconds_when_none_is_declared(
    tmp_path: Path,
) -> None:
    project = host_down_project(tmp_path / "default", host_down=HOST_DOWN_DEFAULT)

    (rule,) = _yaml(RULES, project)["groups"][1]["rules"]

    assert rule["expr"] == _expression("h1|h2", 120)
    assert rule["annotations"]["summary"].endswith("for 120 seconds")


@pytest.mark.parametrize("kept", [(), ("crm-payment-declined",)])
def test_s030_16_a_stack_with_no_declared_rule_has_the_host_alert_alone(
    host_down: Path, kept: tuple[str, ...]
) -> None:
    """No rule of the stack's Prometheus is declared; a log rule may be.

    The example's log rule goes to Loki's ruler (S-029) and not into this
    file, so the host alert is alone with it too.
    """
    declared = sorted(path.stem for path in (host_down / "alert-rules").iterdir())
    assert declared == ["crm-payment-declined", "crm-request-errors", "postgresql-down"]
    for rule in declared:
        if rule not in kept:
            (host_down / "alert-rules" / f"{rule}.yaml").unlink()

    rules = _yaml(RULES, host_down)

    assert [group["name"] for group in rules["groups"]] == ["cloudfall-host"]
    assert [rule["alert"] for rule in rules["groups"][0]["rules"]] == [
        "cloudfall_host_down"
    ]


# --- Alertmanager -----------------------------------------------------------


def test_s030_16_alertmanager_silences_by_server_and_the_applications_of_one_server(
    host_down: Path,
) -> None:
    alertmanager = _yaml(ALERTMANAGER, host_down)

    # billing and shop run on h2 only: one rule names both. crm also runs
    # on h1, so no rule names it, and h1 is the only server of none
    assert alertmanager["inhibit_rules"] == [BY_SERVER, H2_APPLICATIONS]


@pytest.mark.parametrize(
    ("alert", "silenced"),
    [
        # Every other alert that carries the failed server
        ({"alertname": "postgresql_down", "server": "h2"}, True),
        ({"alertname": "crm_errors", "application": "crm", "server": "h2"}, True),
        # Every alert of an application placed on it only, whatever it carries
        ({"alertname": "billing_errors", "application": "billing"}, True),
        (
            {
                "alertname": "shop_declined",
                "application": "shop",
                "error_class": "PaymentDeclined",
            },
            True,
        ),
        # An application that also runs elsewhere, naming no server
        ({"alertname": "crm_errors", "application": "crm"}, False),
        # Another server, another application whose id starts the same, and
        # an alert with neither label
        ({"alertname": "postgresql_down", "server": "h1"}, False),
        ({"alertname": "billing2_errors", "application": "billing2"}, False),
        ({"alertname": "watchdog"}, False),
        # The host alert never silences itself
        (HOST_DOWN_H2, False),
    ],
)
def test_s030_16_while_the_host_alert_fires_its_server_and_its_applications_are_silent(
    host_down: Path, alert: dict[str, str], *, silenced: bool
) -> None:
    alertmanager = _yaml(ALERTMANAGER, host_down)

    assert _inhibited(alertmanager, alert, [HOST_DOWN_H2]) is silenced
    # With no host alert firing, nothing is silenced
    assert _inhibited(alertmanager, alert, []) is False


def test_s030_16_a_declared_rule_with_the_same_alert_name_silences_nothing(
    host_down: Path,
) -> None:
    alertmanager = _yaml(ALERTMANAGER, host_down)
    # The rule id ``cloudfall-host-down`` renders this alert name too
    lookalike = {
        "alertname": "cloudfall_host_down",
        "cloudfall_rule": "cloudfall-host-down",
        "server": "h2",
    }

    assert not _inhibited(
        alertmanager, {"alertname": "postgresql_down", "server": "h2"}, [lookalike]
    )
    assert not _inhibited(
        alertmanager,
        {"alertname": "billing_errors", "application": "billing"},
        [lookalike],
    )
    # And the real host alert silences it as any alert on that server
    assert _inhibited(alertmanager, lookalike, [HOST_DOWN_H2])


# --- compatibility ------------------------------------------------------------


@pytest.mark.parametrize("bridge", [False, True])
def test_s030_16_without_host_down_neither_file_has_them(
    tmp_path: Path, *, bridge: bool
) -> None:
    project = host_down_project(tmp_path / "project", bridge=bridge)
    with_block = {
        name: _render(name, _context(project)) for name in (RULES, ALERTMANAGER)
    }
    without_host_down(project)
    context = _context(project)

    rules = _render(RULES, context)
    alertmanager = _render(ALERTMANAGER, context)

    assert HOST_DOWN_VARIABLE not in context
    assert "hostDown" not in context["cloudfall_logging_backend_stack"]["alerting"]
    assert [group["name"] for group in yaml.safe_load(rules)["groups"]] == ["cloudfall"]
    assert "inhibit_rules" not in yaml.safe_load(alertmanager)
    # hostDown only adds to either file: what renders without it is the
    # start of what renders with it, byte for byte
    assert with_block[RULES].startswith(rules)
    assert with_block[RULES] != rules
    assert with_block[ALERTMANAGER].startswith(alertmanager)
    assert with_block[ALERTMANAGER] != alertmanager


def test_s030_16_host_down_without_a_bridge_adds_the_rule_and_the_inhibition_only(
    host_down: Path,
) -> None:
    with_block = _yaml(ALERTMANAGER, host_down)
    without_host_down(host_down)
    without_block = _yaml(ALERTMANAGER, host_down)

    assert "routes" not in with_block["route"]
    assert [item["name"] for item in with_block["receivers"]] == ["cloudfall"]
    assert {
        key: value for key, value in with_block.items() if key != "inhibit_rules"
    } == without_block


def test_s030_16_host_down_with_a_bridge_leaves_the_routes_as_they_are(
    bridged: Path, tmp_path: Path
) -> None:
    with_block = _yaml(ALERTMANAGER, bridged)
    without_host_down(bridged)
    without_block = _yaml(ALERTMANAGER, bridged)

    assert with_block["route"] == without_block["route"]
    assert with_block["receivers"] == without_block["receivers"]
    assert [route["receiver"] for route in with_block["route"]["routes"]] == [
        "cloudfall",
        "cloudfall-application-billing",
        "cloudfall-application-crm",
        "cloudfall-operator",
    ]
    assert with_block["inhibit_rules"] == [BY_SERVER, H2_APPLICATIONS]
    # A project with a bridge and no host alert has no inhibition either
    plain = receivers_project(tmp_path / "receivers")
    assert "inhibit_rules" not in _yaml(ALERTMANAGER, plain)


def test_s030_16_the_host_alert_reaches_the_stack_and_the_operator_and_no_application(
    bridged: Path, host_down: Path
) -> None:
    with_bridge = _yaml(ALERTMANAGER, bridged)
    without_bridge = _yaml(ALERTMANAGER, host_down)
    billing = {"alertname": "billing_errors", "application": "billing"}

    # It carries no ``application``, so no application route takes it
    assert "application" not in HOST_DOWN_H2
    assert _reached(with_bridge, HOST_DOWN_H2) == ["cloudfall", "cloudfall-operator"]
    assert _reached(with_bridge, billing) == [
        "cloudfall",
        "cloudfall-application-billing",
        "cloudfall-operator",
    ]
    # Without a bridge the one route there is takes it
    assert _reached(without_bridge, HOST_DOWN_H2) == ["cloudfall"]


# --- what the engine hands the role -----------------------------------------


def test_s030_16_the_argument_spec_accepts_what_the_sdk_renders(
    host_down: Path,
) -> None:
    context = _context(host_down)
    specs = yaml.safe_load(
        (ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8")
    )
    option = specs["argument_specs"]["main"]["options"][HOST_DOWN_VARIABLE]
    variable = context[HOST_DOWN_VARIABLE]

    def errors(value: object) -> list[str]:
        validator = ArgumentSpecValidator({HOST_DOWN_VARIABLE: option})
        return list(validator.validate({HOST_DOWN_VARIABLE: value}).error_messages)

    assert variable == {
        "expr": _expression("h1|h2", 300),
        "inhibitions": [
            {
                "serverMatcher": 'server="h2"',
                "applicationsMatcher": 'application=~"billing|shop"',
            }
        ],
    }
    assert errors(variable) == []
    # The spec declares exactly what the engine renders, at both levels
    assert set(variable) == set(option["options"])
    assert set(variable["inhibitions"][0]) == set(
        option["options"]["inhibitions"]["options"]
    )
    # A server no application runs on alone leaves the list empty
    assert errors({**variable, "inhibitions": []}) == []
    assert errors({"inhibitions": []})
    assert errors({**variable, "inhibitions": [{"serverMatcher": 'server="h2"'}]})


def test_s030_16_only_the_backend_of_a_stack_with_host_down_gets_the_variable(
    host_down: Path,
) -> None:
    rendered = render_ansible_inventory(inventory_of(host_down))
    hosts = cast(
        "dict[str, dict[str, object]]",
        cast("dict[str, Any]", rendered["all"])["children"]["cloudfall_servers"][
            "hosts"
        ],
    )

    assert HOST_DOWN_VARIABLE in hosts["h1"]
    # h2 is a collector, not the backend
    assert HOST_DOWN_VARIABLE not in hosts["h2"]


def test_s030_16_a_declared_host_down_without_its_variable_fails_the_render(
    host_down: Path,
) -> None:
    """An inventory that declares the block and lacks what the engine adds."""
    context = _context(host_down)
    del context[HOST_DOWN_VARIABLE]

    for template in (RULES, ALERTMANAGER):
        with pytest.raises(AnsibleUndefinedVariable, match=HOST_DOWN_VARIABLE):
            _render(template, context)


# --- the files the live check ran on ----------------------------------------


def test_s030_16_the_checked_files_are_what_the_templates_render(
    host_down: Path, bridged: Path
) -> None:
    """``promtool`` and ``amtool`` ran on these two files; they are the render."""
    rules = _render(RULES, _context(host_down))
    alertmanager = _render(ALERTMANAGER, _context(bridged))

    assert rules == (GOLDEN / "cloudfall-rules.yaml").read_text(encoding="utf-8")
    assert alertmanager == (GOLDEN / "cloudfall-alertmanager.yaml").read_text(
        encoding="utf-8"
    )
    # The bridge changes nothing of the rule file
    assert rules == _render(RULES, _context(bridged))


def test_s030_16_the_promtool_test_names_its_cases() -> None:
    tests = yaml.safe_load(
        (GOLDEN / "host-down.promtool.yaml").read_text(encoding="utf-8")
    )
    rules = yaml.safe_load(
        (GOLDEN / "cloudfall-rules.yaml").read_text(encoding="utf-8")
    )

    assert tests["rule_files"] == ["cloudfall-rules.yaml"]
    # It evaluates as the stack's Prometheus does, and the rule waits that long
    assert tests["evaluation_interval"] == "1m"
    assert rules["groups"][1]["rules"][0]["for"] == "60s"
    assert [item["name"] for item in tests["tests"]] == [
        "a server that reported and went silent",
        "a server whose series ended with a stale marker",
        "a gap in every server's reports shorter than afterSeconds and the wait",
        "a gap in every server's reports longer than afterSeconds and the wait",
        "a server that never reported",
        "a server still reporting",
        "servers outside the stack's collectors",
    ]
    by_name = {item["name"]: item for item in tests["tests"]}
    fired = {
        name: [
            expected["exp_labels"]
            for check in item["alert_rule_test"]
            for expected in check.get("exp_alerts", [])
        ]
        for name, item in by_name.items()
    }
    # Wherever it fires, it carries exactly the rule's labels and the server
    assert all(
        labels == {**HOST_DOWN_LABELS, "server": labels["server"]}
        and labels["server"] in {"h1", "h2"}
        for expected in fired.values()
        for labels in expected
    )
    assert [name for name, expected in fired.items() if expected] == [
        "a server that reported and went silent",
        "a server whose series ended with a stale marker",
        "a gap in every server's reports longer than afterSeconds and the wait",
    ]
    # The shorter gap reaches the evaluation that finds both servers silent
    # (two pending alerts) and fires at none
    shorter = by_name[
        "a gap in every server's reports shorter than afterSeconds and the wait"
    ]
    assert [check["eval_time"] for check in shorter["alert_rule_test"]] == [
        "14m",
        "15m",
        "16m",
        "17m",
        "30m",
    ]
    pending, after = shorter["promql_expr_test"]
    assert 'alertstate="pending"' in pending["expr"]
    assert pending["eval_time"] == "15m"
    assert [sample["value"] for sample in pending["exp_samples"]] == [2]
    assert "exp_samples" not in after


@requires_promtool
def test_s030_16_promtool_passes_its_cases_on_the_rendered_rule(
    host_down: Path, tmp_path: Path
) -> None:
    promtool = shutil.which("promtool")
    assert promtool is not None, "promtool is not on PATH"
    directory = tmp_path / "promtool"
    directory.mkdir()
    (directory / "cloudfall-rules.yaml").write_text(
        _render(RULES, _context(host_down)), encoding="utf-8"
    )
    shutil.copy(GOLDEN / "host-down.promtool.yaml", directory)

    for arguments in (
        ["check", "rules", "cloudfall-rules.yaml"],
        ["test", "rules", "host-down.promtool.yaml"],
    ):
        completed = subprocess.run(  # noqa: S603 - promtool, on files made here
            [promtool, *arguments],
            cwd=directory,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert completed.returncode == 0, completed.stdout + completed.stderr
