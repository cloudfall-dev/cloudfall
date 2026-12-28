"""S-032-4, S-032-5 and S-032-9: what the backend renders for heartbeats.

The role's templates are rendered with Ansible's own templar from the host
variables the SDK renders for the backend (``backend_render``), so nothing
here runs a play (D-28). The project with heartbeats is the
application-receivers example, whose stack has a bridge and a host alert,
with the spec's two heartbeats added: ``operator`` and ``crm-agent``.

``golden/before-s032`` holds what the default branch rendered for the two
example projects before this spec rendered anything for heartbeats; neither
declares any, so each must still render those files byte for byte.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from backend_render import (
    ALERTMANAGER,
    BRIDGE,
    GATEWAY,
    PROMETHEUS,
    RULES,
    backend_files,
)
from examples_project import EXAMPLES, copy_examples
from receivers_project import BRIDGE as BRIDGE_BLOCK
from receivers_project import replace_in
from test_s032_heartbeats_declared import HEARTBEATS

GOLDEN = Path(__file__).parent / "golden"
BEFORE_S032 = GOLDEN / "before-s032"
PROMTOOL_TESTS = GOLDEN / "heartbeats" / "heartbeats.promtool.yaml"
RECEIVERS_EXAMPLE = EXAMPLES / "application-receivers"
# The example projects, by the golden directory that holds their renders
PROJECTS = {"examples": EXAMPLES, "application-receivers": RECEIVERS_EXAMPLE}
SERIES = "cloudfall_heartbeat_last_seconds"
TARGET_LABELS = {"job", "instance", "server"}
# CI installs promtool and sets CLOUDFALL_REQUIRE_PROMTOOL, so there a missing
# promtool fails the test instead of skipping it
requires_promtool = pytest.mark.skipif(
    shutil.which("promtool") is None
    and "CLOUDFALL_REQUIRE_PROMTOOL" not in os.environ,
    reason="promtool is not on PATH",
)


def _labels(heartbeat: str, severity: str) -> dict[str, str]:
    """Return the labels the spec names for one heartbeat's alert."""
    return {
        "heartbeat": heartbeat,
        "severity": severity,
        "environment": "production",
        "cloudfall_rule": "heartbeat",
        "measure": "heartbeat",
        "kind": "cause",
    }


def _expression(heartbeat: str, silence: int) -> str:
    selector = f'{SERIES}{{heartbeat="{heartbeat}"}}[{silence}s]'
    return (
        f"(time() - max by (heartbeat) (max_over_time({selector}))) > {silence}"
        f" or absent_over_time({selector})"
    )


def heartbeats_project(destination: Path) -> Path:
    """Copy the application-receivers example and declare the spec's heartbeats."""
    project = copy_examples(destination, RECEIVERS_EXAMPLE)
    replace_in(
        project / "logging-stacks" / "operations.yaml",
        BRIDGE_BLOCK,
        BRIDGE_BLOCK + HEARTBEATS,
    )
    return project


@pytest.fixture
def heartbeats(tmp_path: Path) -> dict[str, str]:
    """Render the backend's files for the example with heartbeats."""
    return backend_files(heartbeats_project(tmp_path / "heartbeats"))


@pytest.fixture
def plain(tmp_path: Path) -> dict[str, str]:
    """Render the backend's files for the same example without them."""
    return backend_files(copy_examples(tmp_path / "plain", RECEIVERS_EXAMPLE))


def _groups(rules: str) -> dict[str, list[dict[str, Any]]]:
    loaded = cast("dict[str, Any]", yaml.safe_load(rules))
    return {group["name"]: group["rules"] for group in loaded["groups"]}


# --- S-032-4: a project without heartbeats renders as before ----------------


@pytest.mark.parametrize("example", sorted(PROJECTS))
def test_s032_4_a_project_without_the_fields_renders_as_before_the_spec(
    example: str, tmp_path: Path
) -> None:
    project = copy_examples(tmp_path / example, PROJECTS[example])
    stack = (project / "logging-stacks" / "operations.yaml").read_text("utf-8")
    assert "heartbeats" not in stack
    assert "outsideWatch" not in stack

    rendered = backend_files(project)

    before = {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted((BEFORE_S032 / example).iterdir())
    }
    expected = {RULES, PROMETHEUS, ALERTMANAGER, GATEWAY}
    if example == "application-receivers":
        expected.add(BRIDGE)
    assert set(before) == expected
    assert set(rendered) == expected
    for name, text in before.items():
        assert rendered[name] == text, name


def test_s032_4_heartbeats_change_no_route_of_alertmanager(
    heartbeats: dict[str, str], plain: dict[str, str]
) -> None:
    assert heartbeats[ALERTMANAGER] == plain[ALERTMANAGER]


# --- S-032-5: the rule file ---------------------------------------------------


def test_s032_5_the_rule_file_has_one_heartbeat_rule_per_heartbeat(
    heartbeats: dict[str, str], plain: dict[str, str]
) -> None:
    groups = _groups(heartbeats[RULES])

    assert list(groups) == ["cloudfall", "cloudfall-host", "cloudfall-heartbeat"]
    # The groups there before render as they did
    assert {name: groups[name] for name in ("cloudfall", "cloudfall-host")} == (
        _groups(plain[RULES])
    )
    assert groups["cloudfall-heartbeat"] == [
        {
            "alert": "cloudfall_heartbeat_missed",
            # periodSeconds 300 times the default missedPeriods 3
            "expr": _expression("operator", 900),
            # One evaluation of the stack's Prometheus, as cloudfall_host_down
            "for": "60s",
            "labels": _labels("operator", "critical"),
            "annotations": {
                "summary": "Heartbeat operator sent no check-in for 900 seconds"
            },
        },
        {
            "alert": "cloudfall_heartbeat_missed",
            # periodSeconds 900 times missedPeriods 2
            "expr": _expression("crm-agent", 1800),
            "for": "60s",
            "labels": _labels("crm-agent", "warning"),
            "annotations": {
                "summary": "Heartbeat crm-agent sent no check-in for 1800 seconds"
            },
        },
    ]


def test_s032_5_each_half_of_the_expression_keeps_heartbeat_alone(
    heartbeats: dict[str, str],
) -> None:
    """``max by (heartbeat)`` drops the target labels; ``absent`` names heartbeat."""
    for rule in _groups(heartbeats[RULES])["cloudfall-heartbeat"]:
        late, absent = rule["expr"].split(" or ")
        assert late.startswith("(time() - max by (heartbeat) (max_over_time(")
        assert absent.startswith("absent_over_time(")
        # Neither half selects by anything but the heartbeat, so no target
        # label reaches the alert, and the rule's labels name none either
        assert re.findall(r"\{([^}]*)\}", rule["expr"]) == [
            f'heartbeat="{rule["labels"]["heartbeat"]}"'
        ] * 2
        assert not TARGET_LABELS & set(rule["labels"])
        assert "application" not in rule["labels"]
        assert "service" not in rule["labels"]


# --- S-032-5: Prometheus, the bridge and the gateway ---------------------------


def test_s032_5_prometheus_scrapes_the_bridge_as_cloudfall_receivers(
    heartbeats: dict[str, str], plain: dict[str, str]
) -> None:
    with_heartbeats = yaml.safe_load(heartbeats[PROMETHEUS])
    without = yaml.safe_load(plain[PROMETHEUS])

    own, bridge = with_heartbeats["scrape_configs"]
    assert [own] == without["scrape_configs"]
    assert bridge == {
        "job_name": "cloudfall-receivers",
        "metrics_path": "/v1/metrics",
        "static_configs": [
            {
                "targets": ["127.0.0.1:9095"],
                # The labels the prometheus job has
                "labels": own["static_configs"][0]["labels"],
            }
        ],
    }
    # At the collection interval, as every job of the stack
    assert "scrape_interval" not in bridge
    assert with_heartbeats["global"] == without["global"]
    # Only the job is added
    assert heartbeats[PROMETHEUS].startswith(plain[PROMETHEUS])


def test_s032_5_the_bridge_configuration_lists_both_ids(
    heartbeats: dict[str, str], plain: dict[str, str]
) -> None:
    with_heartbeats = yaml.safe_load(heartbeats[BRIDGE])
    without = yaml.safe_load(plain[BRIDGE])

    assert with_heartbeats.pop("heartbeats") == ["operator", "crm-agent"]
    assert with_heartbeats == without


def _location(gateway: str, opening: str) -> str:
    """Return the block of the location whose opening line is ``opening``."""
    found = re.search(
        rf"^    {re.escape(opening)} \{{\n(.*?)^    \}}\n",
        gateway,
        re.MULTILINE | re.DOTALL,
    )
    assert found is not None, opening
    return found[1]


def test_s032_5_the_gateway_serves_heartbeats_for_post_only_behind_mtls(
    heartbeats: dict[str, str], plain: dict[str, str]
) -> None:
    gateway = heartbeats[GATEWAY]
    opening = r"location ~ ^/api/v1/heartbeats/(?<cloudfall_heartbeat>[a-z0-9-]+)$"

    block = _location(gateway, opening)

    assert block.splitlines() == [
        "        if ($request_method != POST) {",
        "            return 405;",
        "        }",
        "        proxy_http_version 1.1;",
        "        proxy_set_header Host $host;",
        "        proxy_set_header X-Forwarded-Proto https;",
        "        proxy_pass http://127.0.0.1:9095/v1/heartbeat/$cloudfall_heartbeat;",
    ]
    # In the one server, whose every request presents a client certificate
    # the client CA signed, as /api/v1/alerts does
    assert gateway.count("server {") == 1
    assert "    ssl_verify_client on;\n" in gateway
    assert "ssl_verify_client off" not in gateway
    assert "ssl_verify_client optional" not in gateway
    # The location's pattern takes one id and nothing else (PCRE's named
    # group, written as Python's)
    pattern = re.compile(opening.removeprefix("location ~ ").replace("(?<", "(?P<"))
    assert pattern.fullmatch("/api/v1/heartbeats/crm-agent")
    for path in (
        "/api/v1/heartbeats/",
        "/api/v1/heartbeats/crm-agent/x",
        "/api/v1/heartbeats/../alerts",
        "/api/v1/heartbeats/Operator",
    ):
        assert pattern.fullmatch(path) is None, path
    # Every other location is as it was
    without = re.sub(r"\n    # S-032: .*?\n    \}\n", "", gateway, flags=re.DOTALL)
    assert without == plain[GATEWAY]


# --- S-032-9: the rule under promtool -------------------------------------------


def test_s032_9_the_promtool_cases_expect_no_label_of_the_scrape_target() -> None:
    tests = yaml.safe_load(PROMTOOL_TESTS.read_text(encoding="utf-8"))

    assert tests["rule_files"] == ["cloudfall-rules.yaml"]
    # It evaluates as the stack's Prometheus does, and the rule waits that long
    assert tests["evaluation_interval"] == "1m"
    assert [item["name"] for item in tests["tests"]] == [
        "a watcher that stopped checking in",
        "a bridge whose series is absent",
    ]
    for case in tests["tests"]:
        # The input series carries the scrape job's target labels
        for series in case["input_series"]:
            assert all(
                f'{label}="' in series["series"] for label in TARGET_LABELS
            ), series
        # And every alert expected carries the rule's labels and none of them
        for check in case["alert_rule_test"]:
            assert check["alertname"] == "cloudfall_heartbeat_missed"
            for expected in check.get("exp_alerts", []):
                assert expected["exp_labels"] == _labels("operator", "critical")
    stopped, absent = tests["tests"]
    fired = [
        (check["eval_time"], bool(check.get("exp_alerts")))
        for check in stopped["alert_rule_test"]
    ]
    # Checked in at 570 s: nothing at 930 s, the alert at 990 s (past 900 and
    # one interval), and resolved once operator checks in again at 30m
    assert fired == [
        ("24m", False),
        ("25m", False),
        ("26m", True),
        ("29m", True),
        ("31m", False),
    ]
    assert stopped["input_series"][0]["values"] == "0+60x9 570x19 1800x10"
    assert [
        (check["eval_time"], bool(check.get("exp_alerts")))
        for check in absent["alert_rule_test"]
    ] == [("24m", False), ("28m", True)]


@requires_promtool
def test_s032_9_promtool_passes_its_cases_on_the_rendered_rule(
    heartbeats: dict[str, str], tmp_path: Path
) -> None:
    promtool = shutil.which("promtool")
    assert promtool is not None
    directory = tmp_path / "promtool"
    directory.mkdir()
    (directory / "cloudfall-rules.yaml").write_text(heartbeats[RULES], encoding="utf-8")
    shutil.copy(PROMTOOL_TESTS, directory)

    for arguments in (
        ["check", "rules", "cloudfall-rules.yaml"],
        ["test", "rules", PROMTOOL_TESTS.name],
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
