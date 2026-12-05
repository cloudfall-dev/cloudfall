"""S-029-10, S-029-11: the proving-run record carries what the live host showed."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[2]
RECORD = ROOT / "docs" / "proving-runs" / "2026-12-05-debian-container-s029.md"
ALERT_ROW = re.compile(
    r"^ *\| `(?P<alert>\w+)` \| (?P<starts_at>\S+) \| `(?P<application>[a-z0-9-]+)` "
    r"\| `(?P<measure>[a-z0-9-]+)` \| `(?P<kind>\w+)` \| `(?P<severity>\w+)` \|$",
    re.MULTILINE,
)


def _record() -> str:
    return RECORD.read_text(encoding="utf-8")


def _declared() -> dict[str, dict[str, object]]:
    """Return the resources the record's YAML block declares, by kind and id."""
    block = _record().split("```yaml\n", 1)[1].split("```\n", 1)[0]
    documents = [document for document in yaml.safe_load_all(block) if document]
    return {
        f"{document['kind']}/{document['metadata']['id']}": document["spec"]
        for document in documents
    }


def _section(title: str) -> str:
    return _record().split(f"## {title}\n", 1)[1].split("\n## ", 1)[0]


def test_s029_10_the_record_shows_the_series_and_the_lines_from_the_host() -> None:
    results = _section("Results")

    series = re.search(r"`http_requests_total` with\s+`\{([^}]*)\} \d+`", results)
    assert series is not None
    labels = dict(
        pair.split("=", 1) for pair in series.group(1).replace(" ", "").split(",")
    )
    assert {key: labels[key] for key in ("application", "component")} == {
        "application": '"probe"',
        "component": '"probe-web"',
    }
    assert {"environment", "server"} <= labels.keys()
    assert (
        '`{application="probe", component="probe-web"} | error_class="PaymentDeclined"`'
        in results
    )
    flat = " ".join(results.split())
    assert "no `error_class` among them" in flat
    assert (
        "with `unit`, `server`, `environment`, `source` and `job`, and no "
        "`application`, `component` or `error_class`"
    ) in flat


def test_s029_11_the_record_shows_both_rules_firing_with_their_labels() -> None:
    declared = _declared()
    telemetry = declared["Application/probe"]["telemetry"]
    assert isinstance(telemetry, dict)
    assert telemetry["metrics"]["prometheus"]
    assert telemetry["logs"]
    rules = {
        rule_id.removeprefix("AlertRule/").replace("-", "_"): spec
        for rule_id, spec in declared.items()
        if rule_id.startswith("AlertRule/")
    }
    assert {
        (rule.get("source", "metrics"), rule["measure"], rule["kind"])
        for rule in rules.values()
    } == {("metrics", "request-errors", "symptom"), ("logs", "error-class", "cause")}

    fired = {row["alert"]: row for row in ALERT_ROW.finditer(_section("Results"))}

    assert fired.keys() == rules.keys()
    for name, row in fired.items():
        rule = rules[name]
        datetime.fromisoformat(row["starts_at"])
        assert (row["application"], row["measure"], row["kind"], row["severity"]) == (
            rule["application"],
            rule["measure"],
            rule["kind"],
            rule["severity"],
        )
