"""Accept rules the nftables reader can't map to a declared endpoint (#872).

An accept rule in the managed input chain whose port match is a range or a
named set, one that matches a source but no port, one with no match at
all, or one matching anything else but a port (#890) opens ports a
declaration never names: each must read as drift. The rules the firewall
role renders by itself must not.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import cast

import pytest
from cloudfall.audit import AuditCheck, AuditStatus, audit_inventory
from cloudfall.inventory import PlatformInventory
from cloudfall.observation import load_observations
from cloudfall.validation import validate_config

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
EXAMPLES = ROOT / "config" / "examples"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"


def _match(left: dict[str, object], right: object, op: str = "==") -> dict[str, object]:
    return {"match": {"op": op, "left": left, "right": right}}


def _dport(right: object, protocol: str = "tcp") -> dict[str, object]:
    return _match({"payload": {"protocol": protocol, "field": "dport"}}, right)


def _saddr(right: object) -> dict[str, object]:
    return _match({"payload": {"protocol": "ip", "field": "saddr"}}, right)


def _rule(handle: int, *expressions: dict[str, object]) -> dict[str, object]:
    return {
        "rule": {
            "family": "inet",
            "table": "cloudfall",
            "chain": "input",
            "handle": handle,
            "expr": [*expressions, {"accept": None}],
        }
    }


BASELINE = [
    _rule(20, _match({"meta": {"key": "iif"}}, "lo")),
    _rule(21, _match({"ct": {"key": "state"}}, ["established", "related"], "in")),
    _rule(22, _match({"payload": {"protocol": "ip", "field": "protocol"}}, "icmp")),
    _rule(23, _match({"meta": {"key": "l4proto"}}, "ipv6-icmp")),
]
"""The accept rules ``nftables.conf.j2`` renders before the declared ports."""


def _allowed(tmp_path: Path, rules: list[dict[str, object]]) -> AuditCheck:
    observations = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observations)
    h1 = observations / "h1.json"
    content = json.loads(h1.read_text(encoding="utf-8"))
    table = json.loads(content["spec"]["firewall"]["managedTableJson"])
    table["nftables"].extend(rules)
    content["spec"]["firewall"]["managedTableJson"] = json.dumps(table)
    h1.write_text(json.dumps(content), encoding="utf-8")
    inventory = PlatformInventory.from_state(validate_config(EXAMPLES, SCHEMAS))
    report = audit_inventory(inventory, load_observations(observations, SCHEMAS))
    server = next(item for item in report.servers if item.server_id == "h1")
    return next(c for c in server.checks if c.check == "firewall.allowedInbound")


def test_the_rules_the_role_renders_by_itself_stay_compliant(tmp_path: Path) -> None:
    allowed = _allowed(tmp_path, BASELINE)

    assert allowed.status is AuditStatus.COMPLIANT


def test_the_compliant_fixture_holds_the_rules_the_role_renders_by_itself() -> None:
    content = json.loads((COMPLIANT / "h1.json").read_text(encoding="utf-8"))
    table = json.loads(content["spec"]["firewall"]["managedTableJson"])
    held = [entry["rule"]["expr"] for entry in table["nftables"] if "rule" in entry]

    for rule in BASELINE:
        assert cast("dict[str, dict[str, object]]", rule)["rule"]["expr"] in held


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param(_rule(30, _dport({"range": [8000, 8100]})), id="a port range"),
        pytest.param(_rule(30, _dport("@web")), id="a named set"),
        pytest.param(_rule(30, _dport(right=True)), id="a boolean port"),
        pytest.param(_rule(30, _dport(22, "th")), id="a transport header port"),
        pytest.param(_rule(30, _saddr("198.51.100.7")), id="a source and no port"),
        pytest.param(
            _rule(30, _saddr({"set": ["198.51.100.7", "198.51.100.8"]})),
            id="a source set and no port",
        ),
        pytest.param(_rule(30), id="no match at all"),
        pytest.param(
            _rule(30, _match({"meta": {"key": "l4proto"}}, "tcp")),
            id="meta l4proto tcp",
        ),
        pytest.param(
            _rule(
                30, _match({"payload": {"protocol": "ip", "field": "protocol"}}, "tcp")
            ),
            id="ip protocol tcp",
        ),
        pytest.param(
            _rule(30, _match({"ct": {"key": "state"}}, "new", "in")),
            id="ct state new",
        ),
        pytest.param(
            _rule(30, _match({"meta": {"key": "iifname"}}, "eth0")),
            id="iifname eth0",
        ),
    ],
)
def test_an_accept_rule_the_reader_cannot_map_is_drift(
    tmp_path: Path, rule: dict[str, object]
) -> None:
    allowed = _allowed(tmp_path, [*BASELINE, rule])

    assert allowed.status is AuditStatus.DRIFT
    observed = cast("list[str]", allowed.observed)
    desired = cast("list[str]", allowed.desired)
    assert len(observed) == len(desired) + 1
    assert set(desired) < set(observed)
