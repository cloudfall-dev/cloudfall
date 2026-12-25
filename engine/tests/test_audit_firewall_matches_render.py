"""Audit expects the inbound rules the engine renders (#790).

Right after a clean converge, each host's managed nftables table holds
exactly the ``allowedInbound`` rules the inventory rendered. The audit reads
that table back, so it must find no drift in it.
"""

from __future__ import annotations

import json
from ipaddress import ip_network
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
from cloudfall.audit import audit_inventory
from cloudfall.inventory import PlatformInventory
from cloudfall.observation import load_observations
from cloudfall.validation import validate_config
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from elasticsearch_project import (
    SCHEMAS,
    SNAPSHOT_REPOSITORY,
    elasticsearch_service,
)
from elasticsearch_project import write_project as write_elasticsearch_project
from mariadb_project import mariadb_service
from mariadb_project import write_project as write_mariadb_project

if TYPE_CHECKING:
    from collections.abc import Callable

ROOT = Path(__file__).parents[2]
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"


def _elasticsearch_cluster(directory: Path) -> Path:
    return write_elasticsearch_project(
        directory,
        elasticsearch_service(
            nodes=["h1", "h2"], snapshotRepository=SNAPSHOT_REPOSITORY
        ),
        servers=("h1", "h2"),
    )


def _mariadb_remote_access(directory: Path) -> Path:
    return write_mariadb_project(
        directory,
        mariadb_service(
            remoteAccess={
                "listenAddress": "10.0.0.2",
                "allowedSources": ["10.0.0.0/24"],
            }
        ),
    )


def _nft_rule(rule: dict[str, Any], source: str | None) -> dict[str, object]:
    expression: list[dict[str, object]] = []
    if source is not None:
        network = ip_network(source)
        expression.append(
            {
                "match": {
                    "op": "==",
                    "left": {
                        "payload": {
                            "protocol": "ip" if network.version == 4 else "ip6",
                            "field": "saddr",
                        }
                    },
                    "right": {
                        "prefix": {
                            "addr": str(network.network_address),
                            "len": network.prefixlen,
                        }
                    },
                }
            }
        )
    expression.extend(
        [
            {
                "match": {
                    "op": "==",
                    "left": {
                        "payload": {"protocol": rule["protocol"], "field": "dport"}
                    },
                    "right": rule["port"],
                }
            },
            {"accept": None},
        ]
    )
    return {
        "rule": {
            "family": "inet",
            "table": "cloudfall",
            "chain": "input",
            "expr": expression,
        }
    }


def _nft_table(allowed_inbound: list[dict[str, Any]]) -> str:
    """Return the managed table a host holds after applying ``allowed_inbound``."""
    rules = [
        _nft_rule(rule, source)
        for rule in allowed_inbound
        for source in rule.get("sources", [None])
    ]
    return json.dumps(
        {
            "nftables": [
                {"table": {"family": "inet", "name": "cloudfall"}},
                {
                    "chain": {
                        "family": "inet",
                        "table": "cloudfall",
                        "name": "input",
                        "policy": "drop",
                    }
                },
                *rules,
            ]
        }
    )


@pytest.mark.parametrize(
    "write",
    [_elasticsearch_cluster, _mariadb_remote_access],
    ids=["elasticsearch-cluster", "mariadb-remote-access"],
)
def test_a_clean_render_audits_its_inbound_rules_as_compliant(
    tmp_path: Path, write: Callable[[Path], Path]
) -> None:
    project = write(tmp_path / "project")
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    rendered = cast("dict[str, Any]", render_ansible_inventory(inventory))
    hosts = cast(
        "dict[str, dict[str, Any]]",
        rendered["all"]["children"]["cloudfall_servers"]["hosts"],
    )
    observed = tmp_path / "observed"
    observed.mkdir()
    for name, host in hosts.items():
        document = json.loads((COMPLIANT / f"{name}.json").read_text(encoding="utf-8"))
        document["spec"]["firewall"]["managedTableJson"] = _nft_table(
            host["cloudfall_firewall"]["allowedInbound"]
        )
        (observed / f"{name}.json").write_text(json.dumps(document), encoding="utf-8")

    report = audit_inventory(inventory, load_observations(observed, SCHEMAS))

    statuses = {
        server.server_id: next(
            check for check in server.checks if check.check == "firewall.allowedInbound"
        )
        for server in report.servers
    }
    assert set(statuses) == set(hosts)
    for check in statuses.values():
        assert check.status.value == "compliant", (check.desired, check.observed)
