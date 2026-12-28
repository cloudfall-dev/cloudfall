"""ClickHouse metrics: each replica's endpoint and the dashboard (S-022-22, #581).

The role's metrics file is rendered from its template with Ansible's own
templating and read back as ClickHouse reads XML; the services dashboard is
read as shipped. That ClickHouse 26.8 opens the endpoint on loopback alone,
and what Alloy reads there, needs a live host and is listed in the pull
request as unverified.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template

if TYPE_CHECKING:
    from types import ModuleType

ROOT = Path(__file__).parents[2]
ROLES = ROOT / "engine" / "ansible" / "roles"
ROLE = ROLES / "cloudfall_clickhouse"
COLLECTOR = ROLES / "cloudfall_logging_collector"
DASHBOARDS = ROLES / "cloudfall_logging_backend" / "files" / "dashboards"
SERVICES_DASHBOARD = DASHBOARDS / "cloudfall-services.json"
METRICS_FILE = "94-cloudfall-metrics.xml"
SELECT = 'environment="$environment", service=~"$service"'


def _yaml(path: Path) -> Any:  # noqa: ANN401 - a YAML document of any shape.
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _trusted(value: object) -> object:
    """Trust the role's own defaults as templates, as Ansible trusts a role's files."""
    if isinstance(value, str):
        return trust_as_template(value)
    if isinstance(value, dict):
        return {key: _trusted(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_trusted(item) for item in value]
    return value


def _service(*, metrics: bool = True, **clickhouse: object) -> dict[str, object]:
    service: dict[str, object] = {
        "id": "clickhouse-main",
        "serviceKind": "clickhouse",
        "environment": "production",
        "server": "h1",
        "bind": {"address": "127.0.0.1", "port": 9000},
        "clickhouse": {
            "version": "26.8.37.168",
            "maxServerMemoryMb": 4096,
            "replicas": ["h1"],
            "keeper": {"servers": ["h1"]},
            "databases": [],
            **clickhouse,
        },
    }
    if metrics:
        service["metrics"] = {"enabled": True}
    return service


def _variables(service: dict[str, object]) -> dict[str, object]:
    return {
        **cast("dict[str, object]", _trusted(_yaml(ROLE / "defaults" / "main.yml"))),
        "ansible_check_mode": False,
        "cloudfall_server_id": "h1",
        "cloudfall_clickhouse_service": service,
    }


def _template(expression: str, variables: dict[str, object]) -> object:
    templar = Templar(loader=DataLoader(), variables=variables)
    return templar.template(trust_as_template(expression))


def _xml(name: str, variables: dict[str, object]) -> ET.Element:
    text = (ROLE / "templates" / f"{name}.j2").read_text(encoding="utf-8")
    return ET.fromstring(str(_template(text, variables)))  # noqa: S314 - the role's own file


def _texts(root: ET.Element, path: str) -> list[str]:
    return [str(item.text) for item in root.findall(path)]


def _filters() -> ModuleType:
    path = ROLE / "filter_plugins" / "clickhouse_accounts.py"
    spec = importlib.util.spec_from_file_location("clickhouse_accounts", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# proves: S-022-22
def test_s022_22_each_replica_serves_its_metrics_on_loopback_alone() -> None:
    for service in (
        _service(),
        _service(
            replicas=["h1", "h2"],
            keeper={"servers": ["h1", "h2", "h3"]},
            clientAccess={"allowedSources": ["10.0.0.0/24"]},
        ),
    ):
        metrics = _xml(METRICS_FILE, _variables(service))

        # A listener of its own, bound to loopback whatever listen_host names
        (endpoint,) = metrics.findall("protocols/prometheus")
        assert _texts(endpoint, "type") == ["prometheus"]
        assert _texts(endpoint, "host") == ["127.0.0.1"]
        assert _texts(endpoint, "port") == ["9363"]
        # No port of the prometheus section: that listener would open on
        # every listen_host, the server's IPv4 among them
        assert metrics.findall("prometheus/port") == []
        assert _texts(metrics, "prometheus/endpoint") == ["/metrics"]
        for kind in ("metrics", "events", "asynchronous_metrics"):
            assert _texts(metrics, f"prometheus/{kind}") == ["true"]


# proves: S-022-22
def test_s022_22_the_endpoint_is_the_one_the_collector_scrapes() -> None:
    role = _yaml(ROLE / "defaults" / "main.yml")
    collector = _yaml(COLLECTOR / "defaults" / "main.yml")

    assert (
        role["cloudfall_clickhouse_metrics_port"]
        == collector["cloudfall_logging_collector_clickhouse_metrics_port"]
        == 9363
    )
    assert (
        role["cloudfall_clickhouse_metrics_path"]
        == collector["cloudfall_logging_collector_clickhouse_metrics_path"]
    )


# proves: S-022-22
def test_s022_22_no_endpoint_without_metrics() -> None:
    metrics = _xml(METRICS_FILE, _variables(_service(metrics=False)))

    assert list(metrics) == []


def test_the_endpoint_is_a_managed_file_that_restarts_the_server() -> None:
    defaults = _yaml(ROLE / "defaults" / "main.yml")
    managed = cast("list[str]", defaults["cloudfall_clickhouse_managed_config_files"])

    assert METRICS_FILE in managed
    # The files sort as the role installs them, after the operator's own
    assert managed == sorted(managed)
    tasks = cast("list[dict[str, Any]]", _yaml(ROLE / "tasks" / "main.yml"))
    (install,) = (
        task for task in tasks if task["name"] == "Install the managed server settings"
    )
    assert "cloudfall_clickhouse_managed_config_files" in install["loop"]
    assert install["notify"] == "Restart ClickHouse"


# proves: S-022-3
def test_the_loopback_endpoint_passes_the_roles_listener_check() -> None:
    server = 'users:(("clickhouse-serv",pid=9,fd=1))'
    sockets = "\n".join(
        f"LISTEN 0 4096 127.0.0.1:{port} 0.0.0.0:* {server}"
        for port in (9000, 8123, 9181, 9234, 9363)
    )
    filters = _filters()

    assert filters.public_listeners(sockets) == []
    exposed = f"{sockets}\nLISTEN 0 4096 0.0.0.0:9363 0.0.0.0:* {server}"
    assert filters.public_listeners(exposed) == ["0.0.0.0:9363 clickhouse-serv"]


def test_the_third_voter_opens_no_metrics_listener() -> None:
    # Keeper alone opens every port of its own on each listen_host, the
    # voter's IPv4: it has no listener bound to loopback alone, so it serves
    # no metrics endpoint
    service = _service(replicas=["h1", "h2"], keeper={"servers": ["h1", "h2", "h3"]})
    variables = {
        **_variables(service),
        "cloudfall_server_id": "h3",
        "cloudfall_clickhouse_cluster": {
            "clickhouse-main": {"address": "10.0.0.13", "keeperPort": 9281}
        },
    }

    voter = _xml("90-cloudfall-voter.xml", variables)

    assert voter.findall("prometheus") == []
    assert voter.findall(".//prometheus") == []


def _panels() -> dict[str, dict[str, Any]]:
    dashboard = json.loads(SERVICES_DASHBOARD.read_text(encoding="utf-8"))
    return {panel["title"]: panel for panel in dashboard["panels"]}


# proves: S-022-22
def test_s022_22_the_services_dashboard_shows_each_replicas_delay_and_the_quorum() -> (
    None
):
    panels = _panels()

    delay = panels["ClickHouse replication delay"]
    (target,) = delay["targets"]
    # One series per replica: the collector labels each with its server
    assert target["expr"] == (
        "max by (service, server) (ClickHouseAsyncMetrics_ReplicasMaxAbsoluteDelay"
        f"{{{SELECT}}})"
    )
    assert delay["fieldConfig"]["defaults"]["unit"] == "s"
    quorum = panels["ClickHouse Keeper quorum"]
    (target,) = quorum["targets"]
    assert target["expr"] == (
        f"max by (service) (ClickHouseMetrics_ZooKeeperSession{{{SELECT}}})"
    )
    assert quorum["type"] == "stat"
    assert {"ClickHouse read-only tables", "ClickHouse memory"} <= set(panels)
    dashboard = json.loads(SERVICES_DASHBOARD.read_text(encoding="utf-8"))
    (variable,) = (
        item for item in dashboard["templating"]["list"] if item["name"] == "service"
    )
    assert "ClickHouseMetrics_ZooKeeperSession" in variable["definition"]
