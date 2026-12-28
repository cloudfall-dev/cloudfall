"""ClickHouse metrics: the collector's scrape (S-022-22, #581).

The collector configuration of each server is rendered with the template
Ansible uses from the services the rendered inventory hands that server.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import yaml
from clickhouse_project import SCHEMAS, clickhouse_service, write_project
from cloudfall.ansible_data import unmarked
from cloudfall.inventory import PlatformInventory
from cloudfall.validation import validate_config
from cloudfall_engine.cli import main
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).parents[2]
EXAMPLES = ROOT / "config" / "examples"
ROLES = ROOT / "engine" / "ansible" / "roles"
COLLECTOR = ROLES / "cloudfall_logging_collector"


def _services_by_host(project: Path, output: Path) -> dict[str, list[dict[str, Any]]]:
    """Return each server's ``cloudfall_services`` as the rendered inventory has it."""
    exit_code = main(
        [
            "inventory",
            "render",
            "--project",
            str(project),
            "--schemas",
            str(SCHEMAS),
            "--output",
            str(output),
        ]
    )
    assert exit_code == 0
    document = json.loads(output.read_text(encoding="utf-8"), object_hook=unmarked)
    hosts = document["all"]["children"]["cloudfall_servers"]["hosts"]
    return {
        host: cast("list[dict[str, Any]]", variables["cloudfall_services"])
        for host, variables in hosts.items()
    }


def _collector(services: list[dict[str, Any]], server: str) -> str:
    """Render the collector configuration of ``server`` as the role writes it."""
    environment = Environment(
        loader=FileSystemLoader(COLLECTOR / "templates"),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - configuration files are not HTML.
        keep_trailing_newline=True,
    )
    stack = PlatformInventory.from_state(
        validate_config(EXAMPLES, SCHEMAS)
    ).logging_stacks[0]
    context = {
        **yaml.safe_load((COLLECTOR / "defaults" / "main.yml").read_text("utf-8")),
        "cloudfall_logging_collector_stack": stack.as_dict(),
        "cloudfall_server_id": server,
        "cloudfall_services": services,
    }
    return environment.get_template("config.alloy.j2").render(**context)


def _scrape(rendered: str) -> str:
    """Return the body of the ClickHouse service's scrape."""
    return rendered.split('prometheus.scrape "clickhouse_main" {', 1)[1].split(
        "\n}\n", 1
    )[0]


# proves: S-022-22
def test_s022_22_each_replica_and_the_third_voter_scrape_their_endpoint(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", clickhouse_service())
    services = _services_by_host(project, tmp_path / "inventory.json")

    for server in ("h1", "h2", "h3"):
        rendered = _collector(services[server], server)

        assert rendered.count('prometheus.scrape "clickhouse_main"') == 1, server
        scrape = _scrape(rendered)
        assert 'targets         = [{"__address__" = "127.0.0.1:9363"}]' in scrape
        assert 'metrics_path    = "/metrics"' in scrape
        assert (
            "forward_to      = [prometheus.relabel.clickhouse_main.receiver]" in scrape
        )
        relabel = rendered.split('prometheus.relabel "clickhouse_main" {', 1)[1]
        relabel = relabel.split("\n}\n", 1)[0]
        assert 'target_label = "service"' in relabel
        assert 'replacement  = "clickhouse-main"' in relabel
        # ClickHouse serves its own endpoint: no exporter runs beside it
        assert "prometheus.exporter.clickhouse" not in rendered


# proves: S-022-22
def test_s022_22_no_scrape_without_metrics(tmp_path: Path) -> None:
    service = clickhouse_service()
    spec = cast("dict[str, object]", service["spec"])
    del spec["metrics"]
    project = write_project(tmp_path / "project", service)
    services = _services_by_host(project, tmp_path / "inventory.json")

    for server in ("h1", "h2", "h3"):
        rendered = _collector(services[server], server)

        assert "clickhouse_main" not in rendered
        assert "9363" not in rendered


def test_a_server_outside_the_service_does_not_scrape_it(tmp_path: Path) -> None:
    one = clickhouse_service(replicas=["h1"], keeper=None, clientAccess=None)
    project = write_project(tmp_path / "project", one)
    services = _services_by_host(project, tmp_path / "inventory.json")

    assert _collector(services["h1"], "h1").count('prometheus.scrape "clickhouse_main"')
    for server in ("h2", "h3"):
        assert "clickhouse_main" not in _collector(services[server], server)
