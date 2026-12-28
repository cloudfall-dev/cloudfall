"""A cluster's home converges before each of its other members (#801).

A server can be the home of one cluster and a non-home member of another:
the other cluster's home runs before it, whatever the declared order.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from clickhouse_project import clickhouse_service
from cloudfall.inventory import PlatformInventory
from cloudfall.validation import validate_config
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from elasticsearch_project import SNAPSHOT_REPOSITORY, elasticsearch_service
from mariadb_project import (
    DATABASES,
    mariadb_service,
    primary_replication,
    replica_service,
)
from rabbitmq_project import SCHEMAS, rabbitmq_service, write_project

if TYPE_CHECKING:
    from pathlib import Path


def _hosts(project: Path) -> list[str]:
    rendered = render_ansible_inventory(
        PlatformInventory.from_state(validate_config(project, SCHEMAS))
    )
    all_group = rendered["all"]
    assert isinstance(all_group, dict)
    return list(all_group["children"]["cloudfall_servers"]["hosts"])


def _search(server: str, nodes: list[str]) -> dict[str, object]:
    return elasticsearch_service(
        server=server, nodes=nodes, snapshotRepository=SNAPSHOT_REPOSITORY
    )


def test_a_rabbitmq_home_runs_before_an_elasticsearch_home_in_its_cluster(
    tmp_path: Path,
) -> None:
    # h1 is the search cluster's home and a node of h2's RabbitMQ cluster
    project = write_project(
        tmp_path / "project",
        _search("h1", ["h1", "h3"]),
        rabbitmq_service(server="h2"),
    )

    assert _hosts(project) == ["h2", "h1", "h3"]


def test_a_mariadb_primary_runs_before_an_elasticsearch_home_replicating_it(
    tmp_path: Path,
) -> None:
    # h1 is the search cluster's home and holds a replica of h2's primary;
    # a server runs one MariaDB, so a primary can't replicate another
    project = write_project(
        tmp_path / "project",
        _search("h1", ["h1", "h3"]),
        mariadb_service(
            server="h2",
            databases=[DATABASES[1]],
            replication=primary_replication(server_id=2, listenAddress="203.0.113.12"),
        ),
        replica_service(server="h1", server_id=1),
    )

    assert _hosts(project) == ["h2", "h1", "h3"]


def test_a_clickhouse_home_runs_before_an_elasticsearch_home_in_its_pair(
    tmp_path: Path,
) -> None:
    # h1 is the search cluster's home and a replica of h2's ClickHouse pair
    project = write_project(
        tmp_path / "project",
        _search("h1", ["h1", "h3"]),
        clickhouse_service(server="h2"),
    )

    assert _hosts(project) == ["h2", "h1", "h3"]


def test_homes_without_overlap_keep_homes_first_in_declared_order(
    tmp_path: Path,
) -> None:
    project = write_project(tmp_path / "project", rabbitmq_service(server="h3"))

    assert _hosts(project) == ["h3", "h1", "h2"]


def test_homes_on_a_cycle_keep_declared_order(tmp_path: Path) -> None:
    # h1 homes search and replicates h2's pair, h2 homes the pair and searches
    project = write_project(
        tmp_path / "project",
        _search("h1", ["h1", "h2"]),
        clickhouse_service(server="h2"),
    )

    assert _hosts(project) == ["h1", "h2", "h3"]


def test_homes_on_a_cycle_still_run_before_a_server_outside_it(
    tmp_path: Path,
) -> None:
    # h1 homes search and replicates h2's primary, h2 holds the primary and
    # searches; h3 is in neither cluster, so it keeps its place after the homes
    project = write_project(
        tmp_path / "project",
        _search("h1", ["h1", "h2"]),
        mariadb_service(
            server="h2",
            databases=[DATABASES[1]],
            replication=primary_replication(server_id=2, listenAddress="203.0.113.12"),
        ),
        replica_service(server="h1", server_id=1),
    )

    assert _hosts(project) == ["h1", "h2", "h3"]


def test_a_home_off_a_cycle_still_waits_for_its_cluster_home(tmp_path: Path) -> None:
    # h2 and h3 home clusters of each other; h1, a MariaDB primary, is only a
    # node of h2's RabbitMQ cluster, so it still runs after h2
    project = write_project(
        tmp_path / "project",
        mariadb_service(
            server="h1",
            databases=[DATABASES[1]],
            replication=primary_replication(),
        ),
        rabbitmq_service(server="h2"),
        _search("h3", ["h3", "h2"]),
    )

    assert _hosts(project) == ["h2", "h1", "h3"]
