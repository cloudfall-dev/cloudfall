"""The source-restricted inbound rules a server's firewall opens.

The engine renders them into the host's ruleset and the audit expects them
in the observed nftables table, so both read them here and can't drift
apart (#790).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from cloudfall.clickhouse_access import (
    client_access_rules_for_server as clickhouse_client_access_rules_for_server,
)
from cloudfall.clickhouse_cluster import (
    cluster_rules_for_server as clickhouse_cluster_rules_for_server,
)
from cloudfall.elasticsearch_cluster import transport_rules_for_server
from cloudfall.inventory import (
    firewall_rules_for_server,
    logging_gateway_rules_for_server,
    remote_access_rules_for_server,
)
from cloudfall.mariadb_replication import replication_rules_for_server
from cloudfall.rabbitmq_access import client_access_rules_for_server
from cloudfall.rabbitmq_cluster import cluster_rules_for_server

if TYPE_CHECKING:
    from cloudfall.inventory import (
        FirewallRequirement,
        PlatformInventory,
        ServerInventory,
        SourceRestrictedFirewallRule,
    )


@dataclass(frozen=True, slots=True)
class HostFirewallRules:
    """Each set of source-restricted rules a server opens, by what opens it."""

    remote_access: tuple[SourceRestrictedFirewallRule, ...]
    """A service's ``remoteAccess`` (S-012, S-019)."""
    gateway: tuple[SourceRestrictedFirewallRule, ...]
    """The logging gateway's port, to its remote collectors (S-011)."""
    transport: tuple[SourceRestrictedFirewallRule, ...]
    """An Elasticsearch cluster's transport, to the other nodes (S-012)."""
    replication: tuple[SourceRestrictedFirewallRule, ...]
    """A MariaDB primary's port, to its replicas' servers (S-019)."""
    rabbitmq_clients: tuple[SourceRestrictedFirewallRule, ...]
    """A RabbitMQ node's TLS client port, to its ``clientAccess`` (S-023)."""
    rabbitmq_cluster: tuple[SourceRestrictedFirewallRule, ...]
    """A RabbitMQ cluster's ports, to the other nodes (S-023)."""
    clickhouse_clients: tuple[SourceRestrictedFirewallRule, ...]
    """A ClickHouse replica's two TLS client ports, one rule over both, to
    its ``clientAccess`` (S-022-20)."""
    clickhouse_cluster: tuple[SourceRestrictedFirewallRule, ...]
    """A ClickHouse pair's replication, Keeper client and Raft ports, each
    to the servers that use it (S-022)."""

    @property
    def all(self) -> tuple[SourceRestrictedFirewallRule, ...]:
        """Return every rule, in the order the ruleset holds them."""
        return (
            *self.remote_access,
            *self.gateway,
            *self.transport,
            *self.replication,
            *self.rabbitmq_clients,
            *self.rabbitmq_cluster,
            *self.clickhouse_clients,
            *self.clickhouse_cluster,
        )


def host_firewall_rules(
    server: ServerInventory,
    firewall: FirewallRequirement | None,
    inventory: PlatformInventory,
) -> HostFirewallRules:
    """Return the source-restricted rules ``server`` opens under ``firewall``.

    Without a firewall the gateway opens nothing: its rule only narrows a
    port the firewall doesn't already open to everyone.
    """
    gateway: tuple[SourceRestrictedFirewallRule, ...] = ()
    if firewall is not None:
        gateway = logging_gateway_rules_for_server(
            server,
            inventory.servers,
            inventory.logging_stacks,
            frozenset(
                (rule.port.value, rule.protocol)
                for rule in firewall_rules_for_server(firewall, server.ssh_port)
            ),
        )
    return HostFirewallRules(
        remote_access=remote_access_rules_for_server(server, inventory.services),
        gateway=gateway,
        transport=transport_rules_for_server(
            server, inventory.servers, inventory.services
        ),
        replication=replication_rules_for_server(
            server, inventory.servers, inventory.services
        ),
        rabbitmq_clients=client_access_rules_for_server(server, inventory.services),
        rabbitmq_cluster=cluster_rules_for_server(
            server, inventory.servers, inventory.services
        ),
        clickhouse_clients=clickhouse_client_access_rules_for_server(
            server, inventory.services
        ),
        clickhouse_cluster=clickhouse_cluster_rules_for_server(
            server, inventory.servers, inventory.services
        ),
    )
