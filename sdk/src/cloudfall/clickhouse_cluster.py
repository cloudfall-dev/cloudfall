"""Where the servers of a ClickHouse pair meet each other (S-022).

A service of one replica keeps everything on loopback. A service of two
replicas and three Keeper voters meets on each server's IPv4, from its
``network`` or an IP ``address``: the replicas fetch parts from each other on
the replication port, every replica reaches each voter's Keeper client port,
and the voters run Raft between them. The firewall admits each port from the
servers that use it only, and every connection runs TLS with the server's
certificate from the project CA, verified against that CA by the side that
connects.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cloudfall.domain import AbsolutePath, IpNetworkCidr, NetworkProtocol, TcpPort
from cloudfall.elasticsearch_cluster import transport_address
from cloudfall.inventory import SourceRestrictedFirewallRule, server_source_networks

if TYPE_CHECKING:
    from ipaddress import IPv4Address

    from cloudfall.domain import ResourceId
    from cloudfall.inventory import ServerInventory, ServiceInventory

REPLICATION_PORT = TcpPort(9010)
"""Replication over TLS: a replica fetches the parts it lacks from the other."""
KEEPER_CLIENT_PORT = TcpPort(9281)
"""Keeper's client port over TLS, which every replica reaches on each voter."""
RAFT_PORT = TcpPort(9234)
"""The port the Keeper voters run Raft on, over TLS."""
CERTIFICATE_DIRECTORY = "/etc/cloudfall/clickhouse"
CERTIFICATE_PATH = AbsolutePath(f"{CERTIFICATE_DIRECTORY}/node.crt")
KEY_PATH = AbsolutePath(f"{CERTIFICATE_DIRECTORY}/node.key")
CA_PATH = AbsolutePath(f"{CERTIFICATE_DIRECTORY}/ca.crt")
INTERSERVER_USER = "cloudfall_interserver"
"""The user a replica presents to the other on the replication port.

It takes the reserved prefix, so no declared owner can be named so.
"""
CLUSTER_VARIABLE = "cloudfall_clickhouse_cluster"
"""The host variable naming, by service id, how a server of a pair meets the others."""


def is_pair(service: ServiceInventory) -> bool:
    """Return whether the service's servers leave loopback to meet each other."""
    return service.clickhouse is not None and len(service.clickhouse.replicas) > 1


def _address(service: ServiceInventory, server: ServerInventory) -> IPv4Address:
    address = transport_address(server)
    if address is None:
        message = (
            f"server {server.resource_id.value} of ClickHouse service "
            f"{service.resource_id.value} has no IPv4 the other servers reach"
        )
        raise ValueError(message)
    return address


def _servers(
    service: ServiceInventory, servers: tuple[ServerInventory, ...]
) -> tuple[tuple[ServerInventory, ...], tuple[ServerInventory, ...]]:
    """Return the pair's replicas and voters in declared order, or none for one replica.

    Validation refuses a server of a pair without an IPv4
    (``service_clickhouse_server_unaddressed``).
    """
    if not is_pair(service) or service.clickhouse is None:
        return (), ()
    by_id = {server.resource_id: server for server in servers}
    return (
        tuple(by_id[item] for item in service.clickhouse.replicas),
        tuple(by_id[item] for item in service.clickhouse.keeper_servers),
    )


def _sources(
    members: tuple[ServerInventory, ...], server: ResourceId
) -> tuple[IpNetworkCidr, ...]:
    """Return the networks of ``members`` other than ``server``, each once.

    A server reaches its own ports over loopback, which the ruleset admits.
    """
    sources: list[IpNetworkCidr] = []
    for member in members:
        if member.resource_id == server:
            continue
        sources.extend(
            item for item in server_source_networks(member) if item not in sources
        )
    return tuple(sources)


def cluster_rules_for_server(
    server: ServerInventory,
    servers: tuple[ServerInventory, ...],
    services: tuple[ServiceInventory, ...],
) -> tuple[SourceRestrictedFirewallRule, ...]:
    """Return each port of a pair on ``server``, open to the servers that use it only.

    The replication port from the other replica, the Keeper client port from
    the replicas, and the Raft port from the other voters (S-022-9).
    """
    rules: list[SourceRestrictedFirewallRule] = []
    for service in services:
        replicas, voters = _servers(service, servers)
        here = server.resource_id
        name = service.resource_id.value
        if here in {item.resource_id for item in replicas}:
            rules.append(
                SourceRestrictedFirewallRule(
                    port=REPLICATION_PORT,
                    protocol=NetworkProtocol.TCP,
                    sources=_sources(replicas, here),
                    description=f"{name} replication",
                )
            )
        if here in {item.resource_id for item in voters}:
            rules.extend(
                SourceRestrictedFirewallRule(
                    port=port,
                    protocol=NetworkProtocol.TCP,
                    sources=_sources(members, here),
                    description=f"{name} {label}",
                )
                for port, members, label in (
                    (KEEPER_CLIENT_PORT, replicas, "Keeper client"),
                    (RAFT_PORT, voters, "Keeper Raft"),
                )
            )
    return tuple(rules)


def cluster_for_server(
    server: ServerInventory,
    servers: tuple[ServerInventory, ...],
    services: tuple[ServiceInventory, ...],
) -> dict[str, dict[str, object]]:
    """Return, by service id, the server's address, every voter, and its TLS files.

    ``voters`` holds each voter's Keeper id (its place in ``keeper.servers``,
    from 1; the role keeps the id a running voter has), server, hostname, IPv4
    and whether it is a replica; ``replica`` says whether this server holds
    the data or only votes.
    """
    found: dict[str, dict[str, object]] = {}
    for service in services:
        replicas, voters = _servers(service, servers)
        if server.resource_id not in {item.resource_id for item in voters}:
            continue
        replica_ids = {item.resource_id for item in replicas}
        found[service.resource_id.value] = {
            "address": str(_address(service, server)),
            "replica": server.resource_id in replica_ids,
            "voters": [
                {
                    "id": index,
                    "server": voter.resource_id.value,
                    "hostname": voter.hostname.value.removesuffix("."),
                    "address": str(_address(service, voter)),
                    "replica": voter.resource_id in replica_ids,
                }
                for index, voter in enumerate(voters, start=1)
            ],
            "replicationPort": REPLICATION_PORT.value,
            "keeperPort": KEEPER_CLIENT_PORT.value,
            "raftPort": RAFT_PORT.value,
            "interserverUser": INTERSERVER_USER,
            "certificatePath": CERTIFICATE_PATH.value,
            "keyPath": KEY_PATH.value,
            "caPath": CA_PATH.value,
        }
    return found
