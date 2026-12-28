"""How clients outside a ClickHouse replica's server reach it: ``clientAccess`` (S-022).

Without ``clientAccess`` a replica answers clients on loopback only, in plain
text. With it, each replica also listens on its server's IPv4 over TLS alone,
the native protocol on 9440 and HTTP on 8443, with its certificate from the
project CA, and its firewall admits both from ``allowedSources`` only, in one
rule over the two ports; the plain ports stay on loopback, so a plain
connection from outside the host is refused.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cloudfall.domain import AbsolutePath, NetworkProtocol, TcpPort
from cloudfall.elasticsearch_cluster import transport_address
from cloudfall.inventory import SourceRestrictedFirewallRule

if TYPE_CHECKING:
    from cloudfall.inventory import ServerInventory, ServiceInventory

HTTPS_PORT = TcpPort(8443)
"""HTTP over TLS, which ``clientAccess`` opens on a replica's IPv4."""
NATIVE_TLS_PORT = TcpPort(9440)
"""The native protocol over TLS, which ``clientAccess`` opens on a replica's IPv4."""
CLIENT_TLS_PORTS = (HTTPS_PORT, NATIVE_TLS_PORT)
"""The two TLS client ports, ascending: the set the firewall rule admits."""
CERTIFICATE_DIRECTORY = "/etc/cloudfall/clickhouse"
CERTIFICATE_PATH = AbsolutePath(f"{CERTIFICATE_DIRECTORY}/node.crt")
KEY_PATH = AbsolutePath(f"{CERTIFICATE_DIRECTORY}/node.key")
CA_PATH = AbsolutePath(f"{CERTIFICATE_DIRECTORY}/ca.crt")
CLIENT_ACCESS_VARIABLE = "cloudfall_clickhouse_client_access"
"""The host variable naming, by service id, where a replica takes clients over TLS."""


def _is_replica(service: ServiceInventory, server: ServerInventory) -> bool:
    return (
        service.clickhouse is not None
        and server.resource_id in service.clickhouse.replicas
    )


def client_access_rules_for_server(
    server: ServerInventory, services: tuple[ServiceInventory, ...]
) -> tuple[SourceRestrictedFirewallRule, ...]:
    """Return the TLS client ports of each replica, open to ``allowedSources`` only."""
    rules: list[SourceRestrictedFirewallRule] = []
    for service in services:
        if not _is_replica(service, server) or service.clickhouse is None:
            continue
        sources = service.clickhouse.client_access
        if sources is None:
            continue
        if any(source.is_unrestricted for source in sources):
            message = (
                "clientAccess refuses a source of every address: "
                f"{service.resource_id.value}"
            )
            raise ValueError(message)
        rules.append(
            SourceRestrictedFirewallRule(
                port=CLIENT_TLS_PORTS[0],
                protocol=NetworkProtocol.TCP,
                sources=sources,
                description=f"{service.resource_id.value} clientAccess",
                ports=CLIENT_TLS_PORTS,
            )
        )
    return tuple(rules)


def client_access_for_server(
    server: ServerInventory, services: tuple[ServiceInventory, ...]
) -> dict[str, dict[str, object]]:
    """Return, by service id, the IPv4 and ports a replica takes clients at over TLS.

    Validation refuses a replica with ``clientAccess`` and no IPv4
    (``service_clickhouse_server_unaddressed``).
    """
    found: dict[str, dict[str, object]] = {}
    for service in services:
        if (
            not _is_replica(service, server)
            or service.clickhouse is None
            or service.clickhouse.client_access is None
        ):
            continue
        address = transport_address(server)
        if address is None:
            message = (
                f"replica {server.resource_id.value} of ClickHouse service "
                f"{service.resource_id.value} has no IPv4 for clientAccess"
            )
            raise ValueError(message)
        found[service.resource_id.value] = {
            "address": str(address),
            "nativePort": NATIVE_TLS_PORT.value,
            "httpsPort": HTTPS_PORT.value,
            "certificatePath": CERTIFICATE_PATH.value,
            "keyPath": KEY_PATH.value,
            "caPath": CA_PATH.value,
        }
    return found
