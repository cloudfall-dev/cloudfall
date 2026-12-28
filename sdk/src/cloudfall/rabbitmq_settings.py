"""What a RabbitMQ node's managed files hold, as audit compares them (S-023).

The ``cloudfall_rabbitmq`` role writes its managed settings to four files of
``/etc/rabbitmq/conf.d`` and owns ``/etc/rabbitmq/enabled_plugins``, which
names the Prometheus plugin and no other. Audit reads each node's files as
RabbitMQ reads them, one ``key = value`` per line with comments and blank
lines aside, and compares them with what the role renders for that node from
the same inventory; a test renders the role's templates and compares them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from cloudfall.domain import SystemdUnitName, TcpPort
from cloudfall.rabbitmq_access import client_access_for_server
from cloudfall.rabbitmq_cluster import DISTRIBUTION_PORT, cluster_for_server, node_name

if TYPE_CHECKING:
    from cloudfall.inventory import ServerInventory, ServiceInventory

SERVER_UNIT = SystemdUnitName("rabbitmq-server.service")
"""The unit of a node, which must be enabled and running."""
METRICS_PORT = TcpPort(15692)
"""Where the Prometheus plugin serves a node's metrics, on loopback only."""
METRICS_PATH = "/metrics/per-object"
"""The endpoint the collector scrapes: every queue's series, labelled by
``vhost`` and ``queue``, so the dashboard counts each quorum queue's members."""
PROMETHEUS_PLUGIN = "rabbitmq_prometheus"
"""The one plugin the role enables."""
DISK_FREE_LIMIT = "2GB"
"""Below it a node stops taking messages while there is room to drain."""
TARGET_GROUP_SIZE = 3
"""The quorum queue size continuous membership reconciliation grows toward."""
ENABLED_PLUGINS = "enabled_plugins"
"""The plugin list, relative to ``/etc/rabbitmq``."""
MANAGED_FILES = (
    "conf.d/90-cloudfall-listeners.conf",
    "conf.d/91-cloudfall-limits.conf",
    "conf.d/92-cloudfall-cluster.conf",
    "conf.d/93-cloudfall-metrics.conf",
)
"""The managed settings, relative to ``/etc/rabbitmq``, in the order RabbitMQ reads
them; files of the operator's own sort before them and are not compared."""
_PLUGINS_PATTERN = re.compile(r"\s*\[([a-z0-9_,\s]*)\]\s*\.\s*")


@dataclass(frozen=True, slots=True)
class RabbitmqNodeSettings:
    """What the role writes on one node of a RabbitMQ service."""

    service: ServiceInventory
    server: ServerInventory
    files: dict[str, dict[str, str]]
    """Each managed file's settings, by its path relative to ``/etc/rabbitmq``."""
    node_names: tuple[str, ...]
    """Every declared node's name, as ``rabbit@h1``, in declared order."""


def node_settings(
    service: ServiceInventory,
    server: ServerInventory,
    servers: tuple[ServerInventory, ...],
) -> RabbitmqNodeSettings:
    """Return what the role renders on ``server``, a node of ``service``."""
    rabbitmq = service.rabbitmq
    if rabbitmq is None or server.resource_id not in rabbitmq.nodes:
        message = (
            f"server {server.resource_id.value} is no node of RabbitMQ service "
            f"{service.resource_id.value}"
        )
        raise ValueError(message)
    by_id = {item.resource_id: item for item in servers}
    names = tuple(node_name(by_id[node]) for node in rabbitmq.nodes)
    cluster = cluster_for_server(server, servers, (service,)).get(
        service.resource_id.value
    )
    access = client_access_for_server(server, (service,)).get(service.resource_id.value)
    plain = f"{service.bind.address.value}:{service.bind.port.value}"
    listeners: dict[str, str] = {"listeners.tcp.default": plain}
    if access is None:
        listeners["listeners.ssl"] = "none"
    else:
        listeners |= {
            "listeners.ssl.default": f"{access['address']}:{access['port']}",
            "ssl_options.cacertfile": str(access["caPath"]),
            "ssl_options.certfile": str(access["certificatePath"]),
            "ssl_options.keyfile": str(access["keyPath"]),
            "ssl_options.verify": "verify_none",
            "ssl_options.fail_if_no_peer_cert": "false",
            "ssl_options.versions.1": "tlsv1.3",
            "ssl_options.versions.2": "tlsv1.2",
        }
    listeners |= {
        "distribution.listener.interface": (
            "127.0.0.1" if cluster is None else str(cluster["address"])
        ),
        "distribution.listener.port_range.min": str(DISTRIBUTION_PORT.value),
        "distribution.listener.port_range.max": str(DISTRIBUTION_PORT.value),
    }
    members = {
        f"cluster_formation.classic_config.nodes.{index}": name
        for index, name in enumerate(names, start=1)
    }
    files = {
        MANAGED_FILES[0]: listeners,
        MANAGED_FILES[1]: {
            "vm_memory_high_watermark.absolute": (
                f"{rabbitmq.memory_high_watermark_mb.value}MiB"
            ),
            "disk_free_limit.absolute": DISK_FREE_LIMIT,
        },
        MANAGED_FILES[2]: {
            "cluster_formation.peer_discovery_backend": "classic_config",
            **members,
            "quorum_queue.continuous_membership_reconciliation.enabled": "true",
            "quorum_queue.continuous_membership_reconciliation.target_group_size": (
                str(TARGET_GROUP_SIZE)
            ),
        },
        MANAGED_FILES[3]: {
            "prometheus.tcp.ip": "127.0.0.1",
            "prometheus.tcp.port": str(METRICS_PORT.value),
        },
    }
    return RabbitmqNodeSettings(
        service=service, server=server, files=files, node_names=names
    )


def parse_settings(content: str) -> dict[str, str] | None:
    """Read a ``conf.d`` file as RabbitMQ does; ``None`` for a line it would refuse.

    A later line wins over an earlier one with the same key, as in RabbitMQ.
    """
    found: dict[str, str] = {}
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not key.strip():
            return None
        found[key.strip()] = value.strip()
    return found


def parse_plugins(content: str) -> tuple[str, ...] | None:
    """Read ``enabled_plugins``, an Erlang list such as ``[rabbitmq_prometheus].``.

    ``None`` when the file is not such a list.
    """
    match = _PLUGINS_PATTERN.fullmatch(content)
    if match is None:
        return None
    names = [item.strip() for item in match.group(1).split(",")]
    if any(not name for name in names) and names != [""]:
        return None
    return tuple(sorted(name for name in names if name))
