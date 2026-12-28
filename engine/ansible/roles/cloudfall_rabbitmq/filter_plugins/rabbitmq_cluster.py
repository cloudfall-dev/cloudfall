"""Read a RabbitMQ cluster's membership on the controller (S-023).

``rabbitmq-diagnostics --formatter json cluster_status`` names the members of
the cluster (``disk_nodes``, and ``ram_nodes`` on older nodes) and those that
run (``running_nodes``). A cluster of more than one member has its majority
while more than half of the members run; without it, the node that is left
serves nothing that needs a majority, and the role changes nothing.

Ansible loads this file itself; it imports nothing from the SDK.
"""

from __future__ import annotations

import base64
import json
from itertools import pairwise
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable


class ClusterStatusError(ValueError):
    """``cluster_status`` printed something this filter does not read."""


def _names(status: dict[str, object], key: str) -> list[str]:
    raw = status.get(key, [])
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        message = f"cluster_status's {key} is not a list of node names"
        raise ClusterStatusError(message)
    return cast("list[str]", raw)


def membership(cluster_status: str) -> dict[str, object]:
    """Return the members, the running members, and whether they hold a majority.

    One member always holds its majority: a service of one node, or the
    first node of three before the others joined.
    """
    try:
        status = json.loads(cluster_status)
    except json.JSONDecodeError as error:
        message = "rabbitmq-diagnostics cluster_status did not print JSON"
        raise ClusterStatusError(message) from error
    if not isinstance(status, dict):
        message = "rabbitmq-diagnostics cluster_status did not print an object"
        raise ClusterStatusError(message)
    typed = cast("dict[str, object]", status)
    members = sorted({*_names(typed, "disk_nodes"), *_names(typed, "ram_nodes")})
    running = sorted(set(_names(typed, "running_nodes")) & set(members))
    return {
        "members": members,
        "running": running,
        "majority": len(members) <= 1 or 2 * len(running) > len(members),
    }


def hosts_lines(nodes: list[dict[str, str]]) -> str:
    """Return ``/etc/hosts`` lines naming each node at its IPv4.

    Each line is the address, the hostname and the short hostname the node's
    name is made of: ``203.0.113.12 h2.example.internal h2``.
    """
    lines = []
    for node in nodes:
        hostname = node["hostname"]
        short = hostname.split(".")[0]
        names = [hostname] if short == hostname else [hostname, short]
        lines.append(" ".join([node["address"], *names]))
    return "\n".join(lines)


def distribution_mode(cmdline: str) -> str:
    """Return the inter-node mode a running node's arguments start it in.

    ``cmdline`` is ``/proc/<pid>/cmdline``: the arguments, each ended by a
    NUL. ``tls`` when they hold ``-proto_dist inet_tls``, ``plain`` otherwise
    (S-023, Traffic between nodes).
    """
    if ("-proto_dist", "inet_tls") in set(pairwise(cmdline.split("\0"))):
        return "tls"
    return "plain"


def member_modes(reads: list[dict[str, object]]) -> dict[str, str]:
    """Return the inter-node mode of each node that runs as a member of more than one.

    ``reads`` are the results of the looped ``cluster_status`` read of
    ``inter_node.yml``, one per node: each holds, as its ``item``, the slurp
    of the node's ``cmdline``, whose own ``item`` is the read of its process,
    whose ``item`` is the server. A node that does not run, can't be reached,
    or is alone in its cluster has no link to keep, and adds nothing (S-023,
    Traffic between nodes).
    """
    modes: dict[str, str] = {}
    for read in reads:
        if read.get("skipped") or read.get("unreachable") or read.get("rc") != 0:
            continue
        cmdline = cast("dict[str, object]", read["item"])
        process = cast("dict[str, object]", cmdline["item"])
        server = process["item"]
        content = cmdline["content"]
        stdout = read["stdout"]
        if not (
            isinstance(server, str)
            and isinstance(content, str)
            and isinstance(stdout, str)
        ):
            message = "a node's process, arguments or cluster read is malformed"
            raise ClusterStatusError(message)
        members = cast("list[str]", membership(stdout)["members"])
        if len(members) > 1:
            arguments = base64.b64decode(content, validate=True).decode()
            modes[server] = distribution_mode(arguments)
    return modes


class FilterModule:
    """The role's cluster filters."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Name the filters for Ansible."""
        return {
            "cloudfall_rabbitmq_membership": membership,
            "cloudfall_rabbitmq_hosts_lines": hosts_lines,
            "cloudfall_rabbitmq_distribution_mode": distribution_mode,
            "cloudfall_rabbitmq_member_modes": member_modes,
        }
