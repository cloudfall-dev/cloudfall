"""The built-in host alert of a LoggingStack and what it silences (S-030).

A stack that declares ``alerting.hostDown`` sends one alert for a failed host
in place of one per alert on it. This module derives, from the typed
inventory and nothing else, the two things the backend role renders for it:

- the rule ``cloudfall_host_down`` (``host_down_rule``): one series per
  collector server whose host metrics stopped
- what a failed server silences beyond the alerts that carry its ``server``
  label (``host_inhibitions``): every application whose components all run
  on that server only

Server and application ids reach a PromQL selector and an Alertmanager
matcher as regular expressions inside a quoted string, so each is escaped
for both before it is written.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from cloudfall.domain import HostDownAfterSeconds, ResourceId
    from cloudfall.inventory import (
        HostDownAlert,
        LoggingStackInventory,
        PlatformInventory,
    )

HOST_DOWN_VARIABLE = "cloudfall_logging_host_down"
"""Host variable of a backend whose stack declares ``hostDown``: what it renders."""
HOST_DOWN_ALERT = "cloudfall_host_down"
"""The built-in rule's alert name; its ``cloudfall_rule`` is ``HOST_DOWN_RULE_ID``."""
HOST_METRIC = "node_uname_info"
"""The host metric that says a server reports.

Alloy's ``prometheus.exporter.unix`` on every collector server sends it with
the ``environment`` and ``server`` labels of the collector's remote write,
and the fleet dashboard already reads a server's last report from it (S-016).
"""
SEEN_WITHIN_HOURS = 24
"""A server that sent nothing for this long is no longer reported as failed."""
# What a regular expression of Prometheus and Alertmanager (RE2) reads as
# syntax; a resource id holds none of it, so an id is written as it is
_REGEX_SYNTAX = re.compile(r"[\\.+*?()|\[\]{}^$]")


@dataclass(frozen=True, slots=True)
class HostDownRule:
    """The built-in rule over a stack's collector servers.

    ``servers`` are the collector servers in id order, so declaring them in
    another order renders the same rule.
    """

    environment: ResourceId
    servers: tuple[ResourceId, ...]
    after_seconds: HostDownAfterSeconds

    def __post_init__(self) -> None:
        """Refuse a rule over no server: its selector would match every server."""
        if not self.servers:
            message = "a host alert needs at least one collector server"
            raise ValueError(message)

    @property
    def expression(self) -> str:
        """Return the PromQL that yields one series, by ``server``, per failed host.

        A collector server that reported in the last 24 hours, unless it
        reported in the last ``afterSeconds``. Both sides read ranges: a
        series that stopped stays in an instant query for five minutes
        (Prometheus' staleness), and is in a range only while a sample is.
        A server outside ``servers``, or one that never reported, is in
        neither side.

        The expression holds for every server at once when Prometheus was
        away itself for longer than ``afterSeconds`` and evaluates before
        the collectors sent what they held. The role's rule therefore waits
        one evaluation more (its ``for:``) before it fires.
        """
        watched = (
            f"{HOST_METRIC}{{"
            f"environment={_quoted(self.environment.value)},"
            f"server=~{_quoted(_alternation(self.servers))}}}"
        )
        reporting = f"{HOST_METRIC}{{environment={_quoted(self.environment.value)}}}"
        return (
            f"group by (server) (present_over_time({watched}[{SEEN_WITHIN_HOURS}h]))"
            " unless "
            f"group by (server) (present_over_time({reporting}"
            f"[{self.after_seconds.value}s]))"
        )


@dataclass(frozen=True, slots=True)
class HostInhibition:
    """The applications one collector server's failure silences as a whole.

    ``applications`` are those whose components all run on ``server`` and on
    no other, in id order.
    """

    server: ResourceId
    applications: tuple[ResourceId, ...]

    def __post_init__(self) -> None:
        """Refuse an inhibition of nothing: its matcher would match no label."""
        if not self.applications:
            message = (
                f"an inhibition of server {self.server.value} names no application"
            )
            raise ValueError(message)

    @property
    def server_matcher(self) -> str:
        """Return the Alertmanager matcher of the host alert of this server."""
        return f"server={_quoted(self.server.value)}"

    @property
    def applications_matcher(self) -> str:
        """Return the Alertmanager matcher of every alert of the applications.

        Alertmanager anchors a regular expression at both ends, so ``crm``
        does not match ``crm2``.
        """
        return f"application=~{_quoted(_alternation(self.applications))}"

    def as_dict(self) -> dict[str, object]:
        """Serialize the two matchers the Alertmanager template writes."""
        return {
            "serverMatcher": self.server_matcher,
            "applicationsMatcher": self.applications_matcher,
        }


def declared_host_down(stack: LoggingStackInventory) -> HostDownAlert | None:
    """Return the stack's ``alerting.hostDown``, or ``None`` when it declares none."""
    return None if stack.alerting is None else stack.alerting.host_down


def host_down_rule(
    stack: LoggingStackInventory, host_down: HostDownAlert
) -> HostDownRule:
    """Return the built-in rule over the stack's collector servers."""
    return HostDownRule(
        environment=stack.environment,
        servers=tuple(sorted(stack.collectors.server_ids, key=_by_id)),
        after_seconds=host_down.after_seconds,
    )


def host_inhibitions(
    inventory: PlatformInventory, stack: LoggingStackInventory
) -> tuple[HostInhibition, ...]:
    """Return, by server id, what each collector server's failure silences.

    An application's servers are those its components are placed on. One
    whose components all run on a single collector server of the stack is
    silenced with that server. An application with no component on any
    server, one that runs on two servers, and one whose only server the
    stack does not collect are in no inhibition, and a server no such
    application runs on has none.
    """
    collected = frozenset(stack.collectors.server_ids)
    silenced: dict[ResourceId, list[ResourceId]] = {}
    for application in inventory.applications:
        components = frozenset(application.component_ids)
        servers = {
            server
            for component in inventory.components
            if component.resource_id in components
            for server in component.server_ids
        }
        if len(servers) != 1:
            continue
        (server,) = servers
        if server in collected:
            silenced.setdefault(server, []).append(application.resource_id)
    return tuple(
        HostInhibition(server, tuple(sorted(silenced[server], key=_by_id)))
        for server in sorted(silenced, key=_by_id)
    )


def host_down_variable(
    inventory: PlatformInventory, stack: LoggingStackInventory
) -> dict[str, object]:
    """Return what the backend role renders for a stack that declares ``hostDown``."""
    host_down = declared_host_down(stack)
    if host_down is None:
        message = f"logging stack {stack.resource_id.value} declares no hostDown"
        raise ValueError(message)
    return {
        "expr": host_down_rule(stack, host_down).expression,
        "inhibitions": [item.as_dict() for item in host_inhibitions(inventory, stack)],
    }


def _by_id(resource_id: ResourceId) -> str:
    return resource_id.value


def _alternation(ids: tuple[ResourceId, ...]) -> str:
    """Return a regular expression that matches exactly one of the ids."""
    return "|".join(_regex_literal(item.value) for item in ids)


def _regex_literal(text: str) -> str:
    """Return a regular expression that matches ``text`` and nothing else."""
    return _REGEX_SYNTAX.sub(r"\\\g<0>", text)


def _quoted(text: str) -> str:
    """Return ``text`` as a double-quoted string of PromQL and of a matcher."""
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'
