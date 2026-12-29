"""Render deterministic static Ansible inventory from typed Cloudfall inventory."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import TYPE_CHECKING, cast

from cloudfall.application_receivers import (
    RECEIVERS_VARIABLE,
    declared_bridge,
    receivers_variable,
)
from cloudfall.backup_targets import (
    BACKUP_TARGETS_VARIABLE,
    backup_targets_for_server,
)
from cloudfall.clickhouse_access import (
    CLIENT_ACCESS_VARIABLE as CLICKHOUSE_CLIENT_ACCESS_VARIABLE,
)
from cloudfall.clickhouse_access import (
    client_access_for_server as clickhouse_client_access_for_server,
)
from cloudfall.clickhouse_cluster import (
    CLUSTER_VARIABLE as CLICKHOUSE_CLUSTER_VARIABLE,
)
from cloudfall.clickhouse_cluster import (
    cluster_for_server as clickhouse_cluster_for_server,
)
from cloudfall.clickhouse_cluster import is_pair as is_clickhouse_pair
from cloudfall.elasticsearch_cluster import transport_for_server
from cloudfall.host_down import (
    HOST_DOWN_VARIABLE,
    declared_host_down,
    host_down_variable,
)
from cloudfall.host_firewall import host_firewall_rules
from cloudfall.inventory import (
    DomainStaticRoute,
    firewall_rules_for_server,
    logging_gateway_address,
)
from cloudfall.logging_deploy import alertmanager_token_path
from cloudfall.mariadb import MariadbReplicationRole
from cloudfall.mariadb_replication import (
    LINKS_VARIABLE,
    replicas_of,
    replication_links_for_server,
)
from cloudfall.rabbitmq_access import (
    CLIENT_ACCESS_VARIABLE as RABBITMQ_CLIENT_ACCESS_VARIABLE,
)
from cloudfall.rabbitmq_access import (
    client_access_for_server as rabbitmq_client_access_for_server,
)
from cloudfall.rabbitmq_cluster import (
    CLUSTER_VARIABLE as RABBITMQ_CLUSTER_VARIABLE,
)
from cloudfall.rabbitmq_cluster import (
    cluster_for_server as rabbitmq_cluster_for_server,
)
from cloudfall.rabbitmq_cluster import is_cluster as is_rabbitmq_cluster
from cloudfall.requirements import (
    CertificateRequirement,
    VolumeRequirement,
    requirements_of,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

    from cloudfall.domain import ResourceId
    from cloudfall.inventory import (
        AlertRuleInventory,
        ApplicationInventory,
        ApplicationLogSource,
        BaselineInventory,
        ComponentInventory,
        DomainInventory,
        LoggingStackInventory,
        PlatformInventory,
        ServerInventory,
        ServiceInventory,
    )

# cloudfall_bootstrap's default, below which validation holds every installRoot.
_APPLICATIONS_ROOT = PurePosixPath("/srv/apps")
LOG_RULES_VARIABLE = "cloudfall_log_rules"
"""Host variable with the log rules Loki's ruler evaluates on a backend (S-029)."""


def render_ansible_inventory(inventory: PlatformInventory) -> dict[str, object]:
    """Render static JSON accepted by Ansible's YAML inventory plugin."""
    environment_groups: dict[str, object] = {}
    environments = sorted(
        {server.environment for server in inventory.servers},
        key=lambda environment: environment.value,
    )
    for environment in environments:
        environment_groups[_group_name("environment", environment)] = {
            "hosts": _empty_host_entries(
                server.resource_id.value
                for server in inventory.servers
                if server.environment == environment
            )
        }

    application_groups: dict[str, object] = {}
    for application in inventory.applications:
        application_components = frozenset(application.component_ids)
        application_hosts = sorted(
            {
                server_id.value
                for component in inventory.components
                if component.resource_id in application_components
                for server_id in component.server_ids
            }
        )
        application_groups[_group_name("application", application.resource_id)] = {
            "hosts": _empty_host_entries(application_hosts)
        }

    component_groups = {
        _group_name("component", component.resource_id): {
            "hosts": _empty_host_entries(
                server.value for server in component.server_ids
            )
        }
        for component in inventory.components
    }

    logging_backend_hosts = _empty_host_entries(
        stack.backend.server_id.value for stack in inventory.logging_stacks
    )
    logging_collector_hosts = _empty_host_entries(
        server_id.value
        for stack in inventory.logging_stacks
        for server_id in stack.collectors.server_ids
    )
    domain_origin_hosts = _empty_host_entries(
        domain.origin.server_id.value for domain in inventory.domains
    )

    return {
        "all": {
            "children": {
                "ungrouped": {"hosts": {}},
                "cloudfall_servers": {"hosts": _host_variables(inventory)},
                "cloudfall_environments": {"children": environment_groups},
                "cloudfall_applications": {"children": application_groups},
                "cloudfall_components": {"children": component_groups},
                "cloudfall_logging_backends": {"hosts": logging_backend_hosts},
                "cloudfall_logging_collectors": {"hosts": logging_collector_hosts},
                "cloudfall_domain_origins": {"hosts": domain_origin_hosts},
                # deploy.yml adds the deployed component's release server here,
                # so the server that runs its release command deploys first.
                "cloudfall_release_servers": {"hosts": {}},
            }
        }
    }


def _host_variables(inventory: PlatformInventory) -> dict[str, object]:
    applications_by_id = {
        application.resource_id: application for application in inventory.applications
    }
    baselines_by_id = {
        baseline.resource_id: baseline for baseline in inventory.baselines
    }
    components_by_id = {
        component.resource_id: component for component in inventory.components
    }
    certificates = _certificates_by_server(inventory)
    volumes = _volumes_by_server(inventory)
    return {
        server.resource_id.value: {
            "ansible_host": server.address.value,
            "ansible_port": server.ssh_port.value,
            "ansible_user": server.ssh_user.value,
            "cloudfall_server_id": server.resource_id.value,
            "cloudfall_hostname": server.hostname.value,
            "cloudfall_environment": server.environment.value,
            "cloudfall_lifecycle": server.lifecycle.value,
            "cloudfall_labels": {
                label.key.value: label.value for label in server.labels
            },
            # Revoked keys ride along so the baseline can remove them (D-22)
            "cloudfall_ssh_public_keys": [
                key.as_dict()
                for key in inventory.ssh_public_keys
                if key.environment == server.environment
            ],
            **_host_infrastructure(server),
            **_host_firewall(
                server,
                baselines_by_id[server.baseline_id],
                inventory,
            ),
            **_host_logging(
                server,
                inventory.servers,
                inventory.logging_stacks,
                inventory.alert_rules,
            ),
            **_host_telemetry(server, inventory),
            **_host_alert_channels(server, inventory),
            **_host_receivers(server, inventory),
            **_host_down(server, inventory),
            # The targets the server's services copy their backups to (S-026)
            **(
                {BACKUP_TARGETS_VARIABLE: targets}
                if (targets := backup_targets_for_server(server, inventory))
                else {}
            ),
            **(
                {"cloudfall_alert_channel": channel.value}
                if (channel := baselines_by_id[server.baseline_id].alert_channel)
                else {}
            ),
            **(
                {"cloudfall_certificates": certificates[server.resource_id.value]}
                if server.resource_id.value in certificates
                else {}
            ),
            **(
                {"cloudfall_volumes": volumes[server.resource_id.value]}
                if server.resource_id.value in volumes
                else {}
            ),
            "cloudfall_baseline": baselines_by_id[server.baseline_id].as_dict(),
            # Deprecated name of cloudfall_baseline, the same value, kept so a
            # fleet's own playbooks keep running; it goes in 0.9.0 (D-11).
            "cloudfall_server_type": baselines_by_id[server.baseline_id].as_dict(),
            "cloudfall_applications": [
                _host_application(application)
                for application in inventory.applications
                if _application_is_on_server(application, server, inventory)
            ],
            "cloudfall_components": [
                _host_component(component, applications_by_id[component.application_id])
                for component in inventory.components
                if server.resource_id in component.server_ids
            ],
            # An Elasticsearch or RabbitMQ service lands on each of its nodes
            # (S-012, S-023), a ClickHouse service on each replica and Keeper
            # voter (S-022).
            "cloudfall_services": [
                service.as_dict()
                for service in inventory.services
                if service.server_id == server.resource_id
                or (
                    service.elasticsearch is not None
                    and server.resource_id in service.elasticsearch.nodes
                )
                or (
                    service.rabbitmq is not None
                    and server.resource_id in service.rabbitmq.nodes
                )
                or (
                    service.clickhouse is not None
                    and (
                        server.resource_id in service.clickhouse.replicas
                        or server.resource_id in service.clickhouse.keeper_servers
                    )
                )
            ],
            **(
                {LINKS_VARIABLE: links}
                if (
                    links := replication_links_for_server(
                        server, inventory.servers, inventory.services
                    )
                )
                else {}
            ),
            **(
                {"cloudfall_elasticsearch_transport": transport}
                if (
                    transport := transport_for_server(
                        server, inventory.servers, inventory.services
                    )
                )
                else {}
            ),
            # A RabbitMQ node with clientAccess: the IPv4 and port it takes
            # clients at over TLS, and its certificate (S-023)
            **(
                {RABBITMQ_CLIENT_ACCESS_VARIABLE: access}
                if (
                    access := rabbitmq_client_access_for_server(
                        server, inventory.services
                    )
                )
                else {}
            ),
            # A node of a RabbitMQ cluster of three: its address, every
            # node's name and address, and its certificate (S-023)
            **(
                {RABBITMQ_CLUSTER_VARIABLE: cluster}
                if (
                    cluster := rabbitmq_cluster_for_server(
                        server, inventory.servers, inventory.services
                    )
                )
                else {}
            ),
            # A server of a ClickHouse pair: its IPv4, every Keeper voter,
            # and its certificate (S-022)
            **(
                {CLICKHOUSE_CLUSTER_VARIABLE: pair}
                if (
                    pair := clickhouse_cluster_for_server(
                        server, inventory.servers, inventory.services
                    )
                )
                else {}
            ),
            # A ClickHouse replica with clientAccess: the IPv4 and ports it
            # takes clients at over TLS, and its certificate (S-022)
            **(
                {CLICKHOUSE_CLIENT_ACCESS_VARIABLE: reachable}
                if (
                    reachable := clickhouse_client_access_for_server(
                        server, inventory.services
                    )
                )
                else {}
            ),
            "cloudfall_domains": [
                _host_domain(domain, components_by_id)
                for domain in inventory.domains
                if domain.proxy.server_id == server.resource_id
            ],
            "cloudfall_origin_domains": [
                domain.as_dict()
                for domain in inventory.domains
                if domain.origin.server_id == server.resource_id
            ],
        }
        for server in _rollout_order(inventory)
    }


def _rollout_order(inventory: PlatformInventory) -> list[ServerInventory]:
    """Return the servers in declared order, each cluster's home first (S-012).

    A play over ``cloudfall_servers`` runs its hosts in this order, one at a
    time: the home node of an Elasticsearch cluster of two or more moves its
    transport off loopback before a new node looks for it there, and the
    server of a MariaDB primary runs before its replicas, which are seeded
    from it (S-019). The home of a RabbitMQ cluster of three runs first too,
    so the other nodes join a running node one at a time (S-023), and so
    does the home of a ClickHouse pair, whose Keeper ensemble each later
    voter joins (S-022).

    A home that is also a non-home member of another cluster runs after that
    cluster's home (#801): a stable topological sort over "home runs before
    member", ties kept in the order above. Servers on a cycle of such edges
    keep that order.
    """
    clusters = [
        cluster
        for service in inventory.services
        if (cluster := _cluster_members(service, inventory)) is not None
    ]
    homes = {home for home, _ in clusters}
    base = sorted(inventory.servers, key=lambda server: server.resource_id not in homes)
    # By server, the homes that must run before it
    waiting: dict[ResourceId, set[ResourceId]] = {
        server.resource_id: set() for server in base
    }
    for home, members in clusters:
        for member in members:
            if member != home:
                waiting[member].add(home)
    order: list[ServerInventory] = []
    remaining = list(base)
    while remaining:
        # The first server whose homes all ran, a home on a cycle with it aside:
        # a server only waiting on a cycle still runs after it, and a server
        # off every cluster still runs after the homes on a cycle
        server = next(
            item
            for item in remaining
            if all(
                _waits_on(home, item.resource_id, waiting)
                for home in waiting[item.resource_id]
            )
        )
        remaining.remove(server)
        order.append(server)
        for pending in waiting.values():
            pending.discard(server.resource_id)
    return order


def _waits_on(
    server: ResourceId, home_id: ResourceId, waiting: dict[ResourceId, set[ResourceId]]
) -> bool:
    """Return whether ``server`` waits, through other homes, on ``home_id`` (#801)."""
    seen: set[ResourceId] = set()
    stack = list(waiting[server])
    while stack:
        home = stack.pop()
        if home == home_id:
            return True
        if home not in seen:
            seen.add(home)
            stack.extend(waiting[home])
    return False


def _cluster_members(
    service: ServiceInventory, inventory: PlatformInventory
) -> tuple[ResourceId, tuple[ResourceId, ...]] | None:
    """Return the home and the servers of a clustered service, or none (#801).

    A MariaDB primary is a home even without replicas.
    """
    members: tuple[ResourceId, ...]
    if service.elasticsearch is not None and len(service.elasticsearch.nodes) > 1:
        members = tuple(service.elasticsearch.nodes)
    elif is_rabbitmq_cluster(service) and service.rabbitmq is not None:
        members = tuple(service.rabbitmq.nodes)
    elif is_clickhouse_pair(service) and service.clickhouse is not None:
        members = (*service.clickhouse.replicas, *service.clickhouse.keeper_servers)
    elif (
        service.mariadb is not None
        and service.mariadb.replication is not None
        and service.mariadb.replication.role is MariadbReplicationRole.PRIMARY
    ):
        members = tuple(
            replica.server_id
            for replica, _ in replicas_of(
                service, inventory.servers, inventory.services
            )
        )
    else:
        return None
    return service.server_id, members


def _certificates_by_server(
    inventory: PlatformInventory,
) -> dict[str, list[dict[str, str]]]:
    """Return, by server, the certificates its host requirements name (S-011).

    ``inspect`` reads them, so ``audit`` can see each one's names and expiry.
    """
    return {
        server.server_id.value: [
            {
                "name": requirement.spec.name.value,
                "path": requirement.spec.certificate_path.value,
            }
            for requirement in server.requirements
            if isinstance(requirement.spec, CertificateRequirement)
        ]
        for server in requirements_of(inventory)
        if any(
            isinstance(requirement.spec, CertificateRequirement)
            for requirement in server.requirements
        )
    }


def _volumes_by_server(
    inventory: PlatformInventory,
) -> dict[str, list[dict[str, object]]]:
    """Return, by server, the volumes its host requirements name (S-014).

    ``physicalVolumes`` are the declared paths inspect resolves on the host,
    so audit compares the devices they name (#293).
    """
    found: dict[str, list[dict[str, object]]] = {}
    for server in requirements_of(inventory):
        for requirement in server.requirements:
            if isinstance(requirement.spec, VolumeRequirement):
                found.setdefault(server.server_id.value, []).append(
                    {
                        "name": requirement.spec.name.value,
                        "path": requirement.spec.path.value,
                        "physicalVolumes": [
                            item.value for item in requirement.spec.physical_volumes
                        ],
                    }
                )
    return found


def _host_alert_channels(
    server: ServerInventory, inventory: PlatformInventory
) -> dict[str, object]:
    """Return the channels Alertmanager on this backend delivers to (S-015)."""
    channels = {item.resource_id: item for item in inventory.alert_channels}
    found = [
        {
            "receiver": receiver.resource_id.value,
            "channel": receiver.channel.value,
            "chatId": channels[receiver.channel].telegram_chat_id.value,
            "botTokenFile": alertmanager_token_path(receiver.channel),
        }
        for stack in inventory.logging_stacks
        if stack.backend.server_id == server.resource_id and stack.alerting
        for receiver in stack.alerting.receivers
        if receiver.channel is not None
    ]
    return {"cloudfall_logging_alert_channels": found} if found else {}


def _host_receivers(
    server: ServerInventory, inventory: PlatformInventory
) -> dict[str, object]:
    """Return what the receivers bridge on this backend is given (S-030).

    Only for a stack that declares ``alerting.bridge``, so a backend without
    one renders as before: the bridge's configuration, the name and file of
    each credential, and Alertmanager's route per application. No secret
    value: a credential is a name and a path.
    """
    for stack in inventory.logging_stacks:
        if (
            stack.backend.server_id == server.resource_id
            and declared_bridge(stack) is not None
        ):
            return {RECEIVERS_VARIABLE: receivers_variable(inventory, stack)}
    return {}


def _host_down(
    server: ServerInventory, inventory: PlatformInventory
) -> dict[str, object]:
    """Return what this backend renders for the built-in host alert (S-030).

    Only for a stack that declares ``alerting.hostDown``, so a backend
    without one renders as before: the rule's expression over the stack's
    collector servers, and the applications each server's failure silences.
    """
    for stack in inventory.logging_stacks:
        if (
            stack.backend.server_id == server.resource_id
            and declared_host_down(stack) is not None
        ):
            return {HOST_DOWN_VARIABLE: host_down_variable(inventory, stack)}
    return {}


def _host_infrastructure(server: ServerInventory) -> dict[str, object]:
    variables: dict[str, object] = {}
    if server.provider is not None:
        variables["cloudfall_provider"] = server.provider.as_dict()
    if server.network is not None:
        variables["cloudfall_network"] = server.network.as_dict()
    return variables


def _host_firewall(
    server: ServerInventory,
    baseline: BaselineInventory,
    inventory: PlatformInventory,
) -> dict[str, object]:
    opened = host_firewall_rules(server, baseline.firewall, inventory)
    if baseline.firewall is None:
        if opened.clickhouse_cluster:
            message = (
                "a server of a ClickHouse pair needs a firewall on its server: "
                f"{server.resource_id.value}"
            )
            raise ValueError(message)
        if opened.clickhouse_clients:
            message = (
                "a ClickHouse replica with clientAccess needs a firewall on its "
                f"server: {server.resource_id.value}"
            )
            raise ValueError(message)
        if opened.rabbitmq_clients:
            message = (
                "a RabbitMQ node with clientAccess needs a firewall on its "
                f"server: {server.resource_id.value}"
            )
            raise ValueError(message)
        if opened.rabbitmq_cluster:
            message = (
                "a node of a RabbitMQ cluster needs a firewall on its server: "
                f"{server.resource_id.value}"
            )
            raise ValueError(message)
        if opened.replication:
            message = (
                "a MariaDB primary with replicas needs a firewall on its server: "
                f"{server.resource_id.value}"
            )
            raise ValueError(message)
        if opened.remote_access:
            message = (
                "remoteAccess needs a firewall on its server: "
                f"{server.resource_id.value}"
            )
            raise ValueError(message)
        if opened.transport:
            message = (
                "an Elasticsearch transport needs a firewall on its server: "
                f"{server.resource_id.value}"
            )
            raise ValueError(message)
        return {}
    rules = firewall_rules_for_server(baseline.firewall, server.ssh_port)
    return {
        "cloudfall_firewall": {
            "policy": baseline.firewall.policy.value,
            "allowedInbound": [
                *(rule.as_dict() for rule in rules),
                *(rule.as_dict() for rule in opened.all),
            ],
        }
    }


TELEMETRY_VARIABLE = "cloudfall_logging_telemetry"
"""Host variable with the application telemetry a collector reads (S-029)."""


def _host_telemetry(
    server: ServerInventory, inventory: PlatformInventory
) -> dict[str, object]:
    """Return what the collector on ``server`` collects of declared applications.

    ``scrapes`` and ``journals`` hold each declared component deployed on the
    server, ``files`` each ``json`` file source with an error class field that
    the server collects. A server with none, or no collector, gets nothing,
    so it renders as before S-029. A file source is the entry of that id in the
    server's own stack, the one ``config.alloy.j2`` renders: a file id is unique
    only within a stack, so another stack's entry of the same id never counts.
    """
    collector = next(
        (
            stack
            for stack in inventory.logging_stacks
            if server.resource_id in stack.collectors.server_ids
        ),
        None,
    )
    if collector is None:
        return {}
    components = {item.resource_id: item for item in inventory.components}
    collected_files = {
        source.resource_id: source
        for source in collector.collectors.files
        if server.resource_id in source.server_ids
    }
    scrapes: list[dict[str, object]] = []
    journals: list[dict[str, object]] = []
    files: list[dict[str, object]] = []
    for application in sorted(
        inventory.applications, key=lambda item: item.resource_id.value
    ):
        telemetry = application.telemetry
        if telemetry is None:
            continue
        here = {
            component_id
            for component_id in telemetry.component_ids
            if server.resource_id in components[component_id].server_ids
        }
        scrapes.extend(
            {"application": application.resource_id.value, **endpoint.as_dict()}
            for endpoint in telemetry.prometheus
            if endpoint.component_id in here
        )
        journals.extend(
            _telemetry_journal(application, components[source.component_id], source)
            for source in telemetry.logs
            if source.component_id in here
        )
        files.extend(
            {
                "id": source.file_id.value,
                "errorClassField": source.error_class_field.value,
            }
            for source in telemetry.logs
            if source.file_id is not None
            and source.error_class_field is not None
            and source.file_id in collected_files
            and collected_files[source.file_id].application_id
            == application.resource_id
        )
    if not (scrapes or journals or files):
        return {}
    return {
        TELEMETRY_VARIABLE: {"scrapes": scrapes, "journals": journals, "files": files}
    }


def _telemetry_journal(
    application: ApplicationInventory,
    component: ComponentInventory,
    source: ApplicationLogSource,
) -> dict[str, object]:
    journal: dict[str, object] = {
        "application": application.resource_id.value,
        "component": component.resource_id.value,
        "unit": f"{component.service.name.value}.service",
    }
    if source.error_class_field is not None:
        journal["errorClassField"] = source.error_class_field.value
    return journal


def _host_logging(
    server: ServerInventory,
    servers: tuple[ServerInventory, ...],
    logging_stacks: tuple[LoggingStackInventory, ...],
    alert_rules: tuple[AlertRuleInventory, ...],
) -> dict[str, object]:
    variables: dict[str, object] = {}
    backend = next(
        (
            stack
            for stack in logging_stacks
            if stack.backend.server_id == server.resource_id
        ),
        None,
    )
    collector = next(
        (
            stack
            for stack in logging_stacks
            if server.resource_id in stack.collectors.server_ids
        ),
        None,
    )
    if backend is not None:
        variables["cloudfall_logging_backend"] = backend.as_dict()
        variables["cloudfall_alert_rules"] = [
            rule.as_dict()
            for rule in sorted(alert_rules, key=lambda rule: rule.resource_id.value)
            if rule.environment == backend.environment and not rule.is_log_rule
        ]
        log_rules = [
            rule.as_dict()
            for rule in sorted(alert_rules, key=lambda rule: rule.resource_id.value)
            if rule.environment == backend.environment and rule.is_log_rule
        ]
        # S-029: Loki's ruler and its rules file exist only with a log rule,
        # so a backend without one renders as before
        if log_rules:
            variables[LOG_RULES_VARIABLE] = log_rules
    if collector is not None:
        variables["cloudfall_logging_collector"] = collector.as_dict()
        address = logging_gateway_address(collector, server.resource_id, servers)
        if address is not None:
            variables["cloudfall_logging_gateway_address"] = address
    return variables


def _host_application(application: ApplicationInventory) -> dict[str, object]:
    return {
        "id": application.resource_id.value,
        "user": application.linux_user.value,
        "approval": application.approval.value,
    }


def _host_component(
    component: ComponentInventory, application: ApplicationInventory
) -> dict[str, object]:
    variables: dict[str, object] = {
        "id": component.resource_id.value,
        "application": component.application_id.value,
        "application_user": application.linux_user.value,
        "install_root": component.install_root.value,
        "repository": component.repository.as_dict(),
        "runtime": component.runtime.as_dict(),
        "service": component.service.as_dict(),
        "healthCheck": component.health_check.as_dict(),
        "retainUntilCleanup": component.retain_until_cleanup,
        "retainReleases": component.retain_releases.value,
    }
    if component.release is not None:
        variables["release"] = {
            **component.release.as_dict(),
            "server": component.release_server_id.value,
        }
    return variables


def _host_domain(
    domain: DomainInventory,
    components_by_id: Mapping[ResourceId, ComponentInventory],
) -> dict[str, object]:
    """Serialize a Domain with each static route resolved on its proxy server.

    A static route serves ``<installRoot>/current/<directory>``, so a deploy or
    a rollback that moves ``current`` changes what it serves without a reload.
    ``traverseDirectories`` lists the directories, from the application root
    to the install root and its ``releases/``, that bootstrap creates ``0750``
    and the nginx worker must pass through to reach the release.
    """
    variables = domain.as_dict()
    if not domain.routes:
        return variables
    routes: list[dict[str, object]] = []
    for route in domain.routes:
        rendered = route.as_dict()
        if isinstance(route, DomainStaticRoute):
            component = components_by_id[route.component_id]
            install_root = PurePosixPath(component.install_root.value)
            static = cast("dict[str, object]", rendered["static"])
            static["servedDirectory"] = str(
                install_root / "current" / route.directory.value
            )
            static["traverseDirectories"] = _traverse_directories(
                install_root, component.application_id
            )
        routes.append(rendered)
    variables["routes"] = routes
    return variables


def _traverse_directories(
    install_root: PurePosixPath, application_id: ResourceId
) -> list[str]:
    application_root = _APPLICATIONS_ROOT / application_id.value
    below_root = [
        directory
        for directory in (*reversed(install_root.parents), install_root)
        if directory.is_relative_to(application_root)
    ]
    return [str(directory) for directory in (*below_root, install_root / "releases")]


def _application_is_on_server(
    application: ApplicationInventory,
    server: ServerInventory,
    inventory: PlatformInventory,
) -> bool:
    application_components = frozenset(application.component_ids)
    return any(
        component.resource_id in application_components
        and server.resource_id in component.server_ids
        for component in inventory.components
    )


def _empty_host_entries(hosts: Iterable[str]) -> dict[str, object]:
    return {host: {} for host in hosts}


def _group_name(prefix: str, resource_id: ResourceId) -> str:
    return f"{prefix}_{resource_id.value.replace('-', '_')}"
