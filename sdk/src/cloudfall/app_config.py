"""``config validate``, ``config upgrade`` and ``inventory show``.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from treaty import Ctx, Exit

from cloudfall.app import (
    ONE_FLEET,
    Fleet,
    FleetArgs,
    InventoryFleet,
    Payload,
    ProjectArgs,
    UpgradableFleet,
    _config_invalid,
    app,
)
from cloudfall.elasticsearch import WARNING_VERSION_ENDING
from cloudfall.format_check import project_format_unsupported
from cloudfall.mariadb import (
    WARNING_REPLICATION_UNENCRYPTED as MARIADB_WARNING_REPLICATION_UNENCRYPTED,
)
from cloudfall.mariadb import WARNING_VERSION_ENDING as MARIADB_WARNING_VERSION_ENDING
from cloudfall.project_format import SUPPORTED_FORMATS, ProjectFormatError
from cloudfall.upgrade import UpgradeError, upgrade_project
from cloudfall.validation import (
    UPGRADE_COMMAND,
    ConfigValidationError,
    DeprecatedName,
    ServiceWarning,
    ValidatedConfig,
    alert_rule_warnings,
    clickhouse_warnings,
    elasticsearch_versions_ending,
    kibana_warnings,
    mariadb_unencrypted_sources,
    mariadb_versions_ending,
    rabbitmq_warnings,
    validate_config,
)

if TYPE_CHECKING:
    from datetime import date
    from pathlib import Path


# config validate, inventory show


config = app.group("config", description="Operate on the config")
inventory = app.group("inventory", description="Query the validated platform inventory")


class ValidatedPayload(Payload):
    """``config validate``: the resources the config declares, by kind."""

    command = "config validate"


@config.command(
    "validate",
    description="Validate every resource against the schemas and cross-references",
    danger_level="safe",
    exit_codes=["PROJECT_INVALID", "PROJECT_FORMAT_UNSUPPORTED", "CONFIG_INVALID"],
    examples=[("Validate the project in this directory", "cloudfall config validate")],
)
def config_validate(
    _args: ProjectArgs, ctx: Ctx, fleet: Fleet
) -> ValidatedPayload:
    """Answer the validation summary of the resolved project.

    The project's format is checked first: one outside the formats this
    release reads exits ``PROJECT_FORMAT_UNSUPPORTED``, and one below the
    current format gets one ``PROJECT_FORMAT_OLD`` warning. A file read
    under a deprecated name still validates; each such file gets one
    ``DEPRECATED_NAME`` warning naming its old names and the
    command that rewrites them. An Elasticsearch service whose line ends
    within 90 days, or has ended, gets one ``ELASTICSEARCH_VERSION_ENDING``
    warning naming the date; a MariaDB service the same, as
    ``MARIADB_VERSION_ENDING``. A MariaDB replica of an outside source
    declared without a CA file gets ``MARIADB_REPLICATION_UNENCRYPTED``. A
    RabbitMQ service gets ``RABBITMQ_VERSION_ENDING`` the same way, and
    ``RABBITMQ_SINGLE_NODE`` when it is one node of ``profile: cluster`` in
    production, and ``RABBITMQ_INTER_NODE_UNENCRYPTED`` in every environment
    when it declares ``interNodeTraffic: plain``. A ClickHouse
    service gets ``CLICKHOUSE_VERSION_ENDING`` the same way, and
    ``CLICKHOUSE_SINGLE_REPLICA`` when it is one replica in production. A
    Kibana service a Domain publishes gets ``KIBANA_PUBLISHED``. A metric
    alert rule without ``measure`` and ``kind`` gets ``ALERT_RULE_UNLABELLED``.
    """
    today = datetime.now(UTC).date()
    _warn_deprecated_names(ctx, fleet)
    _warn_elasticsearch_versions_ending(ctx, fleet.state, today)
    _warn_mariadb(ctx, fleet.state, today)
    _warn_services(ctx, rabbitmq_warnings(fleet.state, today))
    _warn_services(ctx, clickhouse_warnings(fleet.state, today))
    for warning in kibana_warnings(fleet.state):
        ctx.warn(warning.code, warning.message, **warning.context)
    _warn_services(ctx, alert_rule_warnings(fleet.state))
    return ValidatedPayload(fleet.state.as_dict())


def _warn_services(ctx: Ctx, warnings: tuple[ServiceWarning, ...]) -> None:
    """Give each service warning with its context."""
    for warning in warnings:
        ctx.warn(warning.code, warning.message, **warning.context)


def _warn_mariadb(ctx: Ctx, state: ValidatedConfig, today: date) -> None:
    """Warn per MariaDB service whose series is ending, or whose link is plain."""
    for ending in mariadb_versions_ending(state, today):
        ctx.warn(
            MARIADB_WARNING_VERSION_ENDING,
            ending.message(today),
            service=ending.service.value,
            version=ending.version.value,
            series=ending.series.label,
            endOfLife=ending.series.end_of_life.isoformat(),
        )
    for service in mariadb_unencrypted_sources(state):
        ctx.warn(
            MARIADB_WARNING_REPLICATION_UNENCRYPTED,
            f"Service/{service} replicates from a source declared without "
            "caCertificateFile, so the link is not encrypted; add the "
            "certificate of the CA that signed the source's certificate",
            service=service.value,
        )


def _warn_elasticsearch_versions_ending(
    ctx: Ctx, state: ValidatedConfig, today: date
) -> None:
    """Warn once per Elasticsearch service whose line is ending on ``today``."""
    for ending in elasticsearch_versions_ending(state, today):
        ctx.warn(
            WARNING_VERSION_ENDING,
            ending.message(today),
            service=ending.service.value,
            version=ending.version.value,
            line=ending.line.label,
            endOfLife=ending.line.end_of_life.isoformat(),
        )


def _warn_deprecated_names(ctx: Ctx, fleet: Fleet) -> None:
    by_file: dict[Path, list[DeprecatedName]] = {}
    for use in fleet.state.deprecations:
        by_file.setdefault(use.path, []).append(use)
    for path, uses in by_file.items():
        shown = (
            path.relative_to(fleet.directory)
            if path.is_relative_to(fleet.directory)
            else path
        )
        names = ", ".join(f"{use.old} (now {use.new})" for use in uses)
        ctx.warn(
            "DEPRECATED_NAME",
            f"{shown.as_posix()} uses deprecated names: {names}; "
            f"`{UPGRADE_COMMAND}` rewrites them",
            path=shown.as_posix(),
            names=[{"old": use.old, "new": use.new} for use in uses],
            fix=UPGRADE_COMMAND,
        )


class UpgradedPayload(Payload):
    """``config upgrade``: the files rewritten, and the format written."""

    command = "config upgrade"
    writes = True


@config.command(
    "upgrade",
    description=(
        "Bring the project to the current format: run each rewrite from the "
        "project's format, then write [tool.cloudfall] format into its "
        "pyproject.toml, keeping every other line. From format 0: rewrite "
        "server-types/ to baselines/, kind ServerType to Baseline, "
        "spec.serverType to spec.baseline, keeping comments and formatting, "
        "and move receipts and operator proposals from tmp/ into the "
        "committed record/, refusing to overwrite a different file there. "
        "Runs on a project too old for other commands; refuses one written "
        "by a newer Cloudfall. A second run changes nothing"
    ),
    danger_level="mutating",
    timeout=60,
    idempotent=True,
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "CONFLICT",
    ],
    examples=[("Upgrade the project in this directory", "cloudfall config upgrade")],
)
def config_upgrade(
    args: ProjectArgs, _ctx: Ctx, fleet: UpgradableFleet
) -> UpgradedPayload:
    """Bring a validated project to the current format, then validate it again."""
    try:
        result = upgrade_project(fleet.directory, SUPPORTED_FORMATS)
    except ProjectFormatError as error:
        raise project_format_unsupported(error) from error
    except UpgradeError as error:
        raise Exit.CONFLICT(error.detail, context={"code": error.code}) from error
    try:
        validate_config(fleet.directory, args.schemas)
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    effect = "updated" if result.changed else "noop"
    return UpgradedPayload({**result.as_dict(), "effect": effect})


class InventoryPayload(Payload):
    """``inventory show``: the inventory, and how it was read from Ansible."""

    command = "inventory show"


@inventory.command(
    "show",
    description=(
        "Show the typed, secret-free platform inventory; data.ansible says "
        "how it was read from an Ansible inventory, null for a project"
    ),
    danger_level="safe",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "INVENTORY_UNREADABLE",
    ],
    requires=[ONE_FLEET],
    examples=[
        ("Show the project's inventory", "cloudfall inventory show"),
        (
            "Read the fleet from a team's Ansible inventory",
            "cloudfall inventory show --inventory hosts.yml",
        ),
    ],
)
def inventory_show(
    _args: FleetArgs, _ctx: Ctx, fleet: InventoryFleet
) -> InventoryPayload:
    """Answer the inventory the fleet declares."""
    body: dict[str, object] = {
        "status": "ok",
        "inventory": fleet.inventory.as_dict(),
    }
    if fleet.read is not None:
        body["ansible"] = fleet.read.as_dict()
    return InventoryPayload(body)
