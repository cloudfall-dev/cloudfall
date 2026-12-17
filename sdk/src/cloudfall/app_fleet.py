"""``audit``, ``observe``, ``services`` and ``dashboard``: reading the fleet.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

# treaty reads a streaming handler's return type at registration
from collections.abc import Iterator, Mapping  # noqa: TC003
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING

from treaty import Ctx, Exit, Flag, ParseError, SideEffect, Subprocess

from cloudfall.app import (
    _NOT_WRITABLE,
    ONE_FLEET,
    PROJECT_MARKERS,
    AuditArgs,
    EvidenceArgs,
    Fleet,
    FleetArgs,
    InventoryFleet,
    Payload,
    ProjectArgs,
    _config_invalid,
    _inside_project,
    _not_writable,
    app,
)
from cloudfall.audit import AuditStatus, audit_inventory
from cloudfall.dashboard import RefreshInterval, build_dashboard
from cloudfall.dashboard_server import (
    DashboardHTTPServer,
    EvidenceSources,
    ListenEndpoint,
    warm_snapshot_cache,
)
from cloudfall.observation import load_observations
from cloudfall.observe import (
    ObservationRequest,
    ObserveError,
    PlaybookRun,
    collect_observations,
    team_configuration,
)
from cloudfall.resources import default_engine_directory
from cloudfall.secrets import load_environment_receipts
from cloudfall.service_evidence import (
    EvidenceTimestamp,
    SocketDomainNetworkClient,
    inspect_domains,
)
from cloudfall.validation import ConfigValidationError

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


# audit, services status


class AuditPayload(Payload):
    """``audit``: the desired-versus-observed report."""

    command = "audit"


@app.command(
    "audit",
    description=(
        "Compare the declared config with observed server snapshots; drift and "
        "unknown evidence exit non-zero with the report in data"
    ),
    danger_level="safe",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "INVENTORY_UNREADABLE",
        "DRIFT",
        "UNKNOWN",
    ],
    requires=[ONE_FLEET],
    examples=[
        (
            "Audit the fleet against fresh snapshots",
            "cloudfall audit --observed tmp/observed",
        ),
    ],
)
def audit(args: AuditArgs, _ctx: Ctx, fleet: InventoryFleet) -> AuditPayload:
    """Answer the audit report; a negative verdict is its own exit code."""
    try:
        observations = load_observations(fleet.path(args.observed), args.schemas)
        receipts = load_environment_receipts(
            fleet.path(args.env_receipts), args.schemas
        )
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    report = audit_inventory(fleet.inventory, observations, receipts)
    payload = AuditPayload(report.as_dict())
    if report.status is AuditStatus.DRIFT:
        message = "the fleet differs from its declared config"
        raise Exit.DRIFT(message, data=payload)
    if report.status is AuditStatus.UNKNOWN:
        message = "the evidence is missing or stale, so drift is not known"
        raise Exit.UNKNOWN(message, data=payload)
    return payload


services = app.group(
    "services", description="Inspect and report public service lifecycles"
)


class ServicesPayload(Payload):
    """``services status``: each public service's lifecycle."""

    command = "services status"


@services.command(
    "status",
    description="Derive service lifecycle status from current evidence",
    danger_level="safe",
    exit_codes=["PROJECT_INVALID", "PROJECT_FORMAT_UNSUPPORTED", "CONFIG_INVALID"],
    examples=[
        (
            "Report each service from fresh snapshots",
            "cloudfall services status --observed tmp/observed",
        ),
    ],
)
def services_status(args: EvidenceArgs, _ctx: Ctx, fleet: Fleet) -> ServicesPayload:
    """Answer each declared service's lifecycle from the evidence on disk."""
    view = args.operations_view(fleet)
    return ServicesPayload(
        {"status": "ok", "services": [domain.as_dict() for domain in view.domains]}
    )


# dashboard build, services observe


dashboard = app.group("dashboard", description="Build operations dashboard artifacts")


@dataclass(frozen=True, slots=True, kw_only=True)
class DashboardBuildArgs(EvidenceArgs):
    """Arguments of ``dashboard build``."""

    output_dir: Path = Flag(
        default=Path("tmp/dashboard"),
        description="Dashboard output directory (default: tmp/dashboard)",
    )

    def __post_init__(self) -> None:
        """Keep relative evidence and output paths inside the project."""
        EvidenceArgs.__post_init__(self)
        _inside_project(self.output_dir, "output-dir")


class DashboardPayload(Payload):
    """``dashboard build``: the pages written, and the fleet health they show."""

    command = "dashboard build"


@dashboard.command(
    "build",
    description="Build a static read-only operations dashboard",
    danger_level="safe",
    timeout=120,
    supports_raw_payload=True,
    project_root=PROJECT_MARKERS,
    filesystem_side_effects=[SideEffect("{project_root}/tmp/dashboard/", "output")],
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PERMISSION_DENIED",
    ],
    examples=[
        (
            "Build the dashboard from fresh snapshots",
            "cloudfall dashboard build --observed tmp/observed",
        ),
    ],
)
def dashboard_build(
    args: DashboardBuildArgs, _ctx: Ctx, fleet: Fleet
) -> DashboardPayload:
    """Write the dashboard pages for the fleet's current evidence."""
    view = args.operations_view(fleet)
    try:
        artifacts = build_dashboard(view, fleet.path(args.output_dir))
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    return DashboardPayload(
        {
            "status": "ok",
            "health": view.health.value,
            "tasks": len(view.tasks),
            "dashboard": artifacts.as_dict(),
        }
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class DashboardServeArgs(EvidenceArgs):
    """Arguments of ``dashboard serve``."""

    host: str = Flag(
        default="127.0.0.1",
        description=(
            "Listen address; use the VPS address to expose it (default: 127.0.0.1)"
        ),
    )
    port: int = Flag(
        default=8100, description="Listen port; 0 picks a free port (default: 8100)"
    )
    refresh: int = Flag(
        default=10, description="Evidence refresh interval in seconds (default: 10)"
    )
    inspect_services: bool = Flag(
        default=False,
        description="Probe DNS, TLS, origin, and public routes on every refresh",
    )

    def __post_init__(self) -> None:
        """Keep relative evidence paths inside the project; check the endpoint."""
        EvidenceArgs.__post_init__(self)
        for flag, check in (
            ("host", self.endpoint),
            ("refresh", partial(RefreshInterval.from_boundary, self.refresh)),
        ):
            try:
                check()
            except ValueError as error:
                raise ParseError(str(error), context={"flag": flag}) from error

    def endpoint(self) -> ListenEndpoint:
        """Return the address the server binds."""
        return ListenEndpoint(host=self.host, port=self.port)


class ServingPayload(Payload):
    """``dashboard serve``: where the dashboard is served."""

    command = "dashboard serve"


@dashboard.command(
    "serve",
    # Serves until stopped; a tool call would never answer.
    mcp=False,
    description=(
        "Serve the read-only dashboard over HTTP until stopped; one event once "
        "the server listens"
    ),
    danger_level="safe",
    streaming=True,
    timeout=None,
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
    ],
    examples=[
        (
            "Serve the dashboard on the default port",
            "cloudfall dashboard serve --observed tmp/observed",
        ),
    ],
)
def dashboard_serve(
    args: DashboardServeArgs, ctx: Ctx, fleet: Fleet
) -> Iterator[ServingPayload]:
    """Bind the server, say where it listens, then serve until stopped."""
    sources = EvidenceSources(
        project_directory=fleet.directory,
        schema_directory=args.schemas,
        observed_directory=fleet.path(args.observed),
        service_observed_directory=fleet.path(args.service_observed),
        deployments_directory=fleet.path(args.deployments),
        inspect_services=args.inspect_services,
    )
    refresh = RefreshInterval.from_boundary(args.refresh)
    try:
        cache = warm_snapshot_cache(sources, refresh)
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    try:
        server = DashboardHTTPServer(
            args.endpoint(),
            cache,
            request_log=lambda line: ctx.log("request", line=line),
        )
    except OSError as error:
        message = f"cannot listen on {args.host}:{args.port}: {error.strerror}"
        raise Exit.PRECONDITION(
            message, context={"code": "dashboard_listen_failed"}
        ) from error
    try:
        port = int(server.server_address[1])
        yield ServingPayload(
            {
                "status": "ok",
                "dashboard": {
                    "url": f"http://{args.host}:{port}/",
                    "refreshSeconds": refresh.seconds,
                    "inspectServices": args.inspect_services,
                },
            }
        )
        server.serve_forever()
    finally:
        server.server_close()


@dataclass(frozen=True, slots=True, kw_only=True)
class ServicesInspectArgs(ProjectArgs):
    """Arguments of ``services observe``."""

    service_observed: Path = Flag(
        default=Path("tmp/observed-services"),
        description="Service observation directory (default: tmp/observed-services)",
    )

    def __post_init__(self) -> None:
        """Keep a relative output path inside the project."""
        _inside_project(self.service_observed, "service-observed")


class InspectedPayload(Payload):
    """``services observe``: the domain observation files written."""

    command = "services observe"


@services.command(
    "observe",
    description="Collect DNS, TLS, origin, and public route evidence",
    danger_level="safe",
    # DNS, TLS, and HTTP probes of every declared domain, one after another.
    timeout=600,
    project_root=PROJECT_MARKERS,
    filesystem_side_effects=[
        SideEffect("{project_root}/tmp/observed-services/", "output")
    ],
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PERMISSION_DENIED",
    ],
    examples=[("Probe every declared domain", "cloudfall services observe")],
)
def services_observe(
    args: ServicesInspectArgs, _ctx: Ctx, fleet: Fleet
) -> InspectedPayload:
    """Probe each declared domain and write one observation per domain."""
    try:
        paths = inspect_domains(
            fleet.inventory,
            fleet.path(args.service_observed),
            SocketDomainNetworkClient(),
            observed_at=EvidenceTimestamp.now(),
        )
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    return InspectedPayload(
        {"status": "ok", "observations": [str(path) for path in paths]}
    )


# observe, secrets render, import render, import render-api: payloads with
# camelCase keys, written through the adapter now that it may carry effect.


@dataclass(frozen=True, slots=True, kw_only=True)
class ObserveArgs(FleetArgs):
    """Arguments of ``observe``."""

    observed: Path = Flag(
        default=Path("tmp/observed"),
        description="Snapshot directory to write (default: tmp/observed)",
    )
    limit: str | None = Flag(
        default=None, description="Ansible host pattern to inspect a subset"
    )
    engine: Path = Flag(
        default=default_engine_directory(),
        description="Engine directory holding the playbooks (default: bundled)",
    )

    def __post_init__(self) -> None:
        """Keep a relative output path inside the project."""
        _inside_project(self.observed, "observed")


class ObservedPayload(Payload):
    """``observe``: which servers produced a snapshot."""

    command = "observe"


def _playbook_runner(
    ctx: Ctx, directory: Path
) -> Callable[[Sequence[str], Mapping[str, str]], PlaybookRun]:
    """Run the inspection through ``ctx.run``, keeping its output for a failure."""

    def run(argv: Sequence[str], environment: Mapping[str, str]) -> PlaybookRun:
        done = ctx.run(list(argv), env=environment, cwd=directory, check=False)
        return PlaybookRun(exit_code=done.returncode, output=done.stdout + done.stderr)

    return run


@app.command(
    "observe",
    description=(
        "Collect read-only server snapshots from the fleet; servers without one "
        "exit non-zero with the run in data"
    ),
    # It only reads the hosts. The snapshots are its product, which audit
    # reads, so cleanup keeps them; the inventory overlay is regenerated.
    danger_level="safe",
    project_root=PROJECT_MARKERS,
    filesystem_side_effects=[
        SideEffect("{project_root}/tmp/observed/", "output"),
        SideEffect("{project_root}/tmp/cloudfall/", "cache"),
    ],
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "INVENTORY_UNREADABLE",
        "PRECONDITION",
        "INCOMPLETE",
    ],
    requires=[ONE_FLEET],
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[("Snapshot every server", "cloudfall observe")],
)
def observe(args: ObserveArgs, ctx: Ctx, fleet: InventoryFleet) -> ObservedPayload:
    """Inspect every declared server and write one snapshot each."""
    sources = (
        (fleet.source.value,)
        if fleet.source is not None
        else (fleet.directory / "tmp/ansible-inventory.json",)
    )
    output = fleet.path(args.observed)
    try:
        request = ObservationRequest(
            inventory_sources=sources,
            output_directory=output.resolve(),
            engine_directory=args.engine,
            limit=args.limit,
            configuration=(
                team_configuration(Path.cwd()) if fleet.source is not None else None
            ),
        )
        result = collect_observations(
            fleet.inventory,
            request,
            fleet.path(Path("tmp/cloudfall")),
            _playbook_runner(ctx, fleet.directory),
        )
    except ObserveError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    payload = ObservedPayload(result.as_dict())
    if not result.complete:
        message = f"{len(result.missing)} server(s) produced no snapshot"
        raise Exit.INCOMPLETE(message, data=payload)
    return payload
