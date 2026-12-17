"""The commands that run a component, a service or a Domain on the servers.

``health``, ``backup``, ``migrate``, ``deploy``, ``rollback``, ``restart``,
``lock clear``, ``release approve``, ``data copy`` and ``domains``.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

import dataclasses
import tempfile
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, cast

from treaty import Arg, CliExit, Ctx, Exit, Flag, Out, ParseError, Subprocess

from cloudfall.agent_gate import (
    AgentCall,
    GrantCheck,
    data_copy_verdict,
    domains_verdict,
    health_verdict,
    migrate_servers,
    migration_verdict,
)
from cloudfall.app import (
    _LIFECYCLE_EXIT_CODES,
    _LOCKED_EXIT_CODES,
    _NOT_WRITABLE,
    _PLAN_INSTRUCTION,
    _UNKNOWN_CLIENT,
    BackupArgs,
    ComponentArgs,
    DataMigrateArgs,
    DeployArgs,
    DomainApplyArgs,
    DomainObserveArgs,
    EngineArgs,
    Fleet,
    MigrateArgs,
    Payload,
    ProjectArgs,
    _agent_gate,
    _AgentGate,
    _Approving,
    _call_arguments,
    _config_invalid,
    _gated,
    _inside_project,
    _lifecycle_failed,
    _not_writable,
    _payload_document,
    _plan_evidence,
    _step_runner,
    _unwatched,
    _with_agent_approval,
    app,
)
from cloudfall.commands import snake_case_keys
from cloudfall.component_lock import ERROR_LOCK_RECORD_INVALID, clear_lock, find_lock
from cloudfall.decision import ApprovalChannel

# treaty reads the options' types at registration
from cloudfall.domain import ReleaseId, ResourceId  # noqa: TC001
from cloudfall.lifecycle import (
    ERROR_DATA_COPY_PREFLIGHT_REFUSED,
    ERROR_EXECUTION_FAILED,
    DataCopySchemas,
    DeployOptions,
    DomainApplied,
    DomainApply,
    DomainObserve,
    DomainObserved,
    EngineContext,
    LifecycleError,
    LifecyclePreview,
    LifecycleResult,
    StepRunner,
    SystemNameResolver,
    apply_domain,
    backup_service,
    deploy,
    health,
    migrate_data,
    observe_domain,
    preview_data_migration,
    preview_deploy,
    preview_domain_apply,
    preview_restart,
    preview_rollback,
    restart,
    rollback,
    verify_backup,
)
from cloudfall.migrate import MigrateError, StepStatus, execute_migration
from cloudfall.release_approval import (
    APPROVALS_DIRECTORY,
    AUTOMATIC_PLAN,
    ERROR_DEPLOYMENT_APPROVAL_MISSING,
    VALID_FOR_DEFAULT,
    VALID_FOR_MAXIMUM,
    VALID_FOR_MINIMUM,
    ApprovalCheck,
    Approver,
    ReleaseApprovalError,
    ValidityHours,
    approve_release,
    deployment_approval,
    release_candidate,
    rollback_approval,
    write_approval,
)
from cloudfall.release_approval import (
    ERROR_RECORD_INVALID as ERROR_APPROVAL_RECORD_INVALID,
)
from cloudfall.server_locks import (
    clear_server_locks,
    read_server_locks,
    unread_server_locks,
)
from cloudfall.validation import ConfigValidationError, SchemaCatalog

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping

    from cloudfall.agent_tools import AgentConfig


# health


@dataclass(frozen=True, slots=True, kw_only=True)
class HealthArgs(EngineArgs):
    """Arguments of ``health``."""

    component: ResourceId = Arg(description="Component to probe")


class HealthPayload(Payload):
    """``health``: the probe's result on every server of the component."""

    command = "health"


@app.command(
    "health",
    description=(
        "Probe one component's declared health check; an unhealthy result "
        "exits non-zero with the result in data"
    ),
    danger_level="safe",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
        "ENGINE_STEP_FAILED",
        "UNHEALTHY",
    ],
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[("Probe one component", "cloudfall health crm-backend")],
)
def health_command(args: HealthArgs, ctx: Ctx, fleet: Fleet) -> HealthPayload:
    """Run the health playbook and answer whether every server passed."""
    try:
        result = health(args.context(fleet, ctx), args.component)
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    payload = HealthPayload(result.as_dict())
    if not result.healthy:
        message = f"{args.component} failed its health check"
        raise Exit.UNHEALTHY(message, data=payload)
    return payload


# backup run, verify


backup = app.group("backup", description="Run and prove declared service backups")


@dataclass(frozen=True, slots=True)
class BackedUp:
    """The receipt one backup or restore check wrote."""

    effect: str
    status: str
    receipt: dict[str, object] = Out(ordered=True)
    path: Path = Path()


def _backed_up(body: Mapping[str, object]) -> BackedUp:
    return BackedUp(
        effect="created",
        status=str(body["status"]),
        receipt=dict(cast("Mapping[str, object]", body["receipt"])),
        path=Path(str(body["path"])),
    )


_BACKUP_EXIT_CODES = [
    "PROJECT_INVALID",
    "PROJECT_FORMAT_UNSUPPORTED",
    "CONFIG_INVALID",
    "PRECONDITION",
    "ENGINE_STEP_FAILED",
]


@backup.command(
    "run",
    description="Run the declared backup for one service and keep its receipt",
    danger_level="mutating",
    exit_codes=_BACKUP_EXIT_CODES,
    timeout=None,
    supports_raw_payload=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[("Back up one database service", "cloudfall backup run postgresql-main")],
)
def backup_run(args: BackupArgs, ctx: Ctx, fleet: Fleet) -> BackedUp:
    """Run the backup playbook for the service."""
    try:
        body = backup_service(
            args.context(fleet, ctx), args.service, fleet.path(args.backups)
        )
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    return _backed_up(body)


@backup.command(
    "verify",
    description="Prove the newest backup restores for one service",
    danger_level="mutating",
    exit_codes=_BACKUP_EXIT_CODES,
    timeout=None,
    supports_raw_payload=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[
        (
            "Restore-check one database service",
            "cloudfall backup verify postgresql-main",
        ),
    ],
)
def backup_verify(args: BackupArgs, ctx: Ctx, fleet: Fleet) -> BackedUp:
    """Restore the newest backup into scratch and keep the proof."""
    try:
        body = verify_backup(
            args.context(fleet, ctx), args.service, fleet.path(args.backups)
        )
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    return _backed_up(body)


# migrate


@dataclass(frozen=True, slots=True)
class Migration:
    """The migration plan's steps and how far the run got."""

    effect: str
    status: str
    steps: list[dict[str, object]] = Out(ordered=True)
    completed: int = 0
    next: str | None = None
    step: str | None = None
    approval: dict[str, object] = Out(default_factory=dict, ordered=True)
    """On an agent's plan over MCP: whether a grant lets the confirmed call run.

    On a granted run's result: the agent approval and its record (S-018).
    Empty off MCP, and on any other run's result.
    """


@app.command(
    "migrate",
    description=(
        "Run the resumable end-to-end migration; without --yes it prints the plan "
        "and runs nothing"
    ),
    danger_level="mutating",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
        "PARTIAL_FAILURE",
        "ENGINE_STEP_FAILED",
        "RECORD_INVALID",
    ],
    timeout=None,
    supports_raw_payload=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0", "git": "2.24.0"},
    examples=[
        ("Print the plan", "cloudfall migrate --build crm-backend=main"),
        ("Run it", "cloudfall migrate --build crm-backend=main --yes"),
    ],
)
def migrate(args: MigrateArgs, ctx: Ctx, fleet: Fleet) -> Migration:
    """Run each pending step, saving progress after every one."""
    return _migrate(args, ctx, fleet, None)


def _migrate(
    args: MigrateArgs, ctx: Ctx, fleet: Fleet, approving: _Approving | None
) -> Migration:
    """Migrate, or show the plan; ``approving`` runs an approved proposal."""
    gate = _agent_gate(
        args.proposals, fleet.directory, fleet.inventory, args.schemas, approving
    )
    config = args.config(fleet, ctx)
    if not args.yes or gate is None:
        return _migration(_migrate_run(args, fleet, config), gate, fleet)
    # An agent's confirmed call recomputes the plan its record binds.
    planned = _migration(_migrate_run(args, fleet, config, execute=False), gate, fleet)
    pending = [
        str(step["id"])
        for step in planned.steps
        if step["status"] == StepStatus.PENDING.value
    ]
    if not pending:
        # A finished migration runs nothing, so nothing is gated (S-018-1):
        # it answers complete as it always did.
        return _migration(_migrate_run(args, fleet, config), None, fleet)
    check = gate.check("migrate", migrate_servers(fleet.inventory, pending))

    def run(watch: Callable[[StepRunner], StepRunner]) -> Migration:
        watched = replace(config, run=watch(config.run))
        return _migration(_migrate_run(args, fleet, watched), None, fleet)

    migration, granted = _gated(
        gate,
        check,
        AgentCall("migrate", _call_arguments(args), args.reason, _UNKNOWN_CLIENT),
        plan=dataclasses.asdict(planned),
        evidence=tuple(
            f"pending step: {step['id']}"
            for step in planned.steps
            if step["status"] == StepStatus.PENDING.value
        ),
        execute=run,
        verify=lambda done: migration_verdict(
            done.status, done.completed, len(done.steps)
        ),
    )
    return migration if granted is None else replace(migration, approval=granted)


def _migrate_run(
    args: MigrateArgs, fleet: Fleet, config: AgentConfig, *, execute: bool = True
) -> dict[str, object]:
    """Run the migration, or with ``execute`` false compute its plan alone."""
    try:
        options = args.options(fleet)
        return execute_migration(
            config, options if execute else replace(options, execute=False)
        )
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    except MigrateError as error:
        raise Exit.PRECONDITION(
            error.detail, context={"code": error.code}
        ) from error


def _migration(
    result: Mapping[str, object], gate: _AgentGate | None, fleet: Fleet
) -> Migration:
    """Answer a migration's result; a paused or failed run raises its exit.

    A plan carries the grant check of an agent's call in ``approval``.
    """
    status = str(result["status"])
    steps = cast("list[dict[str, object]]", snake_case_keys(result["steps"]))
    grant = (
        gate.check(
            "migrate",
            migrate_servers(
                fleet.inventory,
                (
                    str(step["id"])
                    for step in steps
                    if step["status"] == StepStatus.PENDING.value
                ),
            ),
        )
        if status == "plan" and gate is not None
        else None
    )
    migration = Migration(
        # A plan is the dry run --yes confirms.
        effect="would_update" if status == "plan" else "updated",
        status=status,
        steps=steps,
        completed=int(cast("int", result["completed"])),
        next=cast("str | None", result.get("next")),
        step=cast("str | None", result.get("step")),
        approval=(
            {}
            if grant is None
            else cast("dict[str, object]", snake_case_keys(grant.as_dict()))
        ),
    )
    failure = _migration_failure(
        migration, cast("Mapping[str, object]", result.get("error", {}))
    )
    if failure is not None:
        raise failure
    return migration


def _migration_failure(
    migration: Migration, error: Mapping[str, object]
) -> CliExit | None:
    """Return the exit a paused or failed run answers with, or None."""
    # The step's own error goes in error.context, beside the plan in data.
    cause = {"step": migration.step, **error}
    if migration.status == "paused":
        message = f"the migration paused at {migration.step}; resume it with --yes"
        if cause.get("code") == ERROR_DEPLOYMENT_APPROVAL_MISSING:
            # A person approves the built release first (S-008-14).
            message = (
                f"the migration paused at {migration.step}: release "
                f"{cause['release']} needs a person's approval; run "
                f"`{cause['command']}` at a terminal, then resume it with --yes"
            )
        return Exit.PARTIAL_FAILURE(message, context=cause, data=migration)
    if (
        migration.status == "error"
        and cause.get("code") == ERROR_APPROVAL_RECORD_INVALID
    ):
        # A broken approval record stops the deploy step as it stops deploy.
        message = f"the migration stopped at {migration.step}: {cause['message']}"
        return Exit.RECORD_INVALID(message, context=cause, data=migration)
    if (
        migration.status == "error"
        and cause.get("code") == ERROR_DATA_COPY_PREFLIGHT_REFUSED
    ):
        # The data step refuses as data copy does: nothing was dumped (S-007).
        message = f"the migration stopped at {migration.step}: {cause['message']}"
        return Exit.PRECONDITION(message, context=cause, data=migration)
    if migration.status == "error":
        message = f"the migration failed at {migration.step}"
        return Exit.ENGINE_STEP_FAILED(message, context=cause, data=migration)
    return None


# deploy, rollback, restart, data copy: --yes runs them; without it they
# validate the request and answer the plan.


@dataclass(frozen=True, slots=True, kw_only=True)
class RollbackArgs(ComponentArgs):
    """Arguments of ``rollback``."""

    release: ReleaseId = Flag(description="Existing release id to activate")


class DeployPayload(Payload):
    """``deploy``: the plan without --yes, the deployed release with it."""

    command = "deploy"
    writes = True


class RollbackPayload(Payload):
    """``rollback``: the plan without --yes, the release switched to with it."""

    command = "rollback"
    writes = True


class RestartPayload(Payload):
    """``restart``: the plan without --yes, the health-gated restart with it."""

    command = "restart"
    writes = True


class DataMigratePayload(Payload):
    """``data copy``: the plan without --yes, the verified restore with it."""

    command = "data copy"
    writes = True


def _plan(preview: LifecyclePreview) -> dict[str, object]:
    # Without --yes the run is treaty's dry run (Flag(confirm=True)).
    return {
        **preview.as_dict(),
        "instruction": _PLAN_INSTRUCTION,
        "effect": "would_update",
    }


def _deploy_approval(
    args: DeployArgs, fleet: Fleet, artifacts: Path
) -> ApprovalCheck | None:
    """Check the release's approval; ``None`` for an ``automatic`` application.

    An ``automatic`` application's approvals folder is never read.
    """
    try:
        return deployment_approval(
            fleet.inventory,
            args.component,
            args.release,
            artifacts=artifacts,
            approvals=fleet.path(args.approvals),
            schemas=args.schemas,
        )
    except ReleaseApprovalError as error:
        if error.code == ERROR_APPROVAL_RECORD_INVALID:
            raise Exit.RECORD_INVALID(
                error.detail, context={"code": error.code}
            ) from error
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error


@app.command(
    "deploy",
    description=(
        "Deploy one built component release behind its health gate; without "
        "--yes it shows the plan. A release of an application that declares "
        "approval: manual deploys only once a person approved it with "
        "cloudfall release approve"
    ),
    danger_level="mutating",
    exit_codes=[*_LIFECYCLE_EXIT_CODES, *_LOCKED_EXIT_CODES],
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        (
            "Show the plan",
            "cloudfall deploy crm-backend --release 20260101T000000Z-abcdef0",
        ),
        (
            "Deploy it",
            "cloudfall deploy crm-backend --release 20260101T000000Z-abcdef0 --yes",
        ),
    ],
)
def deploy_command(args: DeployArgs, ctx: Ctx, fleet: Fleet) -> DeployPayload:
    """Activate the release on the component's servers, or show the plan."""
    return _deploy(args, ctx, fleet, None)


def _deploy(
    args: DeployArgs, ctx: Ctx, fleet: Fleet, approving: _Approving | None
) -> DeployPayload:
    """Deploy, or show the plan; ``approving`` runs an approved agent proposal."""
    context = args.context(fleet, ctx)
    artifacts = fleet.path(args.artifacts)
    gate = _agent_gate(
        args.proposals, fleet.directory, fleet.inventory, args.schemas, approving
    )
    try:
        approval = _deploy_approval(args, fleet, artifacts)
        if not args.yes:
            shown = preview_deploy(context, args.component, args.release, artifacts)
            return _deploy_plan(
                shown,
                approval,
                None if gate is None else gate.check("deploy", shown.servers),
            )
        # Refused before the inventory render or any playbook: nothing on a
        # server changes and no receipt is written.
        if approval is not None and approval.counting is None:
            raise approval.refusal()
        # An agent's confirmed call recomputes the plan its record binds.
        preview = (
            None
            if gate is None
            else preview_deploy(context, args.component, args.release, artifacts)
        )
        check = (
            None if gate is None or preview is None
            else gate.check("deploy", preview.servers)
        )
        options = DeployOptions(
            environment_file=(
                fleet.path(args.env_file) if args.env_file is not None else None
            ),
            receipt_directory=fleet.path(args.releases),
            approved_sha256=(
                None if approval is None else approval.candidate.artifact_sha256
            ),
        )
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error

    def run(watch: Callable[[StepRunner], StepRunner]) -> LifecycleResult:
        try:
            return deploy(
                replace(context, run=watch(context.run)),
                args.component,
                args.release,
                artifacts,
                options,
            )
        except LifecycleError as error:
            raise _lifecycle_failed(error) from error

    used = dict(AUTOMATIC_PLAN) if approval is None else approval.used()
    granted: dict[str, object] | None = None
    if gate is None or preview is None or check is None:
        result = run(_unwatched)
    else:
        plan = _payload_document(_deploy_plan(preview, approval, check))
        result, granted = _gated(
            gate,
            check,
            AgentCall("deploy", _call_arguments(args), args.reason, _UNKNOWN_CLIENT),
            plan=plan,
            evidence=_plan_evidence(plan),
            execute=run,
            verify=lambda done: health_verdict(
                healthy=done.healthy, servers=done.servers
            ),
            component=args.component,
        )
    if granted is None:
        return DeployPayload(
            {**result.as_dict(), "effect": "updated", "approval": used}
        )
    # The release approval's own policy (manual or automatic) stays beside
    # the grant's, under its own name (S-008, S-018-5).
    release = {
        ("release_policy" if key == "policy" else key): value
        for key, value in used.items()
    }
    return DeployPayload(
        {
            **result.as_dict(),
            "effect": "updated",
            "approval": {**release, **granted},
        }
    )


def _deploy_plan(
    preview: LifecyclePreview,
    approval: ApprovalCheck | None,
    check: GrantCheck | None,
) -> DeployPayload:
    """Return the plan ``deploy`` answers without ``--yes``."""
    return DeployPayload(
        _with_agent_approval(
            {
                **_plan(preview),
                "approval": (
                    dict(AUTOMATIC_PLAN) if approval is None else approval.plan()
                ),
            },
            check,
        )
    )


@app.command(
    "rollback",
    description=(
        "Switch one component back to an existing release; without --yes it "
        "shows the plan"
    ),
    danger_level="mutating",
    exit_codes=[*_LIFECYCLE_EXIT_CODES, *_LOCKED_EXIT_CODES],
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        (
            "Show the plan",
            "cloudfall rollback crm-backend --release 20260101T000000Z-abcdef0",
        ),
    ],
)
def rollback_command(args: RollbackArgs, ctx: Ctx, fleet: Fleet) -> RollbackPayload:
    """Switch the component back to the release, or show the plan."""
    return _rollback(args, ctx, fleet, None)


def _rollback(
    args: RollbackArgs, ctx: Ctx, fleet: Fleet, approving: _Approving | None
) -> RollbackPayload:
    """Roll back, or show the plan; ``approving`` runs an approved proposal."""
    context = args.context(fleet, ctx)
    gate = _agent_gate(
        args.proposals, fleet.directory, fleet.inventory, args.schemas, approving
    )

    def plan() -> tuple[RollbackPayload, GrantCheck | None]:
        # A rollback never waits for an approval, even for a manual
        # application; the plan says so and why (S-008-13).
        preview = preview_rollback(context, args.component, args.release)
        check = None if gate is None else gate.check("rollback", preview.servers)
        payload = RollbackPayload(
            _with_agent_approval(
                {
                    **_plan(preview),
                    "approval": rollback_approval(fleet.inventory, args.component),
                },
                check,
            )
        )
        return payload, check

    def run(watch: Callable[[StepRunner], StepRunner]) -> LifecycleResult:
        try:
            return rollback(
                replace(context, run=watch(context.run)), args.component, args.release
            )
        except LifecycleError as error:
            raise _lifecycle_failed(error) from error

    try:
        if not args.yes:
            return plan()[0]
        planned = None if gate is None else plan()
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    result, granted = _component_run(gate, planned, "rollback", args, run)
    return RollbackPayload(
        {**result.as_dict(), "effect": "updated", **_approval_key(granted)}
    )


@app.command(
    "restart",
    description=(
        "Restart one component behind its health check; without --yes it shows "
        "the plan"
    ),
    danger_level="mutating",
    exit_codes=[*_LIFECYCLE_EXIT_CODES, *_LOCKED_EXIT_CODES],
    timeout=None,
    supports_raw_payload=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[
        ("Show the plan", "cloudfall restart crm-backend"),
        ("Restart it", "cloudfall restart crm-backend --yes"),
    ],
)
def restart_command(args: ComponentArgs, ctx: Ctx, fleet: Fleet) -> RestartPayload:
    """Restart the component, or show the plan."""
    return _restart(args, ctx, fleet, None)


def _restart(
    args: ComponentArgs, ctx: Ctx, fleet: Fleet, approving: _Approving | None
) -> RestartPayload:
    """Restart, or show the plan; ``approving`` runs an approved proposal."""
    context = args.context(fleet, ctx)
    gate = _agent_gate(
        args.proposals, fleet.directory, fleet.inventory, args.schemas, approving
    )

    def plan() -> tuple[RestartPayload, GrantCheck | None]:
        preview = preview_restart(context, args.component)
        check = None if gate is None else gate.check("restart", preview.servers)
        return RestartPayload(_with_agent_approval(_plan(preview), check)), check

    def run(watch: Callable[[StepRunner], StepRunner]) -> LifecycleResult:
        try:
            return restart(replace(context, run=watch(context.run)), args.component)
        except LifecycleError as error:
            raise _lifecycle_failed(error) from error

    try:
        if not args.yes:
            return plan()[0]
        planned = None if gate is None else plan()
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    result, granted = _component_run(gate, planned, "restart", args, run)
    return RestartPayload(
        {**result.as_dict(), "effect": "updated", **_approval_key(granted)}
    )


def _approval_key(granted: dict[str, object] | None) -> dict[str, object]:
    """Return the result's ``approval`` of a granted run; nothing for another."""
    return {} if granted is None else {"approval": granted}


def _component_run(
    gate: _AgentGate | None,
    planned: tuple[Payload, GrantCheck | None] | None,
    tool: str,
    args: ComponentArgs,
    run: Callable[[Callable[[StepRunner], StepRunner]], LifecycleResult],
) -> tuple[LifecycleResult, dict[str, object] | None]:
    """Run a ``rollback`` or ``restart``; an agent's, gated (S-018)."""
    if gate is None or planned is None:
        return run(_unwatched), None
    payload, check = planned
    if check is None:
        return run(_unwatched), None
    plan = _payload_document(payload)
    return _gated(
        gate,
        check,
        AgentCall(tool, _call_arguments(args), args.reason, _UNKNOWN_CLIENT),
        plan=plan,
        evidence=_plan_evidence(plan),
        execute=run,
        verify=lambda done: health_verdict(healthy=done.healthy, servers=done.servers),
        component=args.component,
    )


# lock clear: a person removes the lock a run left behind (#221)


lock_group = app.group(
    "lock",
    description=(
        "Clear the lock a deploy, rollback, restart or build of one component "
        "left behind"
    ),
)


@dataclass(frozen=True, slots=True, kw_only=True)
class LockClearArgs(EngineArgs):
    """Arguments of ``lock clear``."""

    # Not checked against the config: a component removed since its run
    # died must still be clearable (on the management host; its servers are
    # known only from the config).
    component: ResourceId = Arg(description="Component whose lock is cleared")


class LockClearPayload(Payload):
    """``lock clear``: the lock that was cleared, or that there was none."""

    command = "lock clear"
    writes = True


@lock_group.command(
    "clear",
    # A person decides that no run of the component is going on; no agent
    # tool stands in for it. They type the component id at a terminal, which
    # no flag answers. requires_person keeps it off MCP; mcp=False says so too.
    mcp=False,
    requires_person=True,
    description=(
        "Show one component's lock on this host and on each of its servers, "
        "who took it and how long ago, and remove them once a person types the "
        "component id at a terminal; a lock whose process still runs on this "
        "host is never removed"
    ),
    danger_level="mutating",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "CONFLICT",
        "RECORD_INVALID",
        "ENGINE_STEP_FAILED",
    ],
    supports_raw_payload=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[
        (
            "Clear the locks a killed deploy left, typing the component id",
            "cloudfall lock clear crm-backend",
        ),
    ],
)
def lock_clear(args: LockClearArgs, ctx: Ctx, fleet: Fleet) -> LockClearPayload:
    """Remove the component's locks once a person typed its id."""
    context = args.context(fleet, ctx)
    try:
        held = find_lock(fleet.directory, args.component)
        if held is not None and held.stale is False:
            # Refused before any server is read: the process visibly runs.
            clear_lock(held)
        servers = read_server_locks(context, args.component)
        answer: dict[str, object] = {
            "status": "ok",
            "component": args.component.value,
            "lock": {} if held is None else held.as_dict(),
            "serverLocks": [lock.as_dict() for lock in servers.held],
            "unreadServers": [server.value for server in servers.unread],
        }
        if held is None and not servers.held:
            if servers.unread:
                # No lock found is not no lock held: a server not reached may
                # hold one (#271).
                raise unread_server_locks(args.component, servers.unread)
            return LockClearPayload({**answer, "cleared": False, "effect": "noop"})
        found = [] if held is None else [held.describe()]
        if servers.held or servers.unread:
            found.append(servers.describe())
        # Off a terminal this ends with PERSON_REQUIRED, and a mistyped id
        # with ATTESTATION_MISMATCH, before any lock is touched.
        ctx.attest(
            f"{'. '.join(found)}. Clearing the locks lets the next deploy, "
            f"rollback, restart or build of {args.component} start. Type the "
            "component id to clear them",
            expected=args.component.value,
        )
        # The servers first: one not cleared fails the command before the
        # lock here goes, so a second look shows both again.
        clear_server_locks(context, args.component, servers)
        if held is not None:
            clear_lock(held)
    except LifecycleError as error:
        context_fields = {**error.context, "code": error.code}
        if error.code == ERROR_LOCK_RECORD_INVALID:
            raise Exit.RECORD_INVALID(error.detail, context=context_fields) from error
        if error.code == ERROR_EXECUTION_FAILED:
            raise Exit.ENGINE_STEP_FAILED(
                error.detail, context=context_fields
            ) from error
        raise Exit.CONFLICT(error.detail, context=context_fields) from error
    return LockClearPayload({**answer, "cleared": True, "effect": "deleted"})


# release approve: a person's record that one release may be deployed (S-008)


release_group = app.group(
    "release", description="Record a person's approval of one built release"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReleaseApproveArgs(ProjectArgs):
    """Arguments of ``release approve``."""

    component: ResourceId = Arg(description="Component whose release is approved")
    release: ReleaseId = Flag(
        description="Release id produced by cloudfall-engine artifact build"
    )
    artifacts: Path = Flag(
        default=Path("tmp/artifacts"),
        description="Artifact directory (default: tmp/artifacts)",
    )
    approvals: Path = Flag(
        default=Path(APPROVALS_DIRECTORY),
        description=(
            f"Directory the approval record is written to (default: "
            f"{APPROVALS_DIRECTORY})"
        ),
    )
    valid_for: int = Flag(
        default=VALID_FOR_DEFAULT,
        description=(
            f"Hours the approval counts for, {VALID_FOR_MINIMUM} to "
            f"{VALID_FOR_MAXIMUM} (default: {VALID_FOR_DEFAULT})"
        ),
    )
    approver: str | None = Flag(
        default=None,
        description="Who is approving (default: the USER environment variable)",
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project; check the validity."""
        _inside_project(self.artifacts, "artifacts")
        _inside_project(self.approvals, "approvals")
        self.validity()

    def validity(self) -> ValidityHours:
        """Return how long the approval counts, refusing an out-of-range count."""
        try:
            return ValidityHours(self.valid_for)
        except ReleaseApprovalError as error:
            message = f"--valid-for: {error.detail}"
            raise ParseError(message, context={"flag": "valid-for"}) from error


@dataclass(frozen=True, slots=True)
class ReleaseApproved:
    """The approval record a person wrote, and where it is kept."""

    effect: str
    status: str
    path: str
    approval: dict[str, object] = Out(ordered=True)


@release_group.command(
    "approve",
    # A person approves; no agent tool stands in for it. As with decisions
    # approve, they type the release id at a terminal, which no flag answers,
    # --yes included. requires_person keeps it off MCP too; mcp=False says so
    # here as well.
    mcp=False,
    requires_person=True,
    description=(
        "Approve one built release of one component for deploy; a person types "
        "the release id at a terminal, and nothing is deployed"
    ),
    danger_level="mutating",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
        "PERMISSION_DENIED",
    ],
    supports_raw_payload=True,
    examples=[
        (
            "Approve a release, typing its id at a terminal",
            "cloudfall release approve crm-backend --release 20260101T000000Z-abcdef0",
        ),
    ],
)
def release_approve(
    args: ReleaseApproveArgs, ctx: Ctx, fleet: Fleet
) -> ReleaseApproved:
    """Write the approval record once a person typed the release id."""
    valid_for = args.validity()
    try:
        approver = Approver(
            args.approver if args.approver is not None else ctx.env.get("USER", "")
        )
        candidate = release_candidate(
            fleet.inventory,
            args.component,
            args.release,
            fleet.path(args.artifacts),
            args.schemas,
        )
    except ReleaseApprovalError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    until = (datetime.now(UTC) + valid_for.duration).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Off a terminal this ends with PERSON_REQUIRED, and a mistyped id with
    # ATTESTATION_MISMATCH, before anything is written: --yes never approves.
    attestation = ctx.attest(
        f"{candidate.describe()}. The approval counts for {valid_for.value} "
        f"hours, until about {until}. Type the release id to approve "
        f"{candidate.release.value}",
        expected=candidate.release.value,
    )
    approval = approve_release(
        candidate,
        approver,
        ApprovalChannel(attestation.channel),
        valid_for,
        attestation.at,
    )
    try:
        path = write_approval(
            approval, fleet.path(args.approvals), SchemaCatalog(args.schemas)
        )
    except ReleaseApprovalError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    return ReleaseApproved(
        effect="created",
        status="ok",
        path=str(path),
        approval=approval.as_document(),
    )


data = app.group("data", description="Migrate data into declared services")


@data.command(
    "copy",
    description=(
        "Dump an external PostgreSQL database and restore it into a declared "
        "service with row-count verification; without --yes it shows the plan"
    ),
    danger_level="mutating",
    exit_codes=_LIFECYCLE_EXIT_CODES,
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        (
            "Show the plan",
            (
                "cloudfall data copy postgresql-main --database crm "
                "--source-url-file source.url"
            ),
        ),
        (
            "Copy only two schemas",
            (
                "cloudfall data copy postgresql-main --database crm "
                "--source-url-file source.url --source-schema public "
                "--source-schema app --yes"
            ),
        ),
    ],
)
def data_copy(
    args: DataMigrateArgs, ctx: Ctx, fleet: Fleet
) -> DataMigratePayload:
    """Restore the source database into the service, or show the plan."""
    return _data_copy(args, ctx, fleet, None)


def _data_copy(
    args: DataMigrateArgs, ctx: Ctx, fleet: Fleet, approving: _Approving | None
) -> DataMigratePayload:
    """Copy, or show the plan; ``approving`` runs an approved proposal."""
    context = args.context(fleet, ctx)
    source = fleet.path(args.source_url_file)
    gate = _agent_gate(
        args.proposals, fleet.directory, fleet.inventory, args.schemas, approving
    )

    def plan(schemas: DataCopySchemas) -> tuple[DataMigratePayload, GrantCheck | None]:
        preview = preview_data_migration(
            context, args.service, args.database, source, schemas
        )
        check = None if gate is None else gate.check("data_copy", preview.servers)
        return DataMigratePayload(_with_agent_approval(_plan(preview), check)), check

    try:
        schemas = args.source_schemas()
        if not args.yes:
            return plan(schemas)[0]
        planned = None if gate is None else plan(schemas)
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error

    def run(watch: Callable[[StepRunner], StepRunner]) -> dict[str, object]:
        try:
            return migrate_data(
                replace(context, run=watch(context.run)),
                args.service,
                args.database,
                source,
                fleet.path(args.data_migrations),
                schemas=schemas,
            )
        except LifecycleError as error:
            raise _lifecycle_failed(error) from error

    if gate is None or planned is None or planned[1] is None:
        return DataMigratePayload({**run(_unwatched), "effect": "updated"})
    document = _payload_document(planned[0])
    body, granted = _gated(
        gate,
        planned[1],
        AgentCall("data_copy", _call_arguments(args), args.reason, _UNKNOWN_CLIENT),
        plan=document,
        evidence=_plan_evidence(document),
        execute=run,
        verify=lambda done: data_copy_verdict(
            Path(str(done["receipt"])) if done.get("receipt") is not None else None
        ),
    )
    return DataMigratePayload(
        {**body, "effect": "updated", **_approval_key(granted)}
    )


domains = app.group(
    "domains", description="Converge declared Domains on their proxy servers"
)


class DomainApplyPayload(Payload):
    """``domains apply``: the plan without --yes, the receipt with it."""

    command = "domains apply"
    writes = True


@domains.command(
    "apply",
    description=(
        "Render one Domain's virtual host on its proxy server alone, issuing "
        "its certificate with --issue-certificate; without --yes it shows the plan"
    ),
    danger_level="mutating",
    exit_codes=_LIFECYCLE_EXIT_CODES,
    timeout=None,
    has_network_io=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        ("Show the plan", "cloudfall domains apply crm-site"),
        (
            "Apply it and issue its certificate",
            "cloudfall domains apply crm-site --issue-certificate --yes",
        ),
    ],
)
def domains_apply(
    args: DomainApplyArgs, ctx: Ctx, fleet: Fleet
) -> DomainApplyPayload:
    """Converge the Domain on its proxy server alone, or show the plan."""
    return _domains_apply(args, ctx, fleet, None)


def _domains_apply(
    args: DomainApplyArgs, ctx: Ctx, fleet: Fleet, approving: _Approving | None
) -> DomainApplyPayload:
    """Apply, or show the plan; ``approving`` runs an approved proposal."""
    context = args.context(fleet, ctx)
    request = DomainApply(
        domain_id=args.domain,
        issue_certificate=args.issue_certificate,
        receipt_directory=fleet.path(args.deployments),
    )
    gate = _agent_gate(
        args.proposals, fleet.directory, fleet.inventory, args.schemas, approving
    )

    def plan() -> tuple[DomainApplyPayload, GrantCheck | None]:
        preview = preview_domain_apply(context, request, SystemNameResolver())
        check = (
            None if gate is None else gate.check("domains_apply", (preview.server,))
        )
        payload = DomainApplyPayload(
            _with_agent_approval(
                {
                    **preview.as_dict(),
                    "instruction": _PLAN_INSTRUCTION,
                    "effect": "would_update",
                },
                check,
            )
        )
        return payload, check

    def run(watch: Callable[[StepRunner], StepRunner]) -> DomainApplied:
        try:
            return apply_domain(
                replace(context, run=watch(context.run)),
                request,
                SystemNameResolver(),
            )
        except LifecycleError as error:
            raise _lifecycle_failed(error) from error

    try:
        if not args.yes:
            return plan()[0]
        planned = None if gate is None else plan()
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    if gate is None or planned is None or planned[1] is None:
        return DomainApplyPayload({**run(_unwatched).as_dict(), "effect": "updated"})
    document = _payload_document(planned[0])
    applied, granted = _gated(
        gate,
        planned[1],
        AgentCall(
            "domains_apply", _call_arguments(args), args.reason, _UNKNOWN_CLIENT
        ),
        plan=document,
        evidence=_plan_evidence(document),
        execute=run,
        verify=lambda done: domains_verdict(
            _observe_domains(
                context, (done.domain_id,), fleet.path(args.deployments)
            )
        ),
    )
    return DomainApplyPayload(
        {**applied.as_dict(), "effect": "updated", **_approval_key(granted)}
    )


def _observe_domains(
    context: EngineContext, domains: Iterable[ResourceId], receipts: Path
) -> tuple[DomainObserved, ...]:
    """Read each Domain on its proxy server, as ``domains observe`` does.

    The verify step of a granted ``domains_apply`` or ``converge_domains``
    (S-018): the inventory and readings go to a scratch directory.
    """
    observed: list[DomainObserved] = []
    with tempfile.TemporaryDirectory(prefix="cloudfall-domains-verify-") as scratch:
        reading = replace(
            context, inventory_file=Path(scratch) / "ansible-inventory.json"
        )
        for domain in domains:
            try:
                observed.append(
                    observe_domain(
                        reading,
                        DomainObserve(
                            domain_id=domain,
                            receipt_directory=receipts,
                            reading_file=Path(scratch) / f"{domain.value}.json",
                        ),
                    )
                )
            except LifecycleError as error:
                raise _lifecycle_failed(error) from error
            except ConfigValidationError as error:
                raise _config_invalid(error) from error
    return tuple(observed)


class DomainObservePayload(Payload):
    """``domains observe``: the Domain as read on its proxy server."""

    command = "domains observe"


@domains.command(
    "observe",
    description=(
        "Read one Domain's virtual host, certificate and certbot.timer on its "
        "proxy server, and compare the vhost with the last receipt; changes nothing"
    ),
    danger_level="safe",
    exit_codes=_LIFECYCLE_EXIT_CODES,
    timeout=None,
    has_network_io=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[
        ("Read one Domain on its proxy server", "cloudfall domains observe crm-site")
    ],
)
def domains_observe(
    args: DomainObserveArgs, ctx: Ctx, fleet: Fleet
) -> DomainObservePayload:
    """Read the Domain on its proxy server; a missing file is a reading."""
    with tempfile.TemporaryDirectory(prefix="cloudfall-domains-observe-") as scratch:
        context = EngineContext(
            project_directory=fleet.directory,
            schema_directory=args.schemas,
            engine_directory=args.engine,
            inventory_file=Path(scratch) / "ansible-inventory.json",
            run=_step_runner(ctx, fleet.directory),
        )
        request = DomainObserve(
            domain_id=args.domain,
            receipt_directory=fleet.path(args.deployments),
            reading_file=Path(scratch) / "reading.json",
        )
        try:
            observed = observe_domain(context, request)
        except LifecycleError as error:
            raise _lifecycle_failed(error) from error
        except ConfigValidationError as error:
            raise _config_invalid(error) from error
    return DomainObservePayload(observed.as_dict())
