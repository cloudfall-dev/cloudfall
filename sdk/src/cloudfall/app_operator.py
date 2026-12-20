"""``operator list``, ``show``, ``approve``, ``mark-interrupted``, ``run``.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from types import UnionType
from typing import TYPE_CHECKING, get_args, get_origin, get_type_hints

from treaty import Arg, Ctx, Exit, Flag, Out, ParseError, Subprocess

from cloudfall.agent_gate import BINDING_CHANGED
from cloudfall.agent_server import (
    PROJECT_BOUND_FIELDS,
    McpServeArgs,
    ServerMode,
    ServerRoot,
)
from cloudfall.app import (
    _BY_DESCRIPTION,
    _CONFIRM_DEAD_DESCRIPTION,
    _UNRECORDED_ARGUMENTS,
    ComponentArgs,
    DataMigrateArgs,
    DeployArgs,
    DomainApplyArgs,
    Fleet,
    MigrateArgs,
    Payload,
    ProposalArgs,
    _Approving,
    _decision_failed,
    _inside_project,
    _lifecycle_failed,
    _operator_failed,
    _proposal_failed,
    _refuse_unconfirmed,
    _sops_decrypt,
    _step_runner,
    _warn_unreadable,
    app,
)
from cloudfall.app_lifecycle import (
    RollbackArgs,
    _data_copy,
    _deploy,
    _domains_apply,
    _migrate,
    _restart,
    _rollback,
)
from cloudfall.app_mcp import (
    _converge_baseline_handler,
    _converge_domains_handler,
    _converge_services_handler,
)
from cloudfall.decision import ApprovalChannel, DecisionError

# treaty reads the options' types at registration
from cloudfall.domain import ResourceId  # noqa: TC001
from cloudfall.lifecycle import EngineContext, LifecycleError
from cloudfall.operator import (
    AlertFeed,
    ApproveOptions,
    CheckIn,
    DriftCheck,
    Executor,
    GatewayAlertFeed,
    HeartbeatCheckInError,
    OperatorError,
    PassKind,
    ProposalStatus,
    TriggerKind,
    Wake,
    WakeRouteError,
    alert_resolution_verifier,
    autonomous_pass,
    declared_heartbeat,
    drift_resolution_verifier,
    engine_auditor,
    engine_executor,
    gateway_feed,
    gateway_heartbeat,
    gateway_wake_route,
    refuse_not_open,
    watch,
)
from cloudfall.operator import approve as approve_proposal
from cloudfall.operator import mark_interrupted as mark_proposal_interrupted
from cloudfall.record_files import printable
from cloudfall.resources import default_engine_directory
from cloudfall.secrets import SopsSecretProvider

if TYPE_CHECKING:
    from collections.abc import Callable

    from cloudfall.audit import AuditReport
    from cloudfall.operator import OperatorProposal


# operator list, show


operator = app.group(
    "operator", description="Read and act on the operator's proposal receipts"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ShowProposalArgs(ProposalArgs):
    """Arguments of ``operator show``."""

    proposal: ResourceId = Arg(description="Proposal id")


class ProposalsPayload(Payload):
    """``operator list``: every proposal receipt, oldest first."""

    command = "operator list"


class ProposalPayload(Payload):
    """``operator show``: one proposal receipt."""

    command = "operator show"


@operator.command(
    "list",
    description="List proposal receipts, oldest first",
    danger_level="safe",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "RECORD_INVALID",
        "NOT_FOUND",
    ],
    examples=[("List the operator's proposals", "cloudfall operator list")],
)
def operator_list(args: ProposalArgs, ctx: Ctx, fleet: Fleet) -> ProposalsPayload:
    """Answer every proposal receipt the operator wrote.

    A receipt that cannot be read is skipped with a ``RECORD_UNREADABLE``
    warning naming it.
    """
    try:
        listing = args.store(fleet).list()
    except OperatorError as error:
        raise _proposal_failed(error) from error
    _warn_unreadable(ctx, listing.unreadable)
    proposals = [proposal.as_document() for proposal in listing.records]
    return ProposalsPayload({"status": "ok", "proposals": proposals})


@operator.command(
    "show",
    description="Show one proposal receipt",
    danger_level="safe",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "RECORD_INVALID",
        "NOT_FOUND",
    ],
    examples=[("Show one proposal", "cloudfall operator show nginx-down-20260101")],
)
def operator_show(args: ShowProposalArgs, _ctx: Ctx, fleet: Fleet) -> ProposalPayload:
    """Answer one proposal receipt, or say there is none."""
    try:
        proposal = args.store(fleet).load(args.proposal)
    except OperatorError as error:
        raise _proposal_failed(error) from error
    return ProposalPayload({"status": "ok", "proposal": proposal.as_document()})


# operator approve


@dataclass(frozen=True, slots=True, kw_only=True)
class OperatorEngineArgs(ProposalArgs):
    """Options of an operator command that runs engine playbooks."""

    engine: Path = Flag(
        default=default_engine_directory(),
        description="Engine directory containing ansible contracts (default: bundled)",
    )
    inventory_file: Path = Flag(
        default=Path("tmp/ansible-inventory.json"),
        description="Rendered inventory path (default: tmp/ansible-inventory.json)",
    )
    observed: Path = Flag(
        default=Path("tmp/observed"),
        description=(
            "Server snapshot directory drift checks refresh and verify against "
            "(default: tmp/observed)"
        ),
    )
    gateway_url: str | None = Flag(
        default=None,
        description="Alerts endpoint (default: derived from the declared gateway)",
    )
    secrets_dir: Path = Flag(
        default=Path("secrets"),
        description=(
            "sops-encrypted secrets directory owner role passwords are read "
            "from (default: secrets)"
        ),
        secret=False,
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        ProposalArgs.__post_init__(self)
        _inside_project(self.inventory_file, "inventory-file")
        _inside_project(self.observed, "observed")
        _inside_project(self.secrets_dir, "secrets-dir")

    def executor(
        self, fleet: Fleet, ctx: Ctx
    ) -> Executor:
        """Return the runner of a proposal's operation, reading owner passwords."""
        return engine_executor(
            self.context(fleet, ctx),
            SopsSecretProvider(
                secrets_directory=fleet.path(self.secrets_dir),
                decrypt=_sops_decrypt(ctx),
            ),
        )

    def context(self, fleet: Fleet, ctx: Ctx) -> EngineContext:
        """Return the engine contract, with steps run through ``ctx.run``."""
        return EngineContext(
            project_directory=fleet.directory,
            schema_directory=self.schemas,
            engine_directory=self.engine,
            inventory_file=fleet.path(self.inventory_file),
            run=_step_runner(ctx, fleet.directory),
        )

    def auditor(
        self, fleet: Fleet, ctx: Ctx, limit: ResourceId | None = None
    ) -> Callable[[], AuditReport]:
        """Return the audited drift check over the operator's observations.

        ``limit`` inspects one declared server alone.
        """
        return engine_auditor(
            self.context(fleet, ctx),
            fleet.inventory,
            fleet.path(self.observed),
            limit,
        )

    def verifier_for(
        self, fleet: Fleet, ctx: Ctx, feed: Callable[[], AlertFeed]
    ) -> Callable[[OperatorProposal], Callable[[OperatorProposal], bool]]:
        """Return how a proposal's resolution is verified, by its trigger.

        A drift proposal's verify step inspects the proposal's server alone,
        the one its execution was limited to.
        """

        def verifier(
            proposal: OperatorProposal,
        ) -> Callable[[OperatorProposal], bool]:
            if proposal.trigger_kind is TriggerKind.ALERT:
                return alert_resolution_verifier(feed())
            return drift_resolution_verifier(
                self.auditor(fleet, ctx, proposal.operation_server)
            )

        return verifier


@dataclass(frozen=True, slots=True, kw_only=True)
class OperatorApproveArgs(OperatorEngineArgs):
    """Arguments of ``operator approve``."""

    proposal: ResourceId = Arg(description="Proposal id")
    verify_timeout: float = Flag(
        default=180.0,
        description="Seconds to wait for the trigger to resolve (default: 180)",
    )
    gateway_ca: Path | None = Flag(default=None, description="Gateway CA file")
    gateway_cert: Path | None = Flag(
        default=None, description="Client certificate for the gateway"
    )
    gateway_key: Path | None = Flag(
        default=None, description="Client key for the gateway", secret=False
    )

    def feed(self, fleet: Fleet) -> AlertFeed:
        """Return the gateway's alert feed, which an alert proposal needs."""
        if (
            self.gateway_ca is None
            or self.gateway_cert is None
            or self.gateway_key is None
        ):
            message = (
                "approving an alert-triggered proposal requires --gateway-ca, "
                "--gateway-cert, and --gateway-key"
            )
            raise Exit.PRECONDITION(
                message, context={"code": "operator_gateway_material_missing"}
            )
        return _gateway_feed(
            fleet,
            self.gateway_ca,
            self.gateway_cert,
            self.gateway_key,
            self.gateway_url,
        )


def _gateway_feed(
    fleet: Fleet, ca: Path, cert: Path, key: Path, url: str | None
) -> GatewayAlertFeed:
    try:
        return gateway_feed(
            fleet.inventory,
            ca_path=ca,
            certificate_path=cert,
            key_path=key,
            url_override=url,
        )
    except OperatorError as error:
        raise _operator_failed(error) from error


@dataclass(frozen=True, slots=True)
class Approved:
    """One proposal receipt after its approved run."""

    effect: str
    status: str
    proposal: dict[str, object] = Out(ordered=True)


@operator.command(
    "approve",
    # A person approves; no agent tool stands in for it. As with decisions
    # approve, they type the proposal id at a terminal, which no flag
    # answers, --yes included. requires_person keeps it off MCP too; mcp=False
    # says so here as well.
    mcp=False,
    requires_person=True,
    description=(
        "Execute a proposal and verify its trigger resolves; a person types "
        "the proposal id at a terminal, and `operator show` previews it. An "
        "agent's proposal runs its stored tool call once its plan, commit and "
        "uncommitted changes still match, verified by the tool's own check"
    ),
    danger_level="mutating",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "NOT_FOUND",
        "PRECONDITION",
        "UNAVAILABLE",
        "RECORD_INVALID",
        "ENGINE_STEP_FAILED",
        "NOT_VERIFIED",
        # An agent proposal's command: a component lock another run holds,
        # a migration that stopped partway.
        "CONFLICT",
        "PARTIAL_FAILURE",
    ],
    timeout=None,
    supports_raw_payload=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[
        (
            "Approve and run one proposal, typing its id at a terminal",
            "cloudfall operator approve nginx-down-20260101",
        ),
    ],
)
def operator_approve(
    args: OperatorApproveArgs, ctx: Ctx, fleet: Fleet
) -> Approved:
    """Run the proposal's operation once a person typed its id, then verify it."""
    store = args.store(fleet)
    verifier_for = args.verifier_for(fleet, ctx, partial(args.feed, fleet))
    try:
        recorded = store.load(args.proposal)
        if recorded.trigger_kind is TriggerKind.AGENT:
            return _approve_agent_proposal(args, ctx, fleet, recorded)
        verifier = verifier_for(recorded)
        # Off a terminal this ends with PERSON_REQUIRED, and a mistyped id with
        # ATTESTATION_MISMATCH, before anything runs: --yes never approves.
        attestation = ctx.attest(
            f"{recorded.diagnosis_summary}. It runs "
            f"{' '.join(recorded.command)}. Type the proposal id to approve "
            f"{recorded.resource_id.value} and run it",
            expected=recorded.resource_id.value,
        )
        proposal = approve_proposal(
            store,
            args.proposal,
            args.executor(fleet, ctx),
            verifier,
            ApproveOptions(verify_timeout_seconds=args.verify_timeout),
            via=ApprovalChannel(attestation.channel),
        )
    except OperatorError as error:
        raise _operator_failed(error) from error
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    verified = proposal.status is ProposalStatus.VERIFIED
    approved = Approved(
        effect="updated",
        status="ok" if verified else "failed",
        proposal=proposal.as_document(),
    )
    if not verified:
        message = "the run finished but its trigger did not resolve"
        raise Exit.NOT_VERIFIED(message, data=approved)
    return approved


def _approve_agent_proposal(
    args: OperatorApproveArgs, ctx: Ctx, fleet: Fleet, recorded: OperatorProposal
) -> Approved:
    """Run an agent proposal's stored request once a person typed its id (S-018).

    The request runs through its own command, as the agent's confirmed call
    would have, with the proposal as its approval: the command recomputes
    the plan and the binding and refuses any difference before an engine
    step, and the tool's own check settles the record.
    """
    request = recorded.request
    if request is None:
        # OperatorProposal refuses an agent record without its request.
        message = f"agent proposal {recorded.resource_id.value} holds no request"
        raise ValueError(message)
    attestation = ctx.attest(
        f"{printable(recorded.diagnosis_summary)}. "
        f"It runs {' '.join(recorded.command)} "
        f"with {json.dumps(dict(request.arguments), sort_keys=True)} on "
        f"{', '.join(server.value for server in recorded.operation_servers)}. "
        f"Type the proposal id to approve {recorded.resource_id.value} and run it",
        expected=recorded.resource_id.value,
    )
    try:
        refuse_not_open(recorded)
    except OperatorError as error:
        raise _operator_failed(error) from error
    _run_stored_request(
        args,
        ctx,
        fleet,
        _Approving(proposal=recorded, via=ApprovalChannel(attestation.channel)),
    )
    proposal = args.store(fleet).load(recorded.resource_id)
    verified = proposal.status is ProposalStatus.VERIFIED
    approved = Approved(
        effect="updated",
        status="ok" if verified else "failed",
        proposal=proposal.as_document(),
    )
    if not verified:
        message = "the run finished but the tool's own check did not pass"
        raise Exit.NOT_VERIFIED(message, data=approved)
    return approved


def _run_stored_request(
    args: OperatorApproveArgs, ctx: Ctx, fleet: Fleet, approving: _Approving
) -> None:
    """Run an approved agent proposal's request through the tool's own command."""
    request = approving.proposal.request
    if request is None:
        message = "an approved agent proposal holds its request"
        raise ValueError(message)
    converge = _CONVERGE_HANDLERS.get(request.tool)
    if converge is not None:
        mcp_args = McpServeArgs(
            project=fleet.directory,
            schemas=args.schemas,
            engine=args.engine,
            inventory_file=args.inventory_file,
            observed=args.observed,
            proposals=args.proposals,
            secrets_dir=args.secrets_dir,
        )
        root = ServerRoot(ServerMode.PROJECT, fleet.directory)

        def context(call: Ctx) -> EngineContext:
            return EngineContext(
                project_directory=fleet.directory,
                schema_directory=args.schemas,
                engine_directory=args.engine,
                inventory_file=fleet.path(args.inventory_file),
                run=_step_runner(call, fleet.directory),
            )

        reason = {} if request.reason is None else {"reason": request.reason}
        converge(mcp_args, root, context, approving)(
            {**request.arguments, **reason, "confirm_destructive": True}, ctx
        )
        return
    command = _STORED_COMMANDS.get(request.tool)
    if command is None:
        message = (
            f"agent proposal {approving.proposal.resource_id.value} asks for tool "
            f"{request.tool}, which operator approve does not run"
        )
        raise Exit.PRECONDITION(message, context={"code": BINDING_CHANGED})
    arguments_type, run = command
    shared: dict[str, object] = {
        "project": fleet.directory,
        "schemas": args.schemas,
        "engine": args.engine,
        "inventory_file": args.inventory_file,
        "proposals": args.proposals,
        "yes": True,
        "reason": request.reason,
    }
    names = {item.name for item in dataclasses.fields(arguments_type)}
    for name in ("observed", "secrets_dir"):
        if name in names:
            shared[name] = getattr(args, name)
    stored = _stored_arguments(arguments_type, request.tool, request.arguments)
    run(arguments_type(**shared, **stored), ctx, fleet, approving)


def _stored_arguments(
    arguments_type: type, tool: str, arguments: Mapping[str, object]
) -> dict[str, object]:
    """Type an agent request's stored arguments as its command's fields.

    A stored argument is JSON, as ``_call_arguments`` wrote it; one the
    command does not take, or one the server binds, refuses the request.
    """
    hints = get_type_hints(arguments_type)
    taken = {item.name for item in dataclasses.fields(arguments_type)}
    typed: dict[str, object] = {}
    for name, value in arguments.items():
        if (
            name not in taken
            or name in PROJECT_BOUND_FIELDS
            or name in _UNRECORDED_ARGUMENTS
        ):
            message = (
                f"the stored {tool} request names {name}, which a call of {tool} "
                "does not pass"
            )
            raise Exit.PRECONDITION(message, context={"code": BINDING_CHANGED})
        typed[name] = _stored_argument(hints[name], value, name)
    return typed


def _stored_argument(hint: object, value: object, name: str) -> object:
    """Type one stored argument: a path, a tuple of strings, a value object."""
    if get_origin(hint) is UnionType:
        (hint,) = (item for item in get_args(hint) if item is not type(None))
    malformed = Exit.PRECONDITION(
        f"the stored argument {name} is not what a call of its tool passes",
        context={"code": BINDING_CHANGED, "argument": name},
    )
    if get_origin(hint) is tuple:
        if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value
        ):
            raise malformed
        return tuple(value)
    if hint is Path:
        if not isinstance(value, str):
            raise malformed
        return Path(value)
    if hint in {bool, str, int, float}:
        if type(value) is not hint:
            raise malformed
        return value
    boundary = getattr(hint, "from_boundary", None)
    if boundary is None:
        message = f"the stored argument {name} has no type a request is read as"
        raise TypeError(message)
    try:
        return boundary(value)
    except ValueError as error:
        raise malformed from error


@dataclass(frozen=True, slots=True, kw_only=True)
class MarkProposalInterruptedArgs(ProposalArgs):
    """Arguments of ``operator mark-interrupted``."""

    proposal: ResourceId = Arg(
        description="Proposal id of a running or executed receipt"
    )
    confirm_dead: bool = Flag(default=False, description=_CONFIRM_DEAD_DESCRIPTION)
    by: str | None = Flag(default=None, description=_BY_DESCRIPTION)

    def __post_init__(self) -> None:
        """Refuse an unconfirmed close before the receipt is read."""
        ProposalArgs.__post_init__(self)
        _refuse_unconfirmed(
            confirm_dead=self.confirm_dead, command="operator mark-interrupted"
        )


@operator.command(
    "mark-interrupted",
    # Only a person can tell the execution's process is gone, so no agent
    # tool stands in for it, as with approve.
    mcp=False,
    description=(
        "Close a running or executed proposal as interrupted once you "
        "confirmed its execution is dead, so the operator may propose it "
        "again; nothing on the servers changes"
    ),
    danger_level="mutating",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "NOT_FOUND",
        "PRECONDITION",
        "RECORD_INVALID",
    ],
    examples=[
        (
            "Close an execution that died midway",
            "cloudfall operator mark-interrupted nginx-down-20260101 --confirm-dead",
        ),
    ],
)
def operator_mark_interrupted(
    args: MarkProposalInterruptedArgs, ctx: Ctx, fleet: Fleet
) -> Approved:
    """Close a running or executed receipt as interrupted, naming who confirmed it."""
    by = args.by if args.by is not None else ctx.env.get("USER", "")
    try:
        closed = mark_proposal_interrupted(args.store(fleet), args.proposal, by)
    except DecisionError as error:
        raise _decision_failed(error) from error
    except OperatorError as error:
        raise _operator_failed(error) from error
    return Approved(effect="updated", status="ok", proposal=closed.as_document())


# operator run


@dataclass(frozen=True, slots=True, kw_only=True)
class OperatorRunArgs(OperatorEngineArgs):
    """Arguments of ``operator run``."""

    gateway_ca: Path = Flag(description="Gateway CA file")
    gateway_cert: Path = Flag(description="Client certificate for the gateway")
    gateway_key: Path = Flag(description="Client key for the gateway", secret=False)
    interval: float | None = Flag(
        default=None,
        description="Seconds between watch passes (default: one pass, then exit)",
    )
    drift_interval: float | None = Flag(
        default=None,
        description=(
            "Seconds between audited drift checks (default: no drift checks; "
            "a single pass runs one when set)"
        ),
    )
    heartbeat: ResourceId | None = Flag(
        default=None,
        description=(
            "Declared heartbeat to check in for through the gateway after each "
            "round; needs --interval, at most its periodSeconds (default: none)"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project; intervals are positive.

        A heartbeat needs rounds that repeat, so ``--heartbeat`` needs
        ``--interval``.
        """
        OperatorEngineArgs.__post_init__(self)
        for flag, value in (
            ("interval", self.interval),
            ("drift-interval", self.drift_interval),
        ):
            if value is not None and value <= 0:
                message = f"--{flag} is a number of seconds above 0"
                raise ParseError(message, context={"flag": flag, "value": value})
        if self.heartbeat is not None and self.interval is None:
            message = "--heartbeat needs --interval: without it one round runs"
            raise ParseError(
                message, context={"flag": "heartbeat", "value": self.heartbeat.value}
            )

    def feed(self, fleet: Fleet) -> GatewayAlertFeed:
        """Return the gateway's alert feed."""
        return _gateway_feed(
            fleet,
            self.gateway_ca,
            self.gateway_cert,
            self.gateway_key,
            self.gateway_url,
        )


class OperatorPassPayload(Payload):
    """``operator run``: one watch pass and what it proposed or executed."""

    command = "operator run"
    writes = True


@operator.command(
    "run",
    # A watch loop that acts until stopped; it runs as a service.
    mcp=False,
    description=(
        "Watch declared alerts and drift, write proposal receipts, and run the "
        "proposals a declared policy licenses; one event per pass"
    ),
    danger_level="mutating",
    streaming=True,
    timeout=None,
    supports_raw_payload=True,
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "NOT_FOUND",
        "PRECONDITION",
        "UNAVAILABLE",
        "RECORD_INVALID",
        "ENGINE_STEP_FAILED",
    ],
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[
        (
            "Watch every minute, checking drift every ten",
            (
                "cloudfall operator run --gateway-ca ca.pem "
                "--gateway-cert operator.pem --gateway-key operator.key "
                "--interval 60 --drift-interval 600"
            ),
        ),
    ],
)
def operator_run(
    args: OperatorRunArgs, ctx: Ctx, fleet: Fleet
) -> Iterator[OperatorPassPayload]:
    """Run watch passes until stopped, or one round without ``--interval``.

    With ``--interval`` the wait between rounds is an ask on the gateway's
    wake route, beside the alerts route and behind the same TLS material: a
    round starts as soon as the route counts an alert notification, and
    after ``--interval`` at the latest. The route carries no alert, so a
    woken round reads the alerts itself, as every round does. A gateway
    without the route, or one whose route gives no answer, adds one
    ``OPERATOR_WAKE_UNAVAILABLE`` warning, and the rounds run every
    ``--interval``.

    With ``--heartbeat`` the operator checks in through the gateway after
    each round. A heartbeat the alerting stack does not declare, or one
    whose period is shorter than ``--interval``, is refused before the
    first round. A check-in that fails adds one
    ``OPERATOR_HEARTBEAT_UNAVAILABLE`` warning per outage, and the rounds
    go on.
    """
    if args.heartbeat is not None and args.interval is not None:
        try:
            declared_heartbeat(fleet.inventory, args.heartbeat, args.interval)
        except OperatorError as error:
            raise _operator_failed(error) from error
    store = args.store(fleet)
    feed = args.feed(fleet)
    wake = None
    if args.interval is not None:
        wake = Wake(gateway_wake_route(feed), partial(_warn_wake_unavailable, ctx))
    check_in = None
    if args.heartbeat is not None:
        check_in = CheckIn(
            gateway_heartbeat(feed, args.heartbeat),
            partial(_warn_heartbeat_unavailable, ctx),
        )
    autonomy = None
    if fleet.inventory.operator_policies:
        autonomy = partial(
            autonomous_pass,
            store,
            fleet.inventory,
            args.executor(fleet, ctx),
            args.verifier_for(fleet, ctx, lambda: feed),
        )
    drift = None
    if args.drift_interval is not None:
        drift = DriftCheck(args.auditor(fleet, ctx), args.drift_interval)
    passes = watch(
        feed,
        fleet.inventory,
        store,
        drift=drift,
        autonomy=autonomy,
        interval_seconds=args.interval,
        wake=wake,
        heartbeat=check_in,
    )
    try:
        for report in passes:
            effect = _PASS_EFFECTS[report.kind] if report.changed else "noop"
            yield OperatorPassPayload(
                {"status": "ok", "effect": effect, **report.as_dict()}
            )
    except OperatorError as error:
        raise _operator_failed(error) from error
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error


_PASS_EFFECTS: Mapping[PassKind, str] = {
    PassKind.ALERTS: "created",
    PassKind.DRIFT: "created",
    PassKind.AUTONOMY: "updated",
}
"""What a pass that changed something did: wrote proposals, or executed them."""

OPERATOR_WAKE_UNAVAILABLE = "OPERATOR_WAKE_UNAVAILABLE"
"""The warning ``operator run`` gives when it sleeps instead of being woken."""


def _warn_wake_unavailable(ctx: Ctx, error: WakeRouteError) -> None:
    """Say once why the rounds run on ``--interval`` alone."""
    ctx.warn(
        OPERATOR_WAKE_UNAVAILABLE,
        f"{error.message}; rounds run every --interval",
        reason=error.code,
    )


OPERATOR_HEARTBEAT_UNAVAILABLE = "OPERATOR_HEARTBEAT_UNAVAILABLE"
"""The warning ``operator run`` gives when a check-in gets no ``204``."""


def _warn_heartbeat_unavailable(ctx: Ctx, error: HeartbeatCheckInError) -> None:
    """Say once per outage that the check-ins fail; the missed ones raise the alert."""
    ctx.warn(
        OPERATOR_HEARTBEAT_UNAVAILABLE,
        f"{error.message}; rounds go on",
        reason=error.code,
    )


# What `operator approve` runs an approved agent proposal's request through:
# the command or handler the gated tool's call ran (S-018).

type _StoredCommand = Callable[..., object]
"""A gated command's body: its arguments, ctx, fleet, and the approval."""
type _ConvergeFactory = Callable[
    [
        McpServeArgs,
        ServerRoot,
        Callable[[Ctx], EngineContext],
        _Approving | None,
    ],
    Callable[[Mapping[str, object], Ctx], object],
]

_STORED_COMMANDS: Mapping[str, tuple[type, _StoredCommand]] = {
    "deploy": (DeployArgs, _deploy),
    "rollback": (RollbackArgs, _rollback),
    "restart": (ComponentArgs, _restart),
    "migrate": (MigrateArgs, _migrate),
    "data_copy": (DataMigrateArgs, _data_copy),
    "domains_apply": (DomainApplyArgs, _domains_apply),
}
_CONVERGE_HANDLERS: Mapping[str, _ConvergeFactory] = {
    "converge_baseline": _converge_baseline_handler,
    "converge_services": _converge_services_handler,
    "converge_domains": _converge_domains_handler,
}
