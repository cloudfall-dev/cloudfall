"""``operations``, ``decisions`` and ``why``: the decision record.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from treaty import Arg, Ctx, Exit, Flag, FormatRenderer, Out, ParseError, Subprocess

from cloudfall.app import (
    _BY_DESCRIPTION,
    _CONFIRM_DEAD_DESCRIPTION,
    _STALE_DESCRIPTION,
    DecisionsArgs,
    Payload,
    RepositoryArgs,
    WhyArgs,
    _check_runner,
    _config_invalid,
    _decision_failed,
    _inside_project,
    _record_invalid,
    _refuse_unconfirmed,
    _warn_unreadable,
    app,
)
from cloudfall.catalog import (
    CATALOG_DIRECTORY,
    ERROR_OPERATION_UNDECLARED,
    OperationCatalog,
    load_catalog,
)
from cloudfall.decision import (
    DECISION_DIRECTORY,
    ERROR_DECISION_MISSING,
    ERROR_RECORD_INVALID,
    ApprovalChannel,
    ApprovalRequest,
    CheckRunner,
    Decision,
    DecisionError,
    DecisionStatus,
    DecisionStore,
    ProposalRequest,
    Requirement,
    Staleness,
    Targets,
    approve,
    approved_runner,
    mark_interrupted,
    propose,
    refuse_changed,
    refuse_replayed,
    refuse_unapprovable,
)

# treaty reads the options' types at registration
from cloudfall.domain import ResourceId  # noqa: TC001
from cloudfall.operator import ProposalStore
from cloudfall.validation import ConfigValidationError, SchemaCatalog
from cloudfall.why import Investigations, WhyError, answer, render_why_document

# operations list, show, decisions


operations = app.group(
    "operations", description="Read the catalog of operations an agent may run"
)
decisions = app.group(
    "decisions",
    description="Read the decision records and approve the proposed ones",
)


@dataclass(frozen=True, slots=True, kw_only=True)
class CatalogArgs(RepositoryArgs):
    """Options of a command that reads the operation catalog."""

    operations: Path = Flag(
        default=Path(CATALOG_DIRECTORY),
        description=(
            "Directory holding the operation documents "
            f"(default: {CATALOG_DIRECTORY})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep a relative catalog directory inside the repository."""
        _inside_project(self.operations, "operations")

    def catalog(self) -> OperationCatalog:
        """Load and validate the catalog."""
        try:
            return load_catalog(self.root, self.schemas, self.root / self.operations)
        except ConfigValidationError as error:
            raise _config_invalid(error) from error


@dataclass(frozen=True, slots=True, kw_only=True)
class ShowOperationArgs(CatalogArgs):
    """Arguments of ``operations show``."""

    operation: ResourceId = Arg(description="Operation id")


def _with_staleness(
    decision: Decision, staleness: Staleness | None
) -> dict[str, object]:
    """Return the record document, with whether an open proposal is stale."""
    document = decision.as_document()
    if staleness is not None:
        document.update(staleness.as_dict())
    return document


class CatalogPayload(Payload):
    """``operations list``: every declared operation and the risk counts."""

    command = "operations list"


class OperationPayload(Payload):
    """``operations show``: one declared operation in full."""

    command = "operations show"


class DecisionsPayload(Payload):
    """``decisions list``: every decision record, oldest first."""

    command = "decisions list"


class DecisionPayload(Payload):
    """``decisions show``: one decision record."""

    command = "decisions show"


@dataclass(frozen=True, slots=True, kw_only=True)
class ListDecisionsArgs(DecisionsArgs):
    """Arguments of ``decisions list``."""

    status: tuple[DecisionStatus, ...] = Flag(
        default=(),
        description="Only decisions with this status (repeatable)",
    )
    stale: bool = Flag(default=False, description=_STALE_DESCRIPTION)


@dataclass(frozen=True, slots=True, kw_only=True)
class ShowDecisionArgs(DecisionsArgs):
    """Arguments of ``decisions show``."""

    decision: ResourceId = Arg(description="Decision id")


@operations.command(
    "list",
    description="List every declared operation with its risk level",
    danger_level="safe",
    exit_codes=["CONFIG_INVALID"],
    examples=[("List the operations an agent may run", "cloudfall operations list")],
)
def operations_list(args: CatalogArgs, _ctx: Ctx) -> CatalogPayload:
    """Answer the catalog, which needs no fleet and no project."""
    return CatalogPayload(args.catalog().as_dict())


@operations.command(
    "show",
    description="Show one declared operation in full",
    danger_level="safe",
    exit_codes=["CONFIG_INVALID", "NOT_FOUND"],
    examples=[("Show one operation", "cloudfall operations show restart-nginx")],
)
def operations_show(args: ShowOperationArgs, _ctx: Ctx) -> OperationPayload:
    """Answer one operation, or say it is not declared."""
    try:
        operation = args.catalog().get(args.operation)
    except ConfigValidationError as error:
        if error.issue.code == ERROR_OPERATION_UNDECLARED:
            raise Exit.NOT_FOUND(
                error.issue.message, context=error.issue.as_dict()
            ) from error
        raise _config_invalid(error) from error
    return OperationPayload({"status": "ok", "operation": operation.as_dict()})


@decisions.command(
    "list",
    description="List the decision records this repository holds, oldest first",
    danger_level="safe",
    exit_codes=["RECORD_INVALID"],
    examples=[
        ("List the decision records", "cloudfall decisions list"),
        (
            "List what still waits for an approval",
            "cloudfall decisions list --status proposed",
        ),
        (
            "List the proposals made on evidence observed again since",
            "cloudfall decisions list --stale",
        ),
    ],
)
def decisions_list(args: ListDecisionsArgs, ctx: Ctx) -> DecisionsPayload:
    """Answer every decision record: the record outlives the catalog.

    A record that cannot be read is skipped with a ``RECORD_UNREADABLE``
    warning naming it, so one corrupt file hides nothing else.
    """
    store = args.store()
    clock = args.clock()
    listing = store.list()
    _warn_unreadable(ctx, listing.unreadable)
    try:
        documents: list[dict[str, object]] = []
        for decision in listing.records:
            if args.status and decision.status not in args.status:
                continue
            staleness = clock.staleness(decision)
            if args.stale and (staleness is None or not staleness.stale):
                continue
            documents.append(_with_staleness(decision, staleness))
    except DecisionError as error:
        raise _record_invalid(error) from error
    return DecisionsPayload(
        {"status": "ok", "directory": str(store.directory), "decisions": documents}
    )


@decisions.command(
    "show",
    description="Show one decision record",
    danger_level="safe",
    exit_codes=["NOT_FOUND", "RECORD_INVALID"],
    examples=[("Show one decision", "cloudfall decisions show restart-nginx-20260101")],
)
def decisions_show(args: ShowDecisionArgs, _ctx: Ctx) -> DecisionPayload:
    """Answer one decision record, or say there is none."""
    try:
        decision = args.store().load(args.decision)
        staleness = args.clock().staleness(decision)
    except DecisionError as error:
        if error.code == ERROR_DECISION_MISSING:
            raise Exit.NOT_FOUND(error.detail, context={"code": error.code}) from error
        raise _record_invalid(error) from error
    return DecisionPayload(
        {"status": "ok", "decision": _with_staleness(decision, staleness)}
    )


# operations propose, approve


@dataclass(frozen=True, slots=True, kw_only=True)
class ProposeArgs(CatalogArgs):
    """Arguments of ``operations propose``."""

    operation: ResourceId = Arg(description="Operation id")
    target: str | None = Flag(
        default=None,
        description=(
            "Host or group the operation runs against, as its target scope requires"
        ),
    )
    input: tuple[str, ...] = Flag(
        default=(),
        description="Value for one declared input, as NAME=VALUE (repeatable)",
    )
    observed: Path = Flag(
        default=Path("tmp/observed"),
        description=(
            "Snapshot directory the proposal cites as its basis (default: tmp/observed)"
        ),
    )
    decisions: Path = Flag(
        default=Path(DECISION_DIRECTORY),
        description=(
            f"Directory holding the decision records (default: {DECISION_DIRECTORY})"
        ),
    )

    def __post_init__(self) -> None:
        """Refuse a malformed input, and keep relative paths in the repository."""
        CatalogArgs.__post_init__(self)
        _inside_project(self.observed, "observed")
        _inside_project(self.decisions, "decisions")
        self.inputs()

    def inputs(self) -> dict[str, object]:
        """Return the declared inputs, parsed from ``NAME=VALUE``."""
        inputs: dict[str, object] = {}
        for entry in self.input:
            name, separator, value = entry.partition("=")
            if not separator or not name:
                message = f"input must be given as NAME=VALUE, got {entry!r}"
                raise ParseError(message, context={"flag": "input"})
            inputs[name] = value
        return inputs


@dataclass(frozen=True, slots=True, kw_only=True)
class ApproveDecisionArgs(DecisionsArgs):
    """Arguments of ``decisions approve``."""

    decision: ResourceId = Arg(description="Decision id from `operations propose`")
    approver: str | None = Flag(
        default=None,
        description="Who is approving (default: the USER environment variable)",
    )


@dataclass(frozen=True, slots=True)
class Decided:
    """One decision record, and what to do next when it waits for approval.

    A read operation has run by the time it is recorded, so its play output
    comes back with the record; it is the hosts' text, never trusted.
    """

    effect: str
    status: str
    decision: dict[str, object] = Out(ordered=True)
    next: list[str] = Out(ordered=True)
    output: str | None = Out(default=None, external=True)


def _stale_warning(decision: Decision, staleness: Staleness | None) -> str:
    """Name each host observed again since the proposal, for the person approving.

    A stale proposal is still approved when the person says so: with
    observations on a timer every proposal goes stale within minutes.
    """
    if staleness is None or not staleness.stale:
        return ""
    hosts = "; ".join(
        f"{host} was observed again at {observed} "
        f"(the proposal saw {decision.basis.observed_at[host]})"
        for host, observed in sorted(staleness.newer.items())
    )
    return (
        f"This proposal is stale: {hosts}. Check mode ran against the older "
        "evidence. "
    )


@operations.command(
    "propose",
    description=(
        "Run one operation in check mode and record what it would do; nothing "
        "on the fleet changes"
    ),
    danger_level="mutating",
    exit_codes=[
        "CONFIG_INVALID",
        "NOT_FOUND",
        "PRECONDITION",
        "CHECK_FAILED",
        "RECORD_INVALID",
    ],
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        (
            "Propose a restart of nginx on one host",
            "cloudfall operations propose restart-nginx --target h1",
        ),
    ],
)
def operations_propose(args: ProposeArgs, ctx: Ctx) -> Decided:
    """Record a proposal with the diff check mode produced."""
    return _propose(args, _check_runner(ctx, args.root), ctx)


def _propose(
    args: ProposeArgs, run: CheckRunner, ctx: Ctx, replay: Path | None = None
) -> Decided:
    """Propose one operation, running check mode through ``run``.

    ``replay`` names the recording ``run`` plays back, so the record says
    its check output never came from the hosts. A record that cannot be
    read is skipped with a ``RECORD_UNREADABLE`` warning on ``ctx``.
    """
    catalog = args.catalog()
    try:
        operation = catalog.get(args.operation)
    except ConfigValidationError as error:
        if error.issue.code == ERROR_OPERATION_UNDECLARED:
            raise Exit.NOT_FOUND(
                error.issue.message, context=error.issue.as_dict()
            ) from error
        raise _config_invalid(error) from error
    request = ProposalRequest(
        operation=operation,
        targets=Targets(scope=operation.targets, pattern=args.target),
        inputs=args.inputs(),
        repository=args.root,
        observations=args.root / args.observed,
        replay=None if replay is None else replay.as_posix(),
    )
    store = DecisionStore(
        directory=args.root / args.decisions, catalog=SchemaCatalog(args.schemas)
    )
    try:
        # A new proposal reads the open ones it may supersede; one that
        # cannot be read is named and left alone, never in the way.
        decision = propose(
            request,
            store,
            run=run,
            skipped=lambda record: _warn_unreadable(ctx, (record,)),
        )
    except DecisionError as error:
        raise _decision_failed(error) from error
    output = (
        (args.root / decision.check.diff.path).read_text(encoding="utf-8")
        if decision.requirement is Requirement.RUNS_FREELY
        else None
    )
    decided = Decided(
        effect="created",
        status="ok",
        decision=decision.as_document(),
        next=[],
        output=output,
    )
    if decision.check.exit_code != 0:
        message = (
            f"check mode exited {decision.check.exit_code}; the decision is "
            "recorded with its diff"
        )
        raise Exit.CHECK_FAILED(message, data=decided)
    return decided


@decisions.command(
    "approve",
    # A person approves; no agent tool stands in for it. The person types the
    # decision id at a terminal, which no flag answers, --yes included.
    # requires_person keeps it off MCP too; mcp=False says so here as well.
    mcp=False,
    requires_person=True,
    description=(
        "Approve one recorded proposal, run it, and verify it; a person types "
        "the decision id at a terminal, and `decisions show` previews it"
    ),
    danger_level="mutating",
    exit_codes=["NOT_FOUND", "PRECONDITION", "RECORD_INVALID", "NOT_VERIFIED"],
    timeout=None,
    supports_raw_payload=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[
        (
            "Approve and run a proposal, typing its id at a terminal",
            "cloudfall decisions approve restart-nginx-20260101",
        ),
    ],
)
def decisions_approve(args: ApproveDecisionArgs, ctx: Ctx) -> Decided:
    """Run what was proposed, as recorded, once a person typed its id."""
    store = DecisionStore(
        directory=args.root / args.decisions, catalog=SchemaCatalog(args.schemas)
    )
    try:
        decision = store.load(args.decision)
    except DecisionError as error:
        if error.code == ERROR_DECISION_MISSING:
            raise Exit.NOT_FOUND(error.detail, context={"code": error.code}) from error
        raise _record_invalid(error) from error
    try:
        refuse_replayed(decision)
        refuse_unapprovable(decision)
        # Nobody types an id for a proposal whose project changed since (D-20).
        refuse_changed(decision, args.root, store.directory)
    except DecisionError as error:
        raise _decision_failed(error) from error
    try:
        staleness = args.clock().staleness(decision)
    except DecisionError as error:
        raise _record_invalid(error) from error
    # Off a terminal this ends with PERSON_REQUIRED, and a mistyped id with
    # ATTESTATION_MISMATCH, before anything runs: --yes never approves.
    attestation = ctx.attest(
        f"{_stale_warning(decision, staleness)}The diff is at "
        f"{decision.check.diff.path}. Type the decision id to "
        f"approve {decision.decision_id.value} and run it",
        expected=decision.decision_id.value,
    )
    approver = args.approver if args.approver is not None else ctx.env.get("USER", "")
    try:
        approved = approve(
            ApprovalRequest(
                decision=decision,
                approver=approver,
                repository=args.root,
                via=ApprovalChannel(attestation.channel),
            ),
            store,
            # Its own limit, and its log written as it runs (#359).
            run=approved_runner(cwd=args.root),
        )
    except DecisionError as error:
        raise _decision_failed(error) from error
    decided = Decided(
        effect="updated", status="ok", decision=approved.as_document(), next=[]
    )
    if approved.status is DecisionStatus.FAILED:
        message = "the approved run failed or its verify step did not confirm it"
        raise Exit.NOT_VERIFIED(message, data=decided)
    return decided


@dataclass(frozen=True, slots=True, kw_only=True)
class MarkDecisionInterruptedArgs(DecisionsArgs):
    """Arguments of ``decisions mark-interrupted``."""

    decision: ResourceId = Arg(description="Decision id of a running record")
    confirm_dead: bool = Flag(default=False, description=_CONFIRM_DEAD_DESCRIPTION)
    by: str | None = Flag(default=None, description=_BY_DESCRIPTION)

    def __post_init__(self) -> None:
        """Refuse an unconfirmed close before the record is read."""
        DecisionsArgs.__post_init__(self)
        _refuse_unconfirmed(
            confirm_dead=self.confirm_dead, command="decisions mark-interrupted"
        )


@decisions.command(
    "mark-interrupted",
    # Only a person can tell the run's process is gone, so no agent tool
    # stands in for it, as with approve.
    mcp=False,
    description=(
        "Close a running decision as interrupted once you confirmed its run is "
        "dead; nothing on the fleet changes, and the record names who and when"
    ),
    danger_level="mutating",
    exit_codes=["NOT_FOUND", "PRECONDITION", "RECORD_INVALID"],
    examples=[
        (
            "Close a run that died midway",
            (
                "cloudfall decisions mark-interrupted restart-nginx-20260101 "
                "--confirm-dead"
            ),
        ),
    ],
)
def decisions_mark_interrupted(
    args: MarkDecisionInterruptedArgs, ctx: Ctx
) -> Decided:
    """Close a running record as interrupted, naming who confirmed it."""
    by = args.by if args.by is not None else ctx.env.get("USER", "")
    try:
        closed = mark_interrupted(args.store(), args.decision, by)
    except DecisionError as error:
        if error.code == ERROR_DECISION_MISSING:
            raise Exit.NOT_FOUND(error.detail, context={"code": error.code}) from error
        if error.code == ERROR_RECORD_INVALID:
            raise _record_invalid(error) from error
        raise _decision_failed(error) from error
    return Decided(
        effect="updated", status="ok", decision=closed.as_document(), next=[]
    )


# why


class WhyPayload(Payload):
    """``why``: each decision the question is about, told from its record."""

    command = "why"


@app.command(
    "why",
    description=(
        "Answer why the agent did that, from the record, for a host, an operation "
        "or a time window; --format html renders one page"
    ),
    danger_level="safe",
    exit_codes=["RECORD_INVALID"],
    renderers={"html": FormatRenderer(render_why_document, media_type="text/html")},
    examples=[
        ("Ask about one host", "cloudfall why --host h1"),
        (
            "Only the decisions that verified or failed",
            "cloudfall why --status verified --status failed",
        ),
        ("One page for a person", "cloudfall why --since 2026-10-01 --format html"),
    ],
)
def why(args: WhyArgs, ctx: Ctx) -> WhyPayload:
    """Answer from the record alone: no catalog, no fleet.

    The agent records and agent proposals of the proposal store are
    answered beside the decisions (S-018-16). A record of either that
    cannot be read is skipped with a ``RECORD_UNREADABLE`` warning naming it.
    """
    catalog = SchemaCatalog(args.schemas)
    store = DecisionStore(directory=args.root / args.decisions, catalog=catalog)
    proposals = ProposalStore(directory=args.root / args.proposals, catalog=catalog)
    try:
        investigations = Investigations.load(args.root / args.investigations, catalog)
        result = answer(
            store, args.query(), investigations, args.clock(), proposals=proposals
        )
    except (DecisionError, WhyError) as error:
        raise Exit.RECORD_INVALID(error.detail, context={"code": error.code}) from error
    _warn_unreadable(ctx, result.unreadable)
    return WhyPayload(result.as_dict())
