"""``agent investigate``: a model investigates an alert.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING, cast

from treaty import CliExit, Ctx, Exit, Flag, Out, ParseError, Subprocess

from cloudfall.agent_server import operation_tool_description, operation_tool_name
from cloudfall.app import _check_runner, _inside_project, _operation_tool_schema, app
from cloudfall.app_decisions import CatalogArgs, Decided, ProposeArgs, _propose
from cloudfall.decision import DECISION_DIRECTORY, CheckRunner
from cloudfall.investigation import (
    DEFAULT_MAX_TURNS,
    ERROR_MODEL_ANSWER_MALFORMED,
    ERROR_MODEL_REFUSED,
    ERROR_MODEL_UNREACHABLE,
    INVESTIGATION_DIRECTORY,
    REPLAY_LIMIT,
    AgentTool,
    ChatTransport,
    Investigation,
    InvestigationError,
    InvestigationStatus,
    InvestigationStore,
    ModelEndpoint,
    ModelReply,
    ModelUnavailableError,
    Progress,
    StepOutcome,
    ToolResult,
    Turn,
    host_text,
    investigation_events,
)
from cloudfall.recording import Recording, RecordingError
from cloudfall.validation import SchemaCatalog

if TYPE_CHECKING:
    from cloudfall.catalog import Operation


# agent investigate


agent = app.group(
    "agent", description="Let a model investigate an alert through the operations"
)
stream_stopped = threading.Event()
"""Set when an ``agent investigate`` stream was closed mid-run and recorded so.

treaty ends a stream whose reader went away after an event with exit 0, and
the handler has no say in it, so ``cloudfall.cli`` reads this to exit
``INVESTIGATION_STOPPED`` instead. A stream closed by a signal or a timeout
keeps the exit code treaty gives it.
"""
stream_unrecorded: list[InvestigationError] = []
"""Why an ``agent investigate`` stream closed mid-run could not record its run.

Raised from the stream's close, the error would reach only treaty, which
prints its traceback and still exits 0; kept here instead, ``cloudfall.cli``
reports it on stderr and exits ``PRECONDITION``, as a run whose record could
not be written does when its stream ran to the end.
"""


@dataclass(frozen=True, slots=True, kw_only=True)
class InvestigateArgs(CatalogArgs):
    """Arguments of ``agent investigate``."""

    alert: str = Flag(
        description="The alert to investigate, as the monitoring sent it",
        max_bytes=4000,
    )
    base_url: str = Flag(
        description=(
            "OpenAI-compatible endpoint, such as "
            "https://api.tokenfactory.nebius.com/v1/"
        ),
    )
    model: str = Flag(
        description="Model to ask, such as nvidia/nemotron-3-super-120b-a12b",
    )
    api_key: str = Flag(
        description="API key of the model endpoint",
        secret=True,
    )
    max_turns: int = Flag(
        default=DEFAULT_MAX_TURNS,
        description=(
            f"Most model turns before giving up (default: {DEFAULT_MAX_TURNS})"
        ),
    )
    observed: Path = Flag(
        default=Path("tmp/observed"),
        description=(
            "Snapshot directory proposals cite as their basis (default: tmp/observed)"
        ),
    )
    decisions: Path = Flag(
        default=Path(DECISION_DIRECTORY),
        description=(
            f"Directory holding the decision records (default: {DECISION_DIRECTORY})"
        ),
    )
    replay: Path | None = Flag(
        default=None,
        description=(
            "Decisions directory of a real run to play back instead of running "
            "Ansible: the model is live, the hosts are recorded, and the "
            "decisions it proposes name the recording and cannot be approved"
        ),
    )
    investigations: Path = Flag(
        default=Path(INVESTIGATION_DIRECTORY),
        description=(
            "Directory holding the investigation records "
            f"(default: {INVESTIGATION_DIRECTORY})"
        ),
    )

    def __post_init__(self) -> None:
        """Refuse a malformed endpoint, and keep relative paths in the repository."""
        CatalogArgs.__post_init__(self)
        _inside_project(self.observed, "observed")
        _inside_project(self.decisions, "decisions")
        _inside_project(self.investigations, "investigations")
        if self.max_turns < 1:
            message = "max-turns must be at least 1"
            raise ParseError(message, context={"flag": "max-turns"})
        if not self.alert.strip():
            message = "the alert is empty"
            raise ParseError(message, context={"flag": "alert"})
        if self.replay is not None and len(self.replay.as_posix()) > REPLAY_LIMIT:
            # The investigation and its decisions keep the path as given.
            message = f"--replay is longer than {REPLAY_LIMIT} characters"
            raise ParseError(message, context={"flag": "replay"})
        if (
            self.replay is not None
            and (self.root / self.decisions).resolve()
            == (self.root / self.replay).resolve()
        ):
            # A recording is a decisions directory: written into, the replay
            # would add played-back records to the run it is playing.
            message = (
                f"--decisions {self.decisions} is the recording --replay "
                f"{self.replay} plays back; pass another --decisions directory"
            )
            raise ParseError(message, context={"flag": "decisions"})
        self.endpoint()

    def endpoint(self) -> ModelEndpoint:
        """Return the endpoint and model to ask."""
        try:
            return ModelEndpoint(base_url=self.base_url, model=self.model)
        except InvestigationError as error:
            raise ParseError(error.detail, context={"code": error.code}) from error


@dataclass(frozen=True, slots=True)
class InvestigationEvent:
    """``agent investigate``: one event of the stream.

    ``turn`` is one model turn as the endpoint answered it (``trace``: its
    reasoning, the tool calls as written, the response and request ids, the
    time and the tokens); ``call`` is one tool call and what the tool handed
    back; the last event, ``investigation``, is the record as it was saved.
    """

    effect: str
    kind: str
    turn: int | None = None
    text: str | None = None
    calls: int | None = None
    trace: dict[str, object] = Out(default_factory=dict, ordered=True)
    step: dict[str, object] = Out(default_factory=dict, ordered=True)
    result: dict[str, object] = Out(default_factory=dict, ordered=True)
    status: str | None = None
    investigation: dict[str, object] = Out(default_factory=dict, ordered=True)


@agent.command(
    "investigate",
    description=(
        "Let a model investigate an alert: read operations run, other operations "
        "are proposed in check mode, nothing is approved; the investigation is "
        "recorded beside its decisions"
    ),
    # An agent loop is not a tool for another agent.
    mcp=False,
    danger_level="mutating",
    streaming=True,
    exit_codes=[
        "CONFIG_INVALID",
        "PRECONDITION",
        "MODEL_UNAVAILABLE",
        "INVESTIGATION_INCOMPLETE",
        "INVESTIGATION_STOPPED",
    ],
    timeout=None,
    has_network_io=True,
    # The finding and the answer are the model's text.
    external=True,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    examples=[
        (
            "Investigate a database alert with Nemotron on Nebius Token Factory",
            (
                "cloudfall agent investigate --alert 'postgresql-main down on hz1' "
                "--base-url https://api.tokenfactory.nebius.com/v1/ "
                "--model nvidia/nemotron-3-super-120b-a12b"
            ),
        ),
    ],
)
def agent_investigate(
    args: InvestigateArgs, ctx: Ctx
) -> Iterator[InvestigationEvent]:
    """Work the alert through the catalog, step by step, and keep the record."""
    catalog = args.catalog()
    try:
        replay = (
            None
            if args.replay is None
            else Recording.load(args.root / args.replay, args.root)
        )
    except RecordingError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    run = _check_runner(ctx, args.root) if replay is None else replay.runner(args.root)
    tools = [
        _agent_tool(args, operation, run, ctx) for operation in catalog.operations
    ]
    store = InvestigationStore(
        directory=args.root / args.investigations,
        catalog=SchemaCatalog(args.schemas),
    )
    events = investigation_events(
        args.alert,
        tools,
        args.endpoint(),
        _chat_transport(ctx, args.api_key),
        max_turns=args.max_turns,
        replay=None if args.replay is None else args.replay.as_posix(),
    )
    try:
        while True:
            try:
                progress = next(events)
            except StopIteration as stop:
                investigation = cast("Investigation", stop.value)
                break
            yield _progress_event(progress)
    except ModelUnavailableError as error:
        # Earlier turns may have recorded decisions: the investigation that
        # produced them is recorded too, then the model's failure is reported.
        failed = _save_investigation(store, error.investigation)
        yield _investigation_event(failed)
        raise Exit.MODEL_UNAVAILABLE(
            error.detail,
            context={
                "code": error.code,
                "investigation": failed.investigation_id.value,
            },
        ) from error
    except GeneratorExit:
        # The stream was closed before its end, as when the reader closes
        # stdout: nothing more can be written, but the decisions proposed so
        # far keep the investigation that made them.
        stopped = events.close()
        if stopped is None:
            message = "the investigation ended before its reader went away"
            raise RuntimeError(message) from None
        try:
            store.save(stopped)
        except InvestigationError as error:
            # The record is lost; the run still ends non-zero, PRECONDITION.
            stream_unrecorded.append(error)
            raise GeneratorExit from error
        stream_stopped.set()
        raise
    investigation = _save_investigation(store, investigation)
    yield _investigation_event(investigation)
    if investigation.status is not InvestigationStatus.ANSWERED:
        message = f"the investigation ended {investigation.status.value}"
        raise Exit.INVESTIGATION_INCOMPLETE(message)


_RECORDING_OUTCOMES = frozenset(
    {StepOutcome.RAN, StepOutcome.PROPOSED, StepOutcome.FAILED}
)


def _progress_event(progress: Progress) -> InvestigationEvent:
    """Return one turn or call as an event; a call that wrote a decision created it."""
    if isinstance(progress, Turn):
        return InvestigationEvent(
            effect="noop",
            kind="turn",
            turn=progress.turn,
            text=progress.text,
            calls=progress.calls,
            trace=progress.as_dict(),
        )
    wrote = (
        progress.step.decision is not None
        and progress.step.outcome in _RECORDING_OUTCOMES
    )
    return InvestigationEvent(
        effect="created" if wrote else "noop",
        kind="call",
        turn=progress.turn,
        step=progress.step.as_dict(),
        result=dict(progress.result.content),
    )


def _investigation_event(investigation: Investigation) -> InvestigationEvent:
    """Return the saved record as the stream's last event."""
    return InvestigationEvent(
        effect="created",
        kind="investigation",
        status=investigation.status.value,
        investigation=investigation.as_document(),
    )


def _save_investigation(
    store: InvestigationStore, investigation: Investigation
) -> Investigation:
    """Record the investigation; a failure to record it is never the model's."""
    try:
        return store.save(investigation)
    except InvestigationError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error


def _agent_tool(
    args: InvestigateArgs, operation: Operation, run: CheckRunner, ctx: Ctx
) -> AgentTool:
    """One declared operation as a tool of the investigating model."""

    def call(arguments: Mapping[str, object]) -> ToolResult:
        inputs = cast("Mapping[str, object]", arguments.get("inputs", {}))
        target = arguments.get("target")
        proposal = ProposeArgs(
            repository=args.root,
            schemas=args.schemas,
            operations=args.operations,
            operation=operation.operation_id,
            target=None if target is None else str(target),
            input=tuple(f"{name}={value}" for name, value in inputs.items()),
            observed=args.observed,
            decisions=args.decisions,
        )
        try:
            return _tool_result(_propose(proposal, run, ctx, args.replay), ok=True)
        except CliExit as error:
            if isinstance(error.data, Decided):
                failed = _tool_result(error.data, ok=False, repository=args.root)
                content = {**failed.content, "error": error.message}
                return ToolResult(StepOutcome.FAILED, content, failed.decision)
            content = {"ok": False, "error": error.message, "code": error.code}
            return ToolResult(StepOutcome.FAILED, content)

    return AgentTool(
        name=operation_tool_name(operation),
        description=operation_tool_description(operation),
        input_schema=_operation_tool_schema(operation),
        call=call,
    )


def _tool_result(
    decided: Decided, *, ok: bool, repository: Path | None = None
) -> ToolResult:
    """Hand the model the decision; a failed check comes with its output."""
    record = cast("Mapping[str, Mapping[str, object]]", decided.decision)
    spec = cast("Mapping[str, Mapping[str, object]]", record["spec"])
    decision_id = str(record["metadata"]["id"])
    content: dict[str, object] = {
        "ok": ok,
        "decision": decision_id,
        "gate": spec["gate"]["requirement"],
        "check": {
            "exitCode": spec["check"]["exitCode"],
            "changed": spec["check"]["changed"],
        },
    }
    if decided.output is None and repository is not None:
        diff = cast("Mapping[str, object]", spec["check"]["diff"])
        text = (repository / str(diff["path"])).read_text(encoding="utf-8")
        content["output"] = host_text(text)
    if decided.output is None:
        return ToolResult(StepOutcome.PROPOSED, content, decision_id)
    content["output"] = host_text(decided.output)
    return ToolResult(StepOutcome.RAN, content, decision_id)


def _chat_transport(ctx: Ctx, api_key: str) -> ChatTransport:
    """Send one chat request through ``ctx.http``."""

    def send(url: str, body: Mapping[str, object]) -> ModelReply:
        try:
            response = ctx.http.post(
                url,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Accept": "application/json",
                },
                json=body,
            )
        except CliExit as error:
            # ctx.http's own exit says the command had no side effects, but
            # decisions of earlier turns may already be recorded.
            message = f"the model endpoint failed: {error.message}"
            raise InvestigationError(ERROR_MODEL_UNREACHABLE, message) from error
        if response.status != HTTPStatus.OK:
            message = (
                f"the model endpoint answered {response.status}: "
                f"{response.body[:300].decode('utf-8', errors='replace')}"
            )
            raise InvestigationError(ERROR_MODEL_REFUSED, message)
        try:
            answer = response.json()
        except ValueError as error:
            message = "the model endpoint answered something that is not JSON"
            raise InvestigationError(ERROR_MODEL_ANSWER_MALFORMED, message) from error
        if not isinstance(answer, Mapping):
            message = "the model endpoint answered JSON that is not an object"
            raise InvestigationError(ERROR_MODEL_ANSWER_MALFORMED, message)
        return ModelReply(
            body=cast("Mapping[str, object]", answer),
            request_id=response.headers.get("x-request-id"),
        )

    return send
