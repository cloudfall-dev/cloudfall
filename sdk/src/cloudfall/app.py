"""treaty boundary for the ``cloudfall`` commands moved off argparse so far.

The CLI moves to treaty a command at a time. ``cloudfall.cli.main`` sends a
command line here when ``app.resolves`` says one of these commands owns it
and to argparse otherwise, so both run side by side until the last command
moves.

Every answer keeps the keys the argparse CLI wrote under ``data``,
``status`` included: a ``Payload`` subclass names its command in the
operating contract (``cloudfall.commands``), and that contract's output
shape is the schema treaty checks the answer against. A negative verdict,
such as drift, exits with its own code and keeps the report in ``data``.

The commands are in one module per command group, ``cloudfall.app_<group>``,
each registering on ``app``. This module keeps ``app``, the base classes and
the helpers several groups use, and imports every group module at its end,
so importing it registers every command.
"""

from __future__ import annotations

import dataclasses
import errno
import os
import shutil
import sys
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Self, cast

from treaty import (
    App,
    Arg,
    CliExit,
    Ctx,
    Deprecated,
    Excludes,
    Exit,
    Flag,
    McpServe,
    McpTool,
    ParseError,
    Timeout,
)

from cloudfall.agent_gate import (
    BINDING_CHANGED,
    AgentCall,
    ApprovedRun,
    GrantCheck,
    GrantedRun,
    RecordNotSavedError,
    Verdict,
    binding_changes,
    check_grant,
    check_reason,
    failure_detail,
    plan_sha256,
    proposal_plan,
    propose_call,
    tool_class,
)
from cloudfall.agent_server import (
    PROJECT_BOUND_FIELDS,
    McpServeArgs,
    bound_arguments,
    served_commands,
    server_instructions,
)
from cloudfall.agent_tools import AgentConfig
from cloudfall.ansible_api import (
    AnsibleReadError,
    InventorySource,
    inventory_from_config,
    read_inventory,
)
from cloudfall.ansible_reader import FleetRead, read_fleet
from cloudfall.ansible_start import ansible_starts
from cloudfall.commands import (
    CLI_COMMANDS,
    KEY_PROPERTIES,
    PLAIN_KEYS,
    snake_case,
    snake_case_keys,
)
from cloudfall.component_lock import (
    ERROR_COMPONENT_LOCKED,
    ERROR_LOCK_RECORD_INVALID,
    refuse_held,
)
from cloudfall.decision import (
    CHECK_TIMEOUT_SECONDS,
    DECISION_DIRECTORY,
    ApprovalChannel,
    CheckRunner,
    DecisionError,
    DecisionStatus,
    DecisionStore,
    ObservationClock,
)
from cloudfall.domain import ReleaseId, ResourceId, ResourceKind
from cloudfall.format_check import (
    check_format,
    declare_format_exit,
    project_format_unsupported,
)
from cloudfall.inventory import PlatformInventory
from cloudfall.investigation import INVESTIGATION_DIRECTORY
from cloudfall.lifecycle import (
    ERROR_EXECUTION_FAILED,
    DataCopySchemas,
    EngineContext,
    ExecutionStep,
    LifecycleError,
    StepRun,
    StepRunner,
)
from cloudfall.migrate import MigrateOptions
from cloudfall.observation import load_observations
from cloudfall.operations import FleetOperations, UtcTimestamp, build_operations_view
from cloudfall.operator import (
    ERROR_AGENT_PROPOSAL_UNSUPPORTED,
    ERROR_FEED_INVALID,
    ERROR_FEED_UNREACHABLE,
    ERROR_GATEWAY_MATERIAL_INVALID,
    ERROR_GATEWAY_UNDECLARED,
    ERROR_HEARTBEAT_PERIOD_SHORT,
    ERROR_HEARTBEAT_UNDECLARED,
    ERROR_PROPOSAL_INTERRUPTED,
    ERROR_PROPOSAL_MISSING,
    ERROR_PROPOSAL_NOT_RUNNING,
    AgentClient,
    OperatorError,
    ProposalBinding,
    ProposalStore,
)
from cloudfall.project import (
    PROJECT_DIRECTORY_VARIABLE,
    ProjectError,
    RecordStore,
    is_project,
    project_path,
    resolve_project_directory,
)
from cloudfall.project_format import SUPPORTED_FORMATS, ProjectFormatError
from cloudfall.proposal_binding import BindingError, BoundProject, project_state
from cloudfall.release_approval import APPROVALS_DIRECTORY
from cloudfall.resources import default_engine_directory, default_schema_directory
from cloudfall.secret_store import (
    encrypt_failed,
    sops_binary,
    sops_encrypt_argv,
    sops_root,
)
from cloudfall.secrets import ERROR_DECRYPT_FAILED, ERROR_SOPS_MISSING, SecretsError
from cloudfall.service_evidence import (
    DeploymentReceiptSet,
    DomainObservationSet,
    load_deployment_receipts,
    load_domain_observations,
)
from cloudfall.tool_checks import ANSIBLE_PLAYBOOK
from cloudfall.upgrade import upgradable_format
from cloudfall.validation import (
    ConfigValidationError,
    SchemaCatalog,
    ValidatedConfig,
    validate_config,
)
from cloudfall.why import WhyError, WhyQuery

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence

    from _typeshed import DataclassInstance

    from cloudfall.catalog import Operation
    from cloudfall.operator import OperatorProposal
    from cloudfall.record_files import UnreadableRecord

def _serve_setup(args: McpServeArgs, _ctx: Ctx) -> None:
    """Check the served fleet before ``mcp serve`` accepts a client."""
    # The check and the tools are in cloudfall.app_mcp, beside the commands
    # they reuse; App(mcp=...) needs these entry points first.
    _check_served_fleet(args)


def _serve_tools(args: McpServeArgs, ctx: Ctx) -> list[McpTool]:
    """Return the tools ``mcp serve`` provides beside the commands."""
    return _provided_tools(args, ctx)


app: App = App(
    "cloudfall",
    version=version("cloudfall"),
    description=(
        "Run a fleet from validated config, and keep the record of what an "
        "agent did to it"
    ),
    # `treaty changelog-add cloudfall.app:app` records each release's
    # interface changes here, beside the manifest snapshot it diffs against.
    schema_changelog=Path(__file__).with_name("schema-changelog.json"),
    dependencies=[ANSIBLE_PLAYBOOK],
    checks=[ansible_starts],
    mcp=McpServe(
        args=McpServeArgs,
        setup=_serve_setup,
        tools=_serve_tools,
        commands=served_commands,
        bind=bound_arguments,
        instructions=server_instructions,
        exit_codes=[
            "PROJECT_INVALID",
            "PROJECT_FORMAT_UNSUPPORTED",
            "CONFIG_INVALID",
            "INVENTORY_UNREADABLE",
        ],
    ),
)
app.scalar(
    ResourceId,
    parse=ResourceId.from_boundary,
    pattern=r"[a-z][a-z0-9]*(-[a-z0-9]+)*",
)
# 79 and 80 mean what they mean on cloudfall-engine; 81 and 82 stay the
# engine's (artifact build, playbook run) for the commands that wrap it.
PROJECT_MARKERS: tuple[str, ...] = tuple(kind.directory for kind in ResourceKind)
"""A project holds at least one resource kind directory, such as ``servers``."""
GIT_TIMEOUT_SECONDS = 30
"""How long one git step of ``init`` may take."""
_NOT_WRITABLE = frozenset({errno.EACCES, errno.EPERM, errno.EROFS})

app.exit_code(
    "PROJECT_INVALID",
    79,
    description="No project directory could be resolved",
    retryable=False,
    side_effects="none",
    suggestion=(
        f"pass --project, set {PROJECT_DIRECTORY_VARIABLE}, "
        "or run inside a project"
    ),
)
app.exit_code(
    "CONFIG_INVALID",
    80,
    description="The project's resources or evidence files failed validation",
    retryable=False,
    side_effects="none",
    suggestion="fix the file error.context names, then run the command again",
)
app.exit_code(
    "DRIFT",
    83,
    description="The fleet differs from its declared config; data holds the report",
    retryable=False,
    side_effects="none",
    suggestion="read data.servers for the checks that drifted",
)
app.exit_code(
    "UNKNOWN",
    84,
    description=(
        "The evidence is missing or stale, so the result is not known; "
        "data holds the report"
    ),
    retryable=True,
    side_effects="none",
    suggestion="collect fresh snapshots with `cloudfall observe`, then run again",
)
app.exit_code(
    "INVENTORY_UNREADABLE",
    85,
    description="The Ansible inventory could not be read as a fleet",
    retryable=False,
    side_effects="none",
)
declare_format_exit(app)
app.exit_code(
    "RECORD_INVALID",
    86,
    description=(
        "A decision record, proposal receipt or release approval record could "
        "not be read"
    ),
    retryable=False,
    side_effects="none",
)


class Payload:
    """A command's flat payload, written as ``data`` under its declared keys.

    ``command`` names the command in the operating contract; its output
    shape is this payload's schema. A key the shape marks optional is
    written as ``null`` when the command has nothing for it, since
    treaty writes every key of a schema on every answer.
    """

    command: ClassVar[str]
    writes: ClassVar[bool] = False
    """The command changes state, so the payload carries ``effect`` (REQ-C-003)."""

    def __init__(self, body: Mapping[str, object]) -> None:
        """Keep the payload as the domain serialized it."""
        self.body = dict(body)


_FIXED_SHAPES = {
    snake_case(key): fields for key, fields in KEY_PROPERTIES.items()
}
_PLAIN = frozenset(snake_case(key) for key in PLAIN_KEYS)


def _key_schema(name: str, kind: str, *, optional: bool) -> dict[str, object]:
    """Return the schema of one data key, by its snake_case name."""
    schema: dict[str, object] = {"type": [kind, "null"] if optional else kind}
    if name in _PLAIN:
        # treaty masks a string under a credential's name unless --unmask;
        # this key only reads as one, so its value is written as it is.
        schema["x-high-entropy"] = False
    properties = _FIXED_SHAPES.get(name) if kind == "object" else None
    if properties is None and kind in {"array", "object"}:
        # The domain writes each array in the order it means: a ranking,
        # a timeline, the order checks ran in, and a stored record keeps
        # its own. treaty would sort them, nested ones included.
        schema["x-ordered"] = True
    if properties is not None:
        # A fixed shape: treaty writes a missing one as null, not as {}, and
        # orders only its own arrays, which carry x-ordered themselves.
        schema["properties"] = {
            snake_case(field): _key_schema(
                snake_case(field), field_kind, optional=False
            )
            for field, field_kind in properties.items()
        }
        schema["required"] = [snake_case(field) for field in properties]
        schema["additionalProperties"] = False
    return schema


def _shape_keys(command: str) -> tuple[tuple[str, str, bool], ...]:
    """Return each data key of the command's output: name, JSON type, optional."""
    contract = next(
        entry
        for entry in CLI_COMMANDS
        if entry.program == "cloudfall" and entry.name == command
    )
    # A command with two shapes (a plan without --yes, a result with it)
    # writes one object: a key not in every shape is optional, so null.
    keys: dict[str, tuple[str, bool]] = {}
    for shape in contract.output:
        for key in shape.keys:
            name = snake_case(key.name)
            if key.name == "error" or name in keys:
                continue
            optional = any(
                all(other.name != key.name for other in candidate.keys)
                or any(
                    other.name == key.name and other.optional
                    for other in candidate.keys
                )
                for candidate in contract.output
            )
            keys[name] = (key.type, optional)
    return tuple((name, kind, optional) for name, (kind, optional) in keys.items())


def _payload_schema(cls: type[Payload]) -> dict[str, object]:
    properties: dict[str, object] = {}
    for name, kind, optional in _shape_keys(cls.command):
        properties[name] = _key_schema(name, kind, optional=optional)
    if cls.writes:
        properties["effect"] = {"type": "string"}
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def _payload_document(payload: Payload) -> dict[str, object]:
    # Field names are snake_case, as treaty's own envelope keys are.
    document = cast("dict[str, object]", snake_case_keys(dict(payload.body)))
    for name, _kind, optional in _shape_keys(payload.command):
        if optional and name not in document:
            document[name] = None
    return document


app.output_adapter(
    Payload, schema=_payload_schema, dump=_payload_document, none_as_empty=True
)


@dataclass(frozen=True, slots=True, kw_only=True)
class SchemaArgs:
    """The option every command that validates documents shares."""

    schemas: Path = Flag(
        default=default_schema_directory(),
        description="Versioned schema directory (default: bundled schemas)",
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class ProjectArgs(SchemaArgs):
    """Options every command that reads a project shares."""

    project: Path | None = Flag(
        default=None,
        description=(
            f"Project directory to run in (default: ${PROJECT_DIRECTORY_VARIABLE}, "
            "else the current directory when it is a project)"
        ),
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class FleetArgs(ProjectArgs):
    """Options of a command that also reads a team's own Ansible inventory."""

    inventory: Path | None = Flag(
        default=None,
        description=(
            "Ansible inventory to read the fleet from instead of a project "
            "(default: the inventory an ansible.cfg in the current directory names)"
        ),
    )


ONE_FLEET: Excludes = Excludes("inventory", prohibited=("project",))
"""``--inventory`` and ``--project`` name two fleets: a command reads one."""


def _inside_project(value: Path, flag: str) -> None:
    """Refuse a relative path that climbs out of the project directory."""
    try:
        project_path(str(value))
    except ValueError as error:
        raise ParseError(str(error), context={"flag": flag}) from error


@dataclass(frozen=True, slots=True)
class Fleet:
    """The fleet a command reads: a validated project, or a team's inventory.

    Relative paths resolve against ``directory``: the project, or for an
    inventory the directory the command was started in, beside its
    playbooks. Nothing changes the working directory.
    """

    directory: Path
    state: ValidatedConfig
    read: FleetRead | None = None
    source: InventorySource | None = None
    """The team's Ansible inventory the fleet was read from, if any."""

    @classmethod
    def acquire(cls, args: ProjectArgs, ctx: Ctx) -> Self:
        """Resolve the project, check its format, then validate it (S-017).

        A format outside the supported range stops the command before any
        resource is read; a format below the current one adds one
        ``PROJECT_FORMAT_OLD`` warning.
        """
        return cls._project(args, ctx)

    @classmethod
    def _project(cls, args: ProjectArgs, ctx: Ctx) -> Self:
        return cls._validated(_checked_project_directory(args, ctx), args)

    @classmethod
    def _validated(cls, directory: Path, args: ProjectArgs) -> Self:
        try:
            return cls(directory, validate_config(directory, args.schemas))
        except ConfigValidationError as error:
            raise _config_invalid(error) from error

    def path(self, value: Path) -> Path:
        """Resolve a relative runtime path against the fleet's directory."""
        return value if value.is_absolute() else self.directory / value

    @property
    def inventory(self) -> PlatformInventory:
        """The typed, secret-free inventory the config declares."""
        return PlatformInventory.from_state(self.state)


@dataclass(frozen=True, slots=True)
class UpgradableFleet(Fleet):
    """A project ``config upgrade`` may run on (S-017).

    Its format is checked before it is validated, like every other
    command's, but without the too-old refusal: the upgrade is the way
    forward for that project. A too-new or unreadable format still stops it.
    """

    @classmethod
    def acquire(cls, args: ProjectArgs, _ctx: Ctx) -> Self:
        """Resolve the project, check its format may be upgraded, validate it."""
        directory = _project_directory(args)
        try:
            upgradable_format(directory, SUPPORTED_FORMATS)
        except ProjectFormatError as error:
            raise project_format_unsupported(error) from error
        return cls._validated(directory, args)


def _project_directory(args: ProjectArgs) -> Path:
    """Return the project directory the command runs in."""
    try:
        return resolve_project_directory(args.project, os.environ, Path.cwd())
    except ProjectError as error:
        raise Exit.PROJECT_INVALID(
            error.detail, context={"code": error.code}
        ) from error


def _checked_project_directory(args: ProjectArgs, ctx: Ctx) -> Path:
    """Return the project directory once its format is one this release reads.

    Every command that reads a project starts here (S-017): the format is
    checked before anything else reads or writes the project.
    """
    directory = _project_directory(args)
    check_format(ctx, directory)
    return directory


@dataclass(frozen=True, slots=True)
class InventoryFleet(Fleet):
    """A fleet a command may also read from a team's own Ansible inventory.

    Only the commands that declare ``--inventory`` take it, so only they can
    fail on an unreadable inventory.
    """

    @classmethod
    # Narrower than Fleet.acquire on purpose: only --inventory commands take it.
    def acquire(  # type: ignore[override]
        cls, args: FleetArgs, ctx: Ctx
    ) -> Self:
        """Read the team's inventory when one applies, else the project."""
        try:
            source = _inventory_source(args)
            if source is None:
                return cls._project(args, ctx)
            read = read_fleet(read_inventory(source), args.schemas)
        except AnsibleReadError as error:
            raise Exit.INVENTORY_UNREADABLE(
                error.detail, context={"code": error.code}
            ) from error
        except ConfigValidationError as error:
            raise _config_invalid(error) from error
        return cls(Path.cwd(), read.config, read, source)


def _inventory_source(args: FleetArgs) -> InventorySource | None:
    """Return the Ansible inventory this run reads, if any.

    Precedence: ``--inventory``, then an ``ansible.cfg`` in the current
    directory when no project was asked for and the directory is no project.
    """
    if args.inventory is not None:
        return InventorySource.from_boundary(args.inventory)
    if args.project is not None or os.environ.get(PROJECT_DIRECTORY_VARIABLE):
        return None
    if is_project(Path.cwd()):
        return None
    return inventory_from_config(Path.cwd())


def _config_invalid(error: ConfigValidationError) -> Exception:
    return Exit.CONFIG_INVALID(error.issue.message, context=error.issue.as_dict())


def _record_invalid(error: DecisionError) -> Exception:
    return Exit.RECORD_INVALID(error.detail, context={"code": error.code})


def _proposal_failed(error: OperatorError) -> Exception:
    if error.code == ERROR_PROPOSAL_MISSING:
        return Exit.NOT_FOUND(error.message, context={"code": error.code})
    return Exit.RECORD_INVALID(error.message, context={"code": error.code})


@dataclass(frozen=True, slots=True, kw_only=True)
class RepositoryArgs(SchemaArgs):
    """Options of a command that reads the repository and nothing else."""

    repository: Path | None = Flag(
        default=None,
        description=(
            "Repository holding the operations directory and the playbooks it "
            "declares (default: the current directory)"
        ),
    )

    @property
    def root(self) -> Path:
        """The repository, the current directory by default."""
        return self.repository if self.repository is not None else Path.cwd()


@dataclass(frozen=True, slots=True, kw_only=True)
class DecisionsArgs(RepositoryArgs):
    """Options of a command that reads the decision records."""

    decisions: Path = Flag(
        default=Path(DECISION_DIRECTORY),
        description=(
            f"Directory holding the decision records (default: {DECISION_DIRECTORY})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep a relative record directory inside the repository."""
        _inside_project(self.decisions, "decisions")

    def store(self) -> DecisionStore:
        """Open the decision records under the repository."""
        return DecisionStore(
            directory=self.root / self.decisions, catalog=SchemaCatalog(self.schemas)
        )

    def clock(self) -> ObservationClock:
        """Read the observations the records' bases name, to tell what is stale."""
        return ObservationClock(repository=self.root)


_STALE_DESCRIPTION = (
    "Only proposals a host in their basis has been observed again since"
)


RECORD_UNREADABLE = "RECORD_UNREADABLE"
"""The warning a command gives for each record it skipped as unreadable."""


def _warn_unreadable(ctx: Ctx, unreadable: Sequence[UnreadableRecord]) -> None:
    """Name each record a command skipped because it cannot be read."""
    for record in unreadable:
        ctx.warn(
            RECORD_UNREADABLE,
            f"skipped a record that cannot be read: {record.reason}",
            path=str(record.path),
            reason=record.reason,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ProposalArgs(ProjectArgs):
    """Options of a command that reads the operator's proposal receipts."""

    proposals: Path = Flag(
        default=RecordStore.PROPOSALS.path,
        description=(
            f"Proposal receipt directory (default: {RecordStore.PROPOSALS.directory})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep a relative receipt directory inside the project."""
        _inside_project(self.proposals, "proposals")

    def store(self, fleet: Fleet) -> ProposalStore:
        """Open the receipt store under the fleet's directory."""
        return ProposalStore(
            directory=fleet.path(self.proposals),
            catalog=SchemaCatalog(self.schemas),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AuditArgs(FleetArgs):
    """Arguments of ``audit``."""

    observed: Path = Flag(
        default=Path("tmp/observed"),
        description=(
            "Server snapshot directory, as observe writes it (default: tmp/observed)"
        ),
    )
    env_receipts: Path = Flag(
        default=RecordStore.ENVIRONMENT_RECEIPTS.path,
        description=(
            "Rendered environment receipt directory used for env-file drift "
            f"checks (default: {RecordStore.ENVIRONMENT_RECEIPTS.directory})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative evidence paths inside the project."""
        _inside_project(self.observed, "observed")
        _inside_project(self.env_receipts, "env-receipts")


@dataclass(frozen=True, slots=True, kw_only=True)
class EvidenceArgs(ProjectArgs):
    """Options of a command that reads the evidence a fleet's view is built from."""

    observed: Path = Flag(
        default=Path("tmp/observed"),
        description=(
            "Server snapshot directory, as observe writes it (default: tmp/observed)"
        ),
    )
    service_observed: Path = Flag(
        default=Path("tmp/observed-services"),
        description="Domain observation directory (default: tmp/observed-services)",
    )
    deployments: Path = Flag(
        default=RecordStore.DEPLOYMENTS.path,
        description=(
            "Deployment receipt directory "
            f"(default: {RecordStore.DEPLOYMENTS.directory})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative evidence paths inside the project."""
        _inside_project(self.observed, "observed")
        _inside_project(self.service_observed, "service-observed")
        _inside_project(self.deployments, "deployments")

    def operations_view(self, fleet: Fleet) -> FleetOperations:
        """Build the fleet's operations view from the evidence on disk."""
        deployments = fleet.path(self.deployments)
        domains = fleet.path(self.service_observed)
        try:
            return build_operations_view(
                fleet.inventory,
                load_observations(fleet.path(self.observed), self.schemas),
                load_deployment_receipts(deployments, self.schemas)
                if deployments.is_dir()
                else DeploymentReceiptSet.empty(),
                load_domain_observations(domains, self.schemas)
                if domains.is_dir()
                else DomainObservationSet.empty(),
                generated_at=UtcTimestamp.now(),
            )
        except ConfigValidationError as error:
            raise _config_invalid(error) from error


def _not_writable(error: OSError) -> Exception:
    """Report a path the command must write as read-only or not ours."""
    message = f"cannot write {error.filename}: {error.strerror}"
    return Exit.PERMISSION_DENIED(message, context={"code": "path_not_writable"})


@dataclass(frozen=True, slots=True)
class ProjectDirectory:
    """The project a command writes into, resolved but not yet validated."""

    path: Path

    @classmethod
    def acquire(cls, args: ProjectArgs, ctx: Ctx) -> Self:
        """Resolve the project directory and check its format (S-017)."""
        return cls(_checked_project_directory(args, ctx))
# ServerType became Baseline in 0.8.0 (D-11); the old names go in 0.9.0.
_RENAMED_TO_BASELINE: Deprecated = Deprecated(
    since="0.8.0", replacement="add.baseline", removed_in="0.9.0"
)
_RENAMED_TO_BASELINE_FLAG: Deprecated = Deprecated(
    since="0.8.0", replacement="baseline", removed_in="0.9.0"
)


# Commands that change servers: health, backup run/verify, operations
# propose/approve, operator approve, migrate. Ansible runs through ctx.run,
# in the project directory as it did under argparse.


app.exit_code(
    "ENGINE_STEP_FAILED",
    87,
    description=(
        "An engine step (inventory render or playbook run) failed; hosts may be "
        "partly changed"
    ),
    retryable=False,
    side_effects="partial",
    suggestion="read error.message for the end of the step's output, fix it, rerun",
)
app.exit_code(
    "UNHEALTHY",
    88,
    description="A health check failed on a server; data holds the result",
    retryable=True,
    side_effects="none",
    suggestion=(
        "read data.detail for the failing server; restart the component or "
        "redeploy it, then probe again"
    ),
)
app.exit_code(
    "CHECK_FAILED",
    89,
    description=(
        "Check mode failed; the decision is recorded with its diff, in data"
    ),
    retryable=False,
    side_effects="none",
    suggestion="read the diff the decision cites before proposing again",
)
app.exit_code(
    "NOT_VERIFIED",
    90,
    description=(
        "The approved run failed or its verify step did not confirm it; data "
        "holds the record"
    ),
    retryable=False,
    side_effects="partial",
)


def _step_runner(ctx: Ctx, directory: Path) -> StepRunner:
    """Run each engine step through ``ctx.run``, in the project directory."""

    def run(step: ExecutionStep) -> StepRun:
        return ctx.run(
            step.argv,
            env=step.environment,
            cwd=directory,
            timeout=Timeout(step.timeout_seconds),
            check=False,
        )

    return run


def _check_runner(ctx: Ctx, directory: Path) -> CheckRunner:
    """Run check mode through ``ctx.run``, keeping its output as the diff."""

    def run(argv: Sequence[str], environment: Mapping[str, str], diff: Path) -> int:
        done = ctx.run(
            list(argv),
            env=environment,
            cwd=directory,
            timeout=Timeout(CHECK_TIMEOUT_SECONDS),
            check=False,
        )
        diff.write_text(done.stdout + done.stderr, encoding="utf-8")
        return done.returncode

    return run


def _lifecycle_failed(error: LifecycleError) -> Exception:
    context = {**error.context, "code": error.code}
    if error.code == ERROR_EXECUTION_FAILED:
        return Exit.ENGINE_STEP_FAILED(error.detail, context=context)
    if error.code == ERROR_COMPONENT_LOCKED:
        return Exit.CONFLICT(error.detail, context=context)
    if error.code == ERROR_LOCK_RECORD_INVALID:
        return Exit.RECORD_INVALID(error.detail, context=context)
    return Exit.PRECONDITION(error.detail, context=context)


@dataclass(frozen=True, slots=True, kw_only=True)
class EngineArgs(ProjectArgs):
    """Options of a command that runs engine playbooks against the fleet."""

    engine: Path = Flag(
        default=default_engine_directory(),
        description="Engine directory containing ansible contracts (default: bundled)",
    )
    inventory_file: Path = Flag(
        default=Path("tmp/ansible-inventory.json"),
        description="Rendered inventory path (default: tmp/ansible-inventory.json)",
    )

    def __post_init__(self) -> None:
        """Keep a relative inventory path inside the project."""
        _inside_project(self.inventory_file, "inventory-file")

    def context(self, fleet: Fleet, ctx: Ctx) -> EngineContext:
        """Return the engine contract, with steps run through ``ctx.run``."""
        return EngineContext(
            project_directory=fleet.directory,
            schema_directory=self.schemas,
            engine_directory=self.engine,
            inventory_file=fleet.path(self.inventory_file),
            run=_step_runner(ctx, fleet.directory),
        )


# The agent gate's preview (S-018): over `cloudfall mcp serve` in a project,
# the server binds --proposals on the server-changing commands, and the plan
# of an unconfirmed call says whether an OperatorPolicy grant would let the
# confirmed call run. A person's command names no store and is not gated.

_AGENT_PROPOSALS_DESCRIPTION = (
    "Proposal store an agent's call is gated by, which cloudfall mcp serve "
    "sets to the project's; with it the plan's approval says whether an "
    "OperatorPolicy grant lets the confirmed call run, and a --yes call no "
    "grant covers only leaves a proposal there, as the MCP server's call does "
    "(default: none, for a person's command, which runs as before)"
)


_AGENT_REASON_DESCRIPTION = (
    "Why an agent asks for this run, at most 1000 characters; over cloudfall "
    "mcp serve a run a grant covers keeps it in its record"
)


@dataclass(frozen=True, slots=True)
class _Approving:
    """An agent proposal a person approved at a terminal, being run (S-018)."""

    proposal: OperatorProposal
    via: ApprovalChannel


@dataclass(frozen=True, slots=True)
class _AgentGate:
    """The proposal store an agent's call is gated by, and the fleet it reads.

    ``approving`` is set when ``operator approve`` runs an agent proposal's
    stored request: the call then runs on the person's approval, once its
    binding still holds, and grants are not checked.
    """

    store: ProposalStore
    project: Path
    inventory: PlatformInventory
    approving: _Approving | None = None

    def check(self, tool: str, servers: Iterable[ResourceId]) -> GrantCheck:
        """Check each environment of ``servers`` for a grant of the tool's class."""
        return check_grant(
            tool_class(tool), servers, self.inventory, self.store, datetime.now(UTC)
        )


def _agent_gate(
    proposals: Path | None,
    project: Path,
    inventory: PlatformInventory,
    schemas: Path,
    approving: _Approving | None = None,
) -> _AgentGate | None:
    """Return the gate of an agent's call; none for a person's command."""
    if proposals is None:
        return None
    directory = proposals if proposals.is_absolute() else project / proposals
    return _AgentGate(
        store=ProposalStore(directory=directory, catalog=SchemaCatalog(schemas)),
        project=project,
        inventory=inventory,
        approving=approving,
    )


def _checked_reason(reason: str | None) -> None:
    """Refuse a blank or overlong ``reason`` as a usage error."""
    try:
        check_reason(reason)
    except ValueError as error:
        raise ParseError(str(error), context={"flag": "reason"}) from error


def _json_argument(value: object) -> object:
    """Return one argument as its call passed it: JSON, a value object's value."""
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, tuple | list):
        return [_json_argument(item) for item in value]
    inner = getattr(value, "value", None)
    if isinstance(inner, str):
        return inner
    message = f"an agent record cannot keep an argument of type {type(value).__name__}"
    raise TypeError(message)


_UNRECORDED_ARGUMENTS = frozenset({"yes", "reason"})
"""Fields a record keeps elsewhere: the confirmation, and the reason itself."""


def _call_arguments(args: DataclassInstance) -> dict[str, object]:
    """Return a call's arguments as given: no bound field, no default left as is."""
    recorded: dict[str, object] = {}
    for item in dataclasses.fields(args):
        if item.name in PROJECT_BOUND_FIELDS or item.name in _UNRECORDED_ARGUMENTS:
            continue
        value = getattr(args, item.name)
        if item.default is not dataclasses.MISSING and value == item.default:
            continue
        recorded[item.name] = _json_argument(value)
    return recorded


_UNKNOWN_CLIENT = AgentClient(name=AgentClient.UNKNOWN, version=AgentClient.UNKNOWN)
"""The client an agent record names: the MCP server does not pass a call the
``clientInfo`` its client sent at initialize, so every call reads as unknown."""


def _granted[T](  # noqa: PLR0913 - a granted run's whole contract.
    gate: _AgentGate,
    check: GrantCheck,
    call: AgentCall,
    *,
    plan: Mapping[str, object],
    evidence: Iterable[str],
    execute: Callable[[Callable[[StepRunner], StepRunner]], T],
    verify: Callable[[T], Verdict],
) -> tuple[T, dict[str, object]]:
    """Run a confirmed agent call a grant covers, and keep its record (S-018).

    The record binds the plan an unconfirmed call answers and, in a git
    project, HEAD and the uncommitted changes (D-20). ``execute`` runs the
    command with its step runner wrapped, so the record is on disk,
    ``running``, before the first engine step; a call refused before that
    writes none. ``verify`` is the tool's own check, which decides
    ``verified`` or ``failed``. A run or check that fails is recorded
    ``failed`` and raised as it was.
    """
    try:
        commit, worktree = project_state(
            BoundProject(gate.project, gate.project / DECISION_DIRECTORY)
        )
    except BindingError as error:
        raise Exit.PRECONDITION(
            error.detail, context={"code": error.code}
        ) from error
    run = GrantedRun.prepare(
        gate.store,
        check,
        call,
        binding=ProposalBinding(
            plan_sha256=plan_sha256(plan),
            git_commit=None if commit is None else commit.value,
            worktree_digest=None if worktree is None else worktree.value,
        ),
        evidence=evidence,
        now=datetime.now(UTC),
    )
    return _recorded(run, execute, verify)


def _recorded[T](
    run: GrantedRun,
    execute: Callable[[Callable[[StepRunner], StepRunner]], T],
    verify: Callable[[T], Verdict],
) -> tuple[T, dict[str, object]]:
    """Run ``execute`` with ``run``'s record started before its first step.

    ``verify`` settles the record ``verified`` or ``failed``; a run or check
    that raises leaves it ``failed`` and raises as it was. A record the store
    cannot take exits ``PRECONDITION`` (D-5), a granted run's and a
    person-approved run's alike.
    """
    executed_at = datetime.now(UTC)
    stage = "run"
    settled = False
    try:
        result = execute(run.watch)
        run.begin()
        stage = "verification"
        verdict = verify(result)
        try:
            run.settle(verdict, executed_at, datetime.now(UTC))
        except RecordNotSavedError as error:
            # The verdict is known: no later write may record another one, so
            # the record stays as it is and the error says it was not settled.
            settled = True
            raise _settle_unsaved(error, verdict, run.begin()) from error
        settled = True
    except RecordNotSavedError as error:
        # A record the store cannot take refuses the call (D-5); its first
        # save precedes the first engine step, so a refused call ran nothing.
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    finally:
        # Whatever raised before a verdict, a usage exit or any other error, a
        # started record never stays running: it ends failed and the error
        # propagates.
        if not settled:
            _record_failure(run, stage, executed_at)
    return result, run.approval()


def _gated[T](  # noqa: PLR0913 - a gated run's whole contract.
    gate: _AgentGate,
    check: GrantCheck,
    call: AgentCall,
    *,
    plan: Mapping[str, object],
    evidence: Iterable[str],
    execute: Callable[[Callable[[StepRunner], StepRunner]], T],
    verify: Callable[[T], Verdict],
    component: ResourceId | None = None,
) -> tuple[T, dict[str, object] | None]:
    """Run an agent's confirmed call a grant covers, or only propose it (S-018).

    A run a grant covers runs with its record. Any other, a run that
    changes no declared server among them (no environment's grant covers
    it), refuses with ``operator_approval_required`` and leaves one
    agent proposal in the store, after the checks a run makes first: the
    ``component``'s lock, held by another run, refuses as the run would.
    The stored request of an agent proposal a person approved runs on that
    approval, once its binding still holds.
    """
    if gate.approving is not None:
        return _approved(
            gate, gate.approving, check, call, plan=plan, execute=execute, verify=verify
        )
    if check.self_confirm:
        return _granted(
            gate,
            check,
            call,
            plan=plan,
            evidence=evidence,
            execute=execute,
            verify=verify,
        )
    if component is not None:
        try:
            refuse_held(gate.project, component)
        except LifecycleError as error:
            raise _lifecycle_failed(error) from error
    raise _proposed(gate, check, call, plan=plan, evidence=evidence)


def _current_binding(gate: _AgentGate, plan: Mapping[str, object]) -> ProposalBinding:
    """Return what an agent proposal of ``plan`` binds now (D-20)."""
    try:
        commit, worktree = project_state(
            BoundProject(gate.project, gate.project / DECISION_DIRECTORY)
        )
    except BindingError as error:
        raise Exit.PRECONDITION(
            error.detail, context={"code": error.code}
        ) from error
    return ProposalBinding(
        plan_sha256=plan_sha256(proposal_plan(plan)),
        git_commit=None if commit is None else commit.value,
        worktree_digest=None if worktree is None else worktree.value,
    )


def _approved[T](  # noqa: PLR0913 - an approved run's whole contract.
    gate: _AgentGate,
    approving: _Approving,
    check: GrantCheck,
    call: AgentCall,
    *,
    plan: Mapping[str, object],
    execute: Callable[[Callable[[StepRunner], StepRunner]], T],
    verify: Callable[[T], Verdict],
) -> tuple[T, dict[str, object]]:
    """Run an agent proposal's stored request on a person's approval (S-018-11).

    The plan, commit and uncommitted changes are recomputed and compared
    with the proposal's binding before anything runs; any difference
    refuses with ``proposal_binding_changed`` and the proposal stays
    ``proposed`` (S-018-12).
    """
    proposal = approving.proposal
    request = proposal.request
    if request is None or (request.tool, dict(request.arguments)) != (
        call.tool,
        dict(call.arguments),
    ):
        message = (
            f"proposal {proposal.resource_id.value} does not hold the call being "
            "run; it is never run as another"
        )
        raise Exit.PRECONDITION(message, context={"code": BINDING_CHANGED})
    changed = binding_changes(
        proposal, binding=_current_binding(gate, plan), servers=check.servers
    )
    if changed:
        message = (
            f"proposal {proposal.resource_id.value} no longer matches the project: "
            f"{'; '.join(changed)} changed since it was proposed, so nothing ran "
            "and it stays proposed; the agent calls the tool again for a new "
            "proposal"
        )
        raise Exit.PRECONDITION(
            message,
            context={
                "code": BINDING_CHANGED,
                "proposal": proposal.resource_id.value,
                "changed": list(changed),
            },
        )
    try:
        return _recorded(
            ApprovedRun.of(gate.store, proposal, approving.via), execute, verify
        )
    except OperatorError as error:
        # The store refused to start it: approved or run since it was read.
        raise _operator_failed(error) from error


def _proposed(
    gate: _AgentGate,
    check: GrantCheck,
    call: AgentCall,
    *,
    plan: Mapping[str, object],
    evidence: Iterable[str],
) -> CliExit:
    """Leave the call no grant covers in the store, and say who approves it.

    The proposal binds the plan without its grant check, and in a git
    project HEAD and the uncommitted changes (D-20), which ``operator
    approve`` recomputes before it runs anything.
    """
    binding = _current_binding(gate, plan)
    try:
        proposal = propose_call(
            gate.store,
            check,
            call,
            binding=binding,
            evidence=evidence,
            now=datetime.now(UTC),
        )
    except OperatorError as error:
        return Exit.PRECONDITION(error.message, context={"code": error.code})
    return Exit.PRECONDITION(proposal.message(), context=proposal.context())


def _settle_unsaved(
    error: RecordNotSavedError, verdict: Verdict, record: Path
) -> CliExit:
    """Refuse a completed run whose verdict the store could not take (D-5).

    The exit stays ``PRECONDITION``, but the error says the run happened and
    how its check ended, so it does not read as a call that ran nothing, and
    that its record still reads ``running``.
    """
    outcome = "verified" if verdict.verified else "failed its check"
    message = (
        f"the run completed and {outcome} ({verdict.detail}); only its agent "
        f"record was lost, and {record} still reads running: {error.message}"
    )
    return Exit.PRECONDITION(
        message,
        context={
            "code": error.code,
            "ran": True,
            "verified": verdict.verified,
            "record": str(record),
        },
    )


def _record_failure(run: GrantedRun, stage: str, executed_at: datetime) -> None:
    """Record the raised error as the run's failure, never masking that error.

    A store that cannot take the failure leaves the run's own error to
    propagate, its ``context.record_lost`` naming the store folder, the
    record and the store error (#496): the agent reads the envelope, which
    keeps no exception note.
    """
    raised = sys.exception()
    try:
        run.fail(_raised_detail(stage, raised), executed_at)
    except RecordNotSavedError as error:
        if raised is None:
            raise
        lost = run.lost(error)
        if isinstance(raised, (CliExit, ParseError)):
            # The run's own exit code, message and context, and the lost record.
            raised.context["record_lost"] = lost
            return
        if not isinstance(raised, Exception):
            # A cancellation or an interrupt keeps the exit treaty gives it.
            raised.add_note(error.message)
            return
        # A crash keeps treaty's exit 1 and HANDLER_CRASHED, now with a context.
        crashed = Exit.GENERAL_ERROR(
            f"the run raised {type(raised).__name__}: {raised}",
            code="HANDLER_CRASHED",
            context={"exception": type(raised).__qualname__, "record_lost": lost},
        )
        raise crashed from raised


def _raised_detail(stage: str, raised: BaseException | None) -> str:
    """Name what ended a granted run or its check before it settled."""
    if isinstance(raised, CliExit):
        code = raised.context.get("code", raised.code)
        return failure_detail(stage, str(code), raised.message)
    if raised is None:
        return failure_detail(stage, "unknown", "it ended without a verdict")
    return failure_detail(stage, type(raised).__name__, str(raised))


def _plan_evidence(plan: Mapping[str, object]) -> tuple[str, ...]:
    """Return the plan's summary lines, a record's evidence."""
    lines = [f"plan: {plan['would_run']}"] if plan.get("would_run") else []
    servers = plan.get("servers")
    if isinstance(servers, list) and servers:
        lines.append(f"servers: {', '.join(str(server) for server in servers)}")
    return tuple(lines)


def _with_agent_approval(
    plan: Mapping[str, object], grant: GrantCheck | None
) -> dict[str, object]:
    """Add the grant check to the plan's ``approval``, keeping what it holds.

    A deploy's or rollback's plan already names its release approval there
    (S-008); the grant's fields join them.
    """
    if grant is None:
        return dict(plan)
    existing = plan.get("approval")
    approval = (
        dict(cast("Mapping[str, object]", existing))
        if isinstance(existing, Mapping)
        else {}
    )
    return {**plan, "approval": {**approval, **grant.as_dict()}}


@dataclass(frozen=True, slots=True, kw_only=True)
class BackupArgs(EngineArgs):
    """Arguments of ``backup run`` and ``backup verify``."""

    service: ResourceId = Arg(description="Declared service to back up")
    backups: Path = Flag(
        default=RecordStore.BACKUPS.path,
        description=(
            f"Backup receipt directory (default: {RecordStore.BACKUPS.directory})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        EngineArgs.__post_init__(self)
        _inside_project(self.backups, "backups")


def _decision_failed(error: DecisionError) -> Exception:
    return Exit.PRECONDITION(error.detail, context={"code": error.code})


_CONFIRM_DEAD_DESCRIPTION = (
    "Confirm you checked that the run's process is gone; without it nothing "
    "is written"
)
_BY_DESCRIPTION = (
    "Who confirms the run is dead (default: the USER environment variable)"
)


def _refuse_unconfirmed(*, confirm_dead: bool, command: str) -> None:
    """Refuse a close as interrupted that the person did not confirm."""
    if confirm_dead:
        return
    message = (
        f"{command} closes a started run's record for good; check that its "
        "process is gone on the controller, then pass --confirm-dead"
    )
    raise ParseError(message, context={"flag": "confirm-dead"})

app.exit_code(
    "MODEL_UNAVAILABLE",
    92,
    description="The model endpoint refused the request or answered malformed JSON",
    retryable=False,
    side_effects="partial",
    suggestion=(
        "check the endpoint, the model name and the API key, then run again; "
        "decisions already recorded stay, and the investigation that recorded "
        "them is named in error.context.investigation"
    ),
)
app.exit_code(
    "INVESTIGATION_INCOMPLETE",
    93,
    description=(
        "The model ran out of turns or did not answer in the asked-for shape; "
        "the event before holds the record"
    ),
    retryable=True,
    side_effects="none",
    suggestion=(
        "read investigation.spec.steps of the event of kind investigation, "
        "then run again or raise --max-turns"
    ),
)
INVESTIGATION_STOPPED = 94
"""The exit code of an ``agent investigate`` whose reader closed stdout mid-run."""
app.exit_code(
    "INVESTIGATION_STOPPED",
    INVESTIGATION_STOPPED,
    description=(
        "The reader closed stdout mid-run; the investigation so far is recorded "
        "in investigations/, ended stopped"
    ),
    retryable=False,
    side_effects="partial",
    suggestion=(
        "read the newest record in investigations/ and the decisions it names, "
        "then run again with a reader that stays to the end"
    ),
)


def _operator_failed(error: OperatorError) -> Exception:
    context = {"code": error.code}
    if error.code == ERROR_FEED_UNREACHABLE:
        return Exit.UNAVAILABLE(error.message, context=context)
    if error.code in {
        ERROR_GATEWAY_UNDECLARED,
        ERROR_GATEWAY_MATERIAL_INVALID,
        ERROR_HEARTBEAT_UNDECLARED,
        ERROR_HEARTBEAT_PERIOD_SHORT,
        ERROR_AGENT_PROPOSAL_UNSUPPORTED,
        ERROR_PROPOSAL_INTERRUPTED,
        ERROR_PROPOSAL_NOT_RUNNING,
    }:
        return Exit.PRECONDITION(error.message, context=context)
    if error.code == ERROR_FEED_INVALID:
        return Exit.GENERAL_ERROR(error.message, context=context)
    return _proposal_failed(error)


@dataclass(frozen=True, slots=True, kw_only=True)
class MigrateArgs(EngineArgs):
    """Arguments of ``migrate``."""

    observed: Path = Flag(
        default=Path("tmp/observed"),
        description="Server observation directory (default: tmp/observed)",
    )
    service_observed: Path = Flag(
        default=Path("tmp/observed-services"),
        description="Domain observation directory (default: tmp/observed-services)",
    )
    deployments: Path = Flag(
        default=RecordStore.DEPLOYMENTS.path,
        description=(
            "Deployment receipt directory "
            f"(default: {RecordStore.DEPLOYMENTS.directory})"
        ),
    )
    releases: Path = Flag(
        default=RecordStore.RELEASES.path,
        description=(
            f"Release receipt directory (default: {RecordStore.RELEASES.directory})"
        ),
    )
    artifacts: Path = Flag(
        default=Path("tmp/artifacts"),
        description="Artifact directory (default: tmp/artifacts)",
    )
    plan_file: Path = Flag(
        default=Path("tmp/migrate/plan.json"),
        description="Persisted migration plan (default: tmp/migrate/plan.json)",
    )
    approvals: Path = Flag(
        default=Path(APPROVALS_DIRECTORY),
        description=(
            "Directory of release approval records a deploy step reads for an "
            f"application that declares approval: manual (default: "
            f"{APPROVALS_DIRECTORY})"
        ),
    )
    build: tuple[str, ...] = Flag(
        default=(),
        description="Build a component from a git ref, as COMPONENT=REF (repeatable)",
    )
    component_release: tuple[str, ...] = Flag(
        default=(),
        description="Deploy an existing release, as COMPONENT=RELEASE (repeatable)",
    )
    component_env_file: tuple[str, ...] = Flag(
        default=(),
        description="Environment file for a component, as COMPONENT=PATH (repeatable)",
    )
    data: tuple[str, ...] = Flag(
        default=(),
        description=(
            "Source URL file for a database, as DATABASE=PATH (repeatable)"
        ),
    )
    data_schema: tuple[str, ...] = Flag(
        default=(),
        description=(
            "Source schema to copy into a database given --data, as "
            "DATABASE=NAME (repeatable); NAME matches ^[a-z_][a-z0-9_]*$, at "
            "most 63 characters, each named once per database; without it "
            "every non-system schema of the source is copied"
        ),
    )
    yes: bool = Flag(
        default=False,
        confirm=True,
        description=(
            "Change the servers; without it the command prints the plan and "
            "runs nothing"
        ),
    )
    restart: bool = Flag(
        default=False,
        description="Discard the persisted plan and start again",
    )
    secrets_dir: Path = Flag(
        default=Path("secrets"),
        description=(
            "sops-encrypted secrets directory owner role passwords are read "
            "from (default: secrets)"
        ),
        secret=False,
    )
    proposals: Path | None = Flag(
        default=None, description=_AGENT_PROPOSALS_DESCRIPTION
    )
    reason: str | None = Flag(default=None, description=_AGENT_REASON_DESCRIPTION)

    def __post_init__(self) -> None:
        """Refuse a malformed pair, and keep relative paths in the project."""
        EngineArgs.__post_init__(self)
        if self.proposals is not None:
            _inside_project(self.proposals, "proposals")
        _checked_reason(self.reason)
        for flag in (
            "observed",
            "service_observed",
            "deployments",
            "releases",
            "artifacts",
            "plan_file",
            "approvals",
            "secrets_dir",
        ):
            _inside_project(getattr(self, flag), flag.replace("_", "-"))
        for option, entries in (
            ("build", self.build),
            ("component-release", self.component_release),
            ("component-env-file", self.component_env_file),
            ("data", self.data),
        ):
            _pairs(entries, option)
        _grouped_pairs(self.data_schema, "data-schema")

    def options(self, fleet: Fleet) -> MigrateOptions:
        """Return what this run builds, deploys and migrates.

        A malformed or repeated ``--data-schema`` name raises
        ``LifecycleError``, which the command answers with ``PRECONDITION``
        (S-007-12).
        """
        return MigrateOptions(
            plan_file=fleet.path(self.plan_file),
            builds=_pairs(self.build, "build"),
            releases=_pairs(self.component_release, "component-release"),
            # Relative to the project, as every other path here is.
            environment_files={
                component: fleet.path(Path(value))
                for component, value in _pairs(
                    self.component_env_file, "component-env-file"
                ).items()
            },
            data_migrations={
                database: fleet.path(Path(value))
                for database, value in _pairs(self.data, "data").items()
            },
            data_schemas={
                database: DataCopySchemas.from_boundary(names)
                for database, names in _grouped_pairs(
                    self.data_schema, "data-schema"
                ).items()
            },
            execute=self.yes,
            restart=self.restart,
        )

    def config(self, fleet: Fleet, ctx: Ctx) -> AgentConfig:
        """Return the filesystem contract the migration runs under."""
        return AgentConfig(
            project_directory=fleet.directory,
            schema_directory=self.schemas,
            engine_directory=self.engine,
            inventory_file=fleet.path(self.inventory_file),
            observed_directory=fleet.path(self.observed),
            service_observed_directory=fleet.path(self.service_observed),
            deployments_directory=fleet.path(self.deployments),
            releases_directory=fleet.path(self.releases),
            artifacts_directory=fleet.path(self.artifacts),
            secrets_directory=fleet.path(self.secrets_dir),
            approvals_directory=fleet.path(self.approvals),
            run=_step_runner(ctx, fleet.directory),
            decrypt=_sops_decrypt(ctx),
        )


def _pairs(entries: tuple[str, ...], option: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for entry in entries:
        key, separator, value = entry.partition("=")
        if not separator or not key or not value:
            message = f"--{option} expects NAME=VALUE, got {entry!r}"
            raise ParseError(message, context={"flag": option})
        pairs[key] = value
    return pairs


def _grouped_pairs(entries: tuple[str, ...], option: str) -> dict[str, list[str]]:
    """Group repeatable NAME=VALUE pairs by name, keeping every value given."""
    grouped: dict[str, list[str]] = {}
    for entry in entries:
        key, separator, value = entry.partition("=")
        if not separator or not key or not value:
            message = f"--{option} expects NAME=VALUE, got {entry!r}"
            raise ParseError(message, context={"flag": option})
        grouped.setdefault(key, []).append(value)
    return grouped


@dataclass(frozen=True, slots=True, kw_only=True)
class WhyArgs(DecisionsArgs):
    """Arguments of ``why``."""

    host: str | None = Flag(
        default=None, description="Only decisions whose record names this host"
    )
    operation: ResourceId | None = Flag(
        default=None, description="Only decisions of this declared operation"
    )
    since: str | None = Flag(
        default=None,
        description=(
            "Only decisions with a moment at or after this ISO 8601 time or date"
        ),
    )
    until: str | None = Flag(
        default=None,
        description=(
            "Only decisions with a moment at or before this ISO 8601 time or date"
        ),
    )
    status: tuple[DecisionStatus, ...] = Flag(
        default=(),
        description="Only decisions with this status (repeatable)",
    )
    stale: bool = Flag(default=False, description=_STALE_DESCRIPTION)
    investigations: Path = Flag(
        default=Path(INVESTIGATION_DIRECTORY),
        description=(
            "Directory holding the investigation records, to tell which agent "
            f"turn asked for each decision (default: {INVESTIGATION_DIRECTORY})"
        ),
    )
    proposals: Path = Flag(
        default=RecordStore.PROPOSALS.path,
        description=(
            "Proposal store holding the agent records and agent proposals to "
            f"answer beside the decisions (default: {RecordStore.PROPOSALS.directory})"
        ),
    )

    def __post_init__(self) -> None:
        """Refuse a time the question cannot be asked with."""
        DecisionsArgs.__post_init__(self)
        _inside_project(self.investigations, "investigations")
        _inside_project(self.proposals, "proposals")
        try:
            self.query()
        except WhyError as error:
            raise ParseError(error.detail, context={"code": error.code}) from error

    def query(self) -> WhyQuery:
        """Return the question, as the record is filtered by it."""
        query = WhyQuery.from_boundary(
            host=self.host,
            operation=self.operation.value if self.operation is not None else None,
            since=self.since,
            until=self.until,
            status=tuple(entry.value for entry in self.status),
        )
        return replace(query, stale=self.stale)


app.exit_code(
    "INCOMPLETE",
    91,
    description=(
        "Some servers produced no snapshot or Ansible failed; data says which"
    ),
    retryable=True,
    # observe only reads the hosts; a retry rewrites the snapshots it wrote.
    side_effects="none",
    suggestion="read data.missing and data.detail, fix the hosts, then observe again",
)


@dataclass(frozen=True, slots=True, kw_only=True)
class SecretsRenderArgs(EngineArgs):
    """Arguments of ``secrets render``."""

    component: ResourceId = Arg(description="Component whose references to render")
    secrets_dir: Path = Flag(
        default=Path("secrets"),
        description="sops-encrypted secrets directory (default: secrets)",
        secret=False,
    )
    output_file: Path | None = Flag(
        default=None,
        description="Environment file to write (default: tmp/env/<component>.env)",
    )
    env_receipts: Path = Flag(
        default=RecordStore.ENVIRONMENT_RECEIPTS.path,
        description=(
            "Environment receipt directory "
            f"(default: {RecordStore.ENVIRONMENT_RECEIPTS.directory})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        EngineArgs.__post_init__(self)
        _inside_project(self.secrets_dir, "secrets-dir")
        _inside_project(self.env_receipts, "env-receipts")
        if self.output_file is not None:
            _inside_project(self.output_file, "output-file")


def _sops_decrypt(ctx: Ctx) -> Callable[[Path], str]:
    """Decrypt one sops file through ``ctx.run``."""

    def decrypt(source: Path) -> str:
        binary = shutil.which("sops")
        if binary is None:
            message = (
                "the sops binary is not installed; install sops and age, and "
                "set SOPS_AGE_KEY_FILE to your age key"
            )
            raise SecretsError(ERROR_SOPS_MISSING, message)
        done = ctx.run([binary, "--decrypt", str(source)], check=False)
        if done.returncode != 0:
            message = f"sops could not decrypt {source}: {done.stderr.strip()[:300]}"
            raise SecretsError(ERROR_DECRYPT_FAILED, message)
        return done.stdout

    return decrypt


def _sops_encrypt(ctx: Ctx) -> Callable[[Path, str], str]:
    """Encrypt dotenv text through ``ctx.run``; the text travels on stdin only."""

    def encrypt(target: Path, plaintext: str) -> str:
        done = ctx.run(
            sops_encrypt_argv(sops_binary(), target),
            input=plaintext,
            cwd=sops_root(target),
            check=False,
        )
        if done.returncode != 0:
            raise encrypt_failed(target, done.stderr)
        return done.stdout

    return encrypt


app.scalar(
    ReleaseId,
    parse=ReleaseId.from_boundary,
    pattern=r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,40}",
)

_PLAN_INSTRUCTION = "review the plan and re-run with --yes to execute it"


@dataclass(frozen=True, slots=True, kw_only=True)
class ComponentArgs(EngineArgs):
    """Options of a command that acts on one component's servers."""

    component: ResourceId = Arg(description="Component to act on")
    yes: bool = Flag(
        default=False,
        confirm=True,
        description=(
            "Change the servers; without it the command validates the request "
            "and only shows what it would do"
        ),
    )
    proposals: Path | None = Flag(
        default=None, description=_AGENT_PROPOSALS_DESCRIPTION
    )
    reason: str | None = Flag(default=None, description=_AGENT_REASON_DESCRIPTION)

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        EngineArgs.__post_init__(self)
        if self.proposals is not None:
            _inside_project(self.proposals, "proposals")
        _checked_reason(self.reason)


@dataclass(frozen=True, slots=True, kw_only=True)
class DeployArgs(ComponentArgs):
    """Arguments of ``deploy``."""

    release: ReleaseId = Flag(
        description="Release id produced by cloudfall-engine artifact build"
    )
    artifacts: Path = Flag(
        default=Path("tmp/artifacts"),
        description="Artifact directory (default: tmp/artifacts)",
    )
    env_file: Path | None = Flag(
        default=None,
        description="Optional controller-side environment file for the component",
    )
    releases: Path = Flag(
        default=RecordStore.RELEASES.path,
        description=(
            f"Release receipt directory (default: {RecordStore.RELEASES.directory})"
        ),
    )
    approvals: Path = Flag(
        default=Path(APPROVALS_DIRECTORY),
        description=(
            "Directory of release approval records, read for an application "
            f"that declares approval: manual (default: {APPROVALS_DIRECTORY})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        ComponentArgs.__post_init__(self)
        _inside_project(self.artifacts, "artifacts")
        _inside_project(self.releases, "releases")
        _inside_project(self.approvals, "approvals")


@dataclass(frozen=True, slots=True, kw_only=True)
class DataMigrateArgs(EngineArgs):
    """Arguments of ``data copy``."""

    service: ResourceId = Arg(description="Declared service to restore into")
    database: str = Flag(description="Declared database name inside the service")
    source_url_file: Path = Flag(
        description=(
            "Controller-side file whose only content is the source database "
            "connection URL"
        ),
        # The flag names a file; the URL with its password never reaches argv.
        secret=False,
    )
    # S-007 names this flag --schema, which treaty reserves for printing a
    # command's schema (REQ-F-079); --source-schema pairs with
    # --source-url-file instead.
    source_schema: tuple[str, ...] = Flag(
        default=(),
        description=(
            "Source schema to copy (repeatable), matching ^[a-z_][a-z0-9_]*$ "
            "and at most 63 characters, each named once; without it every "
            "non-system schema of the source is copied"
        ),
    )
    data_migrations: Path = Flag(
        default=RecordStore.DATA_MIGRATIONS.path,
        description=(
            "Migration receipt directory "
            f"(default: {RecordStore.DATA_MIGRATIONS.directory})"
        ),
    )
    yes: bool = Flag(
        default=False,
        confirm=True,
        description=(
            "Change the servers; without it the command validates the request "
            "and only shows what it would do"
        ),
    )
    proposals: Path | None = Flag(
        default=None, description=_AGENT_PROPOSALS_DESCRIPTION
    )
    reason: str | None = Flag(default=None, description=_AGENT_REASON_DESCRIPTION)

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        EngineArgs.__post_init__(self)
        _inside_project(self.data_migrations, "data-migrations")
        if self.proposals is not None:
            _inside_project(self.proposals, "proposals")
        _checked_reason(self.reason)

    def source_schemas(self) -> DataCopySchemas:
        """Return the named source schemas.

        A malformed or repeated name raises ``LifecycleError``, which the
        command answers with ``PRECONDITION`` before any playbook (S-007-12),
        not a usage error.
        """
        return DataCopySchemas.from_boundary(self.source_schema)


_LIFECYCLE_EXIT_CODES: list[str] = [
    "PROJECT_INVALID",
    "PROJECT_FORMAT_UNSUPPORTED",
    "CONFIG_INVALID",
    "PRECONDITION",
    "ENGINE_STEP_FAILED",
]
_LOCKED_EXIT_CODES: list[str] = ["CONFLICT", "RECORD_INVALID"]
"""What a run that holds the component's lock adds: held elsewhere, or malformed."""


def _unwatched(run: StepRunner) -> StepRunner:
    """Leave ``run`` as it is: no record, for a person's or an ungranted call."""
    return run


@dataclass(frozen=True, slots=True, kw_only=True)
class DomainApplyArgs(EngineArgs):
    """Arguments of ``domains apply``."""

    domain: ResourceId = Arg(description="Domain to apply, by its metadata.id")
    issue_certificate: bool = Flag(
        default=False,
        description=(
            "Check on the controller that every name of the Domain resolves to "
            "its proxy server, then issue its certificate when none exists yet"
        ),
    )
    deployments: Path = Flag(
        default=RecordStore.DEPLOYMENTS.path,
        description=(
            "Deployment receipt directory "
            f"(default: {RecordStore.DEPLOYMENTS.directory})"
        ),
    )
    yes: bool = Flag(
        default=False,
        confirm=True,
        description=(
            "Change the proxy server; without it the command validates the "
            "request and only shows what it would do"
        ),
    )
    proposals: Path | None = Flag(
        default=None, description=_AGENT_PROPOSALS_DESCRIPTION
    )
    reason: str | None = Flag(default=None, description=_AGENT_REASON_DESCRIPTION)

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        EngineArgs.__post_init__(self)
        _inside_project(self.deployments, "deployments")
        if self.proposals is not None:
            _inside_project(self.proposals, "proposals")
        _checked_reason(self.reason)


@dataclass(frozen=True, slots=True, kw_only=True)
class DomainObserveArgs(ProjectArgs):
    """Arguments of ``domains observe``.

    No ``--inventory-file``: the inventory is rendered outside the project,
    so a read leaves the project as it found it.
    """

    domain: ResourceId = Arg(description="Domain to read, by its metadata.id")
    engine: Path = Flag(
        default=default_engine_directory(),
        description="Engine directory containing ansible contracts (default: bundled)",
    )
    deployments: Path = Flag(
        default=RecordStore.DEPLOYMENTS.path,
        description=(
            "Deployment receipt directory "
            f"(default: {RecordStore.DEPLOYMENTS.directory})"
        ),
    )

    def __post_init__(self) -> None:
        """Keep a relative receipt path inside the project."""
        _inside_project(self.deployments, "deployments")


def _operation_tool_schema(operation: Operation) -> dict[str, object]:
    """Return an operation tool's arguments: its target and declared inputs."""
    declared = {
        declared_input.name.value: {"type": "string"}
        for declared_input in operation.inputs
    }
    required = [
        declared_input.name.value
        for declared_input in operation.inputs
        if declared_input.required
    ]
    return {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": (
                    "Host or group the operation runs against, as its target "
                    f"scope ({operation.targets.value}) requires"
                ),
            },
            "inputs": {
                "type": "object",
                "properties": declared,
                "required": required,
                "additionalProperties": False,
            },
        },
        "required": ["inputs"] if required else [],
        "additionalProperties": False,
    }


# Each group module registers its commands on app as it is imported, so
# importing cloudfall.app registers every command. __all__ re-exports
# what the group modules define: each name stays importable from here.
from cloudfall.app_agent import (  # noqa: E402
    _RECORDING_OUTCOMES,
    InvestigateArgs,
    InvestigationEvent,
    _agent_tool,
    _chat_transport,
    _investigation_event,
    _progress_event,
    _save_investigation,
    _tool_result,
    agent,
    agent_investigate,
    stream_stopped,
    stream_unrecorded,
)
from cloudfall.app_config import (  # noqa: E402
    InventoryPayload,
    UpgradedPayload,
    ValidatedPayload,
    _warn_deprecated_names,
    _warn_elasticsearch_versions_ending,
    _warn_mariadb,
    _warn_services,
    config,
    config_upgrade,
    config_validate,
    inventory,
    inventory_show,
)
from cloudfall.app_decisions import (  # noqa: E402
    ApproveDecisionArgs,
    CatalogArgs,
    CatalogPayload,
    Decided,
    DecisionPayload,
    DecisionsPayload,
    ListDecisionsArgs,
    MarkDecisionInterruptedArgs,
    OperationPayload,
    ProposeArgs,
    ShowDecisionArgs,
    ShowOperationArgs,
    WhyPayload,
    _propose,
    _stale_warning,
    _with_staleness,
    decisions,
    decisions_approve,
    decisions_list,
    decisions_mark_interrupted,
    decisions_show,
    operations,
    operations_list,
    operations_propose,
    operations_show,
    why,
)
from cloudfall.app_fleet import (  # noqa: E402
    AuditPayload,
    DashboardBuildArgs,
    DashboardPayload,
    DashboardServeArgs,
    InspectedPayload,
    ObserveArgs,
    ObservedPayload,
    ServicesInspectArgs,
    ServicesPayload,
    ServingPayload,
    _playbook_runner,
    audit,
    dashboard,
    dashboard_build,
    dashboard_serve,
    observe,
    services,
    services_observe,
    services_status,
)
from cloudfall.app_import import (  # noqa: E402
    _IMPORT_EXIT_CODES,
    ImportApiArgs,
    ImportArgs,
    ImportBlueprintArgs,
    ImportedApiPayload,
    ImportedPayload,
    _render_transport,
    import_render,
    import_render_api_command,
    imports,
)
from cloudfall.app_lifecycle import (  # noqa: E402
    _BACKUP_EXIT_CODES,
    BackedUp,
    DataMigratePayload,
    DeployPayload,
    DomainApplyPayload,
    DomainObservePayload,
    HealthArgs,
    HealthPayload,
    LockClearArgs,
    LockClearPayload,
    Migration,
    ReleaseApproveArgs,
    ReleaseApproved,
    RestartPayload,
    RollbackArgs,
    RollbackPayload,
    _approval_key,
    _backed_up,
    _component_run,
    _data_copy,
    _deploy,
    _deploy_approval,
    _deploy_plan,
    _domains_apply,
    _migrate,
    _migrate_run,
    _migration,
    _migration_failure,
    _observe_domains,
    _plan,
    _restart,
    _rollback,
    backup,
    backup_run,
    backup_verify,
    data,
    data_copy,
    deploy_command,
    domains,
    domains_apply,
    domains_observe,
    health_command,
    lock_clear,
    lock_group,
    migrate,
    release_approve,
    release_group,
    restart_command,
    rollback_command,
)
from cloudfall.app_logging import (  # noqa: E402
    AlertsTestArgs,
    AlertsTestPayload,
    AlertsTestReceiverArgs,
    AlertsTestReceiverPayload,
    BaselineConvergePayload,
    LoggingDeployArgs,
    LoggingDeployPayload,
    LoggingDeployPlanArgs,
    LoggingOpenArgs,
    LoggingOpenPayload,
    LoggingOperatorCertificateArgs,
    LoggingOperatorCertificatePayload,
    _logging_open_failed,
    _receiver_test_refused,
    _token_missing,
    alerts_group,
    alerts_test_command,
    alerts_test_receiver_command,
    baseline_converge_command,
    baseline_group,
    logging_deploy_command,
    logging_group,
    logging_open_command,
    logging_operator_certificate_command,
    run_baseline,
)
from cloudfall.app_mcp import (  # noqa: E402
    _COMPONENT_PATTERN,
    _ENGINE_EXIT_CODES,
    _PROPOSE_EXIT_CODES,
    ArtifactBuilt,
    Converged,
    ServicesConverged,
    _audit_after,
    _check_served_fleet,
    _converge_baseline_handler,
    _converge_domains_handler,
    _converge_granted,
    _converge_services_handler,
    _ConvergeCall,
    _engine_tools,
    _operation_tool,
    _provided_tools,
    _served_catalog,
)
from cloudfall.app_operator import (  # noqa: E402
    _CONVERGE_HANDLERS,
    _PASS_EFFECTS,
    _STORED_COMMANDS,
    OPERATOR_HEARTBEAT_UNAVAILABLE,
    OPERATOR_WAKE_UNAVAILABLE,
    Approved,
    MarkProposalInterruptedArgs,
    OperatorApproveArgs,
    OperatorEngineArgs,
    OperatorPassPayload,
    OperatorRunArgs,
    ProposalPayload,
    ProposalsPayload,
    ShowProposalArgs,
    _approve_agent_proposal,
    _ConvergeFactory,
    _gateway_feed,
    _run_stored_request,
    _stored_argument,
    _stored_arguments,
    _StoredCommand,
    _warn_heartbeat_unavailable,
    _warn_wake_unavailable,
    operator,
    operator_approve,
    operator_list,
    operator_mark_interrupted,
    operator_run,
    operator_show,
)
from cloudfall.app_project import (  # noqa: E402
    _ADD_EXIT_CODES,
    DEFAULT_BASELINE,
    AddArgs,
    AddBaselineArgs,
    Added,
    AddServerArgs,
    AddSshKeyArgs,
    InitArgs,
    Scaffolded,
    _added,
    _authoring_failed,
    add,
    add_baseline_command,
    add_server_command,
    add_server_type_command,
    add_ssh_key_command,
    init,
)
from cloudfall.app_secrets import (  # noqa: E402
    RenderedSecretsPayload,
    RequirementsPayload,
    RequirementsShowArgs,
    SecretsDirArgs,
    SecretsGeneratedPayload,
    SecretsInputArgs,
    SecretsInputPayload,
    SecretsWrittenPayload,
    _input_secret,
    _secret_store,
    requirements,
    requirements_show,
    secrets,
    secrets_generate,
    secrets_input,
    secrets_render,
)

__all__ = [
    "DEFAULT_BASELINE",
    "OPERATOR_HEARTBEAT_UNAVAILABLE",
    "OPERATOR_WAKE_UNAVAILABLE",
    "_ADD_EXIT_CODES",
    "_BACKUP_EXIT_CODES",
    "_COMPONENT_PATTERN",
    "_CONVERGE_HANDLERS",
    "_ENGINE_EXIT_CODES",
    "_IMPORT_EXIT_CODES",
    "_PASS_EFFECTS",
    "_PROPOSE_EXIT_CODES",
    "_RECORDING_OUTCOMES",
    "_STORED_COMMANDS",
    "AddArgs",
    "AddBaselineArgs",
    "AddServerArgs",
    "AddSshKeyArgs",
    "Added",
    "AlertsTestArgs",
    "AlertsTestPayload",
    "AlertsTestReceiverArgs",
    "AlertsTestReceiverPayload",
    "ApproveDecisionArgs",
    "Approved",
    "ArtifactBuilt",
    "AuditPayload",
    "BackedUp",
    "BaselineConvergePayload",
    "CatalogArgs",
    "CatalogPayload",
    "Converged",
    "DashboardBuildArgs",
    "DashboardPayload",
    "DashboardServeArgs",
    "DataMigratePayload",
    "Decided",
    "DecisionPayload",
    "DecisionsPayload",
    "DeployPayload",
    "DomainApplyPayload",
    "DomainObservePayload",
    "HealthArgs",
    "HealthPayload",
    "ImportApiArgs",
    "ImportArgs",
    "ImportBlueprintArgs",
    "ImportedApiPayload",
    "ImportedPayload",
    "InitArgs",
    "InspectedPayload",
    "InventoryPayload",
    "InvestigateArgs",
    "InvestigationEvent",
    "ListDecisionsArgs",
    "LockClearArgs",
    "LockClearPayload",
    "LoggingDeployArgs",
    "LoggingDeployPayload",
    "LoggingDeployPlanArgs",
    "LoggingOpenArgs",
    "LoggingOpenPayload",
    "LoggingOperatorCertificateArgs",
    "LoggingOperatorCertificatePayload",
    "MarkDecisionInterruptedArgs",
    "MarkProposalInterruptedArgs",
    "Migration",
    "ObserveArgs",
    "ObservedPayload",
    "OperationPayload",
    "OperatorApproveArgs",
    "OperatorEngineArgs",
    "OperatorPassPayload",
    "OperatorRunArgs",
    "ProposalPayload",
    "ProposalsPayload",
    "ProposeArgs",
    "ReleaseApproveArgs",
    "ReleaseApproved",
    "RenderedSecretsPayload",
    "RequirementsPayload",
    "RequirementsShowArgs",
    "RestartPayload",
    "RollbackArgs",
    "RollbackPayload",
    "Scaffolded",
    "SecretsDirArgs",
    "SecretsGeneratedPayload",
    "SecretsInputArgs",
    "SecretsInputPayload",
    "SecretsWrittenPayload",
    "ServicesConverged",
    "ServicesInspectArgs",
    "ServicesPayload",
    "ServingPayload",
    "ShowDecisionArgs",
    "ShowOperationArgs",
    "ShowProposalArgs",
    "UpgradedPayload",
    "ValidatedPayload",
    "WhyPayload",
    "_ConvergeCall",
    "_ConvergeFactory",
    "_StoredCommand",
    "_added",
    "_agent_tool",
    "_approval_key",
    "_approve_agent_proposal",
    "_audit_after",
    "_authoring_failed",
    "_backed_up",
    "_chat_transport",
    "_check_served_fleet",
    "_component_run",
    "_converge_baseline_handler",
    "_converge_domains_handler",
    "_converge_granted",
    "_converge_services_handler",
    "_data_copy",
    "_deploy",
    "_deploy_approval",
    "_deploy_plan",
    "_domains_apply",
    "_engine_tools",
    "_gateway_feed",
    "_input_secret",
    "_investigation_event",
    "_logging_open_failed",
    "_migrate",
    "_migrate_run",
    "_migration",
    "_migration_failure",
    "_observe_domains",
    "_operation_tool",
    "_plan",
    "_playbook_runner",
    "_progress_event",
    "_propose",
    "_provided_tools",
    "_receiver_test_refused",
    "_render_transport",
    "_restart",
    "_rollback",
    "_run_stored_request",
    "_save_investigation",
    "_secret_store",
    "_served_catalog",
    "_stale_warning",
    "_stored_argument",
    "_stored_arguments",
    "_token_missing",
    "_tool_result",
    "_warn_deprecated_names",
    "_warn_elasticsearch_versions_ending",
    "_warn_heartbeat_unavailable",
    "_warn_mariadb",
    "_warn_services",
    "_warn_wake_unavailable",
    "_with_staleness",
    "add",
    "add_baseline_command",
    "add_server_command",
    "add_server_type_command",
    "add_ssh_key_command",
    "agent",
    "agent_investigate",
    "alerts_group",
    "alerts_test_command",
    "alerts_test_receiver_command",
    "audit",
    "backup",
    "backup_run",
    "backup_verify",
    "baseline_converge_command",
    "baseline_group",
    "config",
    "config_upgrade",
    "config_validate",
    "dashboard",
    "dashboard_build",
    "dashboard_serve",
    "data",
    "data_copy",
    "decisions",
    "decisions_approve",
    "decisions_list",
    "decisions_mark_interrupted",
    "decisions_show",
    "deploy_command",
    "domains",
    "domains_apply",
    "domains_observe",
    "health_command",
    "import_render",
    "import_render_api_command",
    "imports",
    "init",
    "inventory",
    "inventory_show",
    "lock_clear",
    "lock_group",
    "logging_deploy_command",
    "logging_group",
    "logging_open_command",
    "logging_operator_certificate_command",
    "migrate",
    "observe",
    "operations",
    "operations_list",
    "operations_propose",
    "operations_show",
    "operator",
    "operator_approve",
    "operator_list",
    "operator_mark_interrupted",
    "operator_run",
    "operator_show",
    "release_approve",
    "release_group",
    "requirements",
    "requirements_show",
    "restart_command",
    "rollback_command",
    "run_baseline",
    "secrets",
    "secrets_generate",
    "secrets_input",
    "secrets_render",
    "services",
    "services_observe",
    "services_status",
    "stream_stopped",
    "stream_unrecorded",
    "why",
]


# Renamed commands keep answering at their old paths, naming the new one.
app.redirect("operations.decisions", to="decisions.list")
app.redirect("operations.approve", to="decisions.approve")
app.redirect("services.inspect", to="services.observe")
app.redirect("data.migrate", to="data.copy")
