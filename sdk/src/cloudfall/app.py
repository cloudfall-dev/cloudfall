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
"""

from __future__ import annotations

import dataclasses
import errno
import getpass
import json
import os
import shutil
import sys
import tempfile
import threading

# treaty reads a handler's annotations at registration, so a streaming
# handler's Iterator and a provided MCP tool's Mapping must exist at runtime.
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import partial
from http import HTTPStatus
from importlib.metadata import version
from pathlib import Path
from types import UnionType
from typing import (
    TYPE_CHECKING,
    ClassVar,
    Self,
    cast,
    get_args,
    get_origin,
    get_type_hints,
)

from treaty import (
    App,
    Arg,
    CliExit,
    Ctx,
    Deprecated,
    Excludes,
    Exit,
    Flag,
    FormatRenderer,
    McpServe,
    McpTool,
    Out,
    ParseError,
    SideEffect,
    Subprocess,
    Timeout,
)

from cloudfall.agent_gate import (
    BINDING_CHANGED,
    REASON_MAX_LENGTH,
    AgentCall,
    ApprovedRun,
    GrantCheck,
    GrantedRun,
    RecordNotSavedError,
    Verdict,
    audit_verdict,
    binding_changes,
    check_grant,
    check_reason,
    data_copy_verdict,
    declared_servers,
    domain_servers,
    domains_verdict,
    failure_detail,
    health_verdict,
    migrate_servers,
    migration_verdict,
    plan_sha256,
    proposal_plan,
    propose_call,
    tool_class,
)
from cloudfall.agent_server import (
    APPROVAL_COMMAND,
    PROJECT_BOUND_FIELDS,
    McpServeArgs,
    ServerMode,
    ServerRoot,
    bound_arguments,
    operation_tool_description,
    operation_tool_name,
    resolve_root,
    served_commands,
    server_instructions,
)
from cloudfall.agent_tools import AgentConfig
from cloudfall.alerting import (
    HostChannel,
    TokenMissingError,
    host_channels,
    require_tokens,
    staged_channels,
)
from cloudfall.alerts_test_receiver import (
    ERROR_APPLICATION_UNDECLARED,
    ERROR_RECEIVER_UNDECLARED,
    ERROR_TEST_FAILED,
    ReceiverTestError,
    plan_receiver_test,
    run_receiver_test,
)
from cloudfall.ansible_api import (
    AnsibleReadError,
    InventorySource,
    inventory_from_config,
    read_inventory,
)
from cloudfall.ansible_reader import FleetRead, read_fleet
from cloudfall.audit import AuditStatus, audit_inventory
from cloudfall.authoring import (
    ERROR_KEY_FILE_MISSING,
    ERROR_PROJECT_WRITE_FAILED,
    ERROR_RESOURCE_EXISTS,
    AddResult,
    AuthoringError,
    BaselineOptions,
    ServerOptions,
    SshKeyOptions,
    add_baseline,
    add_server,
    add_ssh_key,
)
from cloudfall.catalog import (
    CATALOG_DIRECTORY,
    ERROR_OPERATION_UNDECLARED,
    OperationCatalog,
    RiskLevel,
    load_catalog,
)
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
    clear_lock,
    find_lock,
    refuse_held,
)
from cloudfall.dashboard import RefreshInterval, build_dashboard
from cloudfall.dashboard_server import (
    DashboardHTTPServer,
    EvidenceSources,
    ListenEndpoint,
    warm_snapshot_cache,
)
from cloudfall.decision import (
    CHECK_TIMEOUT_SECONDS,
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
    ObservationClock,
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
from cloudfall.domain import (
    ConnectionAddress,
    Hostname,
    LinuxUser,
    ReleaseId,
    ResourceId,
    ResourceKind,
    TcpPort,
)
from cloudfall.elasticsearch import WARNING_VERSION_ENDING, ElasticsearchAccount
from cloudfall.format_check import (
    check_format,
    declare_format_exit,
    project_format_unsupported,
)
from cloudfall.importer import (
    ImportTargets,
    RenderImportError,
    import_render_blueprint,
)
from cloudfall.inventory import PlatformInventory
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
from cloudfall.lifecycle import (
    ERROR_DATA_COPY_PREFLIGHT_REFUSED,
    ERROR_EXECUTION_FAILED,
    DataCopySchemas,
    DeployOptions,
    DomainApplied,
    DomainApply,
    DomainObserve,
    DomainObserved,
    DomainsRun,
    EngineContext,
    ExecutionStep,
    LifecycleError,
    LifecyclePreview,
    LifecycleResult,
    StepRun,
    StepRunner,
    SystemNameResolver,
    apply_domain,
    backup_service,
    build_release_artifact,
    converge_domains,
    converge_services,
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
    run_engine_playbook,
    verify_backup,
)
from cloudfall.logging_deploy import (
    PLAYBOOK,
    REQUESTS_DIRECTORY_VARIABLE,
    REQUESTS_PLAYBOOK,
    REQUESTS_VARIABLE,
    CertificateOutcome,
    InputMissingError,
    LoggingDeployError,
    certificate_files,
    certificate_requests,
    channel_token_files,
    declared_stack,
    prepare_secrets,
    preview_logging_deploy,
    read_requests,
    receiver_credential_files,
    secret_files,
    staged_files,
)
from cloudfall.logging_open import (
    DEFAULT_LOCAL_PORT,
    ERROR_FORWARD_FAILED,
    ERROR_STACK_UNKNOWN,
    LoggingOpenError,
    chosen_stack,
    grafana_forward,
    require_free_port,
    start_forward,
)
from cloudfall.mariadb import (
    WARNING_REPLICATION_UNENCRYPTED as MARIADB_WARNING_REPLICATION_UNENCRYPTED,
)
from cloudfall.mariadb import WARNING_VERSION_ENDING as MARIADB_WARNING_VERSION_ENDING
from cloudfall.migrate import (
    MigrateError,
    MigrateOptions,
    StepStatus,
    execute_migration,
)
from cloudfall.observation import load_observations
from cloudfall.observe import (
    ObservationRequest,
    ObserveError,
    PlaybookRun,
    collect_observations,
    team_configuration,
)
from cloudfall.operations import FleetOperations, UtcTimestamp, build_operations_view
from cloudfall.operator import (
    ERROR_AGENT_PROPOSAL_UNSUPPORTED,
    ERROR_FEED_INVALID,
    ERROR_FEED_UNREACHABLE,
    ERROR_GATEWAY_MATERIAL_INVALID,
    ERROR_GATEWAY_UNDECLARED,
    ERROR_PROPOSAL_INTERRUPTED,
    ERROR_PROPOSAL_MISSING,
    ERROR_PROPOSAL_NOT_RUNNING,
    AgentClient,
    AlertFeed,
    ApproveOptions,
    DriftCheck,
    Executor,
    GatewayAlertFeed,
    OperatorError,
    PassKind,
    ProposalBinding,
    ProposalStatus,
    ProposalStore,
    TriggerKind,
    Wake,
    WakeRouteError,
    alert_resolution_verifier,
    autonomous_pass,
    drift_resolution_verifier,
    engine_auditor,
    engine_executor,
    gateway_feed,
    gateway_wake_route,
    refuse_not_open,
    watch,
)
from cloudfall.operator import approve as approve_proposal
from cloudfall.operator import mark_interrupted as mark_proposal_interrupted
from cloudfall.pki import PkiError, load_or_create_ca
from cloudfall.project import (
    PROJECT_DIRECTORY_VARIABLE,
    InitOptions,
    ProjectDescription,
    ProjectError,
    ProjectName,
    RecordStore,
    init_project,
    initialize_git,
    is_project,
    project_path,
    resolve_installed_version,
    resolve_project_directory,
)
from cloudfall.project_format import SUPPORTED_FORMATS, ProjectFormatError
from cloudfall.proposal_binding import BindingError, BoundProject, project_state
from cloudfall.record_files import printable
from cloudfall.recording import Recording, RecordingError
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
from cloudfall.render_api import (
    ERROR_API_UNREACHABLE,
    RENDER_API_URL,
    HttpRenderApiClient,
    import_render_api,
    read_api_key,
)
from cloudfall.requirements import (
    ELASTIC_PASSWORD_NAME,
    MARIADB_REPLICATION_PASSWORD_NAME,
    SecretRequirement,
    SecretSource,
    elasticsearch_account_reference,
    mariadb_replication_reference,
    requirements_of,
)
from cloudfall.resources import default_engine_directory, default_schema_directory
from cloudfall.secret_store import (
    ERROR_KEY_EXISTS,
    SecretStore,
    encrypt_failed,
    needs_input,
    requirement_states,
    secret_requirements,
    sops_binary,
    sops_encrypt_argv,
    sops_root,
)
from cloudfall.secrets import (
    ERROR_DECRYPT_FAILED,
    ERROR_SOPS_MISSING,
    SecretsError,
    SopsSecretProvider,
    elasticsearch_services,
    load_environment_receipts,
    mariadb_replication_pairs,
    render_environment,
)
from cloudfall.server_locks import (
    clear_server_locks,
    read_server_locks,
    unread_server_locks,
)
from cloudfall.service_evidence import (
    DeploymentReceiptSet,
    DomainObservationSet,
    EvidenceTimestamp,
    SocketDomainNetworkClient,
    inspect_domains,
    load_deployment_receipts,
    load_domain_observations,
)
from cloudfall.tool_checks import ANSIBLE_PLAYBOOK
from cloudfall.upgrade import UpgradeError, upgradable_format, upgrade_project
from cloudfall.validation import (
    UPGRADE_COMMAND,
    ConfigValidationError,
    DeprecatedName,
    SchemaCatalog,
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
from cloudfall.volumes import ACTIONS_VARIABLE as VOLUME_ACTIONS_VARIABLE
from cloudfall.volumes import FACTS_PLAYBOOK as VOLUME_FACTS_PLAYBOOK
from cloudfall.volumes import (
    REPORT_DIRECTORY_VARIABLE as VOLUME_REPORT_DIRECTORY_VARIABLE,
)
from cloudfall.volumes import REQUESTS_VARIABLE as VOLUME_REQUESTS_VARIABLE
from cloudfall.volumes import (
    PlannedVolume,
    VolumeRefusedError,
    actions_by_server,
    normalize_report,
    plan_volumes,
    read_reports,
    volume_requests,
)
from cloudfall.why import (
    Investigations,
    WhyError,
    WhyQuery,
    answer,
    render_why_document,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence
    from datetime import date

    from _typeshed import DataclassInstance

    from cloudfall.audit import AuditReport
    from cloudfall.catalog import Operation
    from cloudfall.mariadb_replication import ReplicationOutcome
    from cloudfall.operator import OperatorProposal
    from cloudfall.record_files import UnreadableRecord
    from cloudfall.secrets import OwnedRolePassword

def _serve_setup(args: McpServeArgs, _ctx: Ctx) -> None:
    """Check the served fleet before ``mcp serve`` accepts a client."""
    # The check and the tools are defined at the end of the module, after the
    # commands they reuse; App(mcp=...) needs these entry points first.
    _check_served_fleet(args)


def _serve_tools(args: McpServeArgs, ctx: Ctx) -> list[McpTool]:
    """Return the tools ``mcp serve`` provides beside the commands."""
    return _provided_tools(args, ctx)


app = App(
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
PROJECT_MARKERS = tuple(kind.directory for kind in ResourceKind)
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


ONE_FLEET = Excludes("inventory", prohibited=("project",))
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
    ``RABBITMQ_SINGLE_NODE`` when it is one node in production. A ClickHouse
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


# requirements show


requirements = app.group(
    "requirements",
    description="Query what declared workloads need from their servers",
)


@dataclass(frozen=True, slots=True, kw_only=True)
class SecretsDirArgs(ProjectArgs):
    """Options of a command that reads or writes the project's secret store."""

    secrets_dir: Path = Flag(
        default=Path("secrets"),
        description="sops-encrypted secrets directory (default: secrets)",
        secret=False,
    )

    def __post_init__(self) -> None:
        """Keep the secrets directory inside the project."""
        _inside_project(self.secrets_dir, "secrets-dir")


class RequirementsPayload(Payload):
    """``requirements show``: the host requirements, by server, with their states."""

    command = "requirements show"


@requirements.command(
    "show",
    description=(
        "Show the volumes, ports, secrets, certificates, DNS names and package "
        "pins each declared workload needs from its servers (S-011), each with "
        "its state; data.missing lists the secrets a person must supply. Reads "
        "the project only: secret states come from key names, never values"
    ),
    danger_level="safe",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
    ],
    examples=[
        ("Show the project's host requirements", "cloudfall requirements show")
    ],
)
def requirements_show(
    args: SecretsDirArgs, ctx: Ctx, fleet: Fleet
) -> RequirementsPayload:
    """Answer the requirements the project's workloads place on its servers."""
    store = _secret_store(args, ctx, fleet)
    try:
        servers = requirement_states(requirements_of(fleet.inventory), store)
    except SecretsError as error:
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    return RequirementsPayload(
        {"status": "ok", "servers": servers, "missing": needs_input(servers)}
    )


def _secret_store(args: SecretsDirArgs, ctx: Ctx, fleet: Fleet) -> SecretStore:
    return SecretStore(
        fleet.path(args.secrets_dir),
        decrypt=_sops_decrypt(ctx),
        encrypt=_sops_encrypt(ctx),
    )


# operations list, show, decisions


operations = app.group(
    "operations", description="Read the catalog of operations an agent may run"
)
decisions = app.group(
    "decisions",
    description="Read the decision records and approve the proposed ones",
)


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


# operator list, show


operator = app.group(
    "operator", description="Read and act on the operator's proposal receipts"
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


# audit, services status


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


def _not_writable(error: OSError) -> Exception:
    """Report a path the command must write as read-only or not ours."""
    message = f"cannot write {error.filename}: {error.strerror}"
    return Exit.PERMISSION_DENIED(message, context={"code": "path_not_writable"})


# init


@dataclass(frozen=True, slots=True, kw_only=True)
class InitArgs:
    """Arguments of ``init``, which runs before any project exists."""

    directory: Path = Arg(
        default=Path(),
        description=(
            "Project directory to create; must be empty or absent (default: .)"
        ),
    )
    name: str | None = Flag(
        default=None,
        description=(
            "Package name written to pyproject.toml (default: the directory name)"
        ),
    )
    description: str | None = Flag(
        default=None,
        description=(
            "One line saying what the project manages, written to the README and "
            "pyproject.toml"
        ),
    )

    def __post_init__(self) -> None:
        """Refuse a name or description the project files cannot hold."""
        try:
            self.project_name()
            self.project_description()
        except ValueError as error:
            raise ParseError(str(error)) from error

    def project_name(self) -> ProjectName:
        """Return the package name, the directory's by default."""
        if self.name is None:
            return ProjectName.from_directory(self.directory)
        return ProjectName.from_boundary(self.name)

    def project_description(self) -> ProjectDescription | None:
        """Return the one-line description, when one was given."""
        if self.description is None:
            return None
        return ProjectDescription.from_boundary(self.description)


@dataclass(frozen=True, slots=True)
class Scaffolded:
    """A new project, the files written into it, and what to run next."""

    effect: str
    status: str
    project: dict[str, object] = Out(ordered=True)
    files: list[str] = Out(ordered=True)
    next: list[str] = Out(ordered=True)


@app.command(
    "init",
    # Lays out a project elsewhere; the server is confined to the one it serves.
    mcp=False,
    description="Create a new project: fleet, applications, and operations",
    danger_level="mutating",
    # Two git steps of up to GIT_TIMEOUT_SECONDS each, then local files.
    timeout=3 * GIT_TIMEOUT_SECONDS,
    exit_codes=["PRECONDITION", "PERMISSION_DENIED"],
    subprocess=Subprocess("git"),
    required_tools={"git": "2.24.0"},
    examples=[
        ("Create a project in a new directory", "cloudfall init fleet"),
        (
            "Name and describe it",
            "cloudfall init fleet --name acme-fleet --description 'Acme servers'",
        ),
    ],
)
def init(args: InitArgs, ctx: Ctx) -> Scaffolded:
    """Lay out a new project in an empty or absent directory."""
    try:
        options = InitOptions(
            directory=args.directory,
            name=args.project_name(),
            version=resolve_installed_version(),
            description=args.project_description(),
        )
        scaffold = init_project(
            options,
            initialize_git=partial(
                initialize_git,
                run=partial(ctx.run, timeout=Timeout(GIT_TIMEOUT_SECONDS), check=False),
            ),
        )
    except ProjectError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    body = scaffold.as_dict()
    return Scaffolded(
        effect="created",
        status="ok",
        project=cast("dict[str, object]", snake_case_keys(body["project"])),
        files=list(scaffold.files),
        next=list(cast("list[str]", body["next"])),
    )


# add ssh-key, baseline, server


add = app.group("add", description="Write a fleet resource into the project")


@dataclass(frozen=True, slots=True)
class ProjectDirectory:
    """The project a command writes into, resolved but not yet validated."""

    path: Path

    @classmethod
    def acquire(cls, args: ProjectArgs, ctx: Ctx) -> Self:
        """Resolve the project directory and check its format (S-017)."""
        return cls(_checked_project_directory(args, ctx))


@dataclass(frozen=True, slots=True, kw_only=True)
class AddArgs(ProjectArgs):
    """Options every ``add`` command shares."""

    description: str | None = Flag(
        default=None, description="One line saying what the resource is for"
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class AddSshKeyArgs(AddArgs):
    """Arguments of ``add ssh-key``."""

    key_file: Path = Arg(
        description="Public key file, such as ~/.ssh/id_ed25519.pub",
        # A path to a public key: nothing in it or in its name is secret.
        secret=False,
    )
    owner: ResourceId = Flag(description="Who the key belongs to")
    id: ResourceId | None = Flag(
        default=None, description="Resource id (default: the owner)"
    )
    environment: ResourceId = Flag(
        default=ResourceId.from_boundary("production"),
        description="Environment the key is for (default: production)",
    )


DEFAULT_BASELINE = ResourceId.from_boundary("debian-application")
"""The baseline ``add server`` declares a server on when none is named."""
# ServerType became Baseline in 0.8.0 (D-11); the old names go in 0.9.0.
_RENAMED_TO_BASELINE = Deprecated(
    since="0.8.0", replacement="add.baseline", removed_in="0.9.0"
)
_RENAMED_TO_BASELINE_FLAG = Deprecated(
    since="0.8.0", replacement="baseline", removed_in="0.9.0"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AddBaselineArgs(AddArgs):
    """Arguments of ``add baseline``."""

    id: ResourceId = Arg(
        description="Resource id, such as debian-application"
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class AddServerArgs(AddArgs):
    """Arguments of ``add server``."""

    id: ResourceId = Arg(
        description="Resource id, such as h1"
    )
    address: str = Flag(description="IP address or hostname to connect to")
    baseline: ResourceId | None = Flag(
        default=None,
        description=(
            "Baseline id; created when missing (default: debian-application)"
        ),
    )
    type: ResourceId | None = Flag(
        default=None,
        description="Deprecated name of --baseline",
        deprecated=_RENAMED_TO_BASELINE_FLAG,
    )
    environment: ResourceId = Flag(
        default=ResourceId.from_boundary("production"),
        description="Environment the server belongs to (default: production)",
    )
    hostname: str | None = Flag(
        default=None,
        description=(
            "Hostname (default: the address when it is a hostname, else the id)"
        ),
    )
    ssh_user: str = Flag(default="root", description="SSH user (default: root)")
    ssh_port: int = Flag(default=22, description="SSH port (default: 22)")

    def __post_init__(self) -> None:
        """Refuse an address, user, port, or hostname a server cannot have."""
        try:
            self.options()
        except (TypeError, ValueError) as error:
            raise ParseError(str(error)) from error

    def options(self) -> ServerOptions:
        """Return the server to declare, as typed values."""
        if self.baseline is not None and self.type is not None:
            message = "pass --baseline only; --type is its deprecated name"
            raise ValueError(message)
        return ServerOptions(
            resource_id=self.id,
            address=ConnectionAddress.from_boundary(self.address),
            baseline=self.baseline or self.type or DEFAULT_BASELINE,
            environment=self.environment,
            ssh_user=LinuxUser.from_boundary(self.ssh_user),
            ssh_port=TcpPort.from_boundary(self.ssh_port),
            hostname=(
                Hostname.from_boundary(self.hostname)
                if self.hostname is not None
                else None
            ),
            description=self.description,
        )


@dataclass(frozen=True, slots=True)
class Added:
    """The resource files one ``add`` wrote into the project."""

    effect: str
    status: str
    project: str
    added: list[dict[str, object]] = Out(ordered=True)


def _added(result: AddResult) -> Added:
    body = result.as_dict()
    return Added(
        effect="created",
        status="ok",
        project=str(result.project),
        added=cast("list[dict[str, object]]", snake_case_keys(body["added"])),
    )


def _authoring_failed(error: AuthoringError) -> Exception:
    context = {"code": error.code}
    if error.code == ERROR_RESOURCE_EXISTS:
        return Exit.CONFLICT(error.detail, context=context)
    if error.code == ERROR_KEY_FILE_MISSING:
        return Exit.NOT_FOUND(error.detail, context=context)
    if error.code == ERROR_PROJECT_WRITE_FAILED:
        return Exit.PERMISSION_DENIED(error.detail, context=context)
    return Exit.PRECONDITION(error.detail, context=context)


_ADD_EXIT_CODES = [
    "PROJECT_INVALID",
    "PROJECT_FORMAT_UNSUPPORTED",
    "CONFIG_INVALID",
    "CONFLICT",
    "PERMISSION_DENIED",
    "PRECONDITION",
    "NOT_FOUND",
]


@add.command(
    "ssh-key",
    description="Declare an SSH public key read from a file",
    danger_level="mutating",
    timeout=30,
    supports_raw_payload=True,
    exit_codes=_ADD_EXIT_CODES,
    examples=[
        (
            "Declare your own key",
            "cloudfall add ssh-key ~/.ssh/id_ed25519.pub --owner alice",
        ),
    ],
)
def add_ssh_key_command(
    args: AddSshKeyArgs, _ctx: Ctx, project: ProjectDirectory
) -> Added:
    """Write one SshPublicKey resource into the project."""
    options = SshKeyOptions(
        key_path=args.key_file.expanduser(),
        owner=args.owner,
        environment=args.environment,
        resource_id=args.id,
        description=args.description,
    )
    try:
        return _added(add_ssh_key(project.path, options, args.schemas))
    except AuthoringError as error:
        raise _authoring_failed(error) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error


@add.command(
    "baseline",
    description=(
        "Declare a baseline, what every server on it runs, from the bundled "
        "Debian 13 baseline"
    ),
    danger_level="mutating",
    timeout=30,
    supports_raw_payload=True,
    exit_codes=_ADD_EXIT_CODES,
    examples=[
        ("Declare the bundled baseline", "cloudfall add baseline debian-application"),
    ],
)
def add_baseline_command(
    args: AddBaselineArgs, _ctx: Ctx, project: ProjectDirectory
) -> Added:
    """Write one Baseline resource into the project."""
    options = BaselineOptions(resource_id=args.id, description=args.description)
    try:
        return _added(add_baseline(project.path, options, args.schemas))
    except AuthoringError as error:
        raise _authoring_failed(error) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error


@add.command(
    "server-type",
    description="Deprecated name of `add baseline`; writes a Baseline",
    danger_level="mutating",
    timeout=30,
    supports_raw_payload=True,
    exit_codes=_ADD_EXIT_CODES,
    deprecated=_RENAMED_TO_BASELINE,
    mcp=False,
)
def add_server_type_command(
    args: AddBaselineArgs, ctx: Ctx, project: ProjectDirectory
) -> Added:
    """Write one Baseline resource, as ``add baseline`` does."""
    return add_baseline_command(args, ctx, project)


@add.command(
    "server",
    description="Declare a server; creates its baseline when missing",
    danger_level="mutating",
    timeout=30,
    supports_raw_payload=True,
    exit_codes=_ADD_EXIT_CODES,
    examples=[
        ("Declare a server by address", "cloudfall add server h1 --address 192.0.2.10"),
    ],
)
def add_server_command(
    args: AddServerArgs, _ctx: Ctx, project: ProjectDirectory
) -> Added:
    """Write one Server resource, and its Baseline when the project lacks it."""
    try:
        return _added(add_server(project.path, args.options(), args.schemas))
    except AuthoringError as error:
        raise _authoring_failed(error) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error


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


def _decision_failed(error: DecisionError) -> Exception:
    return Exit.PRECONDITION(error.detail, context={"code": error.code})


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


# agent investigate


agent = app.group(
    "agent", description="Let a model investigate an alert through the operations"
)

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


def _operator_failed(error: OperatorError) -> Exception:
    context = {"code": error.code}
    if error.code == ERROR_FEED_UNREACHABLE:
        return Exit.UNAVAILABLE(error.message, context=context)
    if error.code in {
        ERROR_GATEWAY_UNDECLARED,
        ERROR_GATEWAY_MATERIAL_INVALID,
        ERROR_AGENT_PROPOSAL_UNSUPPORTED,
        ERROR_PROPOSAL_INTERRUPTED,
        ERROR_PROPOSAL_NOT_RUNNING,
    }:
        return Exit.PRECONDITION(error.message, context=context)
    if error.code == ERROR_FEED_INVALID:
        return Exit.GENERAL_ERROR(error.message, context=context)
    return _proposal_failed(error)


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

    def __post_init__(self) -> None:
        """Keep relative paths inside the project; intervals are positive."""
        OperatorEngineArgs.__post_init__(self)
        for flag, value in (
            ("interval", self.interval),
            ("drift-interval", self.drift_interval),
        ):
            if value is not None and value <= 0:
                message = f"--{flag} is a number of seconds above 0"
                raise ParseError(message, context={"flag": flag, "value": value})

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
    """
    store = args.store(fleet)
    feed = args.feed(fleet)
    wake = None
    if args.interval is not None:
        wake = Wake(gateway_wake_route(feed), partial(_warn_wake_unavailable, ctx))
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


# migrate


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


# why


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


# observe, secrets render, import render, import render-api: payloads with
# camelCase keys, written through the adapter now that it may carry effect.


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


# secrets render


secrets = app.group("secrets", description="Resolve declared secret references")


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


class RenderedSecretsPayload(Payload):
    """``secrets render``: names and hashes of what was written, never values."""

    command = "secrets render"
    writes = True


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


class SecretsWrittenPayload(Payload):
    """What ``secrets generate`` and ``input`` wrote: references and hashes only."""

    writes = True


class SecretsGeneratedPayload(SecretsWrittenPayload):
    """``secrets generate``: what was generated, and what was already stored."""

    command = "secrets generate"


class SecretsInputPayload(SecretsWrittenPayload):
    """``secrets input``: the one secret a person supplied."""

    command = "secrets input"


@secrets.command(
    "generate",
    description=(
        "Generate every secret a requirement marks `generate` that the store "
        "lacks, and keep it sops-encrypted under secrets/; a stored key is "
        "never overwritten. The answer names references and hashes, never values"
    ),
    danger_level="mutating",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
    ],
    timeout=120,
    subprocess=Subprocess("sops"),
    examples=[("Generate the missing secrets", "cloudfall secrets generate")],
)
def secrets_generate(
    args: SecretsDirArgs, ctx: Ctx, fleet: Fleet
) -> SecretsGeneratedPayload:
    """Write a random value for each generated secret the store lacks."""
    store = _secret_store(args, ctx, fleet)
    written: list[dict[str, object]] = []
    skipped: list[dict[str, object]] = []
    generated = [
        (secret.name.value, secret.reference)
        for secret in secret_requirements(requirements_of(fleet.inventory))
        if secret.source is SecretSource.GENERATE
    ]
    # No host keeps the elastic password, so it is no requirement: the
    # converge sets only its hash, and a person reads it from the store.
    generated.extend(
        (
            ELASTIC_PASSWORD_NAME,
            elasticsearch_account_reference(
                environment, service_id, ElasticsearchAccount.ELASTIC
            ),
        )
        for service_id, environment in elasticsearch_services(fleet.inventory)
    )
    # Nor does a host keep a MariaDB primary's replication password: the
    # primary gets its hash, a replica the value for one run (S-019).
    generated.extend(
        (
            MARIADB_REPLICATION_PASSWORD_NAME,
            mariadb_replication_reference(pair.environment, pair.primary),
        )
        for pair in mariadb_replication_pairs(fleet.inventory)
    )
    try:
        for name, reference in generated:
            if store.holds(reference):
                skipped.append({"name": name, "reference": reference.as_dict()})
                continue
            stored = store.generate(reference)
            written.append({"name": name, **stored.as_dict()})
    except SecretsError as error:
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    return SecretsGeneratedPayload(
        {
            "status": "ok",
            "effect": "updated" if written else "noop",
            "written": written,
            "skipped": skipped,
        }
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class SecretsInputArgs(SecretsDirArgs):
    """Arguments of ``secrets input``."""

    name: str = Arg(
        description="Secret requirement to supply, as `requirements show` names it"
    )
    owner: ResourceId = Flag(
        description="Id of the resource that yields it, such as a LoggingStack"
    )
    value: str | None = Flag(
        default=None,
        secret=True,
        description=(
            "The value, instead of asking at a terminal; pass it through "
            "--value-from-file or --value-from-env so it stays out of shell history"
        ),
    )


@secrets.command(
    "input",
    description=(
        "Store one secret a requirement marks `input`, typed at a terminal with "
        "echo off or read with --value-from-file or --value-from-env, "
        "sops-encrypted under secrets/; a stored key is never overwritten. Off "
        "a terminal without either it exits 4 with INPUT_REQUIRED"
    ),
    danger_level="mutating",
    interactive=True,
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
        "NOT_FOUND",
        "CONFLICT",
    ],
    timeout=None,
    subprocess=Subprocess("sops"),
    examples=[
        (
            "Type the SMTP password of a logging stack's alert receiver",
            (
                "cloudfall secrets input smtp-password-operations-email "
                "--owner operations"
            ),
        ),
    ],
)
def secrets_input(
    args: SecretsInputArgs, ctx: Ctx, fleet: Fleet
) -> SecretsInputPayload:
    """Store the value a person supplies for one input secret."""
    secret = _input_secret(fleet, args.name, args.owner)
    prompt = (
        f"Value for {secret.name.value} of {args.owner.value} "
        f"(lands on the host at {secret.path.value})"
    )
    if args.value is not None:
        value = args.value.removesuffix("\n")
    elif sys.stdin.isatty() and sys.stderr.isatty():
        value = getpass.getpass(f"{prompt}: ", stream=sys.stderr)
    else:
        # Off a terminal this ends with INPUT_REQUIRED, suggesting the file flag
        value = ctx.prompt(prompt, flag="value-from-file")
    store = _secret_store(args, ctx, fleet)
    effect = (
        "updated" if store.source_path(secret.reference).is_file() else "created"
    )
    try:
        stored = store.write(secret.reference, value)
    except SecretsError as error:
        if error.code == ERROR_KEY_EXISTS:
            raise Exit.CONFLICT(error.message, context={"code": error.code}) from error
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    return SecretsInputPayload(
        {
            "status": "ok",
            "effect": effect,
            "written": [{"name": secret.name.value, **stored.as_dict()}],
        }
    )


def _input_secret(
    fleet: Fleet, name: str, owner: ResourceId
) -> SecretRequirement:
    for server in requirements_of(fleet.inventory):
        for requirement in server.requirements:
            secret = requirement.spec
            if (
                not isinstance(secret, SecretRequirement)
                or secret.name.value != name
                or requirement.owner.resource_id != owner
            ):
                continue
            if secret.source is not SecretSource.INPUT:
                message = (
                    f"{name} of {owner.value} is generated, not typed: run "
                    "`cloudfall secrets generate`"
                )
                raise Exit.PRECONDITION(message, context={"code": "secrets_not_input"})
            return secret
    message = f"no secret requirement {name} of {owner.value} is declared"
    raise Exit.NOT_FOUND(message, context={"code": "secrets_requirement_unknown"})


@secrets.command(
    "render",
    description=(
        "Render one component's secret references into its 0600 environment "
        "file; the answer names keys and hashes, never values"
    ),
    danger_level="mutating",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
    ],
    timeout=120,
    subprocess=Subprocess("sops"),
    required_tools={"sops": "3.8.0"},
    supports_raw_payload=True,
    examples=[("Render one component", "cloudfall secrets render crm-backend")],
)
def secrets_render(
    args: SecretsRenderArgs, ctx: Ctx, fleet: Fleet
) -> RenderedSecretsPayload:
    """Decrypt the component's fragments and write its environment file."""
    output = fleet.path(
        args.output_file
        if args.output_file is not None
        else Path("tmp/env") / f"{args.component}.env"
    )
    effect = "updated" if output.exists() else "created"
    provider = SopsSecretProvider(
        secrets_directory=fleet.path(args.secrets_dir), decrypt=_sops_decrypt(ctx)
    )
    try:
        body = render_environment(
            args.context(fleet, ctx),
            args.component,
            provider,
            output,
            receipt_directory=fleet.path(args.env_receipts),
        )
    except SecretsError as error:
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    return RenderedSecretsPayload({**body, "effect": effect})


# import render, render-api


imports = app.group("import", description="Import external platform definitions")


@dataclass(frozen=True, slots=True, kw_only=True)
class ImportArgs(ProjectArgs):
    """Options both importers share."""

    application: ResourceId = Flag(
        description="Cloudfall application id (also the application's Linux user)"
    )
    server: ResourceId = Flag(
        description="Declared server id that receives every imported resource"
    )
    output_dir: Path = Flag(
        default=Path("tmp/import/config"),
        description="Config fragment output directory (default: tmp/import/config)",
    )
    env_dir: Path = Flag(
        default=Path("tmp/import/env"),
        description="Environment file output directory (default: tmp/import/env)",
    )

    def __post_init__(self) -> None:
        """Keep relative output paths inside the project."""
        _inside_project(self.output_dir, "output-dir")
        _inside_project(self.env_dir, "env-dir")

    def targets(self, project: ProjectDirectory) -> ImportTargets:
        """Return where the imported resources land."""
        return ImportTargets(
            application_id=self.application,
            server_id=self.server,
            project_directory=project.path / self.output_dir,
            environment_directory=project.path / self.env_dir,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ImportBlueprintArgs(ImportArgs):
    """Arguments of ``import render``."""

    blueprint: Path = Arg(description="render.yaml blueprint, relative to the project")


@dataclass(frozen=True, slots=True, kw_only=True)
class ImportApiArgs(ImportArgs):
    """Arguments of ``import render-api``."""

    api_key_file: Path = Flag(
        description="File containing only the Render API key",
        # The flag names a file; the key itself never reaches argv.
        secret=False,
    )
    api_url: str = Flag(
        default=RENDER_API_URL,
        description="Render API base URL (default: https://api.render.com/v1)",
    )


class ImportedPayload(Payload):
    """``import render``: the resources written and what could not be mapped."""

    command = "import render"
    writes = True


class ImportedApiPayload(Payload):
    """``import render-api``: the resources written from the live workspace."""

    command = "import render-api"
    writes = True


_IMPORT_EXIT_CODES = [
    "PROJECT_INVALID",
    "PROJECT_FORMAT_UNSUPPORTED",
    "CONFIG_INVALID",
    "PRECONDITION",
    "PERMISSION_DENIED",
]


@imports.command(
    "render",
    description="Map a render.yaml blueprint onto Cloudfall config fragments",
    danger_level="mutating",
    exit_codes=_IMPORT_EXIT_CODES,
    timeout=60,
    supports_raw_payload=True,
    examples=[
        (
            "Import a blueprint for one server",
            "cloudfall import render render.yaml --application crm --server h1",
        ),
    ],
)
def import_render(
    args: ImportBlueprintArgs, _ctx: Ctx, project: ProjectDirectory
) -> ImportedPayload:
    """Write config fragments and environment files from the blueprint."""
    try:
        result = import_render_blueprint(
            project.path / args.blueprint, args.targets(project), args.schemas
        )
    except RenderImportError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    return ImportedPayload({**result.as_dict(), "effect": "created"})


def _render_transport(ctx: Ctx) -> Callable[[str, str], object]:
    """Fetch one Render API page through ``ctx.http``."""

    def get(url: str, api_key: str) -> object:
        response = ctx.http.get(
            url,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Accept": "application/json",
            },
        )
        if response.status != HTTPStatus.OK:
            message = f"Render API answered {response.status} for {url}"
            raise RenderImportError(ERROR_API_UNREACHABLE, message)
        return response.json()

    return get


@imports.command(
    "render-api",
    description="Map a live Render workspace onto Cloudfall config via the API",
    danger_level="mutating",
    exit_codes=_IMPORT_EXIT_CODES,
    timeout=300,
    has_network_io=True,
    # Service names, URLs and settings in the answer come from the workspace.
    external=True,
    supports_raw_payload=True,
    examples=[
        (
            "Import a workspace",
            (
                "cloudfall import render-api --api-key-file render.key "
                "--application crm --server h1"
            ),
        ),
    ],
)
def import_render_api_command(
    args: ImportApiArgs, ctx: Ctx, project: ProjectDirectory
) -> ImportedApiPayload:
    """Read the workspace page by page and write config fragments from it."""
    try:
        client = HttpRenderApiClient(
            api_key=read_api_key(project.path / args.api_key_file),
            base_url=args.api_url,
            transport=_render_transport(ctx),
        )
        result = import_render_api(client, args.targets(project), args.schemas)
    except RenderImportError as error:
        raise Exit.PRECONDITION(error.detail, context={"code": error.code}) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    return ImportedApiPayload({**result.as_dict(), "effect": "created"})


# deploy, rollback, restart, data copy: --yes runs them; without it they
# validate the request and answer the plan.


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
class RollbackArgs(ComponentArgs):
    """Arguments of ``rollback``."""

    release: ReleaseId = Flag(description="Existing release id to activate")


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


_LIFECYCLE_EXIT_CODES = [
    "PROJECT_INVALID",
    "PROJECT_FORMAT_UNSUPPORTED",
    "CONFIG_INVALID",
    "PRECONDITION",
    "ENGINE_STEP_FAILED",
]
_LOCKED_EXIT_CODES = ["CONFLICT", "RECORD_INVALID"]
"""What a run that holds the component's lock adds: held elsewhere, or malformed."""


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


def _unwatched(run: StepRunner) -> StepRunner:
    """Leave ``run`` as it is: no record, for a person's or an ungranted call."""
    return run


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


# logging deploy (S-011)


logging_group = app.group(
    "logging", description="Deploy the declared LoggingStack"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class LoggingDeployArgs(EngineArgs):
    """Arguments of ``logging deploy``."""

    secrets_dir: Path = Flag(
        default=Path("secrets"),
        description="sops-encrypted secrets directory (default: secrets)",
        secret=False,
    )
    yes: bool = Flag(
        default=False,
        confirm=True,
        description=(
            "Change the servers; without it the command resolves every "
            "requirement and only shows what it would do"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        EngineArgs.__post_init__(self)
        _inside_project(self.secrets_dir, "secrets-dir")


class LoggingDeployPayload(Payload):
    """``logging deploy``: the plan, or what was generated and delivered."""

    command = "logging deploy"
    writes = True


@logging_group.command(
    "deploy",
    description=(
        "Deploy the declared LoggingStack with logging.yml after meeting its "
        "secret requirements: missing generated secrets are written to the "
        "store, and each stored secret is copied to its host path, keeping a "
        "file already there. A secret only a person can supply that is "
        "missing exits 4, error.context.code INPUT_REQUIRED, before any server "
        "is touched. A stack that declares alerting.bridge also gets each "
        "secret its applications' receivers name; a stored GitHub token that "
        "is not fine-grained exits PRECONDITION, error.context.code "
        "github_token_not_fine_grained, before any server is touched. "
        "Without --yes it shows the plan"
    ),
    danger_level="mutating",
    exit_codes=_LIFECYCLE_EXIT_CODES,
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        ("Show the plan", "cloudfall logging deploy"),
        ("Deploy it", "cloudfall logging deploy --yes"),
    ],
)
def logging_deploy_command(
    args: LoggingDeployArgs, ctx: Ctx, fleet: Fleet
) -> LoggingDeployPayload:
    """Deploy the logging stack, or show the plan."""
    store = SecretStore(
        fleet.path(args.secrets_dir),
        decrypt=_sops_decrypt(ctx),
        encrypt=_sops_encrypt(ctx),
    )
    inventory = fleet.inventory
    try:
        if not args.yes:
            return LoggingDeployPayload(
                {
                    **preview_logging_deploy(inventory, store),
                    "instruction": _PLAN_INSTRUCTION,
                    "effect": "would_update",
                }
            )
        generated, servers = prepare_secrets(inventory, store)
        context = args.context(fleet, ctx)
        volume_plan: list[PlannedVolume] = []
        requested = volume_requests(servers)
        if requested:
            # Read only; every refusal is decided before any host changes (S-014)
            with tempfile.TemporaryDirectory(prefix="cloudfall-volumes-") as reports:
                run_engine_playbook(
                    context,
                    VOLUME_FACTS_PLAYBOOK,
                    {
                        VOLUME_REQUESTS_VARIABLE: requested,
                        VOLUME_REPORT_DIRECTORY_VARIABLE: reports,
                    },
                )
                facts = {
                    server: normalize_report(report)
                    for server, report in read_reports(Path(reports), servers).items()
                }
            volume_plan = plan_volumes(servers, facts)
        files = (
            secret_files(servers, store)
            + channel_token_files(inventory, store)
            + receiver_credential_files(inventory, store)
        )
        outcomes: list[CertificateOutcome] = []
        ca_created = False
        requests = certificate_requests(servers)
        if requests:
            with tempfile.TemporaryDirectory(prefix="cloudfall-requests-") as reports:
                run_engine_playbook(
                    context,
                    REQUESTS_PLAYBOOK,
                    {
                        REQUESTS_VARIABLE: requests,
                        REQUESTS_DIRECTORY_VARIABLE: reports,
                    },
                )
                held = read_requests(Path(reports), servers)
            now = datetime.now(UTC)
            ca, ca_created = load_or_create_ca(
                store, declared_stack(inventory).environment, now
            )
            signed, outcomes = certificate_files(servers, held, ca, now)
            files.extend(signed)
        with staged_files(files) as (extra_vars, delivered):
            run_engine_playbook(
                context,
                PLAYBOOK,
                {**extra_vars, VOLUME_ACTIONS_VARIABLE: actions_by_server(volume_plan)},
            )
    except InputMissingError as error:
        # Exit 4 like the framework's INPUT_REQUIRED; agents branch on the code
        raise Exit.PRECONDITION(
            str(error),
            context={
                "code": "INPUT_REQUIRED",
                "missing": [str(item["name"]) for item in error.missing],
            },
            suggestion=(
                "a person runs `cloudfall secrets input <name> --owner <owner>` "
                "for each missing secret; the owner is the stack, or the "
                "channel or application a name written `<name> of <owner>` ends "
                "with"
            ),
        ) from error
    except VolumeRefusedError as error:
        raise Exit.PRECONDITION(
            str(error),
            context={
                "code": error.code,
                "server": error.server,
                "pool": error.pool,
                "reason": error.reason,
            },
        ) from error
    except (LoggingDeployError, PkiError) as error:
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    except SecretsError as error:
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    return LoggingDeployPayload(
        {
            "status": "ok",
            "action": "logging-deploy",
            "playbook": PLAYBOOK,
            "generated": [item.as_dict() for item in generated],
            "caCreated": ca_created,
            "volumes": [
                {"server": item.server, **item.as_dict()} for item in volume_plan
            ],
            "certificates": [item.as_dict() for item in outcomes],
            "delivered": [item.as_dict() for item in delivered],
            "effect": "updated",
        }
    )


# baseline converge (S-015: with each host's alert channel)


baseline_group = app.group(
    "baseline", description="Converge every server to its baseline"
)


class BaselineConvergePayload(Payload):
    """``baseline converge``: the plan, or what ran."""

    command = "baseline converge"
    writes = True


@baseline_group.command(
    "converge",
    description=(
        "Run baseline.yml on every declared server: bootstrap, UTC, SSH "
        "hardening, unattended upgrades, the declared firewall, and each "
        "host's alert channel (S-015), its bot token delivered from the secret "
        "store. A token not in the store exits 4, error.context.code "
        "INPUT_REQUIRED, before any server is touched. Without --yes it shows "
        "the plan"
    ),
    danger_level="mutating",
    exit_codes=_LIFECYCLE_EXIT_CODES,
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        ("Show the plan", "cloudfall baseline converge"),
        ("Converge every server", "cloudfall baseline converge --yes"),
    ],
)
def baseline_converge_command(
    args: LoggingDeployArgs, ctx: Ctx, fleet: Fleet
) -> BaselineConvergePayload:
    """Converge the baseline with each host's channel, or show the plan."""
    store = SecretStore(
        fleet.path(args.secrets_dir),
        decrypt=_sops_decrypt(ctx),
        encrypt=_sops_encrypt(ctx),
    )
    inventory = fleet.inventory
    hosts = host_channels(inventory)
    channels = [
        {
            "server": host.server.value,
            "channel": host.channel.resource_id.value,
            "tokenStored": store.holds(host.token.reference),
        }
        for host in hosts
    ]
    if not args.yes:
        return BaselineConvergePayload(
            {
                "status": "plan",
                "action": "baseline-converge",
                "servers": [server.resource_id.value for server in inventory.servers],
                "channels": channels,
                "wouldRun": (
                    "run baseline.yml on every declared server; install each "
                    "host's alert sender and deliver its channel's bot token"
                ),
                "instruction": _PLAN_INSTRUCTION,
                "effect": "would_update",
            }
        )
    try:
        run_baseline(args.context(fleet, ctx), hosts, store)
    except TokenMissingError as error:
        raise _token_missing(error) from error
    except SecretsError as error:
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    return BaselineConvergePayload(
        {
            "status": "ok",
            "action": "baseline-converge",
            "playbook": "baseline.yml",
            "channels": channels,
            "effect": "updated",
        }
    )


def run_baseline(
    context: EngineContext, hosts: tuple[HostChannel, ...], store: SecretStore
) -> None:
    """Run ``baseline.yml`` with each host's channel token staged (S-015)."""
    require_tokens(hosts, store)
    with staged_channels(hosts, store) as extra_vars:
        run_engine_playbook(context, "baseline.yml", extra_vars)


def _token_missing(error: TokenMissingError) -> Exception:
    # Exit 4 like the framework's INPUT_REQUIRED; agents branch on the code
    return Exit.PRECONDITION(
        str(error),
        context={"code": "INPUT_REQUIRED", "missing": list(error.channels)},
        suggestion=(
            "a person runs `cloudfall secrets input telegram-bot-token --owner "
            "<channel>` for each missing channel"
        ),
    )


# logging open (S-016)


@dataclass(frozen=True, slots=True, kw_only=True)
class LoggingOpenArgs(ProjectArgs):
    """Arguments of ``logging open``."""

    stack: ResourceId | None = Flag(
        default=None,
        description="LoggingStack to open (default: the only one declared)",
    )
    port: int = Flag(
        default=DEFAULT_LOCAL_PORT,
        description=f"Local port to forward (default: {DEFAULT_LOCAL_PORT})",
    )
    print_command: bool = Flag(
        default=False,
        description="Answer with the ssh command and the URL; run nothing",
    )

    def __post_init__(self) -> None:
        """Keep the local port a real TCP port."""
        TcpPort.from_boundary(self.port)


class LoggingOpenPayload(Payload):
    """``logging open``: the forward, its command and its URL."""

    command = "logging open"


def _logging_open_failed(error: LoggingOpenError) -> Exception:
    context = {"code": error.code}
    if error.code == ERROR_STACK_UNKNOWN:
        return Exit.NOT_FOUND(error.message, context=context)
    if error.code == ERROR_FORWARD_FAILED:
        return Exit.UNAVAILABLE(error.message, context=context)
    return Exit.PRECONDITION(error.message, context=context)


@logging_group.command(
    "open",
    # Holds the forward until stopped; a tool call would never answer.
    mcp=False,
    description=(
        "Open the LoggingStack's Grafana: forward a local port over ssh to "
        "Grafana on the backend's loopback, built from the declared server, "
        "and answer with the URL of the Cloudfall dashboards once it is up; "
        "it holds the forward until stopped. The answer names where the admin "
        "password is kept, never the password. --print-command answers with "
        "the ssh command and runs nothing"
    ),
    danger_level="safe",
    streaming=True,
    timeout=None,
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
        "NOT_FOUND",
        "UNAVAILABLE",
    ],
    examples=[
        ("Open Grafana on http://127.0.0.1:3000", "cloudfall logging open"),
        ("Use another local port", "cloudfall logging open --port 3300"),
        ("Show the ssh command only", "cloudfall logging open --print-command"),
    ],
)
def logging_open_command(
    args: LoggingOpenArgs, _ctx: Ctx, fleet: Fleet
) -> Iterator[LoggingOpenPayload]:
    """Build the forward; answer with it, or hold it open until stopped."""
    try:
        stack = chosen_stack(fleet.inventory, args.stack)
        forward = grafana_forward(fleet.inventory, stack, args.port)
        if args.print_command:
            yield LoggingOpenPayload({"status": "ok", **forward.as_dict()})
            return
        require_free_port(args.port)
        process = start_forward(forward)
    except LoggingOpenError as error:
        raise _logging_open_failed(error) from error
    try:
        yield LoggingOpenPayload({"status": "open", **forward.as_dict()})
        process.wait()
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait()


# alerts test (S-015)


alerts_group = app.group(
    "alerts",
    description="Check a host's alert channel or an application's receivers",
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AlertsTestArgs(EngineArgs):
    """Arguments of ``alerts test``."""

    server: ResourceId = Arg(description="Server whose channel to test")
    yes: bool = Flag(
        default=False,
        confirm=True,
        description=(
            "Send the message; without it the command validates the request "
            "and only shows what it would do"
        ),
    )


class AlertsTestPayload(Payload):
    """``alerts test``: the plan, or the message sent."""

    command = "alerts test"
    writes = True


@alerts_group.command(
    "test",
    description=(
        "Send one test message through the alert channel a server's baseline "
        "names, with the sender baseline converge installed; the channel's "
        "verify step. Without --yes it shows the plan"
    ),
    danger_level="mutating",
    exit_codes=[*_LIFECYCLE_EXIT_CODES, "NOT_FOUND"],
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        ("Show the plan", "cloudfall alerts test h1"),
        ("Send it", "cloudfall alerts test h1 --yes"),
    ],
)
def alerts_test_command(
    args: AlertsTestArgs, ctx: Ctx, fleet: Fleet
) -> AlertsTestPayload:
    """Send a test message through the server's channel, or show the plan."""
    inventory = fleet.inventory
    server = next(
        (item for item in inventory.servers if item.resource_id == args.server), None
    )
    if server is None:
        message = f"no Server {args.server.value} is declared"
        raise Exit.NOT_FOUND(message, context={"code": "server_undeclared"})
    channel = inventory.baseline(server.baseline_id).alert_channel
    if channel is None:
        message = (
            f"Baseline/{server.baseline_id.value} of {args.server.value} names no "
            "alert channel"
        )
        raise Exit.PRECONDITION(message, context={"code": "alert_channel_undeclared"})
    text = (
        f"Test alert from cloudfall for {args.server.value} on channel "
        f"{channel.value}, {datetime.now(UTC).isoformat(timespec='seconds')}"
    )
    if not args.yes:
        return AlertsTestPayload(
            {
                "status": "plan",
                "action": "alerts-test",
                "server": args.server.value,
                "channel": channel.value,
                "wouldRun": f"run cloudfall-alert on {args.server.value}: {text}",
                "instruction": _PLAN_INSTRUCTION,
                "effect": "would_update",
            }
        )
    try:
        run_engine_playbook(
            args.context(fleet, ctx),
            "alerts-test.yml",
            {"cloudfall_alert_test_message": text},
            limit=args.server,
        )
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    return AlertsTestPayload(
        {
            "status": "ok",
            "action": "alerts-test",
            "server": args.server.value,
            "channel": channel.value,
            "message": text,
            "effect": "updated",
        }
    )


# alerts test-receiver (S-030)


@dataclass(frozen=True, slots=True, kw_only=True)
class AlertsTestReceiverArgs(EngineArgs):
    """Arguments of ``alerts test-receiver``."""

    application: ResourceId = Arg(description="Application whose receivers to test")
    receiver: ResourceId | None = Flag(
        default=None,
        description="Test this receiver only (default: every receiver it declares)",
    )
    yes: bool = Flag(
        default=False,
        confirm=True,
        description=(
            "Run the test, which opens and closes one issue in each declared "
            "repository; without it the command validates the request and "
            "only shows what it would do"
        ),
    )


class AlertsTestReceiverPayload(Payload):
    """``alerts test-receiver``: the plan, or what each receiver's test found."""

    command = "alerts test-receiver"
    writes = True


def _receiver_test_refused(error: ReceiverTestError) -> Exception:
    context = {"code": error.code}
    if error.code in {ERROR_APPLICATION_UNDECLARED, ERROR_RECEIVER_UNDECLARED}:
        return Exit.NOT_FOUND(error.detail, context=context)
    return Exit.PRECONDITION(error.detail, context=context)


@alerts_group.command(
    "test-receiver",
    description=(
        "Test an application's alert receivers through the receivers bridge "
        "on the logging backend, the receivers' verify step: each githubIssue "
        "receiver opens one labelled test issue and closes it at once, each "
        "webhook receiver gets one signed call with status test. The bridge "
        "tests only the configuration the declaration gives: one that was "
        "not deployed is refused with receivers_bridge_not_deployed and "
        "nothing is opened. Without --yes it shows the plan"
    ),
    danger_level="mutating",
    exit_codes=[*_LIFECYCLE_EXIT_CODES, "NOT_FOUND", "NOT_VERIFIED"],
    timeout=None,
    subprocess=Subprocess("ansible-playbook"),
    required_tools={"ansible-playbook": "2.21.0"},
    supports_raw_payload=True,
    examples=[
        ("Show the plan", "cloudfall alerts test-receiver crm"),
        ("Test every receiver", "cloudfall alerts test-receiver crm --yes"),
        (
            "Test one receiver",
            "cloudfall alerts test-receiver crm --receiver incidents --yes",
        ),
    ],
)
def alerts_test_receiver_command(
    args: AlertsTestReceiverArgs, ctx: Ctx, fleet: Fleet
) -> AlertsTestReceiverPayload:
    """Test the application's receivers through the bridge, or show the plan."""
    try:
        plan = plan_receiver_test(fleet.inventory, args.application, args.receiver)
    except ReceiverTestError as error:
        raise _receiver_test_refused(error) from error
    if not args.yes:
        return AlertsTestReceiverPayload(
            {
                **plan.as_dict(),
                "instruction": _PLAN_INSTRUCTION,
                "effect": "would_update",
            }
        )
    try:
        result = run_receiver_test(args.context(fleet, ctx), plan)
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    payload = AlertsTestReceiverPayload({**result.as_dict(), "effect": "updated"})
    if result.failed:
        # The verify step ran and did not confirm the receivers; what it
        # opened is in the answer all the same.
        context = {
            "code": ERROR_TEST_FAILED,
            "failed": [item.receiver.resource_id.value for item in result.failed],
        }
        raise Exit.NOT_VERIFIED(result.failure, context=context, data=payload)
    return payload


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


# mcp serve: the fleet check before serving, and the tools beside the commands


def _check_served_fleet(args: McpServeArgs) -> None:
    """Refuse to serve a fleet that cannot be read, before any client connects."""
    root = resolve_root(args)
    if root.mode is ServerMode.PROJECT:
        try:
            validate_config(root.directory, args.schemas)
        except ConfigValidationError as error:
            raise _config_invalid(error) from error
        return
    if root.inventory is None:
        message = "a repository is served with its inventory"
        raise TypeError(message)
    try:
        read_fleet(read_inventory(root.inventory), args.schemas)
    except AnsibleReadError as error:
        raise Exit.INVENTORY_UNREADABLE(
            error.detail, context={"code": error.code}
        ) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    _served_catalog(args, root)


def _served_catalog(args: McpServeArgs, root: ServerRoot) -> OperationCatalog:
    try:
        return load_catalog(
            root.directory, args.schemas, root.path(args.operations)
        )
    except ConfigValidationError as error:
        raise _config_invalid(error) from error


def _provided_tools(args: McpServeArgs, ctx: Ctx) -> list[McpTool]:
    """Return the tools Cloudfall serves beside its commands, for this fleet."""
    root = resolve_root(args)
    if root.mode is ServerMode.FLEET:
        return [
            _operation_tool(args, root, operation)
            for operation in _served_catalog(args, root).operations
        ]
    return _engine_tools(args, root, ctx)


_PROPOSE_EXIT_CODES = (
    "CONFIG_INVALID",
    "NOT_FOUND",
    "PRECONDITION",
    "CHECK_FAILED",
    "RECORD_INVALID",
)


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


def _operation_tool(
    args: McpServeArgs, root: ServerRoot, operation: Operation
) -> McpTool:
    """One declared operation as a tool: calling it previews and records it.

    It is read-only in effect, since it runs check mode; the destructive
    hint says what approving it would mean.
    """
    schema = _operation_tool_schema(operation)

    def propose_operation(arguments: Mapping[str, object], ctx: Ctx) -> Decided:
        inputs = cast("Mapping[str, str]", arguments.get("inputs", {}))
        target = arguments.get("target")
        decided = operations_propose(
            ProposeArgs(
                repository=root.directory,
                schemas=args.schemas,
                operations=args.operations,
                operation=operation.operation_id,
                target=None if target is None else str(target),
                input=tuple(f"{name}={value}" for name, value in inputs.items()),
                observed=root.path(args.observed),
                decisions=args.decisions,
            ),
            ctx,
        )
        if operation.risk is RiskLevel.READ:
            return decided
        record = cast("Mapping[str, Mapping[str, object]]", decided.decision)
        approve = (
            "a person approves it at a terminal, typing the decision id: "
            f"{APPROVAL_COMMAND} {record['metadata']['id']}"
        )
        return dataclasses.replace(decided, next=[approve])

    return McpTool(
        name=operation_tool_name(operation),
        description=operation_tool_description(operation),
        input_schema=schema,
        handler=propose_operation,
        danger_level="mutating",
        read_only=True,
        destructive=operation.risk is RiskLevel.DESTRUCTIVE,
        exit_codes=_PROPOSE_EXIT_CODES,
    )


@dataclass(frozen=True, slots=True)
class ArtifactBuilt:
    """``build_artifact``: the release artifact and its hash."""

    status: str
    artifact: dict[str, object] = Out(ordered=True)


@dataclass(frozen=True, slots=True)
class Converged:
    """A ``converge_*`` tool: the engine playbook that ran on every server.

    ``approval`` names the agent approval and its record when a policy grant
    covered the run (S-018); it is empty otherwise.
    """

    status: str
    action: str
    playbook: str
    approval: dict[str, object] = Out(default_factory=dict, ordered=True)


@dataclass(frozen=True, slots=True)
class ServicesConverged:
    """``converge_services``: the playbook run and each owner password it set.

    ``owned_roles`` names each role's ``passwordRef``, its key, and the
    value's SHA-256; never the value. ``mariadb_replication`` names what
    replication did for each MariaDB service of a pair: a seed, an attach, a
    promotion with the last GTID it applied, or a wait (S-019). ``approval``
    names the agent approval and its record when a policy grant covered the
    run (S-018); it is empty otherwise.
    """

    status: str
    action: str
    playbook: str
    owned_roles: list[dict[str, object]] = Out(
        default_factory=list, ordered=True, high_entropy=False
    )
    mariadb_replication: list[dict[str, object]] = Out(
        default_factory=list, ordered=True, high_entropy=False
    )
    approval: dict[str, object] = Out(default_factory=dict, ordered=True)


_ENGINE_EXIT_CODES = ("PRECONDITION", "ENGINE_STEP_FAILED")
_COMPONENT_PATTERN = r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$"


def _converge_baseline_handler(
    args: McpServeArgs,
    root: ServerRoot,
    context: Callable[[Ctx], EngineContext],
    approving: _Approving | None = None,
) -> Callable[[Mapping[str, object], Ctx], Converged]:
    """Return ``converge_baseline``, staging channel tokens from the secrets dir."""

    def converge_declared_baseline(
        arguments: Mapping[str, object], call: Ctx
    ) -> Converged:
        engine = context(call)
        store = SecretStore(
            root.path(args.secrets_dir),
            decrypt=_sops_decrypt(call),
            encrypt=_sops_encrypt(call),
        )

        def run(watch: Callable[[StepRunner], StepRunner]) -> None:
            try:
                state = validate_config(
                    engine.project_directory, engine.schema_directory
                )
                hosts = host_channels(PlatformInventory.from_state(state))
                run_baseline(replace(engine, run=watch(engine.run)), hosts, store)
            except TokenMissingError as error:
                raise _token_missing(error) from error
            except SecretsError as error:
                raise Exit.PRECONDITION(
                    error.message, context={"code": error.code}
                ) from error
            except LifecycleError as error:
                raise _lifecycle_failed(error) from error
            except ConfigValidationError as error:
                raise _config_invalid(error) from error

        _, granted = _converge_granted(
            args,
            root,
            _ConvergeCall("converge_baseline", "baseline.yml", arguments),
            servers=declared_servers,
            execute=run,
            verify=lambda _, inventory, servers: _audit_after(
                engine, inventory, root.path(args.observed), servers
            ),
            approving=approving,
        )
        return Converged(
            status="ok",
            action="converge-baseline",
            playbook="baseline.yml",
            approval=granted or {},
        )

    converge_declared_baseline.__annotations__ = {
        "arguments": Mapping[str, object],
        "call": Ctx,
        "return": Converged,
    }
    return converge_declared_baseline


def _converge_services_handler(
    args: McpServeArgs,
    root: ServerRoot,
    context: Callable[[Ctx], EngineContext],
    approving: _Approving | None = None,
) -> Callable[[Mapping[str, object], Ctx], ServicesConverged]:
    """Return ``converge_services``: owner passwords from ``--secrets-dir`` first."""

    def converge_declared_services(
        arguments: Mapping[str, object], call: Ctx
    ) -> ServicesConverged:
        engine = context(call)
        provider = SopsSecretProvider(
            secrets_directory=root.path(args.secrets_dir),
            decrypt=_sops_decrypt(call),
        )
        replication: list[ReplicationOutcome] = []

        def run(
            watch: Callable[[StepRunner], StepRunner],
        ) -> tuple[OwnedRolePassword, ...]:
            try:
                return converge_services(
                    replace(engine, run=watch(engine.run)),
                    provider,
                    replication=replication,
                )
            except LifecycleError as error:
                raise _lifecycle_failed(error) from error
            except ConfigValidationError as error:
                raise _config_invalid(error) from error

        passwords, granted = _converge_granted(
            args,
            root,
            _ConvergeCall("converge_services", "services.yml", arguments),
            servers=declared_servers,
            execute=run,
            verify=lambda _, inventory, servers: _audit_after(
                engine, inventory, root.path(args.observed), servers
            ),
            approving=approving,
        )
        return ServicesConverged(
            status="ok",
            action="converge-services",
            playbook="services.yml",
            owned_roles=[
                cast("dict[str, object]", snake_case_keys(password.as_dict()))
                for password in passwords
            ],
            mariadb_replication=[
                cast("dict[str, object]", snake_case_keys(outcome.as_dict()))
                for outcome in replication
            ],
            approval=granted or {},
        )

    converge_declared_services.__annotations__ = {
        "arguments": Mapping[str, object],
        "call": Ctx,
        "return": ServicesConverged,
    }
    return converge_declared_services


@dataclass(frozen=True, slots=True)
class _ConvergeCall:
    """One call of a ``converge_*`` tool: its name, playbook and arguments."""

    tool: str
    playbook: str
    arguments: Mapping[str, object]

    def recorded(self) -> dict[str, object]:
        """Return the arguments a record keeps: not the confirmation or reason."""
        return {
            name: value
            for name, value in self.arguments.items()
            if name not in {"reason", "confirm_destructive"}
        }

    def reason(self) -> str | None:
        """Return the reason the agent gave, if it gave one."""
        given = self.arguments.get("reason")
        return None if given is None else str(given)


def _converge_granted[T](  # noqa: PLR0913 - a converge run's whole contract.
    args: McpServeArgs,
    root: ServerRoot,
    call: _ConvergeCall,
    *,
    servers: Callable[[PlatformInventory], tuple[ResourceId, ...] | None],
    execute: Callable[[Callable[[StepRunner], StepRunner]], T],
    verify: Callable[[T, PlatformInventory, tuple[ResourceId, ...]], Verdict],
    approving: _Approving | None = None,
) -> tuple[T, dict[str, object] | None]:
    """Run a ``converge_*`` tool a grant covers, or only propose it (S-018).

    No unconfirmed call answers a plan (the tool asks for
    ``confirm_destructive`` first), so the record binds the run as named:
    the tool, its playbook, the servers it changes and its arguments.
    ``servers`` answers none for a call the run refuses itself before any
    playbook (nothing to run, so nothing to gate); a run that would start a
    playbook on no declared server proposes like any other.
    """
    reason = call.reason()
    _checked_reason(reason)
    try:
        inventory = PlatformInventory.from_state(
            validate_config(root.directory, args.schemas)
        )
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    gate = _agent_gate(
        args.proposals, root.directory, inventory, args.schemas, approving
    )
    changed = servers(inventory)
    # An approved proposal is checked against its binding even when the run
    # would now refuse itself: a Domain gone since is a difference too.
    check = (
        None
        if gate is None or (changed is None and approving is None)
        else gate.check(call.tool, changed or ())
    )
    if gate is None or check is None:
        return execute(_unwatched), None
    names = [server.value for server in check.servers]
    plan: dict[str, object] = {
        "tool": call.tool,
        "playbook": call.playbook,
        "servers": names,
        "arguments": call.recorded(),
    }
    return _gated(
        gate,
        check,
        AgentCall(call.tool, call.recorded(), reason, _UNKNOWN_CLIENT),
        plan=plan,
        evidence=(f"plan: run {call.playbook} on {', '.join(names)}",),
        execute=execute,
        verify=lambda done: verify(done, inventory, check.servers),
    )


def _audit_after(
    engine: EngineContext,
    inventory: PlatformInventory,
    observed: Path,
    servers: tuple[ResourceId, ...],
) -> Verdict:
    """Audit the changed servers after a converge: the verify step (S-018)."""
    try:
        report = engine_auditor(engine, inventory, observed)()
    except LifecycleError as error:
        raise _lifecycle_failed(error) from error
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
    return audit_verdict(report, servers)


def _converge_domains_handler(
    args: McpServeArgs,
    root: ServerRoot,
    context: Callable[[Ctx], EngineContext],
    approving: _Approving | None = None,
) -> Callable[[Mapping[str, object], Ctx], Converged]:
    """Return ``converge_domains``: every Domain, or one on its proxy server."""

    def converge_domain_routes(
        arguments: Mapping[str, object], call: Ctx
    ) -> Converged:
        domain = arguments.get("domain")
        domain_id = None if domain is None else ResourceId.from_boundary(domain)
        domains_run = DomainsRun(
            issue_certificates=bool(arguments.get("issue_certificates", False)),
            receipt_directory=root.path(args.deployments),
            domain_id=domain_id,
        )
        engine = context(call)

        def run(watch: Callable[[StepRunner], StepRunner]) -> None:
            try:
                converge_domains(replace(engine, run=watch(engine.run)), domains_run)
            except LifecycleError as error:
                raise _lifecycle_failed(error) from error
            except ConfigValidationError as error:
                raise _config_invalid(error) from error

        def changed(inventory: PlatformInventory) -> tuple[ResourceId, ...] | None:
            declared = {item.resource_id for item in inventory.domains}
            if domain_id is not None and domain_id not in declared:
                # converge_domains refuses an undeclared Domain itself,
                # before any playbook: nothing runs, so nothing is gated.
                return None
            return domain_servers(inventory, domain_id)

        _, granted = _converge_granted(
            args,
            root,
            _ConvergeCall("converge_domains", "domains.yml", arguments),
            servers=changed,
            execute=run,
            verify=lambda _, inventory, __: domains_verdict(
                _observe_domains(
                    engine,
                    (
                        (domain_id,)
                        if domain_id is not None
                        else tuple(item.resource_id for item in inventory.domains)
                    ),
                    root.path(args.deployments),
                )
            ),
            approving=approving,
        )
        return Converged(
            status="ok",
            action="converge-domains",
            playbook="domains.yml",
            approval=granted or {},
        )

    converge_domain_routes.__annotations__ = {
        "arguments": Mapping[str, object],
        "call": Ctx,
        "return": Converged,
    }
    return converge_domain_routes


def _engine_tools(args: McpServeArgs, root: ServerRoot, ctx: Ctx) -> list[McpTool]:
    """Return the engine work no ``cloudfall`` command covers, as tools."""
    del ctx  # each call brings its own

    def context(call: Ctx) -> EngineContext:
        return EngineContext(
            project_directory=root.directory,
            schema_directory=args.schemas,
            engine_directory=args.engine,
            inventory_file=root.path(args.inventory_file),
            run=_step_runner(call, root.directory),
        )

    def build_artifact(arguments: Mapping[str, object], call: Ctx) -> ArtifactBuilt:
        component = ResourceId.from_boundary(arguments["component"])
        try:
            built = build_release_artifact(
                context(call),
                component,
                str(arguments["git_ref"]),
                root.path(args.artifacts),
            )
        except LifecycleError as error:
            raise _lifecycle_failed(error) from error
        return ArtifactBuilt(
            status="ok", artifact=cast("dict[str, object]", snake_case_keys(built))
        )

    def converge(
        action: str,
        playbook: str,
        extra_vars: Callable[[Mapping[str, object]], dict[str, object]],
    ) -> Callable[[Mapping[str, object], Ctx], Converged]:
        def run(arguments: Mapping[str, object], call: Ctx) -> Converged:
            try:
                run_engine_playbook(context(call), playbook, extra_vars(arguments))
            except LifecycleError as error:
                raise _lifecycle_failed(error) from error
            return Converged(status="ok", action=action, playbook=playbook)

        run.__annotations__ = {
            "arguments": Mapping[str, object],
            "call": Ctx,
            "return": Converged,
        }
        return run

    reason_input: dict[str, object] = {
        "type": "string",
        "minLength": 1,
        "maxLength": REASON_MAX_LENGTH,
        "description": _AGENT_REASON_DESCRIPTION,
    }
    no_inputs: dict[str, object] = {
        "type": "object",
        "properties": {"reason": reason_input},
        "additionalProperties": False,
    }
    return [
        McpTool(
            name="build_artifact",
            description=(
                "Clone, build (the component's declared build steps, on this "
                "controller), package, and hash one component release under "
                "the artifacts directory, for deploy to ship"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "component": {"type": "string", "pattern": _COMPONENT_PATTERN},
                    "git_ref": {"type": "string", "minLength": 1},
                },
                "required": ["component", "git_ref"],
                "additionalProperties": False,
            },
            handler=build_artifact,
            danger_level="mutating",
            exit_codes=(*_ENGINE_EXIT_CODES, *_LOCKED_EXIT_CODES),
        ),
        McpTool(
            name="converge_baseline",
            description=(
                "Run baseline.yml on every declared server: bootstrap, UTC, SSH "
                "hardening, unattended upgrades, and the declared firewall"
            ),
            input_schema=no_inputs,
            handler=_converge_baseline_handler(args, root, context),
            danger_level="destructive",
            exit_codes=_ENGINE_EXIT_CODES,
        ),
        McpTool(
            name="converge_services",
            description=(
                "Run services.yml on every declared server: install and configure "
                "every declared infrastructure service"
            ),
            input_schema=no_inputs,
            handler=_converge_services_handler(args, root, context),
            danger_level="destructive",
            exit_codes=(*_ENGINE_EXIT_CODES, "CONFIG_INVALID"),
        ),
        McpTool(
            name="converge_domains",
            description=(
                "Run domains.yml: render every declared domain route, and issue "
                "missing certificates when issue_certificates is true. Given a "
                "domain, run only on that Domain's proxy server and render only it"
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "issue_certificates": {"type": "boolean"},
                    "domain": {"type": "string", "pattern": _COMPONENT_PATTERN},
                    "reason": reason_input,
                },
                "additionalProperties": False,
            },
            handler=_converge_domains_handler(args, root, context),
            danger_level="destructive",
            exit_codes=(*_ENGINE_EXIT_CODES, "CONFIG_INVALID"),
        ),
    ]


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


# Renamed commands keep answering at their old paths, naming the new one.
app.redirect("operations.decisions", to="decisions.list")
app.redirect("operations.approve", to="decisions.approve")
app.redirect("services.inspect", to="services.observe")
app.redirect("data.migrate", to="data.copy")
