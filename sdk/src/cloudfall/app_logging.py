"""``logging deploy``, ``logging open``, ``baseline converge``, ``alerts``.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

import tempfile

# treaty reads a streaming handler's return type at registration
from collections.abc import Iterator  # noqa: TC003
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from treaty import Arg, Ctx, Exit, Flag, Subprocess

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
from cloudfall.app import (
    _LIFECYCLE_EXIT_CODES,
    _NOT_WRITABLE,
    _PLAN_INSTRUCTION,
    EngineArgs,
    Fleet,
    Payload,
    ProjectArgs,
    _config_invalid,
    _inside_project,
    _lifecycle_failed,
    _not_writable,
    _sops_decrypt,
    _sops_encrypt,
    app,
)
from cloudfall.domain import ResourceId, ResourceKind, TcpPort
from cloudfall.lifecycle import EngineContext, LifecycleError, run_engine_playbook
from cloudfall.logging_deploy import (
    PLAYBOOK,
    REQUESTS_DIRECTORY_VARIABLE,
    REQUESTS_PLAYBOOK,
    REQUESTS_VARIABLE,
    CertificateOutcome,
    InputMissingError,
    LoggingDeployError,
    MissingInput,
    certificate_files,
    certificate_requests,
    channel_token_files,
    declared_stack,
    input_commands,
    outside_watch_url_files,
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
from cloudfall.operator_certificate import (
    OperatorCertificateError,
    OperatorCertificateFiles,
    default_directory,
    issue_operator_certificate,
)
from cloudfall.pki import PkiError, load_ca, load_or_create_ca
from cloudfall.requirement_plan import plan_observations
from cloudfall.requirements import TELEGRAM_TOKEN_NAME, RequirementOwner
from cloudfall.secret_store import SecretStore
from cloudfall.secrets import SecretsError
from cloudfall.validation import ConfigValidationError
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


@dataclass(frozen=True, slots=True, kw_only=True)
class LoggingDeployPlanArgs(LoggingDeployArgs):
    """Arguments of ``logging deploy``: the plan also reads the observations."""

    observed: Path = Flag(
        default=Path("tmp/observed"),
        description=(
            "Server snapshot directory the plan reads host states from, as "
            "observe writes it (default: tmp/observed)"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        LoggingDeployArgs.__post_init__(self)
        _inside_project(self.observed, "observed")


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
        "Without --yes it shows the plan and contacts no server: each "
        "requirement's state comes from the project and, where it needs the "
        "host's, from the server's last observation, which each server names "
        "with its time and whether it is stale"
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
    args: LoggingDeployPlanArgs, ctx: Ctx, fleet: Fleet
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
            try:
                observations = plan_observations(
                    fleet.path(args.observed), args.schemas
                )
            except ConfigValidationError as error:
                raise _config_invalid(error) from error
            return LoggingDeployPayload(
                {
                    **preview_logging_deploy(
                        inventory, store, observations, datetime.now(UTC)
                    ),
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
            + outside_watch_url_files(inventory, store)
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
                "missing": [item.name for item in error.inputs],
                "inputs": input_commands(error.inputs),
            },
            suggestion=(
                "a person runs `cloudfall secrets input <name> --owner "
                "<Kind>/<owner>` for each missing secret; the owner is the "
                "LoggingStack, or the AlertChannel or Application a name written "
                "`<name> of <owner>` ends with"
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


# logging operator-certificate (#704)


@dataclass(frozen=True, slots=True, kw_only=True)
class LoggingOperatorCertificateArgs(ProjectArgs):
    """Arguments of ``logging operator-certificate``."""

    secrets_dir: Path = Flag(
        default=Path("secrets"),
        description="sops-encrypted secrets directory (default: secrets)",
        secret=False,
    )
    directory: Path | None = Flag(
        default=None,
        description=(
            "Directory to write ca.crt, operator.crt and operator.key in "
            "(default: ~/.config/cloudfall/operator/<environment>/<logging "
            "stack>, outside the project)"
        ),
    )
    replace: bool = Flag(
        default=False,
        description=(
            "Replace a key already in the directory with a new one; without it "
            "an existing key is kept and the command refused"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        _inside_project(self.secrets_dir, "secrets-dir")
        if self.directory is not None:
            _inside_project(self.directory, "directory")


class LoggingOperatorCertificatePayload(Payload):
    """``logging operator-certificate``: the paths the operator's options take."""

    command = "logging operator-certificate"
    writes = True


@logging_group.command(
    "operator-certificate",
    description=(
        "Issue the management host's client certificate for the logging "
        "gateway: make a key here, have the declared stack's project CA sign "
        "it for client use, and write ca.crt, operator.crt and operator.key "
        "(mode 0600) outside the project, in "
        "~/.config/cloudfall/operator/<environment>/<logging stack> beside the "
        "age key, or in --directory. The answer names the paths `operator run` "
        "and `operator watch` take as --gateway-ca, --gateway-cert and "
        "--gateway-key, never key material. An existing key exits CONFLICT, "
        "error.context.code operator_key_exists, unless --replace; a CA not "
        "yet created by `logging deploy --yes` exits PRECONDITION, "
        "error.context.code pki_ca_missing; a directory it cannot write exits "
        "PERMISSION_DENIED, error.context.code path_not_writable"
    ),
    danger_level="mutating",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
        "CONFLICT",
        "PERMISSION_DENIED",
    ],
    timeout=None,
    subprocess=Subprocess("sops"),
    examples=[
        ("Issue it", "cloudfall logging operator-certificate"),
        (
            "Replace the key and certificate",
            "cloudfall logging operator-certificate --replace",
        ),
    ],
)
def logging_operator_certificate_command(
    args: LoggingOperatorCertificateArgs, ctx: Ctx, fleet: Fleet
) -> LoggingOperatorCertificatePayload:
    """Issue the operator's key and certificate from the project CA."""
    store = SecretStore(
        fleet.path(args.secrets_dir),
        decrypt=_sops_decrypt(ctx),
        encrypt=_sops_encrypt(ctx),
    )
    try:
        stack = declared_stack(fleet.inventory)
        directory = (
            default_directory(Path.home(), stack.environment, stack.resource_id)
            if args.directory is None
            else fleet.path(args.directory)
        )
        files = OperatorCertificateFiles.in_directory(directory)
        ca = load_ca(store, stack.environment)
        issued = issue_operator_certificate(
            ca, files, datetime.now(UTC), replace=args.replace
        )
    except OperatorCertificateError as error:
        raise Exit.CONFLICT(error.message, context={"code": error.code}) from error
    except (LoggingDeployError, PkiError, SecretsError) as error:
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    except OSError as error:
        if error.errno not in _NOT_WRITABLE:
            raise
        raise _not_writable(error) from error
    return LoggingOperatorCertificatePayload(
        {
            "status": "ok",
            "loggingStack": stack.resource_id.value,
            **issued.as_dict(),
            "effect": "updated" if issued.replaced else "created",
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
        "INPUT_REQUIRED, before any server is touched, error.context.inputs "
        "naming the command that supplies each. Without --yes it shows the plan"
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
    # Exit 4 like the framework's INPUT_REQUIRED; agents branch on the code,
    # and each input's name is its entry in ``missing``
    inputs = tuple(
        MissingInput(
            {"name": channel},
            TELEGRAM_TOKEN_NAME,
            RequirementOwner(ResourceKind.ALERT_CHANNEL, ResourceId(channel)),
        )
        for channel in error.channels
    )
    return Exit.PRECONDITION(
        str(error),
        context={
            "code": "INPUT_REQUIRED",
            "missing": list(error.channels),
            "inputs": input_commands(inputs),
        },
        suggestion=(
            "a person runs `cloudfall secrets input telegram-bot-token --owner "
            "AlertChannel/<channel>` for each missing channel"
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
