"""``mcp serve``: the fleet check before serving, and the tools beside the commands.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, cast

from treaty import Ctx, Exit, McpTool, Out

from cloudfall.agent_gate import (
    REASON_MAX_LENGTH,
    AgentCall,
    Verdict,
    audit_verdict,
    declared_servers,
    domain_servers,
    domains_verdict,
)
from cloudfall.agent_server import (
    APPROVAL_COMMAND,
    McpServeArgs,
    ServerMode,
    ServerRoot,
    operation_tool_description,
    operation_tool_name,
    resolve_root,
)
from cloudfall.alerting import TokenMissingError, host_channels
from cloudfall.ansible_api import AnsibleReadError, read_inventory
from cloudfall.ansible_reader import read_fleet
from cloudfall.app import (
    _AGENT_REASON_DESCRIPTION,
    _LOCKED_EXIT_CODES,
    _UNKNOWN_CLIENT,
    _agent_gate,
    _Approving,
    _checked_reason,
    _config_invalid,
    _gated,
    _lifecycle_failed,
    _operation_tool_schema,
    _sops_decrypt,
    _sops_encrypt,
    _step_runner,
    _unwatched,
)
from cloudfall.app_decisions import Decided, ProposeArgs, operations_propose
from cloudfall.app_lifecycle import _observe_domains
from cloudfall.app_logging import _token_missing, run_baseline
from cloudfall.catalog import OperationCatalog, RiskLevel, load_catalog
from cloudfall.commands import snake_case_keys
from cloudfall.domain import ResourceId
from cloudfall.inventory import PlatformInventory
from cloudfall.lifecycle import (
    DomainsRun,
    EngineContext,
    LifecycleError,
    StepRunner,
    build_release_artifact,
    converge_domains,
    converge_services,
    run_engine_playbook,
)
from cloudfall.operator import engine_auditor
from cloudfall.secret_store import SecretStore
from cloudfall.secrets import SecretsError, SopsSecretProvider
from cloudfall.validation import ConfigValidationError, validate_config

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from cloudfall.catalog import Operation
    from cloudfall.mariadb_replication import ReplicationOutcome
    from cloudfall.secrets import OwnedRolePassword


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
