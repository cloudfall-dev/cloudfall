"""``requirements show`` and ``secrets generate``, ``input``, ``render``.

Registered on ``cloudfall.app.app``, which imports this module.
"""

from __future__ import annotations

import getpass
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from treaty import Arg, Ctx, Exit, Flag, Subprocess

from cloudfall.app import (
    Fleet,
    Payload,
    ProjectArgs,
    SecretsRenderArgs,
    _config_invalid,
    _inside_project,
    _sops_decrypt,
    _sops_encrypt,
    app,
)
from cloudfall.domain import ResourceKind
from cloudfall.elasticsearch import ElasticsearchAccount
from cloudfall.requirement_plan import plan_observations, planned_states
from cloudfall.requirements import (
    ELASTIC_PASSWORD_NAME,
    MARIADB_REPLICATION_PASSWORD_NAME,
    OwnerSelector,
    SecretRequirement,
    SecretSource,
    elasticsearch_account_reference,
    mariadb_replication_reference,
    requirements_of,
)
from cloudfall.secret_store import (
    ERROR_KEY_EXISTS,
    ERROR_REQUIREMENT_UNKNOWN,
    SecretStore,
    input_requirement,
    needs_input,
    secret_requirements,
    stored_value,
)
from cloudfall.secrets import (
    SecretsError,
    SopsSecretProvider,
    elasticsearch_services,
    mariadb_replication_pairs,
    render_environment,
)
from cloudfall.validation import ConfigValidationError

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


@dataclass(frozen=True, slots=True, kw_only=True)
class RequirementsShowArgs(SecretsDirArgs):
    """Options of ``requirements show``."""

    observed: Path = Flag(
        default=Path("tmp/observed"),
        description=(
            "Server snapshot directory host states are read from, as observe "
            "writes it (default: tmp/observed)"
        ),
    )

    def __post_init__(self) -> None:
        """Keep relative paths inside the project."""
        SecretsDirArgs.__post_init__(self)
        _inside_project(self.observed, "observed")


class RequirementsPayload(Payload):
    """``requirements show``: the host requirements, by server, with their states."""

    command = "requirements show"


@requirements.command(
    "show",
    description=(
        "Show the volumes, ports, secrets, certificates, DNS names and package "
        "pins each declared workload needs from its servers (S-011), each with "
        "its state and what the state was read from; data.missing lists the "
        "secrets a person must supply. Contacts no server: secret states come "
        "from key names, never values, and host states from each server's last "
        "observation, which each server names with its time and whether it "
        "is stale"
    ),
    danger_level="safe",
    exit_codes=[
        "PROJECT_INVALID",
        "PROJECT_FORMAT_UNSUPPORTED",
        "CONFIG_INVALID",
        "PRECONDITION",
    ],
    examples=[("Show the project's host requirements", "cloudfall requirements show")],
)
def requirements_show(
    args: RequirementsShowArgs, ctx: Ctx, fleet: Fleet
) -> RequirementsPayload:
    """Answer the requirements the project's workloads place on its servers."""
    store = _secret_store(args, ctx, fleet)
    try:
        servers = planned_states(
            fleet.inventory,
            requirements_of(fleet.inventory),
            store,
            plan_observations(fleet.path(args.observed), args.schemas),
            datetime.now(UTC),
        )
    except ConfigValidationError as error:
        raise _config_invalid(error) from error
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


# secrets render


secrets = app.group("secrets", description="Resolve declared secret references")


class RenderedSecretsPayload(Payload):
    """``secrets render``: names and hashes of what was written, never values."""

    command = "secrets render"
    writes = True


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


app.scalar(
    OwnerSelector,
    parse=OwnerSelector.from_boundary,
    pattern=(
        rf"(?:(?:{'|'.join(kind.value for kind in ResourceKind)})/)?"
        r"[a-z][a-z0-9]*(-[a-z0-9]+)*"
    ),
)


@dataclass(frozen=True, slots=True, kw_only=True)
class SecretsInputArgs(SecretsDirArgs):
    """Arguments of ``secrets input``."""

    name: str = Arg(
        description="Secret requirement to supply, as `requirements show` names it"
    )
    owner: OwnerSelector = Flag(
        description=(
            "Id of the resource that yields it, such as a LoggingStack, or "
            "`<Kind>/<id>` when resources of two kinds share the id"
        )
    )
    value: str | None = Flag(
        default=None,
        secret=True,
        description=(
            "The value, instead of asking at a terminal; pass it through "
            "--value-from-file or --value-from-env so it stays out of shell history"
        ),
    )
    replace: bool = Flag(
        default=False,
        description=(
            "Overwrite the value already stored for this name and owner, to "
            "rotate it; refused when none is stored"
        ),
    )


@secrets.command(
    "input",
    description=(
        "Store one secret a requirement marks `input`, typed at a terminal with "
        "echo off or read with --value-from-file or --value-from-env, "
        "sops-encrypted under secrets/; a stored key is overwritten only with "
        "--replace, which refuses a key not stored yet. Off a terminal without "
        "either it exits 4 with INPUT_REQUIRED"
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
        (
            "Rotate the SMTP password stored for that receiver",
            (
                "cloudfall secrets input smtp-password-operations-email "
                "--owner operations --replace"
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
        f"Value for {secret.name.value} of {args.owner} "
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
    effect = "updated" if store.source_path(secret.reference).is_file() else "created"
    try:
        kept = stored_value(secret, value)
        stored = (
            store.replace(secret.reference, kept)
            if args.replace
            else store.write(secret.reference, kept)
        )
    except SecretsError as error:
        if error.code == ERROR_KEY_EXISTS:
            message = f"{error.message}; pass --replace to rotate it"
            raise Exit.CONFLICT(message, context={"code": error.code}) from error
        raise Exit.PRECONDITION(error.message, context={"code": error.code}) from error
    return SecretsInputPayload(
        {
            "status": "ok",
            "effect": effect,
            "replaced": args.replace,
            "written": [{"name": secret.name.value, **stored.as_dict()}],
        }
    )


def _input_secret(fleet: Fleet, name: str, owner: OwnerSelector) -> SecretRequirement:
    try:
        return input_requirement(requirements_of(fleet.inventory), name, owner)
    except SecretsError as error:
        context = {"code": error.code}
        if error.code == ERROR_REQUIREMENT_UNKNOWN:
            raise Exit.NOT_FOUND(error.message, context=context) from error
        raise Exit.PRECONDITION(error.message, context=context) from error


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
