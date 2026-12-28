"""Deploy the declared LoggingStack with what Cloudfall provides for it (S-011).

The plan resolves every requirement and its state, and changes nothing. The
deploy first meets what the controller can meet: missing generated secrets
are written to the store, and a secret only a person can supply stops the
run before any server is touched. Then every host that needs a certificate
makes its own key, if it has none, and a signing request
(``logging-requests.yml``); the project CA signs the requests whose
certificate is missing or due, so private keys never leave their hosts.
Finally each secret, each new certificate and its CA are staged in files in
a private temp dir and ``logging.yml`` copies them to the host paths the
stack declares. A secret file already on a host is kept; a certificate is
replaced only when it was just signed. The staged files are removed when the
run ends, whether it passed or failed. A gateway certificate provided by hand
keeps its client CA file too, so a run that would sign a collector
certificate that file does not trust stops before anything is staged (#797).

A stack that declares ``alerting.bridge`` is also given each secret its
applications' receivers name (S-030), staged the same way for the bridge's
unit. One that is not stored stops the run with the other missing inputs, and
a stored GitHub token that is not fine-grained stops it too, both before
anything is generated or any server is touched.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

from cloudfall.application_receivers import (
    BRIDGE_GROUP,
    FINE_GRAINED_TOKEN_PREFIX,
    receiver_credentials,
)
from cloudfall.domain import OutsideWatchUrl, ResourceKind, Sha256Digest
from cloudfall.observation import ObservationSet
from cloudfall.pki import CertificateState, ca_certificate_command
from cloudfall.requirement_plan import planned_states
from cloudfall.requirements import (
    OUTSIDE_WATCH_URL_NAME,
    CertificateRequirement,
    CertificateUsage,
    RequirementName,
    RequirementOwner,
    RequirementState,
    SecretRequirement,
    SecretSource,
    ServerRequirements,
    outside_watch_url_requirement,
    requirements_of,
)
from cloudfall.secret_store import (
    SecretStore,
    StoredSecret,
    needs_input,
    requirement_states,
)

if TYPE_CHECKING:
    import datetime as dt
    from collections.abc import Iterator

    from cloudfall.domain import ResourceId
    from cloudfall.inventory import LoggingStackInventory, PlatformInventory
    from cloudfall.pki import ProjectCa

DELIVERED_FILES_VARIABLE = "cloudfall_logging_delivered_files"
"""``logging.yml``'s variable: server id, then the files its roles copy."""
REQUESTS_VARIABLE = "cloudfall_logging_certificate_requests"
"""The ``logging-requests.yml`` variable: server id, then the certificates it needs."""
REQUESTS_DIRECTORY_VARIABLE = "cloudfall_logging_request_directory"
"""Where ``logging-requests.yml`` writes each request on the controller."""
PLAYBOOK = "logging.yml"
REQUESTS_PLAYBOOK = "logging-requests.yml"
ERROR_STACK_UNDECLARED = "logging_stack_undeclared"
ERROR_REQUEST_MISSING = "logging_certificate_request_missing"
ERROR_TOKEN_NOT_FINE_GRAINED = "github_token_not_fine_grained"  # noqa: S105 - a code
ERROR_OUTSIDE_WATCH_URL_INVALID = "outside_watch_url_invalid"
ERROR_GATEWAY_CLIENT_CA_UNTRUSTED = "logging_gateway_client_ca_untrusted"
GATEWAY_CERTIFICATE = RequirementName("logging-gateway")
"""The gateway's server certificate; its CA file is the gateway's client CA."""
COLLECTOR_CERTIFICATE = RequirementName("logging-collector")
"""Each collector's client certificate, which the gateway checks."""
_SIGNED_NOW = frozenset({CertificateState.WILL_CREATE, CertificateState.WILL_RENEW})
_STAGED_MODE = 0o600
_PRIVATE_MODE = "0600"
_PUBLIC_MODE = "0644"


class DeliveryRole(StrEnum):
    """The role that copies a staged file to its host."""

    BACKEND = "backend"
    COLLECTOR = "collector"
    RECEIVERS = "receivers"
    """The backend role's bridge tasks, which restart the unit on a change (S-030)."""
    OUTSIDE_WATCH = "outside-watch"
    """The backend role's outside watch task, which restarts Alertmanager on a
    change (S-032)."""


class LoggingDeployError(RuntimeError):
    """A deploy that cannot start, named by a stable code."""

    def __init__(self, code: str, message: str) -> None:
        """Capture the code beside the message."""
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class MissingInput:
    """One input only a person can supply, and the command that supplies it."""

    entry: dict[str, object]
    """The input as the plan's ``missing`` lists it; ``entry["name"]`` names it."""
    secret: RequirementName
    owner: RequirementOwner

    @property
    def name(self) -> str:
        """Return the name the plan and the refusal give it."""
        return str(self.entry["name"])

    @property
    def command(self) -> str:
        """Return the ``secrets input`` call a person runs to supply it (S-011-3).

        The owner is always ``<Kind>/<id>``: a bare id that owners of more
        than one kind share is refused by ``secrets input`` (#806).
        """
        return (
            f"cloudfall secrets input {self.secret.value} "
            f"--owner {self.owner.selector}"
        )


def input_commands(inputs: tuple[MissingInput, ...]) -> list[dict[str, str]]:
    """Return a refusal's ``inputs``: each input's name and its command (S-011-3)."""
    return [{"name": item.name, "command": item.command} for item in inputs]


class InputMissingError(RuntimeError):
    """Secrets only a person can supply are missing; nothing ran."""

    def __init__(self, inputs: tuple[MissingInput, ...]) -> None:
        """Name each missing secret."""
        names = ", ".join(item.name for item in inputs)
        super().__init__(f"secrets only a person can supply are missing: {names}")
        self.inputs = inputs
        self.missing = tuple(item.entry for item in inputs)


@dataclass(frozen=True, slots=True)
class StagedFile:
    """One file a role copies to its host; ``content`` never leaves this process."""

    server: ResourceId
    role: DeliveryRole
    name: str
    path: str
    content: str = field(repr=False)
    mode: str
    force: bool
    """Replace a file already there: a certificate signed in this run, or a
    channel token, whose store is the source of truth."""
    group: str | None = None
    """The group that reads it, when not the role's default (``root``)."""
    credential: bool = False
    """A credential alone (a receiver's token or signing key): the deploy's
    answer leaves its digest out, which would let a short one be found (#709)."""


@dataclass(frozen=True, slots=True)
class DeliveredFile:
    """One file staged for a server: where it lands and its hash, never the content.

    A credential file has no ``sha256``: the digest of a short key finds it.
    """

    server: ResourceId
    name: str
    path: str
    sha256: Sha256Digest | None
    replaces: bool

    def as_dict(self) -> dict[str, object]:
        """Serialize the delivery; ``replaces`` says a file there is overwritten."""
        return {
            "server": self.server.value,
            "name": self.name,
            "path": self.path,
            **({} if self.sha256 is None else {"sha256": self.sha256.value}),
            "replaces": self.replaces,
        }


@dataclass(frozen=True, slots=True)
class HeldCertificate:
    """What one host reported for one certificate requirement."""

    request: str
    certificate: str | None
    ca: str | None = None
    """The CA file beside it, when the host has one; ``None`` is no evidence."""


@dataclass(frozen=True, slots=True)
class CertificateOutcome:
    """The state a held certificate was in, and whether it was signed now."""

    server: ResourceId
    name: str
    state: CertificateState

    def as_dict(self) -> dict[str, object]:
        """Serialize the outcome."""
        return {
            "server": self.server.value,
            "name": self.name,
            "state": self.state.value,
        }


def declared_stack(inventory: PlatformInventory) -> LoggingStackInventory:
    """Return the one declared LoggingStack, or fail naming why there is none."""
    if not inventory.logging_stacks:
        message = "no LoggingStack is declared; declare one under logging-stacks/"
        raise LoggingDeployError(ERROR_STACK_UNDECLARED, message)
    return inventory.logging_stacks[0]


def stack_requirements(
    inventory: PlatformInventory, stack: LoggingStackInventory
) -> tuple[ServerRequirements, ...]:
    """Return only the requirements ``stack`` places on its servers.

    Matched by kind too: an AlertChannel may share the stack's id.
    """
    owner = RequirementOwner(ResourceKind.LOGGING_STACK, stack.resource_id)
    return tuple(
        ServerRequirements(
            server.server_id,
            tuple(item for item in server.requirements if item.owner == owner),
        )
        for server in requirements_of(inventory)
    )


def preview_logging_deploy(
    inventory: PlatformInventory,
    store: SecretStore,
    observations: ObservationSet | None = None,
    now: dt.datetime | None = None,
) -> dict[str, object]:
    """Return the plan: the stack, its servers, and each requirement's state.

    A state that needs the host's comes from its last observation, never from
    the host (S-011-2); with no observations it is ``unchecked``, and ``now``
    is the current time unless given. ``channels`` says whether each receiver channel's
    token is stored, never its value; an unstored one is in ``missing`` as
    the deploy names it, and so is an unstored secret of an application's
    receiver. The plan reads key names only, so it does not look at a stored
    token's prefix.
    """
    stack = declared_stack(inventory)
    servers = stack_requirements(inventory, stack)
    answered = planned_states(
        inventory,
        servers,
        store,
        ObservationSet.empty() if observations is None else observations,
        datetime.now(UTC) if now is None else now,
    )
    receivers = channel_receivers(inventory)
    bridged = bool(receiver_credentials(inventory, stack))
    to_generate = [
        spec.name.value
        for spec in _secrets(servers)
        if store.state(spec) is RequirementState.WILL_CREATE
    ]
    effect = (
        f"deploy LoggingStack {stack.resource_id.value} with {PLAYBOOK}: backend "
        f"{stack.backend.server_id.value}, collectors "
        f"{', '.join(server.value for server in stack.collectors.server_ids)}"
    )
    if to_generate:
        effect += f"; first generate {', '.join(to_generate)} into the secret store"
    effect += (
        "; copy each stored secret to its host path, keeping a file already "
        "there; make a key and a signing request on each host that needs a "
        "certificate, sign the missing and due ones with the project CA, and "
        "copy them with the CA"
    )
    if bridged:
        effect += (
            "; copy each secret the applications' receivers name to the "
            "receivers bridge, replacing a file already there"
        )
    if stack.alerting is not None and stack.alerting.outside_watch is not None:
        effect += (
            "; copy the outside watch's URL for Alertmanager, replacing a file "
            "already there"
        )
    return {
        "status": "plan",
        "action": "logging-deploy",
        "loggingStack": stack.resource_id.value,
        "servers": answered,
        "channels": [
            {"channel": channel.value, "tokenStored": store.holds(spec.reference)}
            for channel, spec in receivers
        ],
        "missing": [
            item.entry
            for item in missing_inputs(stack, answered, receivers, store)
            + missing_receiver_secrets(inventory, store)
        ],
        "wouldRun": effect,
    }


def missing_inputs(
    stack: LoggingStackInventory,
    answered: list[dict[str, object]],
    receivers: list[tuple[ResourceId, SecretRequirement]],
    store: SecretStore,
) -> list[MissingInput]:
    """Name every input only a person can supply: stack secrets, then channel tokens.

    The plan's ``missing`` and the deploy's refusal are this one list (#289).
    ``answered`` holds the stack's own requirements, so the stack owns each
    of its secrets.
    """
    owner = RequirementOwner(ResourceKind.LOGGING_STACK, stack.resource_id)
    return [
        MissingInput(item, RequirementName(str(item["name"])), owner)
        for item in needs_input(answered)
    ] + missing_channel_tokens(receivers, store)


def prepare_secrets(
    inventory: PlatformInventory, store: SecretStore
) -> tuple[tuple[StoredSecret, ...], tuple[ServerRequirements, ...]]:
    """Meet the secret requirements the controller can meet, before any server.

    Raises ``InputMissingError`` naming every input only a person can supply
    that is not stored, a stack secret, a receiver channel's token or a
    secret an application's receiver names: the same list as the plan's
    ``missing``. Raises ``LoggingDeployError`` for a stored GitHub token that
    is not fine-grained, or a stored outside watch URL that is not one.
    Nothing is generated in either case, so a refused run changes nothing.
    """
    stack = declared_stack(inventory)
    servers = stack_requirements(inventory, stack)
    missing = missing_inputs(
        stack, requirement_states(servers, store), channel_receivers(inventory), store
    ) + missing_receiver_secrets(inventory, store)
    if missing:
        raise InputMissingError(tuple(missing))
    require_fine_grained_tokens(inventory, store)
    stored_outside_watch_url(inventory, store)
    generated = tuple(
        store.generate(spec.reference)
        for spec in _secrets(servers)
        if spec.source is SecretSource.GENERATE and not store.holds(spec.reference)
    )
    return generated, servers


def secret_files(
    servers: tuple[ServerRequirements, ...], store: SecretStore
) -> list[StagedFile]:
    """Return every stored secret as a file the backend role copies, never replacing.

    The outside watch's URL is not one: ``outside_watch_url_files`` stages it
    for Alertmanager (S-032).
    """
    return [
        StagedFile(
            server.server_id,
            DeliveryRole.BACKEND,
            requirement.spec.name.value,
            requirement.spec.path.value,
            store.value(requirement.spec.reference),
            _PRIVATE_MODE,
            force=False,
        )
        for server in servers
        for requirement in server.requirements
        if isinstance(requirement.spec, SecretRequirement)
        and requirement.spec.name != OUTSIDE_WATCH_URL_NAME
    ]


def stored_outside_watch_url(
    inventory: PlatformInventory, store: SecretStore
) -> OutsideWatchUrl | None:
    """Return the stack's stored outside watch URL, or ``None`` without a watch.

    A stored value that is not an ``https`` URL of at most 500 characters
    raises ``LoggingDeployError``, naming the secret and never its value.
    """
    stack = declared_stack(inventory)
    if stack.alerting is None or stack.alerting.outside_watch is None:
        return None
    requirement = outside_watch_url_requirement(stack)
    try:
        return OutsideWatchUrl(store.value(requirement.reference))
    except ValueError as error:
        owner = RequirementOwner(ResourceKind.LOGGING_STACK, stack.resource_id)
        message = (
            f"the stored {requirement.name.value} of LoggingStack "
            f"{stack.resource_id.value} is invalid: {error}. Store the URL of the "
            f"outside check with `cloudfall secrets input {requirement.name.value} "
            f"--owner {owner.selector}`"
        )
        raise LoggingDeployError(ERROR_OUTSIDE_WATCH_URL_INVALID, message) from None


def outside_watch_url_files(
    inventory: PlatformInventory, store: SecretStore
) -> list[StagedFile]:
    """Stage the outside watch's URL once for Alertmanager's ``url_file`` (S-032).

    ``0640``, ``root`` and the group ``prometheus``, replacing a file already
    there: the store is the source of truth, so a rotated URL takes effect on
    the next deploy, and the role restarts Alertmanager when the file changed.
    """
    url = stored_outside_watch_url(inventory, store)
    if url is None:
        return []
    stack = declared_stack(inventory)
    requirement = outside_watch_url_requirement(stack)
    return [
        StagedFile(
            stack.backend.server_id,
            DeliveryRole.OUTSIDE_WATCH,
            requirement.name.value,
            requirement.path.value,
            url.value,
            "0640",
            force=True,
            group="prometheus",
        )
    ]


def alertmanager_token_path(channel: ResourceId) -> str:
    """Return Alertmanager's own copy of a channel's bot token (S-015).

    Apart from the host's copy under ``/etc/cloudfall/alerting``, so the
    baseline and the stack never fight over its group.
    """
    return f"/etc/cloudfall/logging/alert-channel-{channel.value}-bot-token"


def channel_receivers(
    inventory: PlatformInventory,
) -> list[tuple[ResourceId, SecretRequirement]]:
    """Return each channel a stack receiver names, with its token requirement."""
    stack = declared_stack(inventory)
    if stack.alerting is None:
        return []
    named = {
        receiver.channel.value: receiver.channel
        for receiver in stack.alerting.receivers
        if receiver.channel is not None
    }
    found: list[tuple[ResourceId, SecretRequirement]] = []
    for server in requirements_of(inventory):
        if server.server_id != stack.backend.server_id:
            continue
        for requirement in server.requirements:
            spec = requirement.spec
            if (
                requirement.owner.kind is ResourceKind.ALERT_CHANNEL
                and requirement.owner.resource_id.value in named
                and isinstance(spec, SecretRequirement)
            ):
                found.append((named[requirement.owner.resource_id.value], spec))
    return found


def missing_channel_tokens(
    receivers: list[tuple[ResourceId, SecretRequirement]], store: SecretStore
) -> list[MissingInput]:
    """Name each receiver channel token not in the store, as the deploy refuses it.

    The plan's ``missing`` and the refusal's share these names (#282).
    """
    return [
        MissingInput(
            {"name": f"telegram-bot-token of {channel.value}"},
            spec.name,
            RequirementOwner(ResourceKind.ALERT_CHANNEL, channel),
        )
        for channel, spec in receivers
        if not store.holds(spec.reference)
    ]


def channel_token_files(
    inventory: PlatformInventory, store: SecretStore
) -> list[StagedFile]:
    """Stage each receiver channel's token for Alertmanager, or stop first.

    A token not in the store raises ``InputMissingError`` before any server.
    """
    stack = declared_stack(inventory)
    receivers = channel_receivers(inventory)
    missing = missing_channel_tokens(receivers, store)
    if missing:
        raise InputMissingError(tuple(missing))
    return [
        StagedFile(
            stack.backend.server_id,
            DeliveryRole.BACKEND,
            f"alert-channel-{channel.value}",
            alertmanager_token_path(channel),
            store.value(spec.reference),
            "0640",
            force=True,
            group="prometheus",
        )
        for channel, spec in receivers
    ]


def missing_receiver_secrets(
    inventory: PlatformInventory, store: SecretStore
) -> list[MissingInput]:
    """Name each secret of an application's receiver that is not in the store.

    Named ``<secret> of <application>``, the two words of
    ``cloudfall secrets input <secret> --owner Application/<application>``.
    """
    stack = declared_stack(inventory)
    return [
        MissingInput(
            {"name": f"{credential.secret.value} of {credential.application.value}"},
            RequirementName(credential.secret.value),
            RequirementOwner(ResourceKind.APPLICATION, credential.application),
        )
        for credential in receiver_credentials(inventory, stack)
        if not store.holds(credential.reference(stack.environment))
    ]


def require_fine_grained_tokens(
    inventory: PlatformInventory, store: SecretStore
) -> None:
    """Refuse a stored ``tokenSecret`` that is not a fine-grained GitHub token.

    A classic token reaches every repository its owner can, and nothing
    narrows it (S-030, The token). The error names the secret and its
    application, never the value or any part of it.
    """
    stack = declared_stack(inventory)
    for credential in receiver_credentials(inventory, stack):
        if not credential.is_token:
            continue
        value = store.value(credential.reference(stack.environment))
        if not value.startswith(FINE_GRAINED_TOKEN_PREFIX):
            message = (
                f"the stored {credential.secret.value} of application "
                f"{credential.application.value} is not a fine-grained GitHub "
                f"token: it does not start with {FINE_GRAINED_TOKEN_PREFIX}. "
                "Store a fine-grained personal access token limited to the "
                "declared repository, with Issues read and write as its only "
                "repository permission"
            )
            raise LoggingDeployError(ERROR_TOKEN_NOT_FINE_GRAINED, message)


def receiver_credential_files(
    inventory: PlatformInventory, store: SecretStore
) -> list[StagedFile]:
    """Stage each secret the applications' receivers name for the bridge's unit.

    The store is the source of truth, so a file already on the backend is
    replaced, and the role restarts the unit when one changed.
    """
    stack = declared_stack(inventory)
    return [
        StagedFile(
            stack.backend.server_id,
            DeliveryRole.RECEIVERS,
            f"application-receiver-{credential.name}",
            credential.path.value,
            store.value(credential.reference(stack.environment)),
            "0640",
            force=True,
            group=BRIDGE_GROUP,
            credential=True,
        )
        for credential in receiver_credentials(inventory, stack)
    ]


def certificate_requests(
    servers: tuple[ServerRequirements, ...],
) -> dict[str, list[dict[str, str]]]:
    """Return, by server, the certificates whose key and request a host makes."""
    requests: dict[str, list[dict[str, str]]] = {}
    for server, spec in _certificates(servers):
        requests.setdefault(server.value, []).append(
            {
                "name": spec.name.value,
                "keyPath": spec.key_path.value,
                "certificatePath": spec.certificate_path.value,
                "caPath": spec.ca_path.value,
                "commonName": spec.subject_names[0].value.removesuffix("."),
            }
        )
    return requests


def read_requests(
    directory: Path, servers: tuple[ServerRequirements, ...]
) -> dict[tuple[str, str], HeldCertificate]:
    """Read what ``logging-requests.yml`` wrote: one JSON file per certificate.

    ``ca`` is the CA file's content, absent when the host has no such file;
    a value that is not a string is refused.
    """
    held: dict[tuple[str, str], HeldCertificate] = {}
    for server, spec in _certificates(servers):
        source = directory / server.value / f"{spec.name.value}.json"
        if not source.is_file():
            message = (
                f"{server.value} wrote no signing request for {spec.name.value}; "
                f"expected {source}"
            )
            raise LoggingDeployError(ERROR_REQUEST_MISSING, message)
        message = f"{source} is not a signing request report"
        try:
            content = json.loads(source.read_text(encoding="utf-8"))
        except (ValueError, RecursionError) as error:
            # ValueError: not UTF-8, not JSON, or an integer past the digit limit
            # RecursionError: nesting too deep to decode
            raise LoggingDeployError(ERROR_REQUEST_MISSING, message) from error
        if not isinstance(content, dict):
            raise LoggingDeployError(ERROR_REQUEST_MISSING, message)
        request = content.get("request")
        certificate = content.get("certificate")
        ca = content.get("ca")
        if (
            not isinstance(request, str)
            or not (certificate is None or isinstance(certificate, str))
            or ("ca" in content and not isinstance(ca, str))
        ):
            raise LoggingDeployError(ERROR_REQUEST_MISSING, message)
        held[(server.value, spec.name.value)] = HeldCertificate(
            request, certificate, ca
        )
    return held


def certificate_files(
    servers: tuple[ServerRequirements, ...],
    held: dict[tuple[str, str], HeldCertificate],
    ca: ProjectCa,
    now: dt.datetime,
) -> tuple[list[StagedFile], list[CertificateOutcome]]:
    """Sign the missing and due certificates; stage each with the CA beside it.

    A ``met`` certificate and a ``foreign`` one (another CA's, provided by
    hand) are left as they are, and so is the CA file next to them. Raises
    ``LoggingDeployError`` before signing anything when a kept gateway's
    client CA file would refuse a collector certificate signed now.
    """
    judged = [
        (
            server,
            spec,
            ca.state(held[(server.value, spec.name.value)].certificate, spec, now),
        )
        for server, spec in _certificates(servers)
    ]
    require_gateway_trust(judged, held, ca)
    files: list[StagedFile] = []
    outcomes: list[CertificateOutcome] = []
    for server, spec, state in judged:
        report = held[(server.value, spec.name.value)]
        outcomes.append(CertificateOutcome(server, spec.name.value, state))
        if state not in _SIGNED_NOW:
            continue
        role = (
            DeliveryRole.BACKEND
            if spec.usage is CertificateUsage.SERVER
            else DeliveryRole.COLLECTOR
        )
        files.append(
            StagedFile(
                server,
                role,
                spec.name.value,
                spec.certificate_path.value,
                ca.sign(report.request, spec, now),
                _PUBLIC_MODE,
                force=True,
            )
        )
        files.append(
            StagedFile(
                server,
                role,
                f"{spec.name.value}-ca",
                spec.ca_path.value,
                ca.certificate_pem,
                _PUBLIC_MODE,
                force=True,
            )
        )
    return files, outcomes


def require_gateway_trust(
    judged: list[tuple[ResourceId, CertificateRequirement, CertificateState]],
    held: dict[tuple[str, str], HeldCertificate],
    ca: ProjectCa,
) -> None:
    """Refuse a kept gateway whose client CA file does not trust the project CA.

    Only when a collector certificate is signed now: the gateway would refuse
    it after a deploy that reported success (#797). A gateway certificate
    signed now brings the project CA as its client CA file, and a gateway
    with no collector to sign has nothing new to trust. The client CA file is
    the operator's, so it is never written; an absent one trusts nothing.
    """
    collectors = sorted(
        server.value
        for server, spec, state in judged
        if spec.name == COLLECTOR_CERTIFICATE and state in _SIGNED_NOW
    )
    if not collectors:
        return
    for server, spec, state in judged:
        if spec.name != GATEWAY_CERTIFICATE or state in _SIGNED_NOW:
            continue
        bundle = held[(server.value, spec.name.value)].ca
        if bundle is not None and ca.trusted_by(bundle):
            continue
        found = "is absent" if bundle is None else "does not hold it"
        message = (
            f"{server.value} keeps its hand-provided logging gateway certificate, "
            f"and its client CA file {spec.ca_path.value} {found}, so the gateway "
            f"would refuse the collector certificates the project CA signs now "
            f"for {', '.join(collectors)}. No file was copied to any host. Add "
            "the project CA "
            f"(subject {ca.subject}, SHA-256 fingerprint {ca.fingerprint}) to "
            f"{spec.ca_path.value} on {server.value}, keeping the CAs already "
            f"there, then deploy again; `{ca_certificate_command(ca.environment)}` "
            "prints it"
        )
        raise LoggingDeployError(ERROR_GATEWAY_CLIENT_CA_UNTRUSTED, message)


@contextmanager
def staged_files(
    files: list[StagedFile],
) -> Iterator[tuple[dict[str, object], tuple[DeliveredFile, ...]]]:
    """Stage each file in a private temp dir; yield the extra vars and the hashes.

    Contents pass through memory and the temp dir only; the directory is
    removed when the block ends.
    """
    with tempfile.TemporaryDirectory(prefix="cloudfall-logging-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        delivered: dict[str, list[dict[str, object]]] = {}
        hashes: list[DeliveredFile] = []
        for index, item in enumerate(files):
            source = root / f"{index}-{item.server.value}-{item.name}"
            descriptor = os.open(
                source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _STAGED_MODE
            )
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(item.content)
            delivered.setdefault(item.server.value, []).append(
                {
                    "role": item.role.value,
                    "path": item.path,
                    "source": str(source),
                    "mode": item.mode,
                    "force": item.force,
                    **({} if item.group is None else {"group": item.group}),
                }
            )
            hashes.append(
                DeliveredFile(
                    item.server,
                    item.name,
                    item.path,
                    None
                    if item.credential
                    else Sha256Digest(
                        hashlib.sha256(item.content.encode("utf-8")).hexdigest()
                    ),
                    item.force,
                )
            )
        yield {DELIVERED_FILES_VARIABLE: delivered}, tuple(hashes)


def _certificates(
    servers: tuple[ServerRequirements, ...],
) -> list[tuple[ResourceId, CertificateRequirement]]:
    return [
        (server.server_id, requirement.spec)
        for server in servers
        for requirement in server.requirements
        if isinstance(requirement.spec, CertificateRequirement)
    ]


def _secrets(servers: tuple[ServerRequirements, ...]) -> list[SecretRequirement]:
    return [
        requirement.spec
        for server in servers
        for requirement in server.requirements
        if isinstance(requirement.spec, SecretRequirement)
    ]
