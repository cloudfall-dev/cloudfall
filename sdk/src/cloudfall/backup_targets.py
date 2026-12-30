"""Backup targets (S-026): each copying server's login key, stored before a converge.

A service whose ``backup.offHost`` names a ``BackupTarget`` makes the
target's login key an input secret of its server. The services converge
stops before any change when one is not in the project's store, naming the
``secrets input`` call that supplies it. Whether a key is stored is read
from the store's key names, so nothing is decrypted to find out.

``services.yml`` then gets each copying server's targets in the rendered
inventory (address, path and pinned host key, never the key), and each
target's stored key staged in a ``0600`` file outside the project, by path.
"""

from __future__ import annotations

import os
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from cloudfall.domain import ServiceKind
from cloudfall.lifecycle_error import LifecycleError
from cloudfall.logging_deploy import MissingInput, input_commands
from cloudfall.requirements import (
    BACKUP_TARGET_KEY_NAME,
    SecretRequirement,
    backup_target_key_requirements,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from cloudfall.domain import ResourceId
    from cloudfall.inventory import (
        BackupTargetInventory,
        PlatformInventory,
        ServerInventory,
    )
    from cloudfall.secret_store import SecretStore

ERROR_INPUT_REQUIRED = "INPUT_REQUIRED"
"""The code an agent branches on: a person must supply a secret first."""
BACKUP_TARGETS_VARIABLE = "cloudfall_backup_targets"
"""The host variable of the targets a server's services copy to, by target id."""
TARGET_KEYS_VARIABLE = "cloudfall_services_backup_target_keys"
"""``services.yml``'s variable: server id, then target id, to a staged key file."""
BACKUP_USERS: dict[ServiceKind, str] = {
    ServiceKind.POSTGRESQL: "postgres",
    ServiceKind.REDIS: "redis",
    ServiceKind.MARIADB: "root",
    ServiceKind.RABBITMQ: "root",
}
"""The user each kind's backup unit runs as, who reads its own copy of the key."""
_STAGED_MODE = 0o600


def backup_targets_for_server(
    server: ServerInventory, inventory: PlatformInventory
) -> dict[str, dict[str, object]]:
    """Return each target the server's own services copy to, by target id.

    Each carries the SFTP login's address, directory and pinned host key,
    and ``services``: each copying service's id to the user its backup unit
    runs as. The key is never part of it.
    """
    targets = {target.resource_id: target for target in inventory.backup_targets}
    found: dict[str, dict[str, object]] = {}
    for service in inventory.services:
        off_host = service.backup.off_host if service.backup is not None else None
        if off_host is None or service.server_id != server.resource_id:
            continue
        target = targets[off_host.target]
        entry = found.setdefault(target.resource_id.value, _target_entry(target))
        services = entry["services"]
        if not isinstance(services, dict):
            message = "a target entry's services are not a mapping"
            raise TypeError(message)
        services[service.resource_id.value] = BACKUP_USERS[service.service_kind]
    return found


def _target_entry(target: BackupTargetInventory) -> dict[str, object]:
    entry: dict[str, object] = {
        "host": target.host.value,
        "port": target.port.value,
        "user": target.user.value,
        "path": target.path.value,
        "hostKey": target.host_key.value,
        "services": {},
    }
    if target.quota_gb is not None:
        entry["quotaGb"] = target.quota_gb.value
    return entry


@dataclass(frozen=True, slots=True)
class TargetKey:
    """One copying server's login key of one target, as the store keeps it."""

    server: ResourceId
    target: ResourceId
    value: str = field(repr=False)
    """The key base64-encoded on one line (#912); never in a repr or message."""


def target_keys(
    inventory: PlatformInventory, store: SecretStore
) -> tuple[TargetKey, ...]:
    """Decrypt the key of each target a server copies to, once per server."""
    found: list[TargetKey] = []
    for server, requirement in backup_target_key_requirements(inventory):
        spec = requirement.spec
        if not isinstance(spec, SecretRequirement):
            message = "a backup target's key requirement is not a secret"
            raise TypeError(message)
        found.append(
            TargetKey(
                server, requirement.owner.resource_id, store.value(spec.reference)
            )
        )
    return tuple(found)


@contextmanager
def staged_target_keys(keys: tuple[TargetKey, ...]) -> Iterator[dict[str, object]]:
    """Stage each key in a ``0600`` file; yield ``services.yml``'s extra vars.

    The file holds the value as stored, the key base64-encoded on one line;
    the ``cloudfall_backup_copy`` role decodes it where it writes the key on
    the host. Only the path crosses the command line, and the files are
    removed when the run ends, passed or failed. No key yields no variable,
    leaving the run as it was.
    """
    if not keys:
        yield {}
        return
    with tempfile.TemporaryDirectory(prefix="cloudfall-backup-targets-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        staged: dict[str, dict[str, str]] = {}
        for key in keys:
            source = root / f"{key.server.value}-{key.target.value}"
            descriptor = os.open(
                source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _STAGED_MODE
            )
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(key.value)
            staged.setdefault(key.server.value, {})[key.target.value] = str(source)
        yield {TARGET_KEYS_VARIABLE: staged}


def require_target_keys(inventory: PlatformInventory, store: SecretStore) -> None:
    """Stop before any change when a copying server's target key is not stored."""
    missing: dict[str, MissingInput] = {}
    for _, requirement in backup_target_key_requirements(inventory):
        spec = requirement.spec
        if not isinstance(spec, SecretRequirement) or store.holds(spec.reference):
            continue
        target = requirement.owner.resource_id.value
        missing.setdefault(
            target,
            MissingInput({"name": target}, BACKUP_TARGET_KEY_NAME, requirement.owner),
        )
    if not missing:
        return
    names = sorted(missing)
    raise LifecycleError(
        ERROR_INPUT_REQUIRED,
        (
            f"the login key of backup target(s) {', '.join(names)} is not in the "
            "secret store; a person supplies it with `cloudfall secrets input "
            f"{BACKUP_TARGET_KEY_NAME.value} --owner BackupTarget/<target>`"
        ),
        {
            "missing": names,
            "inputs": input_commands(tuple(missing[name] for name in names)),
        },
    )
