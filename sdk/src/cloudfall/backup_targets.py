"""Backup targets (S-026): each copying server's login key, stored before a converge.

A service whose ``backup.offHost`` names a ``BackupTarget`` makes the
target's login key an input secret of its server. The services converge
stops before any change when one is not in the project's store, naming the
``secrets input`` call that supplies it. Whether a key is stored is read
from the store's key names, so nothing is decrypted to find out.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cloudfall.lifecycle_error import LifecycleError
from cloudfall.logging_deploy import MissingInput, input_commands
from cloudfall.requirements import (
    BACKUP_TARGET_KEY_NAME,
    SecretRequirement,
    backup_target_key_requirements,
)

if TYPE_CHECKING:
    from cloudfall.inventory import PlatformInventory
    from cloudfall.secret_store import SecretStore

ERROR_INPUT_REQUIRED = "INPUT_REQUIRED"
"""The code an agent branches on: a person must supply a secret first."""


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
