"""Build the ``ansible-playbook`` command line the SDK runs.

Lifecycle, observe and decision runs each start ``ansible-playbook``; they
find it and lay out its flags here, in one order. What differs per caller
stays with the caller: its error when the binary is missing, its
environment and its own checks.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

ANSIBLE_PLAYBOOK = "ansible-playbook"
"""The binary every SDK playbook run starts."""


def find_ansible_playbook() -> str | None:
    """Return the ``ansible-playbook`` binary on PATH, or ``None`` without one."""
    return shutil.which(ANSIBLE_PLAYBOOK)


@dataclass(frozen=True, slots=True)
class PlaybookCommand:
    """One ``ansible-playbook`` invocation, rendered as its argv."""

    binary: str
    playbook: Path
    inventories: tuple[Path, ...] = ()
    limit: str | None = None
    extra_vars: Mapping[str, object] | None = None
    """Passed as sorted JSON; ``None`` leaves ``--extra-vars`` out."""

    check: bool = False
    diff: bool = False

    def __post_init__(self) -> None:
        """Refuse a command with no binary to start."""
        if not self.binary:
            message = "a playbook command needs the ansible-playbook binary"
            raise ValueError(message)

    @property
    def argv(self) -> tuple[str, ...]:
        """Return the command line, flags in a fixed order."""
        argv = [self.binary]
        if self.check:
            argv.append("--check")
        if self.diff:
            argv.append("--diff")
        for inventory in self.inventories:
            argv.extend(("--inventory", str(inventory)))
        if self.limit is not None:
            argv.extend(("--limit", self.limit))
        if self.extra_vars is not None:
            rendered = json.dumps(dict(self.extra_vars), sort_keys=True)
            argv.extend(("--extra-vars", rendered))
        argv.append(str(self.playbook))
        return tuple(argv)
