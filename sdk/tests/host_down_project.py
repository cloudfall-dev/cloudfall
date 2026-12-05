"""The example project with a host alert on its stack (S-030).

The examples place ``crm`` on ``h1`` and ``h2``, both collector servers of
the stack. ``host_down_project`` declares ``alerting.hostDown`` and adds
``billing`` and ``shop``, each with one component on ``h2`` only, so ``h2``
is the only server of two applications and ``crm`` also runs on a second.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from examples_project import copy_examples, without_telemetry
from receivers_project import (
    BRIDGE,
    RECEIVERS,
    add_application,
    declare_in_alerting,
    declare_receivers,
    replace_in,
)

if TYPE_CHECKING:
    from pathlib import Path

AFTER_SECONDS = 300
HOST_DOWN_DEFAULT = "    hostDown: {}\n"
"""The block with no ``afterSeconds``: the delay is the default, 120."""
ONLY_ON_H2 = ("billing", "shop")
"""The applications whose one component runs on ``h2`` and nowhere else."""


def host_down_block(after_seconds: int = AFTER_SECONDS) -> str:
    """Return ``alerting.hostDown`` with a declared delay."""
    return f"    hostDown:\n      afterSeconds: {after_seconds}\n"


def host_down_project(
    destination: Path,
    *,
    host_down: str | None = None,
    bridge: bool = False,
) -> Path:
    """Copy the examples; add two applications on ``h2`` and the host alert.

    ``host_down`` is the block to declare, ``host_down_block()`` when none is
    given; ``bridge`` also declares the receivers bridge and gives ``crm``
    and ``billing`` receivers, so Alertmanager routes to both.
    """
    project = copy_examples(destination)
    for application in ONLY_ON_H2:
        add_application(
            project,
            application,
            RECEIVERS.replace("acme/crm", f"acme/{application}")
            if bridge and application == "billing"
            else "",
        )
    if bridge:
        declare_receivers(project, "crm", RECEIVERS)
        declare_in_alerting(project, BRIDGE)
    declare_in_alerting(project, host_down_block() if host_down is None else host_down)
    return project


def without_host_down(project: Path, block: str | None = None) -> None:
    """Take the declared ``hostDown`` block out of the stack again."""
    replace_in(
        project / "logging-stacks" / "operations.yaml",
        host_down_block() if block is None else block,
        "",
    )


def collect_h1_only(project: Path) -> None:
    """Take ``h2`` out of the stack's collector servers and its file source.

    The example's ``crm`` declares telemetry (S-029) on ``crm-backend``, which
    runs on ``h2`` too, and validation refuses telemetry on a server no stack
    collects (``telemetry_server_not_collected``). So the telemetry goes with
    the server: ``crm`` still runs on ``h1`` and ``h2``, ``billing`` and
    ``shop`` on ``h2`` only, and none of them declares telemetry.
    """
    without_telemetry(project)
    stack = project / "logging-stacks" / "operations.yaml"
    replace_in(
        stack,
        "  collectors:\n    servers:\n      - h1\n      - h2\n",
        "  collectors:\n    servers:\n      - h1\n",
    )
    replace_in(
        stack,
        "        servers:\n          - h1\n          - h2\n",
        "        servers:\n          - h1\n",
    )
