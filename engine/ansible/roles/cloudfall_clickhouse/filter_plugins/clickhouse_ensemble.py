"""Read and grow a ClickHouse pair's Keeper ensemble on the controller (S-022).

The running ensemble's configuration is what Keeper itself keeps at
``/keeper/config``, one ``server.<id>=<host>:<port>;<role>;<priority>`` line
per voter, which the home reads as ``cloudfall``. A voter the ensemble does
not hold yet is added to the configuration of every voter it holds before it
starts, so it never starts with a majority of its own: the ensemble is the
voters it holds, and the server that converges.

Ansible loads this file itself; it imports nothing from the SDK.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable

_MEMBER = re.compile(
    r"^server\.(?P<id>[1-9][0-9]{0,2})=[^\s;=]+:[0-9]{1,5};(participant|learner);[0-9]+$"
)


class EnsembleError(ValueError):
    """What Keeper answered is not an ensemble this role reads or grows."""


def keeper_members(answer: str) -> list[int]:
    """Return the Keeper ids of the running ensemble, from ``/keeper/config``.

    ``answer`` is ``clickhouse-client``'s ``JSONEachRow`` output of the
    node's ``value``: exactly one row. Any other answer stops the run.
    """
    rows = [line for line in answer.splitlines() if line.strip()]
    if len(rows) != 1:
        message = (
            f"Keeper answered {len(rows)} rows for /keeper/config, not one: the "
            "ensemble's configuration can't be read"
        )
        raise EnsembleError(message)
    try:
        row = json.loads(rows[0])
    except json.JSONDecodeError as error:
        message = "Keeper's answer for /keeper/config is not JSON"
        raise EnsembleError(message) from error
    value = row.get("value") if isinstance(row, dict) else None
    if not isinstance(value, str):
        message = "Keeper's answer for /keeper/config holds no value"
        raise EnsembleError(message)
    members: list[int] = []
    for line in value.splitlines():
        if not line.strip():
            continue
        match = _MEMBER.match(line.strip())
        if match is None:
            message = f"a line of /keeper/config is not a voter: {line.strip()!r}"
            raise EnsembleError(message)
        members.append(int(match["id"]))
    if not members or len(set(members)) != len(members):
        message = "/keeper/config names no voter, or one twice"
        raise EnsembleError(message)
    return sorted(members)


def keeper_ensemble(
    voters: list[dict[str, object]], members: list[int], server: str
) -> list[dict[str, object]]:
    """Return the voters of ``server``'s Keeper configuration, in Keeper id order.

    ``voters`` are the declared ones (``id``, ``server``, ``address``,
    ``replica``); ``members`` the ids the running ensemble holds, none for a
    service whose first voter starts now. A member the declaration no longer
    names stops the run: replacing a voter is a later release's (#577).
    """
    declared = {cast("int", voter["id"]): voter for voter in voters}
    if not any(voter["server"] == server for voter in voters):
        message = f"{server} is no declared Keeper voter"
        raise EnsembleError(message)
    undeclared = sorted(set(members) - set(declared))
    if undeclared:
        message = (
            f"the running Keeper ensemble holds voters {undeclared}, which "
            "keeper.servers no longer names; replacing a voter is not converged "
            "by this release. Nothing changed"
        )
        raise EnsembleError(message)
    return [
        voter
        for voter_id, voter in sorted(declared.items())
        if voter_id in members or voter["server"] == server
    ]


class FilterModule:
    """The role's ensemble filters."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Name the filters for Ansible."""
        return {
            "cloudfall_clickhouse_keeper_members": keeper_members,
            "cloudfall_clickhouse_keeper_ensemble": keeper_ensemble,
        }
