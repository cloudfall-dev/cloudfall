"""Read and grow a ClickHouse pair's Keeper ensemble on the controller (S-022).

The running ensemble's configuration is what Keeper itself keeps at
``/keeper/config``, one ``server.<id>=<host>:<port>;<role>;<priority>`` line
per voter, which Keeper's own client reads on the home: ``system.zookeeper``
never lists the node. A voter the ensemble does
not hold yet is added to the configuration of every voter it holds before it
starts, so it never starts with a majority of its own: the ensemble is the
voters it holds, and the server that converges.

A voter keeps the id the running ensemble holds it under, found by its
address, wherever ``keeper.servers`` names it now: two voters never take one
id. Keeper ignores a configuration that moves a voter to another address, and
a service of one replica runs its only voter on loopback, so growing it moves
that voter once, by itself, before another joins (``moves``).

Ansible loads this file itself; it imports nothing from the SDK.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable

_MEMBER = re.compile(
    r"^server\.(?P<id>[1-9][0-9]{0,2})=(?P<host>[^\s;=]+):[0-9]{1,5};"
    r"(participant|learner);[0-9]+$"
)
LOOPBACK = "127.0.0.1"
"""Where the only voter of a one-replica service runs Raft."""


class EnsembleError(ValueError):
    """What Keeper answered is not an ensemble this role reads or grows."""


def keeper_running(answer: str) -> list[dict[str, object]]:
    """Return each voter of the running ensemble, ``id`` and ``address``, by id.

    ``answer`` is what Keeper's own client prints for ``get /keeper/config``,
    one voter a line. Any other answer stops the run.
    """
    members: list[dict[str, object]] = []
    for line in answer.splitlines():
        if not line.strip():
            continue
        match = _MEMBER.match(line.strip())
        if match is None:
            message = f"a line of /keeper/config is not a voter: {line.strip()!r}"
            raise EnsembleError(message)
        members.append({"id": int(match["id"]), "address": match["host"]})
    ids = {member["id"] for member in members}
    addresses = {member["address"] for member in members}
    if not members or len(ids) != len(members) or len(addresses) != len(members):
        message = "/keeper/config names no voter, or one id or address twice"
        raise EnsembleError(message)
    return sorted(members, key=lambda member: cast("int", member["id"]))


def _resolved(
    voters: list[dict[str, object]], running: list[dict[str, object]]
) -> list[dict[str, object]]:
    """Return the declared voters, each with the Keeper id it has or will have.

    A voter the running ensemble holds keeps its id, found by its address. A
    voter it does not hold takes its place in ``keeper.servers`` when no voter
    has that id, and otherwise the lowest id nobody has. Every server of the
    service decides the same from the same running ensemble.
    """
    held = {str(member["address"]): cast("int", member["id"]) for member in running}
    addresses = [str(voter["address"]) for voter in voters]
    if len(set(addresses)) != len(addresses):
        message = "two declared Keeper voters have one address. Nothing changed"
        raise EnsembleError(message)
    ids = {address: held[address] for address in addresses if address in held}
    taken = set(held.values())
    for voter in voters:
        address, place = str(voter["address"]), cast("int", voter["id"])
        if address not in ids and place not in taken:
            ids[address] = place
            taken.add(place)
    for address in addresses:
        if address not in ids:
            ids[address] = min(set(range(1, len(taken) + 2)) - taken)
            taken.add(ids[address])
    return [{**voter, "id": ids[str(voter["address"])]} for voter in voters]


def keeper_plan(
    voters: list[dict[str, object]],
    running: list[dict[str, object]],
    server: str,
    home: str,
) -> dict[str, object]:
    """Return ``server``'s Keeper id and configuration for its converge.

    ``voters`` are the declared ones, as rendered (``id``, their place in
    ``keeper.servers``, ``server``, ``address``, ``replica``); ``running`` the
    running ensemble from :func:`keeper_running`, none for a service whose
    first voter starts now; ``home`` the server whose voter started it. The
    answer:

    - ``id``: the Keeper id of ``server``
    - ``voters``: the voters of its configuration, by id: the declared ones
      the ensemble holds, and ``server``
    - ``held``: whether the ensemble holds ``server`` already
    - ``moves``: whether ``server`` is the home of a service that ran one
      replica, whose only voter leaves loopback for the server's address now

    A voter the declaration no longer names stops the run: replacing one is a
    later release's (#577). So does a server that would join while the only
    voter is still on loopback, where no other server reaches it.
    """
    if not any(voter["server"] == server for voter in voters):
        message = f"{server} is no declared Keeper voter"
        raise EnsembleError(message)
    (home_voter,) = (voter for voter in voters if voter["server"] == home)
    moves = [member["address"] for member in running] == [LOOPBACK]
    if moves:
        if server != home:
            message = (
                f"the only Keeper voter still runs on loopback of the home {home}, "
                f"where {server} can't reach it; converge {home} first. Nothing "
                "changed"
            )
            raise EnsembleError(message)
        running = [{**running[0], "address": home_voter["address"]}]
    declared = {voter["address"] for voter in voters}
    undeclared = [
        f"{member['id']} ({member['address']})"
        for member in running
        if member["address"] not in declared
    ]
    if undeclared:
        message = (
            f"the running Keeper ensemble holds voters {', '.join(undeclared)}, "
            "which keeper.servers no longer names; replacing a voter is not "
            "converged by this release. Nothing changed"
        )
        raise EnsembleError(message)
    held = {member["id"] for member in running}
    resolved = _resolved(voters, running)
    (own,) = (voter for voter in resolved if voter["server"] == server)
    return {
        "id": own["id"],
        "voters": sorted(
            (voter for voter in resolved if voter["id"] in held or voter is own),
            key=lambda voter: cast("int", voter["id"]),
        ),
        "held": own["id"] in held,
        "moves": moves,
    }


def keeper_holds(answer: str, voter: dict[str, object]) -> bool:
    """Return whether the running ensemble holds ``voter``, at its own address.

    The id alone does not tell: a voter Keeper still holds on loopback is out
    of every other server's reach.
    """
    return {"id": voter["id"], "address": voter["address"]} in keeper_running(answer)


class FilterModule:
    """The role's ensemble filters."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Name the filters for Ansible."""
        return {
            "cloudfall_clickhouse_keeper_running": keeper_running,
            "cloudfall_clickhouse_keeper_plan": keeper_plan,
            "cloudfall_clickhouse_keeper_holds": keeper_holds,
        }
