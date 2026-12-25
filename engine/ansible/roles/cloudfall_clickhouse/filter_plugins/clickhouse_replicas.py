"""Plan which replica registrations a ClickHouse pair removes from Keeper (S-022).

A replica of a ``Replicated`` database is registered in Keeper for the
database and for each of its replicated tables; the other replica reads the
registrations, and whether Keeper sees each as active, from
``system.clusters`` and ``system.replicas``, one JSON row a line. Removing a
registration is the only way a server named instead of a lost one, or a
declared replica whose volume came back empty, takes its place; removing the
wrong one would cut a live replica off its data, so:

- a registration that Keeper sees as active, or whose state it does not
  report, is never removed
- a server that is no longer declared loses its registrations on the home
  (S-022-15)
- a declared replica loses its own only when it lacks a declared database
  and holds no table at all: an empty volume. One that holds any table is
  never emptied and never re-registered; the converge stops (S-022-16)

Ansible loads this file itself; it imports nothing from the SDK.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,62}$")
_SERVER = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")


class RegistrationError(ValueError):
    """What the server answered is not a registration this plan reads."""


def _lines(answer: object, what: str) -> list[dict[str, object]]:
    if not isinstance(answer, list):
        message = f"the {what} were not read"
        raise RegistrationError(message)
    rows: list[dict[str, object]] = []
    for line in answer:
        if not isinstance(line, str):
            message = f"a row of the {what} is not text"
            raise RegistrationError(message)
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            message = f"a row of the {what} is not JSON"
            raise RegistrationError(message) from error
        if not isinstance(row, dict):
            message = f"a row of the {what} is not an object"
            raise RegistrationError(message)
        rows.append(row)
    return rows


def _match(pattern: re.Pattern[str], value: object, what: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        message = f"{what} {value!r} is not a name this plan reads"
        raise RegistrationError(message)
    return value


def _active(value: object) -> bool | None:
    """Return Keeper's view of a registration: active, inactive, or not reported."""
    if value is None:
        return None
    if isinstance(value, bool) or value not in (0, 1):
        message = f"a replica's state {value!r} is neither 0, 1 nor null"
        raise RegistrationError(message)
    return value == 1


def registrations(databases: list[str], tables: list[str]) -> list[dict[str, object]]:
    """Return each replica registration the other replica reads from Keeper.

    ``databases`` are the lines of ``system.clusters`` (``cluster``,
    ``database_shard_name``, ``database_replica_name``, ``is_active``) for
    the declared databases; ``tables`` the lines of ``system.replicas``
    (``database``, ``table``, ``replica_is_active``). Each answer has
    ``database``, ``table`` (null for the database), ``shard`` (the
    database's only), ``replica`` and ``active`` (null when not reported).
    """
    found: list[dict[str, object]] = [
        {
            "database": _match(_NAME, row.get("cluster"), "a database"),
            "table": None,
            "shard": _match(_SERVER, row.get("database_shard_name"), "a shard"),
            "replica": _match(_SERVER, row.get("database_replica_name"), "a replica"),
            "active": _active(row.get("is_active")),
        }
        for row in _lines(databases, "database replicas")
    ]
    for row in _lines(tables, "table replicas"):
        states = row.get("replica_is_active")
        if not isinstance(states, dict):
            message = "a table's replica_is_active is not a map"
            raise RegistrationError(message)
        database = _match(_NAME, row.get("database"), "a database")
        table = _match(_NAME, row.get("table"), "a table")
        found.extend(
            {
                "database": database,
                "table": table,
                "shard": None,
                "replica": _match(_SERVER, replica, "a replica"),
                "active": _active(state),
            }
            for replica, state in sorted(states.items())
        )
    return found


def _drops(found: Iterable[dict[str, object]]) -> list[str]:
    """Return what removes each registration: the tables' first, then the database's."""
    rows = list(found)
    tables = sorted(
        {
            (str(row["database"]), str(row["replica"]))
            for row in rows
            if row["table"] is not None
        }
    )
    databases = sorted(
        {
            (str(row["database"]), str(row["shard"]), str(row["replica"]))
            for row in rows
            if row["table"] is None
        }
    )
    return [
        f"SYSTEM DROP REPLICA '{replica}' FROM DATABASE {database}"
        for database, replica in tables
    ] + [
        f"SYSTEM DROP DATABASE REPLICA '{replica}' FROM SHARD '{shard}' "
        f"FROM DATABASE {database}"
        for database, shard, replica in databases
    ]


def undeclared_drops(found: list[dict[str, object]], replicas: list[str]) -> list[str]:
    """Return what removes the registrations of servers that are no longer declared.

    ``found`` comes from :func:`registrations`, ``replicas`` are the declared
    ones. A registration Keeper sees as active, or whose state it does not
    report, is kept, and so is every declared replica's (S-022-15).
    """
    declared = {_match(_SERVER, item, "a declared replica") for item in replicas}
    return _drops(
        row
        for row in found
        if row["replica"] not in declared and row["active"] is False
    )


def rejoin_plan(
    found: list[dict[str, object]], local: dict[str, object]
) -> dict[str, object]:
    """Return what lets a declared replica that came back empty join again.

    ``found`` comes from :func:`registrations`, read on the other replica;
    ``local`` holds ``server``, the declared ``databases`` (names), and this
    replica's own ``databaseLines`` and ``tableLines`` (``system.databases``
    and ``system.tables`` outside ClickHouse's own databases). The answer:
    ``drop``, the statements the other replica runs, and ``refused``, why
    the converge stops with nothing dropped.

    A replica that lacks a declared database while Keeper still registers it
    there came back with a new volume: its registrations go when it holds no
    table at all and Keeper sees none of them as active. One that holds any
    table is never emptied and never re-registered (S-022-16).
    """
    server = _match(_SERVER, local["server"], "the server")
    declared = [
        _match(_NAME, item, "a declared database")
        for item in cast("list[object]", local["databases"])
    ]
    present = {
        _match(_NAME, row.get("name"), "a database")
        for row in _lines(local["databaseLines"], "replica's databases")
    }
    held = sorted(
        f"{row.get('database')}.{row.get('name')}"
        for row in _lines(local["tableLines"], "replica's tables")
    )
    missing = [name for name in declared if name not in present]
    own = [
        row for row in found if row["replica"] == server and row["database"] in missing
    ]
    if not own:
        return {"drop": [], "refused": []}
    databases = ", ".join(sorted({str(row["database"]) for row in own}))
    refused: list[str] = []
    if held:
        refused.append(
            f"{server} lacks database {databases}, which Keeper still registers "
            f"it in, and holds tables ({', '.join(held)}): a replica that holds "
            "a table is never emptied and never registered again, so it can't "
            "attach. Move those tables away, or recreate its volume empty, and "
            "converge again. No table was dropped"
        )
    if any(row["active"] is not True and row["active"] is not False for row in own):
        refused.append(
            f"Keeper does not report whether the registration of {server} in "
            f"{databases} is active, and an active one is never removed. No table "
            "was dropped"
        )
    elif any(row["active"] for row in own):
        refused.append(
            f"Keeper sees the registration of {server} in {databases} as active, "
            "while its server lacks the database: another server answers under "
            "its name, and an active registration is never removed. No table was "
            "dropped"
        )
    if refused:
        return {"drop": [], "refused": refused}
    return {"drop": _drops(own), "refused": []}


class FilterModule:
    """The role's replica registration filters."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Name the filters for Ansible."""
        return {
            "cloudfall_clickhouse_registrations": registrations,
            "cloudfall_clickhouse_undeclared_drops": undeclared_drops,
            "cloudfall_clickhouse_rejoin_plan": rejoin_plan,
        }
