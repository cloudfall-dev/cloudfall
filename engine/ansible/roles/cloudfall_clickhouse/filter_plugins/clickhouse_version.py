"""Decide a ClickHouse version change on the controller (S-022, Supported versions).

A change of ``version`` inside a series, or to the next accepted series, is a
rolling change. ClickHouse promises no way back once a feature of a newer
version was used, so an older version than one a server has installed is
refused, and so is a series that is neither the one a server has installed
nor the next accepted one: the series before it, or one past the next. A
series Cloudfall no longer installs still counts as one between two others, so
dropping it never turns a skip into a single step.

Ansible loads this file itself; it imports nothing from the SDK.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable

_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)$")
_SERIES = re.compile(r"^(\d+)\.(\d+)$")
_INSTALLED = "installed|"
# How the kernel links a process's executable once its file was replaced
_REPLACED = " (deleted)"
REPLACED_BUILD = "a build replaced since it started"


class VersionReadError(ValueError):
    """A version, a series or a package read this filter does not read."""


def _parts(version: str) -> tuple[int, int, int, int]:
    """Return ``X.Y.Z.N`` of a ClickHouse build, as numbers."""
    match = _VERSION.match(version)
    if match is None:
        message = f"{version!r} is not a ClickHouse version X.Y.Z.N"
        raise VersionReadError(message)
    return int(match[1]), int(match[2]), int(match[3]), int(match[4])


def _series(label: str) -> tuple[int, int]:
    match = _SERIES.match(label)
    if match is None:
        message = f"{label!r} is not a ClickHouse series X.Y"
        raise VersionReadError(message)
    return int(match[1]), int(match[2])


def _label(series: tuple[int, int]) -> str:
    return f"{series[0]}.{series[1]}"


def version_refusal(
    installed: list[str], declared: str, accepted: list[str], retired: list[str]
) -> str:
    """Return why ``declared`` can't replace each ``installed``; empty when it can.

    ``installed`` holds the version each server has installed (empty strings
    are servers with none), ``accepted`` the series the role installs, and
    ``retired`` the ones it no longer does. The next series of an installed
    one is the lowest of both above it, and a change to it needs it accepted.
    """
    target = _parts(declared)
    dropped = {_series(item) for item in retired}
    series = sorted({_series(item) for item in accepted} | dropped)
    for item in installed:
        if not item:
            continue
        current = _parts(item)
        if target < current:
            return (
                f"{declared} is older than the {item} a server of the service "
                "has installed, and ClickHouse promises no way back to an older "
                "version"
            )
        following = [found for found in series if found > current[:2]]
        allowed = {current[:2], *following[:1]}
        if target[:2] not in allowed:
            if following and following[0] in dropped:
                return (
                    f"{declared} is not of series {_label(current[:2])}, which a "
                    "server of the service has installed, and series "
                    f"{_label(following[0])} between them is one Cloudfall no "
                    "longer installs: change to it with an earlier Cloudfall "
                    "release first"
                )
            return (
                f"{declared} is not of series {_label(current[:2])}, which a "
                "server of the service has installed, nor of the next accepted "
                f"series{' ' + _label(following[0]) if following else ''}: "
                "change the version one series at a time"
            )
    return ""


def installed_versions(results: list[dict[str, object]]) -> dict[str, str | None]:
    """Return the installed ClickHouse version of each server, by server id.

    ``results`` are the looped ``dpkg-query`` reads of the home, one per
    server (``item``): ``''`` for a server with no package, ``None`` for one
    the read could not reach.
    """
    found: dict[str, str | None] = {}
    for result in results:
        server = result.get("item")
        if not isinstance(server, str) or not server:
            message = "a package read names no server"
            raise VersionReadError(message)
        if result.get("unreachable"):
            found[server] = None
            continue
        stdout = result.get("stdout")
        if result.get("rc") == 0 and isinstance(stdout, str):
            text = stdout.strip()
            if text.startswith(_INSTALLED):
                version = text.removeprefix(_INSTALLED)
                _parts(version)
                found[server] = version
                continue
        found[server] = ""
    return found


def version_due(versions: dict[str, str | None], declared: str) -> bool:
    """Return whether a server of the service has another version installed."""
    _parts(declared)
    return any(version not in ("", None, declared) for version in versions.values())


def running_builds(
    results: list[dict[str, object]],
    replicas: list[str],
    installed: dict[str, str | None],
) -> dict[str, str]:
    """Return the build each server of the service runs, by server id.

    ``results`` are the looped reads of the home, one per server (``item``):
    a replica's ``SELECT version()``, and the third voter's link to the
    executable its Keeper process started from. That Keeper runs the build of
    its ``installed`` package while the link names the installed file, and
    ``REPLACED_BUILD`` once a package install replaced the file. ``''`` is a
    server that runs none: a replica that does not answer, a stopped Keeper.
    A server the read could not reach is left out.
    """
    found: dict[str, str] = {}
    for result in results:
        server = result.get("item")
        if not isinstance(server, str) or not server:
            message = "a read of a running build names no server"
            raise VersionReadError(message)
        if result.get("unreachable"):
            continue
        stdout = result.get("stdout")
        text = stdout.strip() if isinstance(stdout, str) else ""
        if server in replicas:
            if result.get("rc") != 0:
                found[server] = ""
                continue
            _parts(text)
            found[server] = text
            continue
        if result.get("rc") != 0 or not isinstance(stdout, str):
            message = f"the Keeper process of {server} could not be read"
            raise VersionReadError(message)
        if not text:
            found[server] = ""
        elif text.endswith(_REPLACED):
            found[server] = REPLACED_BUILD
        else:
            package = installed.get(server)
            if not package:
                message = f"{server} runs Keeper from {text} and has no Keeper package"
                raise VersionReadError(message)
            found[server] = package
    return found


def running_behind(running: dict[str, str], declared: str) -> list[str]:
    """Return the servers that run a build other than the declared one."""
    _parts(declared)
    return sorted(
        server for server, build in running.items() if build not in ("", declared)
    )


def unreached(versions: dict[str, str | None]) -> list[str]:
    """Return the servers whose package the home could not read."""
    return sorted(server for server, version in versions.items() if version is None)


def known(versions: dict[str, str | None]) -> list[str]:
    """Return the installed versions the home read, servers with none included."""
    return [
        cast("str", version) for version in versions.values() if version is not None
    ]


class FilterModule:
    """The role's version filters."""

    def filters(self) -> dict[str, Callable[..., object]]:
        """Name the filters for Ansible."""
        return {
            "cloudfall_clickhouse_version_refusal": version_refusal,
            "cloudfall_clickhouse_installed_versions": installed_versions,
            "cloudfall_clickhouse_version_due": version_due,
            "cloudfall_clickhouse_running_builds": running_builds,
            "cloudfall_clickhouse_running_behind": running_behind,
            "cloudfall_clickhouse_unreached": unreached,
            "cloudfall_clickhouse_known_versions": known,
        }
