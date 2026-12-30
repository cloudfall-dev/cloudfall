#!/usr/bin/python3 -I
# ruff: noqa: EXE001 - the role installs it 0755, wherever the checkout's mode
"""Copy one backup run's files to the service's off-host target (S-026).

One standard-library program for Python 3.11 and later (Debian 12's
``python3``). A service's backup script runs it last, after the local backup
succeeded, as the backup unit's own user::

    cloudfall-backup-copy --service <id> --target <id> --directory <dir>
        --timestamp <YYYYmmddTHHMMSSZ> --retention-days <days>
        [--recipient <age1...>]... [--config-root <dir>] [--state-root <dir>]

The target's settings are ``<config-root>/<target>/target.json``, its pinned
host key ``known_hosts`` beside it, and the login key of the user the program
runs as ``<user>/ssh-key`` under it, all written by the
``cloudfall_backup_copy`` role. The run's files are the regular files
of ``--directory`` named ``*-<timestamp>.*``. In order, the program:

1. Stages each file in a private directory under the service's state
   directory: encrypted to ``<file>.age`` for the recipients, or copied as it
   is without any, keeping its modification time
2. Connects over SFTP, checking the target's host key against the pinned one
   (``StrictHostKeyChecking=yes``, no other known_hosts file), and with
   ``quotaGb`` reads the used space; an upload that does not fit stops here
3. Uploads the staged files with ``rsync`` over SSH to ``<path>/<service>/``
4. Lists ``<path>/<service>/`` and checks each uploaded file has its size
5. Removes the files of ``<path>/<service>/`` older than ``--retention-days``,
   and nothing outside that directory
6. Writes ``<state-root>/<service>/off-host.json`` (``0644``): the time, the
   target, the encryption, and each uploaded file's name, size and SHA-256

Any failure exits ``1`` with one line naming the target, before the record
is written, so ``off-host.json`` keeps the last good copy; a bad argument
exits ``2``. The staging directory is removed when the program ends, failed,
stopped or not. The login key is read by ``ssh`` from its file, and only its
path is on a command line; the program prints names, sizes and digests,
never a file's content.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import FrameType

CONFIG_ROOT = Path("/etc/cloudfall/backup-targets")
STATE_ROOT = Path("/var/lib/cloudfall/backups")
RECORD_NAME = "off-host.json"
STAGING_PREFIX = ".staging-"
EXIT_FAILED = 1
EXIT_USAGE = 2
BYTES_PER_GB = 1000**3
BYTES_PER_KIB = 1024
SECONDS_PER_DAY = 86400
TIMEOUT_SECONDS = 600
_TIMESTAMP = re.compile(r"\d{8}T\d{6}Z")
_IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9-]*")
_MONTHS = {
    name: number
    for number, name in enumerate(
        (
            "Jan",
            "Feb",
            "Mar",
            "Apr",
            "May",
            "Jun",
            "Jul",
            "Aug",
            "Sep",
            "Oct",
            "Nov",
            "Dec",
        ),
        start=1,
    )
}
_LONG_FIELDS = 9
_DF_FIELDS = 3
_TIME_PARTS = 2
# The C locale and UTC: sftp prints month names and times in them
_TOOL_ENVIRONMENT = {"LC_ALL": "C", "TZ": "UTC"}


class CopyError(Exception):
    """A step failed; the message names the target and what went wrong."""


class Stopped(BaseException):
    """The unit was stopped (SIGTERM); the staging directory still goes."""


@dataclass(frozen=True)
class Target:
    """One SFTP login and directory, as ``target.json`` holds it."""

    identifier: str
    host: str
    port: int
    user: str
    path: str
    quota_gb: int | None
    known_hosts: Path
    key: Path

    @property
    def name(self) -> str:
        """How a message names the target."""
        return f"backup target {self.identifier} ({self.user}@{self.host}:{self.port})"

    @property
    def destination(self) -> str:
        """``user@host`` as sftp and rsync read it, an IPv6 address bracketed."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.user}@{host}"

    def ssh_options(self) -> list[str]:
        """Return every connection's options: this key, and this host key only."""
        options = {
            "BatchMode": "yes",
            "IdentitiesOnly": "yes",
            "IdentityFile": str(self.key),
            "StrictHostKeyChecking": "yes",
            "UserKnownHostsFile": str(self.known_hosts),
            "GlobalKnownHostsFile": "/dev/null",
            "UpdateHostKeys": "no",
            "CheckHostIP": "no",
            "Port": str(self.port),
            "ConnectTimeout": "30",
            "ServerAliveInterval": "15",
            "ServerAliveCountMax": "4",
            "LogLevel": "ERROR",
        }
        argv = ["-F", "none"]
        for key, value in options.items():
            argv.extend(("-o", f"{key}={value}"))
        return argv


@dataclass(frozen=True)
class Staged:
    """One file as uploaded: its name, size and SHA-256."""

    path: Path
    size: int
    sha256: str


@dataclass(frozen=True)
class Listed:
    """One entry of the target directory's listing."""

    name: str
    regular: bool
    size: int
    latest_mtime: dt.datetime
    """The latest time the listing's precision allows, so nothing goes early."""


def _identifier(value: str) -> str:
    if not _IDENTIFIER.fullmatch(value):
        message = f"not a Cloudfall id: {value!r}"
        raise argparse.ArgumentTypeError(message)
    return value


def _timestamp(value: str) -> str:
    if not _TIMESTAMP.fullmatch(value):
        message = f"not a backup timestamp (YYYYmmddTHHMMSSZ): {value!r}"
        raise argparse.ArgumentTypeError(message)
    return value


def _days(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= 3650:  # noqa: PLR2004
        message = f"not a number of days from 1 to 3650: {value!r}"
        raise argparse.ArgumentTypeError(message)
    return int(value)


def _recipient(value: str) -> str:
    if not re.fullmatch(r"age1[02-9ac-hj-np-z]{58}", value):
        message = f"not an age recipient: {value!r}"
        raise argparse.ArgumentTypeError(message)
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudfall-backup-copy",
        description="Copy one backup run's files to its off-host target (S-026)",
    )
    parser.add_argument("--service", required=True, type=_identifier)
    parser.add_argument("--target", required=True, type=_identifier)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--timestamp", required=True, type=_timestamp)
    parser.add_argument("--retention-days", required=True, type=_days)
    parser.add_argument("--recipient", action="append", default=[], type=_recipient)
    parser.add_argument("--config-root", type=Path, default=CONFIG_ROOT)
    parser.add_argument("--state-root", type=Path, default=STATE_ROOT)
    return parser


def _load_target(config_root: Path, identifier: str) -> Target:
    directory = config_root / identifier
    try:
        settings = json.loads((directory / "target.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        message = (
            f"backup target {identifier}: cannot read {directory / 'target.json'}: "
            f"{error}"
        )
        raise CopyError(message) from error
    quota = settings.get("quotaGb")
    fields = (settings.get("host"), settings.get("port"), settings.get("user"))
    path = settings.get("path")
    if (
        not isinstance(fields[0], str)
        or not isinstance(fields[1], int)
        or not isinstance(fields[2], str)
        or not isinstance(path, str)
        or not path.startswith("/")
        or not (quota is None or isinstance(quota, int))
    ):
        message = (
            f"backup target {identifier}: {directory / 'target.json'} is malformed"
        )
        raise CopyError(message)
    target = Target(
        identifier=identifier,
        host=fields[0],
        port=fields[1],
        user=fields[2],
        path=path.rstrip("/") or "/",
        quota_gb=quota,
        known_hosts=directory / "known_hosts",
        # Each backup user's own copy of the key, readable by that user alone
        key=directory / pwd.getpwuid(os.geteuid()).pw_name / "ssh-key",
    )
    try:
        target.key.open("rb").close()
    except OSError as error:
        message = f"{target.name}: no login key readable at {target.key}: {error}"
        raise CopyError(message) from error
    return target


def _sftp_word(value: str) -> str:
    """Quote one argument of an sftp batch line, globbing nothing."""
    if "\n" in value or "\r" in value:
        message = f"a name with a line break cannot be passed to sftp: {value!r}"
        raise ValueError(message)
    escaped = re.sub(r'([\\"*?\[\]])', r"\\\1", value)
    return f'"{escaped}"'


def _run(
    argv: list[str], *, stdin: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed tools, arguments as a list
        argv,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        timeout=TIMEOUT_SECONDS,
        env={**os.environ, **_TOOL_ENVIRONMENT},
    )


def _failure(target: Target, step: str, done: subprocess.CompletedProcess[str]) -> str:
    detail = " ".join(done.stderr.split()[-40:]) or f"exit {done.returncode}"
    return f"{target.name}: {step} failed: {detail}"


def _sftp(target: Target, commands: list[str], step: str) -> list[str]:
    """Run sftp batch ``commands``; return its output without the echoed commands."""
    argv = ["sftp", "-b", "-", *target.ssh_options(), target.destination]
    try:
        done = _run(argv, stdin="".join(f"{command}\n" for command in commands))
    except subprocess.TimeoutExpired as error:
        message = f"{target.name}: {step} timed out after {TIMEOUT_SECONDS}s"
        raise CopyError(message) from error
    if done.returncode != 0:
        raise CopyError(_failure(target, step, done))
    return [line for line in done.stdout.splitlines() if not line.startswith("sftp>")]


def _run_files(directory: Path, timestamp: str) -> list[Path]:
    marker = f"-{timestamp}."
    try:
        entries = sorted(directory.iterdir())
    except OSError as error:
        message = f"cannot read the backup directory {directory}: {error}"
        raise CopyError(message) from error
    return [
        path
        for path in entries
        if marker in path.name
        and not path.name.endswith(".part")
        and path.is_file()
        and not path.is_symlink()
    ]


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _stage(files: list[Path], staging: Path, recipients: list[str]) -> list[Staged]:
    staged: list[Staged] = []
    for source in files:
        times = source.stat()
        if recipients:
            output = staging / f"{source.name}.age"
            argv = ["age", "--encrypt"]
            for recipient in recipients:
                argv.extend(("--recipient", recipient))
            argv.extend(("--output", str(output), str(source)))
            done = _run(argv)
            if done.returncode != 0:
                detail = (
                    " ".join(done.stderr.split()[-40:]) or f"exit {done.returncode}"
                )
                message = f"encrypting {source.name} with age failed: {detail}"
                raise CopyError(message)
            os.utime(output, ns=(times.st_atime_ns, times.st_mtime_ns))
        else:
            output = staging / source.name
            shutil.copy2(source, output)
        output.chmod(0o600)
        staged.append(Staged(output, output.stat().st_size, _digest(output)))
    return staged


def _df_bytes(target: Target, lines: list[str]) -> tuple[int, int]:
    """Return the used and available bytes of sftp's ``df`` output."""
    for index, line in enumerate(lines):
        words = line.split()
        if words[:_DF_FIELDS] == ["Size", "Used", "Avail"] and index + 1 < len(lines):
            numbers = lines[index + 1].split()
            if len(numbers) >= _DF_FIELDS and all(
                word.isdigit() for word in numbers[:_DF_FIELDS]
            ):
                return (
                    int(numbers[1]) * BYTES_PER_KIB,
                    int(numbers[2]) * BYTES_PER_KIB,
                )
    message = f"{target.name}: the target's df answer is not readable"
    raise CopyError(message)


def _check_target(target: Target, needed: int) -> None:
    """Reach the target with its pinned host key; refuse an upload over quotaGb."""
    commands = [f"cd {_sftp_word(target.path)}"]
    if target.quota_gb is not None:
        commands.append("df")
    lines = _sftp(target, commands, "connecting")
    if target.quota_gb is None:
        return
    used, available = _df_bytes(target, lines)
    free = max(0, min(target.quota_gb * BYTES_PER_GB - used, available))
    if needed > free:
        message = (
            f"{target.name}: the copy needs {needed} bytes and {free} bytes are "
            f"free within quotaGb {target.quota_gb}; nothing was uploaded"
        )
        raise CopyError(message)


def _upload(target: Target, remote: str, staged: list[Staged]) -> None:
    _sftp(target, [f"-mkdir {_sftp_word(remote)}"], "creating the directory")
    shell = " ".join(shlex.quote(word) for word in ["ssh", *target.ssh_options()])
    argv = [
        "rsync",
        "--times",
        f"--timeout={TIMEOUT_SECONDS}",
        "--rsh",
        shell,
        *(str(item.path) for item in staged),
        f"{target.destination}:{remote}/",
    ]
    try:
        done = subprocess.run(  # noqa: S603 - fixed tool, arguments as a list
            argv,
            capture_output=True,
            text=True,
            check=False,
            env={**os.environ, **_TOOL_ENVIRONMENT},
        )
    except OSError as error:
        message = f"{target.name}: the upload could not start: {error}"
        raise CopyError(message) from error
    if done.returncode != 0:
        raise CopyError(_failure(target, "the upload", done))


def _listed_time(words: list[str], now: dt.datetime) -> dt.datetime:
    """Read sftp's ``%b %e %H:%M`` or ``%b %e  %Y``, as late as it may be."""
    month = _MONTHS[words[0]]
    day = int(words[1])
    if ":" in words[2]:
        hour, minute = (int(part) for part in words[2].split(":", _TIME_PARTS - 1))
        listed = dt.datetime(now.year, month, day, hour, minute, 59, tzinfo=dt.UTC)
        # Within six months it shows no year: a date ahead of now is last year's
        if listed > now + dt.timedelta(days=1):
            listed = listed.replace(year=now.year - 1)
        return listed
    return dt.datetime(int(words[2]), month, day, 23, 59, 59, tzinfo=dt.UTC)


def _listing(target: Target, remote: str, now: dt.datetime) -> list[Listed]:
    lines = _sftp(
        target, [f"cd {_sftp_word(remote)}", "ls -lna"], "listing the directory"
    )
    found: list[Listed] = []
    for line in lines:
        words = line.split(None, _LONG_FIELDS - 1)
        if len(words) < _LONG_FIELDS or not words[4].isdigit():
            continue
        name = words[8]
        if name in {".", ".."} or words[5] not in _MONTHS:
            continue
        found.append(
            Listed(
                name=name,
                regular=words[0].startswith("-"),
                size=int(words[4]),
                latest_mtime=_listed_time(words[5:8], now),
            )
        )
    return found


def _verify(target: Target, listed: list[Listed], staged: list[Staged]) -> None:
    sizes = {entry.name: entry.size for entry in listed if entry.regular}
    for item in staged:
        if sizes.get(item.path.name) != item.size:
            message = (
                f"{target.name}: {item.path.name} is not on the target with its "
                f"{item.size} bytes after the upload"
            )
            raise CopyError(message)


def _prune(
    target: Target,
    remote: str,
    listed: list[Listed],
    keep: set[str],
    cutoff: dt.datetime,
) -> list[str]:
    old = [
        entry.name
        for entry in listed
        if entry.regular and entry.name not in keep and entry.latest_mtime < cutoff
    ]
    if old:
        _sftp(
            target,
            [f"cd {_sftp_word(remote)}", *(f"rm {_sftp_word(name)}" for name in old)],
            "removing old copies",
        )
    return old


def _write_record(state: Path, record: dict[str, object]) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=".off-host-", dir=state)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)
        handle.write("\n")
    Path(temporary).chmod(0o644)
    Path(temporary).replace(state / RECORD_NAME)


def _clear_stale_staging(state: Path) -> None:
    """Remove a staging directory a killed run left behind."""
    for leftover in state.glob(f"{STAGING_PREFIX}*"):
        if leftover.is_dir() and not leftover.is_symlink():
            shutil.rmtree(leftover)


def copy(arguments: argparse.Namespace) -> str:
    """Run the six steps; return the summary line."""
    target = _load_target(arguments.config_root, arguments.target)
    state = arguments.state_root / arguments.service
    if not state.is_dir():
        message = f"{target.name}: the state directory {state} does not exist"
        raise CopyError(message)
    files = _run_files(arguments.directory, arguments.timestamp)
    if not files:
        message = (
            f"{target.name}: backup run {arguments.timestamp} wrote no file in "
            f"{arguments.directory}"
        )
        raise CopyError(message)
    remote = f"{target.path.rstrip('/')}/{arguments.service}"
    _clear_stale_staging(state)
    staging = Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=state))
    try:
        staged = _stage(files, staging, arguments.recipient)
        _check_target(target, sum(item.size for item in staged))
        _upload(target, remote, staged)
        now = dt.datetime.now(tz=dt.UTC)
        listed = _listing(target, remote, now)
        _verify(target, listed, staged)
        removed = _prune(
            target,
            remote,
            listed,
            {item.path.name for item in staged},
            now - dt.timedelta(days=arguments.retention_days),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        # A tool missing, a disk full, a step that hangs: the target is named
        message = f"{target.name}: {error}"
        raise CopyError(message) from error
    finally:
        shutil.rmtree(staging)
    _write_record(
        state,
        {
            "time": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
            "run": arguments.timestamp,
            "target": {
                "id": target.identifier,
                "host": target.host,
                "port": target.port,
                "user": target.user,
                "directory": remote,
            },
            "encryption": (
                {"age": {"recipients": arguments.recipient}}
                if arguments.recipient
                else "none"
            ),
            "files": [
                {"name": item.path.name, "size": item.size, "sha256": item.sha256}
                for item in staged
            ],
        },
    )
    total = sum(item.size for item in staged)
    summary = (
        f"copied {len(staged)} files ({total} bytes) of backup run "
        f"{arguments.timestamp} to {target.name}: {remote}"
    )
    if removed:
        summary += (
            f"; removed {len(removed)} files older than {arguments.retention_days} days"
        )
    return summary


def _stop(_signal: int, _frame: FrameType | None) -> None:
    raise Stopped


def main(argv: list[str] | None = None) -> int:
    """Run the copy; ``1`` names the failed target, ``2`` a bad argument."""
    try:
        arguments = _parser().parse_args(argv)
    except SystemExit as error:
        return EXIT_USAGE if error.code else 0
    signal.signal(signal.SIGTERM, _stop)
    try:
        print(copy(arguments))  # noqa: T201 - the unit's journal line
    except CopyError as error:
        print(f"cloudfall-backup-copy: {error}", file=sys.stderr)  # noqa: T201
        return EXIT_FAILED
    except Stopped:
        print("cloudfall-backup-copy: stopped", file=sys.stderr)  # noqa: T201
        return EXIT_FAILED
    return 0


if __name__ == "__main__":
    sys.exit(main())
