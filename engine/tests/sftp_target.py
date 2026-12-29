"""A stand-in SFTP target for ``cloudfall-backup-copy`` (S-026).

No SSH server runs in the test suite, so ``sftp``, ``rsync`` and ``ssh`` are
replaced on ``PATH`` by one program that acts as OpenSSH does towards one
target: it answers only at the target's host and port, refuses unless the
connection pins the target's own host key (``StrictHostKeyChecking=yes``
and a ``UserKnownHostsFile`` holding it, no other known_hosts file), and
refuses a login key other than the authorized one. A target's filesystem is
a directory, ``root``; the sftp batch commands the copy step uses (``cd``,
``df``, ``mkdir``, ``ls -lna``, ``rm``) and an rsync upload act on it the way
OpenSSH's sftp and rsync do, printing the same formats. Every call's argv is
recorded in ``calls.jsonl``.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

PROGRAM = r'''
import hashlib
import json
import os
import shlex
import shutil
import sys
import time
from pathlib import Path

server = Path(os.environ["FAKE_SFTP_TARGET"])
tool = Path(sys.argv[0]).name
with (server / "calls.jsonl").open("a", encoding="utf-8") as calls:
    calls.write(json.dumps({"tool": tool, "argv": sys.argv[1:]}) + "\n")
settings = json.loads((server / "target.json").read_text(encoding="utf-8"))
root = server / "root"


def die(message, code):
    print(message, file=sys.stderr)
    sys.exit(code)


def connect(argv):
    """Check a connection's options as OpenSSH would; return the rest of argv."""
    options = {}
    config = None
    rest = []
    index = 0
    while index < len(argv):
        word = argv[index]
        if word == "-o":
            key, value = argv[index + 1].split("=", 1)
            options[key] = value
            index += 2
        elif word == "-F":
            config = argv[index + 1]
            index += 2
        elif word == "-b":
            if argv[index + 1] != "-":
                die("the fake reads its batch from stdin only", 90)
            index += 2
        else:
            rest.append(word)
            index += 1
    if config != "none":
        die("the connection reads an ssh configuration file", 91)
    for key, value in (
        ("BatchMode", "yes"),
        ("IdentitiesOnly", "yes"),
        ("StrictHostKeyChecking", "yes"),
        ("GlobalKnownHostsFile", "/dev/null"),
    ):
        if options.get(key) != value:
            die(f"the connection does not set {key}={value}", 92)
    destination = rest.pop(0) if tool == "sftp" else rest[0]
    user, _, host = destination.rpartition("@")
    host = host.removeprefix("[").removesuffix("]")
    port = int(options.get("Port", "22"))
    if (host, port) != (settings["host"], settings["port"]) or (
        server / "unreachable"
    ).exists():
        die(f"ssh: connect to host {host} port {port}: Connection refused", 255)
    name = host if port == 22 else f"[{host}]:{port}"
    pinned = Path(options["UserKnownHostsFile"]).read_text(encoding="utf-8")
    if f"{name} {settings['serverKey']}" not in pinned.splitlines():
        die("Host key verification failed.", 255)
    identity = Path(options["IdentityFile"]).read_bytes()
    if user != settings["user"] or (
        hashlib.sha256(identity).hexdigest() != settings["authorizedKey"]
    ):
        die(f"{user}@{host}: Permission denied (publickey).", 255)
    return rest


def local(remote, cwd):
    path = remote if remote.startswith("/") else f"{cwd.rstrip('/')}/{remote}"
    return root / path.lstrip("/")


def unglob(word):
    for meta in "*?[]":
        word = word.replace("\\" + meta, meta)
    return word


def long_line(path, name):
    info = path.lstat()
    kind = "d" if path.is_dir() else "-"
    if abs(time.time() - info.st_mtime) < 182 * 86400:
        stamp = time.strftime("%b %e %H:%M", time.gmtime(info.st_mtime))
    else:
        stamp = time.strftime("%b %e  %Y", time.gmtime(info.st_mtime))
    return f"{kind}rw-------    1 1000     1000     {info.st_size:8d} {stamp} {name}"


def sftp(rest):
    if os.environ.get("TZ") != "UTC" or os.environ.get("LC_ALL") != "C":
        die("sftp runs without TZ=UTC and LC_ALL=C", 93)
    cwd = "/"
    for line in sys.stdin.read().splitlines():
        print(f"sftp> {line}")
        ignore = line.startswith("-")
        words = [unglob(word) for word in shlex.split(line.lstrip("-"))]
        command, arguments = words[0], words[1:]
        ok = True
        if command == "cd":
            target = local(arguments[0], cwd)
            ok = target.is_dir()
            if ok:
                cwd = "/" + str(target.relative_to(root)).lstrip(".")
        elif command == "df":
            size, used, avail = settings["df"]
            # OpenSSH's sftp: "%12s %12s %12s %12s %10s", then the KiB counts
            heads = ("Size", "Used", "Avail", "(root)")
            print(" ".join(f"{head:>12}" for head in heads), f"{'%Capacity':>10}")
            counts = (size, used, avail, avail)
            capacity = used * 100 // size
            print(" ".join(f"{count:12d}" for count in counts), f"{capacity:9d}%")
        elif command == "mkdir":
            target = local(arguments[0], cwd)
            ok = target.parent.is_dir() and not target.exists()
            if ok:
                target.mkdir()
        elif command == "ls":
            here = local(".", cwd)
            entries = [(here, "."), (here.parent, "..")] + [
                (path, path.name) for path in sorted(here.iterdir())
            ]
            for path, name in entries:
                print(long_line(path, name))
        elif command == "rm":
            target = local(arguments[0], cwd)
            ok = target.is_file()
            if ok:
                target.unlink()
                with (server / "removed").open("a", encoding="utf-8") as log:
                    log.write(str(target.relative_to(root)) + "\n")
        else:
            die(f"the fake sftp knows no command {command}", 94)
        if not ok and not ignore:
            die(f"{command} {' '.join(arguments)}: failure", 1)


def rsync(argv):
    times = False
    shell = None
    files = []
    index = 0
    while index < len(argv):
        word = argv[index]
        if word == "--rsh":
            shell = argv[index + 1]
            index += 2
            continue
        if word == "--times":
            times = True
        elif not word.startswith("--timeout="):
            files.append(word)
        index += 1
    *sources, destination = files
    command = shlex.split(shell)
    if Path(command[0]).name != "ssh":
        die("rsync's remote shell is not ssh", 95)
    host_part, _, remote = destination.rpartition(":")
    connect([*command[1:], host_part])
    (server / "rsync-started").touch()
    hold = server / "hold-rsync"
    while hold.exists():
        time.sleep(0.05)
    target = local(remote.rstrip("/"), "/")
    if not target.parent.is_dir():
        die(f"rsync: mkdir {remote} failed: No such file or directory", 11)
    target.mkdir(exist_ok=True)
    for source in sources:
        copied = target / Path(source).name
        shutil.copyfile(source, copied)
        if times:
            info = Path(source).stat()
            os.utime(copied, ns=(info.st_atime_ns, info.st_mtime_ns))


if tool == "sftp":
    sftp(connect(sys.argv[1:]))
elif tool == "rsync":
    rsync(sys.argv[1:])
else:
    die(f"{tool} is not expected to run", 97)
'''


@dataclass(frozen=True)
class SftpTarget:
    """The stand-in target's directory and the tools that reach it."""

    server: Path
    tools: Path

    @property
    def root(self) -> Path:
        """The target's filesystem: ``root / 'home/backups'`` is ``/home/backups``."""
        return self.server / "root"

    def calls(self) -> list[dict[str, object]]:
        """Every recorded call: the tool and its argv."""
        path = self.server / "calls.jsonl"
        if not path.exists():
            return []
        return [
            json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
        ]

    def environment(self, path: str) -> dict[str, str]:
        """Return the variables a run needs: the stand-in tools first on PATH."""
        return {"PATH": f"{self.tools}:{path}", "FAKE_SFTP_TARGET": str(self.server)}


def sftp_target(  # noqa: PLR0913 - one stand-in target's every setting
    directory: Path,
    *,
    host: str,
    port: int,
    user: str,
    server_key: str,
    authorized_key: bytes,
    df_kib: tuple[int, int, int] = (100_000_000, 1_000, 99_999_000),
) -> SftpTarget:
    """Create a stand-in target in ``directory`` and the tools that reach it."""
    server = directory / "server"
    tools = directory / "tools"
    (server / "root").mkdir(parents=True)
    tools.mkdir()
    (server / "target.json").write_text(
        json.dumps(
            {
                "host": host,
                "port": port,
                "user": user,
                "serverKey": server_key,
                "authorizedKey": hashlib.sha256(authorized_key).hexdigest(),
                "df": list(df_kib),
            }
        ),
        encoding="utf-8",
    )
    program = tools / "fake-openssh"
    program.write_text(f"#!{sys.executable}\n{PROGRAM}", encoding="utf-8")
    program.chmod(0o755)
    for name in ("sftp", "rsync", "ssh"):
        (tools / name).symlink_to(program.name)
    return SftpTarget(server, tools)
