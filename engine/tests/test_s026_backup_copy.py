"""S-026-3 to S-026-6 and S-026-8: the off-host copy of each backup run.

The ``cloudfall_backup_copy`` role installs ``cloudfall-backup-copy`` and each
target's settings, pinned host key and login key; a service that declares
``backup.offHost`` ends its backup script with the copy step. The step runs
here against a stand-in SFTP target (``sftp_target``), which acts as
OpenSSH's sftp and rsync do and refuses a connection that does not pin the
target's host key; ``age`` is the real one where it is installed.
"""

from __future__ import annotations

import base64
import grp
import hashlib
import json
import os
import pwd
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from backup_scripts import CASES, GOLDEN, ROLES, render_backup_script
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sftp_target import SftpTarget, sftp_target

ROLE = ROLES / "cloudfall_backup_copy"
PROGRAM = ROLE / "files" / "cloudfall-backup-copy.py"
ANSIBLE_PLAYBOOK = Path(sys.executable).with_name("ansible-playbook")
AGE = shutil.which("age")
AGE_KEYGEN = shutil.which("age-keygen")
requires_age = pytest.mark.skipif(
    AGE is None or AGE_KEYGEN is None, reason="age is not on PATH"
)
TARGET = "tenant-acme"
SERVICE = "postgresql-main"
HOST = "u123456-sub1.your-storagebox.de"
PORT = 23
USER = "u123456-sub1"
PATH = "/home/backups"
RUN = "20261228T030000Z"
EARLIER_RUN = "20261227T030000Z"
RECIPIENT = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
PLAINTEXT_MARK = b"synthetic-plaintext-of-the-billing-database"
DAY = 86400


def _private_key() -> bytes:
    return Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )


def _public_key() -> str:
    public = Ed25519PrivateKey.generate().public_key()
    return public.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode("ascii")


@dataclass(frozen=True)
class Host:
    """A copying server in a directory: its backups, settings and target."""

    backups: Path
    config_root: Path
    state_root: Path
    target: SftpTarget
    key: bytes

    @property
    def state(self) -> Path:
        """The service's state directory, where off-host.json goes."""
        return self.state_root / SERVICE

    @property
    def remote(self) -> Path:
        """``<path>/<service id>/`` on the target."""
        return self.target.root / PATH.lstrip("/") / SERVICE

    def run_files(self) -> dict[str, bytes]:
        """Return the run's local backup files and their bytes."""
        return {
            path.name: path.read_bytes()
            for path in sorted(self.backups.iterdir())
            if f"-{RUN}." in path.name
        }

    def snapshot(self) -> dict[str, bytes]:
        """Every local backup file and its bytes."""
        return {path.name: path.read_bytes() for path in sorted(self.backups.iterdir())}


def _write_settings(  # noqa: PLR0913 - one target's every setting
    config_root: Path,
    *,
    pinned: str,
    key: bytes,
    quota_gb: int | None = None,
    host: str = HOST,
    port: int = PORT,
) -> None:
    """Write a target's settings as the role writes them."""
    directory = config_root / TARGET
    directory.mkdir(parents=True)
    (directory / "target.json").write_text(
        json.dumps(
            {
                "host": host,
                "path": PATH,
                "port": port,
                "quotaGb": quota_gb,
                "user": USER,
            },
            indent=4,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    (directory / "known_hosts").write_text(
        f"[{host}]:{port} {pinned}\n", encoding="utf-8"
    )
    # The key of the user the step runs as, in that user's own directory
    holder = directory / _identity()[0]
    holder.mkdir(mode=0o700)
    (holder / "ssh-key").write_bytes(key)
    (holder / "ssh-key").chmod(0o600)


def _host(
    tmp_path: Path,
    *,
    quota_gb: int | None = None,
    df_kib: tuple[int, int, int] = (100_000_000, 1_000, 99_999_000),
    pin_another_key: bool = False,
    reach_host: str = HOST,
) -> Host:
    tmp_path.mkdir(parents=True, exist_ok=True)
    key = _private_key()
    server_key = _public_key()
    target = sftp_target(
        tmp_path / "target",
        host=reach_host,
        port=PORT,
        user=USER,
        server_key=server_key,
        authorized_key=key,
        df_kib=df_kib,
    )
    (target.root / PATH.lstrip("/")).mkdir(parents=True)
    config_root = tmp_path / "etc"
    _write_settings(
        config_root,
        pinned=_public_key() if pin_another_key else server_key,
        key=key,
        quota_gb=quota_gb,
    )
    state_root = tmp_path / "state"
    (state_root / SERVICE).mkdir(parents=True)
    backups = tmp_path / "backups"
    backups.mkdir()
    (backups / f"billing-{RUN}.dump").write_bytes(PLAINTEXT_MARK + os.urandom(200_000))
    (backups / f"globals-{RUN}.sql").write_text("CREATE ROLE billing;\n", "utf-8")
    (backups / f"billing-{EARLIER_RUN}.dump").write_bytes(b"an earlier run")
    for path in backups.iterdir():
        os.utime(path, (time.time() - 60, time.time() - 60))
    return Host(backups, config_root, state_root, target, key)


def _copy(
    host: Host,
    *recipients: str,
    tools: Path | None = None,
    retention_days: int = 30,
) -> subprocess.CompletedProcess[str]:
    """Run the step; ``tools`` go first on ``PATH`` and record to ``tools``."""
    argv = [
        sys.executable,
        str(PROGRAM),
        "--service",
        SERVICE,
        "--target",
        TARGET,
        "--directory",
        str(host.backups),
        "--timestamp",
        RUN,
        "--retention-days",
        str(retention_days),
        "--config-root",
        str(host.config_root),
        "--state-root",
        str(host.state_root),
    ]
    for recipient in recipients:
        argv.extend(("--recipient", recipient))
    environment = host.target.environment(os.environ["PATH"])
    if tools is not None:
        environment["PATH"] = f"{tools}:{environment['PATH']}"
        environment["AGE_RECORD"] = str(tools / "calls.jsonl")
    return subprocess.run(  # noqa: S603 - the program under test
        argv,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        env=environment,
    )


def _record(host: Host) -> dict[str, Any]:
    text = (host.state / "off-host.json").read_text(encoding="utf-8")
    return cast("dict[str, Any]", json.loads(text))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _staging_left(host: Host) -> list[Path]:
    return sorted(host.state.glob(".staging-*"))


# S-026-3: the backup scripts


# proves: S-026-3
@pytest.mark.parametrize("case", sorted(CASES))
def test_s026_3_without_off_host_every_backup_script_renders_as_before(
    case: str,
) -> None:
    kind, variables = CASES[case]

    rendered = render_backup_script(kind, variables)

    assert rendered == (GOLDEN / f"{case}-backup.sh").read_text(encoding="utf-8")


def _with_off_host(
    kind: str, variables: dict[str, object], recipients: list[str]
) -> dict[str, object]:
    service = dict(variables[f"cloudfall_{kind}_service"])  # type: ignore[call-overload]
    service["backup"] = {
        **service["backup"],
        "offHost": {"target": TARGET, "retentionDays": 30, "recipients": recipients},
    }
    return {**variables, f"cloudfall_{kind}_service": service}


def _copy_step(kind: str, service: str, recipients: list[str]) -> str:
    named = service if kind in {"postgresql", "redis"} else '"${service}"'
    return (
        "\n# S-026: this run's files go to the off-host target, "
        "after the local backup\n"
        "/usr/local/sbin/cloudfall-backup-copy \\\n"
        + "".join(f"  --recipient {recipient} \\\n" for recipient in recipients)
        + f"  --service {named} \\\n"
        f"  --target {TARGET} \\\n"
        '  --directory "${backup_directory}" \\\n'
        '  --timestamp "${timestamp}" \\\n'
        "  --retention-days 30\n"
    )


# proves: S-026-3
@pytest.mark.parametrize("case", sorted(CASES))
@pytest.mark.parametrize("recipients", [[], [RECIPIENT]], ids=["none", "age"])
def test_s026_3_with_off_host_the_script_runs_the_copy_step_after_the_local_backup(
    case: str, recipients: list[str]
) -> None:
    kind, variables = CASES[case]
    service = variables[f"cloudfall_{kind}_service"]
    assert isinstance(service, dict)

    rendered = render_backup_script(kind, _with_off_host(kind, variables, recipients))

    before = (GOLDEN / f"{case}-backup.sh").read_text(encoding="utf-8")
    assert rendered == before + _copy_step(kind, service["id"], recipients)


# S-026-3: the role, converged twice


def _identity() -> tuple[str, str]:
    return (pwd.getpwuid(os.getuid()).pw_name, grp.getgrgid(os.getgid()).gr_name)


def _role_paths(root: Path) -> dict[str, object]:
    (root / "sbin").mkdir(parents=True, exist_ok=True)
    owner, group = _identity()
    return {
        "cloudfall_backup_copy_program": str(root / "sbin" / "cloudfall-backup-copy"),
        "cloudfall_backup_copy_config_root": str(root / "etc" / "backup-targets"),
        "cloudfall_backup_copy_state_root": str(root / "var" / "backups"),
        "cloudfall_backup_copy_packages": [],
        "cloudfall_backup_copy_owner": owner,
        "cloudfall_backup_copy_group": group,
    }


def _converge_role(
    tmp_path: Path,
    targets: dict[str, object],
    key_sources: dict[str, str],
    *,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": _role_paths(tmp_path / "host"),
                    "tasks": [
                        {
                            "name": "Install the off-host backup copy step",
                            "ansible.builtin.include_role": {"name": str(ROLE)},
                            "vars": {
                                "cloudfall_backup_copy_targets": targets,
                                "cloudfall_backup_copy_key_sources": key_sources,
                            },
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    return subprocess.run(  # noqa: S603 - the venv's ansible-playbook
        [
            str(ANSIBLE_PLAYBOOK),
            "--inventory",
            "localhost,",
            "--connection",
            "local",
            str(playbook),
        ],
        capture_output=True,
        text=True,
        check=check,
        timeout=300,
    )


def _targets(services: dict[str, str], server_key: str) -> dict[str, object]:
    return {
        TARGET: {
            "host": HOST,
            "port": PORT,
            "user": USER,
            "path": PATH,
            "hostKey": server_key,
            "quotaGb": 100,
            "services": services,
        }
    }


def _staged_key(tmp_path: Path, key: bytes) -> str:
    staged = tmp_path / "staged-key"
    staged.write_text(base64.b64encode(key).decode("ascii"), encoding="utf-8")
    staged.chmod(0o600)
    return str(staged)


# proves: S-026-3
def test_s026_3_converge_installs_the_copy_step_and_the_key_and_changes_nothing_again(
    tmp_path: Path,
) -> None:
    owner, _ = _identity()
    key = _private_key()
    server_key = _public_key()
    targets = _targets({SERVICE: owner}, server_key)
    key_sources = {TARGET: _staged_key(tmp_path, key)}

    first = _converge_role(tmp_path, targets, key_sources)
    second = _converge_role(tmp_path, targets, key_sources)

    assert "changed=0" not in first.stdout
    assert "changed=0" in second.stdout, second.stdout
    root = tmp_path / "host"
    program = root / "sbin" / "cloudfall-backup-copy"
    assert program.read_bytes() == PROGRAM.read_bytes()
    assert program.stat().st_mode & 0o777 == 0o755
    directory = root / "etc" / "backup-targets" / TARGET
    installed = directory / owner / "ssh-key"
    assert installed.read_bytes() == key
    assert installed.stat().st_mode & 0o777 == 0o600
    assert installed.stat().st_uid == os.getuid()
    assert (directory / owner).stat().st_mode & 0o777 == 0o700
    assert (directory / owner).stat().st_uid == os.getuid()
    assert not (directory / "ssh-key").exists()
    assert (directory / "known_hosts").read_text(encoding="utf-8") == (
        f"[{HOST}]:{PORT} {server_key}\n"
    )
    assert json.loads((directory / "target.json").read_text(encoding="utf-8")) == {
        "host": HOST,
        "path": PATH,
        "port": PORT,
        "quotaGb": 100,
        "user": USER,
    }
    assert (root / "var" / "backups" / SERVICE).is_dir()
    # proves: S-026-8 - the play's log carries neither form of the key
    for log in (first.stdout + first.stderr, second.stdout + second.stderr):
        assert base64.b64encode(key).decode("ascii") not in log
        for line in key.decode("ascii").splitlines()[1:-1]:
            assert line not in log


# proves: S-026-3
def test_s026_3_the_installed_step_copies_with_the_settings_the_role_wrote(
    tmp_path: Path,
) -> None:
    owner, _ = _identity()
    host = _host(tmp_path / "copy")
    server = json.loads((host.target.server / "target.json").read_text("utf-8"))
    targets = _targets({SERVICE: owner}, server["serverKey"])
    _converge_role(tmp_path, targets, {TARGET: _staged_key(tmp_path, host.key)})
    root = tmp_path / "host"

    done = subprocess.run(  # noqa: S603 - the program the role installed
        [
            sys.executable,
            str(root / "sbin" / "cloudfall-backup-copy"),
            "--service",
            SERVICE,
            "--target",
            TARGET,
            "--directory",
            str(host.backups),
            "--timestamp",
            RUN,
            "--retention-days",
            "30",
            "--config-root",
            str(root / "etc" / "backup-targets"),
            "--state-root",
            str(root / "var" / "backups"),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        env=host.target.environment(os.environ["PATH"]),
    )

    assert done.returncode == 0, done.stderr
    assert {path.name for path in host.remote.iterdir()} == set(host.run_files())


# proves: S-026-3
def test_s026_3_converge_stops_when_no_key_was_delivered_or_is_on_the_host(
    tmp_path: Path,
) -> None:
    owner, _ = _identity()

    done = _converge_role(
        tmp_path, _targets({SERVICE: owner}, _public_key()), {}, check=False
    )

    assert done.returncode != 0
    assert f"The login key of backup target {TARGET} is not on this host" in (
        done.stdout
    )


# proves: S-026-3
def test_s026_3_two_backup_users_sharing_a_target_get_a_key_file_each(
    tmp_path: Path,
) -> None:
    """One stored key, one file per backup user, in a directory of that user's.

    A test run is not root, so it can't own a file as postgres or redis:
    the second backup user is the same account named by its numeric id,
    which ansible's owner takes as another user name would be taken.
    """
    owner, _ = _identity()
    other = str(os.getuid())
    key = _private_key()
    targets = _targets(
        {SERVICE: owner, "redis-cache": other, "postgresql-replica": owner},
        _public_key(),
    )
    key_sources = {TARGET: _staged_key(tmp_path, key)}

    first = _converge_role(tmp_path, targets, key_sources, check=False)
    second = _converge_role(tmp_path, targets, key_sources, check=False)

    assert first.returncode == 0, first.stdout
    assert "changed=0" in second.stdout, second.stdout
    directory = tmp_path / "host" / "etc" / "backup-targets" / TARGET
    assert sorted(path.name for path in directory.iterdir()) == sorted(
        ["known_hosts", "target.json", owner, other]
    )
    for user in (owner, other):
        holder = directory / user
        assert holder.stat().st_mode & 0o777 == 0o700
        assert holder.stat().st_uid == os.getuid()
        assert [path.name for path in holder.iterdir()] == ["ssh-key"]
        installed = holder / "ssh-key"
        assert installed.read_bytes() == key
        assert installed.stat().st_mode & 0o777 == 0o600
        assert installed.stat().st_uid == os.getuid()
    # proves: S-026-8 - neither form of the key is in the play's log
    for log in (first.stdout + first.stderr, second.stdout + second.stderr):
        assert base64.b64encode(key).decode("ascii") not in log
        for line in key.decode("ascii").splitlines()[1:-1]:
            assert line not in log


# proves: S-026-3
def test_s026_3_the_step_reads_the_key_of_the_user_it_runs_as(
    tmp_path: Path,
) -> None:
    host = _host(tmp_path)
    directory = host.config_root / TARGET
    (directory / _identity()[0]).rename(directory / "postgres")

    done = _copy(host)

    assert done.returncode == 1
    holder = directory / _identity()[0] / "ssh-key"
    assert f"backup target {TARGET} ({USER}@{HOST}:{PORT})" in done.stderr
    assert f"no login key readable at {holder}" in done.stderr
    assert host.target.calls() == []
    assert _staging_left(host) == []


def test_s026_3_the_key_task_logs_nothing() -> None:
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
    reading = [task for task in tasks if "lookup(" in json.dumps(task)]

    assert [task["name"] for task in reading] == [
        "Deliver each backup target's login key"
    ]
    assert all(task.get("no_log") is True for task in reading)


# proves: S-026-3
@pytest.mark.parametrize("kind", ["postgresql", "redis"])
def test_s026_3_the_role_argument_spec_takes_off_host(
    tmp_path: Path, kind: str
) -> None:
    spec = yaml.safe_load(
        (ROLES / f"cloudfall_{kind}" / "meta" / "argument_specs.yml").read_text(
            encoding="utf-8"
        )
    )
    backup = spec["argument_specs"]["main"]["options"][f"cloudfall_{kind}_service"][
        "options"
    ]["backup"]
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "tasks": [
                        {
                            "name": "Validate a backup with offHost",
                            "ansible.builtin.validate_argument_spec": {
                                "argument_spec": {"backup": backup},
                                "provided_arguments": {
                                    "backup": {
                                        "directory": "/var/backups/cloudfall/x",
                                        "onCalendar": "daily",
                                        "retentionDays": 7,
                                        "offHost": {
                                            "target": TARGET,
                                            "retentionDays": 30,
                                            "recipients": [RECIPIENT],
                                        },
                                    }
                                },
                            },
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )

    subprocess.run(  # noqa: S603 - the venv's ansible-playbook
        [
            str(ANSIBLE_PLAYBOOK),
            "--inventory",
            "localhost,",
            "--connection",
            "local",
            str(playbook),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )


# S-026-4: a run is uploaded and recorded


# proves: S-026-4
def test_s026_4_a_plaintext_copy_uploads_the_run_files_as_they_are(
    tmp_path: Path,
) -> None:
    host = _host(tmp_path)

    done = _copy(host)

    assert done.returncode == 0, done.stderr
    assert {path.name: path.read_bytes() for path in host.remote.iterdir()} == (
        host.run_files()
    )
    for name in host.run_files():
        assert (host.remote / name).stat().st_mtime == pytest.approx(
            (host.backups / name).stat().st_mtime, abs=1
        )
    record = _record(host)
    assert record["files"] == [
        {
            "name": name,
            "size": (host.remote / name).stat().st_size,
            "sha256": _sha256(host.remote / name),
        }
        for name in sorted(host.run_files())
    ]
    assert record["encryption"] == "none"
    assert record["run"] == RUN
    assert record["target"] == {
        "id": TARGET,
        "host": HOST,
        "port": PORT,
        "user": USER,
        "directory": f"{PATH}/{SERVICE}",
    }
    assert (host.state / "off-host.json").stat().st_mode & 0o777 == 0o644
    assert TARGET in done.stdout


# proves: S-026-4
@requires_age
def test_s026_4_an_age_copy_decrypts_to_the_local_backup_byte_for_byte(
    tmp_path: Path,
) -> None:
    host = _host(tmp_path)
    identity = tmp_path / "identity.txt"
    subprocess.run(  # noqa: S603 - age-keygen from PATH
        [str(AGE_KEYGEN), "--output", str(identity)],
        check=True,
        capture_output=True,
        timeout=60,
    )
    recipient = subprocess.run(  # noqa: S603 - age-keygen from PATH
        [str(AGE_KEYGEN), "-y", str(identity)],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    ).stdout.strip()

    done = _copy(host, recipient, RECIPIENT)

    assert done.returncode == 0, done.stderr
    uploaded = sorted(path.name for path in host.remote.iterdir())
    assert uploaded == sorted(f"{name}.age" for name in host.run_files())
    for name, local in host.run_files().items():
        decrypted = subprocess.run(  # noqa: S603 - age from PATH
            [
                str(AGE),
                "--decrypt",
                "--identity",
                str(identity),
                str(host.remote / f"{name}.age"),
            ],
            check=True,
            capture_output=True,
            timeout=60,
        ).stdout
        assert decrypted == local
    record = _record(host)
    assert record["encryption"] == {"age": {"recipients": [recipient, RECIPIENT]}}
    assert record["files"] == [
        {
            "name": name,
            "size": (host.remote / name).stat().st_size,
            "sha256": _sha256(host.remote / name),
        }
        for name in uploaded
    ]


FAKE_AGE = """#!{python}
import hashlib, json, os, sys
from pathlib import Path
arguments = sys.argv[1:]
with open(os.environ["AGE_RECORD"], "a", encoding="utf-8") as record:
    record.write(json.dumps(arguments) + "\\n")
output = Path(arguments[arguments.index("--output") + 1])
source = Path(arguments[-1])
output.write_text("age-encryption.org/v1 stand-in " + hashlib.sha256(
    source.read_bytes()).hexdigest() + "\\n", encoding="utf-8")
"""


def _fake_age(tmp_path: Path) -> Path:
    """Write a stand-in ``age`` that records its argv and writes no plaintext."""
    tools = tmp_path / "age-tools"
    tools.mkdir()
    (tools / "age").write_text(FAKE_AGE.format(python=sys.executable), "utf-8")
    (tools / "age").chmod(0o755)
    return tools


# proves: S-026-4
def test_s026_4_each_file_is_encrypted_to_every_declared_recipient(
    tmp_path: Path,
) -> None:
    """Without age installed too: what the step asks of age, and uploads."""
    host = _host(tmp_path)
    tools = _fake_age(tmp_path)
    second = "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg"

    done = _copy(host, RECIPIENT, second, tools=tools)

    assert done.returncode == 0, done.stderr
    calls = [
        json.loads(line)
        for line in (tools / "calls.jsonl").read_text("utf-8").splitlines()
    ]
    assert len(calls) == len(host.run_files())
    for call in calls:
        assert call[:6] == [
            "--encrypt",
            "--recipient",
            RECIPIENT,
            "--recipient",
            second,
            "--output",
        ]
        assert call[6].endswith(".age")
    assert sorted(path.name for path in host.remote.iterdir()) == sorted(
        f"{name}.age" for name in host.run_files()
    )
    for item in _record(host)["files"]:
        assert item["sha256"] == _sha256(host.remote / item["name"])


# S-026-5: a refused target


def _seed_record(host: Host) -> str:
    previous = '{"previous": "copy"}\n'
    (host.state / "off-host.json").write_text(previous, encoding="utf-8")
    return previous


# proves: S-026-5
@pytest.mark.parametrize(
    ("setting", "expected"),
    [
        pytest.param(
            {"pin_another_key": True},
            "Host key verification failed",
            id="another-host-key",
        ),
        pytest.param(
            {"reach_host": "elsewhere.example"}, "Connection refused", id="unreachable"
        ),
        pytest.param(
            {"quota_gb": 1, "df_kib": (976_562, 976_500, 62)},
            "nothing was uploaded",
            id="over-quota",
        ),
    ],
)
def test_s026_5_a_refused_target_fails_the_run_and_uploads_nothing(
    tmp_path: Path, setting: dict[str, object], expected: str
) -> None:
    host = _host(tmp_path, **setting)  # type: ignore[arg-type]
    previous = _seed_record(host)
    local = host.snapshot()

    done = _copy(host)

    assert done.returncode == 1
    assert f"backup target {TARGET} ({USER}@{HOST}:{PORT})" in done.stderr
    assert expected in done.stderr
    assert not host.remote.exists()
    assert all(call["tool"] != "rsync" for call in host.target.calls())
    assert host.snapshot() == local
    assert (host.state / "off-host.json").read_text(encoding="utf-8") == previous
    assert _staging_left(host) == []


# proves: S-026-5
def test_s026_5_over_quota_names_the_bytes_needed_and_free(tmp_path: Path) -> None:
    # 1 GB less the 999936000 bytes used leaves 64000, but df has 63488 free
    host = _host(tmp_path, quota_gb=1, df_kib=(976_562, 976_500, 62))
    needed = sum(len(content) for content in host.run_files().values())

    done = _copy(host)

    free = 62 * 1024
    assert f"the copy needs {needed} bytes and {free} bytes are free" in done.stderr


# S-026-6: retention on the target


def _age_file(path: Path, days: float) -> None:
    stamp = time.time() - days * DAY
    os.utime(path, (stamp, stamp))


# proves: S-026-6
def test_s026_6_copies_older_than_retention_go_and_nothing_else(
    tmp_path: Path,
) -> None:
    host = _host(tmp_path)
    host.remote.mkdir(parents=True)
    base = host.target.root / PATH.lstrip("/")
    files = {
        "old": host.remote / "billing-20261101T030000Z.dump",
        "older-than-a-year": host.remote / "billing-20250101T030000Z.dump",
        "old-glob-name": host.remote / "old*[1].dump",
        "young": host.remote / "billing-20261218T030000Z.dump",
        "young-glob-name": host.remote / "young*.dump",
        "outside-other-service": base / "redis-cache" / "redis-20261101T030000Z.rdb",
        "outside-path": base / "stray-20261101T030000Z.dump",
        "in-a-subdirectory": host.remote / "kept" / "old.dump",
    }
    ages = {
        "old": 40,
        "older-than-a-year": 400,
        "old-glob-name": 40,
        "young": 10,
        "young-glob-name": 10,
        "outside-other-service": 40,
        "outside-path": 40,
        "in-a-subdirectory": 40,
    }
    for name, path in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name, encoding="utf-8")
        _age_file(path, ages[name])

    done = _copy(host, retention_days=30)

    assert done.returncode == 0, done.stderr
    gone = {name for name, path in files.items() if not path.exists()}
    assert gone == {"old", "older-than-a-year", "old-glob-name"}
    for name in host.run_files():
        assert (host.remote / name).is_file()
    assert "removed 3 files older than 30 days" in done.stdout


# S-026-8: no key, no plaintext, no staging left


# proves: S-026-8
@pytest.mark.parametrize("fails", [False, True], ids=["copied", "failed"])
def test_s026_8_the_staging_directory_is_gone_after_the_step(
    tmp_path: Path, *, fails: bool
) -> None:
    host = _host(tmp_path, pin_another_key=fails)

    done = _copy(host)

    assert (done.returncode != 0) is fails
    assert _staging_left(host) == []


# proves: S-026-8
def test_s026_8_a_stopped_step_removes_its_staging_directory(tmp_path: Path) -> None:
    host = _host(tmp_path)
    (host.target.server / "hold-rsync").touch()
    argv = [
        sys.executable,
        str(PROGRAM),
        "--service",
        SERVICE,
        "--target",
        TARGET,
        "--directory",
        str(host.backups),
        "--timestamp",
        RUN,
        "--retention-days",
        "30",
        "--config-root",
        str(host.config_root),
        "--state-root",
        str(host.state_root),
    ]
    running = subprocess.Popen(  # noqa: S603 - the program under test
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=host.target.environment(os.environ["PATH"]),
    )
    deadline = time.monotonic() + 60
    while not (host.target.server / "rsync-started").exists():
        assert time.monotonic() < deadline, "the upload never started"
        time.sleep(0.05)
    assert len(_staging_left(host)) == 1

    running.send_signal(signal.SIGTERM)
    _, stderr = running.communicate(timeout=60)
    (host.target.server / "hold-rsync").unlink()

    assert running.returncode == 1
    assert "stopped" in stderr
    assert _staging_left(host) == []
    assert not (host.state / "off-host.json").exists()


# proves: S-026-8
def test_s026_8_a_staging_directory_a_killed_run_left_is_removed(
    tmp_path: Path,
) -> None:
    host = _host(tmp_path)
    leftover = host.state / ".staging-killed"
    leftover.mkdir()
    (leftover / f"billing-{RUN}.dump").write_bytes(PLAINTEXT_MARK)

    done = _copy(host)

    assert done.returncode == 0, done.stderr
    assert _staging_left(host) == []


# proves: S-026-8
def test_s026_8_the_key_and_the_plaintext_are_on_no_command_line_or_output(
    tmp_path: Path,
) -> None:
    """With the real age where it is installed, a stand-in elsewhere."""
    host = _host(tmp_path)

    done = _copy(host, RECIPIENT, tools=None if AGE else _fake_age(tmp_path))

    assert done.returncode == 0, done.stderr
    said = json.dumps(host.target.calls()) + done.stdout + done.stderr
    said += (host.state / "off-host.json").read_text(encoding="utf-8")
    for line in host.key.decode("ascii").splitlines()[1:-1]:
        assert line not in said
    assert base64.b64encode(host.key).decode("ascii") not in said
    assert PLAINTEXT_MARK.decode("ascii") not in said
    for path in host.remote.iterdir():
        assert PLAINTEXT_MARK not in path.read_bytes()
    for call in host.target.calls():
        argv = call["argv"]
        assert isinstance(argv, list)
        if call["tool"] == "rsync":
            assert all(str(host.backups) not in word for word in argv)
