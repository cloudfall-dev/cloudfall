"""S-026-7: a failed backup or restore-drill run alerts the server's channel.

On a server whose baseline names an alert channel (the inventory's
``cloudfall_alert_channel``), every backup and restore-drill unit of the four
kinds sets ``OnFailure=cloudfall-unit-failed@%n.service``; the alerting role
installs that template unit and the reporter it runs, which sends one message
through ``cloudfall-alert``. Without a channel the units render as before.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest
from role_templates import role_environment

ROOT = Path(__file__).parents[2]
ROLES = ROOT / "engine" / "ansible" / "roles"
ANSIBLE_PLAYBOOK = Path(sys.executable).with_name("ansible-playbook")
KINDS = ("postgresql", "redis", "mariadb", "rabbitmq")
UNITS = ("backup.service.j2", "restore-check.service.j2")
ON_FAILURE = (
    "# The baseline names an alert channel: a failed run alerts it (S-026)\n"
    "OnFailure=cloudfall-unit-failed@%n.service\n"
)
SERVICES: dict[str, dict[str, object]] = {
    "postgresql": {"id": "pg-main", "postgresql": {"majorVersion": "17"}},
    "redis": {"id": "redis-main"},
    "mariadb": {"id": "mariadb-main"},
    "rabbitmq": {"id": "rabbitmq-main"},
}
_POSTGRESQL_REQUIRES = (
    "After=postgresql@17-main.service\nRequires=postgresql@17-main.service\n"
)
_POSTGRESQL_SERVICE = "\n[Service]\nType=oneshot\nUser=postgres\nGroup=postgres\n"
_REDIS_REQUIRES = "After=redis-server.service\nRequires=redis-server.service\n"
_REDIS_SERVICE = "\n[Service]\nType=oneshot\nUser=redis\nGroup=redis\n"
_MARIADB_REQUIRES = "After=mariadb.service\nRequires=mariadb.service\n"
_MARIADB_SERVICE = (
    "\n[Service]\nType=oneshot\n"
    "# root through the unix socket, Cloudfall's own account on the server (S-019)\n"
    "User=root\nGroup=root\nUMask=0077\n"
)
_RABBITMQ_REQUIRES = "After=rabbitmq-server.service\nRequires=rabbitmq-server.service\n"
_HEAD = "# Managed by Cloudfall. Local changes will be overwritten.\n[Unit]\n"
# What each unit rendered before S-026, split where OnFailure= goes: the
# [Unit] lines, then the rest
BEFORE: dict[tuple[str, str], tuple[str, str]] = {
    ("postgresql", "backup.service.j2"): (
        f"{_HEAD}Description=Cloudfall PostgreSQL backup for pg-main\n"
        + _POSTGRESQL_REQUIRES,
        _POSTGRESQL_SERVICE + "ExecStart=/usr/local/sbin/cloudfall-postgresql-backup\n",
    ),
    ("postgresql", "restore-check.service.j2"): (
        f"{_HEAD}Description=Cloudfall PostgreSQL restore drill for pg-main\n"
        + _POSTGRESQL_REQUIRES,
        _POSTGRESQL_SERVICE
        + "ExecStart=/usr/local/sbin/cloudfall-postgresql-restore-check\n",
    ),
    ("redis", "backup.service.j2"): (
        f"{_HEAD}Description=Cloudfall Redis backup for redis-main\n" + _REDIS_REQUIRES,
        _REDIS_SERVICE + "ExecStart=/usr/local/sbin/cloudfall-redis-backup\n",
    ),
    ("redis", "restore-check.service.j2"): (
        f"{_HEAD}Description=Cloudfall Redis restore drill for redis-main\n"
        + _REDIS_REQUIRES,
        _REDIS_SERVICE + "ExecStart=/usr/local/sbin/cloudfall-redis-restore-check\n",
    ),
    ("mariadb", "backup.service.j2"): (
        f"{_HEAD}Description=Cloudfall MariaDB backup for mariadb-main\n"
        + _MARIADB_REQUIRES,
        _MARIADB_SERVICE + "ExecStart=/usr/local/sbin/cloudfall-mariadb-backup\n",
    ),
    ("mariadb", "restore-check.service.j2"): (
        f"{_HEAD}Description=Cloudfall MariaDB restore drill for mariadb-main\n"
        + _MARIADB_REQUIRES,
        _MARIADB_SERVICE
        + "ExecStart=/usr/local/sbin/cloudfall-mariadb-restore-check\n",
    ),
    ("rabbitmq", "backup.service.j2"): (
        f"{_HEAD}Description=Cloudfall RabbitMQ definitions export for rabbitmq-main\n"
        + _RABBITMQ_REQUIRES,
        (
            "\n[Service]\nType=oneshot\n"
            "# root: the command-line tools, which the Erlang cookie authorises"
            " (S-023)\n"
            "User=root\nGroup=root\nUMask=0077\n"
            "ExecStart=/usr/local/sbin/cloudfall-rabbitmq-backup\n"
        ),
    ),
    ("rabbitmq", "restore-check.service.j2"): (
        f"{_HEAD}Description=Cloudfall RabbitMQ restore drill for rabbitmq-main\n"
        + _RABBITMQ_REQUIRES,
        (
            "\n[Service]\nType=oneshot\n"
            "# root: it starts the scratch node as the rabbitmq user, and asks the\n"
            "# cluster through the command-line tools that it is no member (S-023)\n"
            "User=root\nGroup=root\nUMask=0077\n"
            "ExecStart=/usr/local/sbin/cloudfall-rabbitmq-restore-check\n"
        ),
    ),
}
CASES = sorted(BEFORE)


def _render(kind: str, unit: str, **variables: object) -> str:
    """Render a unit with the whitespace rules of Ansible's template module."""
    environment = role_environment(ROLES / f"cloudfall_{kind}" / "templates")
    return environment.get_template(unit).render(
        {f"cloudfall_{kind}_service": SERVICES[kind], **variables}
    )


# proves: S-026-7
def test_s026_7_every_backup_and_restore_drill_unit_is_covered() -> None:
    """A unit template added to one of the four roles must be added here too."""
    found = {
        (kind, path.name)
        for kind in KINDS
        for path in (ROLES / f"cloudfall_{kind}" / "templates").glob("*.service.j2")
    }

    assert found == set(BEFORE)
    assert {unit for _, unit in found} == set(UNITS)


# proves: S-026-7
@pytest.mark.parametrize(("kind", "unit"), CASES, ids=[f"{k}/{u}" for k, u in CASES])
def test_s026_7_without_a_channel_the_unit_renders_as_before(
    kind: str, unit: str
) -> None:
    unit_lines, rest = BEFORE[(kind, unit)]

    assert _render(kind, unit) == unit_lines + rest


# proves: S-026-7
@pytest.mark.parametrize(("kind", "unit"), CASES, ids=[f"{k}/{u}" for k, u in CASES])
def test_s026_7_with_a_channel_the_unit_alerts_on_failure(kind: str, unit: str) -> None:
    unit_lines, rest = BEFORE[(kind, unit)]

    rendered = _render(kind, unit, cloudfall_alert_channel="operations")

    assert rendered == unit_lines + ON_FAILURE + rest
    assert rendered.index("OnFailure=") < rendered.index("[Service]")


FAKE_JOURNALCTL = """#!/bin/sh
printf '%s\\n' "$@" > "$RECORD/journalctl"
echo "pg_dump: error: connection to server failed"
exit 0
"""
FAKE_CURL = """#!/bin/sh
printf '%s\\n' "$@" >> "$RECORD/curl"
echo --- >> "$RECORD/curl"
cat > /dev/null
"""
FAKE_LOGGER = """#!/bin/sh
printf '%s\\n' "$*" >> "$RECORD/log"
"""
FAKE_HOSTNAME = """#!/bin/sh
echo db1.example.internal
"""


def _install(tmp_path: Path) -> dict[str, str]:
    """Run the alerting role into ``tmp_path``; return the paths it was given."""
    root = tmp_path / "host"
    root.mkdir()
    token = tmp_path / "staged-token"
    token.write_text("123456:synthetic", encoding="utf-8")
    token.chmod(0o600)
    paths = {
        "cloudfall_alerting_root": str(root / "alerting"),
        "cloudfall_alerting_sender": str(root / "cloudfall-alert"),
        "cloudfall_alerting_unit_failed": str(root / "cloudfall-unit-failed"),
        "cloudfall_alerting_unit_directory": str(root),
        "cloudfall_alerting_mdadm_conf": str(root / "absent-mdadm.conf"),
        "cloudfall_alerting_smartd_conf": str(root / "absent-smartd.conf"),
        "cloudfall_alerting_owner": pwd.getpwuid(os.getuid()).pw_name,
        "cloudfall_alerting_group": grp.getgrgid(os.getgid()).gr_name,
    }
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": paths,
                    "roles": [
                        {
                            "role": str(ROLES / "cloudfall_alerting"),
                            "cloudfall_alerting_channel": {
                                "id": "operations",
                                "chatId": "145629422",
                                "tokenSource": str(token),
                            },
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    for _ in range(2):
        ran = subprocess.run(  # noqa: S603 - the venv's ansible-playbook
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
    assert "changed=0" in ran.stdout
    return paths


UNIT_READ = ["--unit", "cloudfall-postgresql-backup.service", "--lines", "20"]
INVOCATION = "6f1c0b2a9d8e4f7a8b3c2d1e0f9a8b7c"
INVOCATION_READ = [
    f"_SYSTEMD_INVOCATION_ID={INVOCATION}",
    "+",
    f"INVOCATION_ID={INVOCATION}",
    "--lines",
    "20",
]
# systemd 250+ sets MONITOR_INVOCATION_ID in an OnFailure= unit's environment:
# with it, the journal read is the failed run's alone, not earlier runs' (#916),
# and keeps systemd's own lines about that run ("Failed with result 'oom-kill'"),
# which carry INVOCATION_ID= rather than _SYSTEMD_INVOCATION_ID=
JOURNAL_READS = {
    "no-invocation-id": ({}, UNIT_READ),
    "empty-invocation-id": ({"MONITOR_INVOCATION_ID": ""}, UNIT_READ),
    "invocation-id": ({"MONITOR_INVOCATION_ID": INVOCATION}, INVOCATION_READ),
}


# proves: S-026-7
@pytest.mark.parametrize(
    ("monitor", "journal_read"), list(JOURNAL_READS.values()), ids=list(JOURNAL_READS)
)
def test_s026_7_a_failed_unit_sends_one_message_naming_the_host_and_unit(
    tmp_path: Path, monitor: dict[str, str], journal_read: list[str]
) -> None:
    paths = _install(tmp_path)
    unit_file = Path(paths["cloudfall_alerting_unit_directory"]) / (
        "cloudfall-unit-failed@.service"
    )
    reporter = paths["cloudfall_alerting_unit_failed"]
    assert unit_file.stat().st_mode & 0o777 == 0o644
    assert f"\nExecStart={reporter} %i\n" in unit_file.read_text(encoding="utf-8")
    assert Path(reporter).stat().st_mode & 0o777 == 0o755
    tools = tmp_path / "tools"
    tools.mkdir()
    for name, script in (
        ("journalctl", FAKE_JOURNALCTL),
        ("curl", FAKE_CURL),
        ("logger", FAKE_LOGGER),
        ("hostname", FAKE_HOSTNAME),
    ):
        (tools / name).write_text(script, encoding="utf-8")
        (tools / name).chmod(0o755)
    record = tmp_path / "record"
    record.mkdir()

    # What cloudfall-unit-failed@cloudfall-postgresql-backup.service.service runs
    subprocess.run(  # noqa: S603 - the reporter the role installed
        [reporter, "cloudfall-postgresql-backup.service"],
        check=True,
        timeout=60,
        env={
            "PATH": f"{tools}{os.pathsep}/usr/bin:/bin",
            "RECORD": str(record),
            **monitor,
        },
    )

    sent = (record / "curl").read_text(encoding="utf-8")
    assert sent.count("---\n") == 1
    text = sent[sent.index("text=") + len("text=") :]
    assert text.startswith(
        "[db1.example.internal] unit cloudfall-postgresql-backup.service failed\n"
    )
    assert "pg_dump: error: connection to server failed" in text
    journal = (record / "journalctl").read_text(encoding="utf-8").splitlines()
    assert journal == [*journal_read, "--no-pager", "--output", "cat"]


def test_s026_7_a_long_journal_keeps_its_newest_lines_within_one_message(
    tmp_path: Path,
) -> None:
    paths = _install(tmp_path)
    tools = tmp_path / "tools"
    tools.mkdir()
    long_journal = (
        "#!/bin/sh\n"
        "i=0\n"
        'while [ "$i" -lt 100 ]; do printf "%080d\\n" "$i"; i=$((i + 1)); done\n'
        "echo newest line\n"
    )
    for name, script in (
        ("journalctl", long_journal),
        ("curl", FAKE_CURL),
        ("logger", FAKE_LOGGER),
        ("hostname", FAKE_HOSTNAME),
    ):
        (tools / name).write_text(script, encoding="utf-8")
        (tools / name).chmod(0o755)
    record = tmp_path / "record"
    record.mkdir()

    subprocess.run(  # noqa: S603 - the reporter the role installed
        [paths["cloudfall_alerting_unit_failed"], "cloudfall-redis-backup.service"],
        check=True,
        timeout=60,
        env={"PATH": f"{tools}{os.pathsep}/usr/bin:/bin", "RECORD": str(record)},
    )

    sent = (record / "curl").read_text(encoding="utf-8")
    text = sent[sent.index("text=") + len("text=") : sent.index("\n--output")]
    assert text.startswith("[db1.example.internal] unit cloudfall-redis-backup.service")
    assert text.endswith("newest line")
    assert len(text) < 4096


def test_s026_7_a_long_multibyte_journal_is_cut_on_a_character(
    tmp_path: Path,
) -> None:
    """Under the C locale too, the cut never splits a UTF-8 character."""
    paths = _install(tmp_path)
    tools = tmp_path / "tools"
    tools.mkdir()
    journal = tmp_path / "journal"
    # 8001 bytes: a byte-wise cut to the last 3500 lands inside an "é"
    journal.write_text("é" * 4000 + "a\n", encoding="utf-8")
    for name, script in (
        ("journalctl", '#!/bin/sh\ncat "$JOURNAL"\n'),
        ("curl", FAKE_CURL),
        ("logger", FAKE_LOGGER),
        ("hostname", FAKE_HOSTNAME),
    ):
        (tools / name).write_text(script, encoding="utf-8")
        (tools / name).chmod(0o755)
    record = tmp_path / "record"
    record.mkdir()

    subprocess.run(  # noqa: S603 - the reporter the role installed
        [paths["cloudfall_alerting_unit_failed"], "cloudfall-redis-backup.service"],
        check=True,
        timeout=60,
        env={
            "PATH": f"{tools}{os.pathsep}/usr/bin:/bin",
            "RECORD": str(record),
            "JOURNAL": str(journal),
            "LC_ALL": "C",
        },
    )

    sent = (record / "curl").read_bytes().decode("utf-8")
    text = sent[sent.index("text=") + len("text=") : sent.index("\n--output")]
    assert text.endswith("\n" + "é" * 3499 + "a")
    assert len(text) < 4096


def test_s026_7_the_reporter_needs_one_unit(tmp_path: Path) -> None:
    paths = _install(tmp_path)

    done = subprocess.run(  # noqa: S603 - the reporter the role installed
        [paths["cloudfall_alerting_unit_failed"]],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )

    assert done.returncode == 2
    assert "usage: cloudfall-unit-failed UNIT" in done.stderr
