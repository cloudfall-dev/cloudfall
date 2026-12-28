"""ClickHouse backups and the restore drill (S-022-17, S-022-18, #578).

The rendered ``cloudfall-clickhouse-backup`` and
``cloudfall-clickhouse-restore-check`` run for real against a stand-in
``clickhouse-client`` that keeps the server in a JSON file. Its ``BACKUP``
writes the layout ClickHouse writes (``metadata/<db>.sql``,
``metadata/<db>/<table>.sql``, ``data/<db>/<table>/<part>/count.txt``, names
escaped), and its ``RESTORE`` reads that layout back on its own, so the count
file the backup sums is checked against an independent reading. It models
what the drill must never do: a database made Replicated on the live
database's Keeper path appears on the other replica, and a table keeps its
Keeper path until it is dropped with ``SYNC``. ``df`` and ``du`` are
stand-ins too, so the space check can be driven. What only a live server
proves (the layout of a real backup, the statuses, the Keeper paths a real
drop removes) is listed in the pull request as unverified.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, cast

import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import init_plugin_loader
from ansible.template import Templar, trust_as_template
from cloudfall.clickhouse import SCRATCH_PREFIX

init_plugin_loader()

ROOT = Path(__file__).parents[2]
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_clickhouse"
BACKUP_PLAYBOOK = ROOT / "engine" / "ansible" / "playbooks" / "backup.yml"
SCRATCH = "cloudfall_restore_check"
MARKER = "cloudfall restore drill"
LIVE_PATH = "/clickhouse/databases/events"
DAY = 24 * 60 * 60

STAND_IN = r"""
import json, os, re, sys, uuid
from pathlib import Path
from urllib.parse import unquote

STATE = Path(__STATE__)
LOG = Path(__LOG__)
tool = Path(sys.argv[0]).name
argv = sys.argv[1:]
with LOG.open("a", encoding="utf-8") as log:
    log.write(json.dumps([tool, *argv]) + "\n")
state = json.loads(STATE.read_text(encoding="utf-8"))

if tool == "df":
    space = state["space"]
    print("     1B-blocks         Avail")
    print(f"{space['size']} {space['avail']}")
    sys.exit(0)
if tool == "du":
    root = Path(argv[-1])
    total = sum(path.stat().st_size for path in root.rglob("*") if path.is_file())
    print(f"{total}\t{root}")
    sys.exit(0)


def fail(code, message):
    print(f"Code: {code}. DB::Exception: {message}", file=sys.stderr)
    sys.exit(code)


def save():
    STATE.write_text(json.dumps(state), encoding="utf-8")


def escape(name):
    return "".join(
        char if re.fullmatch(r"[A-Za-z0-9_]", char) else
        "".join(f"%{byte:02X}" for byte in char.encode("utf-8"))
        for char in name
    )


def keeper_path(table):
    if table.get("literal"):
        return table["literal"].replace("{uuid}", table["uuid"])
    return f"/clickhouse/tables/{table['uuid']}/clickhouse-main"


def statement(database, name, table):
    kind = table.get("kind", "table")
    if kind == "view":
        return f"CREATE VIEW {database}.{name} AS SELECT 1"
    if kind == "materialized":
        return (f"CREATE MATERIALIZED VIEW {database}.{name}\nENGINE = MergeTree\n"
                "ORDER BY tuple() AS SELECT 1")
    engine = table.get("engine", "ReplicatedMergeTree")
    if table.get("literal"):
        # Quoted as ClickHouse writes a string literal
        literal = table["literal"].replace("\\", "\\\\").replace("'", "\\'")
        engine += f"('{literal}', '{{replica}}')"
    return (f"CREATE TABLE {database}.{name} UUID '{table['uuid']}'\n(\n"
            f"    `id` UInt64\n)\nENGINE = {engine}\nORDER BY id")


def backup(names, disk, target):
    if "deduplicate_files = 0" not in query:
        fail(36, "the stand-in writes a backup without deduplication only")
    root = Path(state["disks"][disk]) / target
    if root.exists():
        fail(598, f"backup {target} already exists")
    for database in names:
        if database not in state["databases"]:
            fail(81, f"database {database} does not exist")
        metadata = root / "metadata"
        (metadata / database).mkdir(parents=True, exist_ok=True)
        (metadata / f"{database}.sql").write_text(
            f"CREATE DATABASE {database}\nENGINE = Replicated('{LIVE_PATH}', "
            "'{shard}', '{replica}')", encoding="utf-8")
        for name, table in state["databases"][database]["tables"].items():
            (metadata / database / f"{escape(name)}.sql").write_text(
                statement(database, name, table), encoding="utf-8")
            for number, rows in enumerate(table.get("parts", [])):
                part = root / "data" / database / escape(name) / f"all_{number}"
                part.mkdir(parents=True)
                (part / "count.txt").write_text(str(rows), encoding="utf-8")
                (part / "data.bin").write_bytes(b"x" * rows)
                # A projection's own count is no row of the table
                projection = part / "totals.proj"
                projection.mkdir()
                (projection / "count.txt").write_text("1", encoding="utf-8")
    if state.get("backup_fails"):
        start("CREATING_BACKUP", "BACKUP_FAILED", "the stand-in's backup failed")
        return
    (root / ".backup").write_text("<config/>", encoding="utf-8")
    start("CREATING_BACKUP", state.get("backup_status", "BACKUP_CREATED"), "")


def start(running, status, error):
    # ASYNC: the id and the running status now; system.backups answers the
    # running status once more, then the one it ended with
    operation = str(uuid.uuid4())
    state["operations"][operation] = {
        "running": running, "status": status, "error": error, "polls": 1}
    print(f"{operation}\t{running}")


def restore(source, target, disk, name):
    root = Path(state["disks"][disk]) / name
    if not (root / "metadata" / f"{source}.sql").is_file():
        fail(607, f"backup {name} holds no database {source}")
    must_exist = "create_database = 'must-exist'" in query
    if must_exist:
        if target not in state["databases"]:
            fail(81, f"database {target} does not exist")
        if "allow_different_database_def = 1" not in query:
            fail(608, f"database {target} differs from the one in the backup")
    else:
        if target in state["databases"]:
            fail(82, f"database {target} already exists")
        # Made from the backup: Replicated on the live database's path, so
        # the other replica makes it too
        state["databases"][target] = {"engine": "Replicated", "comment": "",
                                      "tables": {}}
        state["other_replica"].append(target)
    tables = state["databases"][target]["tables"]
    for path in sorted((root / "metadata" / source).glob("*.sql")):
        text = path.read_text(encoding="utf-8")
        table = unquote(path.name.removesuffix(".sql"))
        if not text.startswith("CREATE TABLE"):
            tables[table] = {"kind": "view", "parts": []}
            continue
        literal = re.search(r"MergeTree\('((?:[^'\\]|\\.)*)'", text)
        data = root / "data" / source / path.name.removesuffix(".sql")
        rows = [
            int((part / "count.txt").read_text(encoding="utf-8"))
            for part in sorted(data.glob("*"))
            if part.is_dir()
        ]
        if state.get("lose_row") and rows:
            rows[0] -= 1
        restored = {"uuid": str(uuid.uuid4()), "parts": rows}
        if literal:
            restored["literal"] = re.sub(r"\\(.)", r"\1", literal[1])
        if keeper_path(restored) in state["keeper"]:
            fail(253, f"replica {keeper_path(restored)}/replicas/h1 already exists")
        state["keeper"].append(keeper_path(restored))
        tables[table] = restored
    start("RESTORING", state.get("restore_status", "RESTORED"), "")


query = " ".join(argv[argv.index("--query") + 1].split())
found = re.fullmatch(
    r"BACKUP (.+) TO Disk\('(\w+)', '([^']+)'\) SETTINGS (.+) ASYNC FORMAT TSVRaw",
    query)
if found:
    names = [item.strip().removeprefix("DATABASE ") for item in found[1].split(",")]
    backup(names, found[2], found[3])
    save()
    sys.exit(0)
found = re.fullmatch(
    r"RESTORE DATABASE (\w+) AS (\w+) FROM Disk\('(\w+)', '([^']+)'\)"
    r"(?: SETTINGS (.+))? ASYNC FORMAT TSVRaw", query)
if found:
    restore(found[1], found[2], found[3], found[4])
    save()
    sys.exit(0)
found = re.fullmatch(
    r"SELECT (status|error) FROM system\.backups WHERE id = '([^']+)' FORMAT TSVRaw",
    query)
if found:
    operation = state["operations"][found[2]]
    if found[1] == "error":
        print(operation["error"])
    elif operation["polls"] > 0:
        operation["polls"] -= 1
        print(operation["running"])
    else:
        print(operation["status"])
    save()
    sys.exit(0)
found = re.fullmatch(
    r"SELECT concat\('comment:', comment\) FROM system\.databases "
    r"WHERE name = '(\w+)' FORMAT TSVRaw", query)
if found:
    if found[1] in state["databases"]:
        print("comment:" + state["databases"][found[1]]["comment"])
    sys.exit(0)
found = re.fullmatch(
    r"CREATE DATABASE (\w+) ENGINE = (\w+)(\('[^']*'.*\))? COMMENT '([^']*)'", query)
if found:
    if found[1] in state["databases"]:
        fail(82, f"database {found[1]} already exists")
    state["databases"][found[1]] = {
        "engine": found[2], "comment": found[4], "tables": {}}
    if found[2] == "Replicated":
        state["other_replica"].append(found[1])
    save()
    sys.exit(0)
found = re.fullmatch(r"DROP DATABASE (\w+)( SYNC)?", query)
if found:
    dropped = state["databases"].pop(found[1])
    if found[2] and not state.get("keeper_stays"):
        for table in dropped["tables"].values():
            if table.get("kind", "table") != "table":
                continue
            if keeper_path(table) in state["keeper"]:
                state["keeper"].remove(keeper_path(table))
    save()
    sys.exit(0)
found = re.fullmatch(
    r"SELECT name, total_rows FROM system\.tables WHERE database = '(\w+)' "
    r"AND engine LIKE '%MergeTree' AND NOT startsWith\(name, '\.inner'\) FORMAT TSVRaw",
    query)
if found:
    for name, table in sorted(state["databases"][found[1]]["tables"].items()):
        if table.get("kind", "table") == "table":
            print(f"{name}\t{sum(table['parts'])}")
    sys.exit(0)
found = re.fullmatch(
    r"SELECT zookeeper_path FROM system\.replicas WHERE database = '(\w+)' "
    r"FORMAT TSVRaw", query)
if found:
    for table in state["databases"][found[1]]["tables"].values():
        if table.get("kind", "table") == "table":
            print(keeper_path(table))
    sys.exit(0)
params = dict(
    item.removeprefix("--param_").split("=", 1)
    for item in argv if item.startswith("--param_")
)
if query == (
    "SELECT count() FROM system.zookeeper WHERE path = {path:String} "
    "AND name = {name:String} FORMAT TSVRaw"
):
    print(int(f"{params['path']}/{params['name']}" in state["keeper"]))
    sys.exit(0)
fail(62, f"the stand-in knows no statement {query!r}")
"""


def _live() -> dict[str, Any]:
    """Return a server holding events, with names a backup path escapes."""
    return {
        "databases": {
            "events": {
                "engine": "Replicated",
                "comment": "cloudfall-managed",
                "tables": {
                    "hits": {
                        "uuid": "6b1e0000-0000-4000-8000-000000000001",
                        "parts": [3, 2],
                    },
                    "Daily Totals": {
                        "uuid": "6b1e0000-0000-4000-8000-000000000002",
                        "parts": [4],
                        "engine": "ReplicatedSummingMergeTree",
                    },
                    "empty": {
                        "uuid": "6b1e0000-0000-4000-8000-000000000003",
                        "parts": [],
                    },
                    "recent": {
                        "uuid": "6b1e0000-0000-4000-8000-000000000004",
                        "kind": "view",
                    },
                    "per_day": {
                        "uuid": "6b1e0000-0000-4000-8000-000000000005",
                        "kind": "materialized",
                    },
                },
            },
            "reports": {
                "engine": "Replicated",
                "comment": "cloudfall-managed",
                "tables": {
                    "monthly": {
                        "uuid": "6b1e0000-0000-4000-8000-000000000006",
                        "parts": [7],
                    },
                },
            },
        },
        "keeper": [
            "/clickhouse/tables/6b1e0000-0000-4000-8000-000000000001/clickhouse-main",
            "/clickhouse/tables/6b1e0000-0000-4000-8000-000000000002/clickhouse-main",
            "/clickhouse/tables/6b1e0000-0000-4000-8000-000000000003/clickhouse-main",
            "/clickhouse/tables/6b1e0000-0000-4000-8000-000000000006/clickhouse-main",
        ],
        "other_replica": [],
        "operations": {},
        "space": {"size": 100_000_000, "avail": 80_000_000},
    }


EXPECTED_COUNTS = (
    "events\tDaily Totals\t4\nevents\tempty\t0\nevents\thits\t5\nreports\tmonthly\t7\n"
)


def _trusted(value: object) -> object:
    """Trust the role's own defaults as templates, as Ansible trusts a role's files."""
    if isinstance(value, str):
        return trust_as_template(value)
    if isinstance(value, dict):
        return {key: _trusted(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_trusted(item) for item in value]
    return value


def _defaults() -> dict[str, object]:
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text("utf-8"))
    assert isinstance(defaults, dict)
    return cast("dict[str, object]", defaults)


def _service(directory: Path, *databases: str) -> dict[str, object]:
    return {
        "id": "clickhouse-main",
        "serviceKind": "clickhouse",
        "environment": "production",
        "server": "h1",
        "bind": {"address": "127.0.0.1", "port": 9000},
        "clickhouse": {
            "version": "26.8.37.168",
            "maxServerMemoryMb": 4096,
            "replicas": ["h1"],
            "keeper": {"servers": ["h1"]},
            "databases": [
                {
                    "name": name,
                    "owner": name,
                    "passwordRef": {
                        "environment": "production",
                        "path": "/services/clickhouse-main",
                        "key": "PASSWORD",
                    },
                }
                for name in databases
            ],
        },
        "backup": {
            "directory": str(directory),
            "onCalendar": "*-*-* 02:40:00 UTC",
            "restoreCheckOnCalendar": "Sun *-*-* 05:30:00 UTC",
            "retentionDays": 14,
        },
    }


def _render(name: str, **variables: object) -> str:
    """Render one of the role's templates with Ansible's templating."""
    templar = Templar(
        loader=DataLoader(),
        variables={
            **{key: _trusted(value) for key, value in _defaults().items()},
            "cloudfall_server_id": "h1",
            "cloudfall_clickhouse_service": _service(
                Path("/var/backups/cloudfall/clickhouse-main"), "events"
            ),
            **variables,
        },
    )
    text = (ROLE / "templates" / name).read_text("utf-8")
    return str(templar.template(trust_as_template(text)))


class Home:
    """A backup directory, the stand-in server and the two rendered scripts."""

    def __init__(
        self, tmp_path: Path, *databases: str, directory: str = "backups"
    ) -> None:
        """Write the stand-ins and render the scripts for ``databases``."""
        self.tmp_path = tmp_path
        self.backups = tmp_path / directory
        self.backups.mkdir(parents=True)
        self.backups.chmod(0o700)
        self.tools = tmp_path / "bin"
        self.tools.mkdir()
        self.state_path = tmp_path / "server.json"
        self.state_path.write_text(
            json.dumps({**_live(), "disks": {"cloudfall_backups": str(self.backups)}}),
            encoding="utf-8",
        )
        self.log = tmp_path / "calls.log"
        self.log.touch()
        script = (
            STAND_IN.replace("__STATE__", repr(str(self.state_path)))
            .replace("__LOG__", repr(str(self.log)))
            .replace("{LIVE_PATH}", LIVE_PATH)
        )
        for tool in ("clickhouse-client", "df", "du"):
            path = self.tools / tool
            path.write_text(f"#!{sys.executable}\n{script}", encoding="utf-8")
            path.chmod(0o700)
        self.config = tmp_path / "cloudfall-client.xml"
        self.config.write_text("<config/>\n", encoding="utf-8")
        self.data = tmp_path / "data"
        self.data.mkdir()
        service = _service(self.backups, *(databases or ("events", "reports")))
        for template in ("backup.sh.j2", "restore-check.sh.j2"):
            (tmp_path / template.removesuffix(".j2")).write_text(
                _render(
                    template,
                    cloudfall_clickhouse_service=service,
                    cloudfall_clickhouse_client=str(self.tools / "clickhouse-client"),
                    cloudfall_clickhouse_client_config_path=str(self.config),
                    cloudfall_clickhouse_data_path=str(self.data),
                    cloudfall_clickhouse_backup_poll_seconds=0,
                ),
                encoding="utf-8",
            )

    def run(self, script: str) -> subprocess.CompletedProcess[str]:
        """Run one rendered script with the stand-ins first on PATH."""
        return subprocess.run(  # noqa: S603 - the rendered script under test.
            [
                "/usr/bin/env",
                f"PATH={self.tools}:/usr/bin:/bin",
                "bash",
                str(self.tmp_path / script),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def backup(self) -> subprocess.CompletedProcess[str]:
        """Run cloudfall-clickhouse-backup and require it to pass."""
        done = self.run("backup.sh")
        assert done.returncode == 0, done.stderr
        return done

    def drill(self) -> subprocess.CompletedProcess[str]:
        """Run cloudfall-clickhouse-restore-check."""
        return self.run("restore-check.sh")

    @property
    def state(self) -> dict[str, Any]:
        """Return what the stand-in server holds now."""
        return cast("dict[str, Any]", json.loads(self.state_path.read_text("utf-8")))

    def update(self, **changes: object) -> None:
        """Change the stand-in server's state."""
        self.state_path.write_text(
            json.dumps({**self.state, **changes}), encoding="utf-8"
        )

    def queries(self) -> list[str]:
        """Return every query the stand-in client was given, in order."""
        found: list[str] = []
        for line in self.log.read_text("utf-8").splitlines():
            call = json.loads(line)
            if call[0] == "clickhouse-client":
                found.append(" ".join(call[call.index("--query") + 1].split()))
        return found

    def backups_made(self) -> list[Path]:
        """Return the backups in the backup directory, oldest first."""
        return sorted(path for path in self.backups.iterdir() if path.is_dir())


# proves: S-022-17
def test_s022_17_backup_run_writes_one_backup_and_one_count_file(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)

    done = home.backup()

    (backup,) = home.backups_made()
    counts = backup.with_name(backup.name + ".counts")
    assert sorted(path.name for path in home.backups.iterdir()) == [
        backup.name,
        counts.name,
    ]
    assert backup.name.startswith("clickhouse-main-")
    # Summed from each part's count.txt, never a projection's, with the
    # names a backup path escapes read back; no view and no inner table
    assert counts.read_text("utf-8") == EXPECTED_COUNTS
    assert stat.S_IMODE(counts.stat().st_mode) == 0o600
    # The receipt keeps the last lines: they name the backup
    assert done.stdout.splitlines()[-1] == (
        f"backed up events reports: {backup} (4 tables, 16 rows)"
    )
    # One BACKUP of every declared database, through the backup disk, every
    # file written so each part's count is there to read; run ASYNC, and
    # waited for until the server ends it
    (operation,) = home.state["operations"]
    sent, *polls = home.queries()
    assert sent == (
        "BACKUP DATABASE events, DATABASE reports TO Disk('cloudfall_backups', "
        f"'{backup.name}') SETTINGS deduplicate_files = 0 ASYNC FORMAT TSVRaw"
    )
    # The status of that BACKUP, read until it is no longer CREATING_BACKUP
    assert len(polls) == 2
    for poll in polls:
        assert poll.startswith("SELECT status FROM system.backups WHERE id = ")
        assert poll.endswith(f"'{operation}' FORMAT TSVRaw")


# proves: S-022-17
def test_s022_17_a_backup_the_server_does_not_report_created_fails(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    home.update(backup_status="BACKUP_FAILED")

    done = home.run("backup.sh")

    assert done.returncode != 0
    assert "ended as BACKUP_FAILED, not BACKUP_CREATED" in done.stderr
    # Nothing half-written is left
    assert list(home.backups.iterdir()) == []


def test_a_backup_that_fails_half_way_leaves_nothing(tmp_path: Path) -> None:
    home = Home(tmp_path)
    home.update(backup_fails=True)

    done = home.run("backup.sh")

    assert done.returncode != 0
    assert (
        "ended as BACKUP_FAILED, not BACKUP_CREATED: the stand-in's backup failed"
    ) in done.stderr
    assert list(home.backups.iterdir()) == []


# proves: S-022-17
def test_s022_17_verify_restores_each_database_into_a_scratch_database(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    home.backup()
    (backup,) = home.backups_made()
    keeper = home.state["keeper"]

    done = home.drill()

    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines() == [
        (
            f"restore check passed for events: {backup} (3 tables, 9 rows, as in "
            "the count file)"
        ),
        (
            f"restore check passed for reports: {backup} (1 tables, 7 rows, as in "
            "the count file)"
        ),
    ]
    state = home.state
    # The scratch database is gone, and every Keeper path of it with it
    assert SCRATCH not in state["databases"]
    assert state["keeper"] == keeper
    # The scratch database never existed on the other replica
    assert state["other_replica"] == []
    # The live databases were never written to
    assert state["databases"] == _live()["databases"]
    queries = home.queries()[1:]
    creates = [query for query in queries if query.startswith("CREATE DATABASE")]
    create = f"CREATE DATABASE {SCRATCH} ENGINE = Atomic COMMENT '{MARKER}'"
    assert creates == [create] * 2
    restores = [query for query in queries if query.startswith("RESTORE")]
    assert [query.split(" FROM ")[0] for query in restores] == [
        f"RESTORE DATABASE events AS {SCRATCH}",
        f"RESTORE DATABASE reports AS {SCRATCH}",
    ]
    assert all("create_database = 'must-exist'" in query for query in restores)
    drops = [query for query in queries if query.startswith("DROP")]
    assert drops == [f"DROP DATABASE {SCRATCH} SYNC"] * 2
    assert not [query for query in queries if "ON CLUSTER" in query]


# proves: S-022-17
def test_s022_17_a_row_inserted_after_the_backup_does_not_fail_the_drill(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    home.backup()
    state = home.state
    state["databases"]["events"]["tables"]["hits"]["parts"].append(1)
    state["databases"]["events"]["tables"]["empty"]["parts"].append(2)
    home.update(databases=state["databases"])

    done = home.drill()

    assert done.returncode == 0, done.stderr
    assert "(3 tables, 9 rows, as in the count file)" in done.stdout


# proves: S-022-17
def test_s022_17_with_no_backup_verify_fails_and_says_so(tmp_path: Path) -> None:
    home = Home(tmp_path)
    # Neither a backup by another name nor a lone count file is a backup
    (home.backups / "clickhouse-main-manual").mkdir()
    (home.backups / "clickhouse-main-20261001T024000Z.counts").write_text("")

    done = home.drill()

    assert done.returncode != 0
    assert f"no backup found for service clickhouse-main in {home.backups}" in (
        done.stderr
    )
    assert "restore check passed" not in done.stdout
    assert home.queries() == []


# proves: S-022-17
def test_s022_17_a_table_with_a_literal_keeper_path_fails_before_any_restore(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    state = home.state
    tables = state["databases"]["reports"]["tables"]
    tables["legacy"] = {
        "uuid": "6b1e0000-0000-4000-8000-000000000007",
        "parts": [2],
        "literal": "/clickhouse/tables/legacy/{shard}",
    }
    # A path made from the identifier is the table's own
    tables["own"] = {
        "uuid": "6b1e0000-0000-4000-8000-000000000008",
        "parts": [1],
        "literal": "/clickhouse/tables/{uuid}/{shard}",
    }
    home.update(databases=state["databases"])
    home.backup()
    before = home.state
    sent = len(home.queries())

    done = home.drill()

    assert done.returncode != 0
    assert "restore check refused before any restore" in done.stderr
    assert "reports.legacy ('/clickhouse/tables/legacy/{shard}')" in done.stderr
    assert "reports.own" not in done.stderr
    # Nothing was restored, created or dropped: the server was never asked
    assert home.queries()[sent:] == []
    assert home.state == before


def test_a_keeper_path_an_owner_wrote_never_becomes_part_of_a_statement(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    state = home.state
    # An owner's own path, with {uuid}, whose last node closes the quote
    state["databases"]["events"]["tables"]["odd"] = {
        "uuid": "6b1e0000-0000-4000-8000-000000000009",
        "parts": [1],
        "literal": "/clickhouse/tables/{uuid}/x'; DROP DATABASE reports; SELECT '",
    }
    home.update(databases=state["databases"])
    home.backup()

    done = home.drill()

    assert done.returncode == 0, done.stderr
    assert not [query for query in home.queries() if "DROP DATABASE reports" in query]
    assert "reports" in home.state["databases"]


# proves: S-022-17
def test_s022_17_a_restore_short_of_a_row_fails_and_drops_the_scratch_database(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    home.backup()
    home.update(lose_row=True)

    done = home.drill()

    assert done.returncode != 0
    assert "restore check failed for events" in done.stderr
    assert "in the count file, not restored as such:\nDaily Totals\t4" in done.stderr
    assert "restored, not in the count file as such:\nDaily Totals\t3" in done.stderr
    assert "restore check passed" not in done.stdout
    assert SCRATCH not in home.state["databases"]


# proves: S-022-17
def test_s022_17_a_keeper_path_the_drop_left_fails_the_drill(tmp_path: Path) -> None:
    home = Home(tmp_path)
    home.backup()
    home.update(keeper_stays=True)

    done = home.drill()

    assert done.returncode != 0
    assert "the scratch database left /clickhouse/tables/" in done.stderr
    assert SCRATCH not in home.state["databases"]


def test_a_restore_not_reported_as_restored_fails_and_drops_the_scratch_database(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    home.backup()
    home.update(restore_status="RESTORE_FAILED")

    done = home.drill()

    assert done.returncode != 0
    assert "ended as RESTORE_FAILED, not RESTORED" in done.stderr
    assert SCRATCH not in home.state["databases"]


def test_a_restore_that_would_leave_under_a_tenth_of_the_volume_fails(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    home.backup()
    (backup,) = home.backups_made()
    # The parts of events take 15 bytes in the backup; 15 and a tenth of 1000
    # are more than the 114 available
    home.update(space={"size": 1000, "avail": 114})

    done = home.drill()

    assert done.returncode != 0
    assert (
        "restore check failed for events: restoring its 15 bytes would leave "
        f"{home.data} with less than a tenth of its 1000 bytes (114 available)"
    ) in done.stderr
    assert not [query for query in home.queries() if query.startswith("RESTORE")]
    assert SCRATCH not in home.state["databases"]
    assert backup.is_dir()
    # With 115 available, 100 are left: a tenth exactly
    home.update(space={"size": 1000, "avail": 115})
    assert home.drill().returncode == 0


def test_a_backup_without_its_count_file_fails(tmp_path: Path) -> None:
    home = Home(tmp_path)
    home.backup()
    (backup,) = home.backups_made()
    backup.with_name(backup.name + ".counts").unlink()

    done = home.drill()

    assert done.returncode != 0
    assert "has no count file" in done.stderr
    assert SCRATCH not in home.state["databases"]


def test_a_scratch_database_the_drill_did_not_make_is_left_alone(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    home.backup()
    state = home.state
    state["databases"][SCRATCH] = {"engine": "Atomic", "comment": "", "tables": {}}
    home.update(databases=state["databases"])

    done = home.drill()

    assert done.returncode != 0
    assert "the restore drill did not make; it is left as it is" in done.stderr
    assert home.state["databases"][SCRATCH]["comment"] == ""


def test_a_scratch_database_a_stopped_drill_left_is_dropped_first(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    home.backup()
    state = home.state
    left = {"uuid": "6b1e0000-0000-4000-8000-00000000000a", "parts": [1]}
    state["databases"][SCRATCH] = {
        "engine": "Atomic",
        "comment": MARKER,
        "tables": {"hits": left},
    }
    state["keeper"].append(f"/clickhouse/tables/{left['uuid']}/clickhouse-main")
    home.update(databases=state["databases"], keeper=state["keeper"])

    done = home.drill()

    assert done.returncode == 0, done.stderr
    assert SCRATCH not in home.state["databases"]
    assert home.state["keeper"] == _live()["keeper"]


def test_a_database_declared_after_the_backup_fails_the_drill(tmp_path: Path) -> None:
    home = Home(tmp_path, "events")
    home.backup()
    later = Home(tmp_path / "later", "events", "reports")
    for path in home.backups.iterdir():
        target = later.backups / path.name
        path.rename(target)
    later.update(disks={"cloudfall_backups": str(later.backups)})

    done = later.drill()

    assert done.returncode != 0
    assert "restore check failed for reports:" in done.stderr
    assert "holds no such database" in done.stderr


def _age(path: Path, days: int) -> None:
    then = time.time() - days * DAY
    os.utime(path, (then, then))


def _old_backup(home: Home, name: str, days: int) -> tuple[Path, Path]:
    backup = home.backups / name
    (backup / "metadata").mkdir(parents=True)
    counts = home.backups / f"{name}.counts"
    counts.write_text("")
    for path in (backup, counts):
        _age(path, days)
    return backup, counts


# proves: S-022-18
def test_s022_18_backups_older_than_retention_days_are_gone_after_the_next_run(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    old = _old_backup(home, "clickhouse-main-20261001T024000Z", 20)
    recent = _old_backup(home, "clickhouse-main-20261110T024000Z", 5)
    # Names the backup did not write stay, however old
    foreign = [
        home.backups / "clickhouse-main-manual",
        home.backups / "clickhouse-mainx-20261001T024000Z",
        home.backups / "clickhouse-main-20261001T024000Z.keep",
    ]
    for path in foreign:
        path.mkdir()
        _age(path, 30)

    done = home.backup()

    assert not any(path.exists() for path in old)
    assert all(path.exists() for path in recent)
    assert all(path.exists() for path in foreign)
    assert "removed clickhouse-main-20261001T024000Z, older than 14 days" in done.stdout
    assert done.stdout.splitlines()[-1].startswith("backed up events reports:")


# proves: S-022-18
def test_s022_18_the_newest_backup_is_kept_even_when_older_than_retention_days(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    # A newest backup, by its name, older than retentionDays (the clock moved)
    newest = _old_backup(home, "clickhouse-main-20991231T024000Z", 30)
    older = _old_backup(home, "clickhouse-main-20261001T024000Z", 40)

    home.backup()

    assert all(path.exists() for path in newest)
    assert not any(path.exists() for path in older)


# proves: S-022-18
def test_s022_18_a_failed_backup_deletes_no_backup(tmp_path: Path) -> None:
    home = Home(tmp_path)
    old = _old_backup(home, "clickhouse-main-20261001T024000Z", 40)
    home.update(backup_status="BACKUP_FAILED")

    done = home.run("backup.sh")

    assert done.returncode != 0
    assert all(path.exists() for path in old)
    assert not [path for path in home.backups.iterdir() if path.suffix == ".part"]


# proves: S-022-18
def test_s022_18_a_second_run_in_the_same_second_deletes_no_backup(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    # Both runs read the same second from the clock
    clock = home.tools / "date"
    clock.write_text("#!/bin/sh\necho 20261224T024000Z\n", encoding="utf-8")
    clock.chmod(0o700)
    home.backup()
    (backup,) = home.backups_made()
    counts = backup.with_name(backup.name + ".counts")

    done = home.run("backup.sh")

    assert done.returncode != 0
    # The first run's backup and count file are still whole
    assert backup.is_dir()
    assert (backup / ".backup").is_file()
    assert counts.read_text("utf-8") == EXPECTED_COUNTS
    assert f"backup {backup.name} of service clickhouse-main exists" in done.stderr


# proves: S-022-18
def test_s022_18_a_run_racing_another_in_the_same_second_deletes_no_backup(
    tmp_path: Path,
) -> None:
    home = Home(tmp_path)
    clock = home.tools / "date"
    clock.write_text("#!/bin/sh\necho 20261224T024000Z\n", encoding="utf-8")
    clock.chmod(0o700)
    # The first run holds its BACKUP until released: the second run starts
    # after the first found the name free and before its BACKUP made it
    client = home.tools / "clickhouse-client"
    client.rename(home.tools / "clickhouse-client.real")
    client.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        '  *"BACKUP DATABASE"*)\n'
        '    if [ -n "${CF_HOLD:-}" ]; then\n'
        '      : > "${CF_HOLD}.waiting"\n'
        '      while [ ! -e "${CF_HOLD}" ]; do sleep 0.05; done\n'
        "    fi ;;\n"
        "esac\n"
        f'exec "{home.tools / "clickhouse-client.real"}" "$@"\n',
        encoding="utf-8",
    )
    client.chmod(0o700)
    release = tmp_path / "release"
    first = subprocess.Popen(  # noqa: S603 - the rendered script under test.
        [
            "/usr/bin/env",
            f"PATH={home.tools}:/usr/bin:/bin",
            f"CF_HOLD={release}",
            "bash",
            str(tmp_path / "backup.sh"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 60
    while not release.with_name("release.waiting").exists():
        assert first.poll() is None, first.communicate()
        assert time.monotonic() < deadline
        time.sleep(0.05)

    second = home.run("backup.sh")
    release.touch()
    first_out, first_err = first.communicate(timeout=60)

    # One of the two backed up; whichever failed removed nothing of it
    assert sorted([first.returncode == 0, second.returncode == 0]) == [False, True]
    (backup,) = home.backups_made()
    assert (backup / ".backup").is_file()
    counts = backup.with_name(backup.name + ".counts")
    assert counts.read_text("utf-8") == EXPECTED_COUNTS
    assert "exists already" in first_err + second.stderr, (first_out, second.stdout)


def test_a_service_without_databases_fails_both_scripts() -> None:
    service = _service(Path("/var/backups/cloudfall/clickhouse-main"))

    backup = _render("backup.sh.j2", cloudfall_clickhouse_service=service)
    drill = _render("restore-check.sh.j2", cloudfall_clickhouse_service=service)

    assert 'echo "service ${service} declares no database to back up" >&2' in backup
    assert 'echo "service ${service} declares no database to check" >&2' in drill
    assert "BACKUP" not in backup.split("declares no database")[1]


def _tasks(name: str) -> list[dict[str, Any]]:
    tasks = DataLoader().load_from_file(str(ROLE / "tasks" / name))
    assert isinstance(tasks, list)
    return cast("list[dict[str, Any]]", tasks)


def _task(name: str, tasks: list[dict[str, Any]]) -> dict[str, Any]:
    return next(task for task in tasks if task["name"] == name)


# proves: S-022-17
def test_s022_17_the_backup_disk_is_the_backup_directory() -> None:
    text = _render("94-cloudfall-backups.xml.j2")

    directory = "/var/backups/cloudfall/clickhouse-main/"
    assert f"<path>{directory}</path>" in text
    assert "<allowed_disk>cloudfall_backups</allowed_disk>" in text
    assert f"<allowed_path>{directory}</allowed_path>" in text
    managed = _defaults()["cloudfall_clickhouse_managed_config_files"]
    assert "94-cloudfall-backups.xml" in cast("list[str]", managed)


# A backup.directory an absolutePath allows, holding what a shell double quote
# or an XML element would read as its own syntax (#891).
AWKWARD = 'a"b$c`d<e&f'


def _assigned(script: str) -> str:
    """Return what the script's backup_directory assignment evaluates to."""
    (line,) = [
        line for line in script.splitlines() if line.startswith("backup_directory=")
    ]
    done = subprocess.run(  # noqa: S603 - the rendered line under test.
        ["/bin/bash", "-c", f'{line}\nprintf "%s" "${{backup_directory}}"'],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout


def test_the_scripts_quote_any_backup_directory(tmp_path: Path) -> None:
    directory = f"/var/backups/{AWKWARD}"
    service = _service(Path(directory), "events")

    for template in ("backup.sh.j2", "restore-check.sh.j2"):
        text = _render(template, cloudfall_clickhouse_service=service)
        script = tmp_path / template.removesuffix(".j2")
        script.write_text(text, encoding="utf-8")
        checked = subprocess.run(  # noqa: S603 - the rendered script under test.
            ["/bin/bash", "-n", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert checked.returncode == 0, (template, checked.stderr)
        assert _assigned(text) == directory, template
        # An ordinary path renders as one bare word, as the other kinds' do
        ordinary = _render(template)
        assert "\nbackup_directory=/var/backups/cloudfall/clickhouse-main\n" in ordinary


def test_the_backup_disk_escapes_any_backup_directory() -> None:
    directory = f"/var/backups/{AWKWARD}"
    service = _service(Path(directory), "events")

    root = ET.fromstring(  # noqa: S314 - the role's own file
        _render("94-cloudfall-backups.xml.j2", cloudfall_clickhouse_service=service)
    )

    assert root.findtext("storage_configuration/disks/cloudfall_backups/path") == (
        f"{directory}/"
    )
    assert root.findtext("backups/allowed_path") == f"{directory}/"


def test_a_backup_and_its_drill_run_in_any_backup_directory(tmp_path: Path) -> None:
    home = Home(tmp_path, directory=AWKWARD)
    home.backup()
    (backup,) = home.backups_made()

    done = home.drill()

    assert done.returncode == 0, done.stderr
    assert backup.parent.name == AWKWARD
    assert backup.with_name(backup.name + ".counts").read_text("utf-8") == (
        EXPECTED_COUNTS
    )


# proves: S-022-17
def test_s022_17_the_role_installs_the_scripts_and_timers_on_the_home_only() -> None:
    main = _tasks("main.yml")
    names = [task["name"] for task in main]
    # The calendars are checked before the host changes; the backup directory
    # exists before the server starts with its disk; the scripts come last
    assert names.index(
        "Validate the declared backup and restore-drill calendar expressions"
    ) < names.index("Install ClickHouse's repository")
    assert names.index("Create the backup directory") < names.index(
        "Install the managed server settings"
    )
    directory = _task("Create the backup directory", main)["ansible.builtin.file"]
    assert (directory["owner"], directory["group"], directory["mode"]) == (
        "clickhouse",
        "clickhouse",
        "0700",
    )
    # The shared backup root, root's, right before it (#342)
    assert names.index("Create the backup root") + 1 == names.index(
        "Create the backup directory"
    )
    root = _task("Create the backup root", main)["ansible.builtin.file"]
    assert (root["owner"], root["group"], root["mode"]) == ("root", "root", "0755")
    last = main[-1]
    assert last["name"] == (
        "Install the backups and the restore drill on the service's home"
    )
    assert last["when"] == "cloudfall_clickhouse_home | bool"
    installed = {
        task["ansible.builtin.template"]["dest"]: task
        for task in _tasks("backup.yml")
        if "ansible.builtin.template" in task
    }
    assert set(installed) == {
        "/usr/local/sbin/cloudfall-clickhouse-backup",
        "/usr/local/sbin/cloudfall-clickhouse-restore-check",
        "/etc/systemd/system/cloudfall-clickhouse-backup.service",
        "/etc/systemd/system/cloudfall-clickhouse-backup.timer",
        "/etc/systemd/system/cloudfall-clickhouse-restore-check.service",
        "/etc/systemd/system/cloudfall-clickhouse-restore-check.timer",
    }
    assert (
        installed["/etc/systemd/system/cloudfall-clickhouse-restore-check.timer"][
            "when"
        ]
        == "cloudfall_clickhouse_service.backup.restoreCheckOnCalendar is defined"
    )
    for unit in ("backup.service.j2", "restore-check.service.j2"):
        text = _render(unit)
        assert "User=clickhouse\n" in text
        assert "Requires=clickhouse-server.service\n" in text
    assert "OnCalendar=*-*-* 02:40:00 UTC\n" in _render("backup.timer.j2")
    assert "OnCalendar=Sun *-*-* 05:30:00 UTC\n" in _render("restore-check.timer.j2")


def test_the_scratch_database_takes_the_reserved_prefix() -> None:
    defaults = _defaults()
    assert defaults["cloudfall_clickhouse_scratch_database"] == SCRATCH
    assert SCRATCH.startswith(SCRATCH_PREFIX)
    assert defaults["cloudfall_clickhouse_scratch_comment"] == MARKER


# proves: S-022-17
def test_s022_17_backup_run_and_verify_run_the_clickhouse_scripts_as_clickhouse() -> (
    None
):
    plays = yaml.safe_load(BACKUP_PLAYBOOK.read_text("utf-8"))
    task = _task(
        "Execute the requested backup action as the service user", plays[1]["tasks"]
    )

    assert "'clickhouse': 'clickhouse'" in task["become_user"]
    assert (
        "cloudfall-{{ cloudfall_backup_item.serviceKind"
        in task["ansible.builtin.command"]["argv"][0]
    )
