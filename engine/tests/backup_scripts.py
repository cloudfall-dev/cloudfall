"""The four kinds' backup scripts, rendered as Ansible's template module renders them.

S-026 ends a backup script with the off-host copy step only when the service
declares ``backup.offHost``; every other script must stay byte for byte as
it was. ``CASES`` names one service of each shape the templates branch on,
and ``engine/tests/golden/before-s026`` holds each as it rendered before
S-026.
"""

from __future__ import annotations

from pathlib import Path

from role_templates import role_environment

ROOT = Path(__file__).parents[2]
ROLES = ROOT / "engine" / "ansible" / "roles"
GOLDEN = Path(__file__).parent / "golden" / "before-s026"
KINDS = ("postgresql", "redis", "mariadb", "rabbitmq")

_BACKUP = {
    "onCalendar": "daily",
    "retentionDays": 7,
}
_MARIADB_DATABASES = [{"name": "billing"}, {"name": "crm"}]
CASES: dict[str, tuple[str, dict[str, object]]] = {
    "postgresql": (
        "postgresql",
        {
            "cloudfall_postgresql_service": {
                "id": "postgresql-main",
                "bind": {"address": "127.0.0.1", "port": 5432},
                "postgresql": {
                    "majorVersion": "17",
                    "databases": [{"name": "billing"}, {"name": "crm"}],
                },
                "backup": {
                    "directory": "/var/backups/cloudfall/postgresql-main",
                    **_BACKUP,
                },
            }
        },
    ),
    "redis": (
        "redis",
        {
            "cloudfall_redis_service": {
                "id": "redis-cache",
                "bind": {"address": "127.0.0.1", "port": 6379},
                "backup": {
                    "directory": "/var/backups/cloudfall/redis-cache",
                    **_BACKUP,
                },
            }
        },
    ),
    "mariadb-standalone": (
        "mariadb",
        {
            "cloudfall_mariadb_service": {
                "id": "mariadb-main",
                "mariadb": {"databases": _MARIADB_DATABASES},
                "backup": {
                    "directory": "/var/backups/cloudfall/mariadb-main",
                    **_BACKUP,
                },
            },
            "cloudfall_mariadb_no_database_pattern": "#mysql50#%",
        },
    ),
    "mariadb-primary": (
        "mariadb",
        {
            "cloudfall_mariadb_service": {
                "id": "mariadb-main",
                "mariadb": {
                    "databases": _MARIADB_DATABASES,
                    "replication": {"role": "primary"},
                },
                "backup": {
                    "directory": "/var/backups/cloudfall/mariadb-main",
                    **_BACKUP,
                },
            },
            "cloudfall_mariadb_no_database_pattern": "#mysql50#%",
        },
    ),
    "mariadb-replica": (
        "mariadb",
        {
            "cloudfall_mariadb_service": {
                "id": "mariadb-replica",
                "mariadb": {"databases": [], "replication": {"role": "replica"}},
                "backup": {
                    "directory": "/var/backups/cloudfall/mariadb-replica",
                    **_BACKUP,
                },
            },
            "cloudfall_mariadb_no_database_pattern": "#mysql50#%",
        },
    ),
    "mariadb-no-database": (
        "mariadb",
        {
            "cloudfall_mariadb_service": {
                "id": "mariadb-empty",
                "mariadb": {"databases": []},
                "backup": {
                    "directory": "/var/backups/cloudfall/mariadb-empty",
                    **_BACKUP,
                },
            },
            "cloudfall_mariadb_no_database_pattern": "#mysql50#%",
        },
    ),
    "rabbitmq": (
        "rabbitmq",
        {
            "cloudfall_rabbitmq_service": {
                "id": "rabbitmq-main",
                "rabbitmq": {"vhosts": [{"name": "/"}, {"name": "orders"}]},
                "backup": {
                    "directory": "/var/backups/cloudfall/rabbitmq-main",
                    **_BACKUP,
                },
            },
            "cloudfall_rabbitmq_ctl": "/usr/sbin/rabbitmqctl",
        },
    ),
}


def render_backup_script(kind: str, variables: dict[str, object]) -> str:
    """Render a kind's ``backup.sh.j2`` with Ansible's whitespace rules."""
    environment = role_environment(ROLES / f"cloudfall_{kind}" / "templates")
    return environment.get_template("backup.sh.j2").render(variables)
