"""A declared value reaches a role's shell script as one literal word (#807).

``AbsolutePath`` accepts ``$``, backticks, quotes and backslashes, so each shell
template renders such a value through Ansible's ``quote`` filter: the
rendered script parses, and running its assignments gives the value back
as it was declared, running nothing it holds.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest
from ansible.plugins.filter.core import quote
from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROLES = Path(__file__).parents[2] / "engine" / "ansible" / "roles"
BASH = shutil.which("bash")


@dataclass(frozen=True)
class ShellTemplate:
    """A role's shell template, the variable holding the declared value."""

    role: str
    name: str
    variable: str

    def render(self, directory: str) -> str:
        """Render the template with ``directory`` as the declared value."""
        environment = Environment(  # noqa: S701 - renders shell, not HTML
            loader=FileSystemLoader(ROLES / self.role / "templates"),
            undefined=StrictUndefined,
            keep_trailing_newline=True,
            trim_blocks=True,
        )
        environment.filters["quote"] = quote
        return environment.get_template(self.name).render(_variables(directory))


def _variables(directory: str) -> dict[str, object]:
    backup = {"directory": directory, "retentionDays": 7}
    return {
        "cloudfall_mariadb_service": {
            "id": "main",
            "backup": backup,
            "mariadb": {"databases": [{"name": "app"}]},
        },
        "cloudfall_postgresql_service": {
            "id": "main",
            "backup": backup,
            "bind": {"port": 5432},
            "postgresql": {"databases": [{"name": "app"}]},
        },
        "cloudfall_redis_service": {
            "id": "main",
            "backup": backup,
            "bind": {"port": 6379},
        },
        "cloudfall_rabbitmq_service": {
            "id": "main",
            "backup": backup,
            "rabbitmq": {"vhosts": [{"name": "/"}, {"name": "jobs"}]},
        },
        "cloudfall_rabbitmq_ctl": "/usr/sbin/rabbitmqctl",
        "cloudfall_rabbitmq_bin_directory": "/usr/lib/rabbitmq/bin",
        "cloudfall_rabbitmq_scratch_directory": "/var/lib/rabbitmq/scratch",
        "cloudfall_rabbitmq_scratch_node_name": "scratch@localhost",
        "cloudfall_rabbitmq_user": "rabbitmq",
        "cloudfall_rabbitmq_scratch_ports": {
            "amqp": 5673,
            "distribution": 25673,
            "epmd": 4370,
        },
        "cloudfall_rabbitmq_scratch_watermark_mb": 256,
        "cloudfall_rabbitmq_meminfo_path": "/proc/meminfo",
        "cloudfall_alerting_root": directory,
        "cloudfall_alerting_channel": {"id": "ops"},
    }


TEMPLATES = [
    ShellTemplate("cloudfall_mariadb", "backup.sh.j2", "backup_directory"),
    ShellTemplate("cloudfall_mariadb", "restore-check.sh.j2", "backup_directory"),
    ShellTemplate("cloudfall_postgresql", "backup.sh.j2", "backup_directory"),
    ShellTemplate("cloudfall_postgresql", "restore-check.sh.j2", "backup_directory"),
    ShellTemplate("cloudfall_redis", "backup.sh.j2", "backup_directory"),
    ShellTemplate("cloudfall_redis", "restore-check.sh.j2", "backup_directory"),
    ShellTemplate("cloudfall_rabbitmq", "backup.sh.j2", "backup_directory"),
    ShellTemplate("cloudfall_rabbitmq", "restore-check.sh.j2", "backup_directory"),
    ShellTemplate("cloudfall_alerting", "cloudfall-alert.j2", "directory"),
]


def _bash(*arguments: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    assert BASH is not None
    return subprocess.run(  # noqa: S603 - bash on a script this test rendered
        [BASH, *arguments],
        capture_output=True,
        check=False,
        cwd=cwd,
        encoding="utf-8",
        timeout=30,
    )


def _assignments(script: str, variable: str) -> str:
    """Return the script up to and with the line assigning ``variable``."""
    lines = script.splitlines()
    (index,) = (
        number for number, line in enumerate(lines) if line.startswith(f"{variable}=")
    )
    return "\n".join(lines[: index + 1]) + "\n"


@pytest.mark.parametrize(
    "template", TEMPLATES, ids=[f"{t.role}/{t.name}" for t in TEMPLATES]
)
@pytest.mark.parametrize(
    "suffix",
    ["$(touch pwned)", '`touch pwned`"$(touch pwned)\\'],
    ids=["substitution", "quotes-and-backticks"],
)
def test_807_a_declared_value_is_one_literal_shell_word(
    template: ShellTemplate, suffix: str, tmp_path: Path
) -> None:
    directory = f"/srv/backup/{suffix}"
    script = template.render(directory)
    rendered = tmp_path / "script.sh"
    rendered.write_text(script, encoding="utf-8")

    parsed = _bash("-n", str(rendered), cwd=tmp_path)
    assert parsed.returncode == 0, parsed.stderr

    expected = directory
    if template.role == "cloudfall_alerting":
        expected = f"{directory}/ops"
    probe = tmp_path / "probe.sh"
    probe.write_text(
        _assignments(script, template.variable)
        + f'printf "%s" "${{{template.variable}}}"\n',
        encoding="utf-8",
    )
    ran = _bash(str(probe), cwd=tmp_path)

    assert not (tmp_path / "pwned").exists()
    assert ran.returncode == 0, ran.stderr
    assert ran.stdout == expected
