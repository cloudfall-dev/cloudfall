"""Every parameter a playbook passes a role is an option of its argument spec.

#672. Ansible validates a ``roles:`` entry's parameters against the argument
spec of the role's entry point before the role's first task, and refuses one
the spec does not declare, so an undeclared parameter fails the play on every
host. The playbooks are read here as data, with Ansible's own split of a role
entry into its keywords and its parameters, so a parameter added to a
playbook without its option fails here rather than on a server. The vars of
an include_role or import_role task are held to the same spec, though Ansible
reads them as variables and does not validate them.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from ansible.playbook.role.include import RoleInclude

ANSIBLE = Path(__file__).parents[2] / "engine" / "ansible"
PLAYBOOKS = ANSIBLE / "playbooks"
ROLES = ANSIBLE / "roles"
ROLE_KEYWORDS = frozenset(RoleInclude.fattributes)
INCLUDE_ROLE = (
    "ansible.builtin.include_role",
    "ansible.builtin.import_role",
    "include_role",
    "import_role",
)
TASK_SECTIONS = ("pre_tasks", "tasks", "post_tasks", "handlers")
BLOCK_SECTIONS = ("block", "rescue", "always")


def _role_entries_of_tasks(
    tasks: list[dict[str, Any]], where: str
) -> list[tuple[str, str, str, set[str]]]:
    """Return each include_role/import_role task's role, entry point and vars."""
    found: list[tuple[str, str, str, set[str]]] = []
    for task in tasks:
        for key in INCLUDE_ROLE:
            if key in task:
                target = task[key]
                found.append(
                    (
                        where,
                        target["name"],
                        target.get("tasks_from", "main"),
                        set(task.get("vars", {})),
                    )
                )
        for section in BLOCK_SECTIONS:
            found.extend(_role_entries_of_tasks(task.get(section, []), where))
    return found


def _role_entries(path: Path) -> list[tuple[str, str, str, set[str]]]:
    """Return each role entry of a playbook: where, role, entry point, parameters."""
    where = str(path.relative_to(ANSIBLE))
    found: list[tuple[str, str, str, set[str]]] = []
    for play in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
        for entry in play.get("roles", []):
            if isinstance(entry, str):
                continue
            name = entry.get("role", entry.get("name"))
            parameters = {key for key in entry if key not in ROLE_KEYWORDS}
            found.append((where, name, "main", parameters))
        for section in TASK_SECTIONS:
            found.extend(_role_entries_of_tasks(play.get(section, []), where))
    return found


def _task_file_entries(path: Path) -> list[tuple[str, str, str, set[str]]]:
    tasks = yaml.safe_load(path.read_text(encoding="utf-8")) or []
    return _role_entries_of_tasks(tasks, str(path.relative_to(ANSIBLE)))


def _all_entries() -> list[tuple[str, str, str, set[str]]]:
    found: list[tuple[str, str, str, set[str]]] = []
    for path in sorted(PLAYBOOKS.glob("*.yml")):
        found.extend(_role_entries(path))
    task_files = sorted(PLAYBOOKS.glob("tasks/**/*.yml")) + sorted(
        ROLES.glob("*/tasks/**/*.yml")
    )
    for path in task_files:
        found.extend(_task_file_entries(path))
    return found


ENTRIES = _all_entries()


def _options(role: str, entry_point: str) -> set[str] | None:
    """Return the options of a role's entry point, or None when it has no spec."""
    spec_path = ROLES / role / "meta" / "argument_specs.yml"
    if not spec_path.is_file():
        return None
    specs = yaml.safe_load(spec_path.read_text(encoding="utf-8"))["argument_specs"]
    if entry_point not in specs:
        return None
    return set(specs[entry_point].get("options", {}))


@pytest.mark.parametrize(
    ("where", "role", "entry_point", "parameters"),
    ENTRIES,
    ids=[f"{where}:{role}:{entry}" for where, role, entry, _ in ENTRIES],
)
def test_every_role_parameter_is_declared(
    where: str, role: str, entry_point: str, parameters: set[str]
) -> None:
    options = _options(role, entry_point)
    if options is None:
        pytest.skip(f"{role} has no argument spec for {entry_point}")

    assert parameters - options == set(), (
        f"{where} passes {role} ({entry_point}) parameters its argument spec "
        f"does not declare"
    )


def test_the_inspect_playbook_role_entry_is_read() -> None:
    """The check above reads the entry #672 broke, with its parameters."""
    entries = [entry for entry in ENTRIES if entry[0] == "playbooks/inspect.yml"]

    assert [(role, entry) for _, role, entry, _ in entries] == [
        ("cloudfall_inspect", "main")
    ]
    assert "cloudfall_inspect_rabbitmq_services" in entries[0][3]
