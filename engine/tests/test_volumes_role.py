"""The volumes role installs the ext4 tools before it makes a volume (#707).

A minimal Debian image carries no ``e2fsprogs``, so ``mkfs.ext4`` (and
``resize2fs``, which ``lvextend --resizefs`` runs) is missing there. A run
that created the logical volume and then failed at ``mkfs.ext4`` left a
volume without a filesystem, which the next run refuses. The role needs LVM
and a host, so these tests replay its task list with Ansible's own templating.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template

ROOT = Path(__file__).parents[2]
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_volumes"
CREATE = "Create each missing volume on its declared physical volumes"
MKFS = "Make an ext4 filesystem on each volume created in this run"
GROW = "Grow each small volume and its filesystem, on the same physical volumes"


def _tasks() -> list[dict[str, object]]:
    tasks = DataLoader().load_from_file(str(ROLE / "tasks" / "main.yml"))
    assert isinstance(tasks, list)
    return tasks


def _names() -> list[str]:
    return [str(task["name"]) for task in _tasks()]


def _installs_e2fsprogs(task: dict[str, object]) -> bool:
    apt = task.get("ansible.builtin.apt")
    if not isinstance(apt, dict):
        return False
    packages = apt["name"]
    names = packages if isinstance(packages, list) else [packages]
    return "e2fsprogs" in names and apt.get("state", "present") == "present"


def _install() -> dict[str, object]:
    (task,) = (task for task in _tasks() if _installs_e2fsprogs(task))
    return task


def _volume(action: str) -> dict[str, object]:
    return {
        "action": action,
        "name": f"loki-{action}",
        "volumeGroup": "vg0",
        "logicalVolume": f"lv_{action}",
        "physicalVolumes": ["/dev/md2"],
        "sizeBytes": 10737418240,
        "type": "linear",
        "label": f"loki-{action}",
        "path": f"/srv/{action}",
        "units": [],
    }


def _runs(task: dict[str, object], actions: list[str]) -> bool:
    templar = Templar(
        loader=DataLoader(),
        variables={"cloudfall_volumes_actions": [_volume(a) for a in actions]},
    )
    value = task.get("when", [])
    conditions = value if isinstance(value, list) else [value]
    return all(
        templar.evaluate_conditional(trust_as_template(str(condition)))
        for condition in conditions
    )


def test_the_ext4_tools_are_installed_before_any_volume_is_made_or_grown() -> None:
    names = _names()
    install = names.index(str(_install()["name"]))

    assert install < names.index(CREATE)
    assert install < names.index(MKFS)
    assert install < names.index(GROW)


@pytest.mark.parametrize(
    "actions", [["create"], ["grow"], ["keep", "create"], ["keep", "grow"]]
)
def test_a_run_with_a_volume_to_create_or_grow_installs_them(
    actions: list[str],
) -> None:
    assert _runs(_install(), actions)


@pytest.mark.parametrize("actions", [[], ["keep"], ["keep", "keep"]])
def test_a_run_that_only_keeps_its_volumes_installs_nothing(
    actions: list[str],
) -> None:
    assert not _runs(_install(), actions)
