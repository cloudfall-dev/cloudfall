"""Copy a test's folder of stand-ins into another test's, its paths moved along.

A converge run once, its folder copied into each test that starts from it,
costs one converge rather than one per test. The stand-ins, their state and
their logs name files by absolute path, so each file's text naming the
source folder is rewritten to name the target, as if the same steps had run
there.
"""

from __future__ import annotations

import shutil
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path


def copy_moved(source: Path, target: Path) -> None:
    """Copy ``source`` into ``target``, each path into ``source`` made one into it."""
    old, new = str(source), str(target)
    shutil.copytree(source, target, dirs_exist_ok=True)
    for path in target.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            if old in text:
                path.write_text(text.replace(old, new), encoding="utf-8")


def moved(path: Path, source: Path, target: Path) -> Path:
    """Return where ``path``, inside ``source``, is in its copy in ``target``."""
    return target / path.relative_to(source)
