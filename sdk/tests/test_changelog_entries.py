"""A changelog entry is found before and after a stable release folds it."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from changelog_entries import breaking_entry

if TYPE_CHECKING:
    from pathlib import Path

ENTRY = "### Breaking\n\n- `deploy` now asks\n  a person first (#1)\n"
OTHER = "### Fixed\n\n- `deploy` now asks once (#2)\n"
FOUND = "`deploy` now asks a person first (#1)"


def _project(root: Path, changelog: str, fragments: dict[str, str]) -> Path:
    (root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    for name, text in fragments.items():
        (root / "changelog.d").mkdir(exist_ok=True)
        (root / "changelog.d" / name).write_text(text, encoding="utf-8")
    return root


def test_an_entry_is_found_in_its_fragment(tmp_path: Path) -> None:
    root = _project(
        tmp_path, "## [Unreleased]\n", {"1-ask.md": ENTRY, "2-once.md": OTHER}
    )

    assert breaking_entry("`deploy` now asks", root) == FOUND


def test_an_entry_is_found_once_a_release_folded_its_fragment(tmp_path: Path) -> None:
    root = _project(tmp_path, f"## [Unreleased]\n\n## [0.8.0]\n\n{ENTRY}\n{OTHER}", {})

    assert breaking_entry("`deploy` now asks", root) == FOUND


def test_an_entry_under_another_heading_is_not_breaking(tmp_path: Path) -> None:
    root = _project(tmp_path, "## [Unreleased]\n", {"2-once.md": OTHER})

    with pytest.raises(AssertionError, match="0 Breaking entries"):
        breaking_entry("`deploy` now asks", root)
