"""A Breaking entry reads the same from its fragment and from a released CHANGELOG."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from changelog_entry import breaking_entry

if TYPE_CHECKING:
    from pathlib import Path

ENTRY = "- `deploy --yes` now needs a person's approval (#163)"


def _changelog(root: Path, body: str) -> None:
    (root / "CHANGELOG.md").write_text(
        f"# Changelog\n\n## [Unreleased]\n\n## [0.8.0] - 2026-12-28\n\n{body}",
        encoding="utf-8",
    )


def test_a_fragment_gives_its_entry(tmp_path: Path) -> None:
    (tmp_path / "changelog.d").mkdir()
    (tmp_path / "changelog.d" / "106-x.md").write_text(
        f"### Breaking\n\n{ENTRY}\n", encoding="utf-8"
    )

    assert breaking_entry(tmp_path, "106-x.md", "(#163)") == ENTRY


def test_a_fragment_that_does_not_open_with_breaking_is_refused(tmp_path: Path) -> None:
    (tmp_path / "changelog.d").mkdir()
    (tmp_path / "changelog.d" / "106-x.md").write_text(
        f"### Fixed\n\n{ENTRY}\n", encoding="utf-8"
    )

    with pytest.raises(AssertionError, match="does not open with"):
        breaking_entry(tmp_path, "106-x.md", "(#163)")


def test_a_released_entry_is_read_from_the_changelog(tmp_path: Path) -> None:
    _changelog(
        tmp_path,
        "### Breaking\n\n- `deploy --yes` now needs\n  a person's approval (#163)\n"
        "- another change (#200)\n\n### Fixed\n\n- a fix naming (#163)\n",
    )

    assert breaking_entry(tmp_path, "106-x.md", "(#163)") == ENTRY


def test_a_released_entry_outside_breaking_is_refused(tmp_path: Path) -> None:
    _changelog(tmp_path, f"### Changed\n\n{ENTRY}\n")

    with pytest.raises(AssertionError, match="holds 0"):
        breaking_entry(tmp_path, "106-x.md", "(#163)")
