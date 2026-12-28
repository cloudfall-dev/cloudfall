"""Read a Breaking changelog entry from its fragment, or from CHANGELOG.md.

A release folds every `changelog.d` fragment into CHANGELOG.md and removes the files,
so a test that names an entry finds it in the fragment on main and in CHANGELOG.md on
the release commit, whose CI runs the same tests.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

BREAKING = "### Breaking"


class ChangelogEntryError(AssertionError):
    """The changelog does not hold the Breaking entry a test names."""


def breaking_entry(root: Path, fragment: str, anchor: str) -> str:
    """Return the Breaking entry of a fragment, or the CHANGELOG.md one naming `anchor`.

    The fragment `changelog.d/<fragment>` must open with `### Breaking`. Without it,
    CHANGELOG.md must hold exactly one bullet under a `### Breaking` heading that
    contains `anchor`. Whitespace is joined to single spaces, so a rewrapped entry
    reads the same.
    """
    path = root / "changelog.d" / fragment
    if path.exists():
        text = path.read_text(encoding="utf-8")
        if not text.startswith(f"{BREAKING}\n"):
            message = f"{path} does not open with {BREAKING}"
            raise ChangelogEntryError(message)
        return " ".join(text.removeprefix(BREAKING).split())
    found = [
        entry
        for heading, entry in _entries(root / "CHANGELOG.md")
        if heading == BREAKING and anchor in entry
    ]
    if len(found) != 1:
        message = (
            f"{path} is gone and CHANGELOG.md holds {len(found)} {BREAKING} "
            f"entries naming {anchor}"
        )
        raise ChangelogEntryError(message)
    return found[0]


def _entries(changelog: Path) -> list[tuple[str, str]]:
    """Each bullet of the changelog with the `###` heading it sits under."""
    entries: list[tuple[str, str]] = []
    heading = ""
    bullet: list[str] = []
    for line in changelog.read_text(encoding="utf-8").splitlines():
        if bullet and line.startswith((" ", "\t")) and line.strip():
            bullet.append(line)
            continue
        if bullet:
            entries.append((heading, " ".join(" ".join(bullet).split())))
            bullet = []
        if line.startswith("## "):
            heading = ""
        elif line.startswith("### "):
            heading = line.rstrip()
        elif line.startswith("- "):
            bullet = [line]
    if bullet:
        entries.append((heading, " ".join(" ".join(bullet).split())))
    return entries
