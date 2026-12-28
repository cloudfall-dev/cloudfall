"""Read a changelog entry wherever a release has left it.

An entry starts as a fragment under ``changelog.d/``. A stable release moves the
text of every fragment into ``CHANGELOG.md`` and deletes the files, on the same
commit CI tests before the release lands, so a test that opens a fragment by its
path fails that release.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).parents[2]


def breaking_entry(opening: str, root: Path = ROOT) -> str:
    """Return the one ``### Breaking`` entry that starts with ``opening``.

    Its whitespace is collapsed, so a line break inside the entry matches too.
    """
    sources = [root / "CHANGELOG.md", *sorted((root / "changelog.d").glob("*.md"))]
    found = [
        entry
        for source in sources
        for entry in _breaking(source.read_text(encoding="utf-8"))
        if entry.startswith(opening)
    ]
    assert len(found) == 1, f"{len(found)} Breaking entries start with {opening!r}"
    return found[0]


def _breaking(text: str) -> list[str]:
    entries: list[list[str]] = []
    breaking = False
    for line in text.splitlines():
        if line.startswith("#"):
            breaking = line.strip() == "### Breaking"
        elif breaking and line.startswith("- "):
            entries.append([line.removeprefix("- ")])
        elif breaking and entries:
            entries[-1].append(line)
    return [" ".join(" ".join(entry).split()) for entry in entries]
