### Fixed

- `docs/render-migration-guide.md` lists the start-command forms `cloudfall import render` refuses since #852 (a leading `NAME=value` assignment, the `exec` builtin, an unquoted `~` at the start of a word, an unquoted `*`, `?` or `[`) with how to rewrite each, and says a double-quoted whole-word `"$X"` is written `${X}`, so it stays one argument (#868)
