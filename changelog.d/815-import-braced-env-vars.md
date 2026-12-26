### Fixed

- `cloudfall import render` writes a variable inside a start command word in braces (`127.0.0.1:$PORT` becomes `127.0.0.1:${PORT}`), so systemd expands it as Render's shell did, writes a single-quoted or escaped `$` as `$$` so systemd keeps it literal, and lists a start command that needs a shell (a pipe, `&&`, `;` or a newline between commands, a redirect, a subshell, or a command substitution) in `IMPORT-REPORT.md` instead of importing it changed; an unterminated quote fails the import (#815)
