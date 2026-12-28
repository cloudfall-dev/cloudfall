### Fixed

- `cloudfall import render` lists a start command that begins with a variable assignment (`FOO=bar gunicorn app:app`) or the `exec` builtin, or holds an unquoted `~` at the start of a word or an unquoted glob (`*`, `?`, `[`), in `IMPORT-REPORT.md` naming the construct, instead of importing a Component that systemd runs differently; quoted forms and `--opt=value` arguments import as before (#852)
