### Fixed

- A component's `service.command` now reaches the program as declared when an argument or the executable holds `%` or `\`: the unit's `ExecStart=` escapes them for systemd, so `--log-format=%h` no longer arrives as a host name, an unknown specifier such as `%q` no longer stops the unit loading, and a trailing `\` no longer runs into the next argument. `$NAME` and `${NAME}` still expand from the release's environment file; write `$$` for a literal dollar sign (#811)
