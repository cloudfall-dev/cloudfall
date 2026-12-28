### Fixed

- A ClickHouse service whose `backup.directory` holds a `"`, `$`, a backtick, `<` or `&` now gets a working `cloudfall-clickhouse-backup` and `cloudfall-clickhouse-restore-check`, which quote the directory as one shell word as the other kinds' scripts do, and a `94-cloudfall-backups.xml` that escapes it in `<path>` and `<allowed_path>`; before, the scripts failed to parse or ran part of the path as a command, and the server's configuration was malformed XML. An ordinary directory renders the same XML as before (#891)
