### Security

- A declared `backup.directory` holding `$`, a backtick, `"` or `\` no longer runs as shell code as root in the backup and restore-check scripts of PostgreSQL, MariaDB, Redis and RabbitMQ: each shell template a role installs, the alert sender included, now renders every value it pastes in through the `quote` filter, so the shell reads it as one literal word (#807)
