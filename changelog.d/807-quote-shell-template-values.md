### Security

- A declared `backup.directory` holding `$`, a backtick, `"` or `\` no longer runs as shell code as root in the backup and restore-check scripts of PostgreSQL, MariaDB, Redis and RabbitMQ: each shell template a role installs, the alert sender included, now renders every value it pastes in through the `quote` filter, so the shell reads it as one literal word (#807)

### Breaking

- Every backup and restore-check script of PostgreSQL, MariaDB, Redis and RabbitMQ renders differently, so the next converge rewrites each installed one even when no value holds a shell character: each value now renders as its own quoted word, `backup_directory=/var/backups/x` where it was `backup_directory="/var/backups/x"`. The commands the scripts run do not change. A `backup.directory` holding `$`, a backtick or `\` is now used as written, the directory converge creates: before upgrading, move any backups the old script wrote where the shell expanded such a value into the directory as declared, or the restore check finds none (#807)
