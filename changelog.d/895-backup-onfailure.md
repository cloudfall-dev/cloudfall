### Added

- On a server whose baseline names an `AlertChannel`, every PostgreSQL, Redis, MariaDB and RabbitMQ backup and restore-drill unit sets `OnFailure=cloudfall-unit-failed@%n.service`; `cloudfall baseline converge` installs that template unit and `/usr/local/sbin/cloudfall-unit-failed`, which sends one message through `cloudfall-alert` with the host's FQDN, the failed unit and the last 20 lines of its journal. A server with no channel gets the same units as before (S-026-7) (#895)

### Breaking

- On a server whose baseline names an `AlertChannel`, `services` converge now renders each PostgreSQL, Redis, MariaDB and RabbitMQ backup and restore-drill unit with an `OnFailure=` line it did not have. After upgrading, run `cloudfall baseline converge` on those servers, so the unit that line starts is installed; until then a failed backup or restore drill sends no alert (#895)
