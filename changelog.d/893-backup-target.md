### Added

- `BackupTarget` (`backup-targets/`): an SFTP host, user, absolute path and pinned `hostKey` an off-host backup copy may go to, and a `Service`'s `backup.offHost` naming one, with its `retentionDays` and a required `encryption` (`none` or age `recipients`) on `postgresql`, `redis`, `mariadb` and `rabbitmq`; the target's login key is an input secret on every server that copies to it, set with `cloudfall secrets input backup-target-ssh-key --owner <target>`, and the services converge stops with `INPUT_REQUIRED` while it isn't stored. The copy step itself comes later (S-026) (#893)
