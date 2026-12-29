### Fixed

- A failed ClickHouse backup or restore drill now alerts the server's channel too: on a server whose baseline names an `AlertChannel`, the ClickHouse backup and restore-drill units set `OnFailure=cloudfall-unit-failed@%n.service` like those of the other four kinds, so run `cloudfall baseline converge` on those servers after upgrading; a server with no channel gets the same units as before (S-026-7) (#911)
