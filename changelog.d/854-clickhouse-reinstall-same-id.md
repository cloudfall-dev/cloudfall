### Fixed

- `services.yml` no longer stops on the home of a ClickHouse pair with "Destination directory /etc/clickhouse-server/config.d does not exist" when another server of the pair was reinstalled from scratch under the same server id. The home now skips the Keeper ensemble file, and the configuration reload, on a voter that has no configuration directory yet. That server's own converge writes its whole configuration, and it rejoins under its Keeper id with every row in the same converge (#854)
