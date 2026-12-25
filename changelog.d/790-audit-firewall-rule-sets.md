### Fixed

- `cloudfall audit` now expects the same source-restricted firewall rules the engine renders, read from one shared function: a firewalled Elasticsearch cluster no longer audits its transport rule as drift right after a clean converge (#790)
