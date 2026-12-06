### Fixed

- A `LoggingStack` with `metrics.collection.intervalSeconds` under 10 passed `cloudfall config validate` and then stopped the collector on every server: `cloudfall logging deploy` failed at "Wait for Alloy readiness" because Alloy refused a scrape timeout (its default, 10 seconds) longer than the interval. Each scrape in `/etc/alloy/cloudfall.alloy` (the host's, an application's endpoint and a service exporter's) now writes `scrape_timeout` equal to an interval under 10 seconds; from 10 seconds up the file is unchanged and the timeout stays 10 seconds (#705)
