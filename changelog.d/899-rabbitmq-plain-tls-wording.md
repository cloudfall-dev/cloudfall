### Fixed

- A RabbitMQ cluster on `interNodeTraffic: plain` no longer says it meets the other nodes over TLS: the managed `90-cloudfall-listeners.conf` names RabbitMQ's stock distribution for the inter-node port, the role's task names say what runs in both modes, and the read of Erlang's TLS distribution is skipped. On `tls` the managed file is unchanged; on `plain` the first converge after the upgrade rewrites its comment, which restarts each node once, one at a time (#899)
