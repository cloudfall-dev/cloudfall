### Fixed

- `inspect` no longer stops at the home server of a RabbitMQ service with `No test named 'length'`, which left that server without an observation and every server after it uninspected. It reads the members of a cluster of three into `rabbitmqCluster`, and nothing for a service of one node, so `audit` can report a node that does not run (#832)
