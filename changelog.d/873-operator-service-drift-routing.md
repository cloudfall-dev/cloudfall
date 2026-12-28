### Fixed

- The operator's drift pass proposes `converge-services` for drift of the Elasticsearch, Kibana, MariaDB, RabbitMQ and ClickHouse roles' checks, which only `services.yml` repairs, instead of a `converge-baseline` that can't fix it; a drifted check of a family no playbook is known to repair is reported under `manual` for a person, never proposed (#873)
