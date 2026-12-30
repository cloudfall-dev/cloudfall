### Fixed

- The operator's drift pass reports a MariaDB replica's lag (`mariadb.lag[...]`), a MariaDB series past its end of life (`mariadb.series[...]`) and an Elasticsearch line past its maintenance (`elasticsearch.line[...]`) under `manual` for a person instead of proposing a `services.yml` converge that changes nothing, which a person approved and the next pass proposed again; the other MariaDB and Elasticsearch checks still propose `converge-services` (#904)
