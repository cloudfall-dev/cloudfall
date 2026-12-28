### Fixed

- A host's volume report with an LVM field that isn't JSON, or is JSON but not an LVM report, now ends `logging deploy` and the services converge with `volume_refused`, naming the server and the report file, instead of a Python traceback; a MariaDB, RabbitMQ, Kibana or ClickHouse report from `services.yml` that can't be read ends the converge with `lifecycle_execution_failed`, naming the file. Neither error shows what the file holds (#889)
