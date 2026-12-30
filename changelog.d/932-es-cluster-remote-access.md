### Fixed

- `cloudfall config validate` refuses `remoteAccess` on an Elasticsearch service of two or more nodes with `service_elasticsearch_remote_access`, instead of validating a project whose nodes but one then failed to bind its one `listenAddress` at converge; a service of one node keeps it (#932)
