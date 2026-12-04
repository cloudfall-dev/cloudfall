### Fixed

- `cloudfall observe`, and every other run of `inspect.yml`, failed on every host before reading anything, since the playbook passes the inspect role `cloudfall_inspect_rabbitmq_services` and the role's argument spec did not declare it: the spec now declares it, and a test holds every parameter a playbook passes a role to that role's argument spec (#672)
