### Added

- `config validate` refuses a `LoggingStack` whose gateway port a `Service` on the backend server already listens on, with `CONFIG_INVALID` and `logging_gateway_port_taken`, instead of leaving the clash to the deploy (S-011-8) (#653)
