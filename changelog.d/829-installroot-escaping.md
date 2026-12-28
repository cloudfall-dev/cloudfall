### Fixed

- A rollback under a component's `installRoot` holding a `\` now points the service unit at the target release's environment file instead of failing or writing a mangled path, and validation refuses an `installRoot` holding a newline or `"`, which the systemd unit cannot carry, with `component_install_root_unit_unsafe` (#829)
