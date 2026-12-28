### Fixed

- A rollback under a component's `installRoot` holding a `\` now points the service unit at the target release's environment file instead of failing or writing a mangled path (#829)

### Breaking

- `cloudfall config validate` refuses a component's `installRoot` holding a line break (`\n` or `\r`) or `"` with `component_install_root_unit_unsafe`; before, it validated, and the systemd unit that names the root split or misread the line. Before upgrading, move such a component to an `installRoot` without these characters; `cloudfall config validate` on the new release names each one (#829)
