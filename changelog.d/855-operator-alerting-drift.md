### Fixed

- `cloudfall operator run`: drift of `alerting.bridge`, `alerting.heartbeats`, `alerting.outsideWatch` and `alerting.rules[...]` no longer gets a `converge-baseline` or `converge-services` proposal, since neither playbook runs the logging backend's role and an approved proposal left the drift in place (#855)

### Added

- `cloudfall operator run`: the drift pass's line lists the drift it proposes nothing for under `manual`, per server, with how it is repaired: `cloudfall logging deploy`, or a person for a watchdog silenced in Alertmanager; a line with nothing to list has no `manual` key (#855)
