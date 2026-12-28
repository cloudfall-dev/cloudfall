### Changed

- `cloudfall operator run`'s output format: every pass line, alerts, drift and autonomy alike, now carries `manual` and `unreadable` as arrays, `[]` when the pass found none, and the published output schema (`operator run --schema`) lists and requires both. A consumer that validates a line against the schema it fetched before this release refuses the new keys; fetch it again (#870)

### Fixed

- `cloudfall operator run` no longer stops with `INVALID_OUTPUT` on a pass that names unreadable proposal receipts or drift it proposed nothing for: its published output schema now lists the pass line's `unreadable` and `manual` keys (#870)
