### Fixed

- `cloudfall operator run` no longer stops with `INVALID_OUTPUT` on a pass that names unreadable proposal receipts or drift it proposed nothing for: its published output schema (`operator run --schema`) now lists the pass line's `unreadable` and `manual` keys as arrays, and every line carries both, empty when the pass found none (#870)
