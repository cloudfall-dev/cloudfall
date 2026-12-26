### Breaking

- A component's `service.command` executable that holds a space, a tab or `'` now reaches systemd as one word: the unit's `ExecStart=` quotes it, so `bin/my server` runs `bin/my server` instead of `bin/my` with `server` as its first argument. An executable without those characters renders as before. Before upgrading, split a first entry that relied on the space to pass arguments, such as `bin/app --verbose`, into separate `service.command` entries (#814)
