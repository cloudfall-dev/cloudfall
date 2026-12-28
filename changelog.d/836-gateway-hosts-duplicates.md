### Fixed

- `cloudfall logging deploy` leaves one uncommented `/etc/hosts` line naming the logging gateway on each collector: it removes an earlier line Cloudfall did not write, or a stale marked one, that the resolver took over the pin, and `cloudfall observe` records the address the resolver takes for the gateway name, so the plan says `will-create` instead of `met` while such a line wins (#836)
