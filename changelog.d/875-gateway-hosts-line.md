### Fixed

- `cloudfall logging deploy` also removes an `/etc/hosts` line naming the logging gateway in another case, and `cloudfall observe` reads the gateway name as pinned only when every uncommented line naming it, in any case and above or below the pin, gives the pinned address, so the plan says `will-create` instead of `met` while a stale line still resolves (#875)
