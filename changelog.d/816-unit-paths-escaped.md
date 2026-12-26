### Breaking

- A component's `installRoot` that holds `%` now reaches systemd as declared: the unit's `WorkingDirectory=` and `EnvironmentFile=` double the `%`, so a root such as `/srv/apps/a%q` no longer stops the unit loading or names another directory. A root without `%` renders as before. Nothing has to change before upgrading: the deploy creates the declared directories, and only the unit read them differently (#816)
