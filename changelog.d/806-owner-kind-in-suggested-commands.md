### Fixed

- The `cloudfall secrets input` commands that `logging deploy` and `baseline converge` suggest for a missing input now name the owner as `<Kind>/<id>`, such as `--owner LoggingStack/operations` or `--owner Application/crm`, so a command copied from `error.context.inputs` runs even when a LoggingStack and an Application or AlertChannel share the id; before, the bare id was refused with `secrets_owner_ambiguous` (#806)
