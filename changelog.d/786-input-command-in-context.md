### Added

- `cloudfall logging deploy --yes` refused with `INPUT_REQUIRED` now names, in `error.context.inputs`, each missing input beside the `cloudfall secrets input <name> --owner <owner>` command that supplies it; `error.context.missing` and `error.suggestion` stay as they were (#786)
