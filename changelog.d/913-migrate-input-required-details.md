### Fixed

- `cloudfall migrate --execute` stopped on a missing backup target login key now answers `INPUT_REQUIRED` with the same `missing` and `inputs` details as the `services` converge, so the error names each missing input and the `cloudfall secrets input` command that stores it; before, it carried only the code and message. The exit code and error code are unchanged. In the SDK, `execute_migration` now raises the `LifecycleError` of a services password it can't read, where it raised a `MigrateError` with the same code (#913)
