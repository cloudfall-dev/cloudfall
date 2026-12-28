### Fixed

- `baseline converge --yes` refused for a missing channel token now lists, in `error.context.inputs`, each missing token's name and the exact `cloudfall secrets input telegram-bot-token --owner AlertChannel/<channel>` command that supplies it, as `logging deploy --yes` does; `code`, `missing` and `suggestion` are unchanged (#796)
