### Fixed

- `cloudfall operator run` shows each line's `pass` field, the kind of pass the round made (`alerts`, `drift` or `autonomy`), without `--unmask`: the CLI's output masking took the field for a password by its name and printed `[KEY: ale...]`. The command's output schema now declares `pass` not secret, so the field keeps its name and every other field is masked as before (#710)
