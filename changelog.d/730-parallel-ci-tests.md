### Changed

- CI runs the test suite in parallel: four shards per supported Python (`pytest-split`), each spread over the runner's cores (`pytest-xdist`, `-n auto`), beside one job for lint, types, the demo and the Ansible checks; the `checks` and `checks (Python 3.15)` jobs keep their names and pass only when every shard and static job passed. `uv run pytest -n auto` runs the suite in parallel locally (#730)
