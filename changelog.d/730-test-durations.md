### Changed

- CI balances its test shards by time: `.test_durations` holds each test's measured duration, which `pytest-split` reads to give every shard about the same share of the suite (regenerate it with `uv run pytest -n auto --store-durations`), and the MariaDB replication role tests seed their pair once per module and copy it into each test, rather than run the same seeding converge in every test (#730)
