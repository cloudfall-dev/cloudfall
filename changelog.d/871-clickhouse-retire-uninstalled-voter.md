### Fixed

- A ClickHouse converge that removes a lost Keeper voter no longer stops on a declared voter reinstalled from scratch under its id: that voter, which has no configuration directory yet, gets neither the ensemble file nor the reload, and its own converge writes its configuration, as a voter that joins already did since #866 (#871)
