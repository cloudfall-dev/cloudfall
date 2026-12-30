### Fixed

- The operator's drift pass no longer makes a second proposal when a server's drift shrinks while its earlier proposal is still open or failed: a drift set is skipped when an open or failed drift proposal of the same server and operation already names each of its checks, a renamed check read under its current id. A set that adds a check no such proposal names is proposed as before (#961)
