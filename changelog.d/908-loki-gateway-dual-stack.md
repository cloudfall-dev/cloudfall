### Fixed

- A LoggingStack gateway declared with `listenAddress: "::"` now also listens on IPv4: `logging deploy` renders its nginx `listen [::]:<port>` with `ipv6only=off`, so collectors, which reach the gateway at the backend's IPv4 address or `127.0.0.1`, can reach it. Before, nginx bound the port on IPv6 alone (#908)
