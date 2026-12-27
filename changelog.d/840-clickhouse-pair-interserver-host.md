### Fixed

- Rows inserted on one replica of a ClickHouse pair reach the other when the servers do not resolve each other's hostnames: each replica registers the IPv4 its `Server` declares (`interserver_https_host`), not its hostname. The next converge of a pair restarts its two replicas once, one after the other, and each then fetches what it lacks. Converge the pair at its installed `version` first, and change `version` in a later converge: a version change waits for both replicas to be healthy before it changes any setting (#840)
