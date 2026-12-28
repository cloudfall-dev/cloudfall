### Fixed

- The rendered inventory converges a cluster's home before each of its other members even when that member is the home of another cluster declared earlier: a server that homes an Elasticsearch cluster or a ClickHouse pair and is a node of a RabbitMQ cluster, a ClickHouse pair, or a MariaDB replica of a primary elsewhere now runs after that cluster's home, so its turn no longer refuses a pending rolling version change. An inventory without such an overlap, or whose homes wait on each other, keeps its order (#801)
