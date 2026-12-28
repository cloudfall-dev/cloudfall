### Fixed

- A change of `interNodeTraffic` on a running RabbitMQ cluster whose home node is stopped is now refused before anything changes: the node that converges first reads the running mode and membership of every node of the cluster, so the home no longer rewrites its `rabbitmq-env.conf` and restarts in the new mode before the next node refuses. The refusal keeps its `PRECONDITION` and `service_rabbitmq_inter_node_traffic_change`, and its message names the node that runs the other mode; a node alone in its cluster still converges to the declared mode (S-023-31) (#907)
