# S-012: Elasticsearch service

status: approved
serves: G-1, G-3

## Problem

A `Service` is PostgreSQL or Redis (`serviceKind` in
`config/schemas/v1/service.schema.json`, `ServiceKind` in `sdk/src/cloudfall/domain.py`). A
team whose application searches through Elasticsearch runs that part by hand: the package and
its pin, the heap, memory locking, the data volume, TLS between nodes, the `elastic` password,
one user per application, snapshots, and the check that a snapshot restores. None of it is
declared, so `config validate`, `audit`, `backup run` and `backup verify` know nothing about
it, and an agent has no operation to propose for it. ROADMAP.md and ARCHITECTURE.md name
Elasticsearch as catalog breadth that follows the PostgreSQL and Redis pattern.

Elasticsearch also breaks one assumption of that pattern: a `Service` lives on one server and
listens on loopback, while Elasticsearch is a cluster, even when it has one node.

## Behaviour

### Declaration

```yaml
apiVersion: cloudfall/v1
kind: Service
metadata:
  id: search-main
  description: Product search
spec:
  serviceKind: elasticsearch
  environment: production
  server: h1
  bind:
    address: 127.0.0.1
    port: 9200
  elasticsearch:
    version: 9.2.4
    heapMb: 4096
    users:
      - name: crm
        access: write
        indexPatterns: ["crm-*"]
        passwordRef: { environment: production, path: /services/search-main, key: CRM_PASSWORD }
  backup:
    directory: /var/backups/cloudfall/search-main
    onCalendar: "*-*-* 03:20:00 UTC"
    restoreCheckOnCalendar: "Sun *-*-* 05:00:00 UTC"
    retentionDays: 14
  metrics:
    enabled: true
```

`spec.elasticsearch` is required for the kind and refused for the others:

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | Exact `X.Y.Z` of a supported line (below); installed as `elasticsearch=X.Y.Z` from Elastic's APT repository for that major and held (`apt-mark hold`), so an unattended upgrade never restarts a node |
| `heapMb` | yes | `-Xms` and `-Xmx`, 512 to 31744 (above that the JVM loses compressed object pointers) |
| `nodes` | no | The servers of the cluster; must contain `spec.server`. Absent means `[spec.server]` |
| `clusterName` | no | `cluster.name`; absent means the service id |
| `existingCluster` | no | `seedHosts` and `caCertificateFile` of a cluster Cloudfall did not create, which the nodes join, and an optional `credentialsRef` the join check logs in with (below) |
| `users` | no | Application users, each limited to its index patterns |
| `remoteAccess` | no | `listenAddress` and `allowedSources`, the shape PostgreSQL uses (S-006) |
| `snapshotRepository` | no | An S3-compatible repository; absent means a filesystem repository in `backup.directory` |
| `restoreCheckIndices` | no | Index patterns the restore drill restores; absent means the smallest index of the newest snapshot. Name indices nothing writes to during the backup (a closed or rolled-over index): the drill requires an exact count |

### Supported versions

Cloudfall installs only lines Elastic still supports: `8.19.z` and `9.y.z` at the time of
writing. Any other version, 7.x and the earlier 8.x minors included, fails validation; there
is no flag that allows it. The accepted lines live in one table in the SDK with the
end-of-life date of each, taken from Elastic's end-of-life page when a Cloudfall release is
cut:

- within 90 days of a line's date, `config validate` warns `ELASTICSEARCH_VERSION_ENDING`
  and names the date
- after the date, the warning stays, and `audit` reports the service as running an
  unsupported version
- the line leaves the table in the next minor release of Cloudfall, with a changelog entry;
  from then on the version fails validation

### One node is a cluster of one

The role never sets `discovery.type: single-node`. A service with one node is a cluster whose
only master-eligible node is `spec.server`; growing it is adding a server to `nodes` and
converging, with no change to the first node's identity or data.

- `cluster.name` is `clusterName`, or the service id; `node.name` is the server id
- `cluster.initial_master_nodes` is written only for the first start of `spec.server`, while
  its data path holds no cluster state, and removed from the file on the next converge. A
  node that joins later never gets it
- `discovery.seed_hosts` lists the addresses of every node
- `services.yml` already runs one server at a time (`serial: 1`). On a server whose node
  needs a restart (package version or managed configuration changed), the role restarts it
  only when the cluster is `green` (or `yellow` for one node), and waits for the node to
  rejoin and the cluster to return to the status it had before moving on, so a version change
  inside a major is a rolling restart
- Two nodes are accepted and documented as what they are: a second copy of the data, no
  tolerance for losing either node as a voter

`spec.server` is the service's home: the snapshot and restore-drill timers, the user
converge and `cloudfall backup run` execute there once, not on every node.

### Joining an existing cluster

A team that already runs a cluster does not copy its data: it brings the cluster to a
supported version by its own means, declares `existingCluster`, and the Cloudfall nodes join
it. Shards relocate by Elasticsearch's own allocation, and the old nodes are drained and
stopped by the team.

```yaml
elasticsearch:
  version: 8.19.6
  heapMb: 8192
  clusterName: search
  nodes: [h1]
  existingCluster:
    seedHosts: ["10.0.0.11:9300", "10.0.0.12:9300"]
    caCertificateFile: pki/search-old-ca.pem
    credentialsRef: { environment: production, path: /services/search-main, key: OLD_CLUSTER_MONITOR }
  snapshotRepository: { type: s3, bucket: search-snapshots, endpoint: s3.example.com, basePath: search, credentialsRef: { environment: production, path: /services/search-main, key: S3 } }
```

- `caCertificateFile` is a path inside the project to the certificate (never the key) of the
  CA that signed the old nodes' transport certificates. A Cloudfall node trusts it next to
  the project CA and uses `verification_mode: certificate` while `existingCluster` is
  declared, since the old certificates carry names Cloudfall does not know
- The old nodes must trust the project CA and admit the new nodes' addresses; that is the
  team's change on hosts Cloudfall does not manage, and the service guide gives the steps
- A joining node never gets `cluster.initial_master_nodes`; `discovery.seed_hosts` holds the
  declared seed hosts and the Cloudfall nodes
- Before installing anything the role asks a seed host for the cluster's name and node
  versions, and refuses when the name differs from `clusterName`, when any node runs another
  major, or when any node is newer than `version`
- That check is `GET /_nodes` over HTTPS on port 9200 of the seed hosts' addresses, verified
  against `caCertificateFile`. It logs in with `credentialsRef` when declared: one key of
  the project's store whose value is `<username>:<password>` on one line, an account the
  team already has on the existing cluster with the `monitor` cluster privilege, so nobody
  creates a user there by hand. Without `credentialsRef` it logs in as `cloudfall` with the
  service's own password, which the team must then have granted `monitor` on the existing
  cluster. A missing key, or a value not of that form, stops the converge before any
  playbook runs, naming the file and the key; the value reaches no log, task output,
  receipt or error. The account is used for this read only: nothing on the existing nodes
  is changed with it
- Cloudfall's own account works as on any node (the file realm is per node). The `elastic`
  password is left alone: it belongs to the cluster the team already has. Declared users are
  converged as usual, and users that exist already are left alone
- When the old nodes are gone, the team removes `existingCluster` and converges: the foreign
  CA and seed hosts leave the configuration one node at a time, `verification_mode` returns
  to `full`, and `clusterName` keeps the name. Each node waits for the cluster to be `green`
  before the next one moves; when a single Cloudfall node is left, its replicas have nowhere
  to go, so it waits for `yellow` instead, as for any restart of a cluster of one

### What each node needs

The kind yields S-011 requirements per node, so nothing below is prepared by hand:

| Requirement | Value |
|---|---|
| `package` | `elasticsearch=<version>` from the declared major's repository |
| `volume` | `elasticsearch`, 10G unless overridden, `mirrored` for one node and `expendable` for two or more (the replica is on another server), mounted at `/var/lib/elasticsearch`, needed by `elasticsearch.service`. A node that was a cluster of one keeps its mirrored volume when the cluster grows: a mirror meets the expendable requirement (D-18) |
| `port` | 9300/tcp from the other node servers only; with `remoteAccess`, which a service of one node only declares, `bind.port` from `allowedSources` only |
| `certificate` | one per node from the project CA, usage server and client, names: the server's hostname and addresses; used for transport TLS with `verification_mode: full`, and for HTTP when `remoteAccess` is declared |
| `secret` | `generate`: the password of Cloudfall's own account (below) |

The role then writes the managed settings (`network.host`, `http.port`, the transport and
security blocks, `path.repo`, `bootstrap.memory_lock: true`), a `jvm.options.d` file with the
heap, and a unit drop-in with `LimitMEMLOCK=infinity`. Elasticsearch never swaps: a node that
can't lock its memory fails its bootstrap check and the converge stops. A `Baseline` declares
no memory, so the role is where the heap meets the host: it refuses, before changing
anything, a `heapMb` above half of the node's memory.

One server holds at most one Elasticsearch node: the Debian package runs one instance per
host. Two services whose `nodes` share a server fail validation.

### Access

Security is always on (`xpack.security.enabled: true`); there is no declaration that turns
it off.

- **Cloudfall's own account** is `cloudfall` in the file realm of every node, so it works
  when the cluster is red. Its password is generated, stored sops-encrypted, and lands on each
  node as a `0600` file owned by `elasticsearch`; the role, the snapshot scripts and the
  metrics exporter read it there. Only its bcrypt hash is written to the `users` file
- **`elastic`** gets a generated password on the first converge, set as a hash; nothing in
  Cloudfall uses it afterwards. It is a person's break-glass account, read with
  `cloudfall secrets render`
- **Declared users** each get a role of the same name limited to `indexPatterns`: `read`
  grants `read` and `view_index_metadata`; `write` adds `write`, `create_index` and
  `manage` on those patterns. The password comes from `passwordRef` (the S-006 form). The
  controller computes its bcrypt hash and sends only the hash (`password_hash` of the user
  API), following D-9: the plaintext is never staged on a host or sent to the server
- A user or role that Cloudfall created and that is no longer declared is removed; users
  and roles it did not create are left alone and reported by `audit` as unmanaged

HTTP listens on `bind.address` (loopback) in plain HTTP. With `remoteAccess`, the node also
listens on `listenAddress` and HTTP uses TLS on both addresses, because Elasticsearch has one
HTTP TLS setting per node; the certificate is the node's, so a client verifies it against the
project CA.

### Snapshots and the restore drill

`backup` keeps its contract: a schedule, a retention, an optional drill, receipts from
`cloudfall backup run` and `cloudfall backup verify`.

- The repository is a filesystem repository in `backup.directory` (added to `path.repo`), or
  the declared `snapshotRepository` (`type: s3`, `bucket`, `endpoint`, `basePath`,
  `credentialsRef`), whose keys go into the Elasticsearch keystore on every node
- `credentialsRef` names one key of the secret store whose value is the access key id and
  the secret access key joined by the first `:`. The controller decrypts it, stages the two
  keys in `0600` files for the run only, and refuses a missing key or another form before
  any playbook. Each node gets them as `s3.client.default.access_key` and
  `s3.client.default.secret_key` through the keystore tool's stdin, and keeps only their
  SHA-256 beside the keystore, so a second converge changes nothing; `elasticsearch.yml`
  names `endpoint` as `s3.client.default.endpoint`, a running node reloads its secure
  settings, and the repository `cloudfall` is registered as `type: s3` with `bucket`,
  `base_path` and the client `default`, replacing a filesystem repository of the same name
- A cluster of two or more nodes requires `snapshotRepository`: a filesystem repository
  must be one shared mount on every node, which Cloudfall does not provide
- `cloudfall-elasticsearch-backup` takes the snapshot `cloudfall-<timestamp>` of every index
  and the cluster state, waits for it, fails unless its state is `SUCCESS`, then deletes
  snapshots older than `retentionDays`
- `cloudfall-elasticsearch-restore-check` verifies the repository, restores the drill
  indices from the newest snapshot under the prefix `cloudfall-restore-check-` with no
  replicas, waits for them to be `green`, compares each document count with the count
  `cloudfall backup run` recorded just before the snapshot started, and deletes the restored
  copies. It fails when there is no snapshot, on any mismatch, and when the restore would
  cross the low disk watermark
- The comparison is exact (#327): Elasticsearch snapshots each shard at its own moment and
  stores no counts, so a document written to a drill index between the count and the
  snapshot fails the drill. That is a false failure, never a false success. The drill
  indices are therefore ones nothing writes to during the backup (a closed or rolled-over
  index); an index that is always written to (a live `logs-*` index) fails the drill until
  `restoreCheckIndices` names a quiet one

### Validation

`cloudfall config validate` refuses with `CONFIG_INVALID`:

- `elasticsearch` on another kind, or its absence on this one
- `version` that is not `X.Y.Z` of a supported line (`service_elasticsearch_version`)
- `nodes` without `spec.server`, with an undeclared server, or with a duplicate
  (`service_elasticsearch_nodes`)
- `existingCluster` without `clusterName`, with a `caCertificateFile` that is missing,
  outside the project or not a CA certificate, or with a seed host that is one of the
  declared nodes (`service_elasticsearch_existing_cluster`)
- a server that is a node of two Elasticsearch services (`service_elasticsearch_server_shared`)
- two or more nodes, or `existingCluster`, without `snapshotRepository`
  (`service_elasticsearch_snapshot_repository_local`)
- a node of two or more whose baseline declares no firewall, which would leave 9300 open to
  every address (`service_elasticsearch_cluster_firewall_missing`), or that has no IPv4 for
  the other nodes to reach and admit (`service_elasticsearch_node_unaddressed`)
- a node whose baseline declares no storage pool (`volume_requirement_pool_missing`) or
  several (`volume_requirement_pool_ambiguous`), or, for a cluster of one, a pool without a
  secondary physical volume (`volume_requirement_pool_unmirrored`)
- a user named `elastic`, `cloudfall`, or after a built-in user or role
  (`service_elasticsearch_user_reserved`), a pattern of `*` or one that starts with `.`
  (`service_elasticsearch_pattern`)
- `remoteAccess` under the S-006 rules: no firewall in the baseline, the port already open
  to everyone, a source of every address
- `remoteAccess` on a service whose `nodes` names two or more servers: its one
  `listenAddress` belongs to one node, so every other node could not bind it
  (`service_elasticsearch_remote_access`)

### Audit and metrics

- `audit` reports drift when a node's installed version differs from `version`, when
  `elasticsearch.service` is not enabled and running, when the managed configuration differs
  from the rendered one, when the HTTP listener is on an address the declaration does not
  name, and when a requirement of the node is unmet (S-011)
- With `metrics.enabled`, the collector on each node scrapes it with Alloy's Elasticsearch
  exporter as the `cloudfall` account, with the service id as the label the PostgreSQL and
  Redis exporters use

### Documentation

`docs/elasticsearch-service-guide.md` covers declaring a one-node service, growing it, the
accounts, snapshots and the drill (including that `restoreCheckIndices` names indices
nothing writes to during the backup, since the drill compares exact counts), and states that
the role installs Elastic's own packages,
which Elastic distributes under the Elastic License 2.0, so the operator checks that license
against their use (offering the service to third parties is the case it restricts).

Touches `config/schemas/v1/service.schema.json`, `config/examples/services/`,
`sdk/src/cloudfall/domain.py`, `sdk/src/cloudfall/inventory.py`,
`sdk/src/cloudfall/validation.py`, `sdk/src/cloudfall/requirements.py`,
`sdk/src/cloudfall/secrets.py`, `sdk/src/cloudfall/audit.py`,
`engine/src/cloudfall_engine/ansible_inventory.py`, a new role
`engine/ansible/roles/cloudfall_elasticsearch`, `engine/ansible/playbooks/services.yml`,
`engine/ansible/playbooks/backup.yml`,
`engine/ansible/roles/cloudfall_logging_collector/templates/config.alloy.j2`, and the guide.

## Acceptance criteria

- S-012-1: A project with one `Server`, its baseline, and the declaration above without
  `users` passes `cloudfall config validate` with exit 0, and `cloudfall-engine inventory
  render` carries the service with `nodes` of exactly that server
- S-012-2: For the project in `config/examples` without an Elasticsearch service, the
  rendered inventory is byte-identical before and after the change
- S-012-3: After `services.yml` converges S-012-1 on a fresh Debian 13 host, `GET /` as
  `cloudfall` on `127.0.0.1:9200` reports the declared version and a `cluster_name` equal to
  the service id, the package is held, `_nodes` shows `mlockall: true` and the declared heap,
  no listener for 9200 exists on a non-loopback address, an unauthenticated request gets 401,
  and `elasticsearch.yml` holds no `discovery.type` and, after a second converge, no
  `cluster.initial_master_nodes`
- S-012-4: A second converge changes nothing (`changed=0`) and restarts no node; a `heapMb`
  above half of the host's memory stops the converge before any task changes the host
- S-012-5: Adding a second server to `nodes` with a `snapshotRepository` and converging gives
  a cluster of two nodes with the same `cluster_uuid` as before and every index of the first
  node present; the second node's ruleset admits 9300 from the first node's addresses only,
  and each node's transport certificate chains to the project CA
- S-012-6: Changing `version` to a later patch of the same major on the two-node cluster
  restarts one node at a time, the cluster is never red, and both nodes report the new version
- S-012-7: A declared user with `access: read` on `crm-*` can search `crm-1` and gets 403 on
  indexing into it and on searching `billing-1`; with `access: write` it can create and index
  `crm-2`
- S-012-8: The password of a declared user, of `elastic` and of `cloudfall` appears in none
  of the rendered inventory, playbook output, command answers or receipts; the staged file of
  a declared user holds a bcrypt hash and never the password
- S-012-9: Removing a declared user and converging deletes that user and its role, and leaves
  a user created by hand in place, which `audit` lists as unmanaged
- S-012-10: `cloudfall backup run search-main` creates a snapshot in state `SUCCESS` and
  writes a `BackupReceipt`; `cloudfall backup verify search-main` restores the drill index,
  finds equal document counts, deletes the restored copy and writes its receipt; with an empty
  repository it fails and says no snapshot exists
- S-012-11: Snapshots older than `retentionDays` are gone after the next backup run, and the
  newest is kept
- S-012-12: Each refusal listed under Validation fails `cloudfall config validate` with
  `CONFIG_INVALID` and its code
- S-012-13: `cloudfall audit` reports drift when the installed version differs from the
  declaration, when the unit is stopped, and when `network.host` is changed by hand to a
  non-loopback address
- S-012-14: With `remoteAccess` of `listenAddress: 10.0.0.2` and `allowedSources:
  [10.0.0.0/24]`, a client from an allowed address connects over HTTPS verifying the project
  CA, plain HTTP is refused on both addresses, and the ruleset holds `ip saddr 10.0.0.0/24
  tcp dport 9200 accept` and no unrestricted rule for 9200
- S-012-15: With `metrics.enabled`, the rendered collector configuration holds one
  Elasticsearch exporter for the node, labelled with the service id, and none without it

- S-012-16: `version: 7.17.26` and `version: 8.18.0` each fail `cloudfall config validate`
  with `service_elasticsearch_version`; a version of a line within 90 days of its end-of-life
  date validates with the warning `ELASTICSEARCH_VERSION_ENDING` naming the date
- S-012-17: With a two-node cluster of a supported version that Cloudfall did not create and
  that trusts the project CA, converging a service with `existingCluster` adds its server as
  a third node of the same `cluster_uuid`; no index is lost, the `elastic` password is
  unchanged, and `elasticsearch.yml` on the new node never held `cluster.initial_master_nodes`.
  With `credentialsRef` naming an account of that cluster with `monitor`, the join check logs
  in with it, with no `cloudfall` user added to the existing nodes; without it, the check
  logs in as `cloudfall`
- S-012-18: The converge of S-012-17 stops before installing the package when the cluster's
  name differs from `clusterName`, when a node of it runs another major, and when a node of
  it is newer than `version`; a `credentialsRef` whose key is missing from the store stops it
  before any playbook, and the password of that account appears in no playbook output,
  command answer or receipt
- S-012-19: After the old nodes are stopped and `existingCluster` is removed, a converge
  leaves no foreign CA and no old seed host in the configuration, `cluster_name` is
  unchanged, and the cluster is green with two or more Cloudfall nodes, or yellow with one

## Out of scope

- OpenSearch: a separate `serviceKind` with its own packages and security model
- Kibana, Logstash and Beats
- Upgrading across a major (8 to 9), which needs the upgrade checks and sometimes a reindex;
  the role refuses a `version` whose major differs from the installed one
- Removing a node: draining its shards and its vote is an operation with its own verify step
- Dedicated node roles (master-only, data tiers, coordinating); every node holds every role
- Moving data in from another cluster, and checking such a move: S-013
- Upgrading, draining or stopping the nodes of an existing cluster that Cloudfall did not
  create
- More than one Elasticsearch node per server
- Index templates, mappings, lifecycle policies and API keys: the application's own
- A shared mount for a filesystem repository on several nodes

## Decisions relied on

- D-9: a password reaches the service only as a hash computed on the controller
- D-18: a mirrored volume meets an expendable requirement

## Issues

- cloudfall-dev/cloudfall#309: S-012-1, S-012-2, S-012-12, S-012-16
- cloudfall-dev/cloudfall#310: S-012-3, S-012-4
- cloudfall-dev/cloudfall#311: S-012-7, S-012-8, S-012-9
- cloudfall-dev/cloudfall#312: S-012-5, S-012-6
- cloudfall-dev/cloudfall#313: S-012-10, S-012-11
- cloudfall-dev/cloudfall#314: S-012-13, S-012-14, S-012-15
- cloudfall-dev/cloudfall#315: S-012-17, S-012-18, S-012-19

## Verification

No criterion is verified yet.
