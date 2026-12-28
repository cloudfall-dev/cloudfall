# Run a ClickHouse service

Status: one replica, two replicas with a Keeper quorum of three, client access
over TLS, rolling version changes, replacing a lost server, backups and the
restore drill are built; the tests prove them against stand-ins of ClickHouse
and Keeper. Each replica serves its metrics on loopback, not yet checked on a
live host; the third voter does not serve any yet (section 9). `audit` checks the
version, the units, the accounts and the state of the pair. It does not check
the managed files, the table engines, a replica's delay or Keeper's
registrations and latency yet (section 10).

A ClickHouse `Service` is one replica or two. Two replicas are equals: both
take writes and both answer reads, so there is no primary to declare, no
promotion and no failover. They copy each other through ClickHouse Keeper,
which needs a quorum of three voters, so a pair needs a third server that only
votes. The behaviour is specified in [spec 022](specs/022-clickhouse-service.md).

## Safety boundary

- Only the long-term support (LTS) series ClickHouse still maintains install:
  `26.8` today. `version` is an exact `X.Y.Z.N`, installed from the `lts`
  suite of ClickHouse's APT repository and held with `apt-mark hold`, so an
  unattended upgrade never restarts a server
- Every declared database is a `Replicated` database, and every table in it a
  replicated table, even with one replica. ClickHouse calls the `Replicated`
  database engine beta in its source since 24.4 and gives it no status in its
  documentation
- A database or user Cloudfall created and you no longer declare is never
  dropped: the user can no longer log in, and `audit` lists both as
  undeclared. Dropping data is never a side effect of a converge
- A replica that holds any table is never emptied and never registered again
- Nothing in a converge turns a read-only table writable by force

## 1. Prepare the servers

Each replica's `Baseline` declares one storage pool (`storage.pools`). With one
replica its `clickhouse` volume is mirrored, so the pool needs a `secondary`
physical volume; with two, each replica's volume is expendable, since the other
replica holds the copy. The third voter gets a 5 GB expendable
`clickhouse-keeper` volume. Validation refuses a baseline with no pool, several,
or, for one replica, one without a secondary (the S-014 codes).

With two replicas or `clientAccess`, every server of the service needs a
declared `firewall` in its baseline (`service_clickhouse_unfirewalled`) and an
IPv4 the others can reach and admit (`service_clickhouse_server_unaddressed`).
A server is a replica or a voter of one ClickHouse service at most
(`service_clickhouse_server_shared`).

Converge the baselines once, as for any server:

```console
uv run cloudfall baseline converge --yes
```

## 2. Declare one replica

```yaml
apiVersion: cloudfall/v1
kind: Service
metadata:
  id: clickhouse-main
  description: Product events and reports
spec:
  serviceKind: clickhouse
  environment: production
  server: h1
  bind:
    address: 127.0.0.1
    port: 9000
  clickhouse:
    version: 26.8.37.168
    maxServerMemoryMb: 16384
    databases:
      - name: events
        owner: events
        passwordRef: { environment: production, path: /services/clickhouse-main, key: EVENTS_PASSWORD }
  backup:
    directory: /var/backups/cloudfall/clickhouse-main
    onCalendar: "*-*-* 02:40:00 UTC"
    restoreCheckOnCalendar: "Sun *-*-* 05:30:00 UTC"
    retentionDays: 14
  metrics:
    enabled: true
```

| Field | Meaning |
| --- | --- |
| `bind` | `127.0.0.1` and the native port; HTTP is 8123, on loopback too |
| `version` | An exact build of a supported series (`service_clickhouse_version` otherwise) |
| `maxServerMemoryMb` | `max_server_memory_usage` of each replica, 2048 or more. The converge refuses, before it changes the host, a value above nine tenths of the server's memory |
| `databases` | Each entry names an `owner` and its `passwordRef`; there is no `application` form, since ClickHouse has no login by unix socket |
| `backup` | Required, as for every service (section 6) |
| `metrics.enabled` | The collector on each server scrapes the service's metrics endpoint (section 9) |

An owner logs in from loopback with the password at its `passwordRef`. Store
it as the [secrets guide](secrets-guide.md) describes. The controller computes
a salted SHA-256 of it and only that hash reaches the servers. The owner has
every privilege on its own database and none elsewhere, and can't create users
or change the server's settings. Its settings profile admits only replicated
tables that store data, so an owner names the replicated engine itself, with
no arguments, such as `ENGINE = ReplicatedMergeTree ORDER BY id`: the server
fills in the Keeper path and the replica name. Whether ClickHouse 26.8 turns a
plain `ENGINE = MergeTree` into its replicated form for an owner, as the spec
says, is not settled yet
([#853](https://github.com/cloudfall-dev/cloudfall/issues/853)), so don't rely
on it.

Cloudfall's own account is `cloudfall`. Its password is generated, kept on
each replica as the `0600` client configuration
`/etc/clickhouse-server/cloudfall-client.xml`, and in `users.d` as a hash
alone. It connects from loopback only, and works while Keeper has no quorum.
The `default` user is removed.

Validation also refuses a database or owner named `default`, `cloudfall`,
`system`, `information_schema`, `INFORMATION_SCHEMA`, or starting with
`cloudfall_` (`service_database_owner_reserved`), and `remoteAccess`
(`service_clickhouse_remote_access`). It warns `CLICKHOUSE_VERSION_ENDING`
within 90 days of a series' end of support, and `CLICKHOUSE_SINGLE_REPLICA` for
one replica in production: one copy of the data, and every restart stops the
service.

One replica is configured as a pair that waits for its second: Keeper runs
inside the server, the replica is named for its server and the shard for the
service. Growing it (section 3) converts no table and copies no data by hand.

Then validate and converge:

```console
uv run cloudfall config validate
uv run cloudfall requirements show
uv run cloudfall secrets generate
```

`secrets generate` stores the `cloudfall` password, and with two replicas the
replication password (`INTERSERVER_PASSWORD`); it never overwrites a stored
key. A services converge runs `services.yml` through Cloudfall: the
`converge_services` tool of `cloudfall mcp serve`, or `cloudfall operator
approve` of a services proposal. It reads every password first, so a missing
one stops it with `PRECONDITION` before any host changes, creates the data
volume, and has the project CA sign the certificates a pair or `clientAccess`
needs. A second converge changes nothing and restarts no server.

The settings Cloudfall manages are files of its own in
`/etc/clickhouse-server/config.d/` (`90-cloudfall-listeners.xml` to
`97-cloudfall-*.xml`) and `users.d/90-cloudfall-users.xml`. Your own settings
go in files of their own that sort before them.

## 3. Grow to two replicas and a third voter

Add the second replica and the two other voters, and converge the services of
all three servers:

```yaml
clickhouse:
  version: 26.8.37.168
  maxServerMemoryMb: 16384
  replicas: [h1, h2]
  keeper:
    servers: [h1, h2, h3]
  databases: [...]
```

`keeper.servers` holds every replica; one voter is accepted only with one
replica, and two replicas need exactly three. Run `uv run cloudfall secrets
generate` first, for the replication password.

The service's home (`spec.server`) converges first. Its only voter leaves
`127.0.0.1` for the server's IPv4 at the one restart growing needs. Each new
voter is added to the running ensemble's configuration before it starts, so it
never holds a majority of its own, and the role refuses to add one while the
ensemble has no leader. The third voter installs `clickhouse-keeper` alone, at
the same `version`, and holds no table data. The second replica creates each
declared database at the home's Keeper path, the server fetches every table's
parts from the first replica, and the converge waits, up to an hour, until the
new replica is healthy: no read-only table, no replication queue entry older
than five minutes, and under five minutes behind. A later converge resumes a
wait that ran out.

Every connection between the servers runs TLS verified against the project
CA: replication on 9010, Keeper's clients on 9281 and Raft on 9234. Each
server's firewall admits the replication port from the other replica only,
Keeper's client port from the replicas only and Raft from the other voters
only.

ClickHouse recommends Keeper on hosts of its own for production, and accepts
it beside the server where ingestion is low. Three dedicated Keeper hosts
beside two replicas is five servers, which this kind does not offer; when
Keeper's latency grows with your inserts, the pair has reached that limit.

## 4. Connect an application

Without `clientAccess`, each replica answers on loopback only, in plain text.
With it, each replica also takes clients on its server's IPv4 over TLS alone,
the native protocol on 9440 and HTTP on 8443, and the firewall admits them from
`allowedSources` only:

```yaml
clickhouse:
  clientAccess:
    allowedSources: [10.0.0.0/24]
```

List both replicas in the application's client and verify the project CA. The
client uses whichever answers: both take writes, so there is no primary to
find. A plain connection to 9000 or 8123 from outside the host is refused.

## 5. Inserts and `insert_quorum`

A `CREATE`, `ALTER` or `DROP` an owner runs on one replica is applied on the
other, with no `ON CLUSTER`. An insert is acknowledged by the replica that
took it and reaches the other one afterwards; a replica that was down fetches
what it lacks when it returns, with no converge. An insert acknowledged by a
replica that is lost before the other fetched it is lost with it.

A team that needs an insert on both replicas before the acknowledgement sets
`insert_quorum = 2` in its own queries. Each such insert then waits for the
second replica, and fails while that replica is down or behind, so the
application retries it or writes without the quorum.

Statements that copy or move a partition's files by hand (`FREEZE`, `ATTACH`,
`FETCH`, `DETACH`) run on the replica that received them only: ClickHouse does
not replicate them.

## 6. Backups and the restore drill

Both run on `spec.server` alone:

```console
uv run cloudfall backup run clickhouse-main
uv run cloudfall backup verify clickhouse-main
```

`cloudfall-clickhouse-backup` takes one backup of every declared database
with ClickHouse's own `BACKUP` into `backup.directory`, waits until the server
reports it created, and writes beside it a count file with each table and its
rows, summed from the parts the backup holds. Users and grants are not in it:
converge recreates the declared ones. Backups older than `retentionDays` are
deleted, never the newest.

`cloudfall-clickhouse-restore-check` restores the newest backup of each
database into the scratch database `cloudfall_restore_check` on that server
alone, compares the tables and row counts with the count file, and drops it
with every Keeper path it made. It fails when there is no backup, on any
mismatch, and when the restore would leave the data volume with less than a
tenth of its space. A row inserted after the backup never fails it. A table
whose engine names a literal Keeper path, without `{uuid}`, would restore onto
the live table's path, so the drill refuses it by name before it restores
anything: create tables without a Keeper path argument.

Both commands write a receipt, as for the other kinds. `backup.directory` is
on the server that holds the data, so it protects against a dropped table, not
a lost server: the second replica and an off-server copy of the directory do.

## 7. Change the version

A change of `version` to a later build of the series, or to the next accepted
series, is rolling. Declare it and converge the services: the home moves the
third voter's Keeper first, then the replica that is not `spec.server`, then
`spec.server`, one server at a time. Before a replica stops, the other must be
healthy, and the next server stops only once every replica is healthy again.
With one replica the change is a short stop of the service.

The converge refuses, before any package changes, an older `version`, a series
that is neither the installed one nor the next accepted one, and a change
while a server of the service can't be reached. ClickHouse promises no way
back once a feature of the newer version was used. A series reaches its end of
support one year after its first release: plan the move to the next series
before `CLICKHOUSE_VERSION_ENDING` appears.

## 8. Replace a lost server

**A lost replica** that is not `spec.server`. Name the new, empty server
instead of the old one in both `replicas` and `keeper.servers`, and converge
the services. The Keeper vote
moves one voter at a time: the new server joins and catches up before the lost
one leaves, so the ensemble keeps its quorum. The home removes the lost
replica's registrations from Keeper, and the new replica fetches every row. The
other replica takes inserts throughout.

**A lost third voter.** Name the new server instead of it in `keeper.servers`
and converge the services. It joins the ensemble before the lost voter leaves.
Replacing two voters at once is refused, with nothing changed.

**A replica that came back empty** (the same server id on a new volume) joins
again by one converge, with every row. A replica that holds any table and
can't attach stops the converge with `service_clickhouse_replica_not_attachable`
and no table dropped; that server's data is yours to inspect.

**A lost home** (`spec.server`) can't be replaced by a converge yet: the
converge reads the Keeper ensemble on the home first and stops when the home
does not answer
([#803](https://github.com/cloudfall-dev/cloudfall/issues/803)).

With both replicas lost, the data is in the backups.

## 9. Metrics and the dashboard

With `metrics.enabled`, each replica serves ClickHouse's metrics, Keeper's
among them, at `http://127.0.0.1:9363/metrics`, on a listener bound to loopback
alone (`config.d/94-cloudfall-metrics.xml`). The collector on each replica and
on the third voter scrapes `127.0.0.1:9363`, labelled with the service id.

The third voter serves no endpoint yet: Keeper on its own opens every one of
its ports on each address it listens on, the voter's IPv4 among them, and a
metrics listener there would leave loopback. Its scrape reads nothing.

The services dashboard in Grafana shows, for each ClickHouse service with
metrics: the Keeper quorum (1 while a replica holds a Keeper session, which
Keeper opens only with a quorum), each replica's replication delay, its
read-only tables, and the memory its server holds against `maxServerMemoryMb`.

## 10. While Keeper has no quorum, and audit

With one voter stopped, both replicas still take inserts. With two stopped,
Keeper has no quorum: every replicated table is read-only, inserts and schema
changes fail, and a `SELECT` on each replica still answers. A services
converge stops with `PRECONDITION` (`service_clickhouse_keeper_no_quorum`)
before it changes or restarts anything. When a voter returns, inserts work
again with no step by a person.

`cloudfall audit` reads each server of the service from its observation:

| Check | Drift when |
| --- | --- |
| `clickhouse.version[<id>]` | A ClickHouse package the server holds is missing or at another version than `version` |
| `clickhouse.series[<id>]` | The series reached its end of support |
| `clickhouse.unit[<id>]` | `clickhouse-server.service` on a replica, or `clickhouse-keeper.service` on the third voter, is not enabled and running |
| `clickhouse.accounts[<id>]` | A declared database or owner is missing or can't log in, an undeclared owner still can, or `default` exists; undeclared and unmanaged ones are listed |
| `clickhouse.cluster[<id>]` | Read on each replica of a pair: Keeper has no quorum, or a voter or the other replica can't be reached |

```console
uv run cloudfall-engine inventory render --output tmp/ansible-inventory.json
uv run cloudfall-engine playbook run inspect --inventory tmp/ansible-inventory.json --extra-vars cloudfall_inspect_output_directory=$PWD/tmp/observed
uv run cloudfall audit --observed tmp/observed
```

## 11. Move tables in from a database that is not replicated

A database Cloudfall did not create is refused when you declare it: it would
look declared and not be copied. Declare a new database under another name
instead, converge, and move the tables:

1. As the new database's owner, create each table in it with the same columns
   and the replicated form of its engine, with no arguments, such as
   `ENGINE = ReplicatedMergeTree` for a `MergeTree` table
2. On the home, copy the rows as `cloudfall`, which can read every database:

   ```console
   clickhouse-client --config-file /etc/clickhouse-server/cloudfall-client.xml \
     --query "INSERT INTO events.page_views SELECT * FROM legacy.page_views"
   ```

3. Compare the row counts, point the application at the new database, and
   drop the old one yourself once you no longer need it
