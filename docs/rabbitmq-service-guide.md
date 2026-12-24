# Run a RabbitMQ service

Status: one node, a cluster of three, client access over TLS, version
changes one node at a time, replacing a lost node, the definitions backup and
the restore drill are built. The audit of queue types and feature flags, and
the RabbitMQ metrics and dashboard panels, are not built yet
([#512](https://github.com/cloudfall-dev/cloudfall/issues/512)).

A RabbitMQ `Service` is one node or a cluster of three. The nodes are equals:
a client connects to any of them, so there is no primary, no promotion and no
failover. What a cluster can lose instead is its majority (section 9). The
behaviour is specified in [spec 023](specs/023-rabbitmq-service.md).

## A backup holds no message

RabbitMQ has no online backup of messages. `cloudfall backup run` exports the
definitions only: virtual hosts, users, permissions, queues, exchanges,
bindings and policies. A queue restored from an export is empty, and the
backup receipt says so (`holdsMessages: false`).

What keeps a message is its copy on the other nodes. With three nodes, a
message in a quorum queue survives the loss of one server. With one node,
the only protection is the node's mirrored volume: a lost server loses every
message it held.

## Safety boundary

- Only the series Team RabbitMQ still supports for the open-source edition
  install: `4.3` (until 2027-01-31) and `4.4` (until 2027-07-31). `version`
  is an exact `X.Y.Z`, installed as `rabbitmq-server=X.Y.Z-1` and held with
  `apt-mark hold`, so an unattended upgrade never restarts a node. Erlang
  comes from Debian 13
- A cluster has one node or three, never two: a majority of two is two, so
  losing either node would stop everything
- Cloudfall has no account on the broker: the role, the backup and the drill
  use `rabbitmqctl`, which the Erlang cookie authorises on the node's own
  server. `guest` and the virtual host `/` are removed
- There is no management plugin, web interface or HTTP API. The only plugin
  is the Prometheus one, on loopback
- A virtual host or user Cloudfall created and you no longer declare is never
  deleted: the user's password is cleared and `audit` lists both as
  undeclared. Deleting a virtual host deletes its messages, and is never a
  side effect of a converge
- Nothing in a converge forces a node to go on without its majority, and the
  membership of a node that is declared or running is never removed

## 1. Prepare the servers

Each node's `Baseline` declares one storage pool (`storage.pools`). One node
keeps its only copy on a mirrored `rabbitmq` volume, so that pool needs a
`secondary` physical volume; with three nodes the volume is expendable, since
the copies are on the other servers. Validation refuses a baseline with no
pool (`volume_requirement_pool_missing`), several
(`volume_requirement_pool_ambiguous`), or, for one node, one without a
secondary (`volume_requirement_pool_unmirrored`).

A node of three, or a node with `clientAccess`, also needs a declared
`firewall` in its baseline (`service_rabbitmq_unfirewalled`) and an IPv4: a
`network` block or an IPv4 `address` on its `Server`
(`service_rabbitmq_server_unaddressed`). A server holds at most one RabbitMQ
node (`service_rabbitmq_server_shared`).

The node name is `rabbit@` and the server's short hostname. RabbitMQ can't
rename a node, so the role refuses a host whose hostname is not the one its
`Server` declares.

## 2. Declare one node

```yaml
apiVersion: cloudfall/v1
kind: Service
metadata:
  id: rabbitmq-main
  description: Job queue of the product
spec:
  serviceKind: rabbitmq
  environment: production
  server: h1
  bind:
    address: 127.0.0.1
    port: 5672
  rabbitmq:
    version: 4.4.1
    memoryHighWatermarkMb: 2048
    vhosts:
      - name: jobs
        owner: jobs
        passwordRef: { environment: production, path: /services/rabbitmq-main, key: JOBS_PASSWORD }
  backup:
    directory: /var/backups/cloudfall/rabbitmq-main
    onCalendar: "*-*-* 02:50:00 UTC"
    restoreCheckOnCalendar: "Sun *-*-* 05:40:00 UTC"
    retentionDays: 14
```

| Field | Meaning |
| --- | --- |
| `server` | The service's home: the backup and drill timers, the virtual hosts and users, and `cloudfall backup run` run there, once for the cluster |
| `bind` | `127.0.0.1` and the loopback AMQP port; the role refuses any other address |
| `version` | An exact release of a supported series (`service_rabbitmq_version` otherwise) |
| `memoryHighWatermarkMb` | 512 or more; above it a node stops taking messages from publishers. The converge refuses, before it changes the host, a value above six tenths of the server's memory |
| `nodes` | One server or three, including `server` (`service_rabbitmq_nodes`). Absent means `[server]` |
| `vhosts` | Each virtual host's `owner` and its `passwordRef` (`service_rabbitmq_vhost`) |
| `clientAccess` | `allowedSources` that may connect from outside the servers (section 4) |

The owner may configure, write and read everything in its own virtual host,
and nothing elsewhere. Store its password at `passwordRef` as the [secrets
guide](secrets-guide.md) describes. The controller computes RabbitMQ's salted
SHA-256 hash and only the hash reaches the node, in a definitions file the
role imports and removes. The salt is reused, so the same password changes
nothing on the next converge.

Validation also refuses an owner named `guest`, a virtual host named `/`, and
either with the prefix `cloudfall_` (`service_rabbitmq_reserved`), and
`remoteAccess` on this kind (`service_rabbitmq_remote_access`).
`config validate` warns `RABBITMQ_SINGLE_NODE` for one node in production, and
`RABBITMQ_VERSION_ENDING` within 90 days of a series' end of support.

Disk below 2 GB free also stops publishers, so the queues can still drain.
Your own broker settings go in a file of their own in `/etc/rabbitmq/conf.d`
that sorts before the managed ones, `90-cloudfall-listeners.conf` to
`93-cloudfall-metrics.conf`.

## 3. Validate and converge

```console
uv run cloudfall config validate
uv run cloudfall requirements show
uv run cloudfall secrets generate
```

`secrets generate` stores the Erlang cookie the nodes and their tools share
(`ERLANG_COOKIE` at `/services/rabbitmq-main`); it never overwrites a stored
key. Then converge the services with `converge_services` (the tool of
`cloudfall mcp serve`) or `cloudfall operator approve` of a services proposal.
Either reads the cookie and every owner's password first, so a missing one
stops it with `PRECONDITION` before any host changes, creates the data
volume, and has the project CA sign each certificate a node needs.

## 4. Grow to three nodes

Declare two more servers, prepared as in section 1, and add them to `nodes`:

```yaml
rabbitmq:
  version: 4.4.1
  memoryHighWatermarkMb: 2048
  nodes: [h1, h2, h3]
  vhosts: [...]
```

Then validate and converge the services again. The home runs first; the new
nodes then start one at a time with the cookie and the node list, join the
home's cluster, and the converge waits until the service is healthy:

- every declared node runs as a member of the cluster
- no node has a memory or disk alarm, and no partition is reported
- every quorum queue has a leader and a member online on every node

It waits up to one hour, then stops with what is missing; a later converge
resumes the wait. The first node restarts once, to meet the others over TLS:
the nodes reach each other on their IPv4 only, every connection verified
against the project CA in both directions, and each firewall admits ports
4369 and 25672 from the other two nodes only.

No queue is redeclared and no message is moved by hand. Every declared
virtual host has `quorum` as its default queue type, and quorum queues grow
toward three members by themselves: a queue declared while there was one
node gets a member on each new node, with no step by a person.

## 5. What an application lists in its client

Without `clientAccess`, a node takes clients on loopback only, in plain text:
an application on the same server connects to `127.0.0.1:5672`.

With `clientAccess`, each node also listens on its server's IPv4 on port 5671,
over TLS only, and the firewall admits that port from `allowedSources` alone:

```yaml
rabbitmq:
  clientAccess:
    allowedSources: [10.0.0.0/24]
```

An application lists all three nodes, verifies each node's certificate
against the project CA, and logs in as the virtual host's owner. There is no
load balancer in front of the nodes: the client tries the next one when a
node does not answer, and reconnects to another when its node goes away:

```text
amqps://h1.example.com:5671/jobs
amqps://h2.example.com:5671/jobs
amqps://h3.example.com:5671/jobs
```

A node's certificate names its server's hostname and addresses. A source
that matches every address, such as `0.0.0.0/0`, is refused
(`service_remote_access_open`).

## 6. Publisher confirms and manual acknowledgements

The broker can only keep what it was given, and only the application's code
says when that happened:

- **Publisher confirms**: a quorum queue confirms a message once a majority
  of its members wrote it. A publisher that does not wait for the confirm
  can lose a message it thinks was sent, when its node goes away
- **Manual acknowledgements**: a consumer acknowledges a message after it
  processed it. With automatic acknowledgement the broker drops the message
  as it sends it, and a consumer that crashes loses it

| Client | List the nodes | Publisher confirms | Manual acknowledgements |
| --- | --- | --- | --- |
| pika (Python) | `pika.BlockingConnection([params_h1, params_h2, params_h3])` | `channel.confirm_delivery()` | `basic_consume(queue, callback, auto_ack=False)`, then `basic_ack(delivery_tag)` |
| RabbitMQ Java client | `factory.newConnection(addresses)`, one `Address` per node | `channel.confirmSelect()`, then `waitForConfirmsOrDie(timeout)` | `basicConsume(queue, false, ...)`, then `basicAck(tag, false)` |
| amqplib (Node.js) | try each URL in turn when connecting and after `close` | `connection.createConfirmChannel()` | `consume(queue, onMessage, { noAck: false })`, then `channel.ack(message)` |

A publisher that retries an unconfirmed message after it reconnects may
deliver it twice, so a consumer should tolerate a duplicate.

## 7. Which queues are copied

| Queue | Copied to the other nodes |
| --- | --- |
| A durable queue declared with no type | Yes: a quorum queue, one member on each node |
| A queue declared with `x-queue-type: quorum` | Yes |
| An exclusive or non-durable queue | No: a classic queue on the node that took the declaration, gone with its connection or that node, as those words ask |
| A durable queue declared with `x-queue-type: classic` | No: one copy on one node, though it looks kept |
| A stream | Not supported: its replication needs ports the role does not open |

Nothing refuses a durable classic queue, since an application may want one.
Declare durable queues with no type, or as quorum queues, for messages that
must survive a lost server.

## 8. Change the version

Change `version` to a later patch of the series, or to a release of the next
accepted series, and converge the services. The home changes every node in
declared order and itself last, one at a time. For each node it:

1. waits until the cluster is healthy (section 4)
2. enables every stable feature flag, before the first node stops, as
   RabbitMQ requires of a cluster about to run two versions
3. waits until every quorum queue keeps its majority without the node
   (`rabbitmq-upgrade await_online_quorum_plus_one`)
4. drains the node (`rabbitmq-upgrade drain`): its clients are disconnected
   and reconnect to another node, and its queue leaders move there
5. stops it, installs the new version and holds it again, starts it, takes
   it out of maintenance, and waits until the cluster is healthy again

After the last node it enables the flags the new version brings and checks
that every node reports the declared version. A publisher that uses confirms
and reconnects to another node loses no message. With one node, the change
is a short stop of the service.

Refused before any host changes, with `Nothing changed`:

- an older `version` than a node runs: RabbitMQ does not go back
- a series before the installed one, or past the next accepted one: change
  the version one series at a time
- a converge of a node other than the home alone, as with `--limit`: the
  version of every node changes from the home

Move to the next series well before `RABBITMQ_VERSION_ENDING` turns into an
unsupported version.

## 9. While the cluster has no majority

**With one node of three down**, the other two keep every quorum queue and
every definition writable. A client of the lost node reconnects to another,
and `audit` reports the node as missing. When the node returns, it catches up
with no converge.

**With two nodes of three down**, the node that is left holds no majority:

- a publish to a quorum queue is not confirmed, and its consumers get nothing
- no definition changes: an application can't declare a queue or a binding,
  and no user or virtual host changes
- `audit` reports `rabbitmq.cluster[<id>]` with `the cluster has no majority`
- a services converge stops with `PRECONDITION` and the code
  `service_rabbitmq_no_majority`, before any task that could change or
  restart the node that is left

Start the stopped nodes. They rejoin the members they know with no converge,
and publishing works again with no other step. Nothing in Cloudfall forces
the last node to continue alone: that would drop whatever only the other two
held.

## 10. Replace a lost node

A node whose server is lost stays a member of the cluster, and the other two
keep serving. To replace it:

1. Declare the new `Server` and prepare it as in section 1
2. Name it in `nodes` instead of the lost one, as `nodes: [h1, h3, h4]` when
   `h2` is lost. When the lost server was the home, make one of the two
   others `server` in the same change
3. Remove the lost `Server`: a services converge stops at a declared server
   it can't reach
4. Validate and converge the services

The nodes that are left are not restarted: a change of the node list alone
restarts no running node. On the home, the converge removes the membership of
each member that is no longer declared and not running
(`rabbitmqctl forget_cluster_node`). The new node starts empty, finds the
cluster through the other declared nodes, and joins; quorum queues grow a
member on it, and the converge waits until the service is healthy.

The membership of a node that is still declared, or that the cluster sees
running, is never removed. A member you no longer declare but that still
runs stays a member, and `audit` lists it as undeclared.

### A node that comes back empty

A declared node that comes back with the same hostname on a new, empty volume
joins again by one converge. Before it starts, the role asks the other nodes
for the cluster, the home first. When the cluster still holds the node's
membership but does not see it running, that membership is removed on the
node that answered, and the node joins as a new one.

A node that holds data is never forgotten or emptied: it rejoins the members
it knows, or the converge stops while it waits to join, with nothing removed.
An empty node other than the home that no other node answers for is not
started, since it would form a cluster of its own; start a node of the
cluster and converge again.

## 11. Backups and the restore drill

```console
uv run cloudfall backup run rabbitmq-main
uv run cloudfall backup verify rabbitmq-main
```

Both run on the home. `cloudfall-rabbitmq-backup` exports the definitions of
the whole cluster (`rabbitmqctl export_definitions`) into
`backup.directory` as `definitions-<UTC time>.json`, `0600` and root's, since
it holds the users' password hashes. It fails unless the file parses and
names every declared virtual host, and deletes exports older than
`retentionDays`, never the newest.

`cloudfall-rabbitmq-restore-check` starts a second, empty node on the home,
`cloudfall_restore_check@localhost`, with a cookie, data directory,
configuration and loopback ports of its own and no node list, so it never
joins the cluster. It imports the newest export, compares the virtual hosts,
users and their password hashes, queues, exchanges, bindings and policies
with the export, then stops the node and removes its directory. It fails when
there is no export, on any difference, and when the server has less than the
scratch node's 256 MB of free memory.

Both commands write a receipt. `backup.directory` is on the home, so it
protects against a deleted queue or virtual host, not against a lost home;
keep a copy of it off the server for that.

## 12. Restore definitions from an export

Cloudfall has no restore command for RabbitMQ: you import an export with
RabbitMQ's own tool, as root on a node of the cluster, while the cluster has
its majority:

```console
rabbitmqctl import_definitions /var/backups/cloudfall/rabbitmq-main/definitions-20261224T025000Z.json
```

The import adds what the file names and is missing, and deletes nothing.
Queues come back empty. Converge the services afterwards, so every declared
owner has its declared password again.

With all three nodes lost, the messages are gone. Converge the new nodes,
copy your off-server copy of an export to the home, and import it there.

## Audit

`cloudfall audit` reads each RabbitMQ service on its home:

| Check | Drift when |
| --- | --- |
| `rabbitmq.accounts[<id>]` | A declared virtual host or owner is missing or has no password, `guest` exists, or an undeclared owner can still log in |
| `rabbitmq.cluster[<id>]` | Three nodes only: a declared node is not a running member, a member is not declared, or the cluster has no majority |

Undeclared and unmanaged virtual hosts and users are named in the message.

```console
uv run cloudfall-engine inventory render --output tmp/ansible-inventory.json
uv run cloudfall-engine playbook run inspect --inventory tmp/ansible-inventory.json --extra-vars cloudfall_inspect_output_directory=$PWD/tmp/observed
uv run cloudfall audit --observed tmp/observed
```
