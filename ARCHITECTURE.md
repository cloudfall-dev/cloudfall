# Architecture

Cloudfall is the operator's record for self-hosted servers run by an AI agent.
The agent decides, Ansible executes, and Cloudfall sits between them: it
declares what the agent may do, checks every result, and keeps the evidence
behind every decision. Ansible is the hand, the agent is the brain,
Cloudfall is the conscience.

It was built wedge-first: take a SaaS off a cloud PaaS such as Render and
run it on one fresh Debian host with a hardened baseline, monitoring,
deploys, and rollback, then let an always-on operator run it there. The
architecture is designed for the goal behind the wedge: an agent safely
operating 10–100 standalone SaaS applications across a fleet of dedicated
Debian servers without Kubernetes (see the [fleet goals](docs/fleet-goals.md)),
on a config the team already owns. This document describes the durable
design; [`ROADMAP.md`](ROADMAP.md) is the authoritative source for what is
implemented today, and the [brownfield design](docs/brownfield-design.md)
describes the next step, whose operations catalog, gate and record are
built while safe edits and autonomy from the record are not.

Every layer keeps the same invariants: no action without declared config, no
status without evidence, no compliance without audit, no decision without a
record.

## Control plane stack

```text
Human / AI agent ──edits──► Config (YAML)
Human / AI agent ──runs───► CLI / MCP / Python API ──► Gate ──► Execution engine ──► Servers
                                     │                                   │
                                     └──────────── Record ◄── Verify ◄───┘
```

The config is a store, not a pipeline stage: humans and agents edit it
directly, the CLI validates and reads it, and the engine converges servers
to it. The agent operates through a stable CLI, the `cloudfall mcp serve` server
and a Python API instead of inventing shell commands or discovering
infrastructure over SSH. Every mutating operation goes through the engine's
explicit playbook contracts, previews its plan first, and produces receipts.
Status is derived from validated observations, never inferred.

Where the gate holds depends on the path. A declared operation in fleet
mode changes a host only once a person approves its recorded diff at a
terminal. The operator runs a proposal only when a person approves it at a
terminal or an `OperatorPolicy` grant licenses its operation class. The
terminal check stops an agent's tool call, not a process running as the
same OS user (see the [operator guide](docs/operator-guide.md)).

In project mode the gate is the agent's own. The `cloudfall mcp serve`
tools that change servers return their plan first, but the confirmation
that runs it (`yes: true`, or `confirm_destructive: true` for the
`converge_*` tools) comes from the agent: nothing it does not control
stands between the plan and the run. The exception is a release whose
application declares `approval: manual`, which `deploy` and `migrate` run
only after a person's `cloudfall release approve`. Letting an
`OperatorPolicy` decide which of these confirmations an agent may give
itself is planned
([#391](https://github.com/cloudfall-dev/cloudfall/issues/391)).

The record is the durable output. Every operator decision is written as a
schema-validated receipt that holds the evidence it was based on, the
diagnosis, the exact operation, who approved it and the outcome; deploys,
backups, restore drills and data migrations write receipts of their own.
The agent's own log says a tool was called. The record says what the fleet
looked like when it was, and it is what licenses autonomy later.

The loop the agent runs is fixed: observe (read evidence), decide (pick an
operation and targets, state why), preview (check mode and diff), approve
(gate by risk), run (execute through the engine), verify (check the result
and update the evidence).

## Project

A project is the unit Cloudfall operates: one directory, usually a private
repository, holding everything needed to run one user's stack.

- **Fleet** — the machines: `Server`, `Baseline`, and `SshPublicKey`
  resources
- **Applications** — the workloads: `Application`, `Component`, `Service`,
  and `Domain` resources
- **Operations** — the declarations that run them: `AlertRule`,
  `OperatorPolicy`, and `LoggingStack` resources
- **Pin** — a `pyproject.toml` that depends on one exact released version,
  `cloudfall==<version>` as `cloudfall init` writes it, so the project and
  the platform version move together

Every `cloudfall` command runs inside a project: the current directory when
it is one, or the directory named by `--project` or by the
`CLOUDFALL_PROJECT` environment variable. Relative paths, including the
`tmp/` and `record/` defaults, resolve against the project, as if the
command had been started there.
Resources live in one directory per kind (`servers/`, `components/`, ...),
and only those directories are read as resources; a resource in the wrong
directory is a validation error. Everything else in the project is the
user's: playbooks and roles of their own, encrypted secrets, docs, tooling.
What can be rebuilt (observations, rendered inventory, built artifacts,
rendered environment files, the persisted migration plan) lands under `tmp/`
and is never committed. The record is committed: receipts and the
operator's proposals land in `record/`, and what an agent proposed through
a declared operation and who approved it lands in `decisions/` beside the
operations (D-16). No record holds a secret value: a decision's check diff
and run logs are raw Ansible output, so they stay under
`tmp/output/decisions/` and the record keeps each file's path, sha256 and
size (D-24). `cloudfall init` lays out a new project and
`cloudfall add` declares its first fleet resources.

For a team that already runs Ansible, Cloudfall works on their existing
repository instead of a project. One config, theirs; no import and no second
copy. See the [brownfield design](docs/brownfield-design.md).

Built on a team's repository since 0.4.0:

- **The fleet reader.** `cloudfall inventory show`, `cloudfall audit` and
  `cloudfall observe` read the fleet from their inventory (`--inventory`,
  or the one their `ansible.cfg` names) instead of `Server` resources.
  Hosts, groups and connection settings come from Ansible; each host's
  `cloudfall` block in their `host_vars`, `cloudfall_defaults` per group and
  the `cloudfall_baselines` catalog carry what Ansible does not model, and
  are validated against the same schemas a project's resources are
- **The operations catalog and the gate.** Their playbooks are declared as
  operations in `operations/`, each with a risk level, typed inputs,
  preconditions and a verify playbook (`cloudfall operations list|show`);
  `cloudfall operations propose` runs one in check mode and records it,
  and `cloudfall decisions approve` is the person's step that runs it and
  its verify playbook
- **The record and the agent surface.** `cloudfall why` (0.6.0) answers
  from the decision records, and `cloudfall mcp serve --repository` serves
  the declared operations as tools beside those reads

Not built yet on a team's repository, so these still need a Cloudfall
project: deploy, rollback, restart and health
([#618](https://github.com/cloudfall-dev/cloudfall/issues/618)); backups
and the restore drill
([#619](https://github.com/cloudfall-dev/cloudfall/issues/619)); and
`cloudfall get host` returning a host's merged variables with the file that
sets each winning value
([#620](https://github.com/cloudfall-dev/cloudfall/issues/620)).

## Module boundaries

Cloudfall is a monorepo with three architectural modules:

- [`config/`](config/README.md) — the config: declarative YAML resources and
  their JSON Schemas
- [`sdk/`](sdk/README.md) — the `cloudfall` CLI and Python API consumed by
  agents and tooling
- [`engine/`](engine/README.md) — internal execution machinery: Ansible-based
  execution of explicit plans

The boundaries are strict even inside one repository: the config contains no
execution logic, the CLI reads and validates the config without Ansible
internals, and the engine never silently rewrites the config. Agents and
the deploy, rollback, and restart workflows call the CLI rather than Ansible
directly. Mutating operations execute through the engine's command-line and
playbook contracts, never its internals. The repository's own `Taskfile.yml`
is the exception: `inspect`, `server:baseline`, `services:deploy`,
`domains:deploy`, `logging:deploy`, `time:deploy`, their check-mode
counterparts (`server:baseline:check`, `services:deploy:check`,
`domains:deploy:check`, `logging:check`, `time:check`), and `ansible:syntax`
run `ansible-playbook` against the engine's playbooks
directly, and `ansible:inventory` runs `ansible-inventory`. The modules may split into separate repositories later if
independent release cycles or access control require it.

## Config

The config is declarative only, organized as typed resources validated
against versioned JSON Schemas: servers, baselines, applications,
components, services, domains, logging stacks, alert rules, operator
policy, and SSH public keys.

The config never contains secret values; schemas and validation reject them.
Secrets exist as references, rendered from a sops/age-encrypted secrets
directory into environment files under the project's `tmp/`, never into a
resource, and consumed by systemd via `EnvironmentFile`.

The typed resources are today's config, not the point. The point is that
there is one description of the fleet, the team owns it, it is plain files
in a repository, and nothing rewrites it silently. The brownfield design
keeps every one of those properties while moving the description into the
team's own Ansible inventory; on a team's repository the schemas already
validate the `cloudfall` block instead of standalone documents.

## Application and component model

An application is an independent SaaS
product that composes components; a component (frontend, backend, worker,
scheduler) owns its own deployment. Components are named `crm-backend` style
rather than by path, and each may deploy to one or more servers.

On disk, each application owns a Linux user and a `/srv/apps/<application>/`
directory with one subdirectory per component. Releases unpack into
`releases/` and a `current` symlink points at the active release, which is
what makes rollback a symlink switch. A rollback switches code, unit and
environment back; it does not undo the release command (see Deployment
strategy).

Components come from one repository each by preference, with monorepos also
supported.

## Deployment strategy

Artifacts are built on the management host — the machine running Cloudfall,
which is a workstation for one-off migrations or a small always-on host
once the operator runs persistently — never on production servers:

```text
Git ref → build artifact (hashed tarball + release metadata) → digest-verified
transfer → unpack into releases/ → environment file → locked dependency
materialization → release command (once per deploy) → systemd unit →
symlink switch → service restart → health-check gate
```

The gate runs on the live release: `current` already points at the new
release and its service has restarted, so the new release serves traffic
while the gate runs. A failed health check triggers automatic rollback:
`current` goes back to the previous release, which restarts under its own
unit and is gated again.

The release command (database migrations, say) runs once per deploy, on the
component's first server, before any server switches. A rollback, the
automatic one or `cloudfall rollback`, does not undo it: nothing reverts what
the command changed, and the previous release runs against it. A migration
must therefore stay compatible with the release before it.

Each release reads its own environment file,
`shared/env/<component>.<release>.env`, named by its systemd unit, so a
rollback (the automatic one or `cloudfall rollback`) restores the previous
release's code, its unit and its environment together: a deploy that fails
only because of a bad environment value leaves the previous release running
on the environment it had. Once a deploy passes its health gate on a server, it keeps the component's
`deployment.retainReleases` releases there (5 unless declared, at least 2)
and removes the older ones, always keeping `current` and the release before
it, so explicit rollback to any retained release stays available and the
disk does not fill with deploys. Deployment approval is
automatic or manual per application.

## Supported workloads

Applications run as native systemd units on long-lived Debian hosts, not
in containers. The deployable stack today is Python (uv, Gunicorn/Uvicorn,
Celery); Node.js runtimes are reserved in the schema and refused by
`cloudfall config validate` until they ship. Anything that runs as a systemd
service with a health endpoint fits the model.

## Infrastructure model

Servers are traditional long-lived Debian hosts (not immutable), described
by reusable `Baseline` resources; bare-metal baselines
add software RAID1 and the hybrid storage layout, while cloud VPS types do
not. Any server can run any declared service or component:

- Infrastructure services (PostgreSQL, Redis and MariaDB today, MariaDB with
  manually promoted primary and replica pairs, and Kibana on a node of the
  Elasticsearch service it reads; Elasticsearch and friends as the catalog
  grows) stay pinned to declared servers
- Application components are movable: reassigning `crm-backend` from `h1,h2`
  to `h3` is a config change followed by convergence
- Failover is manual with easy reassignment rather than automated
  orchestration; the planned PostgreSQL high-availability formation (M14 on
  the roadmap) amends this at the database layer only, where a standby may
  be promoted automatically but an operator never initiates a promotion
  without explicit confirmation

## Networking

Nginx terminates TLS with virtual hosts rendered from `Domain` resources and
Let's Encrypt certificates. Cloudflare proxying is used where appropriate,
and future load balancing is Cloudflare plus Nginx, with HAProxy optional
later.

## Operations layer

Operating servers is the same evidence discipline running continuously:

- **Alerting** — alert rules and notification channels are typed config
  rendered into the Loki/Grafana/Alloy stack; a firing alert is evidence,
  exposed over a read-only mTLS route on the same gateway that receives
  logs and metrics
- **Operator** — an always-on management-host process watches alerts and
  scheduled drift audits, writes every diagnosis as a schema-validated
  proposal receipt (trigger evidence, diagnosis, exact operation, outcome),
  and executes only existing engine entry points
- **Graduated autonomy** — autonomy is granted per operation class by a
  declared `OperatorPolicy` and earned by verified receipt history, never
  globally; DNS cutover, data deletion, and database promotion stay behind
  explicit confirmation regardless of autonomy level
- **Record** — receipts are the audit log: schema-validated, written under
  the project's committed `record/` (decision records under `decisions/`),
  holding the evidence, the action, the approver and the outcome. A catalog
  operation's call writes a decision record, an operator proposal writes a
  proposal receipt, and a gated MCP call in a project writes an agent record
  or proposal to the same store (S-018); each deploy, backup and drill writes
  its own receipts, the deployment receipt one file per component. "Why did
  the agent do that" is answered from the record by `cloudfall why`, not from
  the agent's memory. Not recorded yet: a command typed at the CLI and
  `backup run` write their receipts but no record entry of their own
  (S-018-18), and a person's rejection of a proposal leaves no entry
- **Verify** — a run is not an outcome. Deploys are gated on health, backups
  on a timer-driven restore drill, migrations on row counts, audits on
  observed drift, and a gated MCP run ends `verified` only when its tool's
  own check passed (S-018). On a team's repository the catalog requires a
  verify playbook on every mutating or destructive operation, run after the
  approved playbook; on a read operation it is optional. A catalog operation's
  preconditions are shown to the agent but not checked yet (#659)

## Direction: the team's Ansible as the config

The wedge proves the model on one host that Cloudfall set up. Most teams
that would use the record already have a fleet and an Ansible repository.
The [brownfield design](docs/brownfield-design.md) re-roots the same
machinery on that repository, in this build order:

- **Operations catalog** — each of the team's playbooks becomes a declared
  tool with typed inputs, a risk level exported as MCP tool annotations,
  preconditions and a verify step
- **Approval and audit** — the gate and the audit entry, unchanged in
  principle from the operator above, applied to every declared operation
- **Agent surface** — the same CLI and MCP server, with the tool list
  generated from the catalog
- **Fleet reader** — hosts, groups and merged variables read through
  ansible-core in process, with the `cloudfall` block as the only addition
- **Observation, safe edits, starter roles** — last; the existing engine
  roles become optional operations for teams with no baseline yet

None of this is implemented. The module boundaries above hold: the reader
is one wrapper module around ansible-core, and mutating operations still
execute through the engine's contracts.

## Long-term vision: fleet operation

The same config, record, and deploy machinery is designed to extend to
fleet operation without architectural change; the
[fleet goals](docs/fleet-goals.md) state the requirements this must deliver
and their current status:

- **Catalog breadth** — Elasticsearch, RabbitMQ, and Node runtime services
  following the PostgreSQL, Redis and MariaDB pattern: pinned installs,
  loopback-only binds, backup policies, audited evidence. MariaDB is built
  ([spec 019](docs/specs/019-mariadb-service.md)), and so is Kibana over an
  Elasticsearch service, on loopback at its cluster's version with its saved
  objects in the cluster's snapshots
  ([spec 024](docs/specs/024-kibana-service.md)). RabbitMQ runs on one node
  or three ([spec 023](docs/specs/023-rabbitmq-service.md)): audit compares
  each node's package, unit, managed files and plugins, and reads on the
  home the cluster, its queues and each virtual host's default queue type;
  each node's collector scrapes its Prometheus plugin. MySQL and Percona
  Server as a kind of their own are not
- **Multi-server assignment at scale** — components spread across many
  servers and moved by editing the config; the model exists, fleet-scale
  operation is the unproven part
- **Managed secrets backends** — the sops/age provider boundary admits a
  central secrets manager later, keeping the platform/application/component
  scope hierarchy
- **Fleet observability** — per-service exporters beyond PostgreSQL and
  Redis, and alert rules spanning more than one host
- **PostgreSQL high availability** — a declared replication, failover, and
  point-in-time recovery (M13) and failover formation (M14 on the roadmap)

## Status

Implementation status, milestone exit criteria, and what remains before the
wedge is proven live are tracked in [`ROADMAP.md`](ROADMAP.md).
