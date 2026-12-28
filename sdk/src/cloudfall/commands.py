"""Catalog of every command an agent may run in a project, by effect.

The catalog is the one place that says which commands change servers and
which do not. ``cloudfall init`` renders it into the project's ``AGENTS.md``
so an agent reads the same classification the CLI enforces, and the tests
hold it to the commands the treaty app registers, so a command added
without a catalog entry fails the suite instead of going unclassified.
Each entry's output shapes name the keys its ``data`` carries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

_LOWER_CAMEL = re.compile(r"[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+")
_HUMP = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def snake_case(name: str) -> str:
    """Return a lowerCamel output key in snake_case; any other name as it is.

    Only lowerCamel names are field names. A resource kind (``AlertRule``),
    an environment variable (``DATABASE_URL``) or an id (``crm-backend``)
    used as a map key is data, and keeps its spelling.
    """
    if not _LOWER_CAMEL.fullmatch(name):
        return name
    return _HUMP.sub("_", name).lower()


def snake_case_keys(value: object) -> object:
    """Return ``value`` with its field names in snake_case, at every depth.

    A dict carrying ``apiVersion`` is a schema-validated document, a record
    or a resource as it is stored, and is returned as it is.
    """
    if isinstance(value, dict):
        if "apiVersion" in value:
            return value
        return {
            snake_case(key) if isinstance(key, str) else key: snake_case_keys(item)
            for key, item in value.items()
        }
    if isinstance(value, list | tuple):
        return [snake_case_keys(item) for item in value]
    return value


class CommandEffect(Enum):
    """The furthest a command's side effects reach."""

    READ = "read"
    """Reads the project, its ``record/``, evidence under ``tmp/``, or servers;
    writes nothing
    but evidence and reports under ``tmp/``."""

    PROJECT = "project"
    """Writes files into the project on the controller; servers untouched."""

    SERVERS = "servers"
    """Changes servers, always through the engine, always with a receipt."""


@dataclass(frozen=True, slots=True)
class OutputKey:
    """One key of a command's ``data``, as the command writes it."""

    name: str
    type: str
    """The JSON type of its value: string, integer, boolean, array or object."""
    optional: bool = False
    """Written only under some conditions, such as a flag or a result."""


KEY_TYPES: dict[str, str] = {
    **dict.fromkeys(
        (
            "action", "application", "component", "database", "detail",
            "directory", "dnsCheck", "domain", "environmentFile", "health",
            "instruction", "output", "pass", "path", "project", "receipt",
            "release", "report", "server", "service", "sha256", "status", "step",
            "verification", "wouldRun",
        ),
        "string",
    ),
    **dict.fromkeys(
        ("completed", "count", "exitCode", "openProposals", "resources", "tasks"),
        "integer",
    ),
    **dict.fromkeys(("cleared", "healthy", "releaseCommandSkipped"), "boolean"),
    **dict.fromkeys(
        (
            "added", "answers", "components", "decisions", "declaredKeys",
            "domains", "environmentFiles", "executed", "files", "gaps", "keys",
            "manual", "missing", "next", "observations", "observed", "operations",
            "proposals", "proposed", "references", "requested", "serverLocks",
            "servers", "services", "skipped", "steps", "unmatchedObservations",
            "unreadable", "unreadServers", "upgraded", "withheld", "written",
        ),
        "array",
    ),
    **dict.fromkeys(
        (
            "ansible", "approval", "byKind", "byRisk", "certbotTimer", "certificate",
            "dashboard", "decision", "error", "inventory", "lock", "operation",
            "proposal", "query", "releaseCommand", "summary", "vhost",
        ),
        "object",
    ),
}
"""The JSON type of each output key, by name; a shape overrides one as ``name:type``."""

PLAIN_KEYS: frozenset[str] = frozenset({"pass", "gatewayKey"})
"""Output keys whose names read as a credential's but whose values are not secret.

The CLI masks a string under a credential's name, such as ``pass``, unless
``--unmask``. ``pass`` in ``operator run`` names the kind of pass the round
made (``alerts``, ``drift``, ``autonomy``), so its schema declares it plain;
``gatewayKey`` in ``logging operator-certificate`` is the key file's path.
"""

KEY_PROPERTIES: dict[str, dict[str, str]] = {
    "releaseCommand": {
        "command": "array",
        "workingDirectory": "string",
        "timeoutSeconds": "integer",
        "server": "string",
    },
    "receipt": {
        "configurationSha256": "string",
        "deployedAt": "string",
        "matches": "boolean",
    },
}
"""The named properties of an object key that has a fixed shape, by key name.

Such an object is written as ``null`` when the command has none, where an
open object would be written as ``{}``. The shape applies only where the key
is an object: ``receipt`` is a path string in most commands, and this object
in ``domains observe``.
"""


@dataclass(frozen=True, slots=True)
class OutputShape:
    """One shape of a command's ``data``, and when it is written."""

    keys: tuple[OutputKey, ...]
    when: str | None = None


def _shape(*keys: str, when: str | None = None) -> OutputShape:
    """Declare a shape from keys: ``name?`` is optional, ``name:type`` typed here."""
    return OutputShape(keys=tuple(_key(key) for key in keys), when=when)


def _key(declared: str) -> OutputKey:
    name, _, json_type = declared.rstrip("?").partition(":")
    return OutputKey(
        name, json_type or KEY_TYPES[name], optional=declared.endswith("?")
    )


@dataclass(frozen=True, slots=True)
class CommandContract:
    """One leaf command, its effect, and the gate that guards it."""

    program: str
    """Entry point: ``cloudfall`` or ``cloudfall-engine``."""

    name: str
    """Space-joined subcommand path, such as ``data copy``."""

    effect: CommandEffect

    summary: str
    """One clause saying what the command does, for the operating contract."""

    gate: str | None = None
    """What has to happen before the command changes servers."""

    output: tuple[OutputShape, ...] = ()
    """Each shape of the JSON document the command writes to stdout."""

    @property
    def invocation(self) -> str:
        """Return the command as typed from the project directory."""
        return f"uv run {self.program} {self.name}"


_YES = "`--yes`; without it the command validates and prints the plan only"
_GRANTED_RUN = (
    "with `--yes`; `approval` only on a run an `OperatorPolicy` grant covered "
    "over `cloudfall mcp serve`: the agent approval and its record"
)

_ADDED = (_shape("status", "project", "added"),)
_IMPORTED = (
    _shape(
        "status",
        "application",
        "components",
        "services",
        "domains",
        "written",
        "environmentFiles",
        "report",
        "gaps",
    ),
)
_PROPOSAL = (_shape("status", "proposal"),)
_BACKUP = (_shape("status", "receipt:object", "path"),)
_EXECUTED = ("status", "action", "component", "servers", "healthy")


def _plan(subject: str, *extra: str) -> OutputShape:
    return _shape(
        "status",
        "action",
        subject,
        "servers",
        "wouldRun",
        *extra,
        "instruction",
        when="without `--yes`: the plan, nothing runs",
    )


CLI_COMMANDS: tuple[CommandContract, ...] = (
    CommandContract(
        "cloudfall",
        "init",
        CommandEffect.PROJECT,
        "lay out a new project directory",
        output=(_shape("status", "project:object", "files", "next"),),
    ),
    CommandContract(
        "cloudfall",
        "add ssh-key",
        CommandEffect.PROJECT,
        "declare an `SshPublicKey` from a public key file",
        output=_ADDED,
    ),
    CommandContract(
        "cloudfall",
        "add baseline",
        CommandEffect.PROJECT,
        "declare a `Baseline` from the bundled Debian 13 baseline",
        output=_ADDED,
    ),
    CommandContract(
        "cloudfall",
        "add server-type",
        CommandEffect.PROJECT,
        "deprecated name of `add baseline`, removed in 0.9.0",
        output=_ADDED,
    ),
    CommandContract(
        "cloudfall",
        "add server",
        CommandEffect.PROJECT,
        "declare a `Server`, creating its baseline on first use",
        output=_ADDED,
    ),
    CommandContract(
        "cloudfall",
        "config validate",
        CommandEffect.READ,
        "validate every resource against the schemas and cross-references",
        output=(_shape("status", "resources", "byKind"),),
    ),
    CommandContract(
        "cloudfall",
        "config upgrade",
        CommandEffect.PROJECT,
        "bring the project to the current format: rewrite its deprecated names "
        "(`ServerType`, `server-types/`, `serverType`) to the current ones, "
        "move receipts and proposals from `tmp/` into `record/`, and write "
        "`[tool.cloudfall] format` into its `pyproject.toml`",
        output=(
            _shape(
                "status",
                "project",
                "upgraded",
                "fromFormat:integer",
                "format:integer",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "inventory show",
        CommandEffect.READ,
        "show the typed, secret-free platform inventory",
        output=(
            _shape(
                "status",
                "inventory",
                "ansible?",
                when="`ansible` only when the fleet is read from an Ansible inventory",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "requirements show",
        CommandEffect.READ,
        "show what each declared workload needs from its servers, with states",
        output=(_shape("status", "servers", "missing"),),
    ),
    CommandContract(
        "cloudfall",
        "operations list",
        CommandEffect.READ,
        "list the operations an agent may run, with their risk levels",
        output=(_shape("status", "directory", "operations", "byRisk"),),
    ),
    CommandContract(
        "cloudfall",
        "operations show",
        CommandEffect.READ,
        "show one declared operation with its inputs and verify step",
        output=(_shape("status", "operation"),),
    ),
    CommandContract(
        "cloudfall",
        "operations propose",
        CommandEffect.READ,
        "run one operation in check mode and record what it would change",
        output=(_shape("status", "decision"),),
    ),
    CommandContract(
        "cloudfall",
        "decisions approve",
        CommandEffect.SERVERS,
        "approve one recorded proposal, run it for real, and verify it",
        gate=(
            "a person types the decision id at a terminal, which no flag answers "
            "(`--yes` included); off a terminal it exits 4 with `PERSON_REQUIRED`, "
            "and `decisions show` previews the proposal"
        ),
        output=(_shape("status", "decision"),),
    ),
    CommandContract(
        "cloudfall",
        "decisions mark-interrupted",
        CommandEffect.PROJECT,
        "close a `running` decision as `interrupted` once a person confirmed "
        "its run is dead (`--confirm-dead`), recording who and when; nothing "
        "on the fleet changes",
        output=(_shape("status", "decision"),),
    ),
    CommandContract(
        "cloudfall",
        "decisions list",
        CommandEffect.READ,
        "list what was proposed, what check mode showed, and who approved",
        output=(_shape("status", "directory", "decisions"),),
    ),
    CommandContract(
        "cloudfall",
        "decisions show",
        CommandEffect.READ,
        "show one decision record: the proposal, its check-mode diff, and its outcome",
        output=(_shape("status", "decision"),),
    ),
    CommandContract(
        "cloudfall",
        "why",
        CommandEffect.READ,
        "answer why the agent did that from the record, by host, operation or time",
        output=(
            _shape(
                "status",
                "query",
                "directory",
                "count",
                "answers",
                when="`--format json`, the default; `--format html` is not JSON",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "observe",
        CommandEffect.READ,
        "collect one read-only snapshot per server into evidence",
        output=(
            _shape(
                "status",
                "requested",
                "observed",
                "missing",
                "output",
                "exitCode",
                "detail?",
                when="`detail`, the end of Ansible's output, when the playbook failed",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "agent investigate",
        CommandEffect.READ,
        "let a model work an alert through the catalog: reads run, changes are "
        "proposed in check mode, nothing is approved",
        output=(_shape("status", "investigation:object"),),
    ),
    CommandContract(
        "cloudfall",
        "audit",
        CommandEffect.READ,
        "compare the declared config with observed server snapshots",
        output=(_shape("status", "summary", "unmatchedObservations", "servers"),),
    ),
    CommandContract(
        "cloudfall",
        "services observe",
        CommandEffect.READ,
        "probe DNS, TLS, origin, and public routes into evidence",
        output=(_shape("status", "observations"),),
    ),
    CommandContract(
        "cloudfall",
        "services status",
        CommandEffect.READ,
        "derive each public service's lifecycle from current evidence",
        output=(_shape("status", "services"),),
    ),
    CommandContract(
        "cloudfall",
        "health",
        CommandEffect.READ,
        "probe one component's declared health check on its servers",
        output=(
            _shape(
                "status",
                "action",
                "component",
                "servers",
                "healthy",
                "detail?",
                when="`detail` only when the component is unhealthy",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "dashboard build",
        CommandEffect.READ,
        "build the static read-only operations dashboard",
        output=(_shape("status", "health", "tasks", "dashboard"),),
    ),
    CommandContract(
        "cloudfall",
        "dashboard serve",
        CommandEffect.READ,
        "serve the read-only dashboard over HTTP (long-running)",
        output=(
            _shape("status", "dashboard", when="once, when the server listens"),
        ),
    ),
    CommandContract(
        "cloudfall",
        "import render",
        CommandEffect.READ,
        "map a `render.yaml` blueprint onto config fragments under `tmp/`",
        output=_IMPORTED,
    ),
    CommandContract(
        "cloudfall",
        "import render-api",
        CommandEffect.READ,
        "map a live Render workspace onto config fragments under `tmp/`",
        output=_IMPORTED,
    ),
    CommandContract(
        "cloudfall",
        "secrets generate",
        CommandEffect.PROJECT,
        "generate the requirement secrets the store lacks, sops-encrypted",
        output=(_shape("status", "written", "skipped"),),
    ),
    CommandContract(
        "cloudfall",
        "secrets input",
        CommandEffect.PROJECT,
        "store one requirement secret a person types, sops-encrypted; "
        "`--replace` rotates a stored one",
        output=(_shape("status", "replaced:boolean", "written"),),
    ),
    CommandContract(
        "cloudfall",
        "secrets render",
        CommandEffect.READ,
        "render one component's secret references into a `0600` file under `tmp/`",
        output=(
            _shape(
                "status",
                "component",
                "environmentFile",
                "sha256",
                "keys",
                "declaredKeys",
                "references",
                "receipt",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "operator run",
        CommandEffect.SERVERS,
        "watch declared alerts and drift, write proposal receipts, and run "
        "the proposals a declared `OperatorPolicy` licenses (long-running)",
        gate=(
            "a human starts it; only proposals a declared `OperatorPolicy` "
            "licenses run unattended, each with a receipt"
        ),
        output=(
            _shape(
                "status",
                "pass",
                "proposed",
                "skipped",
                "openProposals",
                "manual?",
                "unreadable?",
                when="the alerts pass, and the drift pass when it is due",
            ),
            _shape(
                "status",
                "pass",
                "executed",
                "withheld",
                "unreadable?",
                when="the autonomy pass, when the inventory declares policies",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "operator list",
        CommandEffect.READ,
        "list proposal receipts",
        output=(_shape("status", "proposals"),),
    ),
    CommandContract(
        "cloudfall",
        "operator show",
        CommandEffect.READ,
        "show one proposal receipt",
        output=_PROPOSAL,
    ),
    CommandContract(
        "cloudfall",
        "operator mark-interrupted",
        CommandEffect.PROJECT,
        "close a `running` or `executed` proposal as `interrupted` once a "
        "person confirmed its execution is dead (`--confirm-dead`), recording "
        "who and when, so the operator may propose it again; nothing on the "
        "servers changes",
        output=_PROPOSAL,
    ),
    CommandContract(
        "cloudfall",
        "deploy",
        CommandEffect.SERVERS,
        "activate one built release behind its health check",
        gate=(
            f"{_YES}; a release of an application that declares "
            "`approval: manual` deploys only once a person approved it with "
            "`cloudfall release approve`, and the plan's `approval` says whether "
            "one counts"
        ),
        output=(
            _plan("component", "release", "releaseCommand", "approval"),
            _shape(
                *_EXECUTED,
                "release",
                "receipt",
                "approval",
                when=(
                    "with `--yes`; `approval` names the record the deploy went on "
                    "when the application declares `approval: manual`, and on a "
                    "run an `OperatorPolicy` grant covered over `cloudfall mcp "
                    "serve` the agent approval and its record, the release's "
                    "own policy as `release_policy`"
                ),
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "rollback",
        CommandEffect.SERVERS,
        "switch one component back to an existing release",
        gate=(
            f"{_YES}; it needs no approval, and for an application that declares "
            "`approval: manual` the plan's `approval` says so and why"
        ),
        output=(
            _plan("component", "release", "releaseCommandSkipped?", "approval"),
            _shape(*_EXECUTED, "release", "approval?", when=_GRANTED_RUN),
        ),
    ),
    CommandContract(
        "cloudfall",
        "restart",
        CommandEffect.SERVERS,
        "restart one component behind its health check",
        gate=_YES,
        output=(
            _plan("component", "approval?"),
            _shape(*_EXECUTED, "approval?", when=_GRANTED_RUN),
        ),
    ),
    CommandContract(
        "cloudfall",
        "alerts test",
        CommandEffect.SERVERS,
        "send one test message through a server's alert channel",
        gate=_YES,
        output=(
            _plan("server", "channel:string"),
            _shape(
                "status",
                "action",
                "server",
                "channel:string",
                "message:string",
                when="with `--yes`",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "alerts test-receiver",
        CommandEffect.SERVERS,
        "test an application's alert receivers through the receivers bridge: "
        "one test issue opened and closed, one signed webhook call",
        gate=_YES,
        output=(
            _shape(
                "status",
                "action",
                "application",
                "server",
                "receivers:array",
                "wouldRun",
                "instruction",
                when="without `--yes`: the plan, nothing runs",
            ),
            _shape(
                "status",
                "action",
                "application",
                "server",
                "receivers:array",
                when="with `--yes`",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "baseline converge",
        CommandEffect.SERVERS,
        "converge every server to its baseline, with each host's alert channel",
        gate=_YES,
        output=(
            _plan("channels:array"),
            _shape(
                "status",
                "action",
                "playbook:string",
                "channels:array",
                when="with `--yes`",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "logging deploy",
        CommandEffect.SERVERS,
        "deploy the declared LoggingStack after meeting its secret requirements",
        gate=_YES,
        output=(
            _plan("loggingStack:string", "channels:array", "missing"),
            _shape(
                "status",
                "action",
                "playbook:string",
                "generated:array",
                "caCreated:boolean",
                "volumes:array",
                "certificates:array",
                "delivered:array",
                when="with `--yes`",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "logging operator-certificate",
        CommandEffect.PROJECT,
        "issue the management host's key and a client certificate the stack's "
        "project CA signs, for `operator run` and `operator watch` to reach the "
        "gateway, written outside the project under `~/.config/cloudfall/`; "
        "the answer names the files, never key material",
        output=(
            _shape(
                "status",
                "loggingStack:string",
                "gatewayCa:string",
                "gatewayCert:string",
                "gatewayKey:string",
                "subjectName:string",
                "expiresAt:string",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "logging open",
        CommandEffect.READ,
        "forward a local port over ssh to the LoggingStack's loopback Grafana "
        "and hold it until stopped (long-running); the answer names where the "
        "admin password is kept, never the password",
        output=(
            _shape(
                "status",
                "loggingStack:string",
                "server",
                "localPort:integer",
                "command:array",
                "url:string",
                "adminUser:string",
                "adminPassword:object",
                when="once, when the forward is up; with `--print-command`, at once",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "release approve",
        CommandEffect.PROJECT,
        "record a person's approval of one built release under "
        "`decisions/releases/`; a person types the release id at a terminal, "
        "which no flag answers (`--yes` included), and nothing is deployed",
        output=(_shape("status", "path", "approval:object"),),
    ),
    CommandContract(
        "cloudfall",
        "lock clear",
        CommandEffect.SERVERS,
        "remove the locks a deploy, rollback, restart or build of one component "
        "left behind, under `tmp/locks/` and on each of its servers; a lock "
        "whose process still runs on this host is never removed",
        gate=(
            "a person types the component id at a terminal, which no flag "
            "answers (`--yes` included); only the locks it showed are removed"
        ),
        output=(
            _shape(
                "status",
                "component",
                "lock",
                "serverLocks",
                "unreadServers",
                "cleared",
                when=(
                    "`lock` is `{}` and `serverLocks` empty when no run held it "
                    "here or on any of its servers; `cleared` is false then. "
                    "With no lock found and a server it could not reach, it "
                    "exits `CONFLICT` with `component_lock_not_cleared` and "
                    "`unreadServers`, since a lock there is not known"
                ),
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "data copy",
        CommandEffect.SERVERS,
        "dump an external database and restore it into a declared service",
        gate=_YES,
        output=(
            _plan("service", "approval?"),
            _shape(
                "status",
                "action",
                "service",
                "database",
                "servers",
                "verification",
                "receipt",
                "approval?",
                when=_GRANTED_RUN,
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "domains apply",
        CommandEffect.SERVERS,
        "render one Domain's virtual host, and its certificate on request, on "
        "its proxy server alone; no baseline, firewall or service task runs",
        gate=_YES,
        output=(
            _plan("domain", "dnsCheck?", "approval?"),
            _shape(
                "status",
                "action",
                "domain",
                "servers",
                "dnsCheck?",
                "receipt",
                "approval?",
                when=(
                    "with `--yes`; `dnsCheck` only with `--issue-certificate`; "
                    "`approval` only on a run an `OperatorPolicy` grant covered "
                    "over `cloudfall mcp serve`"
                ),
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "domains observe",
        CommandEffect.READ,
        "read one Domain's vhost, certificate and certbot.timer on its proxy "
        "server, and whether the vhost still matches its last receipt",
        output=(
            _shape(
                "status",
                "action",
                "domain",
                "server",
                "vhost",
                "receipt:object?",
                "certificate",
                "certbotTimer",
                when="`receipt` is null when the Domain has no receipt yet",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "migrate",
        CommandEffect.SERVERS,
        "run the resumable end-to-end migration plan",
        gate=(
            f"{_YES}; a `deploy:<component>` step of an application that declares "
            "`approval: manual` pauses until a person runs `cloudfall release "
            "approve` for the built release"
        ),
        output=(
            _shape(
                "status",
                "steps",
                "completed",
                "next:string?",
                "approval",
                when="`plan` without `--yes`; `ok` when every step is done",
            ),
            _shape(
                "status",
                "steps",
                "completed",
                "next:string?",
                "step",
                "error",
                when="`paused` (exit 3) or `error` (exit 1) at `step`",
            ),
        ),
    ),
    CommandContract(
        "cloudfall",
        "backup run",
        CommandEffect.SERVERS,
        "run the declared backup for one service on its server",
        gate="the service must declare the backup; a receipt is written",
        output=_BACKUP,
    ),
    CommandContract(
        "cloudfall",
        "backup verify",
        CommandEffect.SERVERS,
        "restore the newest backup into a scratch database on the server",
        gate="the service must declare the backup; a receipt is written",
        output=_BACKUP,
    ),
    CommandContract(
        "cloudfall",
        "operator approve",
        CommandEffect.SERVERS,
        "execute one proposal and verify that its trigger resolves",
        gate=(
            "a person types the proposal id at a terminal, which no flag answers "
            "(`--yes` included); off a terminal it exits 4 with `PERSON_REQUIRED`, "
            "and `operator show` previews the proposal"
        ),
        output=_PROPOSAL,
    ),
)

ENGINE_COMMANDS: tuple[CommandContract, ...] = (
    CommandContract(
        "cloudfall-engine",
        "inventory render",
        CommandEffect.READ,
        "render the Ansible JSON inventory from the validated config",
    ),
    CommandContract(
        "cloudfall-engine",
        "artifact build",
        CommandEffect.READ,
        "clone, package, and hash one component release under `tmp/artifacts`",
    ),
    CommandContract(
        "cloudfall-engine",
        "playbook list",
        CommandEffect.READ,
        "list the playbooks bundled with the engine",
    ),
    CommandContract(
        "cloudfall-engine",
        "playbook run",
        CommandEffect.SERVERS,
        "run one bundled or project playbook against the inventory "
        "(`inspect` and `domains-observe` only read; every other playbook "
        "converges servers)",
        gate="a human runs it or names the playbook to run",
    ),
)

COMMANDS: tuple[CommandContract, ...] = (*CLI_COMMANDS, *ENGINE_COMMANDS)


def commands_with_effect(effect: CommandEffect) -> tuple[CommandContract, ...]:
    """Return every cataloged command whose side effects reach ``effect``."""
    return tuple(command for command in COMMANDS if command.effect is effect)
