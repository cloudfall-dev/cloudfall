"""Load and strictly validate declarative Cloudfall state."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Network, ip_address, ip_network
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, ClassVar, cast

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence
    from datetime import date
    from pathlib import Path

import yaml
from cryptography import x509
from jsonschema import Draft202012Validator, FormatChecker, TypeChecker
from jsonschema.exceptions import SchemaError, ValidationError
from jsonschema.validators import extend
from referencing import Registry, Resource

from cloudfall.clickhouse import MAX_REPLICAS as CLICKHOUSE_MAX_REPLICAS
from cloudfall.clickhouse import PRODUCTION_ENVIRONMENT as CLICKHOUSE_PRODUCTION
from cloudfall.clickhouse import SUPPORTED_SERIES as CLICKHOUSE_SUPPORTED_SERIES
from cloudfall.clickhouse import VOTERS_PER_REPLICAS as CLICKHOUSE_VOTERS
from cloudfall.clickhouse import (
    WARNING_SINGLE_REPLICA as CLICKHOUSE_WARNING_SINGLE_REPLICA,
)
from cloudfall.clickhouse import (
    WARNING_VERSION_ENDING as CLICKHOUSE_WARNING_VERSION_ENDING,
)
from cloudfall.clickhouse import (
    ClickhouseDatabaseName,
    ClickhouseSeries,
    ClickhouseUserName,
    ClickhouseVersion,
)
from cloudfall.clickhouse import supported_series as clickhouse_series
from cloudfall.clickhouse import supported_series_text as clickhouse_series_text
from cloudfall.clickhouse_access import HTTPS_PORT as CLICKHOUSE_HTTPS_PORT
from cloudfall.clickhouse_access import NATIVE_TLS_PORT as CLICKHOUSE_NATIVE_TLS_PORT
from cloudfall.clickhouse_cluster import (
    KEEPER_CLIENT_PORT as CLICKHOUSE_KEEPER_CLIENT_PORT,
)
from cloudfall.clickhouse_cluster import RAFT_PORT as CLICKHOUSE_RAFT_PORT
from cloudfall.clickhouse_cluster import (
    REPLICATION_PORT as CLICKHOUSE_REPLICATION_PORT,
)
from cloudfall.domain import (
    HEARTBEAT_RULE_ID,
    HOST_DOWN_RULE_ID,
    OPERATOR_ROUTE_ID,
    WATCHDOG_RULE_ID,
    AbsolutePath,
    AgeRecipient,
    AlertRuleSource,
    ConnectionAddress,
    DomainRoutePath,
    HostDownAfterSeconds,
    HttpsWebhookUrl,
    IpAddress,
    IpNetworkCidr,
    LinuxUser,
    OpenSshPublicKey,
    RawDocument,
    ResourceDocument,
    ResourceId,
    ResourceKey,
    ResourceKind,
    RuntimePackageManager,
    RuntimeType,
    ServiceKind,
    SourceLocation,
    SshHostKey,
    SshPublicKeyLifecycle,
    TcpPort,
    TelegramChatId,
)
from cloudfall.elasticsearch import (
    RESERVED_USER_NAMES,
    SUPPORTED_LINES,
    ElasticsearchIndexPattern,
    ElasticsearchLine,
    ElasticsearchSeedHost,
    ElasticsearchVersion,
    ProjectFilePath,
    supported_line,
    supported_lines_text,
)
from cloudfall.elasticsearch_cluster import (
    TRANSPORT_PORT as ELASTICSEARCH_TRANSPORT_PORT,
)
from cloudfall.kibana import HEAP_MB_MAXIMUM as KIBANA_HEAP_MB_MAXIMUM
from cloudfall.kibana import HEAP_MB_MINIMUM as KIBANA_HEAP_MB_MINIMUM
from cloudfall.kibana import WARNING_PUBLISHED as KIBANA_WARNING_PUBLISHED
from cloudfall.kibana import KibanaHeapMb
from cloudfall.mariadb import RESERVED_USER_NAMES as RESERVED_MARIADB_USERS
from cloudfall.mariadb import SUPPORTED_SERIES as MARIADB_SUPPORTED_SERIES
from cloudfall.mariadb import SYSTEM_DATABASES as MARIADB_SYSTEM_DATABASES
from cloudfall.mariadb import (
    MariadbReplicationRole,
    MariadbSeries,
    MariadbVersion,
)
from cloudfall.mariadb import account_host as mariadb_account_host
from cloudfall.mariadb import supported_series as mariadb_series
from cloudfall.mariadb import supported_series_text as mariadb_series_text
from cloudfall.rabbitmq import DEFAULT_VHOST as RABBITMQ_DEFAULT_VHOST
from cloudfall.rabbitmq import NODE_COUNTS as RABBITMQ_NODE_COUNTS
from cloudfall.rabbitmq import PRODUCTION_ENVIRONMENT as RABBITMQ_PRODUCTION
from cloudfall.rabbitmq import SUPPORTED_SERIES as RABBITMQ_SUPPORTED_SERIES
from cloudfall.rabbitmq import (
    WARNING_INTER_NODE_UNENCRYPTED as RABBITMQ_WARNING_INTER_NODE_UNENCRYPTED,
)
from cloudfall.rabbitmq import WARNING_SINGLE_NODE as RABBITMQ_WARNING_SINGLE_NODE
from cloudfall.rabbitmq import (
    WARNING_VERSION_ENDING as RABBITMQ_WARNING_VERSION_ENDING,
)
from cloudfall.rabbitmq import (
    RabbitmqInterNodeTraffic,
    RabbitmqProfile,
    RabbitmqSeries,
    RabbitmqUserName,
    RabbitmqVersion,
    RabbitmqVhostName,
)
from cloudfall.rabbitmq import supported_series as rabbitmq_series
from cloudfall.rabbitmq import supported_series_text as rabbitmq_series_text
from cloudfall.rabbitmq_access import CLIENT_TLS_PORT as RABBITMQ_CLIENT_TLS_PORT
from cloudfall.rabbitmq_cluster import (
    DISTRIBUTION_PORT as RABBITMQ_DISTRIBUTION_PORT,
)
from cloudfall.rabbitmq_cluster import EPMD_PORT as RABBITMQ_EPMD_PORT

_SCHEMA_FILES: Mapping[ResourceKind, str] = {
    ResourceKind.SERVER: "server.schema.json",
    ResourceKind.BASELINE: "baseline.schema.json",
    ResourceKind.APPLICATION: "application.schema.json",
    ResourceKind.COMPONENT: "component.schema.json",
    ResourceKind.DOMAIN: "domain.schema.json",
    ResourceKind.SSH_PUBLIC_KEY: "ssh-public-key.schema.json",
    ResourceKind.LOGGING_STACK: "logging-stack.schema.json",
    ResourceKind.SERVICE: "service.schema.json",
    ResourceKind.ALERT_RULE: "alert-rule.schema.json",
    ResourceKind.ALERT_CHANNEL: "alert-channel.schema.json",
    ResourceKind.BACKUP_TARGET: "backup-target.schema.json",
    ResourceKind.OPERATOR_POLICY: "operator-policy.schema.json",
}
_YAML_SUFFIXES = frozenset({".yaml", ".yml"})

# A Baseline was a ServerType before 0.8.0 (D-11). The old kind, folder and
# Server field are read for one minor release, each use recorded as a
# DeprecatedName, and `cloudfall config upgrade` rewrites them.
LEGACY_BASELINE_KIND = "ServerType"
"""Deprecated spelling of the ``Baseline`` kind."""
LEGACY_BASELINE_DIRECTORY = "server-types"
"""Deprecated folder of ``Baseline`` resources."""
LEGACY_BASELINE_FIELD = "serverType"
"""Deprecated name of ``Server.spec.baseline``."""
DEPRECATED_NAMES_REMOVED_IN: Mapping[str, str] = {
    LEGACY_BASELINE_KIND: "0.9.0",
    LEGACY_BASELINE_DIRECTORY: "0.9.0",
    LEGACY_BASELINE_FIELD: "0.9.0",
}
"""The release that stops reading each deprecated name above (S-017-13)."""
BASELINE_FIELD = "baseline"
"""The ``Server`` spec field naming the server's ``Baseline``."""
UPGRADE_COMMAND = "cloudfall config upgrade"
"""The command that rewrites a project's deprecated names."""
ERROR_BASELINE_CONFLICT = "server_baseline_conflict"
_LEGACY_DIRECTORIES: Mapping[str, ResourceKind] = {
    LEGACY_BASELINE_DIRECTORY: ResourceKind.BASELINE,
}


@dataclass(frozen=True, slots=True)
class DeprecatedName:
    """One deprecated name a resource file still uses, and its replacement."""

    path: Path
    old: str
    new: str


# The schema enums keep node, pm2, npm, pnpm and yarn as reserved values; the
# deploy role runs only these (S-002-14).
_DEPLOYABLE_RUNTIME: Mapping[str, str] = {
    "type": RuntimeType.PYTHON.value,
    "packageManager": RuntimePackageManager.UV.value,
}


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """Structured validation failure suitable for CLI and agent consumers."""

    code: str
    message: str
    source: SourceLocation | None = None
    field_path: tuple[str | int, ...] = ()

    def as_dict(self) -> dict[str, object]:
        """Serialize the issue for agent and CLI consumers."""
        result: dict[str, object] = {
            "code": self.code,
            "message": self.message,
        }
        if self.source is not None:
            result["source"] = self.source.display()
        if self.field_path:
            result["field"] = ".".join(str(part) for part in self.field_path)
        return result


class ConfigValidationError(ValueError):
    """Fail-fast state validation error with a stable machine-readable code."""

    def __init__(self, issue: ValidationIssue) -> None:
        """Build an exception around one actionable validation issue."""
        self.issue = issue
        location = f" at {issue.source.display()}" if issue.source else ""
        field = (
            f" ({'.'.join(str(part) for part in issue.field_path)})"
            if issue.field_path
            else ""
        )
        super().__init__(f"{issue.code}{location}{field}: {issue.message}")

    def as_dict(self) -> dict[str, object]:
        """Serialize the error envelope for system boundaries."""
        return {"status": "error", "error": self.issue.as_dict()}


@dataclass(frozen=True, slots=True)
class ValidatedConfig:
    """Read-only, indexed config."""

    documents: tuple[ResourceDocument, ...]
    _index: Mapping[ResourceKey, ResourceDocument]
    deprecations: tuple[DeprecatedName, ...] = ()
    """Deprecated names the documents were read under, in reading order."""

    @classmethod
    def empty(cls) -> ValidatedConfig:
        """Return a config holding no resources.

        Some commands read the repository without reading the fleet: the
        operations catalog is declared and validated on its own.
        """
        return cls(documents=(), _index={})

    @property
    def resource_count(self) -> int:
        """Return the number of validated resource documents."""
        return len(self.documents)

    def counts_by_kind(self) -> dict[str, int]:
        """Return deterministic resource counts grouped by kind."""
        counts = Counter(document.key.kind.value for document in self.documents)
        return dict(sorted(counts.items()))

    def reported_counts_by_kind(self) -> dict[str, int]:
        """Return the counts a command answers with, deprecated kinds included.

        ``ServerType`` repeats the ``Baseline`` count until 0.9.0 (D-11), so
        a caller reading ``by_kind.ServerType`` keeps working.
        """
        counts = self.counts_by_kind()
        if ResourceKind.BASELINE.value in counts:
            counts[LEGACY_BASELINE_KIND] = counts[ResourceKind.BASELINE.value]
        return dict(sorted(counts.items()))

    def get(self, kind: ResourceKind, resource_id: ResourceId) -> ResourceDocument:
        """Return a resource from the typed index."""
        key = ResourceKey(kind=kind, resource_id=resource_id)
        try:
            return self._index[key]
        except KeyError as error:
            message = f"resource does not exist: {kind.value}/{resource_id}"
            raise KeyError(message) from error

    def resources(self, kind: ResourceKind) -> tuple[ResourceDocument, ...]:
        """Return all resources of one kind sorted by identifier."""
        return tuple(
            sorted(
                (document for document in self.documents if document.key.kind is kind),
                key=lambda document: document.key.resource_id.value,
            )
        )

    def as_dict(self) -> dict[str, object]:
        """Serialize the successful validation summary."""
        return {
            "status": "ok",
            "resources": self.resource_count,
            "byKind": self.reported_counts_by_kind(),
        }


def _is_strict_integer(_checker: TypeChecker, instance: object) -> bool:
    """Accept a Python ``int`` only: no ``bool``, no whole-number float."""
    return isinstance(instance, int) and not isinstance(instance, bool)


# The stock 2020-12 ``integer`` accepts ``8100.0``, which the value objects
# refuse with a TypeError in the command that reads it (#602). The extended
# class keeps the 2020-12 keywords, metaschema and interface; jsonschema's
# ``extend`` is untyped, hence the casts.
_StrictValidator = cast(
    "type[Draft202012Validator]",
    cast("Callable[..., object]", extend)(
        Draft202012Validator,
        type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
            "integer", _is_strict_integer
        ),
    ),
)


class SchemaCatalog:
    """Validated v1 schemas and their reference registry."""

    def __init__(self, schema_directory: Path) -> None:
        """Load and validate all schemas needed by the v1 contract."""
        if not schema_directory.is_dir():
            issue = ValidationIssue(
                code="schema_directory_missing",
                message=f"schema directory does not exist: {schema_directory}",
            )
            raise ConfigValidationError(issue)

        schemas = self._load_schemas(schema_directory)
        registry = Registry().with_resources(
            (self._schema_id(schema, path), Resource.from_contents(schema))
            for path, schema in schemas.items()
        )

        named_validators: dict[str, Draft202012Validator] = {}
        for path, schema in schemas.items():
            try:
                Draft202012Validator.check_schema(schema)
            except SchemaError as error:
                issue = ValidationIssue(
                    code="schema_invalid",
                    message=f"{path}: {error.message}",
                )
                raise ConfigValidationError(issue) from error
            named_validators[path.name] = _StrictValidator(
                schema,
                registry=registry,
                format_checker=FormatChecker(),
            )

        validators: dict[ResourceKind, Draft202012Validator] = {}
        for kind, filename in _SCHEMA_FILES.items():
            path = schema_directory / filename
            try:
                validators[kind] = named_validators[path.name]
            except KeyError as error:
                issue = ValidationIssue(
                    code="schema_missing",
                    message=f"required schema does not exist: {path}",
                )
                raise ConfigValidationError(issue) from error
        self._validators = validators
        self._named_validators = named_validators

    @staticmethod
    def _load_schemas(schema_directory: Path) -> dict[Path, Mapping[str, object]]:
        schemas: dict[Path, Mapping[str, object]] = {}
        for path in sorted(schema_directory.glob("*.schema.json")):
            try:
                raw = cast("object", json.loads(path.read_text(encoding="utf-8")))
            except json.JSONDecodeError as error:
                issue = ValidationIssue(
                    code="schema_json_invalid",
                    message=f"{path}: {error.msg}",
                )
                raise ConfigValidationError(issue) from error
            if not isinstance(raw, dict) or not all(
                isinstance(key, str) for key in raw
            ):
                issue = ValidationIssue(
                    code="schema_shape_invalid",
                    message=f"schema root must be an object: {path}",
                )
                raise ConfigValidationError(issue)
            schemas[path] = cast("Mapping[str, object]", raw)
        return schemas

    @staticmethod
    def _schema_id(schema: Mapping[str, object], path: Path) -> str:
        schema_id = schema.get("$id")
        if not isinstance(schema_id, str):
            issue = ValidationIssue(
                code="schema_id_missing",
                message=f"schema must define a string $id: {path}",
            )
            raise ConfigValidationError(issue)
        return schema_id

    def validate(self, kind: ResourceKind, content: Mapping[str, object]) -> None:
        """Validate one resource against the schema for its kind."""
        self._validators[kind].validate(content)

    def validate_named(self, filename: str, content: Mapping[str, object]) -> None:
        """Validate one document against a named schema in the catalog."""
        try:
            validator = self._named_validators[filename]
        except KeyError as error:
            issue = ValidationIssue(
                code="schema_missing",
                message=f"schema does not exist in catalog: {filename}",
            )
            raise ConfigValidationError(issue) from error
        validator.validate(content)


def _resource_files(
    project_directory: Path,
) -> Iterable[tuple[ResourceKind, str, Path]]:
    """Yield each kind directory's YAML files in deterministic order.

    Resources live in their kind's directory (``servers/``, ``components/``,
    ...), or in a kind's deprecated directory (``server-types/``). Nothing
    else in a project is read as a resource: not ``tmp/``, not playbooks,
    not secrets, not tooling files.
    """
    directories = [(kind, kind.directory) for kind in ResourceKind]
    directories += [(kind, name) for name, kind in _LEGACY_DIRECTORIES.items()]
    for kind, name in directories:
        kind_directory = project_directory / name
        if not kind_directory.is_dir():
            continue
        for path in sorted(kind_directory.rglob("*")):
            if path.is_file() and path.suffix.lower() in _YAML_SUFFIXES:
                yield kind, name, path


def _current_names(
    content: Mapping[str, object],
    source: SourceLocation,
    deprecations: list[DeprecatedName],
) -> Mapping[str, object]:
    """Return ``content`` under the current names, recording each old one."""
    if content.get("kind") != LEGACY_BASELINE_KIND and not (
        content.get("kind") == ResourceKind.SERVER.value
        and isinstance(content.get("spec"), dict)
        and LEGACY_BASELINE_FIELD in cast("Mapping[str, object]", content["spec"])
    ):
        return content
    current = dict(content)
    if current.get("kind") == LEGACY_BASELINE_KIND:
        current["kind"] = ResourceKind.BASELINE.value
        deprecations.append(
            DeprecatedName(
                source.path,
                f"kind: {LEGACY_BASELINE_KIND}",
                f"kind: {ResourceKind.BASELINE.value}",
            )
        )
        return current
    spec = cast("Mapping[str, object]", current["spec"])
    if BASELINE_FIELD in spec:
        issue = ValidationIssue(
            code=ERROR_BASELINE_CONFLICT,
            message=(
                f"spec sets both {BASELINE_FIELD} and {LEGACY_BASELINE_FIELD}, "
                f"its deprecated name; keep {BASELINE_FIELD} only"
            ),
            source=source,
            field_path=("spec", LEGACY_BASELINE_FIELD),
        )
        raise ConfigValidationError(issue)
    current["spec"] = {
        (BASELINE_FIELD if key == LEGACY_BASELINE_FIELD else key): value
        for key, value in spec.items()
    }
    deprecations.append(
        DeprecatedName(
            source.path,
            f"spec.{LEGACY_BASELINE_FIELD}",
            f"spec.{BASELINE_FIELD}",
        )
    )
    return current


class StateValidator:
    """Schema and semantic validator for a project directory."""

    def __init__(self, schemas: SchemaCatalog) -> None:
        """Create a state validator backed by a validated schema catalog."""
        self._schemas = schemas

    def validate_directory(self, project_directory: Path) -> ValidatedConfig:
        """Validate every YAML resource in a project's kind directories."""
        if not project_directory.is_dir():
            issue = ValidationIssue(
                code="project_directory_missing",
                message=f"project directory does not exist: {project_directory}",
            )
            raise ConfigValidationError(issue)

        paths = tuple(_resource_files(project_directory))
        if not paths:
            issue = ValidationIssue(
                code="project_empty",
                message=f"project contains no YAML resources: {project_directory}",
            )
            raise ConfigValidationError(issue)

        documents: list[ResourceDocument] = []
        index: dict[ResourceKey, ResourceDocument] = {}
        deprecations: list[DeprecatedName] = []
        for kind, directory, path in paths:
            if directory != kind.directory:
                deprecations.append(
                    DeprecatedName(path, f"{directory}/", f"{kind.directory}/")
                )
            for document in self._load_file(path, deprecations):
                if document.key.kind is not kind:
                    issue = ValidationIssue(
                        code="resource_misplaced",
                        message=(
                            f"{document.key.kind.value}/{document.key.resource_id} "
                            f"belongs in {document.key.kind.directory}/, "
                            f"not {directory}/"
                        ),
                        source=document.source,
                    )
                    raise ConfigValidationError(issue)
                if document.key in index:
                    first = index[document.key]
                    issue = ValidationIssue(
                        code="resource_duplicate",
                        message=(
                            f"{document.key.kind.value}/{document.key.resource_id} "
                            f"already defined at {first.source.display()}"
                        ),
                        source=document.source,
                    )
                    raise ConfigValidationError(issue)
                index[document.key] = document
                documents.append(document)

        self._validate_references(documents, index, project_directory)
        return ValidatedConfig(
            documents=tuple(documents),
            _index=index,
            deprecations=tuple(deprecations),
        )

    def validate_documents(
        self, raw_documents: Iterable[RawDocument]
    ) -> ValidatedConfig:
        """Validate documents already in memory, whatever assembled them.

        A reader that derives resources from somewhere other than the
        project directory gets the same schemas, the same reference checks
        and the same error codes as a file on disk.
        """
        documents: list[ResourceDocument] = []
        index: dict[ResourceKey, ResourceDocument] = {}
        deprecations: list[DeprecatedName] = []
        for raw in raw_documents:
            document = self._validate_document(raw.content, raw.source, deprecations)
            if document.key in index:
                first = index[document.key]
                issue = ValidationIssue(
                    code="resource_duplicate",
                    message=(
                        f"{document.key.kind.value}/{document.key.resource_id} "
                        f"already defined at {first.source.display()}"
                    ),
                    source=document.source,
                )
                raise ConfigValidationError(issue)
            index[document.key] = document
            documents.append(document)

        self._validate_references(documents, index, None)
        return ValidatedConfig(
            documents=tuple(documents),
            _index=index,
            deprecations=tuple(deprecations),
        )

    def _load_file(
        self, path: Path, deprecations: list[DeprecatedName]
    ) -> Iterable[ResourceDocument]:
        try:
            with path.open(encoding="utf-8") as stream:
                raw_documents = tuple(
                    cast("object", document) for document in yaml.safe_load_all(stream)
                )
        except yaml.YAMLError as error:
            issue = ValidationIssue(
                code="yaml_invalid",
                message=str(error),
                source=SourceLocation(path=path, document_number=1),
            )
            raise ConfigValidationError(issue) from error

        for number, raw in enumerate(raw_documents, start=1):
            source = SourceLocation(path=path, document_number=number)
            if raw is None:
                issue = ValidationIssue(
                    code="document_empty",
                    message="YAML document is empty",
                    source=source,
                )
                raise ConfigValidationError(issue)
            if not isinstance(raw, dict) or not all(
                isinstance(key, str) for key in raw
            ):
                issue = ValidationIssue(
                    code="document_shape_invalid",
                    message="resource document must be an object with string keys",
                    source=source,
                )
                raise ConfigValidationError(issue)
            content = cast("Mapping[str, object]", raw)
            yield self._validate_document(content, source, deprecations)

    def _validate_document(
        self,
        content: Mapping[str, object],
        source: SourceLocation,
        deprecations: list[DeprecatedName],
    ) -> ResourceDocument:
        content = _current_names(content, source, deprecations)
        kind = self._resource_kind(content, source)
        try:
            self._schemas.validate(kind, content)
        except ValidationError as error:
            issue = ValidationIssue(
                code="schema_validation_failed",
                message=error.message,
                source=source,
                field_path=tuple(error.absolute_path),
            )
            raise ConfigValidationError(issue) from error
        resource_id = self._resource_id(content, source)
        return ResourceDocument(
            key=ResourceKey(kind=kind, resource_id=resource_id),
            content=content,
            source=source,
        )

    @staticmethod
    def _resource_kind(
        content: Mapping[str, object], source: SourceLocation
    ) -> ResourceKind:
        try:
            return ResourceKind.from_boundary(content.get("kind"))
        except (TypeError, ValueError) as error:
            issue = ValidationIssue(
                code="resource_kind_invalid",
                message=str(error),
                source=source,
                field_path=("kind",),
            )
            raise ConfigValidationError(issue) from error

    @staticmethod
    def _resource_id(
        content: Mapping[str, object], source: SourceLocation
    ) -> ResourceId:
        metadata = _required_mapping(content, "metadata", source)
        try:
            return ResourceId.from_boundary(metadata.get("id"))
        except (TypeError, ValueError) as error:
            issue = ValidationIssue(
                code="resource_id_invalid",
                message=str(error),
                source=source,
                field_path=("metadata", "id"),
            )
            raise ConfigValidationError(issue) from error

    @staticmethod
    def _validate_references(
        documents: Sequence[ResourceDocument],
        index: Mapping[ResourceKey, ResourceDocument],
        project_directory: Path | None,
    ) -> None:
        for document in documents:
            spec = _required_mapping(document.content, "spec", document.source)
            _REFERENCE_VALIDATORS[document.key.kind](document, spec, index)
        # After every resource's own references, so a missing server is named
        # as missing rather than as uncollected (S-029)
        _validate_application_telemetries(documents, index)
        # After them too, so a stack's own faults are named first (S-030)
        _validate_application_receivers(documents, index)
        _validate_reserved_application_ids(documents)
        _validate_receiver_webhook_urls(documents)
        _validate_reserved_alert_rule_ids(documents, index)
        _validate_logging_uniqueness(documents)
        listeners = _validate_service_uniqueness(documents, index)
        _validate_logging_gateway_ports(documents, listeners)
        _validate_logging_listeners(documents, listeners)
        _validate_elasticsearch_files(documents, project_directory)
        _validate_mariadb_project(documents, project_directory)


def _validate_server_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    baseline_id = _resource_id_value(spec, "baseline", document.source)
    _require_resource(
        index,
        ResourceKind.BASELINE,
        baseline_id,
        document.source,
        ("spec", "baseline"),
    )
    _validate_server_network(spec, document.source)


def _validate_baseline_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    _validate_baseline(spec, document.source)
    alerting = spec.get("alerting")
    if isinstance(alerting, dict):
        _require_alert_channel(
            index,
            alerting.get("channel"),
            document.source,
            ("spec", "alerting", "channel"),
        )


def _validate_application_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    component_ids = _resource_id_list(spec, "components", document.source)
    for component_id in component_ids:
        _require_resource(
            index,
            ResourceKind.COMPONENT,
            component_id,
            document.source,
            ("spec", "components"),
        )


_TELEMETRY_PATH = ("spec", "telemetry")


def _validate_application_telemetries(
    documents: Sequence[ResourceDocument],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    for document in documents:
        if document.key.kind is not ResourceKind.APPLICATION:
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        if spec.get("telemetry") is None:
            continue
        component_ids = _resource_id_list(spec, "components", document.source)
        _validate_application_telemetry(document, spec, frozenset(component_ids), index)


def _validate_application_telemetry(
    document: ResourceDocument,
    spec: Mapping[str, object],
    component_ids: frozenset[ResourceId],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse a telemetry naming what the application or the stacks don't hold.

    S-029: a component outside ``spec.components``, a component or file named
    twice in one list, a file source of another application, and a component
    on a server no ``LoggingStack`` collects.
    """
    telemetry = _required_mapping(spec, "telemetry", document.source)
    named: dict[ResourceId, tuple[str | int, ...]] = {}
    if telemetry.get("metrics") is not None:
        metrics = _required_mapping(telemetry, "metrics", document.source)
        endpoints = _telemetry_entries(metrics, "prometheus", document.source)
        seen: set[ResourceId] = set()
        for position, endpoint in enumerate(endpoints):
            field_path: tuple[str | int, ...] = (
                *_TELEMETRY_PATH,
                "metrics",
                "prometheus",
                position,
                "component",
            )
            component_id = _telemetry_component(
                endpoint, component_ids, seen, document.source, field_path
            )
            named.setdefault(component_id, field_path)
    if telemetry.get("logs") is not None:
        sources = _telemetry_entries(telemetry, "logs", document.source)
        seen_components: set[ResourceId] = set()
        seen_files: set[ResourceId] = set()
        for position, log_source in enumerate(sources):
            entry_path: tuple[str | int, ...] = (*_TELEMETRY_PATH, "logs", position)
            if log_source.get("component") is not None:
                field_path = (*entry_path, "component")
                component_id = _telemetry_component(
                    log_source,
                    component_ids,
                    seen_components,
                    document.source,
                    field_path,
                )
                named.setdefault(component_id, field_path)
                continue
            file_id = _resource_id_value(log_source, "file", document.source)
            if file_id in seen_files:
                _refuse_telemetry_duplicate(
                    f"file source {file_id}", document.source, (*entry_path, "file")
                )
            seen_files.add(file_id)
            _require_application_log_file(
                document.key.resource_id,
                file_id,
                index,
                document.source,
                (*entry_path, "file"),
            )
    collected = _collected_server_ids(index)
    for component_id, field_path in named.items():
        _require_component_of_application(
            document.key.resource_id, component_id, index, document.source, field_path
        )
        _require_component_collected(
            component_id, collected, index, document.source, field_path
        )


def _require_component_of_application(
    application_id: ResourceId,
    component_id: ResourceId,
    index: Mapping[ResourceKey, ResourceDocument],
    source: SourceLocation,
    field_path: tuple[str | int, ...],
) -> None:
    """Refuse telemetry for a component whose ``spec.application`` is another.

    Another application may list the component in its ``spec.components``, but
    only the owner's telemetry is collected: a second declaration would render
    a second scrape of the same endpoint, which Alloy refuses to start with.
    """
    component = _require_resource(
        index, ResourceKind.COMPONENT, component_id, source, field_path
    )
    component_spec = _required_mapping(component.content, "spec", component.source)
    owner_id = _resource_id_value(component_spec, "application", component.source)
    if owner_id != application_id:
        issue = ValidationIssue(
            code="telemetry_component_not_in_application",
            message=(
                f"Component/{component_id} belongs to Application/{owner_id}, "
                "so only that application declares its telemetry"
            ),
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)


def _telemetry_entries(
    content: Mapping[str, object], key: str, source: SourceLocation
) -> tuple[Mapping[str, object], ...]:
    value = content.get(key)
    if not isinstance(value, list) or not all(
        isinstance(item, dict) and all(isinstance(name, str) for name in item)
        for item in value
    ):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message=f"validated telemetry field {key!r} is not a list of objects",
            source=source,
            field_path=(*_TELEMETRY_PATH, key),
        )
        raise ConfigValidationError(issue)
    return tuple(cast("Mapping[str, object]", item) for item in value)


def _telemetry_component(
    entry: Mapping[str, object],
    component_ids: frozenset[ResourceId],
    seen: set[ResourceId],
    source: SourceLocation,
    field_path: tuple[str | int, ...],
) -> ResourceId:
    component_id = _resource_id_value(entry, "component", source)
    if component_id not in component_ids:
        issue = ValidationIssue(
            code="telemetry_component_not_in_application",
            message=(
                f"Component/{component_id} is not in this application's spec.components"
            ),
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)
    if component_id in seen:
        _refuse_telemetry_duplicate(f"Component/{component_id}", source, field_path)
    seen.add(component_id)
    return component_id


def _refuse_telemetry_duplicate(
    subject: str, source: SourceLocation, field_path: tuple[str | int, ...]
) -> None:
    issue = ValidationIssue(
        code="telemetry_component_duplicated",
        message=f"{subject} is named twice in the same telemetry list; name it once",
        source=source,
        field_path=field_path,
    )
    raise ConfigValidationError(issue)


def _logging_stack_specs(
    index: Mapping[ResourceKey, ResourceDocument],
) -> tuple[tuple[ResourceDocument, Mapping[str, object]], ...]:
    return tuple(
        (stack, _required_mapping(stack.content, "spec", stack.source))
        for key, stack in index.items()
        if key.kind is ResourceKind.LOGGING_STACK
    )


def _require_application_log_file(
    application_id: ResourceId,
    file_id: ResourceId,
    index: Mapping[ResourceKey, ResourceDocument],
    source: SourceLocation,
    field_path: tuple[str | int, ...],
) -> None:
    owners: list[str] = []
    for stack, stack_spec in _logging_stack_specs(index):
        collectors = _required_mapping(stack_spec, "collectors", stack.source)
        for entry in _telemetry_entries(collectors, "files", stack.source):
            if _resource_id_value(entry, "id", stack.source) != file_id:
                continue
            owner = entry.get("application")
            if owner == application_id.value:
                return
            owners.append(
                f"LoggingStack/{stack.key.resource_id} gives it "
                + ("no application" if owner is None else f"Application/{owner}")
            )
    found = "; ".join(owners) if owners else "no LoggingStack declares it"
    issue = ValidationIssue(
        code="telemetry_log_file_missing",
        message=(
            f"file source {file_id} is not a collectors.files entry of "
            f"Application/{application_id}: {found}"
        ),
        source=source,
        field_path=field_path,
    )
    raise ConfigValidationError(issue)


def _collected_server_ids(
    index: Mapping[ResourceKey, ResourceDocument],
) -> frozenset[ResourceId]:
    collected: set[ResourceId] = set()
    for stack, stack_spec in _logging_stack_specs(index):
        collectors = _required_mapping(stack_spec, "collectors", stack.source)
        collected.update(_resource_id_list(collectors, "servers", stack.source))
    return frozenset(collected)


def _require_component_collected(
    component_id: ResourceId,
    collected: frozenset[ResourceId],
    index: Mapping[ResourceKey, ResourceDocument],
    source: SourceLocation,
    field_path: tuple[str | int, ...],
) -> None:
    component = _require_resource(
        index, ResourceKind.COMPONENT, component_id, source, field_path
    )
    component_spec = _required_mapping(component.content, "spec", component.source)
    deployment = _required_mapping(component_spec, "deployment", component.source)
    servers = _resource_id_list(deployment, "servers", component.source)
    missing = [server.value for server in servers if server not in collected]
    if missing:
        issue = ValidationIssue(
            code="telemetry_server_not_collected",
            message=(
                f"Component/{component_id} runs on {', '.join(missing)}, which no "
                "LoggingStack lists in collectors.servers, so nothing would "
                "collect its telemetry there"
            ),
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)


_RECEIVERS_PATH = ("spec", "alerting", "receivers")


def _validate_application_receivers(
    documents: Sequence[ResourceDocument],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse a receiver id used twice, and receivers no bridge would serve.

    S-030: receivers work through the ``LoggingStack`` that declares
    ``alerting.bridge``; without one in the project nothing delivers to them.
    """
    bridged = any(
        _declares_alerting_block(stack_spec, "bridge")
        for _, stack_spec in _logging_stack_specs(index)
    )
    for document in documents:
        if document.key.kind is not ResourceKind.APPLICATION:
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        if spec.get("alerting") is None:
            continue
        alerting = _required_mapping(spec, "alerting", document.source)
        seen: set[ResourceId] = set()
        for position, receiver in enumerate(
            _receiver_entries(alerting, document.source)
        ):
            receiver_id = _resource_id_value(receiver, "id", document.source)
            if receiver_id in seen:
                issue = ValidationIssue(
                    code="application_receiver_duplicated",
                    message=(
                        f"receiver {receiver_id} is declared twice in "
                        f"Application/{document.key.resource_id}; give each "
                        "receiver its own id"
                    ),
                    source=document.source,
                    field_path=(*_RECEIVERS_PATH, position, "id"),
                )
                raise ConfigValidationError(issue)
            seen.add(receiver_id)
        if not bridged:
            issue = ValidationIssue(
                code="application_receivers_without_bridge",
                message=(
                    f"Application/{document.key.resource_id} declares receivers, "
                    "and no LoggingStack declares alerting.bridge, so nothing "
                    "would deliver its alerts to them; add spec.alerting.bridge "
                    "to the LoggingStack"
                ),
                source=document.source,
                field_path=_RECEIVERS_PATH,
            )
            raise ConfigValidationError(issue)


def _receiver_entries(
    alerting: Mapping[str, object], source: SourceLocation
) -> tuple[Mapping[str, object], ...]:
    value = alerting.get("receivers")
    if not isinstance(value, list) or not all(
        isinstance(item, dict) and all(isinstance(name, str) for name in item)
        for item in value
    ):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated application receivers are not a list of objects",
            source=source,
            field_path=_RECEIVERS_PATH,
        )
        raise ConfigValidationError(issue)
    return tuple(cast("Mapping[str, object]", item) for item in value)


def _declares_alerting_block(stack_spec: Mapping[str, object], block: str) -> bool:
    """Return whether a ``LoggingStack`` declares ``alerting.<block>``."""
    alerting = stack_spec.get("alerting")
    return isinstance(alerting, dict) and alerting.get(block) is not None


def _validate_reserved_application_ids(
    documents: Sequence[ResourceDocument],
) -> None:
    """Refuse an ``Application`` with receivers that takes the operator's route.

    S-030: Alertmanager posts an application's alerts to the bridge's
    ``/v1/notify/<application>``, and ``/v1/notify/operator`` is the
    operator's wake, so the bridge refuses to start with an application of
    that id. An application without receivers has no route and may keep it.
    """
    for document in documents:
        if (
            document.key.kind is not ResourceKind.APPLICATION
            or document.key.resource_id != OPERATOR_ROUTE_ID
        ):
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        if spec.get("alerting") is None:
            continue
        issue = ValidationIssue(
            code="application_receivers_id_reserved",
            message=(
                f"Application/{OPERATOR_ROUTE_ID} declares receivers, and its "
                f"id is the name of the bridge's route for the operator's wake "
                f"(/v1/notify/{OPERATOR_ROUTE_ID}); give the application "
                "another id"
            ),
            source=document.source,
            field_path=("metadata", "id"),
        )
        raise ConfigValidationError(issue)


def _validate_receiver_webhook_urls(documents: Sequence[ResourceDocument]) -> None:
    """Refuse a webhook ``url`` the receivers bridge would refuse when it starts.

    S-030: the bridge reads every application's receivers at its start and
    refuses the whole configuration for one URL it does not accept, so one
    application's declaration would stop it for all. ``HttpsWebhookUrl``
    holds a URL to what the bridge accepts; its refusal is named here, at
    validation, and not by the first deploy.
    """
    for document in documents:
        if document.key.kind is not ResourceKind.APPLICATION:
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        if spec.get("alerting") is None:
            continue
        alerting = _required_mapping(spec, "alerting", document.source)
        for position, receiver in enumerate(
            _receiver_entries(alerting, document.source)
        ):
            webhook = receiver.get("webhook")
            if not isinstance(webhook, dict):
                continue
            try:
                HttpsWebhookUrl.from_boundary(webhook.get("url"))
            except (TypeError, ValueError) as error:
                issue = ValidationIssue(
                    code="application_receiver_url_invalid",
                    message=str(error),
                    source=document.source,
                    field_path=(*_RECEIVERS_PATH, position, "webhook", "url"),
                )
                raise ConfigValidationError(issue) from error


def _validate_reserved_alert_rule_ids(
    documents: Sequence[ResourceDocument],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse an ``AlertRule`` that takes the id of a built-in rule of its stack.

    S-030: a stack that declares ``alerting.hostDown`` renders a built-in rule
    whose ``cloudfall_rule`` is ``host-down``, so a declared rule of that id
    in the same environment would be a second rule under one name. S-032
    adds ``heartbeat`` for ``alerting.heartbeats`` and ``watchdog`` for
    ``alerting.outsideWatch``.
    """
    built_in = (
        (HOST_DOWN_RULE_ID, "hostDown", "host alert"),
        (HEARTBEAT_RULE_ID, "heartbeats", "heartbeat rules"),
        (WATCHDOG_RULE_ID, "outsideWatch", "outside watch's watchdog"),
    )
    reserved: dict[tuple[ResourceId, ResourceId], tuple[str, str, ResourceDocument]] = {
        (rule_id, _resource_id_value(stack_spec, "environment", stack.source)): (
            block,
            what,
            stack,
        )
        for rule_id, block, what in built_in
        for stack, stack_spec in _logging_stack_specs(index)
        if _declares_alerting_block(stack_spec, block)
    }
    reserved_ids = {rule_id for rule_id, _, _ in built_in}
    for document in documents:
        rule_id = document.key.resource_id
        if (
            document.key.kind is not ResourceKind.ALERT_RULE
            or rule_id not in reserved_ids
        ):
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        environment = _resource_id_value(spec, "environment", document.source)
        found = reserved.get((rule_id, environment))
        if found is not None:
            block, what, stack = found
            issue = ValidationIssue(
                code="alert_rule_id_reserved",
                message=(
                    f"AlertRule/{rule_id} takes the id of the {what} "
                    f"LoggingStack/{stack.key.resource_id} declares with "
                    f"alerting.{block} in environment {environment}; give the "
                    "rule another id"
                ),
                source=document.source,
                field_path=("metadata", "id"),
            )
            raise ConfigValidationError(issue)


def _validate_ssh_public_key_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    _validate_ssh_public_key(document, spec)
    _validate_ssh_public_key_lifecycle(document, index)


def _ssh_key_declaration(
    document: ResourceDocument,
) -> tuple[tuple[str, str, str], str]:
    """Return a key's identity (environment, type, base64 body) and lifecycle.

    The comment after the body is not part of the key.
    """
    spec = _required_mapping(document.content, "spec", document.source)
    environment = spec.get("environment")
    public_key = spec.get("publicKey")
    lifecycle = spec.get("lifecycle")
    if (
        not isinstance(environment, str)
        or not isinstance(public_key, str)
        or not isinstance(lifecycle, str)
    ):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated SSH public key has an invalid shape",
            source=document.source,
            field_path=("spec",),
        )
        raise ConfigValidationError(issue)
    algorithm, body = public_key.split()[:2]
    return (environment, algorithm, body), lifecycle


def _validate_ssh_public_key_lifecycle(
    document: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse one key declared active and revoked in the same environment.

    The baseline would install it and remove it on every run (D-22).
    """
    identity, lifecycle = _ssh_key_declaration(document)
    conflict = next(
        (
            other
            for key, other in index.items()
            if key.kind is ResourceKind.SSH_PUBLIC_KEY
            and other is not document
            and _ssh_key_declaration(other) == (identity, _other_lifecycle(lifecycle))
        ),
        None,
    )
    if conflict is not None:
        issue = ValidationIssue(
            code="ssh_public_key_lifecycle_conflict",
            message=(
                f"this SSH public key is declared {lifecycle} here and "
                f"{_other_lifecycle(lifecycle)} at {conflict.source.display()}; "
                "declare it once"
            ),
            source=document.source,
            field_path=("spec", "lifecycle"),
        )
        raise ConfigValidationError(issue)


def _other_lifecycle(lifecycle: str) -> str:
    other = {
        SshPublicKeyLifecycle.ACTIVE.value: SshPublicKeyLifecycle.REVOKED.value,
        SshPublicKeyLifecycle.REVOKED.value: SshPublicKeyLifecycle.ACTIVE.value,
    }
    return other[lifecycle]


def _validate_ssh_public_key(
    document: ResourceDocument, spec: Mapping[str, object]
) -> None:
    try:
        OpenSshPublicKey.from_boundary(spec.get("publicKey"))
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="ssh_public_key_invalid",
            message=str(error),
            source=document.source,
            field_path=("spec", "publicKey"),
        )
        raise ConfigValidationError(issue) from error


def _validate_component_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    application_id = _resource_id_value(spec, "application", document.source)
    application = _require_resource(
        index,
        ResourceKind.APPLICATION,
        application_id,
        document.source,
        ("spec", "application"),
    )
    _validate_component_runtime(spec, document.source)
    deployment = _required_mapping(spec, "deployment", document.source)
    _validate_install_root(deployment, application_id, document.source)
    _validate_component_build(spec, document.source)
    server_ids = _resource_id_list(deployment, "servers", document.source)
    for server_id in server_ids:
        _require_resource(
            index,
            ResourceKind.SERVER,
            server_id,
            document.source,
            ("spec", "deployment", "servers"),
        )
    application_spec = _required_mapping(
        application.content, "spec", application.source
    )
    application_components = _resource_id_list(
        application_spec, "components", application.source
    )
    if document.key.resource_id not in application_components:
        issue = ValidationIssue(
            code="application_component_mismatch",
            message=(
                f"Application/{application_id} does not list "
                f"Component/{document.key.resource_id}"
            ),
            source=document.source,
            field_path=("spec", "application"),
        )
        raise ConfigValidationError(issue)


def _validate_domain_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    proxy = _required_mapping(spec, "proxy", document.source)
    origin = _required_mapping(spec, "origin", document.source)
    for field_name, content in (("proxy", proxy), ("origin", origin)):
        server_id = _resource_id_value(content, "server", document.source)
        _require_resource(
            index,
            ResourceKind.SERVER,
            server_id,
            document.source,
            ("spec", field_name, "server"),
        )
    _validate_domain_routes(document, spec, proxy, index)
    primary_name = spec.get("primaryName")
    aliases = spec.get("aliases")
    if isinstance(aliases, list) and primary_name in aliases:
        issue = ValidationIssue(
            code="domain_alias_invalid",
            message="primaryName must not also appear in aliases",
            source=document.source,
            field_path=("spec", "aliases"),
        )
        raise ConfigValidationError(issue)
    tls = _required_mapping(spec, "tls", document.source)
    health = _required_mapping(spec, "healthCheck", document.source)
    if tls.get("mode") == "required" and health.get("scheme") != "https":
        issue = ValidationIssue(
            code="domain_health_scheme_invalid",
            message="TLS-required domains must use an HTTPS health check",
            source=document.source,
            field_path=("spec", "healthCheck", "scheme"),
        )
        raise ConfigValidationError(issue)


def _validate_domain_routes(
    document: ResourceDocument,
    spec: Mapping[str, object],
    proxy: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Check ``spec.routes``: one route source, safe unique paths, served components.

    The schema holds each route's shape, ``directory`` and ``spaFallback``; the
    path rules live here so each refusal names its own code.
    """
    if "routes" not in spec:
        return
    if "upstream" in proxy:
        issue = ValidationIssue(
            code="domain_route_source_invalid",
            message="a Domain declares proxy.upstream or routes, not both",
            source=document.source,
            field_path=("spec", "routes"),
        )
        raise ConfigValidationError(issue)
    proxy_server_id = _resource_id_value(proxy, "server", document.source)
    raw_routes = spec.get("routes")
    if not isinstance(raw_routes, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated field 'routes' is not a list",
            source=document.source,
            field_path=("spec", "routes"),
        )
        raise ConfigValidationError(issue)
    seen: set[DomainRoutePath] = set()
    for position, raw_route in enumerate(raw_routes):
        route_field: tuple[str | int, ...] = ("spec", "routes", position)
        if not isinstance(raw_route, dict):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message="validated route is not an object",
                source=document.source,
                field_path=route_field,
            )
            raise ConfigValidationError(issue)
        route = cast("Mapping[str, object]", raw_route)
        path = _domain_route_path(route, document.source, (*route_field, "path"))
        if path in seen:
            issue = ValidationIssue(
                code="domain_route_path_duplicate",
                message=f"two routes declare the path {path.value!r}",
                source=document.source,
                field_path=(*route_field, "path"),
            )
            raise ConfigValidationError(issue)
        seen.add(path)
        if "static" in route:
            _validate_static_route(
                document,
                path,
                _required_mapping(route, "static", document.source),
                proxy_server_id,
                index,
                route_field=route_field,
            )


def _domain_route_path(
    route: Mapping[str, object],
    source: SourceLocation,
    field_path: tuple[str | int, ...],
) -> DomainRoutePath:
    try:
        path = DomainRoutePath.from_boundary(route.get("path"))
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="domain_route_path_invalid",
            message=str(error),
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue) from error
    if path.is_reserved:
        issue = ValidationIssue(
            code="domain_route_path_reserved",
            message=(
                f"route path {path.value!r} is under /.well-known/acme-challenge, "
                "which certificate issuance owns"
            ),
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)
    return path


def _validate_static_route(  # noqa: PLR0913
    document: ResourceDocument,
    path: DomainRoutePath,
    static: Mapping[str, object],
    proxy_server_id: ResourceId,
    index: Mapping[ResourceKey, ResourceDocument],
    *,
    route_field: tuple[str | int, ...],
) -> None:
    if not path.is_directory:
        issue = ValidationIssue(
            code="domain_route_path_invalid",
            message=(
                f"static route path {path.value!r} must end with '/', so nginx "
                "can't serve files from outside its directory"
            ),
            source=document.source,
            field_path=(*route_field, "path"),
        )
        raise ConfigValidationError(issue)
    component_field = (*route_field, "static", "component")
    component_id = _resource_id_value(static, "component", document.source)
    component = _require_resource(
        index,
        ResourceKind.COMPONENT,
        component_id,
        document.source,
        component_field,
    )
    component_spec = _required_mapping(component.content, "spec", component.source)
    deployment = _required_mapping(component_spec, "deployment", component.source)
    if proxy_server_id not in _resource_id_list(
        deployment, "servers", component.source
    ):
        issue = ValidationIssue(
            code="domain_route_component_not_on_proxy",
            message=(
                f"Component/{component_id} is not deployed on the proxy server "
                f"{proxy_server_id}, where nginx reads its files"
            ),
            source=document.source,
            field_path=component_field,
        )
        raise ConfigValidationError(issue)


def _validate_service_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    environment = _resource_id_value(spec, "environment", document.source)
    server_id = _resource_id_value(spec, "server", document.source)
    server = _require_resource(
        index,
        ResourceKind.SERVER,
        server_id,
        document.source,
        ("spec", "server"),
    )
    server_spec = _required_mapping(server.content, "spec", server.source)
    server_environment = _resource_id_value(server_spec, "environment", server.source)
    if server_environment != environment:
        issue = ValidationIssue(
            code="service_environment_mismatch",
            message=(
                f"Server/{server_id} belongs to {server_environment}, not {environment}"
            ),
            source=document.source,
            field_path=("spec", "environment"),
        )
        raise ConfigValidationError(issue)
    _validate_service_off_host(document, spec, index)

    if spec.get("serviceKind") == "postgresql":
        _validate_postgresql_service(document, spec, server, index)
    elif spec.get("serviceKind") == "elasticsearch":
        _validate_elasticsearch_service(document, spec, index)
    elif spec.get("serviceKind") == ServiceKind.MARIADB.value:
        _validate_mariadb_service(document, spec, server, index)
    elif spec.get("serviceKind") == ServiceKind.RABBITMQ.value:
        _validate_rabbitmq_service(document, spec, index)
    elif spec.get("serviceKind") == ServiceKind.CLICKHOUSE.value:
        _validate_clickhouse_service(document, spec, index)
    elif spec.get("serviceKind") == ServiceKind.KIBANA.value:
        _validate_kibana_service(document, spec, index)


def _validate_postgresql_service(
    document: ResourceDocument,
    spec: Mapping[str, object],
    server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    postgresql = _required_mapping(spec, "postgresql", document.source)
    raw_databases = postgresql.get("databases")
    if not isinstance(raw_databases, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated service databases are not a list",
            source=document.source,
            field_path=("spec", "postgresql", "databases"),
        )
        raise ConfigValidationError(issue)
    seen_names: set[object] = set()
    databases: list[tuple[int, Mapping[str, object]]] = []
    for position, raw_database in enumerate(raw_databases):
        if not isinstance(raw_database, dict) or not all(
            isinstance(key, str) for key in raw_database
        ):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message="validated service database is not an object",
                source=document.source,
                field_path=("spec", "postgresql", "databases", position),
            )
            raise ConfigValidationError(issue)
        database = cast("Mapping[str, object]", raw_database)
        name = database.get("name")
        if name in seen_names:
            issue = ValidationIssue(
                code="service_database_duplicate",
                message=f"duplicate service database name: {name}",
                source=document.source,
                field_path=("spec", "postgresql", "databases", position, "name"),
            )
            raise ConfigValidationError(issue)
        seen_names.add(name)
        databases.append((position, database))
    _validate_restore_check_names(document, databases)
    application_users: set[str] = set()
    for position, database in databases:
        if "application" not in database:
            continue
        application_id = _resource_id_value(database, "application", document.source)
        application = _require_resource(
            index,
            ResourceKind.APPLICATION,
            application_id,
            document.source,
            ("spec", "postgresql", "databases", position, "application"),
        )
        application_spec = _required_mapping(
            application.content, "spec", application.source
        )
        linux_user = application_spec.get("linuxUser")
        if isinstance(linux_user, str):
            application_users.add(linux_user)
    owners = _validate_service_database_owners(
        document, databases, frozenset(application_users)
    )
    if "remoteAccess" in postgresql:
        _validate_service_remote_access(
            document,
            spec,
            _required_mapping(postgresql, "remoteAccess", document.source),
            server,
            index,
            has_owner=bool(owners),
        )
        _validate_remote_access_names(document, databases)


# PostgreSQL cuts a name at 63 bytes, so the restore drill keeps the first 49
# of a database name before the 14 of its scratch suffix.
_RESTORE_CHECK_SUFFIX = "_restore_check"
_RESTORE_CHECK_PREFIX_LENGTH = 63 - len(_RESTORE_CHECK_SUFFIX)


def _restore_check_scratch_name(database: str) -> str:
    """Name the scratch database the restore drill restores ``database`` into."""
    return database[:_RESTORE_CHECK_PREFIX_LENGTH] + _RESTORE_CHECK_SUFFIX


def _validate_restore_check_names(
    document: ResourceDocument,
    databases: Sequence[tuple[int, Mapping[str, object]]],
) -> None:
    """Refuse a database the restore drill would drop as its scratch database."""
    scratch_names = {
        _restore_check_scratch_name(name): name
        for _, database in databases
        if isinstance(name := database.get("name"), str)
    }
    for position, database in databases:
        name = database.get("name")
        if isinstance(name, str) and name in scratch_names:
            issue = ValidationIssue(
                code="service_database_restore_check_name",
                message=(
                    f"database name {name!r} is the scratch database the "
                    f"restore drill of {scratch_names[name]!r} drops"
                ),
                source=document.source,
                field_path=("spec", "postgresql", "databases", position, "name"),
            )
            raise ConfigValidationError(issue)


_RESERVED_POSTGRES_ROLES = frozenset({"postgres", "alloy"})
# pg_hba.conf reads these bare words as keywords, not names: a database named
# all would open every database to its owner, an owner named all every role.
_PG_HBA_KEYWORDS = frozenset(
    {"all", "sameuser", "samerole", "samegroup", "replication"}
)


def _validate_remote_access_names(
    document: ResourceDocument,
    databases: Sequence[tuple[int, Mapping[str, object]]],
) -> None:
    """Refuse an owned database or owner pg_hba.conf would read as a keyword."""
    for position, database in databases:
        if "owner" not in database:
            continue
        for field_name in ("name", "owner"):
            value = database.get(field_name)
            if value in _PG_HBA_KEYWORDS:
                issue = ValidationIssue(
                    code="service_remote_access_name_reserved",
                    message=(
                        f"database {field_name} {value!r} is a pg_hba.conf "
                        "keyword; remoteAccess cannot name it in a hostssl line"
                    ),
                    source=document.source,
                    field_path=(
                        "spec",
                        "postgresql",
                        "databases",
                        position,
                        field_name,
                    ),
                )
                raise ConfigValidationError(issue)


def _validate_service_database_owners(
    document: ResourceDocument,
    databases: Sequence[tuple[int, Mapping[str, object]]],
    application_users: frozenset[str],
) -> tuple[str, ...]:
    """Refuse an owner role Cloudfall or an application on the service holds."""
    owners: list[str] = []
    for position, database in databases:
        owner = database.get("owner")
        if owner is None:
            continue
        if not isinstance(owner, str):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message="validated service database owner is not a string",
                source=document.source,
                field_path=("spec", "postgresql", "databases", position, "owner"),
            )
            raise ConfigValidationError(issue)
        if owner in _RESERVED_POSTGRES_ROLES or owner in application_users:
            holder = (
                "a role Cloudfall reserves"
                if owner in _RESERVED_POSTGRES_ROLES
                else "the Linux user of an Application with a database on this service"
            )
            issue = ValidationIssue(
                code="service_database_owner_reserved",
                message=f"database owner {owner!r} is {holder}",
                source=document.source,
                field_path=("spec", "postgresql", "databases", position, "owner"),
            )
            raise ConfigValidationError(issue)
        owners.append(owner)
    return tuple(owners)


def _validate_service_remote_access(  # noqa: PLR0913
    document: ResourceDocument,
    spec: Mapping[str, object],
    remote_access: Mapping[str, object],
    server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
    *,
    has_owner: bool,
) -> None:
    """Refuse a way in that serves no owner role or opens the port to all."""
    field_path: tuple[str | int, ...] = ("spec", "postgresql", "remoteAccess")
    if not has_owner:
        issue = ValidationIssue(
            code="service_remote_access_unused",
            message=(
                "remoteAccess needs a database with an owner: databases named "
                "by an application stay socket-only"
            ),
            source=document.source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)
    _validate_remote_access_rules(
        document, spec, remote_access, server, index, field_path=field_path
    )


def _validate_remote_access_rules(  # noqa: PLR0913
    document: ResourceDocument,
    spec: Mapping[str, object],
    remote_access: Mapping[str, object],
    server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
    *,
    field_path: tuple[str | int, ...],
) -> None:
    """Refuse a way in on ``server`` that its firewall cannot narrow (S-006)."""
    _validate_remote_access_listen_address(document, remote_access, field_path)
    server_spec = _required_mapping(server.content, "spec", server.source)
    baseline_id = _resource_id_value(server_spec, "baseline", server.source)
    baseline = _require_resource(
        index,
        ResourceKind.BASELINE,
        baseline_id,
        server.source,
        ("spec", "baseline"),
    )
    baseline_spec = _required_mapping(baseline.content, "spec", baseline.source)
    if "firewall" not in baseline_spec:
        issue = ValidationIssue(
            code="service_remote_access_unfirewalled",
            message=(
                f"Baseline/{baseline_id} of Server/{server.key.resource_id} "
                "declares no firewall to restrict remoteAccess to its sources"
            ),
            source=document.source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)
    bind = _required_mapping(spec, "bind", document.source)
    port = bind.get("port")
    firewall = _required_mapping(baseline_spec, "firewall", baseline.source)
    raw_rules = firewall.get("allowedInbound")
    rules = raw_rules if isinstance(raw_rules, list) else []
    for rule in rules:
        if (
            isinstance(rule, dict)
            and rule.get("port") == port
            and rule.get("protocol") == "tcp"
        ):
            issue = ValidationIssue(
                code="service_remote_access_port_open",
                message=(
                    f"Baseline/{baseline_id} already opens tcp port {port} "
                    "to every address; remoteAccess would not restrict it"
                ),
                source=document.source,
                field_path=field_path,
            )
            raise ConfigValidationError(issue)
    raw_sources = remote_access.get("allowedSources")
    sources = raw_sources if isinstance(raw_sources, list) else []
    for position, raw_source in enumerate(sources):
        source_path = (*field_path, "allowedSources", position)
        try:
            source = IpNetworkCidr.from_boundary(raw_source)
        except (TypeError, ValueError) as error:
            issue = ValidationIssue(
                code="service_remote_access_source_invalid",
                message=f"allowed source is not a canonical CIDR: {error}",
                source=document.source,
                field_path=source_path,
            )
            raise ConfigValidationError(issue) from error
        if source.is_unrestricted:
            issue = ValidationIssue(
                code="service_remote_access_open",
                message=(
                    f"allowed source {source.value} matches every address; "
                    "name the networks the outside app connects from"
                ),
                source=document.source,
                field_path=source_path,
            )
            raise ConfigValidationError(issue)


def _validate_remote_access_listen_address(
    document: ResourceDocument,
    remote_access: Mapping[str, object],
    field_path: tuple[str | int, ...],
) -> None:
    """Refuse a listen address that is a wildcard or not canonical."""
    listen_path = (*field_path, "listenAddress")
    try:
        listen_address = IpAddress.from_boundary(remote_access.get("listenAddress"))
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="service_remote_access_listen_invalid",
            message=f"listen address is not one canonical IP address: {error}",
            source=document.source,
            field_path=listen_path,
        )
        raise ConfigValidationError(issue) from error
    if listen_address.is_unspecified:
        issue = ValidationIssue(
            code="service_remote_access_listen_invalid",
            message=(
                f"listen address {listen_address.value} is a wildcard; name one "
                "address of the server"
            ),
            source=document.source,
            field_path=listen_path,
        )
        raise ConfigValidationError(issue)


ERROR_KIBANA_FIELD_REFUSED = "service_kibana_field_refused"
ERROR_KIBANA_ENVIRONMENT = "service_kibana_environment"
ERROR_KIBANA_SERVER_NOT_NODE = "service_kibana_server_not_node"
ERROR_KIBANA_EXISTING_CLUSTER = "service_kibana_existing_cluster"
ERROR_KIBANA_DUPLICATE = "service_kibana_duplicate"
ERROR_KIBANA_HEAP = "service_kibana_heap"
ERROR_KIBANA_USER_UNKNOWN = "service_kibana_user_unknown"
ERROR_KIBANA_DOMAIN = "service_kibana_domain"
_KIBANA_PATH = ("spec", "kibana")
_KIBANA_REFUSED_SPEC_FIELDS = ("backup", "metrics")


def _kibana_refusal(
    document: ResourceDocument,
    code: str,
    message: str,
    field_path: tuple[str | int, ...],
) -> ConfigValidationError:
    return ConfigValidationError(
        ValidationIssue(
            code=code,
            message=message,
            source=document.source,
            field_path=field_path,
        )
    )


def _validate_kibana_service(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Apply the S-024 refusals that read one Kibana service and what it names."""
    kibana = _required_mapping(spec, "kibana", document.source)
    for field_name in _KIBANA_REFUSED_SPEC_FIELDS:
        if field_name in spec:
            raise _kibana_refusal(
                document,
                ERROR_KIBANA_FIELD_REFUSED,
                f"{field_name} is refused for a Kibana service: its saved objects "
                "are in the snapshots of the Elasticsearch service it reads, and "
                "it has no metrics in this version",
                ("spec", field_name),
            )
    if "remoteAccess" in kibana:
        raise _kibana_refusal(
            document,
            ERROR_KIBANA_FIELD_REFUSED,
            "remoteAccess is refused for a Kibana service: it listens on loopback "
            "only; publish it with a Domain",
            (*_KIBANA_PATH, "remoteAccess"),
        )
    try:
        KibanaHeapMb.from_boundary(kibana.get("heapMb"))
    except (TypeError, ValueError) as error:
        raise _kibana_refusal(
            document,
            ERROR_KIBANA_HEAP,
            f"heapMb must be {KIBANA_HEAP_MB_MINIMUM} to {KIBANA_HEAP_MB_MAXIMUM}",
            (*_KIBANA_PATH, "heapMb"),
        ) from error
    elasticsearch = _kibana_elasticsearch(document, kibana, index)
    elasticsearch_spec = _required_mapping(
        elasticsearch.content, "spec", elasticsearch.source
    )
    _validate_kibana_cluster(document, spec, elasticsearch, elasticsearch_spec)
    _validate_kibana_users(document, kibana, elasticsearch, elasticsearch_spec)
    if "domain" in kibana:
        _validate_kibana_domain(document, spec, kibana, index)


def _kibana_elasticsearch(
    document: ResourceDocument,
    kibana: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> ResourceDocument:
    """Return the Elasticsearch service ``kibana.elasticsearch`` names."""
    field_path = (*_KIBANA_PATH, "elasticsearch")
    service_id = _resource_id_value(kibana, "elasticsearch", document.source)
    service = _require_resource(
        index, ResourceKind.SERVICE, service_id, document.source, field_path
    )
    service_spec = _required_mapping(service.content, "spec", service.source)
    if service_spec.get("serviceKind") != ServiceKind.ELASTICSEARCH.value:
        raise _kibana_refusal(
            document,
            "resource_reference_missing",
            "referenced resource is not an Elasticsearch service: "
            f"Service/{service_id}",
            field_path,
        )
    return service


def _validate_kibana_cluster(
    document: ResourceDocument,
    spec: Mapping[str, object],
    elasticsearch: ResourceDocument,
    elasticsearch_spec: Mapping[str, object],
) -> None:
    """Refuse another environment, a server off the cluster, an existing cluster."""
    service_id = elasticsearch.key.resource_id
    environment = _resource_id_value(spec, "environment", document.source)
    cluster_environment = _resource_id_value(
        elasticsearch_spec, "environment", elasticsearch.source
    )
    if cluster_environment != environment:
        raise _kibana_refusal(
            document,
            ERROR_KIBANA_ENVIRONMENT,
            f"Service/{service_id} belongs to {cluster_environment}, not {environment}",
            (*_KIBANA_PATH, "elasticsearch"),
        )
    server_id = _resource_id_value(spec, "server", document.source)
    if server_id not in _elasticsearch_nodes(elasticsearch, elasticsearch_spec):
        raise _kibana_refusal(
            document,
            ERROR_KIBANA_SERVER_NOT_NODE,
            f"Server/{server_id} is not a node of Service/{service_id}; Kibana "
            "runs on a node of the cluster it reads",
            ("spec", "server"),
        )
    cluster = _required_mapping(
        elasticsearch_spec, "elasticsearch", elasticsearch.source
    )
    if "existingCluster" in cluster:
        raise _kibana_refusal(
            document,
            ERROR_KIBANA_EXISTING_CLUSTER,
            f"Service/{service_id} declares existingCluster: the cluster's own "
            "Kibana still writes its indices; declare Kibana once the old nodes "
            "are gone and existingCluster is removed",
            (*_KIBANA_PATH, "elasticsearch"),
        )


def _validate_kibana_users(
    document: ResourceDocument,
    kibana: Mapping[str, object],
    elasticsearch: ResourceDocument,
    elasticsearch_spec: Mapping[str, object],
) -> None:
    """Refuse a user the Elasticsearch service does not declare, or one named twice."""
    cluster = _required_mapping(
        elasticsearch_spec, "elasticsearch", elasticsearch.source
    )
    raw_declared = cluster.get("users", [])
    declared = {
        cast("Mapping[str, object]", user).get("name")
        for user in (raw_declared if isinstance(raw_declared, list) else [])
    }
    raw_users = kibana.get("users", [])
    users = raw_users if isinstance(raw_users, list) else []
    seen: set[object] = set()
    for position, raw_user in enumerate(users):
        name = cast("Mapping[str, object]", raw_user).get("name")
        field_path = (*_KIBANA_PATH, "users", position, "name")
        if name in seen:
            raise _kibana_refusal(
                document,
                ERROR_KIBANA_USER_UNKNOWN,
                f"user {name!r} is named twice",
                field_path,
            )
        seen.add(name)
        if name not in declared:
            raise _kibana_refusal(
                document,
                ERROR_KIBANA_USER_UNKNOWN,
                f"user {name!r} is not a user of "
                f"Service/{elasticsearch.key.resource_id}",
                field_path,
            )


def _validate_kibana_domain(
    document: ResourceDocument,
    spec: Mapping[str, object],
    kibana: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse a Domain that does not publish this Kibana, and only it, over TLS."""
    field_path = (*_KIBANA_PATH, "domain")
    domain_id = _resource_id_value(kibana, "domain", document.source)
    domain = _require_resource(
        index, ResourceKind.DOMAIN, domain_id, document.source, field_path
    )
    domain_spec = _required_mapping(domain.content, "spec", domain.source)
    proxy = _required_mapping(domain_spec, "proxy", domain.source)
    tls = _required_mapping(domain_spec, "tls", domain.source)
    bind = _required_mapping(spec, "bind", document.source)
    server_id = _resource_id_value(spec, "server", document.source)
    problem = None
    if _resource_id_value(proxy, "server", domain.source) != server_id:
        problem = f"its proxy.server is not the Kibana server, Server/{server_id}"
    elif "routes" in domain_spec:
        problem = "it declares routes; Kibana takes the whole hostname"
    elif not _upstream_is_bind(proxy.get("upstream"), bind):
        problem = (
            f"its proxy.upstream is not the service's bind, "
            f"{bind.get('address')}:{bind.get('port')}"
        )
    elif tls.get("mode") != "required":
        problem = "its tls.mode is not required"
    if problem is not None:
        raise _kibana_refusal(
            document,
            ERROR_KIBANA_DOMAIN,
            f"Domain/{domain_id} cannot publish this Kibana: {problem}",
            field_path,
        )


def _upstream_is_bind(upstream: object, bind: Mapping[str, object]) -> bool:
    if not isinstance(upstream, dict):
        return False
    content = cast("Mapping[str, object]", upstream)
    address, bound = content.get("address"), bind.get("address")
    if not isinstance(address, str) or not isinstance(bound, str):
        return False
    return ip_address(address) == ip_address(bound) and content.get("port") == bind.get(
        "port"
    )


def _claim_kibana(
    document: ResourceDocument,
    spec: Mapping[str, object],
    claims: dict[tuple[str, ResourceId], ResourceDocument],
) -> None:
    """Refuse a second Kibana for one Elasticsearch service, or on one server."""
    kibana = _required_mapping(spec, "kibana", document.source)
    elasticsearch = _resource_id_value(kibana, "elasticsearch", document.source)
    wanted = (
        (
            ("elasticsearch", elasticsearch),
            (*_KIBANA_PATH, "elasticsearch"),
            "Service",
        ),
        (
            ("server", _resource_id_value(spec, "server", document.source)),
            ("spec", "server"),
            "Server",
        ),
    )
    for claim, field_path, kind in wanted:
        if claim in claims:
            raise _kibana_refusal(
                document,
                ERROR_KIBANA_DUPLICATE,
                f"{kind}/{claim[1]} already has the Kibana service declared at "
                f"{claims[claim].source.display()}; it has at most one",
                field_path,
            )
    for claim, _, _ in wanted:
        claims[claim] = document


def kibana_warnings(config: ValidatedConfig) -> tuple[ServiceWarning, ...]:
    """Return ``KIBANA_PUBLISHED`` per Kibana service a Domain publishes (S-024)."""
    warnings: list[ServiceWarning] = []
    for document in config.resources(ResourceKind.SERVICE):
        spec = _required_mapping(document.content, "spec", document.source)
        if spec.get("serviceKind") != ServiceKind.KIBANA.value:
            continue
        kibana = _required_mapping(spec, "kibana", document.source)
        if "domain" not in kibana:
            continue
        domain = _resource_id_value(kibana, "domain", document.source)
        service = document.key.resource_id
        warnings.append(
            ServiceWarning(
                code=KIBANA_WARNING_PUBLISHED,
                message=(
                    f"Service/{service} is published by Domain/{domain}: Kibana's "
                    "login form faces the internet with nothing in front of it, so "
                    "every password of the Elasticsearch service is open to "
                    "guessing from anywhere and has to be long"
                ),
                context={"service": service.value, "domain": domain.value},
            )
        )
    return tuple(warnings)


ERROR_ELASTICSEARCH_VERSION = "service_elasticsearch_version"
ERROR_ELASTICSEARCH_NODES = "service_elasticsearch_nodes"
ERROR_ELASTICSEARCH_EXISTING_CLUSTER = "service_elasticsearch_existing_cluster"
ERROR_ELASTICSEARCH_SERVER_SHARED = "service_elasticsearch_server_shared"
ERROR_ELASTICSEARCH_SNAPSHOT_LOCAL = "service_elasticsearch_snapshot_repository_local"
ERROR_ELASTICSEARCH_USER_RESERVED = "service_elasticsearch_user_reserved"
ERROR_ELASTICSEARCH_USER_DUPLICATE = "service_elasticsearch_user_duplicate"
ERROR_ELASTICSEARCH_PATTERN = "service_elasticsearch_pattern"
ERROR_ELASTICSEARCH_NODE_UNADDRESSED = "service_elasticsearch_node_unaddressed"
ERROR_ELASTICSEARCH_CLUSTER_FIREWALL_MISSING = (
    "service_elasticsearch_cluster_firewall_missing"
)
_ELASTICSEARCH_PATH = ("spec", "elasticsearch")
_IPV4 = 4


def _elasticsearch_refusal(
    document: ResourceDocument,
    code: str,
    message: str,
    *field: str | int,
) -> ConfigValidationError:
    return ConfigValidationError(
        ValidationIssue(
            code=code,
            message=message,
            source=document.source,
            field_path=(*_ELASTICSEARCH_PATH, *field),
        )
    )


def _elasticsearch_nodes(
    document: ResourceDocument, spec: Mapping[str, object]
) -> tuple[ResourceId, ...]:
    """Return the declared nodes, or the service's server when none are."""
    elasticsearch = _required_mapping(spec, "elasticsearch", document.source)
    server_id = _resource_id_value(spec, "server", document.source)
    if "nodes" not in elasticsearch:
        return (server_id,)
    raw_nodes = elasticsearch.get("nodes")
    if not isinstance(raw_nodes, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated Elasticsearch nodes are not a list",
            source=document.source,
            field_path=(*_ELASTICSEARCH_PATH, "nodes"),
        )
        raise ConfigValidationError(issue)
    return tuple(ResourceId.from_boundary(node) for node in raw_nodes)


def _validate_elasticsearch_service(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Apply the S-012 refusals that read one service and the servers it names."""
    elasticsearch = _required_mapping(spec, "elasticsearch", document.source)
    _validate_elasticsearch_version(document, elasticsearch)
    nodes = _validate_elasticsearch_node_list(document, spec, index)
    _validate_elasticsearch_users(document, elasticsearch)
    if "existingCluster" in elasticsearch:
        _validate_elasticsearch_existing_cluster(
            document,
            elasticsearch,
            _required_mapping(elasticsearch, "existingCluster", document.source),
            nodes,
            index,
        )
    if "snapshotRepository" not in elasticsearch and (
        len(nodes) > 1 or "existingCluster" in elasticsearch
    ):
        reason = (
            "existingCluster" if "existingCluster" in elasticsearch else "two nodes"
        )
        raise _elasticsearch_refusal(
            document,
            ERROR_ELASTICSEARCH_SNAPSHOT_LOCAL,
            f"a cluster with {reason} needs a snapshotRepository: a filesystem "
            "repository would have to be one shared mount on every node, which "
            "Cloudfall does not provide",
        )
    _validate_elasticsearch_node_hosts(
        document, nodes, index, joins="existingCluster" in elasticsearch
    )
    if "remoteAccess" in elasticsearch:
        remote_access = _required_mapping(
            elasticsearch, "remoteAccess", document.source
        )
        for node in nodes:
            _validate_remote_access_rules(
                document,
                spec,
                remote_access,
                index[ResourceKey(kind=ResourceKind.SERVER, resource_id=node)],
                index,
                field_path=(*_ELASTICSEARCH_PATH, "remoteAccess"),
            )


def _validate_elasticsearch_node_hosts(
    document: ResourceDocument,
    nodes: tuple[ResourceId, ...],
    index: Mapping[ResourceKey, ResourceDocument],
    *,
    joins: bool,
) -> None:
    """Refuse a node whose server can't hold what the node needs (S-012).

    Each node's data volume goes into the only storage pool of its server's
    baseline, on two disks for a cluster of one, the only copy of its data.
    A node of a cluster of two or more, which a node that ``joins`` an
    existing cluster is, binds its transport to an IPv4 the other nodes reach
    and their firewalls admit.
    """
    single = len(nodes) == 1
    transported = not single or joins
    for position, node in enumerate(nodes):
        server = index[ResourceKey(kind=ResourceKind.SERVER, resource_id=node)]
        server_spec = _required_mapping(server.content, "spec", server.source)
        baseline_id = _resource_id_value(server_spec, "baseline", server.source)
        baseline = _require_resource(
            index,
            ResourceKind.BASELINE,
            baseline_id,
            server.source,
            ("spec", "baseline"),
        )
        baseline_spec = _required_mapping(baseline.content, "spec", baseline.source)
        storage = _required_mapping(baseline_spec, "storage", baseline.source)
        raw_pools = storage.get("pools")
        pools = [
            pool
            for pool in (raw_pools if isinstance(raw_pools, list) else [])
            if isinstance(pool, dict)
        ]
        if len(pools) != 1:
            code = (
                "volume_requirement_pool_missing"
                if not pools
                else "volume_requirement_pool_ambiguous"
            )
            reason = (
                f"Baseline/{baseline_id} declares no storage pool"
                if not pools
                else f"Baseline/{baseline_id} declares {len(pools)} pools, and the "
                "node's volume goes into the only one"
            )
            raise _elasticsearch_refusal(
                document,
                code,
                f"the elasticsearch volume of node Server/{node} has nowhere to "
                f"live: {reason}",
                "nodes",
                position,
            )
        if single and "secondary" not in pools[0]:
            raise _elasticsearch_refusal(
                document,
                "volume_requirement_pool_unmirrored",
                f"the elasticsearch volume of Server/{node} is mirrored, the only "
                f"copy of a cluster of one, but pool {pools[0].get('id')} of "
                f"Baseline/{baseline_id} has no secondary physical volume; add "
                "one, or a second node",
                "nodes",
                position,
            )
        if transported and not (
            "network" in server_spec or _is_ipv4(server_spec.get("address"))
        ):
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_NODE_UNADDRESSED,
                f"node Server/{node} has a name for its address and declares no "
                "network, so the other nodes have no IPv4 to reach its transport "
                "at and their firewalls none to admit; give it an IPv4 address "
                "or a network block",
                "nodes",
                position,
            )
        if transported and "firewall" not in baseline_spec:
            # The S-006 rule remoteAccess follows: a port opened to some
            # sources needs a firewall to keep everyone else out
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_CLUSTER_FIREWALL_MISSING,
                f"node Server/{node} opens its transport (tcp 9300) to the "
                f"other nodes only, but Baseline/{baseline_id} declares no "
                "firewall to keep every other address out; declare a firewall "
                "on the baseline",
                "nodes",
                position,
            )


def _is_ipv4(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return ip_address(value).version == _IPV4
    except ValueError:
        return False


def _validate_elasticsearch_version(
    document: ResourceDocument, elasticsearch: Mapping[str, object]
) -> None:
    raw_version = elasticsearch.get("version")
    try:
        version = ElasticsearchVersion.from_boundary(raw_version)
    except (TypeError, ValueError) as error:
        raise _elasticsearch_refusal(
            document,
            ERROR_ELASTICSEARCH_VERSION,
            f"{error}; Cloudfall installs an exact release of a supported line: "
            f"{supported_lines_text()}",
            "version",
        ) from error
    if supported_line(version) is None:
        raise _elasticsearch_refusal(
            document,
            ERROR_ELASTICSEARCH_VERSION,
            f"Elasticsearch {version.value} is not of a line Elastic still "
            f"supports; the supported lines are {supported_lines_text()}",
            "version",
        )


def _validate_elasticsearch_node_list(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> tuple[ResourceId, ...]:
    nodes = _elasticsearch_nodes(document, spec)
    server_id = _resource_id_value(spec, "server", document.source)
    seen: set[ResourceId] = set()
    for position, node in enumerate(nodes):
        if node in seen:
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_NODES,
                f"Server/{node} is listed twice in nodes",
                "nodes",
                position,
            )
        seen.add(node)
        if ResourceKey(kind=ResourceKind.SERVER, resource_id=node) not in index:
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_NODES,
                f"node Server/{node} is not declared",
                "nodes",
                position,
            )
    if server_id not in seen:
        raise _elasticsearch_refusal(
            document,
            ERROR_ELASTICSEARCH_NODES,
            f"nodes must contain the service's server, Server/{server_id}",
            "nodes",
        )
    return nodes


def _validate_elasticsearch_users(
    document: ResourceDocument, elasticsearch: Mapping[str, object]
) -> None:
    raw_users = elasticsearch.get("users", [])
    users = raw_users if isinstance(raw_users, list) else []
    names: set[object] = set()
    for position, raw_user in enumerate(users):
        user = cast("Mapping[str, object]", raw_user)
        name = user.get("name")
        if name in RESERVED_USER_NAMES:
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_USER_RESERVED,
                f"user name {name!r} is Cloudfall's own account or a built-in "
                "Elasticsearch user or role",
                "users",
                position,
                "name",
            )
        if name in names:
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_USER_DUPLICATE,
                f"user {name!r} is declared twice",
                "users",
                position,
                "name",
            )
        names.add(name)
        _validate_elasticsearch_patterns(
            document, user.get("indexPatterns"), ("users", position, "indexPatterns")
        )
    if "restoreCheckIndices" in elasticsearch:
        _validate_elasticsearch_patterns(
            document,
            elasticsearch.get("restoreCheckIndices"),
            ("restoreCheckIndices",),
        )


def _validate_elasticsearch_patterns(
    document: ResourceDocument,
    raw_patterns: object,
    field: tuple[str | int, ...],
) -> None:
    patterns = raw_patterns if isinstance(raw_patterns, list) else []
    for position, pattern in enumerate(patterns):
        try:
            ElasticsearchIndexPattern.from_boundary(pattern)
        except (TypeError, ValueError) as error:
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_PATTERN,
                f"{error}; name the application's own indices",
                *field,
                position,
            ) from error


def _seed_host_is_server(
    seed_host: ElasticsearchSeedHost, server: ResourceDocument
) -> bool:
    """Return whether ``seed_host`` names ``server`` or an address of its prefix."""
    server_spec = _required_mapping(server.content, "spec", server.source)
    raw_network = server_spec.get("network")
    network = (
        cast("Mapping[str, object]", raw_network)
        if isinstance(raw_network, dict)
        else {}
    )
    names = {
        value.lower().removesuffix(".")
        for value in (
            server_spec.get("hostname"),
            server_spec.get("address"),
            network.get("ipv4"),
            network.get("reverseDns"),
        )
        if isinstance(value, str)
    }
    if seed_host.host.lower().removesuffix(".") in names:
        return True
    ipv6_cidr = network.get("ipv6Cidr")
    return (
        seed_host.ipv6 is not None
        and isinstance(ipv6_cidr, str)
        and seed_host.ipv6 in ip_network(ipv6_cidr)
    )


def _validate_elasticsearch_existing_cluster(
    document: ResourceDocument,
    elasticsearch: Mapping[str, object],
    existing: Mapping[str, object],
    nodes: tuple[ResourceId, ...],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    if "clusterName" not in elasticsearch:
        raise _elasticsearch_refusal(
            document,
            ERROR_ELASTICSEARCH_EXISTING_CLUSTER,
            "existingCluster needs clusterName: the nodes join the cluster of "
            "that name, and the converge refuses a seed host of another",
            "existingCluster",
        )
    raw_seed_hosts = existing.get("seedHosts")
    seed_hosts = raw_seed_hosts if isinstance(raw_seed_hosts, list) else []
    for position, raw_seed_host in enumerate(seed_hosts):
        try:
            seed_host = ElasticsearchSeedHost.from_boundary(raw_seed_host)
        except (TypeError, ValueError) as error:
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_EXISTING_CLUSTER,
                str(error),
                "existingCluster",
                "seedHosts",
                position,
            ) from error
        for node in nodes:
            server = index[ResourceKey(kind=ResourceKind.SERVER, resource_id=node)]
            if _seed_host_is_server(seed_host, server):
                raise _elasticsearch_refusal(
                    document,
                    ERROR_ELASTICSEARCH_EXISTING_CLUSTER,
                    f"seed host {seed_host.value} is Server/{node}, a declared "
                    "node; seed hosts are the existing cluster's own nodes",
                    "existingCluster",
                    "seedHosts",
                    position,
                )
        try:
            ip_address(seed_host.host)
        except ValueError as error:
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_EXISTING_CLUSTER,
                f"seed host {seed_host.value} is a name: a joining node's "
                "firewall admits the existing nodes' transport by address, so "
                "give each seed host as IP:port",
                "existingCluster",
                "seedHosts",
                position,
            ) from error


class _PortRole(StrEnum):
    """What a listener on a server's port is for, as a conflict names it (#808)."""

    CLIENT = "client"
    TRANSPORT = "transport"
    EPMD = "epmd"
    DISTRIBUTION = "distribution"
    METRICS = "metrics"
    DRILL_AMQP = "restore drill AMQP"
    DRILL_DISTRIBUTION = "restore drill distribution"
    DRILL_EPMD = "restore drill epmd"
    CLIENT_TLS = "client TLS"
    HTTP = "HTTP"
    REPLICATION = "replication"
    KEEPER_CLIENT = "Keeper client"
    RAFT = "Raft"
    HTTPS = "HTTPS"
    NATIVE_TLS = "native TLS"
    LOGGING_BACKEND = "backend"
    LOGGING_BACKEND_GRPC = "backend gRPC"
    LOGGING_GATEWAY = "gateway"
    GRAFANA = "grafana"
    METRICS_BACKEND = "metrics.backend"
    ALERTMANAGER = "alerting.alertmanager"
    BRIDGE = "alerting.bridge"
    COLLECTOR = "collector"


# The fixed ports the roles listen on that no SDK module names yet, each the
# value of the role file cited beside it.
_RABBITMQ_METRICS_PORT = TcpPort(15692)
"""cloudfall_rabbitmq_metrics_port: the Prometheus plugin, on loopback."""
_CLICKHOUSE_HTTP_PORT = TcpPort(8123)
"""cloudfall_clickhouse_http_port: HTTP on loopback, on every replica."""
_CLICKHOUSE_SINGLE_KEEPER_PORT = TcpPort(9181)
"""cloudfall_clickhouse_keeper_port: Keeper's client port with one replica."""
_CLICKHOUSE_SINGLE_INTERSERVER_PORT = TcpPort(9009)
"""cloudfall_clickhouse_interserver_port: replication with one replica (#892)."""
_RABBITMQ_SCRATCH_PORTS = (
    (TcpPort(45672), _PortRole.DRILL_AMQP),
    (TcpPort(45673), _PortRole.DRILL_DISTRIBUTION),
    (TcpPort(45674), _PortRole.DRILL_EPMD),
)
"""cloudfall_rabbitmq_scratch_ports: the drill's scratch node, on loopback (#892)."""
_LOKI_GRPC_PORT = TcpPort(9096)
"""loki.yaml.j2's grpc_listen_port, on the logging backend."""
_ALLOY_HTTP_PORT = TcpPort(12345)
"""Alloy's HTTP server on every collector, which the collector role polls."""
_BIND_PORT_FIELD = ("spec", "bind", "port")


class _ListenScope(StrEnum):
    """Which addresses of its server a listener binds (#808, #906)."""

    EVERY = "every address"
    SERVER = "the server's IPv4"
    ADDRESS = "one address"


@dataclass(frozen=True, slots=True)
class _ListenAddress:
    """The address a listener binds its port on, on its server (#808).

    Linux lets two sockets bind one port on two different specific
    addresses, so two listeners clash only when one takes every address or
    both take the same one. ``SERVER`` is the server's own IPv4, where the
    roles put the ports other nodes or ``clientAccess`` sources reach; a
    listener at one ``ADDRESS`` records the IP it binds (#906).
    """

    scope: _ListenScope
    ip: IpAddress | None = None

    LOOPBACK: ClassVar[_ListenAddress]
    EVERY: ClassVar[_ListenAddress]
    SERVER: ClassVar[_ListenAddress]

    def __post_init__(self) -> None:
        """Require an IP for one address, a specific one, and none otherwise."""
        if (self.scope is _ListenScope.ADDRESS) != (self.ip is not None):
            message = f"a listener at {self.scope} cannot record IP {self.ip}"
            raise ValueError(message)
        if self.ip is not None and self.ip.is_unspecified:
            message = f"{self.ip.value} is every address, not one"
            raise ValueError(message)

    @classmethod
    def declared(cls, raw: object) -> _ListenAddress:
        """Return the address a declared ``listenAddress`` names."""
        if not isinstance(raw, str):
            message = f"listenAddress {raw!r} is not a string"
            raise TypeError(message)
        address = ip_address(raw)
        if address.is_unspecified:
            return cls.EVERY
        if address == IPv4Address(_LOOPBACK_IP.value):
            return cls.LOOPBACK
        message = f"listenAddress {raw} is not 127.0.0.1, 0.0.0.0 or ::"
        raise ValueError(message)

    @classmethod
    def bound(cls, ip: IpAddress, server_ipv4: IpAddress | None) -> _ListenAddress:
        """Return where a socket bound to ``ip`` listens.

        ``server_ipv4`` is the server's IPv4 where the inventory declares it;
        where it doesn't, ``ip`` stays one address apart from ``SERVER``, so
        no project is refused on a guess.
        """
        if ip.is_unspecified:
            return cls.EVERY
        if ip == server_ipv4:
            return cls.SERVER
        return cls(_ListenScope.ADDRESS, ip)

    def overlaps(self, other: _ListenAddress) -> bool:
        """Return whether a socket here and one at ``other`` share a port."""
        return (
            self.scope is _ListenScope.EVERY
            or other.scope is _ListenScope.EVERY
            or self == other
        )


_LOOPBACK_IP = IpAddress("127.0.0.1")
_ListenAddress.LOOPBACK = _ListenAddress(_ListenScope.ADDRESS, _LOOPBACK_IP)
_ListenAddress.EVERY = _ListenAddress(_ListenScope.EVERY)
_ListenAddress.SERVER = _ListenAddress(_ListenScope.SERVER)


def _declared_server_ipv4(server: ResourceDocument) -> IpAddress | None:
    """Return the server's IPv4 where the inventory declares it.

    Its ``network`` block's IPv4, else an IPv4 ``address``, as
    ``transport_address`` reads it for the Elasticsearch transport.
    """
    spec = _required_mapping(server.content, "spec", server.source)
    if "network" in spec:
        network = _required_mapping(spec, "network", server.source)
        return IpAddress.from_boundary(network.get("ipv4"))
    address = spec.get("address")
    if _is_ipv4(address):
        return IpAddress.from_boundary(address)
    return None


@dataclass(frozen=True, slots=True)
class _Listener:
    """A port a declaration listens on, where, what for, and its field."""

    document: ResourceDocument
    role: _PortRole
    field: tuple[str | int, ...]
    address: _ListenAddress

    @property
    def name(self) -> str:
        """Return the declaration as ``Kind/id``."""
        return f"{self.document.key.kind.value}/{self.document.key.resource_id}"


type _Listeners = dict[tuple[ResourceId, TcpPort], list[_Listener]]


def _listener_at(
    ports: Mapping[tuple[ResourceId, TcpPort], Sequence[_Listener]],
    server: ResourceId,
    port: TcpPort,
    address: _ListenAddress,
) -> _Listener | None:
    """Return the listener a socket at ``address`` would clash with, if any."""
    for taken in ports.get((server, port), ()):
        if taken.address.overlaps(address):
            return taken
    return None


def _claim_port(
    ports: _Listeners, server: ResourceId, port: TcpPort, listener: _Listener
) -> None:
    """Refuse a port another listener holds on the server's address; else hold it."""
    taken = _listener_at(ports, server, port, listener.address)
    if taken is not None:
        issue = ValidationIssue(
            code="service_port_conflict",
            message=(
                f"Server/{server} port {port.value}: the {listener.role} port of "
                f"{listener.name} is already the {taken.role} port of "
                f"{taken.name} declared at {taken.document.source.display()}; "
                "move one of them"
            ),
            source=listener.document.source,
            field_path=listener.field,
        )
        raise ConfigValidationError(issue)
    ports.setdefault((server, port), []).append(listener)


def _validate_service_uniqueness(
    documents: Sequence[ResourceDocument],
    index: Mapping[ResourceKey, ResourceDocument],
) -> _Listeners:
    """Refuse two listeners on one server's port; return every service listener."""
    placements: dict[tuple[ResourceId, str], ResourceDocument] = {}
    ports: _Listeners = {}
    nodes_taken: dict[ResourceId, ResourceDocument] = {}
    rabbitmq_nodes: dict[ResourceId, ResourceDocument] = {}
    clickhouse_servers: dict[ResourceId, ResourceDocument] = {}
    kibana_claims: dict[tuple[str, ResourceId], ResourceDocument] = {}
    for document in documents:
        if document.key.kind is not ResourceKind.SERVICE:
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        server_id = _resource_id_value(spec, "server", document.source)
        raw_kind, raw_port = _service_kind_and_port(document, spec)
        if raw_kind == "elasticsearch":
            _claim_elasticsearch_nodes(
                document, spec, raw_port, index, nodes_taken=nodes_taken, ports=ports
            )
            continue
        if raw_kind == ServiceKind.RABBITMQ.value:
            _claim_rabbitmq_nodes(document, spec, raw_port, rabbitmq_nodes, ports)
            continue
        if raw_kind == ServiceKind.CLICKHOUSE.value:
            _claim_clickhouse_servers(
                document, spec, raw_port, clickhouse_servers, ports
            )
            continue
        if raw_kind == ServiceKind.KIBANA.value:
            _claim_kibana(document, spec, kibana_claims)
        placement = (server_id, raw_kind)
        if placement in placements and raw_kind == ServiceKind.MARIADB.value:
            issue = ValidationIssue(
                code=ERROR_MARIADB_SERVER_SHARED,
                message=(
                    f"Server/{server_id} already runs the MariaDB service "
                    f"declared at {placements[placement].source.display()}; the "
                    "Debian package runs one instance per host"
                ),
                source=document.source,
                field_path=("spec", "server"),
            )
            raise ConfigValidationError(issue)
        if placement in placements:
            issue = ValidationIssue(
                code="service_placement_conflict",
                message=(
                    f"Server/{server_id} already runs a {raw_kind} service "
                    f"declared at {placements[placement].source.display()}"
                ),
                source=document.source,
                field_path=("spec", "server"),
            )
            raise ConfigValidationError(issue)
        placements[placement] = document
        _claim_port(
            ports,
            server_id,
            raw_port,
            _Listener(
                document, _PortRole.CLIENT, _BIND_PORT_FIELD, _ListenAddress.LOOPBACK
            ),
        )
    return ports


def _validate_logging_gateway_ports(
    documents: Sequence[ResourceDocument],
    listeners: Mapping[tuple[ResourceId, TcpPort], Sequence[_Listener]],
) -> None:
    """Refuse a gateway port a service already listens on at the backend (S-011-8).

    The gateway's port requirement opens that port on the backend, so no
    provider can meet it while another workload there holds it.
    """
    for document in documents:
        if document.key.kind is not ResourceKind.LOGGING_STACK:
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        backend = _required_mapping(spec, "backend", document.source)
        backend_id = _resource_id_value(backend, "server", document.source)
        gateway = _required_mapping(spec, "gateway", document.source)
        port = gateway.get("port")
        if isinstance(port, bool) or not isinstance(port, int):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message="validated logging gateway port is not an integer",
                source=document.source,
                field_path=("spec", "gateway", "port"),
            )
            raise ConfigValidationError(issue)
        address = _logging_listen_address(
            document, gateway, ("spec", "gateway", "listenAddress")
        )
        taken = _listener_at(listeners, backend_id, TcpPort(port), address)
        if taken is None:
            continue
        issue = ValidationIssue(
            code="logging_gateway_port_taken",
            message=(
                f"the logging gateway needs port {port} on Server/{backend_id}, "
                f"but {taken.name} declared at {taken.document.source.display()} "
                f"already listens there ({taken.role}); move one of them"
            ),
            source=document.source,
            field_path=("spec", "gateway", "port"),
        )
        raise ConfigValidationError(issue)


def _validate_logging_listeners(
    documents: Sequence[ResourceDocument], ports: _Listeners
) -> None:
    """Refuse a stack port a service, or another stack, holds on its server (#808).

    The backend server runs Loki, its gateway, Grafana, Prometheus and, with
    alerting, Alertmanager and the bridge; every collector server runs Alloy.
    """
    for document in documents:
        if document.key.kind is not ResourceKind.LOGGING_STACK:
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        backend = _required_mapping(spec, "backend", document.source)
        backend_id = _resource_id_value(backend, "server", document.source)
        metrics = _required_mapping(spec, "metrics", document.source)
        declared: list[tuple[_PortRole, Mapping[str, object], tuple[str, ...]]] = [
            (_PortRole.LOGGING_BACKEND, backend, ("backend",)),
            (
                _PortRole.LOGGING_GATEWAY,
                _required_mapping(spec, "gateway", document.source),
                ("gateway",),
            ),
            (
                _PortRole.GRAFANA,
                _required_mapping(spec, "grafana", document.source),
                ("grafana",),
            ),
            (
                _PortRole.METRICS_BACKEND,
                _required_mapping(metrics, "backend", document.source),
                ("metrics", "backend"),
            ),
        ]
        if spec.get("alerting") is not None:
            alerting = _required_mapping(spec, "alerting", document.source)
            declared.append(
                (
                    _PortRole.ALERTMANAGER,
                    _required_mapping(alerting, "alertmanager", document.source),
                    ("alerting", "alertmanager"),
                )
            )
            if _declares_alerting_block(spec, "bridge"):
                declared.append(
                    (
                        _PortRole.BRIDGE,
                        _required_mapping(alerting, "bridge", document.source),
                        ("alerting", "bridge"),
                    )
                )
        for role, block, path in declared:
            field = ("spec", *path, "port")
            try:
                port = TcpPort.from_boundary(block.get("port"))
            except (TypeError, ValueError) as error:
                issue = ValidationIssue(
                    code="internal_state_shape_invalid",
                    message=f"validated logging {role} port is not a TCP port",
                    source=document.source,
                    field_path=field,
                )
                raise ConfigValidationError(issue) from error
            address = _logging_listen_address(
                document, block, ("spec", *path, "listenAddress")
            )
            _claim_port(
                ports, backend_id, port, _Listener(document, role, field, address)
            )
        _claim_port(
            ports,
            backend_id,
            _LOKI_GRPC_PORT,
            _Listener(
                document,
                _PortRole.LOGGING_BACKEND_GRPC,
                ("spec", "backend", "server"),
                _ListenAddress.LOOPBACK,
            ),
        )
        collectors = _required_mapping(spec, "collectors", document.source)
        servers = _resource_id_list(collectors, "servers", document.source)
        for position, server in enumerate(servers):
            _claim_port(
                ports,
                server,
                _ALLOY_HTTP_PORT,
                _Listener(
                    document,
                    _PortRole.COLLECTOR,
                    ("spec", "collectors", "servers", position),
                    _ListenAddress.LOOPBACK,
                ),
            )


def _logging_listen_address(
    document: ResourceDocument,
    block: Mapping[str, object],
    field: tuple[str, ...],
) -> _ListenAddress:
    """Return where a stack's block listens, from its ``listenAddress``."""
    try:
        return _ListenAddress.declared(block.get("listenAddress"))
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message=f"validated logging listenAddress has an invalid shape: {error}",
            source=document.source,
            field_path=field,
        )
        raise ConfigValidationError(issue) from error


def _service_kind_and_port(
    document: ResourceDocument, spec: Mapping[str, object]
) -> tuple[str, TcpPort]:
    bind = _required_mapping(spec, "bind", document.source)
    raw_kind = spec.get("serviceKind")
    raw_port = bind.get("port")
    if (
        not isinstance(raw_kind, str)
        or isinstance(raw_port, bool)
        or not isinstance(raw_port, int)
    ):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated service kind or port has an invalid shape",
            source=document.source,
            field_path=("spec",),
        )
        raise ConfigValidationError(issue)
    return raw_kind, TcpPort(raw_port)


def _node_field(
    container: Mapping[str, object],
    path: tuple[str, ...],
    position: int,
) -> tuple[str | int, ...]:
    """Return the field naming a node: its place in ``nodes``, or the server."""
    if "nodes" in container:
        return (*path, "nodes", position)
    return ("spec", "server")


def _claim_elasticsearch_nodes(  # noqa: PLR0913
    document: ResourceDocument,
    spec: Mapping[str, object],
    port: TcpPort,
    index: Mapping[ResourceKey, ResourceDocument],
    *,
    nodes_taken: dict[ResourceId, ResourceDocument],
    ports: _Listeners,
) -> None:
    """Refuse a node already in another cluster, or a port another holds.

    The Debian package runs one Elasticsearch instance per host. Every node
    listens on the service's port on loopback, with ``remoteAccess`` on its
    listen address too (``http.host``), and a node of a cluster, two nodes
    or ``existingCluster``, on the transport port too, at the server's IPv4
    alone (``transport.host``); a node of one leaves its transport port
    unset, so it takes the first free one.
    """
    elasticsearch = _required_mapping(spec, "elasticsearch", document.source)
    nodes = _elasticsearch_nodes(document, spec)
    cluster = len(nodes) > 1 or "existingCluster" in elasticsearch
    remote_ip = _elasticsearch_remote_ip(document, elasticsearch)
    for position, node in enumerate(nodes):
        if node in nodes_taken:
            raise _elasticsearch_refusal(
                document,
                ERROR_ELASTICSEARCH_SERVER_SHARED,
                f"Server/{node} is already a node of the Elasticsearch service "
                f"declared at {nodes_taken[node].source.display()}; a server "
                "holds at most one Elasticsearch node",
                "nodes",
                position,
            )
        nodes_taken[node] = document
        _claim_port(
            ports,
            node,
            port,
            _Listener(
                document, _PortRole.CLIENT, _BIND_PORT_FIELD, _ListenAddress.LOOPBACK
            ),
        )
        if cluster:
            _claim_port(
                ports,
                node,
                ELASTICSEARCH_TRANSPORT_PORT,
                _Listener(
                    document,
                    _PortRole.TRANSPORT,
                    _node_field(elasticsearch, _ELASTICSEARCH_PATH, position),
                    _ListenAddress.SERVER,
                ),
            )
        if remote_ip is None:
            continue
        server = index[ResourceKey(kind=ResourceKind.SERVER, resource_id=node)]
        remote = _ListenAddress.bound(remote_ip, _declared_server_ipv4(server))
        if remote == _ListenAddress.LOOPBACK:
            # The client listener's own socket, which http.host names twice
            continue
        _claim_port(
            ports,
            node,
            port,
            _Listener(
                document,
                _PortRole.HTTP,
                (*_ELASTICSEARCH_PATH, "remoteAccess", "listenAddress"),
                remote,
            ),
        )


def _elasticsearch_remote_ip(
    document: ResourceDocument, elasticsearch: Mapping[str, object]
) -> IpAddress | None:
    """Return the address ``remoteAccess`` adds to ``http.host``, if declared."""
    if "remoteAccess" not in elasticsearch:
        return None
    remote_access = _required_mapping(elasticsearch, "remoteAccess", document.source)
    try:
        return IpAddress.from_boundary(remote_access.get("listenAddress"))
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message=f"validated remoteAccess listenAddress is invalid: {error}",
            source=document.source,
            field_path=(*_ELASTICSEARCH_PATH, "remoteAccess", "listenAddress"),
        )
        raise ConfigValidationError(issue) from error


def _validate_elasticsearch_files(
    documents: Sequence[ResourceDocument], project_directory: Path | None
) -> None:
    """Refuse an existing cluster's CA file that is missing, foreign or not a CA."""
    for document in documents:
        if document.key.kind is not ResourceKind.SERVICE:
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        if spec.get("serviceKind") != "elasticsearch":
            continue
        elasticsearch = _required_mapping(spec, "elasticsearch", document.source)
        if "existingCluster" not in elasticsearch:
            continue
        existing = _required_mapping(elasticsearch, "existingCluster", document.source)
        _validate_ca_certificate_file(
            document, existing.get("caCertificateFile"), project_directory
        )


def _validate_ca_certificate_file(
    document: ResourceDocument,
    raw_path: object,
    project_directory: Path | None,
) -> None:
    field = ("existingCluster", "caCertificateFile")

    def refuse(message: str) -> ConfigValidationError:
        return _elasticsearch_refusal(
            document, ERROR_ELASTICSEARCH_EXISTING_CLUSTER, message, *field
        )

    if project_directory is None:
        message = (
            "caCertificateFile is a path inside the project, and these "
            "resources were not read from a project directory"
        )
        raise refuse(message)
    try:
        relative = ProjectFilePath.from_boundary(raw_path)
    except (TypeError, ValueError) as error:
        raise refuse(str(error)) from error
    root = project_directory.resolve()
    path = (root / relative.value).resolve()
    if not path.is_relative_to(root):
        message = f"caCertificateFile {relative.value} resolves outside the project"
        raise refuse(message)
    if not path.is_file():
        message = f"caCertificateFile {relative.value} does not exist"
        raise refuse(message)
    problem = _ca_certificate_problem(path.read_bytes())
    if problem is not None:
        message = f"caCertificateFile {relative.value} {problem}"
        raise refuse(message)


def _ca_certificate_problem(content: bytes) -> str | None:
    """Say what keeps ``content`` from being CA certificates only, if anything."""
    if b"PRIVATE KEY" in content:
        return "holds a private key; give the CA's certificate only"
    try:
        certificates = x509.load_pem_x509_certificates(content)
    except ValueError:
        return "is not a PEM certificate"
    for certificate in certificates:
        try:
            constraints = certificate.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
        except x509.ExtensionNotFound:
            return "is not a CA certificate"
        if not constraints.ca:
            return "is not a CA certificate"
    return None


@dataclass(frozen=True, slots=True)
class ElasticsearchVersionEnding:
    """A service whose Elasticsearch line ends within the window, or has ended."""

    service: ResourceId
    version: ElasticsearchVersion
    line: ElasticsearchLine

    def message(self, today: date) -> str:
        """Say when the line ends, or that it has ended."""
        tense = "ended" if today > self.line.end_of_life else "ends"
        return (
            f"Service/{self.service} runs Elasticsearch {self.version.value}, "
            f"whose line {self.line.label} {tense} on "
            f"{self.line.end_of_life.isoformat()}; move it to a later "
            "supported line"
        )


def elasticsearch_versions_ending(
    config: ValidatedConfig,
    today: date,
    lines: tuple[ElasticsearchLine, ...] = SUPPORTED_LINES,
) -> tuple[ElasticsearchVersionEnding, ...]:
    """Return each Elasticsearch service whose line is within its window on ``today``.

    ``today`` is passed in, so the answer depends on the caller's clock only.
    """
    endings: list[ElasticsearchVersionEnding] = []
    for document in config.resources(ResourceKind.SERVICE):
        spec = _required_mapping(document.content, "spec", document.source)
        if spec.get("serviceKind") != "elasticsearch":
            continue
        elasticsearch = _required_mapping(spec, "elasticsearch", document.source)
        version = ElasticsearchVersion.from_boundary(elasticsearch.get("version"))
        line = supported_line(version, lines)
        if line is not None and line.is_ending(today):
            endings.append(
                ElasticsearchVersionEnding(document.key.resource_id, version, line)
            )
    return tuple(endings)


ERROR_MARIADB_VERSION = "service_mariadb_version"
ERROR_MARIADB_SERVER_SHARED = "service_mariadb_server_shared"
ERROR_MARIADB_SERVER_ID_DUPLICATE = "service_mariadb_server_id_duplicate"
ERROR_MARIADB_REPLICATION_LISTEN = "service_mariadb_replication_listen"
ERROR_MARIADB_REPLICATION_PRIMARY = "service_mariadb_replication_primary"
ERROR_MARIADB_REPLICA_DATABASES = "service_mariadb_replica_databases"
ERROR_MARIADB_REPLICA_VERSION = "service_mariadb_replica_version"
ERROR_MARIADB_REPLICATION_UNFIREWALLED = "service_mariadb_replication_unfirewalled"
ERROR_MARIADB_REPLICA_UNADDRESSED = "service_mariadb_replica_unaddressed"
ERROR_MARIADB_REPLICATION_SOURCE = "service_mariadb_replication_source"
ERROR_MARIADB_REMOTE_ACCESS_IPV6 = "service_mariadb_remote_access_ipv6"
ERROR_DATABASE_OWNER_RESERVED = "service_database_owner_reserved"
_MARIADB_PATH = ("spec", "mariadb")
_REPLICATION_PATH = ("replication",)


def _mariadb_refusal(
    document: ResourceDocument,
    code: str,
    message: str,
    *field: str | int,
) -> ConfigValidationError:
    return ConfigValidationError(
        ValidationIssue(
            code=code,
            message=message,
            source=document.source,
            field_path=(*_MARIADB_PATH, *field),
        )
    )


def _mariadb_replication(
    document: ResourceDocument,
) -> Mapping[str, object] | None:
    """Return a MariaDB service's ``replication`` block, or ``None`` when standalone."""
    spec = _required_mapping(document.content, "spec", document.source)
    mariadb = _required_mapping(spec, "mariadb", document.source)
    if "replication" not in mariadb:
        return None
    return _required_mapping(mariadb, "replication", document.source)


def _mariadb_role(document: ResourceDocument) -> MariadbReplicationRole | None:
    replication = _mariadb_replication(document)
    if replication is None:
        return None
    return MariadbReplicationRole.from_boundary(replication.get("role"))


def _is_mariadb_service(document: ResourceDocument) -> bool:
    if document.key.kind is not ResourceKind.SERVICE:
        return False
    spec = _required_mapping(document.content, "spec", document.source)
    return spec.get("serviceKind") == ServiceKind.MARIADB.value


def _baseline_of(
    server: ResourceDocument, index: Mapping[ResourceKey, ResourceDocument]
) -> tuple[ResourceId, Mapping[str, object]]:
    server_spec = _required_mapping(server.content, "spec", server.source)
    baseline_id = _resource_id_value(server_spec, "baseline", server.source)
    baseline = _require_resource(
        index, ResourceKind.BASELINE, baseline_id, server.source, ("spec", "baseline")
    )
    return baseline_id, _required_mapping(baseline.content, "spec", baseline.source)


def _validate_mariadb_service(
    document: ResourceDocument,
    spec: Mapping[str, object],
    server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Apply the S-019 refusals that read one service and what it names."""
    mariadb = _required_mapping(spec, "mariadb", document.source)
    version = _validate_mariadb_version(document, mariadb)
    _validate_mariadb_volume_pool(document, server, index)
    role = _mariadb_role(document)
    databases = _mariadb_databases(document, mariadb)
    owners = _validate_mariadb_database_names(document, databases, index)
    if role is MariadbReplicationRole.PRIMARY:
        _validate_mariadb_primary(document, server, index)
    elif role is MariadbReplicationRole.REPLICA:
        _validate_mariadb_replica(
            document, version, server, index, has_databases=bool(databases)
        )
    if "remoteAccess" in mariadb:
        field_path = (*_MARIADB_PATH, "remoteAccess")
        if role is not MariadbReplicationRole.REPLICA and not owners:
            issue = ValidationIssue(
                code="service_remote_access_unused",
                message=(
                    "remoteAccess needs a database with an owner: databases named "
                    "by an application stay socket-only"
                ),
                source=document.source,
                field_path=field_path,
            )
            raise ConfigValidationError(issue)
        remote_access = _required_mapping(mariadb, "remoteAccess", document.source)
        _validate_remote_access_rules(
            document, spec, remote_access, server, index, field_path=field_path
        )
        _validate_mariadb_remote_sources(document, remote_access)


def _validate_mariadb_remote_sources(
    document: ResourceDocument, remote_access: Mapping[str, object]
) -> None:
    """Refuse a source that is no MariaDB account host: an IPv6 network.

    Runs after the S-006 rules, so each source is already a canonical network.
    One IPv6 address (``/128``) and every IPv4 network stay accepted (D-26);
    the role refuses the same sources at converge, as a second line.
    """
    raw_sources = remote_access.get("allowedSources")
    sources = raw_sources if isinstance(raw_sources, list) else []
    for position, raw_source in enumerate(sources):
        source = IpNetworkCidr.from_boundary(raw_source)
        if mariadb_account_host(source) is None:
            raise _mariadb_refusal(
                document,
                ERROR_MARIADB_REMOTE_ACCESS_IPV6,
                f"allowed source {source.value} is an IPv6 network, which MariaDB "
                "cannot match as an account host; a single IPv6 address "
                "(/128) or an IPv4 network is accepted",
                "remoteAccess",
                "allowedSources",
                position,
            )


def _validate_mariadb_version(
    document: ResourceDocument, mariadb: Mapping[str, object]
) -> MariadbVersion:
    try:
        version = MariadbVersion.from_boundary(mariadb.get("version"))
    except (TypeError, ValueError) as error:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_VERSION,
            f"{error}; Cloudfall installs an exact release of a supported "
            f"long-term series: {mariadb_series_text()}",
            "version",
        ) from error
    if mariadb_series(version) is None:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_VERSION,
            f"MariaDB {version.value} is not of a long-term series MariaDB still "
            f"maintains; the supported series are {mariadb_series_text()}",
            "version",
        )
    return version


def _validate_mariadb_volume_pool(
    document: ResourceDocument,
    server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse a server with nowhere to keep the mirrored ``mariadb`` volume (S-014)."""
    baseline_id, baseline_spec = _baseline_of(server, index)
    storage = _required_mapping(baseline_spec, "storage", server.source)
    raw_pools = storage.get("pools")
    pools = [
        pool
        for pool in (raw_pools if isinstance(raw_pools, list) else [])
        if isinstance(pool, dict)
    ]
    server_id = server.key.resource_id
    if len(pools) != 1:
        code = (
            "volume_requirement_pool_missing"
            if not pools
            else "volume_requirement_pool_ambiguous"
        )
        reason = (
            f"Baseline/{baseline_id} declares no storage pool"
            if not pools
            else f"Baseline/{baseline_id} declares {len(pools)} pools, and the "
            "volume goes into the only one"
        )
        issue = ValidationIssue(
            code=code,
            message=f"the mariadb volume of Server/{server_id} has nowhere to "
            f"live: {reason}",
            source=document.source,
            field_path=("spec", "server"),
        )
        raise ConfigValidationError(issue)
    if "secondary" not in pools[0]:
        issue = ValidationIssue(
            code="volume_requirement_pool_unmirrored",
            message=(
                f"the mariadb volume of Server/{server_id} is mirrored, but pool "
                f"{pools[0].get('id')} of Baseline/{baseline_id} has no secondary "
                "physical volume; add one"
            ),
            source=document.source,
            field_path=("spec", "server"),
        )
        raise ConfigValidationError(issue)


def _mariadb_databases(
    document: ResourceDocument, mariadb: Mapping[str, object]
) -> tuple[tuple[int, Mapping[str, object]], ...]:
    raw_databases = mariadb.get("databases", [])
    if not isinstance(raw_databases, list):
        raise _mariadb_refusal(
            document,
            "internal_state_shape_invalid",
            "validated service databases are not a list",
            "databases",
        )
    return tuple(
        (position, cast("Mapping[str, object]", database))
        for position, database in enumerate(raw_databases)
        if isinstance(database, dict)
    )


def _validate_mariadb_database_names(
    document: ResourceDocument,
    databases: Sequence[tuple[int, Mapping[str, object]]],
    index: Mapping[ResourceKey, ResourceDocument],
) -> tuple[str, ...]:
    """Refuse a repeated database, or a name MariaDB, Cloudfall or an app holds.

    Return the declared owners.
    """
    application_users = _validate_mariadb_database_entries(document, databases, index)
    owners: list[str] = []
    for position, database in databases:
        owner = database.get("owner")
        if not isinstance(owner, str):
            continue
        reserved = owner in RESERVED_MARIADB_USERS or owner in MARIADB_SYSTEM_DATABASES
        if reserved or owner in application_users:
            holder = (
                "an account MariaDB or Cloudfall holds, or a system database"
                if reserved
                else "the Linux user of an Application with a database on this service"
            )
            raise _mariadb_refusal(
                document,
                ERROR_DATABASE_OWNER_RESERVED,
                f"database owner {owner!r} is {holder}",
                "databases",
                position,
                "owner",
            )
        owners.append(owner)
    return tuple(owners)


def _validate_mariadb_database_entries(
    document: ResourceDocument,
    databases: Sequence[tuple[int, Mapping[str, object]]],
    index: Mapping[ResourceKey, ResourceDocument],
) -> frozenset[str]:
    """Refuse a repeated or reserved database name, or a reserved app user.

    Return the Linux users of the applications with a database here.
    """
    names: set[object] = set()
    application_users: dict[str, int] = {}
    for position, database in databases:
        name = database.get("name")
        if name in names:
            raise _mariadb_refusal(
                document,
                "service_database_duplicate",
                f"duplicate service database name: {name}",
                "databases",
                position,
                "name",
            )
        names.add(name)
        if name in RESERVED_MARIADB_USERS or name in MARIADB_SYSTEM_DATABASES:
            raise _mariadb_refusal(
                document,
                ERROR_DATABASE_OWNER_RESERVED,
                f"database name {name!r} is a system database or an account "
                "MariaDB or Cloudfall holds",
                "databases",
                position,
                "name",
            )
        if "application" in database:
            application_id = _resource_id_value(
                database, "application", document.source
            )
            application = _require_resource(
                index,
                ResourceKind.APPLICATION,
                application_id,
                document.source,
                (*_MARIADB_PATH, "databases", position, "application"),
            )
            application_spec = _required_mapping(
                application.content, "spec", application.source
            )
            linux_user = application_spec.get("linuxUser")
            if isinstance(linux_user, str):
                application_users.setdefault(linux_user, position)
    for linux_user, position in application_users.items():
        if linux_user in RESERVED_MARIADB_USERS:
            raise _mariadb_refusal(
                document,
                ERROR_DATABASE_OWNER_RESERVED,
                f"the application's Linux user {linux_user!r} would be its "
                "database user, and that name is an account MariaDB or "
                "Cloudfall holds",
                "databases",
                position,
                "application",
            )
    return frozenset(application_users)


def _replication_listen_address(
    document: ResourceDocument, replication: Mapping[str, object]
) -> None:
    field = (*_REPLICATION_PATH, "listenAddress")
    try:
        address = IpAddress.from_boundary(replication.get("listenAddress"))
    except (TypeError, ValueError) as error:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICATION_LISTEN,
            f"a primary's listenAddress is one canonical IP address of its "
            f"server: {error}",
            *field,
        ) from error
    if address.is_unspecified:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICATION_LISTEN,
            f"listenAddress {address.value} is a wildcard; name the one address "
            "of the server its replicas connect to",
            *field,
        )


def _replicas_of(
    document: ResourceDocument, index: Mapping[ResourceKey, ResourceDocument]
) -> tuple[ResourceDocument, ...]:
    """Return the MariaDB services whose ``replication.primary`` names ``document``."""
    replicas: list[ResourceDocument] = []
    for other in index.values():
        if other is document or not _is_mariadb_service(other):
            continue
        replication = _mariadb_replication(other)
        if (
            replication is not None
            and replication.get("role") == MariadbReplicationRole.REPLICA.value
            and replication.get("primary") == document.key.resource_id.value
        ):
            replicas.append(other)
    return tuple(replicas)


def _validate_mariadb_primary(
    document: ResourceDocument,
    server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    replication = _mariadb_replication(document)
    if replication is None:
        return
    for field in ("primary", "source"):
        if field in replication:
            raise _mariadb_refusal(
                document,
                ERROR_MARIADB_REPLICATION_PRIMARY,
                f"a primary declares no {field}: only a replica follows one",
                *_REPLICATION_PATH,
                field,
            )
    if "listenAddress" not in replication:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICATION_LISTEN,
            "a primary needs listenAddress, the address of its server its "
            "replicas connect to",
            *_REPLICATION_PATH,
        )
    _replication_listen_address(document, replication)
    baseline_id, baseline_spec = _baseline_of(server, index)
    if _replicas_of(document, index) and "firewall" not in baseline_spec:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICATION_UNFIREWALLED,
            f"this primary admits its replicas on its port only, but "
            f"Baseline/{baseline_id} of Server/{server.key.resource_id} declares "
            "no firewall to keep every other address out",
            *_REPLICATION_PATH,
        )


def _validate_mariadb_replica(
    document: ResourceDocument,
    version: MariadbVersion,
    server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
    *,
    has_databases: bool,
) -> None:
    replication = _mariadb_replication(document)
    if replication is None:
        return
    if "listenAddress" in replication:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICATION_LISTEN,
            "a replica declares no listenAddress: it connects to its primary",
            *_REPLICATION_PATH,
            "listenAddress",
        )
    if ("primary" in replication) == ("source" in replication):
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICATION_PRIMARY,
            "a replica follows exactly one of primary, a MariaDB service of the "
            "project, or source, a server Cloudfall does not manage",
            *_REPLICATION_PATH,
        )
    if has_databases:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICA_DATABASES,
            "a replica declares no databases: its databases and users are its "
            "primary's and arrive by replication",
            "databases",
        )
    baseline_id, baseline_spec = _baseline_of(server, index)
    if "firewall" not in baseline_spec:
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICATION_UNFIREWALLED,
            f"Baseline/{baseline_id} of Server/{server.key.resource_id} declares "
            "no firewall, and a replica's server must keep every address but "
            "the declared ones out",
            *_REPLICATION_PATH,
        )
    if "source" in replication:
        source = _required_mapping(replication, "source", document.source)
        try:
            ConnectionAddress.from_boundary(source.get("host"))
        except (TypeError, ValueError) as error:
            raise _mariadb_refusal(
                document,
                ERROR_MARIADB_REPLICATION_SOURCE,
                f"source host is not a hostname or an IP address: {error}",
                *_REPLICATION_PATH,
                "source",
                "host",
            ) from error
        return
    primary = _replication_primary(document, replication, server, index)
    primary_spec = _required_mapping(primary.content, "spec", primary.source)
    # The primary may be read after its replica: refuse its own version first.
    primary_version = _validate_mariadb_version(
        primary, _required_mapping(primary_spec, "mariadb", primary.source)
    )
    if version.series != primary_version.series or version.is_older_than(
        primary_version
    ):
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICA_VERSION,
            f"MariaDB {version.value} is not of the series of its primary "
            f"Service/{primary.key.resource_id} ({primary_version.value}) or is "
            "older; a replica runs the primary's series, at its version or "
            "newer, so a patch reaches the replica first",
            "version",
        )
    server_spec = _required_mapping(server.content, "spec", server.source)
    if not ("network" in server_spec or _is_ipv4(server_spec.get("address"))):
        raise _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICA_UNADDRESSED,
            f"Server/{server.key.resource_id} has a name for its address and "
            "declares no network, so the primary's firewall has no address to "
            "admit it from; give it an IPv4 address or a network block",
            *_REPLICATION_PATH,
        )


def _replication_primary(
    document: ResourceDocument,
    replication: Mapping[str, object],
    server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
) -> ResourceDocument:
    """Return the primary a replica names, refusing one it can't follow."""
    primary_id = _resource_id_value(replication, "primary", document.source)

    def refuse(reason: str) -> ConfigValidationError:
        return _mariadb_refusal(
            document,
            ERROR_MARIADB_REPLICATION_PRIMARY,
            f"primary Service/{primary_id} {reason}",
            *_REPLICATION_PATH,
            "primary",
        )

    if primary_id == document.key.resource_id:
        message = "is this service itself"
        raise refuse(message)
    primary = index.get(ResourceKey(kind=ResourceKind.SERVICE, resource_id=primary_id))
    if primary is None or not _is_mariadb_service(primary):
        message = "is not a declared MariaDB service"
        raise refuse(message)
    spec = _required_mapping(document.content, "spec", document.source)
    primary_spec = _required_mapping(primary.content, "spec", primary.source)
    if primary_spec.get("environment") != spec.get("environment"):
        message = f"belongs to {primary_spec.get('environment')}, not this environment"
        raise refuse(message)
    if _mariadb_role(primary) is not MariadbReplicationRole.PRIMARY:
        message = "does not declare replication role: primary"
        raise refuse(message)
    if primary_spec.get("server") == server.key.resource_id.value:
        message = (
            f"runs on Server/{server.key.resource_id} too; a server holds one "
            "MariaDB server, so a replica lives on another"
        )
        raise refuse(message)
    return primary


def _validate_mariadb_project(
    documents: Sequence[ResourceDocument], project_directory: Path | None
) -> None:
    """Refuse a ``serverId`` used twice, and an outside source's CA file (S-019)."""
    server_ids: dict[object, ResourceDocument] = {}
    for document in documents:
        if not _is_mariadb_service(document):
            continue
        replication = _mariadb_replication(document)
        if replication is None:
            continue
        server_id = replication.get("serverId")
        if server_id in server_ids:
            raise _mariadb_refusal(
                document,
                ERROR_MARIADB_SERVER_ID_DUPLICATE,
                f"serverId {server_id} is already the one of the MariaDB service "
                f"declared at {server_ids[server_id].source.display()}; each "
                "server of the project's MariaDB services has its own",
                *_REPLICATION_PATH,
                "serverId",
            )
        server_ids[server_id] = document
        source = replication.get("source")
        if isinstance(source, dict) and "caCertificateFile" in source:
            _validate_mariadb_source_ca(
                document, source.get("caCertificateFile"), project_directory
            )


def _validate_mariadb_source_ca(
    document: ResourceDocument, raw_path: object, project_directory: Path | None
) -> None:
    field = (*_REPLICATION_PATH, "source", "caCertificateFile")

    def refuse(message: str) -> ConfigValidationError:
        return _mariadb_refusal(
            document, ERROR_MARIADB_REPLICATION_SOURCE, message, *field
        )

    if project_directory is None:
        message = (
            "caCertificateFile is a path inside the project, and these "
            "resources were not read from a project directory"
        )
        raise refuse(message)
    try:
        relative = ProjectFilePath.from_boundary(raw_path)
    except (TypeError, ValueError) as error:
        raise refuse(str(error)) from error
    root = project_directory.resolve()
    path = (root / relative.value).resolve()
    if not path.is_relative_to(root):
        message = f"caCertificateFile {relative.value} resolves outside the project"
        raise refuse(message)
    if not path.is_file():
        message = f"caCertificateFile {relative.value} does not exist"
        raise refuse(message)
    problem = _ca_certificate_problem(path.read_bytes())
    if problem is not None:
        message = f"caCertificateFile {relative.value} {problem}"
        raise refuse(message)


@dataclass(frozen=True, slots=True)
class MariadbVersionEnding:
    """A service whose MariaDB series ends within the window, or has ended."""

    service: ResourceId
    version: MariadbVersion
    series: MariadbSeries

    def message(self, today: date) -> str:
        """Say when the series ends, or that it has ended."""
        tense = "ended" if today > self.series.end_of_life else "ends"
        return (
            f"Service/{self.service} runs MariaDB {self.version.value}, whose "
            f"series {self.series.label} {tense} on "
            f"{self.series.end_of_life.isoformat()}; move it to a later "
            "supported series"
        )


def mariadb_versions_ending(
    config: ValidatedConfig,
    today: date,
    table: tuple[MariadbSeries, ...] = MARIADB_SUPPORTED_SERIES,
) -> tuple[MariadbVersionEnding, ...]:
    """Return each MariaDB service whose series is within its window on ``today``.

    ``today`` is passed in, so the answer depends on the caller's clock only.
    """
    endings: list[MariadbVersionEnding] = []
    for document in config.resources(ResourceKind.SERVICE):
        if not _is_mariadb_service(document):
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        mariadb = _required_mapping(spec, "mariadb", document.source)
        version = MariadbVersion.from_boundary(mariadb.get("version"))
        series = mariadb_series(version, table)
        if series is not None and series.is_ending(today):
            endings.append(
                MariadbVersionEnding(document.key.resource_id, version, series)
            )
    return tuple(endings)


def mariadb_unencrypted_sources(config: ValidatedConfig) -> tuple[ResourceId, ...]:
    """Return each replica of an outside source declared without a CA file."""
    found: list[ResourceId] = []
    for document in config.resources(ResourceKind.SERVICE):
        if not _is_mariadb_service(document):
            continue
        replication = _mariadb_replication(document)
        source = None if replication is None else replication.get("source")
        if isinstance(source, dict) and "caCertificateFile" not in source:
            found.append(document.key.resource_id)
    return tuple(found)


ERROR_RABBITMQ_VERSION = "service_rabbitmq_version"
ERROR_RABBITMQ_NODES = "service_rabbitmq_nodes"
ERROR_RABBITMQ_PROFILE = "service_rabbitmq_profile"
ERROR_RABBITMQ_INTER_NODE_TRAFFIC = "service_rabbitmq_inter_node_traffic"
ERROR_RABBITMQ_SERVER_SHARED = "service_rabbitmq_server_shared"
ERROR_RABBITMQ_ENVIRONMENT = "service_rabbitmq_environment"
ERROR_RABBITMQ_HOSTNAME = "service_rabbitmq_hostname"
ERROR_RABBITMQ_REMOTE_ACCESS = "service_rabbitmq_remote_access"
ERROR_RABBITMQ_VHOST = "service_rabbitmq_vhost"
ERROR_RABBITMQ_RESERVED = "service_rabbitmq_reserved"
ERROR_RABBITMQ_UNFIREWALLED = "service_rabbitmq_unfirewalled"
ERROR_RABBITMQ_SERVER_UNADDRESSED = "service_rabbitmq_server_unaddressed"
_RABBITMQ_PATH = ("spec", "rabbitmq")


def _rabbitmq_refusal(
    document: ResourceDocument,
    code: str,
    message: str,
    *field: str | int,
) -> ConfigValidationError:
    return ConfigValidationError(
        ValidationIssue(
            code=code,
            message=message,
            source=document.source,
            field_path=(*_RABBITMQ_PATH, *field),
        )
    )


def _is_rabbitmq_service(document: ResourceDocument) -> bool:
    if document.key.kind is not ResourceKind.SERVICE:
        return False
    spec = _required_mapping(document.content, "spec", document.source)
    return spec.get("serviceKind") == ServiceKind.RABBITMQ.value


def _rabbitmq_nodes(
    document: ResourceDocument, spec: Mapping[str, object]
) -> tuple[ResourceId, ...]:
    """Return the declared nodes, or the service's server when none are."""
    rabbitmq = _required_mapping(spec, "rabbitmq", document.source)
    if "nodes" not in rabbitmq:
        return (_resource_id_value(spec, "server", document.source),)
    raw_nodes = rabbitmq.get("nodes")
    if not isinstance(raw_nodes, list):
        raise _rabbitmq_refusal(
            document,
            "internal_state_shape_invalid",
            "validated RabbitMQ nodes are not a list",
            "nodes",
        )
    return tuple(ResourceId.from_boundary(node) for node in raw_nodes)


def _rabbitmq_profile(
    document: ResourceDocument, rabbitmq: Mapping[str, object]
) -> RabbitmqProfile:
    """Return the declared profile, or ``simple`` when none is declared."""
    try:
        return RabbitmqProfile.from_boundary(rabbitmq.get("profile"))
    except (TypeError, ValueError) as error:
        raise _rabbitmq_refusal(
            document, "internal_state_shape_invalid", str(error), "profile"
        ) from error


def _validate_rabbitmq_service(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Apply the S-023 refusals that read one service and the servers it names."""
    rabbitmq = _required_mapping(spec, "rabbitmq", document.source)
    if "remoteAccess" in rabbitmq:
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_REMOTE_ACCESS,
            "remoteAccess names one listen address, and every RabbitMQ node "
            "listens on its own; declare clientAccess with its allowedSources",
            "remoteAccess",
        )
    _validate_rabbitmq_version(document, rabbitmq)
    nodes = _validate_rabbitmq_node_list(document, spec, index)
    if (
        len(nodes) > 1
        and _rabbitmq_profile(document, rabbitmq) is not RabbitmqProfile.CLUSTER
    ):
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_PROFILE,
            f"nodes names {len(nodes)} servers without profile: cluster; RabbitMQ "
            "copies no classic queue to another node, so without it no queue "
            "declared with no type is copied. Add profile: cluster",
            "profile",
        )
    if (
        "interNodeTraffic" in rabbitmq
        and _rabbitmq_profile(document, rabbitmq) is not RabbitmqProfile.CLUSTER
    ):
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_INTER_NODE_TRAFFIC,
            "interNodeTraffic is declared without profile: cluster; the simple "
            "profile has one node and no link between nodes. Remove "
            "interNodeTraffic, or declare profile: cluster",
            "interNodeTraffic",
        )
    _validate_rabbitmq_node_servers(document, spec, nodes, index)
    _validate_rabbitmq_vhosts(document, rabbitmq)
    if "clientAccess" in rabbitmq:
        _validate_rabbitmq_client_sources(
            document, _required_mapping(rabbitmq, "clientAccess", document.source)
        )
    _validate_rabbitmq_node_hosts(
        document,
        nodes,
        index,
        reachable=len(nodes) > 1 or "clientAccess" in rabbitmq,
    )


def _validate_rabbitmq_version(
    document: ResourceDocument, rabbitmq: Mapping[str, object]
) -> None:
    try:
        version = RabbitmqVersion.from_boundary(rabbitmq.get("version"))
    except (TypeError, ValueError) as error:
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_VERSION,
            f"{error}; Cloudfall installs an exact release of a supported "
            f"series: {rabbitmq_series_text()}",
            "version",
        ) from error
    if rabbitmq_series(version) is None:
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_VERSION,
            f"RabbitMQ {version.value} is not of a series Team RabbitMQ still "
            "supports for the open-source edition; the supported series are "
            f"{rabbitmq_series_text()}",
            "version",
        )


def _validate_rabbitmq_node_list(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> tuple[ResourceId, ...]:
    nodes = _rabbitmq_nodes(document, spec)
    server_id = _resource_id_value(spec, "server", document.source)
    seen: set[ResourceId] = set()
    for position, node in enumerate(nodes):
        if node in seen:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_NODES,
                f"Server/{node} is listed twice in nodes",
                "nodes",
                position,
            )
        seen.add(node)
        if ResourceKey(kind=ResourceKind.SERVER, resource_id=node) not in index:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_NODES,
                f"node Server/{node} is not declared",
                "nodes",
                position,
            )
    if server_id not in seen:
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_NODES,
            f"nodes must contain the service's server, Server/{server_id}",
            "nodes",
        )
    if len(nodes) not in RABBITMQ_NODE_COUNTS:
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_NODES,
            f"nodes names {len(nodes)} servers; a RabbitMQ service has one node "
            "or three, since with two the loss of either stops the cluster",
            "nodes",
        )
    return nodes


def _validate_rabbitmq_node_servers(
    document: ResourceDocument,
    spec: Mapping[str, object],
    nodes: tuple[ResourceId, ...],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse a node of another environment, or two nodes of one hostname."""
    environment = _resource_id_value(spec, "environment", document.source)
    hostnames: dict[str, ResourceId] = {}
    for position, node in enumerate(nodes):
        server = index[ResourceKey(kind=ResourceKind.SERVER, resource_id=node)]
        server_spec = _required_mapping(server.content, "spec", server.source)
        server_environment = _resource_id_value(
            server_spec, "environment", server.source
        )
        if server_environment != environment:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_ENVIRONMENT,
                f"node Server/{node} belongs to {server_environment}, not "
                f"{environment}",
                "nodes",
                position,
            )
        hostname = server_spec.get("hostname")
        if not isinstance(hostname, str):
            raise _rabbitmq_refusal(
                document,
                "internal_state_shape_invalid",
                f"validated hostname of Server/{node} is not a string",
                "nodes",
                position,
            )
        # RabbitMQ names a node rabbit@ and the short hostname, its first
        # label, so h2.a and h2.b would be one node name
        key = hostname.lower().removesuffix(".").split(".")[0]
        if key in hostnames:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_HOSTNAME,
                f"nodes Server/{hostnames[key]} and Server/{node} have the same "
                f"short hostname {key}; a node is named rabbit@ and its short "
                "hostname, so each node needs its own",
                "nodes",
                position,
            )
        hostnames[key] = node


def _validate_rabbitmq_vhosts(
    document: ResourceDocument, rabbitmq: Mapping[str, object]
) -> None:
    """Refuse a virtual host without an owner, or a name RabbitMQ or Cloudfall holds."""
    raw_vhosts = rabbitmq.get("vhosts", [])
    if not isinstance(raw_vhosts, list):
        raise _rabbitmq_refusal(
            document,
            "internal_state_shape_invalid",
            "validated RabbitMQ virtual hosts are not a list",
            "vhosts",
        )
    names: dict[str, int] = {}
    owners: dict[str, str] = {}
    for position, raw_vhost in enumerate(raw_vhosts):
        vhost = cast("Mapping[str, object]", raw_vhost)
        field = ("vhosts", position)
        name = _rabbitmq_vhost_name(document, vhost, field)
        if "application" in vhost:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_VHOST,
                f"virtual host {name.value!r} names an application: RabbitMQ has "
                "no login by unix socket, so every account has a password; "
                "declare an owner and its passwordRef",
                *field,
                "application",
            )
        for required in ("owner", "passwordRef"):
            if required not in vhost:
                raise _rabbitmq_refusal(
                    document,
                    ERROR_RABBITMQ_VHOST,
                    f"virtual host {name.value!r} needs {required}: it belongs "
                    "to a user whose password comes from passwordRef",
                    *field,
                )
        if name.value in names:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_VHOST,
                f"virtual host {name.value!r} is declared twice",
                *field,
                "name",
            )
        names[name.value] = position
        owner = _rabbitmq_owner(document, vhost, field)
        if owner.value in owners:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_VHOST,
                f"owner {owner.value!r} already owns virtual host "
                f"{owners[owner.value]!r}; an owner has permissions on its own "
                "virtual host only",
                *field,
                "owner",
            )
        owners[owner.value] = name.value


def _rabbitmq_vhost_name(
    document: ResourceDocument,
    vhost: Mapping[str, object],
    field: tuple[str | int, ...],
) -> RabbitmqVhostName:
    raw_name = vhost.get("name")
    if raw_name == RABBITMQ_DEFAULT_VHOST:
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_RESERVED,
            "virtual host '/' is RabbitMQ's default, which Cloudfall removes "
            "with guest; name the application's own",
            *field,
            "name",
        )
    try:
        name = RabbitmqVhostName.from_boundary(raw_name)
    except (TypeError, ValueError) as error:
        raise _rabbitmq_refusal(
            document, ERROR_RABBITMQ_VHOST, str(error), *field, "name"
        ) from error
    if name.is_reserved:
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_RESERVED,
            f"virtual host {name.value!r} starts with cloudfall_, the prefix of "
            "the names the restore drill uses",
            *field,
            "name",
        )
    return name


def _rabbitmq_owner(
    document: ResourceDocument,
    vhost: Mapping[str, object],
    field: tuple[str | int, ...],
) -> RabbitmqUserName:
    try:
        owner = RabbitmqUserName.from_boundary(vhost.get("owner"))
    except (TypeError, ValueError) as error:
        raise _rabbitmq_refusal(
            document, ERROR_RABBITMQ_VHOST, str(error), *field, "owner"
        ) from error
    if owner.is_reserved:
        raise _rabbitmq_refusal(
            document,
            ERROR_RABBITMQ_RESERVED,
            f"owner {owner.value!r} is RabbitMQ's guest account, which Cloudfall "
            "removes, or starts with cloudfall_, the prefix of the names the "
            "restore drill uses",
            *field,
            "owner",
        )
    return owner


def _validate_rabbitmq_client_sources(
    document: ResourceDocument, client_access: Mapping[str, object]
) -> None:
    """Refuse a client source that is no canonical network, or every address (S-006)."""
    raw_sources = client_access.get("allowedSources")
    sources = raw_sources if isinstance(raw_sources, list) else []
    for position, raw_source in enumerate(sources):
        field = ("clientAccess", "allowedSources", position)
        try:
            source = IpNetworkCidr.from_boundary(raw_source)
        except (TypeError, ValueError) as error:
            raise _rabbitmq_refusal(
                document,
                "service_remote_access_source_invalid",
                f"allowed source is not a canonical CIDR: {error}",
                *field,
            ) from error
        if source.is_unrestricted:
            raise _rabbitmq_refusal(
                document,
                "service_remote_access_open",
                f"allowed source {source.value} matches every address; name the "
                "networks the clients connect from",
                *field,
            )


def _validate_rabbitmq_node_hosts(
    document: ResourceDocument,
    nodes: tuple[ResourceId, ...],
    index: Mapping[ResourceKey, ResourceDocument],
    *,
    reachable: bool,
) -> None:
    """Refuse a node whose server can't hold what the node needs (S-023).

    Each node's ``rabbitmq`` volume goes into the only storage pool of its
    server's baseline, on two disks for a service of one node, the only copy
    of its messages. A node that others reach, a node of three or one with
    ``clientAccess``, needs a firewall to admit them alone and an IPv4 to be
    reached and admitted at.
    """
    single = len(nodes) == 1
    for position, node in enumerate(nodes):
        server = index[ResourceKey(kind=ResourceKind.SERVER, resource_id=node)]
        server_spec = _required_mapping(server.content, "spec", server.source)
        baseline_id, baseline_spec = _baseline_of(server, index)
        storage = _required_mapping(baseline_spec, "storage", server.source)
        raw_pools = storage.get("pools")
        pools = [
            pool
            for pool in (raw_pools if isinstance(raw_pools, list) else [])
            if isinstance(pool, dict)
        ]
        if len(pools) != 1:
            code = (
                "volume_requirement_pool_missing"
                if not pools
                else "volume_requirement_pool_ambiguous"
            )
            reason = (
                f"Baseline/{baseline_id} declares no storage pool"
                if not pools
                else f"Baseline/{baseline_id} declares {len(pools)} pools, and the "
                "node's volume goes into the only one"
            )
            raise _rabbitmq_refusal(
                document,
                code,
                f"the rabbitmq volume of node Server/{node} has nowhere to live: "
                f"{reason}",
                "nodes",
                position,
            )
        if single and "secondary" not in pools[0]:
            raise _rabbitmq_refusal(
                document,
                "volume_requirement_pool_unmirrored",
                f"the rabbitmq volume of Server/{node} is mirrored, the only copy "
                f"of a service of one node, but pool {pools[0].get('id')} of "
                f"Baseline/{baseline_id} has no secondary physical volume; add one",
                "nodes",
                position,
            )
        if reachable and "firewall" not in baseline_spec:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_UNFIREWALLED,
                f"node Server/{node} opens its RabbitMQ ports to the other nodes "
                f"or the clientAccess sources only, but Baseline/{baseline_id} "
                "declares no firewall to keep every other address out",
                "nodes",
                position,
            )
        if reachable and not (
            "network" in server_spec or _is_ipv4(server_spec.get("address"))
        ):
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_SERVER_UNADDRESSED,
                f"node Server/{node} has a name for its address and declares no "
                "network, so the other nodes and the clients have no IPv4 to "
                "reach it at and the firewalls none to admit; give it an IPv4 "
                "address or a network block",
                "nodes",
                position,
            )


def _claim_rabbitmq_nodes(
    document: ResourceDocument,
    spec: Mapping[str, object],
    port: TcpPort,
    nodes_taken: dict[ResourceId, ResourceDocument],
    ports: _Listeners,
) -> None:
    """Refuse a node already in another RabbitMQ service, or a port another holds.

    The Debian package runs one RabbitMQ node per host. Every node listens on
    loopback on the service's port, epmd and the metrics port; on the
    inter-node port on loopback with one node and at the server's IPv4 alone
    in a cluster; and with ``clientAccess`` on the TLS client port at the
    server's IPv4 alone. The service's home, its ``server``, runs the restore
    drill too, whose scratch node listens on loopback on ports of its own.
    """
    rabbitmq = _required_mapping(spec, "rabbitmq", document.source)
    nodes = _rabbitmq_nodes(document, spec)
    home = _resource_id_value(spec, "server", document.source)
    distribution = _ListenAddress.SERVER if len(nodes) > 1 else _ListenAddress.LOOPBACK
    for position, node in enumerate(nodes):
        if node in nodes_taken:
            raise _rabbitmq_refusal(
                document,
                ERROR_RABBITMQ_SERVER_SHARED,
                f"Server/{node} is already a node of the RabbitMQ service "
                f"declared at {nodes_taken[node].source.display()}; a server "
                "holds at most one RabbitMQ node",
                "nodes",
                position,
            )
        nodes_taken[node] = document
        node_field = _node_field(rabbitmq, _RABBITMQ_PATH, position)
        loopback = _ListenAddress.LOOPBACK
        listeners: list[
            tuple[TcpPort, _PortRole, tuple[str | int, ...], _ListenAddress]
        ] = [
            (port, _PortRole.CLIENT, _BIND_PORT_FIELD, loopback),
            (RABBITMQ_EPMD_PORT, _PortRole.EPMD, node_field, loopback),
            (
                RABBITMQ_DISTRIBUTION_PORT,
                _PortRole.DISTRIBUTION,
                node_field,
                distribution,
            ),
            (_RABBITMQ_METRICS_PORT, _PortRole.METRICS, node_field, loopback),
        ]
        if "clientAccess" in rabbitmq:
            listeners.append(
                (
                    RABBITMQ_CLIENT_TLS_PORT,
                    _PortRole.CLIENT_TLS,
                    (*_RABBITMQ_PATH, "clientAccess"),
                    _ListenAddress.SERVER,
                )
            )
        if node == home:
            listeners += [
                (scratch, role, ("spec", "backup"), loopback)
                for scratch, role in _RABBITMQ_SCRATCH_PORTS
            ]
        for listened, role, field, address in listeners:
            _claim_port(
                ports, node, listened, _Listener(document, role, field, address)
            )


@dataclass(frozen=True, slots=True)
class RabbitmqVersionEnding:
    """A service whose RabbitMQ series ends within the window, or has ended."""

    service: ResourceId
    version: RabbitmqVersion
    series: RabbitmqSeries

    def message(self, today: date) -> str:
        """Say when community support of the series ends, or that it has ended."""
        tense = "ended" if today > self.series.end_of_support else "ends"
        return (
            f"Service/{self.service} runs RabbitMQ {self.version.value}, whose "
            f"series {self.series.label} {tense} community support on "
            f"{self.series.end_of_support.isoformat()}; move it to the next "
            "supported series"
        )


def rabbitmq_versions_ending(
    config: ValidatedConfig,
    today: date,
    table: tuple[RabbitmqSeries, ...] = RABBITMQ_SUPPORTED_SERIES,
) -> tuple[RabbitmqVersionEnding, ...]:
    """Return each RabbitMQ service whose series is within its window on ``today``.

    ``today`` is passed in, so the answer depends on the caller's clock only.
    """
    endings: list[RabbitmqVersionEnding] = []
    for document in config.resources(ResourceKind.SERVICE):
        if not _is_rabbitmq_service(document):
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        rabbitmq = _required_mapping(spec, "rabbitmq", document.source)
        version = RabbitmqVersion.from_boundary(rabbitmq.get("version"))
        series = rabbitmq_series(version, table)
        if series is not None and series.is_ending(today):
            endings.append(
                RabbitmqVersionEnding(document.key.resource_id, version, series)
            )
    return tuple(endings)


def rabbitmq_single_nodes(config: ValidatedConfig) -> tuple[ResourceId, ...]:
    """Return each production RabbitMQ service of one node on ``profile: cluster``.

    One node on ``simple`` is what that profile is, and is not returned.
    """
    found: list[ResourceId] = []
    for document in config.resources(ResourceKind.SERVICE):
        if not _is_rabbitmq_service(document):
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        environment = _resource_id_value(spec, "environment", document.source)
        rabbitmq = _required_mapping(spec, "rabbitmq", document.source)
        if (
            environment.value == RABBITMQ_PRODUCTION
            and len(_rabbitmq_nodes(document, spec)) == 1
            and _rabbitmq_profile(document, rabbitmq) is RabbitmqProfile.CLUSTER
        ):
            found.append(document.key.resource_id)
    return tuple(found)


def rabbitmq_unencrypted_clusters(config: ValidatedConfig) -> tuple[ResourceId, ...]:
    """Return each RabbitMQ service declaring ``interNodeTraffic: plain``.

    In every environment and with one node or three: one node of
    ``profile: cluster`` meets its two later nodes in the declared mode.
    """
    found: list[ResourceId] = []
    for document in config.resources(ResourceKind.SERVICE):
        if not _is_rabbitmq_service(document):
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        rabbitmq = _required_mapping(spec, "rabbitmq", document.source)
        try:
            traffic = RabbitmqInterNodeTraffic.from_boundary(
                rabbitmq.get("interNodeTraffic")
            )
        except (TypeError, ValueError) as error:
            raise _rabbitmq_refusal(
                document, "internal_state_shape_invalid", str(error), "interNodeTraffic"
            ) from error
        if traffic is RabbitmqInterNodeTraffic.PLAIN:
            found.append(document.key.resource_id)
    return tuple(found)


@dataclass(frozen=True, slots=True)
class ServiceWarning:
    """A warning ``config validate`` gives about one service, with its context."""

    code: str
    message: str
    context: Mapping[str, str]


def rabbitmq_warnings(
    config: ValidatedConfig,
    today: date,
    table: tuple[RabbitmqSeries, ...] = RABBITMQ_SUPPORTED_SERIES,
) -> tuple[ServiceWarning, ...]:
    """Return the S-023 warnings of ``config`` on ``today``.

    ``RABBITMQ_VERSION_ENDING`` per service whose series ends within the
    window, or has ended, naming the date; ``RABBITMQ_SINGLE_NODE`` per
    production service of one node on ``profile: cluster``;
    ``RABBITMQ_INTER_NODE_UNENCRYPTED`` per service on
    ``interNodeTraffic: plain``, in every environment. ``today`` and
    ``table`` are passed in,
    so the answer depends on the caller's clock only.
    """
    endings = tuple(
        ServiceWarning(
            code=RABBITMQ_WARNING_VERSION_ENDING,
            message=ending.message(today),
            context={
                "service": ending.service.value,
                "version": ending.version.value,
                "series": ending.series.label,
                "endOfLife": ending.series.end_of_support.isoformat(),
            },
        )
        for ending in rabbitmq_versions_ending(config, today, table)
    )
    single_nodes = tuple(
        ServiceWarning(
            code=RABBITMQ_WARNING_SINGLE_NODE,
            message=(
                f"Service/{service} is one RabbitMQ node of profile: cluster in "
                "production: the cluster waits for two more nodes, its quorum "
                "queues have one member, and every restart stops the service; "
                "add two nodes"
            ),
            context={"service": service.value},
        )
        for service in rabbitmq_single_nodes(config)
    )
    unencrypted = tuple(
        ServiceWarning(
            code=RABBITMQ_WARNING_INTER_NODE_UNENCRYPTED,
            message=(
                f"Service/{service} declares interNodeTraffic: plain, so the "
                "traffic between its nodes is not encrypted: messages, "
                "definitions and password hashes pass in plain text, and an "
                "attacker on the network between the nodes can take full "
                "control of a node, and through it the whole cluster, not only "
                "read the traffic. What is left is the port rules on 4369 and "
                "25672 and the Erlang cookie; between servers with no private "
                "network the traffic crosses the internet in plain text"
            ),
            context={"service": service.value},
        )
        for service in rabbitmq_unencrypted_clusters(config)
    )
    return endings + single_nodes + unencrypted


ERROR_CLICKHOUSE_VERSION = "service_clickhouse_version"
ERROR_CLICKHOUSE_REPLICAS = "service_clickhouse_replicas"
ERROR_CLICKHOUSE_KEEPER_SERVERS = "service_clickhouse_keeper_servers"
ERROR_CLICKHOUSE_SERVER_SHARED = "service_clickhouse_server_shared"
ERROR_CLICKHOUSE_ENVIRONMENT = "service_clickhouse_environment"
ERROR_CLICKHOUSE_REMOTE_ACCESS = "service_clickhouse_remote_access"
ERROR_CLICKHOUSE_DATABASE = "service_clickhouse_database"
ERROR_CLICKHOUSE_UNFIREWALLED = "service_clickhouse_unfirewalled"
ERROR_CLICKHOUSE_SERVER_UNADDRESSED = "service_clickhouse_server_unaddressed"
_CLICKHOUSE_PATH = ("spec", "clickhouse")
_KEEPER_SERVERS_FIELD = ("keeper", "servers")


@dataclass(frozen=True, slots=True)
class _ClickhouseMember:
    """A server of a ClickHouse service and the field that names it."""

    server: ResourceId
    field: tuple[str | int, ...]
    replica: bool


def _clickhouse_refusal(
    document: ResourceDocument,
    code: str,
    message: str,
    *field: str | int,
) -> ConfigValidationError:
    return ConfigValidationError(
        ValidationIssue(
            code=code,
            message=message,
            source=document.source,
            field_path=(*_CLICKHOUSE_PATH, *field),
        )
    )


def _is_clickhouse_service(document: ResourceDocument) -> bool:
    if document.key.kind is not ResourceKind.SERVICE:
        return False
    spec = _required_mapping(document.content, "spec", document.source)
    return spec.get("serviceKind") == ServiceKind.CLICKHOUSE.value


def _clickhouse_id_list(
    document: ResourceDocument,
    container: Mapping[str, object],
    key: str,
    field: tuple[str, ...],
) -> tuple[ResourceId, ...]:
    raw = container.get(key)
    if not isinstance(raw, list):
        raise _clickhouse_refusal(
            document,
            "internal_state_shape_invalid",
            f"validated ClickHouse {'.'.join(field)} is not a list",
            *field,
        )
    return tuple(ResourceId.from_boundary(item) for item in raw)


def _clickhouse_replicas(
    document: ResourceDocument, spec: Mapping[str, object]
) -> tuple[ResourceId, ...]:
    """Return the declared replicas, or the service's server when none are."""
    clickhouse = _required_mapping(spec, "clickhouse", document.source)
    if "replicas" not in clickhouse:
        return (_resource_id_value(spec, "server", document.source),)
    return _clickhouse_id_list(document, clickhouse, "replicas", ("replicas",))


def _clickhouse_keeper_servers(
    document: ResourceDocument, spec: Mapping[str, object]
) -> tuple[ResourceId, ...]:
    """Return the declared Keeper voters, or the replicas when none are."""
    clickhouse = _required_mapping(spec, "clickhouse", document.source)
    if "keeper" not in clickhouse:
        return _clickhouse_replicas(document, spec)
    keeper = _required_mapping(clickhouse, "keeper", document.source)
    return _clickhouse_id_list(document, keeper, "servers", _KEEPER_SERVERS_FIELD)


def _clickhouse_members(
    document: ResourceDocument, spec: Mapping[str, object]
) -> tuple[_ClickhouseMember, ...]:
    """Return each server of the service once: the replicas, then the voters."""
    clickhouse = _required_mapping(spec, "clickhouse", document.source)
    replicas = _clickhouse_replicas(document, spec)
    members: dict[ResourceId, _ClickhouseMember] = {}
    for position, replica in enumerate(replicas):
        field: tuple[str | int, ...] = (
            ("replicas", position) if "replicas" in clickhouse else ()
        )
        members.setdefault(replica, _ClickhouseMember(replica, field, replica=True))
    if "keeper" in clickhouse:
        for position, voter in enumerate(_clickhouse_keeper_servers(document, spec)):
            members.setdefault(
                voter,
                _ClickhouseMember(
                    voter, (*_KEEPER_SERVERS_FIELD, position), replica=False
                ),
            )
    return tuple(members.values())


def _validate_clickhouse_service(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Apply the S-022 refusals that read one service and the servers it names."""
    clickhouse = _required_mapping(spec, "clickhouse", document.source)
    if "remoteAccess" in clickhouse:
        raise _clickhouse_refusal(
            document,
            ERROR_CLICKHOUSE_REMOTE_ACCESS,
            "remoteAccess names one listen address, and every ClickHouse replica "
            "listens on its own; declare clientAccess with its allowedSources",
            "remoteAccess",
        )
    _validate_clickhouse_version(document, clickhouse)
    replicas = _validate_clickhouse_replica_list(document, spec, index)
    _validate_clickhouse_keeper_list(document, spec, replicas, index)
    members = _clickhouse_members(document, spec)
    _validate_clickhouse_environments(document, spec, members, index)
    _validate_clickhouse_databases(document, clickhouse)
    if "clientAccess" in clickhouse:
        _validate_clickhouse_client_sources(
            document, _required_mapping(clickhouse, "clientAccess", document.source)
        )
    _validate_clickhouse_hosts(
        document,
        members,
        index,
        single=len(replicas) == 1,
        reachable=len(replicas) > 1 or "clientAccess" in clickhouse,
    )


def _validate_clickhouse_version(
    document: ResourceDocument, clickhouse: Mapping[str, object]
) -> None:
    try:
        version = ClickhouseVersion.from_boundary(clickhouse.get("version"))
    except (TypeError, ValueError) as error:
        raise _clickhouse_refusal(
            document,
            ERROR_CLICKHOUSE_VERSION,
            f"{error}; Cloudfall installs an exact build of a supported LTS "
            f"series: {clickhouse_series_text()}",
            "version",
        ) from error
    if clickhouse_series(version) is None:
        raise _clickhouse_refusal(
            document,
            ERROR_CLICKHOUSE_VERSION,
            f"ClickHouse {version.value} is not of a long-term support series "
            "Cloudfall installs; the supported series are "
            f"{clickhouse_series_text()}",
            "version",
        )


def _refuse_repeated_or_undeclared(
    document: ResourceDocument,
    servers: tuple[ResourceId, ...],
    index: Mapping[ResourceKey, ResourceDocument],
    code: str,
    field: tuple[str, ...],
) -> None:
    seen: set[ResourceId] = set()
    for position, server in enumerate(servers):
        if server in seen:
            raise _clickhouse_refusal(
                document,
                code,
                f"Server/{server} is listed twice in {'.'.join(field)}",
                *field,
                position,
            )
        seen.add(server)
        if ResourceKey(kind=ResourceKind.SERVER, resource_id=server) not in index:
            raise _clickhouse_refusal(
                document,
                code,
                f"Server/{server} in {'.'.join(field)} is not declared",
                *field,
                position,
            )


def _validate_clickhouse_replica_list(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> tuple[ResourceId, ...]:
    replicas = _clickhouse_replicas(document, spec)
    _refuse_repeated_or_undeclared(
        document, replicas, index, ERROR_CLICKHOUSE_REPLICAS, ("replicas",)
    )
    server_id = _resource_id_value(spec, "server", document.source)
    if server_id not in replicas:
        raise _clickhouse_refusal(
            document,
            ERROR_CLICKHOUSE_REPLICAS,
            f"replicas must contain the service's server, Server/{server_id}",
            "replicas",
        )
    if len(replicas) > CLICKHOUSE_MAX_REPLICAS:
        raise _clickhouse_refusal(
            document,
            ERROR_CLICKHOUSE_REPLICAS,
            f"replicas names {len(replicas)} servers; a ClickHouse service holds "
            f"its data on one server or {CLICKHOUSE_MAX_REPLICAS}",
            "replicas",
        )
    return replicas


def _validate_clickhouse_keeper_list(
    document: ResourceDocument,
    spec: Mapping[str, object],
    replicas: tuple[ResourceId, ...],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    voters = _clickhouse_keeper_servers(document, spec)
    _refuse_repeated_or_undeclared(
        document, voters, index, ERROR_CLICKHOUSE_KEEPER_SERVERS, _KEEPER_SERVERS_FIELD
    )
    for replica in replicas:
        if replica not in voters:
            raise _clickhouse_refusal(
                document,
                ERROR_CLICKHOUSE_KEEPER_SERVERS,
                f"keeper.servers misses the replica Server/{replica}; every "
                "replica votes in Keeper",
                *_KEEPER_SERVERS_FIELD,
            )
    needed = CLICKHOUSE_VOTERS[len(replicas)]
    if len(voters) != needed:
        raise _clickhouse_refusal(
            document,
            ERROR_CLICKHOUSE_KEEPER_SERVERS,
            f"keeper.servers names {len(voters)} servers for {len(replicas)} "
            f"replicas, which need {needed}: one voter for one replica, three "
            "for two, since with two voters the loss of either stops every write",
            *_KEEPER_SERVERS_FIELD,
        )


def _validate_clickhouse_environments(
    document: ResourceDocument,
    spec: Mapping[str, object],
    members: tuple[_ClickhouseMember, ...],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse a server of the service that belongs to another environment."""
    environment = _resource_id_value(spec, "environment", document.source)
    for member in members:
        server = index[ResourceKey(kind=ResourceKind.SERVER, resource_id=member.server)]
        server_spec = _required_mapping(server.content, "spec", server.source)
        server_environment = _resource_id_value(
            server_spec, "environment", server.source
        )
        if server_environment != environment:
            raise _clickhouse_refusal(
                document,
                ERROR_CLICKHOUSE_ENVIRONMENT,
                f"Server/{member.server} belongs to {server_environment}, not "
                f"{environment}",
                *member.field,
            )


def _validate_clickhouse_databases(
    document: ResourceDocument, clickhouse: Mapping[str, object]
) -> None:
    """Refuse a database without its owner, or a name ClickHouse or Cloudfall holds."""
    raw_databases = clickhouse.get("databases", [])
    if not isinstance(raw_databases, list):
        raise _clickhouse_refusal(
            document,
            "internal_state_shape_invalid",
            "validated ClickHouse databases are not a list",
            "databases",
        )
    names: set[str] = set()
    owners: dict[str, str] = {}
    for position, raw_database in enumerate(raw_databases):
        database = cast("Mapping[str, object]", raw_database)
        field = ("databases", position)
        name = _clickhouse_name(
            document, database, field, "name", ClickhouseDatabaseName.from_boundary
        )
        if "application" in database:
            raise _clickhouse_refusal(
                document,
                ERROR_CLICKHOUSE_DATABASE,
                f"database {name!r} names an application: ClickHouse has no "
                "login by unix socket, so every account has a password; declare "
                "an owner and its passwordRef",
                *field,
                "application",
            )
        for required in ("owner", "passwordRef"):
            if required not in database:
                raise _clickhouse_refusal(
                    document,
                    ERROR_CLICKHOUSE_DATABASE,
                    f"database {name!r} needs {required}: it belongs to a user "
                    "whose password comes from passwordRef",
                    *field,
                )
        if name in names:
            raise _clickhouse_refusal(
                document,
                "service_database_duplicate",
                f"duplicate service database name: {name}",
                *field,
                "name",
            )
        names.add(name)
        owner = _clickhouse_name(
            document, database, field, "owner", ClickhouseUserName.from_boundary
        )
        if owner in owners:
            raise _clickhouse_refusal(
                document,
                ERROR_CLICKHOUSE_DATABASE,
                f"owner {owner!r} already owns database {owners[owner]!r}; an "
                "owner has privileges on its own database only",
                *field,
                "owner",
            )
        owners[owner] = name


def _clickhouse_name(
    document: ResourceDocument,
    database: Mapping[str, object],
    field: tuple[str | int, ...],
    key: str,
    parse: Callable[[object], ClickhouseDatabaseName | ClickhouseUserName],
) -> str:
    """Read a database or owner name, refusing one ClickHouse or Cloudfall holds."""
    try:
        name = parse(database.get(key))
    except (TypeError, ValueError) as error:
        raise _clickhouse_refusal(
            document, ERROR_CLICKHOUSE_DATABASE, str(error), *field, key
        ) from error
    if name.is_reserved:
        raise _clickhouse_refusal(
            document,
            ERROR_DATABASE_OWNER_RESERVED,
            f"{'database' if key == 'name' else 'owner'} {name.value!r} is a name "
            "ClickHouse or Cloudfall holds (default, cloudfall, system, "
            "information_schema, INFORMATION_SCHEMA), or starts with cloudfall_, "
            "the prefix of the restore drill's scratch databases",
            *field,
            key,
        )
    return name.value


def _validate_clickhouse_client_sources(
    document: ResourceDocument, client_access: Mapping[str, object]
) -> None:
    """Refuse a client source that is no canonical network, or every address (S-006)."""
    raw_sources = client_access.get("allowedSources")
    sources = raw_sources if isinstance(raw_sources, list) else []
    for position, raw_source in enumerate(sources):
        field = ("clientAccess", "allowedSources", position)
        try:
            source = IpNetworkCidr.from_boundary(raw_source)
        except (TypeError, ValueError) as error:
            raise _clickhouse_refusal(
                document,
                "service_remote_access_source_invalid",
                f"allowed source is not a canonical CIDR: {error}",
                *field,
            ) from error
        if source.is_unrestricted:
            raise _clickhouse_refusal(
                document,
                "service_remote_access_open",
                f"allowed source {source.value} matches every address; name the "
                "networks the clients connect from",
                *field,
            )


def _validate_clickhouse_hosts(
    document: ResourceDocument,
    members: tuple[_ClickhouseMember, ...],
    index: Mapping[ResourceKey, ResourceDocument],
    *,
    single: bool,
    reachable: bool,
) -> None:
    """Refuse a server that can't hold what its part of the service needs (S-022).

    Each server's volume (``clickhouse`` on a replica, ``clickhouse-keeper``
    on the third voter) goes into the only storage pool of its baseline, on
    two disks for a service of one replica, the only copy of its data. A
    service that others reach, two replicas or ``clientAccess``, needs on each
    server a firewall to admit them alone and an IPv4 to be reached at.
    """
    for member in members:
        server = index[ResourceKey(kind=ResourceKind.SERVER, resource_id=member.server)]
        server_spec = _required_mapping(server.content, "spec", server.source)
        baseline_id, baseline_spec = _baseline_of(server, index)
        storage = _required_mapping(baseline_spec, "storage", server.source)
        raw_pools = storage.get("pools")
        pools = [
            pool
            for pool in (raw_pools if isinstance(raw_pools, list) else [])
            if isinstance(pool, dict)
        ]
        volume = "clickhouse" if member.replica else "clickhouse-keeper"
        if len(pools) != 1:
            code = (
                "volume_requirement_pool_missing"
                if not pools
                else "volume_requirement_pool_ambiguous"
            )
            reason = (
                f"Baseline/{baseline_id} declares no storage pool"
                if not pools
                else f"Baseline/{baseline_id} declares {len(pools)} pools, and the "
                "volume goes into the only one"
            )
            raise _clickhouse_refusal(
                document,
                code,
                f"the {volume} volume of Server/{member.server} has nowhere to "
                f"live: {reason}",
                *member.field,
            )
        if single and member.replica and "secondary" not in pools[0]:
            raise _clickhouse_refusal(
                document,
                "volume_requirement_pool_unmirrored",
                f"the clickhouse volume of Server/{member.server} is mirrored, the "
                f"only copy of a service of one replica, but pool "
                f"{pools[0].get('id')} of Baseline/{baseline_id} has no secondary "
                "physical volume; add one",
                *member.field,
            )
        if reachable and "firewall" not in baseline_spec:
            raise _clickhouse_refusal(
                document,
                ERROR_CLICKHOUSE_UNFIREWALLED,
                f"Server/{member.server} opens its ClickHouse ports to the other "
                f"servers of the service or the clientAccess sources only, but "
                f"Baseline/{baseline_id} declares no firewall to keep every other "
                "address out",
                *member.field,
            )
        if reachable and not (
            "network" in server_spec or _is_ipv4(server_spec.get("address"))
        ):
            raise _clickhouse_refusal(
                document,
                ERROR_CLICKHOUSE_SERVER_UNADDRESSED,
                f"Server/{member.server} has a name for its address and declares "
                "no network, so the other servers and the clients have no IPv4 "
                "to reach it at and the firewalls none to admit; give it an IPv4 "
                "address or a network block",
                *member.field,
            )


def _claim_clickhouse_servers(
    document: ResourceDocument,
    spec: Mapping[str, object],
    port: TcpPort,
    servers_taken: dict[ResourceId, ResourceDocument],
    ports: _Listeners,
) -> None:
    """Refuse a server already in another ClickHouse service, or a port another holds.

    The Debian packages run one instance per host, so a server is a replica
    or a voter of one service only; ``_clickhouse_member_listeners`` names
    the ports each one listens on, and where.
    """
    clickhouse = _required_mapping(spec, "clickhouse", document.source)
    pair = len(_clickhouse_replicas(document, spec)) > 1
    for member in _clickhouse_members(document, spec):
        if member.server in servers_taken:
            raise _clickhouse_refusal(
                document,
                ERROR_CLICKHOUSE_SERVER_SHARED,
                f"Server/{member.server} is already a replica or a Keeper voter "
                "of the ClickHouse service declared at "
                f"{servers_taken[member.server].source.display()}; a server "
                "holds at most one replica and votes in at most one Keeper",
                *member.field,
            )
        servers_taken[member.server] = document
        for listener_port, listener in _clickhouse_member_listeners(
            document, clickhouse, member, port, pair=pair
        ):
            _claim_port(ports, member.server, listener_port, listener)


def _clickhouse_member_listeners(
    document: ResourceDocument,
    clickhouse: Mapping[str, object],
    member: _ClickhouseMember,
    port: TcpPort,
    *,
    pair: bool,
) -> list[tuple[TcpPort, _Listener]]:
    """Return each port a member of the service listens on, and where.

    As 90-cloudfall-listeners.xml.j2, 90-cloudfall-voter.xml.j2 and
    92-cloudfall-keeper.xml.j2 put them: a replica's clients and HTTP on
    loopback, and with ``clientAccess`` the TLS client ports at the server's
    IPv4 alone. Keeper's client port on every ``listen_host``: loopback, and
    in a pair the server's IPv4 too; the third voter replaces one with its
    IPv4, and the package's own may stay, so it counts loopback as well. Raft
    on ``interserver_listen_host``: loopback with one replica, the server's
    IPv4 alone in a pair, as the replication port: the package's interserver
    port with one replica, ``replicationPort`` in a pair.
    """
    member_field = (
        (*_CLICKHOUSE_PATH, *member.field) if member.field else ("spec", "server")
    )
    loopback = _ListenAddress.LOOPBACK
    server = _ListenAddress.SERVER
    keeper_port = (
        CLICKHOUSE_KEEPER_CLIENT_PORT if pair else _CLICKHOUSE_SINGLE_KEEPER_PORT
    )
    interserver = server if pair else loopback
    found: list[tuple[TcpPort, _PortRole, tuple[str | int, ...], _ListenAddress]] = []
    if member.replica:
        found += [
            (port, _PortRole.CLIENT, _BIND_PORT_FIELD, loopback),
            (_CLICKHOUSE_HTTP_PORT, _PortRole.HTTP, member_field, loopback),
        ]
        found.append(
            (
                CLICKHOUSE_REPLICATION_PORT
                if pair
                else _CLICKHOUSE_SINGLE_INTERSERVER_PORT,
                _PortRole.REPLICATION,
                member_field,
                interserver,
            )
        )
        if "clientAccess" in clickhouse:
            access_field = (*_CLICKHOUSE_PATH, "clientAccess")
            found += [
                (CLICKHOUSE_HTTPS_PORT, _PortRole.HTTPS, access_field, server),
                (
                    CLICKHOUSE_NATIVE_TLS_PORT,
                    _PortRole.NATIVE_TLS,
                    access_field,
                    server,
                ),
            ]
    keeper_hosts = (loopback, server) if pair else (loopback,)
    found += [
        (keeper_port, _PortRole.KEEPER_CLIENT, member_field, address)
        for address in keeper_hosts
    ]
    found.append((CLICKHOUSE_RAFT_PORT, _PortRole.RAFT, member_field, interserver))
    return [
        (listened, _Listener(document, role, field, address))
        for listened, role, field, address in found
    ]


@dataclass(frozen=True, slots=True)
class ClickhouseVersionEnding:
    """A service whose ClickHouse series ends within the window, or has ended."""

    service: ResourceId
    version: ClickhouseVersion
    series: ClickhouseSeries

    def message(self, today: date) -> str:
        """Say when support of the series ends, or that it has ended."""
        tense = "ended" if today > self.series.end_of_support else "ends"
        return (
            f"Service/{self.service} runs ClickHouse {self.version.value}, whose "
            f"LTS series {self.series.label} {tense} support on "
            f"{self.series.end_of_support.isoformat()}; move it to the next "
            "supported series"
        )


def clickhouse_versions_ending(
    config: ValidatedConfig,
    today: date,
    table: tuple[ClickhouseSeries, ...] = CLICKHOUSE_SUPPORTED_SERIES,
) -> tuple[ClickhouseVersionEnding, ...]:
    """Return each ClickHouse service whose series is within its window on ``today``.

    ``today`` is passed in, so the answer depends on the caller's clock only.
    """
    endings: list[ClickhouseVersionEnding] = []
    for document in config.resources(ResourceKind.SERVICE):
        if not _is_clickhouse_service(document):
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        clickhouse = _required_mapping(spec, "clickhouse", document.source)
        version = ClickhouseVersion.from_boundary(clickhouse.get("version"))
        series = clickhouse_series(version, table)
        if series is not None and series.is_ending(today):
            endings.append(
                ClickhouseVersionEnding(document.key.resource_id, version, series)
            )
    return tuple(endings)


def clickhouse_single_replicas(config: ValidatedConfig) -> tuple[ResourceId, ...]:
    """Return each ClickHouse service of the production environment with one replica."""
    found: list[ResourceId] = []
    for document in config.resources(ResourceKind.SERVICE):
        if not _is_clickhouse_service(document):
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        environment = _resource_id_value(spec, "environment", document.source)
        if (
            environment.value == CLICKHOUSE_PRODUCTION
            and len(_clickhouse_replicas(document, spec)) == 1
        ):
            found.append(document.key.resource_id)
    return tuple(found)


def clickhouse_warnings(
    config: ValidatedConfig,
    today: date,
    table: tuple[ClickhouseSeries, ...] = CLICKHOUSE_SUPPORTED_SERIES,
) -> tuple[ServiceWarning, ...]:
    """Return the S-022 warnings of ``config`` on ``today``.

    ``CLICKHOUSE_VERSION_ENDING`` per service whose series ends within the
    window, or has ended, naming the date; ``CLICKHOUSE_SINGLE_REPLICA`` per
    production service of one replica. ``today`` and ``table`` are passed in,
    so the answer depends on the caller's clock only.
    """
    endings = tuple(
        ServiceWarning(
            code=CLICKHOUSE_WARNING_VERSION_ENDING,
            message=ending.message(today),
            context={
                "service": ending.service.value,
                "version": ending.version.value,
                "series": ending.series.label,
                "endOfLife": ending.series.end_of_support.isoformat(),
            },
        )
        for ending in clickhouse_versions_ending(config, today, table)
    )
    single_replicas = tuple(
        ServiceWarning(
            code=CLICKHOUSE_WARNING_SINGLE_REPLICA,
            message=(
                f"Service/{service} is one ClickHouse replica in production: the "
                "data has one copy, and every restart stops the service; add a "
                "second replica and a third Keeper voter"
            ),
            context={"service": service.value},
        )
        for service in clickhouse_single_replicas(config)
    )
    return endings + single_replicas


def _validate_logging_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    environment = _resource_id_value(spec, "environment", document.source)
    backend = _required_mapping(spec, "backend", document.source)
    backend_id = _resource_id_value(backend, "server", document.source)
    backend_server = _require_resource(
        index,
        ResourceKind.SERVER,
        backend_id,
        document.source,
        ("spec", "backend", "server"),
    )
    _require_server_environment(backend_server, environment, document.source)

    _validate_logging_secret_paths(spec, document.source)
    _validate_logging_ports(spec, document.source)
    _validate_logging_bridge_port(spec, document.source)
    _validate_logging_host_down_delay(spec, document.source)
    _validate_logging_heartbeat_ids(spec, document.source)

    collectors = _required_mapping(spec, "collectors", document.source)
    collector_ids = _resource_id_list(collectors, "servers", document.source)
    collector_set = frozenset(collector_ids)
    remote_collectors: list[ResourceDocument] = []
    for server_id in collector_ids:
        server = _require_resource(
            index,
            ResourceKind.SERVER,
            server_id,
            document.source,
            ("spec", "collectors", "servers"),
        )
        _require_server_environment(server, environment, document.source)
        if server_id != backend_id:
            remote_collectors.append(server)
    _validate_logging_gateway_sources(
        document, spec, backend_server, tuple(remote_collectors), index
    )
    _validate_logging_volume_pools(document, spec, backend_server, index)
    alerting = spec.get("alerting")
    receivers = alerting.get("receivers") if isinstance(alerting, dict) else None
    listed = receivers if isinstance(receivers, list) else []
    for position, receiver in enumerate(listed):
        if isinstance(receiver, dict) and "channel" in receiver:
            _require_alert_channel(
                index,
                receiver["channel"],
                document.source,
                ("spec", "alerting", "receivers", position, "channel"),
            )

    raw_files = collectors.get("files")
    if not isinstance(raw_files, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated logging file sources are not a list",
            source=document.source,
            field_path=("spec", "collectors", "files"),
        )
        raise ConfigValidationError(issue)
    seen_file_ids: set[ResourceId] = set()
    for position, raw_file in enumerate(raw_files):
        if not isinstance(raw_file, dict) or not all(
            isinstance(key, str) for key in raw_file
        ):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message="validated logging file source is not an object",
                source=document.source,
                field_path=("spec", "collectors", "files", position),
            )
            raise ConfigValidationError(issue)
        file_source = cast("Mapping[str, object]", raw_file)
        file_id = _resource_id_value(file_source, "id", document.source)
        if file_id in seen_file_ids:
            issue = ValidationIssue(
                code="logging_file_source_duplicate",
                message=f"duplicate logging file source id: {file_id}",
                source=document.source,
                field_path=("spec", "collectors", "files", position, "id"),
            )
            raise ConfigValidationError(issue)
        seen_file_ids.add(file_id)
        source_servers = _resource_id_list(file_source, "servers", document.source)
        if not frozenset(source_servers).issubset(collector_set):
            issue = ValidationIssue(
                code="logging_file_server_invalid",
                message="file source servers must be declared collector servers",
                source=document.source,
                field_path=(
                    "spec",
                    "collectors",
                    "files",
                    position,
                    "servers",
                ),
            )
            raise ConfigValidationError(issue)
        _validate_logging_file_owner(
            file_source,
            source_servers,
            document.source,
            position,
            index,
        )


def _validate_logging_gateway_sources(
    document: ResourceDocument,
    spec: Mapping[str, object],
    backend_server: ResourceDocument,
    remote_collectors: tuple[ResourceDocument, ...],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse a remote collector the backend's firewall cannot admit (S-011).

    The gateway port opens to each remote collector's addresses only, so a
    collector behind a default-deny firewall needs an IP: its ``address``, or
    ``network``. A firewall that already opens the port to everyone, or none,
    needs nothing.
    """
    if not remote_collectors:
        return
    server_spec = _required_mapping(
        backend_server.content, "spec", backend_server.source
    )
    baseline_id = _resource_id_value(server_spec, "baseline", backend_server.source)
    baseline = _require_resource(
        index,
        ResourceKind.BASELINE,
        baseline_id,
        backend_server.source,
        ("spec", "baseline"),
    )
    baseline_spec = _required_mapping(baseline.content, "spec", baseline.source)
    if "firewall" not in baseline_spec:
        return
    gateway = _required_mapping(spec, "gateway", document.source)
    port = gateway.get("port")
    firewall = _required_mapping(baseline_spec, "firewall", baseline.source)
    raw_rules = firewall.get("allowedInbound")
    rules = raw_rules if isinstance(raw_rules, list) else []
    if any(
        isinstance(rule, dict)
        and rule.get("port") == port
        and rule.get("protocol") == "tcp"
        for rule in rules
    ):
        return
    for collector in remote_collectors:
        collector_spec = _required_mapping(collector.content, "spec", collector.source)
        if "network" in collector_spec or _is_ip(collector_spec.get("address")):
            continue
        issue = ValidationIssue(
            code="logging_gateway_collector_unaddressed",
            message=(
                f"Server/{collector.key.resource_id} collects for this stack, but "
                "its address is a name and it declares no network, so the "
                f"firewall of Baseline/{baseline_id} cannot open tcp port {port} "
                "to it; give it an IP address or a network block"
            ),
            source=document.source,
            field_path=("spec", "collectors", "servers"),
        )
        raise ConfigValidationError(issue)


def _validate_logging_volume_pools(
    document: ResourceDocument,
    spec: Mapping[str, object],
    backend_server: ResourceDocument,
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse a logging volume with no pool to live in (S-014-2).

    Each volume names a pool of the backend's baseline, or leaves it out when
    the baseline has exactly one.
    """
    server_spec = _required_mapping(
        backend_server.content, "spec", backend_server.source
    )
    baseline_id = _resource_id_value(server_spec, "baseline", backend_server.source)
    baseline = _require_resource(
        index,
        ResourceKind.BASELINE,
        baseline_id,
        backend_server.source,
        ("spec", "baseline"),
    )
    baseline_spec = _required_mapping(baseline.content, "spec", baseline.source)
    storage = _required_mapping(baseline_spec, "storage", baseline.source)
    raw_pools = storage.get("pools")
    pools = [
        str(pool.get("id"))
        for pool in (raw_pools if isinstance(raw_pools, list) else [])
        if isinstance(pool, dict)
    ]
    backend = _required_mapping(spec, "backend", document.source)
    metrics = _required_mapping(spec, "metrics", document.source)
    volumes = (
        (
            "loki",
            _required_mapping(backend, "storage", document.source).get("pool"),
            ("spec", "backend", "storage", "pool"),
        ),
        (
            "prometheus",
            _required_mapping(metrics, "backend", document.source).get("storagePool"),
            ("spec", "metrics", "backend", "storagePool"),
        ),
    )
    for volume, named, field_path in volumes:
        if named is None and len(pools) == 1:
            continue
        if named is not None and named in pools:
            continue
        if not pools:
            code = "volume_requirement_pool_missing"
            reason = f"Baseline/{baseline_id} declares no storage pool"
        elif named is None:
            code = "volume_requirement_pool_ambiguous"
            reason = f"Baseline/{baseline_id} declares {len(pools)} pools; name one"
        else:
            code = "volume_requirement_pool_unknown"
            reason = f"Baseline/{baseline_id} declares no pool {named}"
        issue = ValidationIssue(
            code=code,
            message=f"the {volume} volume has nowhere to live: {reason}",
            source=document.source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)


def _is_ip(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _validate_logging_secret_paths(
    spec: Mapping[str, object], source: SourceLocation
) -> None:
    gateway = _required_mapping(spec, "gateway", source)
    gateway_tls = _required_mapping(gateway, "tls", source)
    grafana = _required_mapping(spec, "grafana", source)
    collectors = _required_mapping(spec, "collectors", source)
    client_tls = _required_mapping(collectors, "clientTls", source)
    fields = (
        (gateway_tls, "certificatePath"),
        (gateway_tls, "keyPath"),
        (gateway_tls, "clientCaPath"),
        (grafana, "adminPasswordPath"),
        (client_tls, "caPath"),
        (client_tls, "certificatePath"),
        (client_tls, "keyPath"),
    )
    secret_root = PurePosixPath("/etc/cloudfall/logging")
    seen: set[PurePosixPath] = set()
    for content, field_name in fields:
        raw_path = content.get(field_name)
        if not isinstance(raw_path, str):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message=f"validated logging path {field_name!r} is not a string",
                source=source,
                field_path=("spec", field_name),
            )
            raise ConfigValidationError(issue)
        path = PurePosixPath(raw_path)
        if path == secret_root or not path.is_relative_to(secret_root):
            issue = ValidationIssue(
                code="logging_secret_path_invalid",
                message=f"logging secret paths must be below {secret_root}: {path}",
                source=source,
                field_path=("spec", field_name),
            )
            raise ConfigValidationError(issue)
        if path in seen:
            issue = ValidationIssue(
                code="logging_secret_path_duplicate",
                message=f"logging secret paths must be distinct: {path}",
                source=source,
                field_path=("spec", field_name),
            )
            raise ConfigValidationError(issue)
        seen.add(path)


def _validate_logging_ports(spec: Mapping[str, object], source: SourceLocation) -> None:
    backend = _required_mapping(spec, "backend", source)
    gateway = _required_mapping(spec, "gateway", source)
    grafana = _required_mapping(spec, "grafana", source)
    metrics = _required_mapping(spec, "metrics", source)
    metrics_backend = _required_mapping(metrics, "backend", source)
    listeners = (
        ("backend", backend.get("port")),
        ("gateway", gateway.get("port")),
        ("grafana", grafana.get("port")),
        ("metrics.backend", metrics_backend.get("port")),
    )
    seen: dict[int, str] = {}
    for name, raw_port in listeners:
        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message=f"validated logging {name} port is not an integer",
                source=source,
                field_path=("spec", name, "port"),
            )
            raise ConfigValidationError(issue)
        if raw_port in seen:
            issue = ValidationIssue(
                code="logging_port_conflict",
                message=(
                    f"logging {name} port {raw_port} conflicts with {seen[raw_port]}"
                ),
                source=source,
                field_path=("spec", name, "port"),
            )
            raise ConfigValidationError(issue)
        seen[raw_port] = name


def _validate_logging_bridge_port(
    spec: Mapping[str, object], source: SourceLocation
) -> None:
    """Refuse a bridge port another listener of the stack declares (S-030)."""
    if not _declares_alerting_block(spec, "bridge"):
        return
    alerting = _required_mapping(spec, "alerting", source)
    port = _required_mapping(alerting, "bridge", source).get("port")
    metrics = _required_mapping(spec, "metrics", source)
    listeners = (
        ("backend", _required_mapping(spec, "backend", source)),
        ("gateway", _required_mapping(spec, "gateway", source)),
        ("grafana", _required_mapping(spec, "grafana", source)),
        ("metrics.backend", _required_mapping(metrics, "backend", source)),
        (
            "alerting.alertmanager",
            _required_mapping(alerting, "alertmanager", source),
        ),
    )
    for name, listener in listeners:
        if listener.get("port") == port:
            issue = ValidationIssue(
                code="logging_bridge_port_taken",
                message=(
                    f"alerting.bridge port {port} is the port spec.{name} "
                    "declares; give the bridge a port of its own"
                ),
                source=source,
                field_path=("spec", "alerting", "bridge", "port"),
            )
            raise ConfigValidationError(issue)


_HOST_DOWN_INTERVALS = 2
"""How many collection intervals ``hostDown.afterSeconds`` must span at least."""


def _validate_logging_host_down_delay(
    spec: Mapping[str, object], source: SourceLocation
) -> None:
    """Refuse a host alert whose window does not span two reports (S-030).

    ``cloudfall_host_down`` looks for a host metric of a collector server in
    the last ``afterSeconds``, and a collector sends one every
    ``metrics.collection.intervalSeconds``. A window under one interval is
    empty between two reports of a healthy server, whose host alert would
    then fire and silence its other alerts. A window of one to two
    intervals holds a single report, so a report that comes late or is lost
    empties it; the rule's wait of one evaluation covers one such
    evaluation and no more. Two intervals keep a second report in the
    window. The delay is the declared one, or the default when none is
    declared.
    """
    if not _declares_alerting_block(spec, "hostDown"):
        return
    alerting = _required_mapping(spec, "alerting", source)
    host_down = _required_mapping(alerting, "hostDown", source)
    metrics = _required_mapping(spec, "metrics", source)
    collection = _required_mapping(metrics, "collection", source)
    interval = collection.get("intervalSeconds")
    if isinstance(interval, bool) or not isinstance(interval, int):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated metrics collection interval is not an integer",
            source=source,
            field_path=("spec", "metrics", "collection", "intervalSeconds"),
        )
        raise ConfigValidationError(issue)
    field_path = ("spec", "alerting", "hostDown", "afterSeconds")
    declared = host_down.get("afterSeconds")
    try:
        after_seconds = HostDownAfterSeconds.from_boundary(declared).value
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message=f"validated hostDown afterSeconds is invalid: {error}",
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue) from error
    smallest = _HOST_DOWN_INTERVALS * interval
    if after_seconds < smallest:
        issue = ValidationIssue(
            code="logging_host_down_after_too_short",
            message=(
                f"alerting.hostDown afterSeconds is {after_seconds}"
                f"{' (the default)' if declared is None else ''}, under twice "
                f"metrics.collection.intervalSeconds ({interval}): the host "
                "alert's window would not hold two reports of a server that "
                "still reports, so late or lost reports could fire it; set "
                f"afterSeconds to {smallest} or more"
            ),
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)


def _validate_logging_heartbeat_ids(
    spec: Mapping[str, object], source: SourceLocation
) -> None:
    """Refuse two heartbeats of one stack with the same id (S-032).

    The id names the watcher's check-in route and its rule, so a second
    heartbeat of that id would share both with the first.
    """
    if not _declares_alerting_block(spec, "heartbeats"):
        return
    alerting = _required_mapping(spec, "alerting", source)
    raw_heartbeats = alerting.get("heartbeats")
    if not isinstance(raw_heartbeats, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated alerting heartbeats are not a list",
            source=source,
            field_path=("spec", "alerting", "heartbeats"),
        )
        raise ConfigValidationError(issue)
    seen: set[ResourceId] = set()
    for position, raw_heartbeat in enumerate(raw_heartbeats):
        if not isinstance(raw_heartbeat, dict) or not all(
            isinstance(key, str) for key in raw_heartbeat
        ):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message="validated alerting heartbeat is not an object",
                source=source,
                field_path=("spec", "alerting", "heartbeats", position),
            )
            raise ConfigValidationError(issue)
        heartbeat = cast("Mapping[str, object]", raw_heartbeat)
        heartbeat_id = _resource_id_value(heartbeat, "id", source)
        if heartbeat_id in seen:
            issue = ValidationIssue(
                code="logging_heartbeat_duplicated",
                message=(
                    f"alerting.heartbeats declares the heartbeat {heartbeat_id} "
                    "twice; give each watcher an id of its own"
                ),
                source=source,
                field_path=("spec", "alerting", "heartbeats", position, "id"),
            )
            raise ConfigValidationError(issue)
        seen.add(heartbeat_id)


def _require_server_environment(
    server: ResourceDocument,
    environment: ResourceId,
    source: SourceLocation,
) -> None:
    server_spec = _required_mapping(server.content, "spec", server.source)
    server_environment = _resource_id_value(server_spec, "environment", server.source)
    if server_environment != environment:
        issue = ValidationIssue(
            code="logging_server_environment_mismatch",
            message=(
                f"Server/{server.key.resource_id} belongs to {server_environment}, "
                f"not {environment}"
            ),
            source=source,
            field_path=("spec", "environment"),
        )
        raise ConfigValidationError(issue)


def _validate_logging_file_owner(
    file_source: Mapping[str, object],
    source_servers: tuple[ResourceId, ...],
    source: SourceLocation,
    position: int,
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    raw_application = file_source.get("application")
    raw_component = file_source.get("component")
    if raw_application is None:
        return
    application_id = ResourceId.from_boundary(raw_application)
    _require_resource(
        index,
        ResourceKind.APPLICATION,
        application_id,
        source,
        ("spec", "collectors", "files", position, "application"),
    )
    if raw_component is None:
        return
    component_id = ResourceId.from_boundary(raw_component)
    component = _require_resource(
        index,
        ResourceKind.COMPONENT,
        component_id,
        source,
        ("spec", "collectors", "files", position, "component"),
    )
    component_spec = _required_mapping(component.content, "spec", component.source)
    owner_id = _resource_id_value(component_spec, "application", component.source)
    if owner_id != application_id:
        issue = ValidationIssue(
            code="logging_file_owner_mismatch",
            message=(
                f"Component/{component_id} belongs to Application/{owner_id}, "
                f"not Application/{application_id}"
            ),
            source=source,
            field_path=("spec", "collectors", "files", position),
        )
        raise ConfigValidationError(issue)
    deployment = _required_mapping(component_spec, "deployment", component.source)
    component_servers = frozenset(
        _resource_id_list(deployment, "servers", component.source)
    )
    if not frozenset(source_servers).issubset(component_servers):
        issue = ValidationIssue(
            code="logging_file_component_placement_mismatch",
            message=(
                f"file source servers must be deployment targets of "
                f"Component/{component_id}"
            ),
            source=source,
            field_path=("spec", "collectors", "files", position, "servers"),
        )
        raise ConfigValidationError(issue)


def _validate_logging_uniqueness(
    documents: Sequence[ResourceDocument],
) -> None:
    environments: dict[ResourceId, ResourceDocument] = {}
    backend_servers: dict[ResourceId, ResourceDocument] = {}
    for document in documents:
        if document.key.kind is not ResourceKind.LOGGING_STACK:
            continue
        spec = _required_mapping(document.content, "spec", document.source)
        environment = _resource_id_value(spec, "environment", document.source)
        backend = _required_mapping(spec, "backend", document.source)
        backend_id = _resource_id_value(backend, "server", document.source)
        for identity, seen, code, concept in (
            (
                environment,
                environments,
                "logging_environment_duplicate",
                "environment",
            ),
            (
                backend_id,
                backend_servers,
                "logging_backend_duplicate",
                "backend server",
            ),
        ):
            previous = seen.get(identity)
            if previous is not None:
                issue = ValidationIssue(
                    code=code,
                    message=(
                        f"LoggingStack/{previous.key.resource_id} already owns "
                        f"{concept} {identity}"
                    ),
                    source=document.source,
                    field_path=("spec",),
                )
                raise ConfigValidationError(issue)
            seen[identity] = document


def _validate_baseline(spec: Mapping[str, object], source: SourceLocation) -> None:
    storage = _required_mapping(spec, "storage", source)
    packages = _required_mapping(spec, "packages", source)
    services = _required_mapping(spec, "services", source)
    configuration = _required_mapping(spec, "configuration", source)
    _validate_unique_entry_keys(
        storage,
        "mounts",
        "path",
        source,
        ("spec", "storage", "mounts"),
    )
    _validate_unique_entry_keys(
        packages,
        "required",
        "name",
        source,
        ("spec", "packages", "required"),
    )
    _validate_unique_entry_keys(
        services,
        "required",
        "name",
        source,
        ("spec", "services", "required"),
    )
    configuration_items = _validate_unique_entry_keys(
        configuration,
        "files",
        "path",
        source,
        ("spec", "configuration", "files"),
    )
    for index, item in enumerate(configuration_items):
        if item.get("sha256") is not None and item.get("capture") != "hash":
            issue = ValidationIssue(
                code="configuration_capture_invalid",
                message="sha256 requires configuration capture mode 'hash'",
                source=source,
                field_path=("spec", "configuration", "files", index),
            )
            raise ConfigValidationError(issue)
    if "pools" in storage:
        pools = _validate_unique_entry_keys(
            storage, "pools", "id", source, ("spec", "storage", "pools")
        )
        _validate_unique_entry_keys(
            storage, "pools", "volumeGroup", source, ("spec", "storage", "pools")
        )
        for index, pool in enumerate(pools):
            if pool.get("secondary") == pool.get("primary"):
                issue = ValidationIssue(
                    code="storage_pool_same_physical_volume",
                    message=(
                        f"storage pool {pool.get('id')} names "
                        f"{pool.get('primary')} as both primary and secondary"
                    ),
                    source=source,
                    field_path=("spec", "storage", "pools", index, "secondary"),
                )
                raise ConfigValidationError(issue)
    _validate_baseline_firewall(spec, source)


def _validate_baseline_firewall(
    spec: Mapping[str, object], source: SourceLocation
) -> None:
    if spec.get("firewall") is None:
        return
    firewall = _required_mapping(spec, "firewall", source)
    raw_rules = firewall.get("allowedInbound")
    if not isinstance(raw_rules, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated firewall allowedInbound is not a list",
            source=source,
            field_path=("spec", "firewall", "allowedInbound"),
        )
        raise ConfigValidationError(issue)
    seen: set[tuple[object, object]] = set()
    for index, raw_rule in enumerate(raw_rules):
        if not isinstance(raw_rule, dict) or not all(
            isinstance(key, str) for key in raw_rule
        ):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message="validated firewall rule is not an object",
                source=source,
                field_path=("spec", "firewall", "allowedInbound", index),
            )
            raise ConfigValidationError(issue)
        rule = cast("Mapping[str, object]", raw_rule)
        identity = (rule.get("port"), rule.get("protocol"))
        if identity in seen:
            issue = ValidationIssue(
                code="firewall_rule_duplicate",
                message=(
                    "duplicate firewall rule: "
                    f"{rule.get('port')}/{rule.get('protocol')}"
                ),
                source=source,
                field_path=("spec", "firewall", "allowedInbound", index),
            )
            raise ConfigValidationError(issue)
        seen.add(identity)


def _validate_server_network(
    spec: Mapping[str, object], source: SourceLocation
) -> None:
    raw_network = spec.get("network")
    if raw_network is None:
        return
    network = _required_mapping(spec, "network", source)
    raw_ipv4 = network.get("ipv4")
    raw_ipv6 = network.get("ipv6Cidr")
    if not isinstance(raw_ipv4, str) or not isinstance(raw_ipv6, str):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated server network addresses are not strings",
            source=source,
            field_path=("spec", "network"),
        )
        raise ConfigValidationError(issue)
    try:
        ipv4 = IPv4Address(raw_ipv4)
        ipv6 = IPv6Network(raw_ipv6, strict=True)
    except ValueError as error:
        issue = ValidationIssue(
            code="server_network_invalid",
            message=str(error),
            source=source,
            field_path=("spec", "network"),
        )
        raise ConfigValidationError(issue) from error
    if str(ipv4) != raw_ipv4 or str(ipv6) != raw_ipv6:
        issue = ValidationIssue(
            code="server_network_not_canonical",
            message="server IPv4 and IPv6 network must use canonical notation",
            source=source,
            field_path=("spec", "network"),
        )
        raise ConfigValidationError(issue)


def _validate_unique_entry_keys(
    content: Mapping[str, object],
    list_key: str,
    entry_key: str,
    source: SourceLocation,
    field_path: tuple[str | int, ...],
) -> tuple[Mapping[str, object], ...]:
    value = content.get(list_key)
    if not isinstance(value, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message=f"validated field {list_key!r} is not a list",
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)
    items: list[Mapping[str, object]] = []
    seen: set[object] = set()
    for index, raw_item in enumerate(value):
        if not isinstance(raw_item, dict) or not all(
            isinstance(key, str) for key in raw_item
        ):
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message=f"validated {list_key!r} entry is not an object",
                source=source,
                field_path=(*field_path, index),
            )
            raise ConfigValidationError(issue)
        item = cast("Mapping[str, object]", raw_item)
        identity = item.get(entry_key)
        if identity in seen:
            issue = ValidationIssue(
                code="baseline_entry_duplicate",
                message=f"duplicate {entry_key} in baseline: {identity}",
                source=source,
                field_path=(*field_path, index, entry_key),
            )
            raise ConfigValidationError(issue)
        seen.add(identity)
        items.append(item)
    return tuple(items)


def _required_mapping(
    content: Mapping[str, object], key: str, source: SourceLocation
) -> Mapping[str, object]:
    value = content.get(key)
    if not isinstance(value, dict) or not all(
        isinstance(child_key, str) for child_key in value
    ):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message=f"validated field {key!r} is not an object",
            source=source,
            field_path=(key,),
        )
        raise ConfigValidationError(issue)
    return cast("Mapping[str, object]", value)


def _resource_id_value(
    content: Mapping[str, object], key: str, source: SourceLocation
) -> ResourceId:
    try:
        return ResourceId.from_boundary(content.get(key))
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="internal_resource_id_invalid",
            message=str(error),
            source=source,
            field_path=(key,),
        )
        raise ConfigValidationError(issue) from error


def _resource_id_list(
    content: Mapping[str, object], key: str, source: SourceLocation
) -> tuple[ResourceId, ...]:
    value = content.get(key)
    if not isinstance(value, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message=f"validated field {key!r} is not a list",
            source=source,
            field_path=(key,),
        )
        raise ConfigValidationError(issue)
    try:
        return tuple(ResourceId.from_boundary(item) for item in value)
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="internal_resource_id_invalid",
            message=str(error),
            source=source,
            field_path=(key,),
        )
        raise ConfigValidationError(issue) from error


def _require_resource(
    index: Mapping[ResourceKey, ResourceDocument],
    kind: ResourceKind,
    resource_id: ResourceId,
    source: SourceLocation,
    field_path: tuple[str | int, ...],
) -> ResourceDocument:
    key = ResourceKey(kind=kind, resource_id=resource_id)
    try:
        return index[key]
    except KeyError as error:
        issue = ValidationIssue(
            code="resource_reference_missing",
            message=f"referenced resource does not exist: {kind.value}/{resource_id}",
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue) from error


def _validate_install_root(
    deployment: Mapping[str, object],
    application_id: ResourceId,
    source: SourceLocation,
) -> None:
    raw_install_root = deployment.get("installRoot")
    if not isinstance(raw_install_root, str):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated installRoot is not a string",
            source=source,
            field_path=("spec", "deployment", "installRoot"),
        )
        raise ConfigValidationError(issue)
    # The service unit names the install root (WorkingDirectory=, ExecStart=),
    # and a unit file line can carry neither a line break (systemd ends a line
    # at \n or \r) nor a " in it (#829).
    if any(character in raw_install_root for character in '\n\r"'):
        issue = ValidationIssue(
            code="component_install_root_unit_unsafe",
            message=(
                "component installRoot must hold no line break or double quote, "
                f"which its systemd unit cannot carry: {raw_install_root!r}"
            ),
            source=source,
            field_path=("spec", "deployment", "installRoot"),
        )
        raise ConfigValidationError(issue)
    install_root = PurePosixPath(raw_install_root)
    application_root = PurePosixPath("/srv/apps") / application_id.value
    if install_root == application_root or not install_root.is_relative_to(
        application_root
    ):
        issue = ValidationIssue(
            code="component_install_root_invalid",
            message=(
                f"component installRoot must be below "
                f"{application_root}: {install_root}"
            ),
            source=source,
            field_path=("spec", "deployment", "installRoot"),
        )
        raise ConfigValidationError(issue)


def _validate_component_build(
    spec: Mapping[str, object], source: SourceLocation
) -> None:
    raw_steps = spec.get("build")
    if raw_steps is None:
        return
    raw_tools = spec.get("buildTools")
    tools = {} if raw_tools is None else _required_mapping(spec, "buildTools", source)
    if not isinstance(raw_steps, list):
        issue = ValidationIssue(
            code="internal_state_shape_invalid",
            message="validated build is not a list",
            source=source,
            field_path=("spec", "build"),
        )
        raise ConfigValidationError(issue)
    for index, step in enumerate(raw_steps):
        command = step.get("command") if isinstance(step, dict) else None
        if not isinstance(command, list) or not command:
            issue = ValidationIssue(
                code="internal_state_shape_invalid",
                message="validated build step command is not a non-empty list",
                source=source,
                field_path=("spec", "build", index, "command"),
            )
            raise ConfigValidationError(issue)
        executable = command[0]
        if executable not in tools:
            issue = ValidationIssue(
                code="component_build_tool_undeclared",
                message=(
                    f"build step {index} runs {executable!r}, which "
                    "spec.buildTools does not declare; add it with its "
                    "minimum version"
                ),
                source=source,
                field_path=("spec", "build", index, "command", 0),
            )
            raise ConfigValidationError(issue)


def _validate_component_runtime(
    spec: Mapping[str, object], source: SourceLocation
) -> None:
    runtime = _required_mapping(spec, "runtime", source)
    for field, deployable in _DEPLOYABLE_RUNTIME.items():
        value = runtime.get(field)
        if value != deployable:
            issue = ValidationIssue(
                code="component_runtime_unsupported",
                message=(
                    f"runtime.{field} {value!r} is reserved and cannot deploy: "
                    "only runtime.type 'python' with runtime.packageManager "
                    "'uv' deploys today"
                ),
                source=source,
                field_path=("spec", "runtime", field),
            )
            raise ConfigValidationError(issue)


def _validate_alert_channel_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Check the chat id as the inventory reads it; references are checked there.

    The schema's ``$`` lets a trailing newline through, which the inventory's
    ``TelegramChatId`` refuses.
    """
    del index
    telegram = spec.get("telegram")
    chat_id = telegram.get("chatId") if isinstance(telegram, dict) else None
    try:
        TelegramChatId.from_boundary(chat_id)
    except (TypeError, ValueError) as error:
        issue = ValidationIssue(
            code="alert_channel_chat_id_invalid",
            message=str(error),
            source=document.source,
            field_path=("spec", "telegram", "chatId"),
        )
        raise ConfigValidationError(issue) from error


def _require_alert_channel(
    index: Mapping[ResourceKey, ResourceDocument],
    channel: object,
    source: SourceLocation,
    field_path: tuple[str | int, ...],
) -> None:
    """Refuse a reference to an AlertChannel the project does not declare (S-015)."""
    if not isinstance(channel, str) or not any(
        key.kind is ResourceKind.ALERT_CHANNEL and key.resource_id.value == channel
        for key in index
    ):
        issue = ValidationIssue(
            code="alert_channel_missing",
            message=f"no AlertChannel {channel} is declared",
            source=source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)


_BACKUP_TARGET_FIELDS: Mapping[str, Callable[[object], object]] = {
    "host": ConnectionAddress.from_boundary,
    "user": LinuxUser.from_boundary,
    "path": AbsolutePath.from_boundary,
    "hostKey": SshHostKey.from_boundary,
}


def _validate_backup_target_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Check each SFTP field as the inventory reads it (S-026).

    The schema's ``$`` lets a trailing newline through, which a host key
    line, a user or a host must never carry.
    """
    del index
    sftp = _required_mapping(spec, "sftp", document.source)
    for field, parse in _BACKUP_TARGET_FIELDS.items():
        try:
            parse(sftp.get(field))
        except (TypeError, ValueError) as error:
            issue = ValidationIssue(
                code="backup_target_field_invalid",
                message=(
                    f"BackupTarget/{document.key.resource_id} sftp.{field}: {error}"
                ),
                source=document.source,
                field_path=("spec", "sftp", field),
            )
            raise ConfigValidationError(issue) from error


# The kinds whose backup writes files to backup.directory, the files a copy
# takes off the host (S-026)
_OFF_HOST_KINDS = frozenset(
    {
        ServiceKind.POSTGRESQL.value,
        ServiceKind.REDIS.value,
        ServiceKind.MARIADB.value,
        ServiceKind.RABBITMQ.value,
    }
)


def _validate_service_off_host(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    """Refuse an ``offHost`` copy that can't go where it says (S-026)."""
    backup = spec.get("backup")
    off_host = backup.get("offHost") if isinstance(backup, dict) else None
    if not isinstance(off_host, dict):
        return
    field_path: tuple[str | int, ...] = ("spec", "backup", "offHost")
    kind = spec.get("serviceKind")
    if kind not in _OFF_HOST_KINDS:
        issue = ValidationIssue(
            code="service_backup_off_host_kind",
            message=(
                f"backup.offHost applies to the kinds whose backup writes files "
                f"to backup.directory ({', '.join(sorted(_OFF_HOST_KINDS))}), "
                f"not to {kind}"
            ),
            source=document.source,
            field_path=field_path,
        )
        raise ConfigValidationError(issue)
    target = off_host.get("target")
    if not isinstance(target, str) or not any(
        key.kind is ResourceKind.BACKUP_TARGET and key.resource_id.value == target
        for key in index
    ):
        issue = ValidationIssue(
            code="backup_target_missing",
            message=f"no BackupTarget {target} is declared",
            source=document.source,
            field_path=(*field_path, "target"),
        )
        raise ConfigValidationError(issue)
    encryption = off_host.get("encryption")
    age = encryption.get("age") if isinstance(encryption, dict) else None
    recipients = age.get("recipients") if isinstance(age, dict) else None
    listed = recipients if isinstance(recipients, list) else []
    for position, recipient in enumerate(listed):
        try:
            AgeRecipient.from_boundary(recipient)
        except (TypeError, ValueError) as error:
            issue = ValidationIssue(
                code="service_backup_age_recipient_invalid",
                message=str(error),
                source=document.source,
                field_path=(*field_path, "encryption", "age", "recipients", position),
            )
            raise ConfigValidationError(issue) from error


def _validate_alert_rule_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    environment = _resource_id_value(spec, "environment", document.source)
    stacks: dict[ResourceId, Mapping[str, object]] = {}
    for key, stack in index.items():
        if key.kind is not ResourceKind.LOGGING_STACK:
            continue
        stack_spec = _required_mapping(stack.content, "spec", stack.source)
        stacks[_resource_id_value(stack_spec, "environment", stack.source)] = stack_spec
    if environment not in stacks:
        issue = ValidationIssue(
            code="alert_rule_environment_unmonitored",
            message=(
                f"no LoggingStack monitors environment {environment}; "
                "an alert rule without a metrics backend can never fire"
            ),
            source=document.source,
            field_path=("spec", "environment"),
        )
        raise ConfigValidationError(issue)
    if spec.get("application") is not None:
        application_id = _resource_id_value(spec, "application", document.source)
        key = ResourceKey(kind=ResourceKind.APPLICATION, resource_id=application_id)
        if key not in index:
            issue = ValidationIssue(
                code="alert_rule_application_missing",
                message=f"Application/{application_id} is not declared",
                source=document.source,
                field_path=("spec", "application"),
            )
            raise ConfigValidationError(issue)
    if (
        spec.get("source") == AlertRuleSource.LOGS.value
        and stacks[environment].get("alerting") is None
    ):
        issue = ValidationIssue(
            code="alert_rule_logs_without_alerting",
            message=(
                f"the LoggingStack of environment {environment} declares no "
                "alerting, so a log rule's alert has nowhere to go"
            ),
            source=document.source,
            field_path=("spec", "source"),
        )
        raise ConfigValidationError(issue)


ALERT_RULE_WARNING_UNLABELLED = "ALERT_RULE_UNLABELLED"


def alert_rule_warnings(config: ValidatedConfig) -> tuple[ServiceWarning, ...]:
    """Return ``ALERT_RULE_UNLABELLED`` per metric rule without measure and kind.

    S-029: such a rule still validates and renders as before; the warning
    names the rule and the two fields a router and the operator match on.
    """
    warnings: list[ServiceWarning] = []
    for document in config.resources(ResourceKind.ALERT_RULE):
        spec = _required_mapping(document.content, "spec", document.source)
        if spec.get("measure") is not None:
            continue
        rule = document.key.resource_id
        warnings.append(
            ServiceWarning(
                code=ALERT_RULE_WARNING_UNLABELLED,
                message=(
                    f"AlertRule/{rule} declares no measure and kind, so its "
                    "alert says neither what it measures nor whether users "
                    "feel it; add spec.measure and spec.kind"
                ),
                context={"rule": rule.value, "fields": "measure, kind"},
            )
        )
    return tuple(warnings)


def _validate_operator_policy_references(
    document: ResourceDocument,
    spec: Mapping[str, object],
    index: Mapping[ResourceKey, ResourceDocument],
) -> None:
    environment = _resource_id_value(spec, "environment", document.source)
    stack_environments = set()
    for key, stack in index.items():
        if key.kind is not ResourceKind.LOGGING_STACK:
            continue
        stack_spec = _required_mapping(stack.content, "spec", stack.source)
        stack_environments.add(
            _resource_id_value(stack_spec, "environment", stack.source)
        )
    if environment not in stack_environments:
        issue = ValidationIssue(
            code="operator_policy_environment_unmonitored",
            message=(
                f"no LoggingStack monitors environment {environment}; "
                "autonomy without alert evidence is not grantable"
            ),
            source=document.source,
            field_path=("spec", "environment"),
        )
        raise ConfigValidationError(issue)
    duplicate = next(
        (
            other
            for key, other in index.items()
            if key.kind is ResourceKind.OPERATOR_POLICY
            and other is not document
            and _resource_id_value(
                _required_mapping(other.content, "spec", other.source),
                "environment",
                other.source,
            )
            == environment
        ),
        None,
    )
    if duplicate is not None:
        issue = ValidationIssue(
            code="operator_policy_environment_duplicate",
            message=(
                f"environment {environment} already has an operator policy "
                f"at {duplicate.source.display()}"
            ),
            source=document.source,
            field_path=("spec", "environment"),
        )
        raise ConfigValidationError(issue)


def validate_config(project_directory: Path, schema_directory: Path) -> ValidatedConfig:
    """Load and validate a directory of Cloudfall YAML resources."""
    catalog = SchemaCatalog(schema_directory)
    return StateValidator(catalog).validate_directory(project_directory)


_REFERENCE_VALIDATORS: Mapping[
    ResourceKind,
    Callable[
        [
            ResourceDocument,
            Mapping[str, object],
            Mapping[ResourceKey, ResourceDocument],
        ],
        None,
    ],
] = {
    ResourceKind.SERVER: _validate_server_references,
    ResourceKind.BASELINE: _validate_baseline_references,
    ResourceKind.APPLICATION: _validate_application_references,
    ResourceKind.COMPONENT: _validate_component_references,
    ResourceKind.DOMAIN: _validate_domain_references,
    ResourceKind.LOGGING_STACK: _validate_logging_references,
    ResourceKind.SSH_PUBLIC_KEY: _validate_ssh_public_key_references,
    ResourceKind.SERVICE: _validate_service_references,
    ResourceKind.ALERT_RULE: _validate_alert_rule_references,
    ResourceKind.ALERT_CHANNEL: _validate_alert_channel_references,
    ResourceKind.BACKUP_TARGET: _validate_backup_target_references,
    ResourceKind.OPERATOR_POLICY: _validate_operator_policy_references,
}
