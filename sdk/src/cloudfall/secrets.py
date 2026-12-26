"""Resolve declared secret references into component environment files.

Values live sops-encrypted in a private repository and are decrypted only
on the controller, at render time, into a single 0600 environment file per
component. State carries references, receipts carry hashes and key names;
a secret value never appears in state, output envelopes, or the agent
surface.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import stringprep
import subprocess
import tempfile
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_bytes
from typing import TYPE_CHECKING, cast

import bcrypt

from cloudfall.clickhouse import owner_salt, sha256_password_hash
from cloudfall.domain import (
    AbsolutePath,
    PostgresRoleName,
    ResourceId,
    SecretKeyName,
)
from cloudfall.elasticsearch import ElasticsearchAccount, ElasticsearchUserName
from cloudfall.inventory import (
    ElasticsearchUser,
    MariadbOwnedDatabase,
    OwnedPostgresDatabase,
    PlatformInventory,
    SecretValueReference,
)
from cloudfall.kibana import KibanaEncryptionKey
from cloudfall.mariadb import MariadbReplicationRole, mysql_native_password_hash
from cloudfall.requirements import (
    clickhouse_interserver_reference,
    clickhouse_password_reference,
    elasticsearch_account_reference,
    kibana_key_reference,
    mariadb_replication_reference,
    rabbitmq_cookie_reference,
)
from cloudfall.validation import SchemaCatalog, validate_config

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Mapping

    from cloudfall.clickhouse import ClickhouseDatabaseName, ClickhouseUserName
    from cloudfall.inventory import (
        ComponentInventory,
        SecretReference,
        ServiceInventory,
    )
    from cloudfall.lifecycle import EngineContext
    from cloudfall.mariadb import MariadbAuthentication, MariadbUserName
    from cloudfall.rabbitmq import RabbitmqUserName, RabbitmqVhostName

ERROR_SOPS_MISSING = "secrets_sops_missing"
ERROR_KEY_MISSING = "secrets_key_missing"
_ERROR_OWNER_CONFLICT = "secrets_owner_conflict"
_ERROR_SOURCE_MISSING = "secrets_source_missing"
_ERROR_SOURCE_INVALID = "secrets_source_invalid"
_ERROR_COMPONENT_UNKNOWN = "secrets_component_unknown"
ERROR_DECRYPT_FAILED = "secrets_decrypt_failed"
_ERROR_KEY_CONFLICT = "secrets_key_conflict"
_RECEIPT_SCHEMA = "environment-receipt.schema.json"
_KEY_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FILE_MODE = 0o600


class SecretsError(RuntimeError):
    """Structured secrets failure that never carries a value."""

    def __init__(self, code: str, message: str) -> None:
        """Capture a stable error code alongside the human message."""
        super().__init__(message)
        self.code = code
        self.message = message

    def as_dict(self) -> dict[str, object]:
        """Serialize the failure for structured output."""
        return {
            "status": "error",
            "error": {"code": self.code, "message": self.message},
        }


@dataclass(frozen=True, slots=True)
class SopsSecretProvider:
    """Reads dotenv fragments sops-encrypted in a secrets directory.

    The on-disk layout mirrors the reference itself:
    ``<secrets_directory>/<environment><path>.env`` — for example the
    reference ``{environment: production, path: /crm/backend}`` resolves
    from ``secrets/production/crm/backend.env``.
    """

    secrets_directory: Path
    decrypt: Callable[[Path], str] | None = None

    def fetch(
        self, reference: SecretReference
    ) -> tuple[tuple[str, str], ...]:
        """Decrypt one reference's fragment into ordered key pairs."""
        source = self.source_path(reference)
        if not source.is_file():
            message = (
                f"secret source does not exist: {source} (referenced as "
                f"scope={reference.scope.value} path={reference.path.value})"
            )
            raise SecretsError(_ERROR_SOURCE_MISSING, message)
        text = (
            self.decrypt(source)
            if self.decrypt is not None
            else sops_decrypt(source)
        )
        return parse_dotenv(text, source)

    def source_path(
        self, reference: SecretReference | SecretValueReference
    ) -> Path:
        """Return the encrypted file backing one reference."""
        relative = reference.path.value.lstrip("/")
        return (
            self.secrets_directory
            / reference.environment.value
            / f"{relative}.env"
        )

    def fetch_value(self, reference: SecretValueReference) -> str:
        """Decrypt one reference's fragment and return its one key's value.

        A missing file, a missing key, or an empty value fails naming the
        expected path and key, never a value.
        """
        source = self.source_path(reference)
        key = reference.key.value
        if not source.is_file():
            message = (
                f"secret source does not exist: expected {source} holding key "
                f"{key}"
            )
            raise SecretsError(_ERROR_SOURCE_MISSING, message)
        text = (
            self.decrypt(source)
            if self.decrypt is not None
            else sops_decrypt(source)
        )
        values = [value for name, value in parse_dotenv(text, source) if name == key]
        if not values:
            message = f"secret key {key} is missing from {source}"
            raise SecretsError(ERROR_KEY_MISSING, message)
        if len(values) > 1:
            message = f"secret key {key} appears more than once in {source}"
            raise SecretsError(_ERROR_SOURCE_INVALID, message)
        if not values[0]:
            message = f"secret key {key} in {source} holds an empty value"
            raise SecretsError(ERROR_KEY_MISSING, message)
        return values[0]


@dataclass(frozen=True, slots=True)
class OwnedRolePassword:
    """The decrypted password of one owner role, held only in memory.

    ``value`` stays out of ``repr`` and out of ``as_dict``: what leaves this
    object is the reference and the value's SHA-256.
    """

    service: ResourceId
    owner: PostgresRoleName
    reference: SecretValueReference
    value: str = field(repr=False)

    @property
    def sha256(self) -> str:
        """Return the hex SHA-256 of the value, for receipts and answers."""
        return hashlib.sha256(self.value.encode("utf-8")).hexdigest()

    def record(self) -> OwnedRoleRecord:
        """Return what may be recorded of this password: never the value."""
        return OwnedRoleRecord(
            service=self.service,
            owner=self.owner,
            reference=self.reference,
            sha256=self.sha256,
        )

    def as_dict(self) -> dict[str, object]:
        """Serialize the reference, the key, and the hash; never the value."""
        return self.record().as_dict()


_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class OwnedRoleRecord:
    """One owner role password a converge set, as answers and receipts name it."""

    service: ResourceId
    owner: PostgresRoleName
    reference: SecretValueReference
    sha256: str

    def __post_init__(self) -> None:
        """Hold a hex SHA-256 digest only."""
        if not _SHA256_PATTERN.fullmatch(self.sha256):
            message = f"not a hex SHA-256 digest: {self.sha256!r}"
            raise ValueError(message)

    def as_dict(self) -> dict[str, object]:
        """Serialize the reference, the key, and the hash."""
        return {
            "service": self.service.value,
            "owner": self.owner.value,
            "passwordRef": self.reference.as_dict(),
            "key": self.reference.key.value,
            "sha256": self.sha256,
        }

    @classmethod
    def from_dict(cls, content: Mapping[str, object]) -> OwnedRoleRecord:
        """Read one record back from a schema-validated receipt."""
        reference = content.get("passwordRef")
        if not isinstance(reference, dict):
            message = "owned role record has no passwordRef mapping"
            raise TypeError(message)
        return cls(
            service=ResourceId.from_boundary(content.get("service")),
            owner=PostgresRoleName.from_boundary(content.get("owner")),
            reference=SecretValueReference(
                environment=ResourceId.from_boundary(reference.get("environment")),
                path=AbsolutePath.from_boundary(reference.get("path")),
                key=SecretKeyName.from_boundary(reference.get("key")),
            ),
            sha256=str(content.get("sha256")),
        )


def owned_databases(
    inventory: PlatformInventory,
) -> tuple[tuple[ResourceId, OwnedPostgresDatabase], ...]:
    """Return every database owned by a declared role, with its service."""
    return tuple(
        (service.resource_id, database)
        for service in inventory.services
        if service.postgresql is not None
        for database in service.postgresql.databases
        if isinstance(database, OwnedPostgresDatabase)
    )


def owned_role_passwords(
    databases: Iterable[tuple[ResourceId, OwnedPostgresDatabase]],
    provider: SopsSecretProvider,
) -> tuple[OwnedRolePassword, ...]:
    """Decrypt the password of every owner role, once per service and role.

    One role named by two databases of a service must name one reference.
    """
    passwords: dict[tuple[ResourceId, PostgresRoleName], OwnedRolePassword] = {}
    for service_id, database in databases:
        slot = (service_id, database.owner)
        known = passwords.get(slot)
        if known is not None:
            if known.reference != database.password_ref:
                message = (
                    f"role {database.owner.value} of service {service_id.value} "
                    "names two passwordRefs; every database it owns must name "
                    "the same one"
                )
                raise SecretsError(_ERROR_OWNER_CONFLICT, message)
            continue
        passwords[slot] = OwnedRolePassword(
            service=service_id,
            owner=database.owner,
            reference=database.password_ref,
            value=provider.fetch_value(database.password_ref),
        )
    return tuple(passwords.values())


@dataclass(frozen=True, slots=True)
class MariadbOwnerPassword:
    """The decrypted password of one MariaDB owner user, held only in memory.

    What leaves it is the hash its ``authentication`` plugin stores (S-019,
    D-9): the controller stages that hash, and the password reaches no host.
    """

    service: ResourceId
    owner: MariadbUserName
    authentication: MariadbAuthentication
    reference: SecretValueReference
    value: str = field(repr=False)

    @property
    def password_hash(self) -> str:
        """Return the hash the server stores; the only form the host receives."""
        return self.authentication.password_hash(self.value)


def mariadb_owned_databases(
    inventory: PlatformInventory,
) -> tuple[tuple[ResourceId, MariadbOwnedDatabase], ...]:
    """Return every MariaDB database whose owner has a password, with its service."""
    return tuple(
        (service.resource_id, database)
        for service in inventory.services
        if service.mariadb is not None
        for database in service.mariadb.databases
        if isinstance(database, MariadbOwnedDatabase)
    )


def mariadb_owner_passwords(
    databases: Iterable[tuple[ResourceId, MariadbOwnedDatabase]],
    provider: SopsSecretProvider,
) -> tuple[MariadbOwnerPassword, ...]:
    """Decrypt the password of every MariaDB owner, once per service and user.

    One user named by two databases of a service must name one reference and
    one ``authentication``. A missing file or key fails naming the file, the
    key and the owner, never a value, before any playbook runs.
    """
    passwords: dict[tuple[ResourceId, MariadbUserName], MariadbOwnerPassword] = {}
    for service_id, database in databases:
        slot = (service_id, database.owner)
        known = passwords.get(slot)
        if known is not None:
            if (
                known.reference != database.password_ref
                or known.authentication is not database.authentication
            ):
                message = (
                    f"user {database.owner.value} of MariaDB service "
                    f"{service_id.value} names two passwordRefs or two "
                    "authentications; every database it owns must name the same"
                )
                raise SecretsError(_ERROR_OWNER_CONFLICT, message)
            continue
        try:
            value = provider.fetch_value(database.password_ref)
        except SecretsError as error:
            message = (
                f"{error.message}; it is the passwordRef of user "
                f"{database.owner.value} of MariaDB service {service_id.value}"
            )
            raise SecretsError(error.code, message) from error
        passwords[slot] = MariadbOwnerPassword(
            service=service_id,
            owner=database.owner,
            authentication=database.authentication,
            reference=database.password_ref,
            value=value,
        )
    return tuple(passwords.values())


@dataclass(frozen=True, slots=True)
class MariadbReplicationPair:
    """A MariaDB primary, its environment, and the services that replicate it."""

    primary: ResourceId
    environment: ResourceId
    replicas: tuple[ResourceId, ...]


@dataclass(frozen=True, slots=True)
class MariadbReplicationPassword:
    """A primary's generated ``cloudfall_repl`` password, held only in memory.

    The primary receives its ``mysql_native_password`` hash alone (D-9); each
    replica receives the password, which its server needs to log in, in a
    0600 file for the run only (S-019, Replication).
    """

    pair: MariadbReplicationPair
    reference: SecretValueReference
    value: str = field(repr=False)

    @property
    def password_hash(self) -> str:
        """Return the hash the primary stores; the only form it receives."""
        return mysql_native_password_hash(self.value)


def mariadb_replication_pairs(
    inventory: PlatformInventory,
) -> tuple[MariadbReplicationPair, ...]:
    """Return each MariaDB primary with the services that name it their primary."""
    return tuple(
        MariadbReplicationPair(
            primary=service.resource_id,
            environment=service.environment,
            replicas=tuple(
                other.resource_id
                for other in inventory.services
                if other.mariadb is not None
                and other.mariadb.replication is not None
                and other.mariadb.replication.primary == service.resource_id
            ),
        )
        for service in inventory.services
        if service.mariadb is not None
        and service.mariadb.replication is not None
        and service.mariadb.replication.role is MariadbReplicationRole.PRIMARY
    )


def mariadb_replication_passwords(
    pairs: Iterable[MariadbReplicationPair], provider: SopsSecretProvider
) -> tuple[MariadbReplicationPassword, ...]:
    """Decrypt the ``cloudfall_repl`` password of each primary.

    ``cloudfall secrets generate`` makes it; one that is missing fails naming
    the file and the key, never a value, before any playbook.
    """
    found: list[MariadbReplicationPassword] = []
    for pair in pairs:
        reference = mariadb_replication_reference(pair.environment, pair.primary)
        try:
            value = provider.fetch_value(reference)
        except SecretsError as error:
            message = (
                f"{error.message}; it is the replication password of MariaDB "
                f"primary {pair.primary.value}, generated by "
                "`cloudfall secrets generate`"
            )
            raise SecretsError(error.code, message) from error
        # It is written into a client option file and a quoted literal.
        if not _REPLICATION_PASSWORD_PATTERN.fullmatch(value):
            message = (
                f"secret key {reference.key.value} in "
                f"{provider.source_path(reference)} holds characters a MariaDB "
                "replication password can not carry (only letters, digits and "
                "_-.~+/=); `cloudfall secrets generate` writes one that can"
            )
            raise SecretsError(_ERROR_SOURCE_INVALID, message)
        found.append(MariadbReplicationPassword(pair, reference, value))
    return tuple(found)


_REPLICATION_PASSWORD_PATTERN = re.compile(r"[A-Za-z0-9_\-.~+/=]{16,}")
# A source's login is written into a client option file and a quoted
# literal of the link statement: printable ASCII without quotes, a
# backslash, a backtick, '#', ';' or blanks, which neither form can carry
# unescaped.
_SOURCE_USER_PATTERN = re.compile(r"[A-Za-z0-9_.\-]{1,80}")
_SOURCE_PASSWORD_PATTERN = re.compile(r"[!$%&()*+,\-./0-9:<=>?@A-Z\[\]^_a-z{|}~]+")


@dataclass(frozen=True, slots=True)
class MariadbSourceLogin:
    """The login of a replica's ``source``, a server Cloudfall does not manage.

    ``credentialsRef`` names one key of the store whose value is
    ``<username>:<password>`` on one line: an account the team made on the
    source. The replica's server needs the password to log in, so it reaches
    the replica's host in a 0600 file for the run only, and is kept
    afterwards only where MariaDB keeps it (S-019). ``ca_certificate`` is the
    PEM of ``caCertificateFile``, which is no secret; ``None`` without one, or
    when the project is not at hand.
    """

    service: ResourceId
    reference: SecretValueReference
    username: str = field(repr=False)
    password: str = field(repr=False)
    ca_certificate: str | None = None


def mariadb_source_credentials(
    inventory: PlatformInventory,
) -> tuple[tuple[ResourceId, SecretValueReference], ...]:
    """Return each replica of an outside source with its ``credentialsRef``."""
    return tuple(
        (service.resource_id, service.mariadb.replication.source.credentials_ref)
        for service in inventory.services
        if service.mariadb is not None
        and service.mariadb.replication is not None
        and service.mariadb.replication.source is not None
    )


def mariadb_source_logins(
    references: Iterable[tuple[ResourceId, SecretValueReference]],
    provider: SopsSecretProvider,
    ca_certificates: Mapping[ResourceId, str] | None = None,
) -> tuple[MariadbSourceLogin, ...]:
    """Decrypt the login each replica of an outside source names.

    A missing file or key, or a value that is not ``<username>:<password>``
    on one line in the characters a login can carry, fails naming the file
    and the key, never the value, before any playbook.
    """
    found: list[MariadbSourceLogin] = []
    for service_id, reference in references:
        try:
            value = provider.fetch_value(reference)
        except SecretsError as error:
            message = (
                f"{error.message}; it holds the login of the source of MariaDB "
                f"replica {service_id.value}, as <username>:<password> of an "
                "account the team made on that server"
            )
            raise SecretsError(error.code, message) from error
        username, separator, password = value.partition(":")
        if (
            not separator
            or not _SOURCE_USER_PATTERN.fullmatch(username)
            or not _SOURCE_PASSWORD_PATTERN.fullmatch(password)
        ):
            message = (
                f"secret key {reference.key.value} in "
                f"{provider.source_path(reference)} is not <username>:<password> "
                "on one line, the form the source of MariaDB replica "
                f"{service_id.value} reads; the username is letters, digits and "
                "_.- and the password printable ASCII without quotes, a "
                "backslash, a backtick, '#', ';' or blanks"
            )
            raise SecretsError(_ERROR_SOURCE_INVALID, message)
        found.append(
            MariadbSourceLogin(
                service_id,
                reference,
                username,
                password,
                (ca_certificates or {}).get(service_id),
            )
        )
    return tuple(found)


_SCRAM_ITERATIONS = 4096
_SCRAM_SALT_BYTES = 16


def scram_sha256_verifier(password: str, *, salt: bytes | None = None) -> str:
    """Return the SCRAM-SHA-256 verifier PostgreSQL would store for a password.

    The format is PostgreSQL's own,
    ``SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`` in base64,
    with 4096 iterations and a fresh 16-byte salt, as PostgreSQL's defaults
    are. PostgreSQL stores a value of this shape as it is, so the password
    itself never reaches the server (D-9). The password is prepared with
    SASLprep as PostgreSQL prepares it, so a client logs in with it. The
    ``cloudfall_postgresql`` role's ``cloudfall_scram_verifier`` filter
    computes the same on the controller during the play, as a test checks.
    """
    salt = token_bytes(_SCRAM_SALT_BYTES) if salt is None else salt
    if not salt:
        message = "a SCRAM-SHA-256 salt must not be empty"
        raise ValueError(message)
    salted = hashlib.pbkdf2_hmac(
        "sha256", _saslprep(password).encode("utf-8"), salt, _SCRAM_ITERATIONS
    )
    stored_key = hashlib.sha256(hmac.digest(salted, b"Client Key", "sha256")).digest()
    server_key = hmac.digest(salted, b"Server Key", "sha256")
    return (
        f"SCRAM-SHA-256${_SCRAM_ITERATIONS}:{_b64(salt)}"
        f"${_b64(stored_key)}:{_b64(server_key)}"
    )


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


_PROHIBITED = (
    stringprep.in_table_c12,
    stringprep.in_table_c21,
    stringprep.in_table_c22,
    stringprep.in_table_c3,
    stringprep.in_table_c4,
    stringprep.in_table_c5,
    stringprep.in_table_c6,
    stringprep.in_table_c7,
    stringprep.in_table_c8,
    stringprep.in_table_c9,
    stringprep.in_table_a1,
)


def _saslprep(password: str) -> str:
    """Prepare a password as PostgreSQL's ``pg_saslprep`` does (RFC 4013).

    An ASCII password stays as it is. Otherwise non-ASCII spaces map to a
    space, characters mapped to nothing drop, and the result is NFKC
    normalized; a result that is empty, holds a prohibited or unassigned
    character, or breaks the bidirectional rules is not used, and PostgreSQL
    falls back to the password as given, so this does too.
    """
    if password.isascii():
        return password
    # A space first, as PostgreSQL maps it: U+200B is in both tables.
    mapped = "".join(
        " " if stringprep.in_table_c12(char) else char
        for char in password
        if stringprep.in_table_c12(char) or not stringprep.in_table_b1(char)
    )
    prepared = unicodedata.normalize("NFKC", mapped)
    if not prepared or any(
        prohibited(char) for char in prepared for prohibited in _PROHIBITED
    ):
        return password
    if any(stringprep.in_table_d1(char) for char in prepared) and (
        any(stringprep.in_table_d2(char) for char in prepared)
        or not stringprep.in_table_d1(prepared[0])
        or not stringprep.in_table_d1(prepared[-1])
    ):
        return password
    return prepared


_BCRYPT_COST = 10
"""Elasticsearch's default ``bcrypt`` hashing: the change-password API wants it."""


def elasticsearch_bcrypt_hash(password: str) -> str:
    """Return a ``$2a$10$`` bcrypt hash, with a fresh random salt, of a password.

    It is what Elasticsearch stores, computed on the controller, so the
    server never sees the password (D-9). Each call gives another hash; the
    role keeps a converge idempotent by writing it only when the password
    changed.
    """
    salt = bcrypt.gensalt(rounds=_BCRYPT_COST, prefix=b"2a")
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("ascii")


@dataclass(frozen=True, slots=True)
class ElasticsearchAccountPassword:
    """The decrypted password of one built-in account of a service, in memory only."""

    service: ResourceId
    account: ElasticsearchAccount
    reference: SecretValueReference
    value: str = field(repr=False)

    @property
    def bcrypt_hash(self) -> str:
        """Return the hash the node stores; the only form the server receives."""
        return elasticsearch_bcrypt_hash(self.value)


_USER_SALT_CONTEXT = b"cloudfall elasticsearch user salt"
_BCRYPT_SALT_BYTES = 16
_TO_BCRYPT_BASE64 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
)


def elasticsearch_user_bcrypt_hash(
    password: str,
    *,
    service: ResourceId,
    user: ElasticsearchUserName,
    salt_key: str,
) -> str:
    """Return the ``$2a$10$`` bcrypt hash of a declared user's password.

    The salt is the HMAC-SHA256 of the service and user names keyed by
    ``salt_key`` (the service's ``cloudfall`` password), so the same password
    gives the same hash on every converge and the role can tell an unchanged
    password from a new one without the password: it compares a digest of
    this hash. The salt reveals nothing of the password, and without the key
    nobody can recompute it, so a guess still costs a bcrypt round (D-9).
    """
    if not salt_key:
        message = "a declared user's hash needs a non-empty salt key"
        raise ValueError(message)
    message_bytes = b"\0".join(
        (_USER_SALT_CONTEXT, service.value.encode("utf-8"), user.value.encode("utf-8"))
    )
    raw = hmac.digest(salt_key.encode("utf-8"), message_bytes, "sha256")
    encoded = (
        base64.b64encode(raw[:_BCRYPT_SALT_BYTES])
        .decode("ascii")
        .rstrip("=")
        .translate(_TO_BCRYPT_BASE64)
    )
    salt = f"$2a${_BCRYPT_COST:02d}${encoded}".encode("ascii")
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("ascii")


@dataclass(frozen=True, slots=True)
class ElasticsearchUserPassword:
    """The decrypted password of one declared user of a service, in memory only."""

    service: ResourceId
    user: ElasticsearchUserName
    reference: SecretValueReference
    value: str = field(repr=False)

    def bcrypt_hash(self, salt_key: str) -> str:
        """Return the hash the cluster stores; the only form the server receives."""
        return elasticsearch_user_bcrypt_hash(
            self.value, service=self.service, user=self.user, salt_key=salt_key
        )


def elasticsearch_users(
    inventory: PlatformInventory,
) -> tuple[tuple[ResourceId, ElasticsearchUser], ...]:
    """Return every declared user of every Elasticsearch service, with its service."""
    return tuple(
        (service.resource_id, user)
        for service in inventory.services
        if service.elasticsearch is not None
        for user in service.elasticsearch.users
    )


def elasticsearch_user_passwords(
    users: Iterable[tuple[ResourceId, ElasticsearchUser]],
    provider: SopsSecretProvider,
) -> tuple[ElasticsearchUserPassword, ...]:
    """Decrypt each declared user's ``passwordRef``; a missing one names its key."""
    found: list[ElasticsearchUserPassword] = []
    for service_id, user in users:
        try:
            value = provider.fetch_value(user.password_ref)
        except SecretsError as error:
            message = (
                f"{error.message}; it is the passwordRef of user {user.name.value} "
                f"of Elasticsearch service {service_id.value}"
            )
            raise SecretsError(error.code, message) from error
        found.append(
            ElasticsearchUserPassword(service_id, user.name, user.password_ref, value)
        )
    return tuple(found)


def elasticsearch_services(
    inventory: PlatformInventory,
) -> tuple[tuple[ResourceId, ResourceId], ...]:
    """Return each Elasticsearch service's id with its environment."""
    return tuple(
        (service.resource_id, service.environment)
        for service in inventory.services
        if service.elasticsearch is not None
    )


def elasticsearch_account_passwords(
    services: Iterable[tuple[ResourceId, ResourceId]],
    provider: SopsSecretProvider,
) -> tuple[ElasticsearchAccountPassword, ...]:
    """Decrypt the ``cloudfall`` and ``elastic`` passwords of each service.

    Both are generated into the store by ``cloudfall secrets generate``; one
    that is missing fails naming the file and the key, before any playbook.
    """
    found: list[ElasticsearchAccountPassword] = []
    for service_id, environment in services:
        for account in ElasticsearchAccount:
            reference = elasticsearch_account_reference(
                environment, service_id, account
            )
            try:
                value = provider.fetch_value(reference)
            except SecretsError as error:
                message = (
                    f"{error.message}; the {account.value} password of "
                    f"Elasticsearch service {service_id.value} is generated by "
                    "`cloudfall secrets generate`"
                )
                raise SecretsError(error.code, message) from error
            found.append(
                ElasticsearchAccountPassword(service_id, account, reference, value)
            )
    return tuple(found)


@dataclass(frozen=True, slots=True)
class ElasticsearchS3Credentials:
    """The S3 client keys of one service's snapshot repository, in memory only.

    ``credentialsRef`` names one key of the store; its value is the access
    key id and the secret access key joined by the first ``:``, so a
    reference stays one key, as everywhere else (S-012, Snapshots).
    """

    service: ResourceId
    reference: SecretValueReference
    access_key: str = field(repr=False)
    secret_key: str = field(repr=False)


def elasticsearch_snapshot_credentials(
    inventory: PlatformInventory,
) -> tuple[tuple[ResourceId, SecretValueReference], ...]:
    """Return each service's id with its S3 snapshot repository's ``credentialsRef``."""
    return tuple(
        (service.resource_id, service.elasticsearch.snapshot_repository.credentials_ref)
        for service in inventory.services
        if service.elasticsearch is not None
        and service.elasticsearch.snapshot_repository is not None
    )


def elasticsearch_s3_credentials(
    repositories: Iterable[tuple[ResourceId, SecretValueReference]],
    provider: SopsSecretProvider,
) -> tuple[ElasticsearchS3Credentials, ...]:
    """Decrypt the S3 client keys each service's snapshot repository names.

    A missing file or key, or a value that is not ``<access key>:<secret
    key>`` on one line, fails naming the file and the key, never the value,
    before any playbook.
    """
    found: list[ElasticsearchS3Credentials] = []
    for service_id, reference in repositories:
        try:
            value = provider.fetch_value(reference)
        except SecretsError as error:
            message = (
                f"{error.message}; it holds the S3 keys of the snapshotRepository "
                f"of Elasticsearch service {service_id.value}, as "
                "<access key id>:<secret access key>"
            )
            raise SecretsError(error.code, message) from error
        access_key, separator, secret_key = value.partition(":")
        if (
            not separator
            or not access_key
            or not secret_key
            or any(char in value for char in "\r\n")
            or access_key.strip() != access_key
            or secret_key.strip() != secret_key
        ):
            message = (
                f"secret key {reference.key.value} in "
                f"{provider.source_path(reference)} is not "
                "<access key id>:<secret access key> on one line, the form the "
                f"snapshotRepository of Elasticsearch service {service_id.value} "
                "reads"
            )
            raise SecretsError(_ERROR_SOURCE_INVALID, message)
        found.append(
            ElasticsearchS3Credentials(service_id, reference, access_key, secret_key)
        )
    return tuple(found)


@dataclass(frozen=True, slots=True)
class ElasticsearchExistingClusterLogin:
    """The login the join check of an ``existingCluster`` uses, in memory only.

    ``credentialsRef`` names one key of the store; its value is the username
    and the password of an account of the existing cluster with the
    ``monitor`` privilege, joined by the first ``:`` (S-012, #315).
    """

    service: ResourceId
    reference: SecretValueReference
    username: str = field(repr=False)
    password: str = field(repr=False)


def elasticsearch_existing_cluster_credentials(
    inventory: PlatformInventory,
) -> tuple[tuple[ResourceId, SecretValueReference], ...]:
    """Return each service's id with its ``existingCluster.credentialsRef``, if any."""
    return tuple(
        (service.resource_id, service.elasticsearch.existing_cluster.credentials_ref)
        for service in inventory.services
        if service.elasticsearch is not None
        and service.elasticsearch.existing_cluster is not None
        and service.elasticsearch.existing_cluster.credentials_ref is not None
    )


def elasticsearch_existing_cluster_logins(
    references: Iterable[tuple[ResourceId, SecretValueReference]],
    provider: SopsSecretProvider,
) -> tuple[ElasticsearchExistingClusterLogin, ...]:
    """Decrypt the existing-cluster login each service's ``credentialsRef`` names.

    A missing file or key, or a value that is not ``<username>:<password>``
    on one line, fails naming the file and the key, never the value, before
    any playbook.
    """
    found: list[ElasticsearchExistingClusterLogin] = []
    for service_id, reference in references:
        try:
            value = provider.fetch_value(reference)
        except SecretsError as error:
            message = (
                f"{error.message}; it holds the login of the existingCluster of "
                f"Elasticsearch service {service_id.value}, as "
                "<username>:<password> of an account with the monitor privilege"
            )
            raise SecretsError(error.code, message) from error
        username, separator, password = value.partition(":")
        if (
            not separator
            or not username
            or not password
            or any(char in value for char in "\r\n")
            or username.strip() != username
        ):
            message = (
                f"secret key {reference.key.value} in "
                f"{provider.source_path(reference)} is not <username>:<password> "
                "on one line, the form the existingCluster of Elasticsearch "
                f"service {service_id.value} reads"
            )
            raise SecretsError(_ERROR_SOURCE_INVALID, message)
        found.append(
            ElasticsearchExistingClusterLogin(service_id, reference, username, password)
        )
    return tuple(found)


@dataclass(frozen=True, slots=True)
class RabbitmqOwnerPassword:
    """The decrypted password of one RabbitMQ virtual host's owner, in memory.

    Only the controller reads it: the role computes RabbitMQ's salted SHA-256
    hash there with the salt the user already has (D-25), and only that hash
    reaches a node (S-023, D-9).
    """

    service: ResourceId
    vhost: RabbitmqVhostName
    owner: RabbitmqUserName
    reference: SecretValueReference
    value: str = field(repr=False)


def rabbitmq_owner_passwords(
    inventory: PlatformInventory, provider: SopsSecretProvider
) -> tuple[RabbitmqOwnerPassword, ...]:
    """Decrypt the password of every declared virtual host's owner.

    A missing file or key fails naming the file, the key, the owner and the
    service, never a value, before any playbook runs.
    """
    found: list[RabbitmqOwnerPassword] = []
    for service in inventory.services:
        if service.rabbitmq is None:
            continue
        for vhost in service.rabbitmq.vhosts:
            try:
                value = provider.fetch_value(vhost.password_ref)
            except SecretsError as error:
                message = (
                    f"{error.message}; it is the passwordRef of user "
                    f"{vhost.owner.value} of virtual host {vhost.name.value} of "
                    f"RabbitMQ service {service.resource_id.value}"
                )
                raise SecretsError(error.code, message) from error
            found.append(
                RabbitmqOwnerPassword(
                    service=service.resource_id,
                    vhost=vhost.name,
                    owner=vhost.owner,
                    reference=vhost.password_ref,
                    value=value,
                )
            )
    return tuple(found)


@dataclass(frozen=True, slots=True)
class RabbitmqCookie:
    """A RabbitMQ service's generated Erlang cookie, held only in memory.

    Every node keeps it as ``/var/lib/rabbitmq/.erlang.cookie``; it reaches
    no output, inventory or receipt (S-023-6).
    """

    service: ResourceId
    reference: SecretValueReference
    value: str = field(repr=False)


def rabbitmq_cookies(
    inventory: PlatformInventory, provider: SopsSecretProvider
) -> tuple[RabbitmqCookie, ...]:
    """Decrypt the Erlang cookie of every RabbitMQ service.

    ``cloudfall secrets generate`` makes it; one that is missing fails naming
    the file and the key, never a value, before any playbook.
    """
    found: list[RabbitmqCookie] = []
    for service in inventory.services:
        if service.rabbitmq is None:
            continue
        reference = rabbitmq_cookie_reference(service.environment, service.resource_id)
        try:
            value = provider.fetch_value(reference)
        except SecretsError as error:
            message = (
                f"{error.message}; it is the Erlang cookie of RabbitMQ service "
                f"{service.resource_id.value}, which cloudfall secrets generate "
                "makes"
            )
            raise SecretsError(error.code, message) from error
        found.append(RabbitmqCookie(service.resource_id, reference, value))
    return tuple(found)


@dataclass(frozen=True, slots=True)
class KibanaKey:
    """One of a Kibana service's generated encryption keys, held only in memory.

    The role puts it into Kibana's keystore; it reaches no output, inventory,
    ``kibana.yml`` or receipt (S-024-5).
    """

    service: ResourceId
    key: KibanaEncryptionKey
    reference: SecretValueReference
    value: str = field(repr=False)


def kibana_keys(
    inventory: PlatformInventory, provider: SopsSecretProvider
) -> tuple[KibanaKey, ...]:
    """Decrypt the three encryption keys of every Kibana service.

    ``cloudfall secrets generate`` makes them; one that is missing fails
    naming the file and the key, never a value, before any playbook.
    """
    found: list[KibanaKey] = []
    for service in inventory.services:
        if service.kibana is None:
            continue
        for key in KibanaEncryptionKey:
            reference = kibana_key_reference(
                service.environment, service.resource_id, key
            )
            try:
                value = provider.fetch_value(reference)
            except SecretsError as error:
                message = (
                    f"{error.message}; it is the {key.value} of Kibana service "
                    f"{service.resource_id.value}, which cloudfall secrets "
                    "generate makes"
                )
                raise SecretsError(error.code, message) from error
            found.append(KibanaKey(service.resource_id, key, reference, value))
    return tuple(found)


@dataclass(frozen=True, slots=True)
class ClickhouseAccountPassword:
    """A ClickHouse service's generated ``cloudfall`` password, held only in memory.

    Each replica keeps it in its 0600 client configuration and only its
    SHA-256 in ``users.d``; it reaches no output, inventory or receipt
    (S-022-6). A pair's replication password, which each replica presents to
    the other, rides along as ``interserver``, held the same way.
    """

    service: ResourceId
    reference: SecretValueReference
    value: str = field(repr=False)
    interserver: str | None = field(default=None, repr=False)


def clickhouse_account_passwords(
    inventory: PlatformInventory, provider: SopsSecretProvider
) -> tuple[ClickhouseAccountPassword, ...]:
    """Decrypt the ``cloudfall`` password of every ClickHouse service.

    A pair's replication password comes with it. ``cloudfall secrets
    generate`` makes both; one that is missing fails naming the file and the
    key, never a value, before any playbook.
    """
    found: list[ClickhouseAccountPassword] = []
    for service in inventory.services:
        if service.clickhouse is None:
            continue
        reference = clickhouse_password_reference(
            service.environment, service.resource_id
        )
        value = _clickhouse_secret(provider, reference, "cloudfall password", service)
        interserver = (
            _clickhouse_secret(
                provider,
                clickhouse_interserver_reference(
                    service.environment, service.resource_id
                ),
                "replication password",
                service,
            )
            if len(service.clickhouse.replicas) > 1
            else None
        )
        found.append(
            ClickhouseAccountPassword(
                service.resource_id, reference, value, interserver
            )
        )
    return tuple(found)


def _clickhouse_secret(
    provider: SopsSecretProvider,
    reference: SecretValueReference,
    description: str,
    service: ServiceInventory,
) -> str:
    try:
        return provider.fetch_value(reference)
    except SecretsError as error:
        message = (
            f"{error.message}; it is the {description} of ClickHouse service "
            f"{service.resource_id.value}, which cloudfall secrets generate makes"
        )
        raise SecretsError(error.code, message) from error


@dataclass(frozen=True, slots=True)
class ClickhouseOwnerPassword:
    """The decrypted password of one ClickHouse database's owner, in memory only.

    Only its salted SHA-256 hash, computed on the controller, is staged for
    the role; the password itself never leaves the controller (S-022, D-9).
    """

    service: ResourceId
    database: ClickhouseDatabaseName
    owner: ClickhouseUserName
    reference: SecretValueReference
    value: str = field(repr=False)

    def hash_and_salt(self, salt_key: str) -> tuple[str, str]:
        """Return the hash ClickHouse stores and its salt, the server's only form."""
        salt = owner_salt(salt_key, self.service.value, self.owner.value)
        return sha256_password_hash(self.value, salt), salt


def clickhouse_owner_passwords(
    inventory: PlatformInventory, provider: SopsSecretProvider
) -> tuple[ClickhouseOwnerPassword, ...]:
    """Decrypt the password of every declared ClickHouse database's owner.

    A missing file or key fails naming the file, the key, the owner and the
    service, never a value, before any playbook runs.
    """
    found: list[ClickhouseOwnerPassword] = []
    for service in inventory.services:
        if service.clickhouse is None:
            continue
        for database in service.clickhouse.databases:
            try:
                value = provider.fetch_value(database.password_ref)
            except SecretsError as error:
                message = (
                    f"{error.message}; it is the passwordRef of user "
                    f"{database.owner.value} of database {database.name.value} of "
                    f"ClickHouse service {service.resource_id.value}"
                )
                raise SecretsError(error.code, message) from error
            found.append(
                ClickhouseOwnerPassword(
                    service=service.resource_id,
                    database=database.name,
                    owner=database.owner,
                    reference=database.password_ref,
                    value=value,
                )
            )
    return tuple(found)


PASSWORD_FILES_VARIABLE = "cloudfall_services_password_files"  # noqa: S105 - a name
"""The ``services.yml`` variable mapping service, then owner, to a staged file."""
ELASTICSEARCH_FILES_VARIABLE = "cloudfall_services_elasticsearch_files"
"""The ``services.yml`` variable mapping an Elasticsearch service to its staged files.

Each service maps ``cloudfallPassword`` (the password the node keeps in its
0600 file), ``cloudfallHash`` and ``elasticHash`` (bcrypt hashes only), and,
with an S3 ``snapshotRepository``, ``s3AccessKey`` and ``s3SecretKey`` (the
client keys every node puts in its keystore), with an ``existingCluster``
``credentialsRef``, ``existingUsername`` and ``existingPassword`` (the login
the join check uses, read on the controller only), and, when it declares
users, ``users``: each user's name to its bcrypt hash file.
"""
MARIADB_REPLICATION_FILES_VARIABLE = "cloudfall_services_mariadb_replication_files"
"""The ``services.yml`` variable mapping a MariaDB service to its replication file.

A primary maps ``hash``, the ``mysql_native_password`` hash of its
``cloudfall_repl`` password; each of its replicas maps ``password``, that
password, which the role copies 0600 for the run only (S-019, D-9). A
replica of an outside source maps ``sourceUser`` and ``sourcePassword``, the
login ``credentialsRef`` names, and with ``caCertificateFile``, ``sourceCa``.
"""
MARIADB_FILES_VARIABLE = "cloudfall_services_mariadb_files"
"""The ``services.yml`` variable mapping a MariaDB service, then owner, to a hash file.

Each file holds the hash the owner's ``authentication`` plugin stores, never
the password (S-019, D-9).
"""


RABBITMQ_FILES_VARIABLE = "cloudfall_services_rabbitmq_files"
"""The ``services.yml`` variable mapping a RabbitMQ service to its staged files.

Each service maps ``cookie``, the Erlang cookie every node keeps, and
``owners``: each owner's name to its password, which only the controller
reads to compute the hash a node receives (S-023, D-9, D-25).
"""
KIBANA_FILES_VARIABLE = "cloudfall_services_kibana_files"
"""The ``services.yml`` variable mapping a Kibana service to its staged keys.

Each service maps ``securityKey``, ``savedObjectsKey`` and ``reportingKey``,
the three encryption keys its server puts into Kibana's keystore (S-024).
"""
CLICKHOUSE_FILES_VARIABLE = "cloudfall_services_clickhouse_files"
"""The ``services.yml`` variable mapping a ClickHouse service to its staged files.

Each service maps ``cloudfallPassword``, the password each replica keeps in
its 0600 client configuration, and ``owners``: each owner's name to a file
holding ``<hash>:<salt>``, the salted SHA-256 ClickHouse stores, never the
password (S-022, D-9). A pair also maps ``interserverPassword``, the
replication password each replica keeps in its 0640 settings file.
"""


@contextmanager
def staged_password_files(  # noqa: PLR0913 - one staging dir for every kind.
    passwords: tuple[OwnedRolePassword, ...],
    *,
    accounts: tuple[ElasticsearchAccountPassword, ...] = (),
    s3: tuple[ElasticsearchS3Credentials, ...] = (),
    users: tuple[ElasticsearchUserPassword, ...] = (),
    existing: tuple[ElasticsearchExistingClusterLogin, ...] = (),
    mariadb: tuple[MariadbOwnerPassword, ...] = (),
    replication: tuple[MariadbReplicationPassword, ...] = (),
    sources: tuple[MariadbSourceLogin, ...] = (),
    rabbitmq: tuple[RabbitmqOwnerPassword, ...] = (),
    cookies: tuple[RabbitmqCookie, ...] = (),
    kibana: tuple[KibanaKey, ...] = (),
    clickhouse: tuple[ClickhouseOwnerPassword, ...] = (),
    clickhouse_accounts: tuple[ClickhouseAccountPassword, ...] = (),
) -> Iterator[dict[str, object]]:
    """Write each password's server form to a 0600 file, then remove it.

    The files sit in a private temp dir. An owner role's file holds its
    password, which only the controller reads: the role computes its SCRAM
    verifier there with the salt the role already has (D-25), and only the
    verifier reaches the host (D-9); an Elasticsearch account's files hold
    its bcrypt hash, and for ``cloudfall`` also the password the spec puts in
    a 0600 file on each node; an S3 snapshot repository's two files hold the
    client keys the keystore of each node takes; an existing cluster's login
    is two files the join check reads on the controller, never copied to a
    node; a declared user's file holds its bcrypt hash alone; a MariaDB
    owner's file holds the hash its plugin stores, never the password; a
    MariaDB primary's replication file holds the hash of its ``cloudfall_repl``
    password, and each of its replicas' that password; a replica of an
    outside source has its source's username, password and CA in three
    files. A RabbitMQ service has its Erlang cookie and each owner's
    password, which the role reads on the controller to compute its hash.
    A Kibana service has its three encryption keys, which its server's
    keystore takes. A ClickHouse service has its ``cloudfall`` password,
    which each replica keeps, and each owner's salted SHA-256 hash with its
    salt, never the owner's password. Yields the extra vars ``services.yml``
    reads: the controller paths only, so neither crosses a command line, the
    inventory, or the project. Nothing to stage yields no variable, leaving
    the run as it was.
    """
    if not any(
        (
            passwords,
            accounts,
            s3,
            users,
            existing,
            mariadb,
            replication,
            sources,
            rabbitmq,
            cookies,
            kibana,
            clickhouse,
            clickhouse_accounts,
        )
    ):
        yield {}
        return
    with tempfile.TemporaryDirectory(prefix="cloudfall-passwords-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        files = _stage_owned_roles(root, passwords)
        extra_vars: dict[str, object] = {}
        if files:
            extra_vars[PASSWORD_FILES_VARIABLE] = files
        if accounts or s3:
            extra_vars[ELASTICSEARCH_FILES_VARIABLE] = _stage_accounts(
                root / "elasticsearch", accounts, s3, users, existing
            )
        elif users or existing:
            message = (
                "declared Elasticsearch users and existing-cluster logins need "
                "their service's accounts"
            )
            raise ValueError(message)
        if mariadb:
            extra_vars[MARIADB_FILES_VARIABLE] = _stage_mariadb(
                root / "mariadb", mariadb
            )
        if replication or sources:
            extra_vars[MARIADB_REPLICATION_FILES_VARIABLE] = _stage_replication(
                root / "mariadb-replication", replication, sources
            )
        if rabbitmq or cookies:
            extra_vars[RABBITMQ_FILES_VARIABLE] = _stage_rabbitmq(
                root / "rabbitmq", rabbitmq, cookies
            )
        if kibana:
            extra_vars[KIBANA_FILES_VARIABLE] = _stage_kibana(
                root / "kibana", kibana
            )
        if clickhouse or clickhouse_accounts:
            extra_vars[CLICKHOUSE_FILES_VARIABLE] = _stage_clickhouse(
                root / "clickhouse", clickhouse, clickhouse_accounts
            )
        yield extra_vars


def _stage_owned_roles(
    root: Path, passwords: tuple[OwnedRolePassword, ...]
) -> dict[str, dict[str, str]]:
    files: dict[str, dict[str, str]] = {}
    for password in passwords:
        path = root / f"{password.service.value}-{password.owner.value}"
        _write_private(path, password.value)
        files.setdefault(password.service.value, {})[password.owner.value] = str(path)
    return files


def _stage_replication(
    root: Path,
    passwords: tuple[MariadbReplicationPassword, ...],
    sources: tuple[MariadbSourceLogin, ...],
) -> dict[str, dict[str, str]]:
    root.mkdir(mode=0o700)
    staged: dict[str, dict[str, str]] = {}
    for login in sources:
        service = login.service.value
        files = {
            "sourceUser": root / f"{service}.source-user",
            "sourcePassword": root / f"{service}.source-password",
        }
        _write_private(files["sourceUser"], login.username)
        _write_private(files["sourcePassword"], login.password)
        if login.ca_certificate is not None:
            files["sourceCa"] = root / f"{service}.source-ca.pem"
            _write_private(files["sourceCa"], login.ca_certificate)
        staged[service] = {key: str(path) for key, path in files.items()}
    for password in passwords:
        primary = password.pair.primary.value
        hashed = root / f"{primary}.hash"
        _write_private(hashed, password.password_hash)
        staged[primary] = {"hash": str(hashed)}
        if password.pair.replicas:
            plain = root / f"{primary}.password"
            _write_private(plain, password.value)
            for replica in password.pair.replicas:
                staged[replica.value] = {"password": str(plain)}
    return staged


def _stage_rabbitmq(
    root: Path,
    owners: tuple[RabbitmqOwnerPassword, ...],
    cookies: tuple[RabbitmqCookie, ...],
) -> dict[str, dict[str, object]]:
    root.mkdir(mode=0o700)
    staged: dict[str, dict[str, object]] = {}
    for cookie in cookies:
        path = root / f"{cookie.service.value}.cookie"
        _write_private(path, cookie.value)
        staged[cookie.service.value] = {"cookie": str(path), "owners": {}}
    for owner in owners:
        if owner.service.value not in staged:
            message = (
                f"owner {owner.owner.value} of RabbitMQ service "
                f"{owner.service.value} has no Erlang cookie staged"
            )
            raise ValueError(message)
        path = root / f"{owner.service.value}-{owner.owner.value}.password"
        _write_private(path, owner.value)
        files = cast("dict[str, str]", staged[owner.service.value]["owners"])
        files[owner.owner.value] = str(path)
    return staged


def _stage_kibana(
    root: Path, keys: tuple[KibanaKey, ...]
) -> dict[str, dict[str, str]]:
    root.mkdir(mode=0o700)
    staged: dict[str, dict[str, str]] = {}
    for key in keys:
        path = root / f"{key.service.value}-{key.key.staged_name}"
        _write_private(path, key.value)
        staged.setdefault(key.service.value, {})[key.key.staged_name] = str(path)
    return staged


def _stage_clickhouse(
    root: Path,
    owners: tuple[ClickhouseOwnerPassword, ...],
    accounts: tuple[ClickhouseAccountPassword, ...],
) -> dict[str, dict[str, object]]:
    root.mkdir(mode=0o700)
    staged: dict[str, dict[str, object]] = {}
    salt_keys: dict[ResourceId, str] = {}
    for account in accounts:
        path = root / f"{account.service.value}-cloudfall.password"
        _write_private(path, account.value)
        staged[account.service.value] = {"cloudfallPassword": str(path), "owners": {}}
        salt_keys[account.service] = account.value
        if account.interserver is not None:
            interserver = root / f"{account.service.value}-interserver.password"
            _write_private(interserver, account.interserver)
            staged[account.service.value]["interserverPassword"] = str(interserver)
    for owner in owners:
        salt_key = salt_keys.get(owner.service)
        if salt_key is None:
            message = (
                f"owner {owner.owner.value} of ClickHouse service "
                f"{owner.service.value} has no cloudfall password staged"
            )
            raise ValueError(message)
        hashed, salt = owner.hash_and_salt(salt_key)
        path = root / f"{owner.service.value}-{owner.owner.value}.sha256"
        _write_private(path, f"{hashed}:{salt}")
        files = cast("dict[str, str]", staged[owner.service.value]["owners"])
        files[owner.owner.value] = str(path)
    return staged


def _stage_mariadb(
    root: Path, owners: tuple[MariadbOwnerPassword, ...]
) -> dict[str, dict[str, str]]:
    root.mkdir(mode=0o700)
    staged: dict[str, dict[str, str]] = {}
    for owner in owners:
        path = root / f"{owner.service.value}-{owner.owner.value}.hash"
        _write_private(path, owner.password_hash)
        staged.setdefault(owner.service.value, {})[owner.owner.value] = str(path)
    return staged


def _stage_accounts(
    root: Path,
    accounts: tuple[ElasticsearchAccountPassword, ...],
    s3: tuple[ElasticsearchS3Credentials, ...],
    users: tuple[ElasticsearchUserPassword, ...],
    existing: tuple[ElasticsearchExistingClusterLogin, ...],
) -> dict[str, dict[str, object]]:
    root.mkdir(mode=0o700)
    staged: dict[str, dict[str, object]] = {}
    salt_keys: dict[ResourceId, str] = {}
    for account in accounts:
        service = staged.setdefault(account.service.value, {})
        prefix = f"{account.service.value}-{account.account.value}"
        hashed = root / f"{prefix}.bcrypt"
        _write_private(hashed, account.bcrypt_hash)
        service[f"{account.account.value}Hash"] = str(hashed)
        if account.account is ElasticsearchAccount.CLOUDFALL:
            plain = root / f"{prefix}.password"
            _write_private(plain, account.value)
            service["cloudfallPassword"] = str(plain)
            salt_keys[account.service] = account.value
    for credentials in s3:
        service = staged.setdefault(credentials.service.value, {})
        prefix = f"{credentials.service.value}-s3"
        for name, suffix, value in (
            ("s3AccessKey", "access", credentials.access_key),
            ("s3SecretKey", "secret", credentials.secret_key),
        ):
            path = root / f"{prefix}.{suffix}"
            _write_private(path, value)
            service[name] = str(path)
    for login in existing:
        if login.service not in salt_keys:
            message = (
                f"the existingCluster login of Elasticsearch service "
                f"{login.service.value} has no cloudfall account staged"
            )
            raise ValueError(message)
        service = staged[login.service.value]
        prefix = f"{login.service.value}-existing"
        for name, suffix, value in (
            ("existingUsername", "username", login.username),
            ("existingPassword", "password", login.password),
        ):
            path = root / f"{prefix}.{suffix}"
            _write_private(path, value)
            service[name] = str(path)
    for user in users:
        salt_key = salt_keys.get(user.service)
        if salt_key is None:
            message = (
                f"user {user.user.value} of Elasticsearch service "
                f"{user.service.value} has no cloudfall account staged"
            )
            raise ValueError(message)
        hashed = root / f"{user.service.value}-user-{user.user.value}.bcrypt"
        _write_private(hashed, user.bcrypt_hash(salt_key))
        files = cast(
            "dict[str, str]",
            staged[user.service.value].setdefault("users", {}),
        )
        files[user.user.value] = str(hashed)
    return staged


def _write_private(path: Path, content: str) -> None:
    """Create ``path`` 0600 and write ``content``; an existing file fails."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _FILE_MODE)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)


def render_environment(
    context: EngineContext,
    component_id: ResourceId,
    provider: SopsSecretProvider,
    output_path: Path,
    receipt_directory: Path | None = None,
) -> dict[str, object]:
    """Resolve a component's references into one 0600 environment file."""
    state = validate_config(context.project_directory, context.schema_directory)
    inventory = PlatformInventory.from_state(state)
    component = _declared_component(inventory, component_id)
    application = next(
        application
        for application in inventory.applications
        if application.resource_id == component.application_id
    )
    references = (*application.secret_refs, *component.secret_refs)
    declared = dict(component.environment)
    merged: dict[str, str] = dict(declared)
    for reference in references:
        for key, value in provider.fetch(reference):
            if key in declared:
                message = (
                    f"{key} is declared in the component's non-secret "
                    "environment and also provided by the secret source "
                    f"{provider.source_path(reference)}; a key must live "
                    "in exactly one place"
                )
                raise SecretsError(_ERROR_KEY_CONFLICT, message)
            merged[key] = value
    content = "".join(f"{key}={value}\n" for key, value in merged.items())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(
        output_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, _FILE_MODE
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)
    output_path.chmod(_FILE_MODE)
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    envelope: dict[str, object] = {
        "status": "ok",
        "component": component_id.value,
        "environmentFile": str(output_path),
        "sha256": digest,
        "keys": sorted(merged),
        "declaredKeys": sorted(declared),
        "references": [reference.as_dict() for reference in references],
    }
    if receipt_directory is not None:
        envelope["receipt"] = str(
            _write_receipt(
                context, component_id, digest, sorted(merged),
                receipt_directory,
            )
        )
    return envelope


def _write_receipt(
    context: EngineContext,
    component_id: ResourceId,
    digest: str,
    keys: list[str],
    receipt_directory: Path,
) -> Path:
    document: dict[str, object] = {
        "apiVersion": "cloudfall/v1",
        "kind": "EnvironmentReceipt",
        "metadata": {
            "id": component_id.value,
            "description": "Rendered environment receipt",
        },
        "spec": {
            "component": component_id.value,
            "sha256": digest,
            "renderedAt": datetime.now(UTC).isoformat(timespec="seconds"),
            "keys": keys,
        },
    }
    SchemaCatalog(context.schema_directory).validate_named(
        _RECEIPT_SCHEMA, document
    )
    receipt_directory.mkdir(parents=True, exist_ok=True)
    path = receipt_directory / f"{component_id.value}.json"
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def load_environment_receipts(
    receipt_directory: Path, schema_directory: Path
) -> dict[str, str]:
    """Load rendered-environment hashes by component id."""
    if not receipt_directory.is_dir():
        return {}
    catalog = SchemaCatalog(schema_directory)
    hashes: dict[str, str] = {}
    for path in sorted(receipt_directory.glob("*.json")):
        document = cast(
            "dict[str, object]",
            json.loads(path.read_text(encoding="utf-8")),
        )
        catalog.validate_named(_RECEIPT_SCHEMA, document)
        spec = cast("dict[str, object]", document["spec"])
        hashes[cast("str", spec["component"])] = cast("str", spec["sha256"])
    return hashes


def _declared_component(
    inventory: PlatformInventory, component_id: ResourceId
) -> ComponentInventory:
    component = next(
        (
            candidate
            for candidate in inventory.components
            if candidate.resource_id == component_id
        ),
        None,
    )
    if component is None:
        message = f"declared component does not exist: {component_id.value}"
        raise SecretsError(_ERROR_COMPONENT_UNKNOWN, message)
    return component


def sops_decrypt(source: Path) -> str:
    """Decrypt one sops file outside a command; commands go through ``ctx.run``."""
    binary = shutil.which("sops")
    if binary is None:
        message = (
            "the sops binary is not installed; install sops and age, and "
            "set SOPS_AGE_KEY_FILE to your age key"
        )
        raise SecretsError(ERROR_SOPS_MISSING, message)
    completed = subprocess.run(  # noqa: S603 - fixed binary, declared file
        [binary, "--decrypt", str(source)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        message = (
            f"sops could not decrypt {source}: "
            f"{completed.stderr.strip()[:300]}"
        )
        raise SecretsError(ERROR_DECRYPT_FAILED, message)
    return completed.stdout


def parse_dotenv(text: str, source: Path) -> tuple[tuple[str, str], ...]:
    """Parse ``KEY=VALUE`` lines in order, skipping blanks and comments."""
    pairs: list[tuple[str, str]] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not _KEY_PATTERN.fullmatch(key):
            message = (
                f"{source} line {line_number} is not a KEY=VALUE entry"
            )
            raise SecretsError(_ERROR_SOURCE_INVALID, message)
        pairs.append((key, value))
    return tuple(pairs)
