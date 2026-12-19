"""The gate and the record: what an agent proposed and who let it.

An operation from the catalog is not run because an agent decided to run
it. A `read` operation runs freely; a `mutating` one runs in check mode
first, and what the diff showed is recorded before anyone approves; a
`destructive` one always waits for a human. The gate lives here rather
than in the agent's instructions, because an agent can be talked out of
its instructions and cannot be talked out of a process.

What the record holds is the point of the product. A job history says a
job ran and a client's tool log says a tool was called. This says which
operation was proposed against which targets, which fleet evidence it was
based on, what check mode reported before anything changed, who approved
it, and what came of it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import signal
import subprocess
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, cast

from jsonschema.exceptions import ValidationError

from cloudfall import record_files
from cloudfall.ansible_api import callback_plugin_path
from cloudfall.ansible_data import as_ansible_data
from cloudfall.catalog import RiskLevel, TargetScope
from cloudfall.domain import ResourceId
from cloudfall.playbook_invocation import PlaybookCommand, find_ansible_playbook
from cloudfall.project import OUTPUT_DIRECTORY, RUNTIME_DIRECTORY
from cloudfall.proposal_binding import (
    Binding,
    BindingError,
    BoundProject,
    bind,
    changes,
    file_sha256,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from cloudfall.catalog import Operation
    from cloudfall.validation import SchemaCatalog

type CheckRunner = Callable[[Sequence[str], Mapping[str, str], Path], int]
"""Runs one check-mode invocation and returns its exit code."""

API_VERSION = "cloudfall/v1"
DECISION_KIND = "OperationDecision"
DECISION_SCHEMA = "operation-decision.schema.json"
DECISION_SCHEMAS: Mapping[str, str] = MappingProxyType({API_VERSION: DECISION_SCHEMA})
"""The schema a record is read with, by its ``apiVersion``: a v2 sits beside v1."""
DECISION_DIRECTORY = "decisions"
"""Where decision records land inside the repository.

Beside the operations rather than under ``tmp/``: the record is what the
team keeps, and the runtime directory is what they throw away. Commit the
records. The check diff and the run logs are raw Ansible output, which may
print a secret a task renders without ``no_log``, so they are kept under
``DECISION_OUTPUT_DIRECTORY`` instead and the record names each file with
its sha256 and size (D-24).
"""

DECISION_OUTPUT_DIRECTORY = (
    f"{RUNTIME_DIRECTORY}/{OUTPUT_DIRECTORY}/{DECISION_DIRECTORY}"
)
"""Where the default store's raw diffs and run logs are kept, uncommitted."""

_RAW_FILE_MODE = 0o600
"""Raw output may hold a secret, so only its owner reads it."""
_RAW_DIRECTORY_MODE = 0o700
"""Nor does anyone else list the folder it is kept in."""

_HOST_STATS_DIRECTORY = "host-stats"
HOST_STATS_CALLBACK = "cloudfall_host_stats"
"""The callback that leaves each host's recap counts; see cloudfall.callback_plugins."""

HOST_STATS_VARIABLE = "CLOUDFALL_HOST_STATS_DIR"
"""Where that callback writes one JSON file per host."""

_CALLBACK_PLUGIN_DIRECTORY = Path(__file__).parent / "callback_plugins"
_DIFF_SUFFIX = ".diff"
_RESERVATION_SUFFIX = ".reserved"
_ANSIBLE_CONFIG_FILE = "ansible.cfg"
CHECK_TIMEOUT_SECONDS = 1800
APPROVED_RUN_TIMEOUT_SECONDS = 21600
"""How long an approved run, or its verify step, may take before it is stopped.

A rolling upgrade or a data move can outlast a check, so the limit is its
own: six hours, where check mode keeps ``CHECK_TIMEOUT_SECONDS`` (#359).
"""
_STOP_GRACE_SECONDS = 30
"""How long a stopped run's process group has to exit before it is killed."""
_CHANGED_KEY = "changed"
_OK_KEY = "ok"
_ERROR_HOST_STATS_INVALID = "decision_host_stats_invalid"

_ERROR_ANSIBLE_MISSING = "decision_ansible_missing"
_ERROR_TARGET_REQUIRED = "decision_target_required"
_ERROR_TARGET_UNEXPECTED = "decision_target_unexpected"
_ERROR_INPUT_UNKNOWN = "decision_input_unknown"
_ERROR_INPUT_MISSING = "decision_input_missing"
_ERROR_INPUT_TYPE = "decision_input_type"
_ERROR_DECISION_EXISTS = "decision_exists"
ERROR_DECISION_MISSING = "decision_missing"
_ERROR_NOT_PROPOSED = "decision_not_proposed"
ERROR_DECISION_REPLAYED = "decision_replayed"
ERROR_DECISION_INTERRUPTED = "decision_run_interrupted"
ERROR_BINDING_CHANGED = "decision_binding_changed"
"""What a proposal was checked against changed, or its record binds nothing."""
ERROR_DIFF_MISSING = "decision_diff_missing"
"""The raw diff a record cites is not on this machine, so nobody could read it."""
ERROR_NOT_RUNNING = "decision_not_running"
ERROR_CONFIRMER_INVALID = "record_confirmer_invalid"
_CONFIRMER_MAX_LENGTH = 128
"""``confirmedBy`` ``maxLength`` in the decision and proposal schemas."""
_ERROR_APPROVER_UNKNOWN = "decision_approver_unknown"
_ERROR_CHANNEL_UNKNOWN = "decision_approval_channel_unknown"
ERROR_RECORD_INVALID = "decision_record_invalid"
ERROR_OBSERVATION_INVALID = "decision_observation_invalid"


class DecisionError(RuntimeError):
    """Fail-fast gate or record error with a stable machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        """Record the failure code and human-readable detail."""
        self.code = code
        self.detail = message
        super().__init__(f"{code}: {message}")

    def as_dict(self) -> dict[str, object]:
        """Serialize the error envelope for system boundaries."""
        return {
            "status": "error",
            "error": {"code": self.code, "message": self.detail},
        }


class RunTimedOutError(RuntimeError):
    """A run reached its time limit and was stopped; its log keeps what it printed."""

    def __init__(self, seconds: int, exit_code: int) -> None:
        """Record the limit it reached and the exit code its stop left."""
        self.seconds = seconds
        self.exit_code = exit_code
        super().__init__(f"the run timed out after {seconds}s and was stopped")


class Requirement(StrEnum):
    """What the gate requires before an operation may change the fleet."""

    RUNS_FREELY = "runs-freely"
    """A read operation: nothing to gate."""

    CHECK_THEN_APPROVE = "check-then-approve"
    """Check mode first, the diff recorded, then an approval."""

    HUMAN_REQUIRED = "human-required"
    """A destructive operation: only a person may let it through."""


class DecisionStatus(StrEnum):
    """Where one decision stands."""

    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    VERIFIED = "verified"
    FAILED = "failed"
    RAN = "ran"
    """A read operation: it ran when it was proposed; nothing waits on it."""

    SUPERSEDED = "superseded"
    """A newer proposal of the same operation, targets and inputs replaced it."""

    RUNNING = "running"
    """Approved, and its run started; no outcome is recorded yet.

    Recorded before the first playbook starts, so a run whose process ended
    before it recorded an outcome stays ``running``: it was interrupted, and
    it is never approved again.
    """

    INTERRUPTED = "interrupted"
    """A ``running`` record a person closed once they confirmed its run is dead.

    No outcome was recorded, so what the run changed is unknown; the record
    names who confirmed it and when.
    """


def gate(risk: RiskLevel) -> tuple[Requirement, str]:
    """Return what the risk level requires, and why, for the record.

    The table is the design's: a read runs freely, a mutating operation
    needs check mode and an approval, and a destructive one needs a human
    whatever any policy says.
    """
    if risk is RiskLevel.READ:
        return (
            Requirement.RUNS_FREELY,
            "a read operation changes nothing, so nothing gates it",
        )
    if risk is RiskLevel.MUTATING:
        return (
            Requirement.CHECK_THEN_APPROVE,
            (
                "a mutating operation runs in check mode first and waits for an "
                "approval of the recorded diff"
            ),
        )
    return (
        Requirement.HUMAN_REQUIRED,
        (
            "a destructive operation cannot be undone, so only a person may "
            "let it through"
        ),
    )


@dataclass(frozen=True, slots=True)
class Targets:
    """What one proposed run is aimed at."""

    scope: TargetScope
    pattern: str | None = None

    def as_dict(self) -> dict[str, object]:
        """Serialize the targets for the record."""
        result: dict[str, object] = {"scope": self.scope.value}
        if self.pattern is not None:
            result["pattern"] = self.pattern
        return result


@dataclass(frozen=True, slots=True)
class DiffArtifact:
    """The check-mode diff a human reads, cited by content."""

    path: Path
    sha256: str
    size: int

    def as_dict(self) -> dict[str, object]:
        """Serialize the artifact reference for the record."""
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "bytes": self.size,
        }


@dataclass(frozen=True, slots=True)
class CheckPreview:
    """What check mode reported before anything changed."""

    exit_code: int
    changed: tuple[str, ...]
    unchanged: tuple[str, ...]
    diff: DiffArtifact

    def as_dict(self) -> dict[str, object]:
        """Serialize the preview for the record."""
        return {
            "exitCode": self.exit_code,
            "changed": list(self.changed),
            "unchanged": list(self.unchanged),
            "diff": self.diff.as_dict(),
        }


@dataclass(frozen=True, slots=True)
class RunRecord:
    """What one real run did, kept beside what check mode predicted."""

    ran_at: str
    exit_code: int
    changed: tuple[str, ...]
    unchanged: tuple[str, ...]
    log: DiffArtifact
    timed_out_after: int | None = field(default=None, compare=False)
    """The limit, in seconds, a stopped run reached; the verdict keeps it, not this."""

    def as_dict(self) -> dict[str, object]:
        """Serialize the run for the record."""
        return {
            "ranAt": self.ran_at,
            "exitCode": self.exit_code,
            "changed": list(self.changed),
            "unchanged": list(self.unchanged),
            "log": self.log.as_dict(),
        }


@dataclass(frozen=True, slots=True)
class Basis:
    """The fleet evidence a proposal was made against."""

    observations: Path
    observed_at: Mapping[str, str]

    def as_dict(self) -> dict[str, object]:
        """Serialize the basis for the record."""
        return {
            "observations": str(self.observations),
            "observedAt": dict(sorted(self.observed_at.items())),
        }


@dataclass(frozen=True, slots=True)
class Staleness:
    """Which hosts a proposal's basis names have been observed again since.

    Worked out when the record is read and never stored: the record stays
    what it was when the proposal was made, and the observations say what
    has happened since.
    """

    newer: Mapping[str, str]
    """Each stale host and the later ``observedAt`` its observation file holds."""

    @property
    def stale(self) -> bool:
        """Return whether any host the basis names was observed again since."""
        return bool(self.newer)

    def as_dict(self) -> dict[str, object]:
        """Serialize the staleness beside a decision at system boundaries."""
        result: dict[str, object] = {"stale": self.stale}
        if self.stale:
            result["staleHosts"] = sorted(self.newer)
        return result


@dataclass(frozen=True, slots=True)
class ObservationClock:
    """When each host was last observed, read from the folders bases name.

    A relative basis folder is the repository's, as ``propose`` records it.
    Each folder is read once, however many decisions cite it.
    """

    repository: Path
    _folders: dict[Path, dict[str, tuple[str, Path]]] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    def staleness(self, decision: Decision) -> Staleness | None:
        """Return whether one decision is stale; None when it is not ``proposed``.

        Only an open proposal can be stale: every other status is final.
        A host the basis names whose observation file is gone does not count.
        """
        if decision.status is not DecisionStatus.PROPOSED:
            return None
        if not decision.basis.observed_at:
            return Staleness(newer={})
        latest = self._latest(decision.basis.observations)
        newer: dict[str, str] = {}
        for host, recorded in sorted(decision.basis.observed_at.items()):
            current = latest.get(host)
            if current is None:
                continue
            observed, path = current
            then = _observation_moment(recorded, f"decision {decision.decision_id}")
            if _observation_moment(observed, str(path)) > then:
                newer[host] = observed
        return Staleness(newer=newer)

    def _latest(self, observations: Path) -> dict[str, tuple[str, Path]]:
        folder = (
            observations
            if observations.is_absolute()
            else self.repository / observations
        )
        cached = self._folders.get(folder)
        if cached is not None:
            return cached
        latest: dict[str, tuple[str, Path]] = {}
        if folder.exists() and not folder.is_dir():
            message = f"basis observations are not a folder: {folder}"
            raise DecisionError(ERROR_OBSERVATION_INVALID, message)
        if folder.is_dir():
            for path in sorted(folder.glob("*.json")):
                observed = _observed_at(path)
                if observed is not None:
                    latest[path.stem] = (observed, path)
        self._folders[folder] = latest
        return latest


def _observed_at(path: Path) -> str | None:
    """Return the ``spec.observedAt`` one observation file holds, as written."""
    try:
        document = cast("object", json.loads(path.read_text(encoding="utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        message = f"observation file is not valid JSON: {path}: {error}"
        raise DecisionError(ERROR_OBSERVATION_INVALID, message) from error
    if not isinstance(document, dict):
        return None
    spec = document.get("spec")
    if isinstance(spec, dict) and isinstance(spec.get("observedAt"), str):
        return str(spec["observedAt"])
    return None


def _observation_moment(value: str, source: str) -> datetime:
    """Parse an observation time; a naive one is UTC, as the record writes it."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        message = f"observation time is not ISO 8601: {source}: {value!r}"
        raise DecisionError(ERROR_OBSERVATION_INVALID, message) from error
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


class ApprovalChannel(StrEnum):
    """How an approval reached the record.

    A person typing the decision id back at a terminal is the only channel
    an approval is given through. A record written before the channel was
    recorded says nothing about it, and reads as unknown.
    """

    TERMINAL = "terminal"
    """A person typed the decision id at a terminal."""

    UNKNOWN = "unknown"
    """The record predates the channel; it cannot say how the approval came."""

    @classmethod
    def from_record(cls, value: object) -> ApprovalChannel:
        """Read the channel a record names; a record that names none is unknown."""
        if value is None:
            return cls.UNKNOWN
        return cls(str(value))


@dataclass(frozen=True, slots=True)
class Approval:
    """Who let one operation through, when, and how it arrived."""

    approver: str
    approved_at: str
    via: ApprovalChannel

    def as_dict(self) -> dict[str, object]:
        """Serialize the approval for the record."""
        return {
            "approver": self.approver,
            "approvedAt": self.approved_at,
            "via": self.via.value,
        }


@dataclass(frozen=True, slots=True)
class Interruption:
    """Who confirmed a started run is dead, and when; it closes a ``running`` record.

    Shared by decision records and operator proposal receipts.
    """

    confirmed_by: str
    confirmed_at: str

    def __post_init__(self) -> None:
        """Refuse a blank, overlong or unprintable name."""
        if not self.confirmed_by.strip():
            message = "an interruption records who confirmed it; pass --by or set USER"
            raise DecisionError(ERROR_CONFIRMER_INVALID, message)
        if len(self.confirmed_by) > _CONFIRMER_MAX_LENGTH:
            message = (
                f"the name of who confirmed it is longer than "
                f"{_CONFIRMER_MAX_LENGTH} characters"
            )
            raise DecisionError(ERROR_CONFIRMER_INVALID, message)
        # The record is read back in a terminal: a newline or an escape
        # sequence could forge or hide a line there.
        if not self.confirmed_by.isprintable():
            message = (
                f"the name of who confirmed it has a control character: "
                f"{self.confirmed_by!r}"
            )
            raise DecisionError(ERROR_CONFIRMER_INVALID, message)

    def as_dict(self) -> dict[str, object]:
        """Serialize the interruption for the record."""
        return {"confirmedBy": self.confirmed_by, "confirmedAt": self.confirmed_at}

    @classmethod
    def from_record(cls, value: object) -> Interruption | None:
        """Read the interruption a record holds; None when it holds none."""
        if not isinstance(value, dict):
            return None
        record = cast("Mapping[str, object]", value)
        return cls(
            confirmed_by=str(record["confirmedBy"]),
            confirmed_at=str(record["confirmedAt"]),
        )


@dataclass(frozen=True, slots=True)
class Decision:
    """One decision: the proposal, its basis, its check run and its fate."""

    decision_id: ResourceId
    proposed_at: str
    operation_id: ResourceId
    playbook: Path
    risk: RiskLevel
    verify_playbook: Path | None
    targets: Targets
    inputs: Mapping[str, object]
    requirement: Requirement
    reason: str
    basis: Basis
    check: CheckPreview
    status: DecisionStatus
    approval: Approval | None = None
    execution: RunRecord | None = None
    verification: RunRecord | None = None
    verdict: str | None = None
    ran_exit_code: int | None = None
    superseded_by: ResourceId | None = None
    replay: str | None = None
    """The recording its check output was played back from; None when live."""
    interruption: Interruption | None = None
    """Who closed its ``running`` record as interrupted, and when."""
    binding: Binding | None = None
    """What its check ran against; None in a record made before #352."""

    def same_call(self, other: Decision) -> bool:
        """Return whether both name the same operation, targets and inputs."""
        return (
            self.operation_id == other.operation_id
            and self.targets == other.targets
            and _canonical(self.inputs) == _canonical(other.inputs)
        )

    def as_document(self) -> dict[str, object]:
        """Serialize the decision as a schema-valid record document."""
        operation: dict[str, object] = {
            "id": self.operation_id.value,
            "playbook": str(self.playbook),
            "risk": self.risk.value,
        }
        if self.verify_playbook is not None:
            operation["verifyPlaybook"] = str(self.verify_playbook)
        spec: dict[str, object] = {
            "proposedAt": self.proposed_at,
            "operation": operation,
            "targets": self.targets.as_dict(),
            "inputs": dict(sorted(self.inputs.items())),
            "gate": {"requirement": self.requirement.value, "reason": self.reason},
            "basis": self.basis.as_dict(),
            "check": self.check.as_dict(),
            "status": self.status.value,
        }
        if self.binding is not None:
            spec["binding"] = self.binding.as_dict()
        spec.update(self._fate())
        return {
            "apiVersion": API_VERSION,
            "kind": DECISION_KIND,
            "metadata": {"id": self.decision_id.value},
            "spec": spec,
        }

    def _fate(self) -> dict[str, object]:
        """Return the fields set as the decision moves on from proposed."""
        fate: dict[str, object] = {}
        if self.approval is not None:
            fate["approval"] = self.approval.as_dict()
        if self.execution is not None:
            fate["execution"] = self.execution.as_dict()
        if self.verification is not None:
            fate["verify"] = self.verification.as_dict()
        if self.verdict is not None:
            fate["verdict"] = self.verdict
        if self.ran_exit_code is not None:
            fate["ranExitCode"] = self.ran_exit_code
        if self.superseded_by is not None:
            fate["supersededBy"] = self.superseded_by.value
        if self.replay is not None:
            fate["replay"] = self.replay
        if self.interruption is not None:
            fate["interruption"] = self.interruption.as_dict()
        return fate

    def as_dict(self) -> dict[str, object]:
        """Serialize the decision for system boundaries."""
        return {"status": "ok", "decision": self.as_document()}


@dataclass(frozen=True, slots=True)
class DecisionStore:
    """Schema-validated decision records in one directory."""

    directory: Path
    catalog: SchemaCatalog

    def save(self, decision: Decision) -> Path:
        """Persist a new decision, refusing to overwrite an existing one."""
        path = self._path(decision.decision_id)
        content = self._content(decision)
        with record_files.locked(self.directory):
            try:
                record_files.create(path, content)
            except FileExistsError as error:
                message = f"decision already exists: {path}"
                raise DecisionError(_ERROR_DECISION_EXISTS, message) from error
        return path

    def reserve(self, operation_id: ResourceId, moment: datetime) -> ResourceId:
        """Take a decision id no record or other proposal holds, before any file.

        The id is ``<operation>-<stamp>``; a second proposal of the same
        operation in the same second takes ``<operation>-<stamp>-2``, then
        ``-3``. The reservation is a dot file no listing reads as a record,
        so the diff and host stats written under the id are this proposal's
        alone. ``release`` removes it once the record is saved or the
        proposal failed.
        """
        stamp = moment.strftime("%Y%m%d%H%M%S")
        attempt = 1
        with record_files.locked(self.directory):
            while True:
                decision_id = _decision_identifier(operation_id, stamp, attempt)
                attempt += 1
                if self._path(decision_id).exists():
                    continue
                try:
                    self._reservation(decision_id).touch(exist_ok=False)
                except FileExistsError:
                    continue
                return decision_id

    def release(self, decision_id: ResourceId) -> None:
        """Remove the reservation of one id; the record, if saved, keeps it taken."""
        with record_files.locked(self.directory):
            self._reservation(decision_id).unlink(missing_ok=True)

    def update(self, decision: Decision) -> Path:
        """Persist a state change of an existing decision."""
        with record_files.locked(self.directory):
            return self._replace(decision)

    def start(self, running: Decision) -> Path:
        """Record an approved run as started, if its record is still approvable.

        The record on disk is read again under the store's lock: a second
        approval of the same decision, in this process or another, finds it
        ``running`` and is refused before anything runs.
        """
        with record_files.locked(self.directory):
            current = self.load(running.decision_id)
            refuse_replayed(current)
            refuse_unapprovable(current)
            return self._replace(running)

    def supersede(self, superseded: Decision) -> None:
        """Record a proposal as superseded, if its record is still proposed.

        The record on disk is read again under the store's lock: a proposal
        approved since the caller read it keeps its approval and its run.
        """
        with record_files.locked(self.directory):
            current = self.load(superseded.decision_id)
            if current.status is DecisionStatus.PROPOSED:
                self._replace(superseded)

    def interrupt(
        self, decision_id: ResourceId, interruption: Interruption
    ) -> Decision:
        """Close a ``running`` record as interrupted, if it is still running.

        The record on disk is read again under the store's lock: a run that
        recorded its outcome since the caller read it keeps that outcome.
        """
        with record_files.locked(self.directory):
            current = self.load(decision_id)
            refuse_not_running(current)
            closed = replace(
                current,
                status=DecisionStatus.INTERRUPTED,
                interruption=interruption,
                verdict=(
                    f"{interruption.confirmed_by} confirmed at "
                    f"{interruption.confirmed_at} that its run is dead; no "
                    "outcome was recorded, so what it changed is unknown"
                ),
            )
            self._replace(closed)
            return closed

    def load(self, decision_id: ResourceId) -> Decision:
        """Load and re-validate one decision record."""
        path = self._path(decision_id)
        if not path.is_file():
            message = f"decision does not exist: {path}"
            raise DecisionError(ERROR_DECISION_MISSING, message)
        return self.read(path)

    def read(self, path: Path) -> Decision:
        """Read and validate one record file, by the schema its apiVersion names."""
        try:
            document = cast("object", json.loads(path.read_text(encoding="utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            message = f"decision record is not valid JSON: {path}: {error}"
            raise DecisionError(ERROR_RECORD_INVALID, message) from error
        except OSError as error:
            message = f"decision record cannot be read: {path}: {error}"
            raise DecisionError(ERROR_RECORD_INVALID, message) from error
        if not isinstance(document, dict):
            message = f"decision record is not a JSON object: {path}"
            raise DecisionError(ERROR_RECORD_INVALID, message)
        record = cast("dict[str, object]", document)
        try:
            schema = record_files.schema_for(record, DECISION_SCHEMAS)
        except LookupError as error:
            message = f"decision record cannot be read: {path}: {error}"
            raise DecisionError(ERROR_RECORD_INVALID, message) from error
        try:
            self.catalog.validate_named(schema, record)
        except ValidationError as error:
            field = ".".join(str(part) for part in error.absolute_path) or "(root)"
            message = (
                f"decision record does not match its schema: {path}: "
                f"{field}: {error.message}"
            )
            raise DecisionError(ERROR_RECORD_INVALID, message) from error
        return _decision_from_document(record)

    def list(self) -> record_files.Listing[Decision]:
        """Read every decision record, oldest proposal first.

        A record that cannot be read stops nothing: it is reported, with
        its path and why, beside the records that could be.
        """
        decisions: list[Decision] = []
        unreadable: list[record_files.UnreadableRecord] = []
        for path in record_files.record_paths(self.directory):
            try:
                decisions.append(self.read(path))
            except DecisionError as error:
                if error.code != ERROR_RECORD_INVALID:
                    raise
                unreadable.append(record_files.UnreadableRecord(path, error.detail))
        return record_files.Listing(
            records=tuple(sorted(decisions, key=lambda entry: entry.proposed_at)),
            unreadable=tuple(unreadable),
        )

    def _path(self, decision_id: ResourceId) -> Path:
        return self.directory / f"{decision_id.value}.json"

    def _reservation(self, decision_id: ResourceId) -> Path:
        return self.directory / f".{decision_id.value}{_RESERVATION_SUFFIX}"

    def _replace(self, decision: Decision) -> Path:
        """Replace one existing record; the caller holds the store's lock."""
        path = self._path(decision.decision_id)
        content = self._content(decision)
        if not path.exists():
            message = f"decision does not exist: {path}"
            raise DecisionError(ERROR_DECISION_MISSING, message)
        record_files.replace(path, content)
        return path

    def _content(self, decision: Decision) -> str:
        document = decision.as_document()
        spec = cast("dict[str, object]", document["spec"])
        spec[record_files.WRITER_VERSION_FIELD] = record_files.writer_version()
        self.catalog.validate_named(DECISION_SCHEMAS[API_VERSION], document)
        return f"{json.dumps(document, indent=2, sort_keys=True)}\n"


@dataclass(frozen=True, slots=True)
class ProposalRequest:
    """One proposed run of a declared operation."""

    operation: Operation
    targets: Targets
    inputs: Mapping[str, object]
    repository: Path
    observations: Path
    replay: str | None = None
    """The recording check mode is played back from, as the caller named it."""


def propose(
    request: ProposalRequest,
    store: DecisionStore,
    now: Callable[[], datetime] | None = None,
    run: CheckRunner | None = None,
    *,
    skipped: Callable[[record_files.UnreadableRecord], None] | None = None,
) -> Decision:
    """Run the operation in check mode and record what it would do.

    Nothing on the fleet changes: check mode is the whole point of the
    step. The record it leaves is what an approval is given against.

    A read operation has run by the time it is recorded, so it is recorded
    as ``ran`` with its exit code rather than left waiting. An older open
    proposal of the same operation, targets and inputs is marked
    ``superseded`` by the new one: approving the older one would run what
    the newer check already replaced.

    A record that cannot be read is told to ``skipped``, when given, and
    left alone: it is neither superseded nor in the proposal's way.
    """
    operation = request.operation
    declared = _validated_inputs(operation, request.inputs)
    pattern = _validated_targets(operation, request.targets)
    listing = store.list()
    if skipped is not None:
        for unreadable in listing.unreadable:
            skipped(unreadable)
    recorded = listing.records
    moment = (now or _utc_now)()
    # The id is taken before the check run writes its diff under it, so two
    # proposals in one second never share a diff (#356).
    decision_id = store.reserve(operation.operation_id, moment)
    try:
        diff_path = _raw_file(
            raw_output_directory(request.repository, store.directory)
            / f"{decision_id.value}{_DIFF_SUFFIX}"
        )
        host_stats = store.directory / _HOST_STATS_DIRECTORY / decision_id.value
        argv, environment = run_command(
            PlaybookInvocation(
                playbook=operation.playbook,
                repository=request.repository,
                host_stats=host_stats,
                pattern=pattern,
                inputs=declared,
            ),
            check=True,
        )
        verify_playbook = (
            operation.verify.playbook if operation.verify is not None else None
        )
        # Bound before the check runs, so the approval is of what was checked.
        binding = _bound(
            lambda: bind(
                BoundProject(
                    repository=request.repository, decisions=store.directory
                ),
                operation.playbook,
                verify_playbook,
            )
        )
        exit_code = (run or _run_check)(argv, environment, diff_path)
        requirement, reason = gate(operation.risk)
        ran = requirement is Requirement.RUNS_FREELY
        decision = Decision(
            decision_id=decision_id,
            proposed_at=_timestamp(moment),
            operation_id=operation.operation_id,
            playbook=operation.playbook,
            risk=operation.risk,
            verify_playbook=verify_playbook,
            targets=Targets(scope=request.targets.scope, pattern=pattern),
            inputs=declared,
            requirement=requirement,
            reason=reason,
            basis=read_basis(request.observations, request.repository),
            check=_preview(exit_code, host_stats, diff_path, request.repository),
            status=DecisionStatus.RAN if ran else DecisionStatus.PROPOSED,
            verdict=_ran_verdict(exit_code, request.replay) if ran else None,
            ran_exit_code=exit_code if ran else None,
            replay=request.replay,
            binding=binding,
        )
        store.save(decision)
    finally:
        # Saved or failed, the reservation goes: a failed proposal leaves
        # no record, and a saved one is held by its record.
        store.release(decision_id)
    for older in recorded:
        # A replay never closes a live proposal and a live run never closes
        # a replayed one: only a record of the same replay value is replaced.
        if (
            older.status is DecisionStatus.PROPOSED
            and older.replay == decision.replay
            and older.same_call(decision)
        ):
            store.supersede(
                replace(
                    older,
                    status=DecisionStatus.SUPERSEDED,
                    superseded_by=decision_id,
                    verdict=(
                        f"{decision_id.value} proposed the same operation, "
                        "targets and inputs again"
                    ),
                )
            )
    return decision


def _ran_verdict(exit_code: int, replay: str | None) -> str:
    if replay is None:
        return f"a read operation runs when it is proposed; it exited {exit_code}"
    return (
        f"a read operation's output was played back from the recording {replay}, "
        f"not run on the hosts; it exited {exit_code}"
    )


@dataclass(frozen=True, slots=True)
class PlaybookInvocation:
    """One playbook run against one set of targets."""

    playbook: Path
    repository: Path
    host_stats: Path
    """Where the run leaves each host's recap counts, one JSON file per host."""

    pattern: str | None = None
    inputs: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    """One approval of a recorded proposal."""

    decision: Decision
    approver: str
    repository: Path
    via: ApprovalChannel


@dataclass(frozen=True, slots=True)
class _Stage:
    """What every stage of one approved decision shares."""

    request: ApprovalRequest
    store: DecisionStore
    runner: CheckRunner


def approve(
    request: ApprovalRequest,
    store: DecisionStore,
    now: Callable[[], datetime] | None = None,
    run: CheckRunner | None = None,
) -> Decision:
    """Record who let one proposal through, run it, and verify it.

    Everything the run needs comes from the record rather than from the
    caller or the catalog: the targets and the inputs are the ones that
    were proposed. The playbook and the verify playbook are read from the
    project, so before anything runs their sha256 and the diff's are
    compared with what the record bound at propose time, and so are the
    git commit and the uncommitted changes when the project is in git: any
    difference refuses the approval and leaves the record proposed (D-20).
    Roles, templates and inventory are bound only through git; outside git
    only the two playbooks and the diff are.
    """
    decision = request.decision
    refuse_replayed(decision)
    refuse_unapprovable(decision)
    if not request.approver.strip():
        message = "an approval records who gave it; pass --approver or set USER"
        raise DecisionError(_ERROR_APPROVER_UNKNOWN, message)
    if request.via is ApprovalChannel.UNKNOWN:
        message = (
            "an approval records how it arrived; a new one cannot be of an "
            "unknown channel"
        )
        raise DecisionError(_ERROR_CHANNEL_UNKNOWN, message)
    refuse_changed(decision, request.repository, store.directory)
    clock = now or _utc_now
    stage = _Stage(request=request, store=store, runner=run or approved_runner())
    moment = clock()
    # Nothing has run yet, so a missing Ansible leaves the decision open.
    _ansible_playbook()
    # The approval and the started run are on record before the first
    # playbook starts: a run killed midway stays running, never approvable.
    running = replace(
        decision,
        approval=Approval(
            approver=request.approver.strip(),
            approved_at=_timestamp(moment),
            via=request.via,
        ),
        status=DecisionStatus.RUNNING,
    )
    store.start(running)
    execution = _run_stage(stage, decision.playbook, "execution", moment)
    verification = (
        _run_stage(stage, decision.verify_playbook, "verify", clock())
        if decision.verify_playbook is not None and _succeeded(execution)
        else None
    )
    status, verdict = _outcome(
        execution,
        verification,
        decision.verify_playbook,
        decision.check,
        _ran_on(_stage_host_stats(stage, "verify")),
    )
    approved = replace(
        running,
        execution=execution,
        verification=verification,
        status=status,
        verdict=verdict,
    )
    store.update(approved)
    return approved


def refuse_unapprovable(decision: Decision) -> None:
    """Refuse a decision that is not an open proposal, before anything runs.

    Callers that ask a person for the decision id check this first, so
    nobody types an id only to hear there was nothing to approve.
    """
    if decision.status is DecisionStatus.PROPOSED:
        return
    if decision.status is DecisionStatus.SUPERSEDED:
        # A read is recorded as ran, so the decision that replaced an old
        # read record has nothing left to approve either.
        instead = (
            "it ran when it was proposed, so there is nothing to approve"
            if decision.requirement is Requirement.RUNS_FREELY
            else "approve that one instead"
        )
        message = (
            f"decision {decision.decision_id} is superseded by "
            f"{decision.superseded_by}, a newer proposal of the same operation, "
            f"targets and inputs; {instead}"
        )
    elif decision.status is DecisionStatus.RAN:
        message = (
            f"decision {decision.decision_id} is a read operation that ran when "
            "it was proposed, so there is nothing to approve"
        )
    elif decision.status is DecisionStatus.RUNNING:
        approved = (
            f" at {decision.approval.approved_at}"
            if decision.approval is not None
            else ""
        )
        message = (
            f"decision {decision.decision_id} was approved{approved} and its "
            "run started, but no outcome is recorded: it is still running "
            "or it was interrupted. It is not approved again; check the hosts, "
            "and once its run is dead, close it with `cloudfall decisions "
            f"mark-interrupted {decision.decision_id} --confirm-dead`, then "
            "propose it again"
        )
        raise DecisionError(ERROR_DECISION_INTERRUPTED, message)
    else:
        message = (
            f"decision {decision.decision_id} is {decision.status.value}, so "
            "there is nothing left to approve"
        )
    raise DecisionError(_ERROR_NOT_PROPOSED, message)


def refuse_changed(decision: Decision, repository: Path, decisions: Path) -> None:
    """Refuse a proposal whose project or diff changed since it was checked.

    The playbooks, the diff file and, in git, the commit and the uncommitted
    changes are compared with what the record bound. A record with no
    binding was proposed before Cloudfall bound proposals, so nothing says
    what it was checked against: it is refused too, and so is one whose raw
    diff is not on this machine (D-24). Callers that ask a person for the
    decision id check this first.
    """
    binding = decision.binding
    if binding is None:
        message = (
            f"decision {decision.decision_id} was proposed before Cloudfall "
            "recorded what a proposal was checked against, so its approval "
            "cannot be bound to it; propose it again"
        )
        raise DecisionError(ERROR_BINDING_CHANGED, message)
    diff = decision.check.diff.path
    diff_path = diff if diff.is_absolute() else repository / diff
    if not diff_path.is_file():
        # The record is committed and the raw diff is not (D-24): another
        # clone has the hash, never the text anyone approves against.
        message = (
            f"decision {decision.decision_id}'s check diff {diff} is not on "
            "this machine: the record keeps only its sha256 "
            f"{decision.check.diff.sha256} and size, because raw Ansible "
            "output may hold a secret. Approve it where it was proposed, or "
            "propose it again here"
        )
        raise DecisionError(ERROR_DIFF_MISSING, message)
    found = list(
        _bound(
            lambda: changes(
                binding,
                BoundProject(repository=repository, decisions=decisions),
                decision.playbook,
                decision.verify_playbook,
            )
        )
    )
    current = file_sha256(diff_path)
    if current is None or current.value != decision.check.diff.sha256:
        found.append(f"the diff file {diff}")
    if not found:
        return
    message = (
        f"decision {decision.decision_id} changed since it was proposed: "
        f"{'; '.join(found)}. The approval would run something other than "
        "what was checked; propose it again"
    )
    raise DecisionError(ERROR_BINDING_CHANGED, message)


def _bound[T](read: Callable[[], T]) -> T:
    """Read a binding, answering a git failure as a decision error."""
    try:
        return read()
    except BindingError as error:
        raise DecisionError(error.code, error.detail) from error


def refuse_not_running(decision: Decision) -> None:
    """Refuse to close a decision as interrupted unless its record is ``running``."""
    if decision.status is DecisionStatus.RUNNING:
        return
    message = (
        f"decision {decision.decision_id} is {decision.status.value}, not "
        "running, so there is no started run to close as interrupted"
    )
    raise DecisionError(ERROR_NOT_RUNNING, message)


def mark_interrupted(
    store: DecisionStore,
    decision_id: ResourceId,
    confirmed_by: str,
    now: Callable[[], datetime] | None = None,
) -> Decision:
    """Close a ``running`` decision as interrupted, once a person confirmed it.

    Only the person can tell the run's process is gone: a record left
    ``running`` may belong to a run still going. Nothing on the fleet
    changes; the record says who confirmed it and when.
    """
    interruption = Interruption(
        confirmed_by=confirmed_by.strip(),
        confirmed_at=_timestamp((now or _utc_now)()),
    )
    return store.interrupt(decision_id, interruption)


def refuse_replayed(decision: Decision) -> None:
    """Refuse a decision whose check output was played back, before anything runs.

    Its diff came from a recording, not from the hosts, so approving it
    would run something nobody saw checked against the fleet. Callers that
    ask a person for the decision id check this first.
    """
    if decision.replay is None:
        return
    message = (
        f"decision {decision.decision_id} was proposed during a replay of "
        f"{decision.replay}: its check output was played back, not run on the "
        "hosts, so it cannot be approved; propose it again live"
    )
    raise DecisionError(ERROR_DECISION_REPLAYED, message)


def _outcome(
    execution: RunRecord,
    verification: RunRecord | None,
    verify_playbook: Path | None,
    check: CheckPreview,
    verify_ran_on: frozenset[str],
) -> tuple[DecisionStatus, str]:
    """Return the status one run earned, and why, for the record.

    Verification is a claim about the fleet's state, so a verify run that
    changed something did not verify anything: it found the fleet not as
    the operation left it and converged it further. Exiting zero is not
    enough, and neither is changing nothing: a verify play that matched no
    host, or skipped one the decision targets, observed nothing there.
    """
    if not _succeeded(execution):
        return (
            DecisionStatus.FAILED,
            _exit_reason("the run", execution),
        )
    if verify_playbook is None:
        return (
            DecisionStatus.EXECUTED,
            "the run succeeded; the operation declares no verify step",
        )
    if verification is None:  # pragma: no cover - callers verify after a clean run
        return (DecisionStatus.FAILED, "the verify step did not run")
    if not _succeeded(verification):
        return (
            DecisionStatus.FAILED,
            _exit_reason("the verify step", verification),
        )
    if verification.changed:
        changed = ", ".join(verification.changed)
        return (
            DecisionStatus.FAILED,
            (
                "the verify step changed "
                f"{changed}, so the fleet was not in the state the run claimed"
            ),
        )
    unobserved = _unobserved(check, execution, verify_ran_on)
    return (
        (DecisionStatus.FAILED, unobserved)
        if unobserved is not None
        else (
            DecisionStatus.VERIFIED,
            "the run succeeded and the verify step changed nothing",
        )
    )


def _observed(run: CheckPreview | RunRecord) -> frozenset[str]:
    """Return every host one run left recap counts for."""
    return frozenset((*run.changed, *run.unchanged))


def _unobserved(
    check: CheckPreview, execution: RunRecord, verify_ran_on: frozenset[str]
) -> str | None:
    """Return why the run or its verify step did not observe the targets, if so.

    The targeted hosts are the ones the check run and the approved run left
    recap counts for: the pattern alone names no host without the inventory.
    Each must have counts from the run, and the verify step must have run a
    task on it: a host whose every verify task was skipped is in the recap
    with nothing observed (#360).
    """
    targeted = _observed(check) | _observed(execution)
    if not targeted:
        return (
            "neither the check nor the run observed any host, so the verify "
            "step had nothing to verify"
        )
    missed: list[str] = []
    for name, seen in (
        ("the run", _observed(execution)),
        ("the verify step", verify_ran_on),
    ):
        hosts = sorted(targeted - seen)
        if hosts:
            missed.append(f"{name} did not observe {', '.join(hosts)}")
    if not missed:
        return None
    return f"{'; '.join(missed)}, so nothing verified those hosts"


def _run_stage(
    stage: _Stage, playbook: Path, name: str, moment: datetime
) -> RunRecord:
    """Run one stage of an approved decision and record what it did."""
    decision = stage.request.decision
    identifier = decision.decision_id.value
    log_path = _raw_file(
        raw_output_directory(stage.request.repository, stage.store.directory)
        / f"{identifier}-{name}.log"
    )
    invocation = PlaybookInvocation(
        playbook=playbook,
        repository=stage.request.repository,
        host_stats=_stage_host_stats(stage, name),
        pattern=decision.targets.pattern,
        inputs=decision.inputs,
    )
    argv, environment = run_command(invocation)
    timed_out_after: int | None = None
    try:
        exit_code = stage.runner(argv, environment, log_path)
    except RunTimedOutError as stopped:
        # Settled as failed with what its log and host stats hold so far.
        exit_code, timed_out_after = stopped.exit_code, stopped.seconds
    preview = _preview(
        exit_code, invocation.host_stats, log_path, stage.request.repository
    )
    return RunRecord(
        ran_at=_timestamp(moment),
        exit_code=exit_code,
        changed=preview.changed,
        unchanged=preview.unchanged,
        log=preview.diff,
        timed_out_after=timed_out_after,
    )


def run_command(
    invocation: PlaybookInvocation, *, check: bool = False
) -> tuple[tuple[str, ...], dict[str, str]]:
    """Return one ``ansible-playbook`` invocation and its environment.

    The team's own configuration decides how Ansible connects and where
    their roles live, because this is their playbook: nothing about the
    engine belongs in this run. The one thing added is the callback that
    leaves each host's recap counts, put ahead of the callback directories
    their configuration already names rather than in place of them.
    """
    binary = _ansible_playbook()
    # Ansible templates extra vars: an input is marked as data so its
    # text reaches the playbook as written, never run as Jinja (#181).
    inputs = (
        cast("Mapping[str, object]", as_ansible_data(dict(invocation.inputs)))
        if invocation.inputs
        else None
    )
    command = PlaybookCommand(
        binary=binary,
        playbook=invocation.repository / invocation.playbook,
        limit=invocation.pattern,
        extra_vars=inputs,
        check=check,
        diff=True,
    )
    configuration = invocation.repository / _ANSIBLE_CONFIG_FILE
    team = configuration if configuration.is_file() else None
    plugins = (_CALLBACK_PLUGIN_DIRECTORY, *callback_plugin_path(team))
    environment = {
        "ANSIBLE_CALLBACK_PLUGINS": os.pathsep.join(str(path) for path in plugins),
        "ANSIBLE_CALLBACKS_ENABLED": HOST_STATS_CALLBACK,
        HOST_STATS_VARIABLE: str(invocation.host_stats.resolve()),
    }
    if team is not None:
        environment["ANSIBLE_CONFIG"] = str(team.resolve())
    return command.argv, environment


def _ansible_playbook() -> str:
    """Return the ``ansible-playbook`` binary, or refuse when it is missing."""
    binary = find_ansible_playbook()
    if binary is None:
        message = "ansible-playbook is not installed on this controller"
        raise DecisionError(_ERROR_ANSIBLE_MISSING, message)
    return binary


def repository_relative(path: Path, repository: Path) -> Path:
    """Return the path as the repository sees it, when it lies inside it.

    Records are committed, so a path that names one machine's home
    directory is worse than useless to everyone else reading the trail.
    """
    try:
        return path.resolve().relative_to(repository.resolve())
    except ValueError:
        return path


def raw_output_directory(repository: Path, decisions: Path) -> Path:
    """Return where a decision store's raw diffs and run logs are kept (D-24).

    Raw Ansible output may print a secret a team's task renders without
    ``no_log``, so it never lands in a directory the project commits. The
    default store's output goes to ``DECISION_OUTPUT_DIRECTORY``; a store
    elsewhere in the project gets the same path under ``tmp/output/``, so
    two stores never share a file; a store already under ``tmp/`` keeps its
    output beside its records, where git does not see it either; a store
    outside the project uses the default.
    """
    root = repository.resolve()
    store = decisions.resolve()
    if store.is_relative_to(root / RUNTIME_DIRECTORY):
        return decisions
    output = repository / RUNTIME_DIRECTORY / OUTPUT_DIRECTORY
    if store.is_relative_to(root) and store != root:
        return output / store.relative_to(root)
    return repository / DECISION_OUTPUT_DIRECTORY


def _raw_file(path: Path) -> Path:
    """Create one raw output file, empty and readable by its owner only.

    A runner opening it for writing keeps the mode, whichever runner it is.
    """
    path.parent.mkdir(mode=_RAW_DIRECTORY_MODE, parents=True, exist_ok=True)
    path.touch(mode=_RAW_FILE_MODE)
    path.chmod(_RAW_FILE_MODE)
    return path


def read_basis(observations: Path, repository: Path | None = None) -> Basis:
    """Return the observation evidence a proposal cites.

    A proposal made against no evidence says so, rather than implying it
    looked at the fleet.
    """
    observed_at: dict[str, str] = {}
    if observations.is_dir():
        for path in sorted(observations.glob("*.json")):
            document = cast(
                "object", json.loads(path.read_text(encoding="utf-8"))
            )
            if not isinstance(document, dict):
                continue
            spec = document.get("spec")
            if isinstance(spec, dict) and isinstance(spec.get("observedAt"), str):
                observed_at[path.stem] = str(spec["observedAt"])
    return Basis(
        observations=(
            repository_relative(observations, repository)
            if repository is not None
            else observations
        ),
        observed_at=observed_at,
    )


def _preview(
    exit_code: int, host_stats: Path, diff_path: Path, repository: Path | None = None
) -> CheckPreview:
    """Sort the hosts by what the whole play did to them, then cite the output.

    A host is changed when any task changed it: the recap's count says so,
    where the last task's result would only say what that one task did.
    """
    changed: list[str] = []
    unchanged: list[str] = []
    if host_stats.is_dir():
        for path in sorted(host_stats.iterdir()):
            if not path.is_file():
                continue
            (changed if _changed_count(path) > 0 else unchanged).append(path.name)
    content = diff_path.read_bytes() if diff_path.is_file() else b""
    return CheckPreview(
        exit_code=exit_code,
        changed=tuple(changed),
        unchanged=tuple(unchanged),
        diff=DiffArtifact(
            path=(
                repository_relative(diff_path, repository)
                if repository is not None
                else diff_path
            ),
            sha256=hashlib.sha256(content).hexdigest(),
            size=len(content),
        ),
    )


def _changed_count(path: Path) -> int:
    """Return how many tasks changed the host one recap file names."""
    return _recap_count(path, _CHANGED_KEY)


def _recap_count(path: Path, key: str) -> int:
    """Return one count of the host's recap one file holds."""
    document = cast("object", json.loads(path.read_text(encoding="utf-8")))
    count = document.get(key) if isinstance(document, dict) else None
    if not isinstance(count, int) or isinstance(count, bool):
        message = f"{path} holds no {key} count of a host's recap"
        raise DecisionError(_ERROR_HOST_STATS_INVALID, message)
    return count


def _stage_host_stats(stage: _Stage, name: str) -> Path:
    """Return where one stage of an approved decision leaves its recap counts."""
    identifier = stage.request.decision.decision_id.value
    return stage.store.directory / _HOST_STATS_DIRECTORY / f"{identifier}-{name}"


def _ran_on(host_stats: Path) -> frozenset[str]:
    """Return the hosts a run completed a task on, from their recap counts.

    Ansible counts a changed task as ok too, so a host with no ok count had
    every task skipped, failed or unreachable: the run observed nothing there.
    """
    if not host_stats.is_dir():
        return frozenset()
    return frozenset(
        path.name
        for path in host_stats.iterdir()
        if path.is_file() and _recap_count(path, _OK_KEY) > 0
    )


def _validated_targets(operation: Operation, targets: Targets) -> str | None:
    if targets.scope is not operation.targets:
        message = (
            f"operation {operation.operation_id} targets "
            f"{operation.targets.value}, not {targets.scope.value}"
        )
        raise DecisionError(_ERROR_TARGET_UNEXPECTED, message)
    if operation.targets is TargetScope.FLEET:
        if targets.pattern is not None:
            message = (
                f"operation {operation.operation_id} targets the fleet, so it "
                "takes no target pattern"
            )
            raise DecisionError(_ERROR_TARGET_UNEXPECTED, message)
        return None
    if targets.pattern is None or not targets.pattern.strip():
        message = (
            f"operation {operation.operation_id} targets one "
            f"{operation.targets.value}; name it with --target"
        )
        raise DecisionError(_ERROR_TARGET_REQUIRED, message)
    return targets.pattern.strip()


def _validated_inputs(
    operation: Operation, inputs: Mapping[str, object]
) -> dict[str, object]:
    declared = {str(entry.name): entry for entry in operation.inputs}
    for name in inputs:
        if name not in declared:
            message = (
                f"operation {operation.operation_id} declares no input {name}; "
                f"declared inputs: {', '.join(sorted(declared)) or 'none'}"
            )
            raise DecisionError(_ERROR_INPUT_UNKNOWN, message)
    validated: dict[str, object] = {}
    for name, entry in sorted(declared.items()):
        if name not in inputs:
            if entry.required:
                message = (
                    f"operation {operation.operation_id} requires input {name} "
                    f"of type {entry.type.value}"
                )
                raise DecisionError(_ERROR_INPUT_MISSING, message)
            continue
        validated[name] = _coerced(operation, entry.type.value, name, inputs[name])
    return validated


def _coerced(
    operation: Operation, declared_type: str, name: str, value: object
) -> object:
    if declared_type == "string":
        return str(value)
    text = str(value).strip()
    if declared_type == "integer":
        try:
            return int(text)
        except ValueError as error:
            message = (
                f"input {name} of operation {operation.operation_id} must be an "
                f"integer, got {value!r}"
            )
            raise DecisionError(_ERROR_INPUT_TYPE, message) from error
    lowered = text.lower()
    if lowered in {"true", "yes", "1"}:
        return True
    if lowered in {"false", "no", "0"}:
        return False
    message = (
        f"input {name} of operation {operation.operation_id} must be a boolean, "
        f"got {value!r}"
    )
    raise DecisionError(_ERROR_INPUT_TYPE, message)


def _canonical(inputs: Mapping[str, object]) -> str:
    """Return the inputs as one comparable text: ``1`` and ``true`` differ."""
    return json.dumps(dict(inputs), sort_keys=True)


def _decision_identifier(
    operation_id: ResourceId, stamp: str, attempt: int
) -> ResourceId:
    """Return ``<operation>-<stamp>``, suffixed ``-<attempt>`` past the first."""
    suffix = "" if attempt == 1 else f"-{attempt}"
    return ResourceId.from_boundary(f"{operation_id.value}-{stamp}{suffix}")


def _timestamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_now() -> datetime:
    return datetime.now(tz=UTC)


def _run_check(
    argv: Sequence[str], environment: Mapping[str, str], diff_path: Path
) -> int:
    """Run check mode, keeping the diff a human reads as an artifact."""
    with diff_path.open("w", encoding="utf-8") as stream:
        completed = subprocess.run(  # noqa: S603 - resolved binary, built argv.
            tuple(argv),
            env={**os.environ, **environment},
            stdout=stream,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            check=False,
            timeout=CHECK_TIMEOUT_SECONDS,
        )
    return completed.returncode


def approved_runner(
    cwd: Path | None = None, timeout_seconds: int = APPROVED_RUN_TIMEOUT_SECONDS
) -> CheckRunner:
    """Return the runner of an approved run and its verify step.

    The output goes to the log as it comes, so a run cut short keeps what it
    printed. The playbook runs in its own process group: one that reaches
    ``timeout_seconds``, or whose caller is interrupted, is stopped with
    everything it started, and a timeout raises ``RunTimedOutError`` (#359).
    """

    def run(
        argv: Sequence[str], environment: Mapping[str, str], log_path: Path
    ) -> int:
        with (
            log_path.open("w", encoding="utf-8") as stream,
            subprocess.Popen(  # noqa: S603 - resolved binary, built argv.
                tuple(argv),
                env={**os.environ, **environment},
                cwd=cwd,
                stdout=stream,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                process_group=0,
            ) as process,
        ):
            try:
                return process.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                _stop(process)
                raise RunTimedOutError(
                    timeout_seconds, _exit_code(process.returncode)
                ) from None
            finally:
                _stop(process)

    return run


def _stop(process: subprocess.Popen[bytes]) -> None:
    """Stop a run's process group if it still runs: TERM, then KILL after a grace.

    The KILL goes to the group whether or not its leader exited on TERM, so
    nothing the playbook started outlives it.
    """
    if process.poll() is not None:
        return
    _signal_group(process.pid, signal.SIGTERM)
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=_STOP_GRACE_SECONDS)
    _signal_group(process.pid, signal.SIGKILL)
    process.wait()


def _signal_group(group: int, number: signal.Signals) -> None:
    """Signal a process group; one whose processes are all gone needs nothing."""
    with contextlib.suppress(ProcessLookupError):
        os.killpg(group, number)


def _exit_code(returncode: int) -> int:
    """Return a stopped run's exit code as a shell reports it: 128 + the signal."""
    return 128 - returncode if returncode < 0 else min(returncode, 255)


def _succeeded(run: RunRecord) -> bool:
    """Return whether a run finished on its own and exited zero.

    A run stopped at its limit did not finish, even when it exited zero on
    the stop signal.
    """
    return run.timed_out_after is None and run.exit_code == 0


def _exit_reason(name: str, run: RunRecord) -> str:
    """Return why a run that did not exit zero failed, for the verdict."""
    if run.timed_out_after is not None:
        return f"{name} timed out after {run.timed_out_after}s and was stopped"
    return f"{name} exited {run.exit_code}"


def _run_from_document(recorded: object) -> RunRecord | None:
    """Read back what a run did, or nothing when it has not run yet."""
    if not isinstance(recorded, dict):
        return None
    log = cast("Mapping[str, object]", recorded["log"])
    return RunRecord(
        ran_at=str(recorded["ranAt"]),
        exit_code=int(cast("int", recorded["exitCode"])),
        changed=tuple(cast("Sequence[str]", recorded["changed"])),
        unchanged=tuple(cast("Sequence[str]", recorded["unchanged"])),
        log=DiffArtifact(
            path=Path(str(log["path"])),
            sha256=str(log["sha256"]),
            size=int(cast("int", log["bytes"])),
        ),
    )


def _decision_from_document(document: Mapping[str, object]) -> Decision:
    metadata = cast("Mapping[str, object]", document["metadata"])
    spec = cast("Mapping[str, object]", document["spec"])
    operation = cast("Mapping[str, object]", spec["operation"])
    targets = cast("Mapping[str, object]", spec["targets"])
    gate_record = cast("Mapping[str, object]", spec["gate"])
    basis = cast("Mapping[str, object]", spec["basis"])
    check = cast("Mapping[str, object]", spec["check"])
    diff = cast("Mapping[str, object]", check["diff"])
    approval = spec.get("approval")
    verify = operation.get("verifyPlaybook")
    pattern = targets.get("pattern")
    return Decision(
        decision_id=ResourceId.from_boundary(metadata["id"]),
        proposed_at=str(spec["proposedAt"]),
        operation_id=ResourceId.from_boundary(operation["id"]),
        playbook=Path(str(operation["playbook"])),
        risk=RiskLevel(str(operation["risk"])),
        verify_playbook=Path(str(verify)) if verify is not None else None,
        targets=Targets(
            scope=TargetScope(str(targets["scope"])),
            pattern=str(pattern) if pattern is not None else None,
        ),
        inputs=cast("Mapping[str, object]", spec["inputs"]),
        requirement=Requirement(str(gate_record["requirement"])),
        reason=str(gate_record["reason"]),
        basis=Basis(
            observations=Path(str(basis["observations"])),
            observed_at=cast("Mapping[str, str]", basis["observedAt"]),
        ),
        check=CheckPreview(
            exit_code=int(cast("int", check["exitCode"])),
            changed=tuple(cast("Sequence[str]", check["changed"])),
            unchanged=tuple(cast("Sequence[str]", check["unchanged"])),
            diff=DiffArtifact(
                path=Path(str(diff["path"])),
                sha256=str(diff["sha256"]),
                size=int(cast("int", diff["bytes"])),
            ),
        ),
        status=DecisionStatus(str(spec["status"])),
        verdict=str(spec["verdict"]) if "verdict" in spec else None,
        ran_exit_code=(
            int(cast("int", spec["ranExitCode"])) if "ranExitCode" in spec else None
        ),
        superseded_by=(
            ResourceId.from_boundary(spec["supersededBy"])
            if "supersededBy" in spec
            else None
        ),
        replay=str(spec["replay"]) if "replay" in spec else None,
        execution=_run_from_document(spec.get("execution")),
        verification=_run_from_document(spec.get("verify")),
        approval=_approval_from_document(approval),
        interruption=Interruption.from_record(spec.get("interruption")),
        binding=Binding.from_record(spec.get("binding")),
    )


def _approval_from_document(approval: object) -> Approval | None:
    if not isinstance(approval, dict):
        return None
    record = cast("Mapping[str, object]", approval)
    return Approval(
        approver=str(record["approver"]),
        approved_at=str(record["approvedAt"]),
        via=ApprovalChannel.from_record(record.get("via")),
    )
