"""Component lifecycle orchestration tests."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest
from cloudfall.cli import main
from cloudfall.domain import ReleaseId, ResourceId
from cloudfall.inventory import ComponentInventory, PlatformInventory
from cloudfall.lifecycle import (
    STEP_TIMEOUT_SECONDS,
    DeployOptions,
    EngineContext,
    ExecutionStep,
    LifecycleError,
    StepRun,
    backup_service,
    build_release_artifact,
    deploy,
    find_component,
    plan_deploy,
    plan_health,
    plan_restart,
    plan_rollback,
    restart_playbook_timeout,
    subprocess_step,
    verify_artifact,
)
from cloudfall.validation import SchemaCatalog, validate_config
from examples_project import copy_examples
from jsonschema.exceptions import ValidationError

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
EXAMPLES = ROOT / "config" / "examples"
ENGINE = ROOT / "engine"
RELEASE = "20260101T000000Z-abcdef0"


def _context(tmp_path: Path) -> EngineContext:
    return EngineContext(
        project_directory=EXAMPLES,
        schema_directory=SCHEMAS,
        engine_directory=ENGINE,
        inventory_file=tmp_path / "inventory.json",
    )


def _write_artifact(tmp_path: Path) -> Path:
    artifact_directory = tmp_path / "artifacts"
    component_directory = artifact_directory / "crm-backend"
    component_directory.mkdir(parents=True)
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("print('crm')\n", encoding="utf-8")
    archive_path = component_directory / f"{RELEASE}.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        archive.add(source, arcname=".")
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    metadata = {
        "apiVersion": "cloudfall/v1",
        "kind": "Artifact",
        "metadata": {"id": "crm-backend"},
        "spec": {
            "component": "crm-backend",
            "release": RELEASE,
            "gitRef": "main",
            "gitCommit": "a" * 40,
            "builtAt": "2026-01-01T00:00:00Z",
            "archive": archive_path.name,
            "archiveSha256": digest,
            "sizeBytes": archive_path.stat().st_size,
        },
    }
    (component_directory / f"{RELEASE}.json").write_text(
        json.dumps(metadata), encoding="utf-8"
    )
    return artifact_directory


def test_verify_artifact_accepts_a_consistent_release(tmp_path: Path) -> None:
    artifact_directory = _write_artifact(tmp_path)

    verified = verify_artifact(
        artifact_directory,
        ResourceId("crm-backend"),
        ReleaseId(RELEASE),
        SCHEMAS,
    )

    assert verified.archive_path.name == f"{RELEASE}.tar.gz"
    assert len(verified.sha256) == 64


def test_verify_artifact_rejects_a_missing_release(tmp_path: Path) -> None:
    with pytest.raises(LifecycleError) as error:
        verify_artifact(
            tmp_path / "artifacts",
            ResourceId("crm-backend"),
            ReleaseId(RELEASE),
            SCHEMAS,
        )

    assert error.value.code == "lifecycle_artifact_missing"


def test_verify_artifact_rejects_a_tampered_archive(tmp_path: Path) -> None:
    artifact_directory = _write_artifact(tmp_path)
    archive = artifact_directory / "crm-backend" / f"{RELEASE}.tar.gz"
    archive.write_bytes(archive.read_bytes() + b"tampered")

    with pytest.raises(LifecycleError) as error:
        verify_artifact(
            artifact_directory,
            ResourceId("crm-backend"),
            ReleaseId(RELEASE),
            SCHEMAS,
        )

    assert error.value.code == "lifecycle_artifact_digest_mismatch"


def test_verify_artifact_rejects_mismatched_identity(tmp_path: Path) -> None:
    artifact_directory = _write_artifact(tmp_path)
    metadata_path = artifact_directory / "crm-backend" / f"{RELEASE}.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["spec"]["component"] = "billing-backend"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    with pytest.raises(LifecycleError) as error:
        verify_artifact(
            artifact_directory,
            ResourceId("crm-backend"),
            ReleaseId(RELEASE),
            SCHEMAS,
        )

    assert error.value.code == "lifecycle_artifact_identity_mismatch"


def test_deploy_rejects_an_undeclared_component(tmp_path: Path) -> None:
    with pytest.raises(LifecycleError) as error:
        deploy(
            _context(tmp_path),
            ResourceId("billing-backend"),
            ReleaseId(RELEASE),
            tmp_path / "artifacts",
        )

    assert error.value.code == "lifecycle_component_missing"


def test_deploy_plan_composes_engine_contract_steps(tmp_path: Path) -> None:
    artifact_directory = _write_artifact(tmp_path)
    context = _context(tmp_path)
    verified = verify_artifact(
        artifact_directory,
        ResourceId("crm-backend"),
        ReleaseId(RELEASE),
        SCHEMAS,
    )

    plan = plan_deploy(
        context,
        _crm_backend(EXAMPLES),
        ReleaseId(RELEASE),
        verified,
        DeployOptions(receipt_directory=tmp_path / "releases"),
    )

    render, playbook = plan.steps
    assert playbook.timeout_seconds == STEP_TIMEOUT_SECONDS
    assert "cloudfall_engine" in render.argv
    assert str(context.inventory_file) in render.argv
    assert playbook.argv[-1].endswith("deploy.yml")
    assert playbook.environment["ANSIBLE_CONFIG"].endswith("ansible.cfg")
    extra_vars = json.loads(playbook.argv[playbook.argv.index("--extra-vars") + 1])
    assert extra_vars["cloudfall_deploy_component_id"] == "crm-backend"
    assert extra_vars["cloudfall_deploy_release"] == RELEASE
    assert extra_vars["cloudfall_deploy_artifact_sha256"] == verified.sha256
    assert extra_vars["cloudfall_deploy_receipt_directory"] == str(
        tmp_path / "releases"
    )
    # The release command's output stays under tmp/, out of the record (D-16).
    assert extra_vars["cloudfall_deploy_output_directory"] == str(
        (context.project_directory / "tmp" / "output" / "releases").resolve()
    )
    assert extra_vars["cloudfall_deploy_output_reference_directory"] == (
        "tmp/output/releases"
    )


def _crm_backend(project: Path) -> ComponentInventory:
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    return find_component(inventory, ResourceId("crm-backend"))


def _project_with_stop_timeout(tmp_path: Path, seconds: int) -> Path:
    project = tmp_path / "project"
    copy_examples(project)
    path = project / "components" / "crm-backend.yaml"
    text = path.read_text(encoding="utf-8")
    declared = '      - "8100"\n'
    assert declared in text
    path.write_text(
        text.replace(
            declared, f"{declared}    stop:\n      timeoutSeconds: {seconds}\n"
        ),
        encoding="utf-8",
    )
    return project


def test_restart_rollback_and_deploy_keep_the_step_limit_without_a_stop_timeout(
    tmp_path: Path,
) -> None:
    context = _context(tmp_path)
    component = _crm_backend(EXAMPLES)

    for plan in (
        plan_restart(context, component),
        plan_rollback(context, component, ReleaseId(RELEASE)),
    ):
        assert plan.steps[-1].timeout_seconds == STEP_TIMEOUT_SECONDS


def test_the_playbook_limit_covers_the_stop_timeout_of_every_restart(
    tmp_path: Path,
) -> None:
    """A slow stop is waited for, not reported as a failed run (#497)."""
    project = _project_with_stop_timeout(tmp_path, 1800)
    context = EngineContext(
        project_directory=project,
        schema_directory=SCHEMAS,
        engine_directory=ENGINE,
        inventory_file=tmp_path / "inventory.json",
    )
    component = _crm_backend(project)
    assert len(component.server_ids) == 2
    artifact = verify_artifact(
        _write_artifact(tmp_path), component.resource_id, ReleaseId(RELEASE), SCHEMAS
    )

    restart = plan_restart(context, component).steps[-1]
    rollback = plan_rollback(context, component, ReleaseId(RELEASE)).steps[-1]
    deployment = plan_deploy(
        context, component, ReleaseId(RELEASE), artifact, DeployOptions()
    ).steps[-1]

    # One restart per server, one at a time.
    assert restart.timeout_seconds == STEP_TIMEOUT_SECONDS + 2 * 1800
    assert rollback.timeout_seconds == STEP_TIMEOUT_SECONDS + 2 * 1800
    # A failed gate restarts every server switched so far once more.
    assert deployment.timeout_seconds == STEP_TIMEOUT_SECONDS + 4 * 1800
    assert restart_playbook_timeout(component, 1) == STEP_TIMEOUT_SECONDS + 1800


def test_health_plan_targets_the_health_playbook(tmp_path: Path) -> None:
    plan = plan_health(_context(tmp_path), ResourceId("crm-backend"))

    assert plan.action == "health"
    assert plan.steps[-1].argv[-1].endswith("health.yml")


def test_cli_deploy_reports_a_missing_artifact(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(
        [
            "deploy",
            "--project",
            str(EXAMPLES),
            "crm-backend",
            "--release",
            RELEASE,
            "--schemas",
            str(SCHEMAS),
            "--engine",
            str(ENGINE),
            "--artifacts",
            str(tmp_path / "artifacts"),
            "--inventory-file",
            str(tmp_path / "inventory.json"),
            "--releases",
            str(tmp_path / "releases"),
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 4
    assert payload["error"]["code"] == "PRECONDITION"
    assert payload["error"]["context"]["code"] == "lifecycle_artifact_missing"


def _cli_lifecycle(
    argv: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any]]:
    exit_code = main(
        [
            *argv,
            "--project",
            str(EXAMPLES),
            "--schemas",
            str(SCHEMAS),
            "--engine",
            str(ENGINE),
            "--inventory-file",
            str(tmp_path / "inventory.json"),
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, dict)
    return exit_code, payload


@pytest.mark.parametrize(
    ("argv", "action"),
    [
        (["restart", "crm-backend"], "restart"),
        (["rollback", "crm-backend", "--release", RELEASE], "rollback"),
    ],
)
def test_cli_server_changes_show_a_plan_without_yes(
    argv: list[str],
    action: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code, payload = _cli_lifecycle(argv, tmp_path, capsys)

    assert exit_code == 0
    assert payload["data"]["status"] == "plan"
    assert payload["data"]["effect"] == "would_update"
    assert payload["meta"]["dry_run"] is True
    assert payload["data"]["action"] == action
    assert payload["data"]["component"] == "crm-backend"
    assert payload["data"]["servers"]
    assert "Id(" not in str(payload["data"]["would_run"])
    assert "--yes" in str(payload["data"]["instruction"])
    assert not (tmp_path / "inventory.json").exists()


def test_cli_deploy_plan_verifies_the_artifact(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    artifacts = _write_artifact(tmp_path)

    exit_code, payload = _cli_lifecycle(
        [
            "deploy",
            "crm-backend",
            "--release",
            RELEASE,
            "--artifacts",
            str(artifacts),
        ],
        tmp_path,
        capsys,
    )

    assert exit_code == 0
    assert payload["data"]["status"] == "plan"
    assert payload["data"]["effect"] == "would_update"
    assert payload["meta"]["dry_run"] is True
    assert payload["data"]["release"] == RELEASE
    would_run = str(payload["data"]["would_run"])
    assert f"release {RELEASE} of component crm-backend" in would_run
    assert not (tmp_path / "inventory.json").exists()


def test_cli_plan_mode_still_rejects_an_undeclared_component(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    exit_code, payload = _cli_lifecycle(["restart", "ghost"], tmp_path, capsys)

    assert exit_code == 4
    error = payload["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "lifecycle_component_missing"


def test_cli_data_migration_plan_checks_the_source_url_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source_url_file = tmp_path / "source.url"
    argv = [
        "data",
        "copy",
        "postgresql-main",
        "--database",
        "crm",
        "--source-url-file",
        str(source_url_file),
    ]

    exit_code, payload = _cli_lifecycle(argv, tmp_path, capsys)
    assert exit_code == 4
    error = payload["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "lifecycle_source_url_missing"

    source_url_file.write_text("postgresql://u:p@db.example.test/crm\n")
    exit_code, payload = _cli_lifecycle(argv, tmp_path, capsys)
    assert exit_code == 0
    assert payload["data"]["status"] == "plan"
    assert payload["data"]["effect"] == "would_update"
    assert payload["meta"]["dry_run"] is True
    assert payload["data"]["service"] == "postgresql-main"
    assert "u:p@" not in json.dumps(payload)


def test_s007_14_data_copy_plan_names_the_selected_schemas(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source_url_file = tmp_path / "source.url"
    source_url_file.write_text("postgresql://u:p@db.example.test/crm\n")
    argv = [
        "data",
        "copy",
        "postgresql-main",
        "--database",
        "crm",
        "--source-url-file",
        str(source_url_file),
    ]

    exit_code, payload = _cli_lifecycle(
        [*argv, "--source-schema", "public", "--source-schema", "app"],
        tmp_path,
        capsys,
    )
    assert exit_code == 0
    assert payload["meta"]["dry_run"] is True
    assert "dump schemas app, public of the database" in str(
        payload["data"]["would_run"]
    )

    exit_code, payload = _cli_lifecycle(argv, tmp_path, capsys)
    assert exit_code == 0
    assert "dump every non-system schema of the database" in str(
        payload["data"]["would_run"]
    )


@pytest.mark.parametrize(
    "schemas",
    [
        ["Bad;Name"],
        ["app", "app"],
        [""],
        ["{{ lookup('pipe', 'id') }}"],
        ["{% raw %}"],
        ["app\t"],
        ["Public"],
        ["1app"],
        ['app"'],
        ["x" * 64],
    ],
)
@pytest.mark.parametrize("confirmed", [False, True])
def test_s007_12_data_copy_refuses_a_malformed_or_repeated_schema(
    schemas: list[str],
    confirmed: bool,  # noqa: FBT001 - a pytest parameter.
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A name reaches the engine as an extra var, which Ansible templates."""
    source_url_file = tmp_path / "source.url"
    source_url_file.write_text("postgresql://u:p@db.example.test/crm\n")
    flags = [argument for name in schemas for argument in ("--source-schema", name)]

    exit_code, payload = _cli_lifecycle(
        [
            "data",
            "copy",
            "postgresql-main",
            "--database",
            "crm",
            "--source-url-file",
            str(source_url_file),
            *flags,
            *(["--yes"] if confirmed else []),
        ],
        tmp_path,
        capsys,
    )

    assert exit_code == 4
    assert payload["error"]["code"] == "PRECONDITION"
    assert payload["error"]["context"]["code"] == "data_copy_schema_invalid"
    assert "u:p@" not in json.dumps(payload)
    # The inventory render is every playbook run's first step.
    assert not (tmp_path / "inventory.json").exists()


@pytest.mark.parametrize("schema", ["a\nb", "app\n"])
def test_data_copy_argv_refuses_a_schema_with_a_newline_before_the_command(
    schema: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI framework refuses a newline in any argv value as a usage error."""
    source_url_file = tmp_path / "source.url"
    source_url_file.write_text("postgresql://u:p@db.example.test/crm\n")

    exit_code, payload = _cli_lifecycle(
        [
            "data",
            "copy",
            "postgresql-main",
            "--database",
            "crm",
            "--source-url-file",
            str(source_url_file),
            "--source-schema",
            schema,
            "--yes",
        ],
        tmp_path,
        capsys,
    )

    assert exit_code == 2
    assert payload["error"]["code"] == "ARG_ERROR"
    assert not (tmp_path / "inventory.json").exists()


def test_s007_12_data_copy_takes_the_longest_schema_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source_url_file = tmp_path / "source.url"
    source_url_file.write_text("postgresql://u:p@db.example.test/crm\n")
    longest = "_" + "a1" * 31

    exit_code, payload = _cli_lifecycle(
        [
            "data",
            "copy",
            "postgresql-main",
            "--database",
            "crm",
            "--source-url-file",
            str(source_url_file),
            "--source-schema",
            longest,
        ],
        tmp_path,
        capsys,
    )

    assert exit_code == 0, payload
    assert f"dump schema {longest} of the database" in str(
        payload["data"]["would_run"]
    )


def _git(*arguments: str) -> None:
    subprocess.run(  # noqa: S603 - fixture repository setup.
        [
            shutil.which("git") or "git",
            "-c",
            "user.email=test@example.test",
            "-c",
            "user.name=Cloudfall Test",
            *arguments,
        ],
        capture_output=True,
        check=True,
    )


def test_release_artifact_build_reads_the_engine_envelope(tmp_path: Path) -> None:
    """The real engine answers a treaty envelope; the release id is under data.

    PR #4 moved the engine to treaty and ``migrate --build`` read the release
    from the top level, so every build step failed with no release id.
    """
    repository = tmp_path / "repository"
    repository.mkdir()
    _git("-C", str(repository), "-c", "init.defaultBranch=main", "init", "--quiet")
    (repository / "app.py").write_text("print('crm')\n", encoding="utf-8")
    _git("-C", str(repository), "add", ".")
    _git("-C", str(repository), "commit", "--quiet", "--message", "initial")
    project = tmp_path / "project"
    copy_examples(project)
    component = project / "components" / "crm-backend.yaml"
    component.write_text(
        component.read_text(encoding="utf-8").replace(
            "https://github.com/example/crm-backend.git", f"file://{repository}"
        ),
        encoding="utf-8",
    )
    context = EngineContext(
        project_directory=project,
        schema_directory=SCHEMAS,
        engine_directory=ENGINE,
        inventory_file=tmp_path / "inventory.json",
    )

    built = build_release_artifact(
        context, ResourceId("crm-backend"), "main", tmp_path / "artifacts"
    )

    assert built["status"] == "ok"
    assert isinstance(built["release"], str)
    assert Path(str(built["archive"])).is_file()


def test_s002_7_the_sdk_leaves_the_build_limit_to_the_engine(
    tmp_path: Path,
) -> None:
    """The SDK and MCP path must not cut a build at ``STEP_TIMEOUT_SECONDS``.

    The engine allows the clone plus every declared step timeout, which can
    add up past one hour, so the artifact step carries no limit of its own.
    """
    recorded: list[ExecutionStep] = []

    def record(step: ExecutionStep) -> StepRun:
        recorded.append(step)
        return subprocess_step(step)

    repository = tmp_path / "repository"
    repository.mkdir()
    _git("-C", str(repository), "-c", "init.defaultBranch=main", "init", "--quiet")
    (repository / "app.py").write_text("print('crm')\n", encoding="utf-8")
    _git("-C", str(repository), "add", ".")
    _git("-C", str(repository), "commit", "--quiet", "--message", "initial")
    project = tmp_path / "project"
    copy_examples(project)
    component = project / "components" / "crm-backend.yaml"
    component.write_text(
        component.read_text(encoding="utf-8").replace(
            "https://github.com/example/crm-backend.git", f"file://{repository}"
        ),
        encoding="utf-8",
    )
    context = EngineContext(
        project_directory=project,
        schema_directory=SCHEMAS,
        engine_directory=ENGINE,
        inventory_file=tmp_path / "inventory.json",
        run=record,
    )

    build_release_artifact(
        context, ResourceId("crm-backend"), "main", tmp_path / "artifacts"
    )

    assert [step.timeout_seconds for step in recorded] == [None]


def test_backup_receipt_schema_accepts_the_playbook_shape() -> None:
    receipt = {
        "apiVersion": "cloudfall/v1",
        "kind": "BackupReceipt",
        "metadata": {
            "id": "postgresql-main-restore-check",
            "description": "Backup operation receipt written by backup.yml",
        },
        "spec": {
            "service": "postgresql-main",
            "server": "h1",
            "action": "restore-check",
            "executedAt": "2026-09-11T10:00:00Z",
            "summary": "restore check passed for crm: latest.dump",
        },
    }

    SchemaCatalog(SCHEMAS).validate_named(
        "backup-receipt.schema.json", receipt
    )


@pytest.mark.parametrize(
    "content",
    [b"not json", b"\xff{}", b"[" * 100_000],
    ids=["not json", "not utf-8", "deep nesting"],
)
def test_a_backup_receipt_that_cannot_be_decoded_is_refused(
    tmp_path: Path, content: bytes
) -> None:
    """#902: the refusal names the file, not its content, with no traceback."""
    receipts = tmp_path / "receipts"
    receipt = receipts / "postgresql-main-backup.json"

    def run(step: ExecutionStep) -> StepRun:
        if step.argv[-1].endswith("backup.yml"):
            receipts.mkdir(parents=True, exist_ok=True)
            receipt.write_bytes(content)
        return subprocess.CompletedProcess(step.argv, 0, "", "")

    context = EngineContext(
        project_directory=EXAMPLES,
        schema_directory=SCHEMAS,
        engine_directory=ENGINE,
        inventory_file=tmp_path / "inventory.json",
        run=run,
    )

    with pytest.raises(LifecycleError) as error:
        backup_service(context, ResourceId("postgresql-main"), receipts)

    assert error.value.code == "lifecycle_execution_failed"
    assert str(receipt) in error.value.detail
    assert content.decode(errors="replace")[:20] not in error.value.detail
    assert isinstance(error.value.__cause__, ValueError | RecursionError)


@pytest.mark.parametrize(
    "content",
    [
        b"[]",
        b'"leaked-value"',
        b'{"kind": "BackupReceipt", "spec": {"service": "leaked-value"}}',
    ],
    ids=["a list", "a string", "schema-invalid"],
)
def test_a_backup_receipt_that_is_not_a_receipt_is_refused(
    tmp_path: Path, content: bytes
) -> None:
    """#902: JSON that isn't a receipt is refused naming the file, not a crash."""
    receipts = tmp_path / "receipts"
    receipt = receipts / "postgresql-main-backup.json"

    def run(step: ExecutionStep) -> StepRun:
        if step.argv[-1].endswith("backup.yml"):
            receipts.mkdir(parents=True, exist_ok=True)
            receipt.write_bytes(content)
        return subprocess.CompletedProcess(step.argv, 0, "", "")

    context = EngineContext(
        project_directory=EXAMPLES,
        schema_directory=SCHEMAS,
        engine_directory=ENGINE,
        inventory_file=tmp_path / "inventory.json",
        run=run,
    )

    with pytest.raises(LifecycleError) as error:
        backup_service(context, ResourceId("postgresql-main"), receipts)

    assert error.value.code == "lifecycle_execution_failed"
    assert str(receipt) in error.value.detail
    assert "leaked-value" not in f"{error.value.detail} {error.value.context}"
    assert isinstance(error.value.__cause__, ValidationError)
