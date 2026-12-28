"""S-026: a BackupTarget, a service's backup.offHost, and the target's login key."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml
from clickhouse_project import clickhouse_service
from clickhouse_project import write_project as write_clickhouse_project
from cloudfall.app import _lifecycle_failed
from cloudfall.domain import AgeRecipient, SshHostKey
from cloudfall.inventory import PlatformInventory
from cloudfall.lifecycle import EngineContext, ExecutionStep, converge_services
from cloudfall.lifecycle_error import LifecycleError
from cloudfall.secrets import SopsSecretProvider
from cloudfall.validation import ConfigValidationError, validate_config
from examples_project import copy_examples

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
CLOUDFALL = Path(sys.executable).with_name("cloudfall")
HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
)
RECIPIENT = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
LOGIN_KEY = "synthetic-backup-target-login-key"
TARGET = "tenant-acme"
POSTGRESQL = "postgresql-main"
KEY_FILE = Path("secrets") / "production" / "backup-targets" / f"{TARGET}.env"


def _sftp(**fields: object) -> dict[str, object]:
    """Return the spec's target, with ``fields`` replaced; ``None`` drops one."""
    sftp: dict[str, object] = {
        "host": "u123456-sub1.your-storagebox.de",
        "port": 23,
        "user": "u123456-sub1",
        "path": "/home/backups",
        "hostKey": HOST_KEY,
        "quotaGb": 100,
    }
    sftp.update(fields)
    return {key: value for key, value in sftp.items() if value is not None}


def _write_target(project: Path, sftp: dict[str, object], name: str = TARGET) -> None:
    targets = project / "backup-targets"
    targets.mkdir(exist_ok=True)
    document = {
        "apiVersion": "cloudfall/v1",
        "kind": "BackupTarget",
        "metadata": {"id": name, "description": "Tenant Acme's Storage Box"},
        "spec": {"sftp": sftp},
    }
    (targets / f"{name}.yaml").write_text(
        yaml.safe_dump(document, sort_keys=False), encoding="utf-8"
    )


def _off_host(**fields: object) -> dict[str, object]:
    off_host: dict[str, object] = {
        "target": TARGET,
        "retentionDays": 30,
        "encryption": {"age": {"recipients": [RECIPIENT]}},
    }
    off_host.update(fields)
    return {key: value for key, value in off_host.items() if value is not None}


def _edit_service(project: Path, name: str, **spec: object) -> None:
    """Set ``backup.offHost`` from ``off_host`` and any other spec fields."""
    path = project / "services" / f"{name}.yaml"
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    off_host = spec.pop("off_host", None)
    document["spec"].update(spec)
    if off_host is not None:
        document["spec"]["backup"]["offHost"] = off_host
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")


def _project(
    tmp_path: Path,
    *,
    sftp: dict[str, object] | None = None,
    off_host: dict[str, object] | None = None,
    declare: bool = True,
) -> Path:
    project = copy_examples(tmp_path / "project")
    if declare:
        _write_target(project, sftp if sftp is not None else _sftp())
    if off_host is not None:
        _edit_service(project, POSTGRESQL, off_host=off_host)
    return project


def _refusal(project: Path) -> str:
    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)
    return error.value.issue.code


def _config_invalid(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Assert ``config validate`` answers ``CONFIG_INVALID``."""
    from cloudfall.cli import main  # noqa: PLC0415 - the CLI under test

    exit_code = main(["config", "validate", "--project", str(project)])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code != 0
    assert payload["error"]["code"] == "CONFIG_INVALID", payload


# proves: S-026-1
def test_s026_1_a_target_with_host_user_path_and_host_key_validates(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, off_host=_off_host())

    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))

    (target,) = inventory.backup_targets
    assert (target.resource_id.value, target.host.value) == (
        TARGET,
        "u123456-sub1.your-storagebox.de",
    )
    assert (target.port.value, target.user.value, target.path.value) == (
        23,
        "u123456-sub1",
        "/home/backups",
    )
    assert target.host_key == SshHostKey(HOST_KEY)
    (service,) = (
        item for item in inventory.services if item.resource_id.value == POSTGRESQL
    )
    assert service.backup is not None
    assert service.backup.off_host is not None
    assert service.backup.off_host.target.value == TARGET
    assert service.backup.off_host.encryption.recipients == (AgeRecipient(RECIPIENT),)


def test_s026_1_port_and_quota_are_optional(tmp_path: Path) -> None:
    project = _project(tmp_path, sftp=_sftp(port=None, quotaGb=None))

    (target,) = PlatformInventory.from_state(
        validate_config(project, SCHEMAS)
    ).backup_targets

    assert (target.port.value, target.quota_gb) == (22, None)


def test_s026_1_a_plaintext_copy_is_written_down_as_none(tmp_path: Path) -> None:
    project = _project(tmp_path, off_host=_off_host(encryption="none"))

    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))

    off_hosts = [
        item.backup.off_host
        for item in inventory.services
        if item.backup is not None and item.backup.off_host is not None
    ]
    assert [item.encryption.recipients for item in off_hosts] == [()]


# proves: S-026-1
@pytest.mark.parametrize("field", ["host", "user", "path", "hostKey"])
def test_s026_1_a_target_missing_a_required_field_is_refused(
    tmp_path: Path, field: str, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, sftp=_sftp(**{field: None}))

    assert _refusal(project) == "schema_validation_failed"
    _config_invalid(project, capsys)


# proves: S-026-1
@pytest.mark.parametrize("path", ["home/backups", "./backups", "/home/../etc"])
def test_s026_1_a_relative_path_is_refused(
    tmp_path: Path, path: str, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, sftp=_sftp(path=path))

    assert _refusal(project) == "schema_validation_failed"
    _config_invalid(project, capsys)


# proves: S-026-1
@pytest.mark.parametrize(
    "host_key",
    [
        pytest.param(f"{HOST_KEY}\n{HOST_KEY}", id="two lines"),
        pytest.param(f"u123456.your-storagebox.de {HOST_KEY}", id="a host name"),
        pytest.param(f"{HOST_KEY} root@box", id="a comment"),
        pytest.param("ssh-dss AAAAB3NzaC1kc3MAAACBAP", id="another algorithm"),
        pytest.param("ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAABAQ", id="another key"),
        pytest.param("ssh-ed25519", id="no key data"),
    ],
)
def test_s026_1_a_host_key_that_is_not_one_key_line_is_refused(
    tmp_path: Path, host_key: str, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, sftp=_sftp(hostKey=host_key))

    assert _refusal(project) in {
        "schema_validation_failed",
        "backup_target_field_invalid",
    }
    _config_invalid(project, capsys)


def test_s026_1_a_host_key_with_a_trailing_newline_is_refused(
    tmp_path: Path,
) -> None:
    # The schema's `$` matches before a final newline in Python's `re`
    project = _project(tmp_path, sftp=_sftp(hostKey=f"{HOST_KEY}\n"))

    assert _refusal(project) == "backup_target_field_invalid"


# proves: S-026-1
def test_s026_1_an_off_host_naming_an_undeclared_target_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, off_host=_off_host(), declare=False)

    assert _refusal(project) == "backup_target_missing"
    _config_invalid(project, capsys)


# proves: S-026-1
def test_s026_1_an_off_host_without_encryption_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, off_host=_off_host(encryption=None))

    assert _refusal(project) == "schema_validation_failed"
    _config_invalid(project, capsys)


# proves: S-026-1
@pytest.mark.parametrize(
    ("recipient", "code"),
    [
        pytest.param(HOST_KEY, "schema_validation_failed", id="an SSH key"),
        pytest.param(RECIPIENT.upper(), "schema_validation_failed", id="upper case"),
        pytest.param(
            "AGE-SECRET-KEY-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGP",
            "schema_validation_failed",
            id="an age identity",
        ),
        pytest.param(
            RECIPIENT[:-1] + "q",
            "service_backup_age_recipient_invalid",
            id="a broken checksum",
        ),
    ],
)
def test_s026_1_an_age_recipient_that_is_not_an_age1_key_is_refused(
    tmp_path: Path, recipient: str, code: str, capsys: pytest.CaptureFixture[str]
) -> None:
    off_host = _off_host(encryption={"age": {"recipients": [recipient]}})
    project = _project(tmp_path, off_host=off_host)

    assert _refusal(project) == code
    _config_invalid(project, capsys)


def test_s026_1_an_empty_recipient_list_is_refused(tmp_path: Path) -> None:
    project = _project(
        tmp_path, off_host=_off_host(encryption={"age": {"recipients": []}})
    )

    assert _refusal(project) == "schema_validation_failed"


@pytest.mark.parametrize("kind_service", [POSTGRESQL, "redis-cache"])
def test_s026_1_postgresql_and_redis_take_an_off_host(
    tmp_path: Path, kind_service: str
) -> None:
    project = _project(tmp_path)
    _edit_service(project, kind_service, off_host=_off_host())

    validate_config(project, SCHEMAS)


# proves: S-026-1
def test_s026_1_an_off_host_on_another_kind_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    service = clickhouse_service()
    spec = service["spec"]
    assert isinstance(spec, dict)
    spec["backup"]["offHost"] = _off_host()
    project = write_clickhouse_project(tmp_path / "project", service)
    _write_target(project, _sftp())

    assert _refusal(project) == "service_backup_off_host_kind"
    _config_invalid(project, capsys)


# S-026-2: the login key


FAKE_SOPS = f"""#!{sys.executable}
import sys
args = sys.argv[1:]
if args[0] == "--decrypt":
    lines = open(args[1], encoding="utf-8").read().splitlines()
    sys.stdout.write("".join(l + "\\n" for l in lines if not l.startswith("sops_")))
else:
    sys.stdout.write(sys.stdin.read() + "sops_mac=fake\\n")
"""


def _cli_project(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Return the examples with both services copying to the target, on h1 and h2."""
    project = _project(tmp_path, off_host=_off_host())
    _edit_service(project, "redis-cache", server="h2", off_host=_off_host())
    (project / ".sops.yaml").write_text(
        "creation_rules:\n  - path_regex: secrets/.*\\.env$\n    age: age1example\n",
        encoding="utf-8",
    )
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "sops").write_text(FAKE_SOPS, encoding="utf-8")
    (tools / "sops").chmod(0o755)
    environment = {
        **os.environ,
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
        "CLOUDFALL_TEST_KEY": LOGIN_KEY,
    }
    return project, environment


def _cloudfall(
    project: Path, environment: dict[str, str], *argv: str
) -> tuple[int, dict[str, object]]:
    done = subprocess.run(  # noqa: S603 - the installed CLI, fixed arguments
        [str(CLOUDFALL), *argv, "--project", str(project)],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        stdin=subprocess.DEVNULL,
        timeout=300,
    )
    assert LOGIN_KEY not in done.stdout + done.stderr
    return done.returncode, json.loads(done.stdout)


def _key_states(
    project: Path, environment: dict[str, str]
) -> dict[str, list[tuple[str, str, str]]]:
    code, envelope = _cloudfall(project, environment, "requirements", "show")
    assert code == 0, envelope
    data = envelope["data"]
    assert isinstance(data, dict)
    return {
        server["server"]: [
            (item["owner"]["kind"], item["owner"]["id"], item["state"])
            for item in server["requirements"]
            if item["name"] == "backup-target-ssh-key"
        ]
        for server in data["servers"]
    }


# proves: S-026-2
def test_s026_2_every_copying_server_needs_the_key_until_it_is_input(
    tmp_path: Path,
) -> None:
    project, environment = _cli_project(tmp_path)

    assert _key_states(project, environment) == {
        "h1": [("BackupTarget", TARGET, "needs-input")],
        "h2": [("BackupTarget", TARGET, "needs-input")],
    }

    code, envelope = _cloudfall(
        project,
        environment,
        "secrets",
        "input",
        "backup-target-ssh-key",
        "--owner",
        TARGET,
        "--value-from-env",
        "CLOUDFALL_TEST_KEY",
    )

    assert code == 0, envelope
    assert (project / KEY_FILE).is_file()
    assert _key_states(project, environment) == {
        "h1": [("BackupTarget", TARGET, "met")],
        "h2": [("BackupTarget", TARGET, "met")],
    }


# proves: S-026-2
def test_s026_2_two_services_on_one_server_need_the_key_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from cloudfall.cli import main  # noqa: PLC0415 - the CLI under test

    project = _project(tmp_path, off_host=_off_host())
    _edit_service(project, "redis-cache", off_host=_off_host(encryption="none"))

    assert main(["requirements", "show", "--project", str(project)]) == 0
    payload = json.loads(capsys.readouterr().out)

    keys = [
        (server["server"], item["spec"]["path"], item["spec"]["reference"])
        for server in payload["data"]["servers"]
        for item in server["requirements"]
        if item["name"] == "backup-target-ssh-key"
    ]
    assert keys == [
        (
            "h1",
            f"/etc/cloudfall/backup-targets/{TARGET}/ssh-key",
            {
                "environment": "production",
                "path": f"/backup-targets/{TARGET}",
                "key": "SSH_PRIVATE_KEY",
            },
        )
    ]


def test_s026_2_a_project_without_off_host_needs_no_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from cloudfall.cli import main  # noqa: PLC0415 - the CLI under test

    project = _project(tmp_path)

    assert main(["requirements", "show", "--project", str(project)]) == 0
    payload = json.loads(capsys.readouterr().out)

    assert "backup-target-ssh-key" not in json.dumps(payload)


@dataclass(frozen=True)
class Finished:
    """A step that exited 0 and printed nothing."""

    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


class Recorder:
    """Every step a converge started."""

    def __init__(self) -> None:
        """Start with nothing recorded."""
        self.steps: list[ExecutionStep] = []

    def __call__(self, step: ExecutionStep) -> Finished:
        """Record the step; it succeeds."""
        self.steps.append(step)
        return Finished()


def _converge(project: Path) -> Recorder:
    recorder = Recorder()
    converge_services(
        EngineContext(
            project_directory=project,
            schema_directory=SCHEMAS,
            engine_directory=ROOT / "engine",
            inventory_file=project / "tmp" / "ansible-inventory.json",
            run=recorder,
        ),
        SopsSecretProvider(
            secrets_directory=project / "secrets",
            decrypt=lambda path: path.read_text(encoding="utf-8"),
        ),
    )
    return recorder


# proves: S-026-2
def test_s026_2_services_converge_without_the_key_stops_before_any_change(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, off_host=_off_host())
    recorder = Recorder()

    with pytest.raises(LifecycleError) as error:
        converge_services(
            EngineContext(
                project_directory=project,
                schema_directory=SCHEMAS,
                engine_directory=ROOT / "engine",
                inventory_file=project / "tmp" / "ansible-inventory.json",
                run=recorder,
            ),
            SopsSecretProvider(secrets_directory=project / "secrets"),
        )

    assert error.value.code == "INPUT_REQUIRED"
    assert error.value.context["missing"] == [TARGET]
    assert error.value.context["inputs"] == [
        {
            "name": TARGET,
            "command": (
                "cloudfall secrets input backup-target-ssh-key "
                f"--owner BackupTarget/{TARGET}"
            ),
        }
    ]
    assert recorder.steps == []
    assert not (project / "tmp" / "ansible-inventory.json").exists()
    # The converge command answers it as exit 4, INPUT_REQUIRED
    answer = _lifecycle_failed(error.value)
    assert getattr(answer, "code", None) == "PRECONDITION"
    assert getattr(answer, "context", {})["code"] == "INPUT_REQUIRED"


# proves: S-026-2
def test_s026_2_migrate_without_the_key_reports_what_services_converge_does(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from cloudfall.cli import main  # noqa: PLC0415 - the CLI under test

    project = _project(tmp_path, off_host=_off_host())
    with pytest.raises(LifecycleError) as converge:
        _converge(project)
    refusal = _lifecycle_failed(converge.value)

    exit_code = main(
        ["migrate", "--project", str(project), "--build", "crm-backend=main", "--yes"]
    )
    payload = json.loads(capsys.readouterr().out)

    assert exit_code == 4, payload
    error = payload["error"]
    assert error["code"] == getattr(refusal, "code", None) == "PRECONDITION"
    # The envelope capitalises the message's first letter
    assert error["message"].casefold() == converge.value.detail.casefold()
    assert error["context"] == getattr(refusal, "context", None)
    assert error["context"]["code"] == "INPUT_REQUIRED"
    assert error["context"]["missing"] == [TARGET]
    assert error["context"]["inputs"] == [
        {
            "name": TARGET,
            "command": (
                "cloudfall secrets input backup-target-ssh-key "
                f"--owner BackupTarget/{TARGET}"
            ),
        }
    ]
    assert not (project / "tmp" / "plan.json").exists()


def test_s026_2_an_unreadable_key_file_stops_the_converge_as_a_services_secret(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, off_host=_off_host())
    (project / KEY_FILE).parent.mkdir(parents=True)
    (project / KEY_FILE).write_text(f"{LOGIN_KEY}\n", encoding="utf-8")
    recorder = Recorder()

    with pytest.raises(LifecycleError) as error:
        converge_services(
            EngineContext(
                project_directory=project,
                schema_directory=SCHEMAS,
                engine_directory=ROOT / "engine",
                inventory_file=project / "tmp" / "ansible-inventory.json",
                run=recorder,
            ),
            SopsSecretProvider(secrets_directory=project / "secrets"),
        )

    assert error.value.code == "lifecycle_services_secret_unavailable"
    assert LOGIN_KEY not in error.value.detail
    assert recorder.steps == []


def test_s026_2_services_converge_runs_once_the_key_is_stored(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, off_host=_off_host())
    (project / KEY_FILE).parent.mkdir(parents=True)
    (project / KEY_FILE).write_text(f"SSH_PRIVATE_KEY={LOGIN_KEY}\n", encoding="utf-8")

    recorder = _converge(project)

    assert any(step.argv[-1].endswith("services.yml") for step in recorder.steps)
    for step in recorder.steps:
        assert LOGIN_KEY not in " ".join(step.argv)
