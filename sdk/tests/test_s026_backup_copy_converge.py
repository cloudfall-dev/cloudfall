"""S-026-3 and S-026-8: what ``services converge`` hands the copy step.

The rendered inventory carries each copying server's targets (address, path,
pinned host key) and each service's ``backup.offHost``; the target's login
key reaches ``services.yml`` only as the path of a ``0600`` file staged for
the run and removed after it, never on the command line or in the inventory.
"""

from __future__ import annotations

import base64
import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from cloudfall.lifecycle import EngineContext, ExecutionStep, converge_services
from cloudfall.secrets import SopsSecretProvider
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from examples_project import copy_examples

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
TARGET = "tenant-acme"
RECIPIENT = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
)


def _key() -> bytes:
    return Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )


def _project(tmp_path: Path, key: bytes) -> Path:
    project = copy_examples(tmp_path / "project")
    (project / "backup-targets").mkdir()
    (project / "backup-targets" / f"{TARGET}.yaml").write_text(
        yaml.safe_dump(
            {
                "apiVersion": "cloudfall/v1",
                "kind": "BackupTarget",
                "metadata": {"id": TARGET},
                "spec": {
                    "sftp": {
                        "host": "u123456-sub1.your-storagebox.de",
                        "port": 23,
                        "user": "u123456-sub1",
                        "path": "/home/backups",
                        "hostKey": HOST_KEY,
                        "quotaGb": 100,
                    }
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    for name, encryption in (
        ("postgresql-main", {"age": {"recipients": [RECIPIENT]}}),
        ("redis-cache", "none"),
    ):
        path = project / "services" / f"{name}.yaml"
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        document["spec"]["backup"]["offHost"] = {
            "target": TARGET,
            "retentionDays": 30,
            "encryption": encryption,
        }
        path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    stored = project / "secrets" / "production" / "backup-targets" / f"{TARGET}.env"
    stored.parent.mkdir(parents=True)
    stored.write_text(
        f"SSH_PRIVATE_KEY={base64.b64encode(key).decode('ascii')}\n", encoding="utf-8"
    )
    return project


@dataclass(frozen=True)
class Finished:
    """A step that exited 0 and printed nothing."""

    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


@dataclass
class Runner:
    """Renders the inventory for real; records services.yml and its staged keys."""

    steps: list[ExecutionStep] = field(default_factory=list)
    staged: dict[str, tuple[str, int]] = field(default_factory=dict)

    def __call__(self, step: ExecutionStep) -> Finished:
        """Run the inventory render; read each staged key while services.yml runs."""
        self.steps.append(step)
        if step.description == "render Ansible inventory":
            subprocess.run(step.argv, check=True, capture_output=True, timeout=120)  # noqa: S603 - the engine's own render
        elif step.argv[-1].endswith("services.yml"):
            extra = json.loads(step.argv[step.argv.index("--extra-vars") + 1])
            staged = extra.get("cloudfall_services_backup_target_keys", {})
            for server, keys in staged.items():
                for target, source in keys.items():
                    path = Path(source)
                    self.staged[f"{server}/{target}"] = (
                        path.read_text(encoding="utf-8"),
                        path.stat().st_mode & 0o777,
                    )
        return Finished()


def _converge(project: Path) -> Runner:
    runner = Runner()
    converge_services(
        EngineContext(
            project_directory=project,
            schema_directory=SCHEMAS,
            engine_directory=ROOT / "engine",
            inventory_file=project / "tmp" / "ansible-inventory.json",
            run=runner,
        ),
        SopsSecretProvider(
            secrets_directory=project / "secrets",
            decrypt=lambda path: path.read_text(encoding="utf-8"),
        ),
    )
    return runner


def _plain(value: object) -> object:
    """Read the rendered inventory without its ``__ansible_unsafe`` markers."""
    if isinstance(value, dict):
        if set(value) == {"__ansible_unsafe"}:
            return value["__ansible_unsafe"]
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def _services_step(runner: Runner) -> ExecutionStep:
    (step,) = (item for item in runner.steps if item.argv[-1].endswith("services.yml"))
    return step


# proves: S-026-3
def test_s026_3_the_inventory_carries_the_targets_and_each_off_host(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, _key())

    _converge(project)

    rendered = _plain(
        json.loads(
            (project / "tmp" / "ansible-inventory.json").read_text(encoding="utf-8")
        )
    )
    assert isinstance(rendered, dict)
    host = rendered["all"]["children"]["cloudfall_servers"]["hosts"]["h1"]
    assert host["cloudfall_backup_targets"] == {
        TARGET: {
            "host": "u123456-sub1.your-storagebox.de",
            "port": 23,
            "user": "u123456-sub1",
            "path": "/home/backups",
            "hostKey": HOST_KEY,
            "quotaGb": 100,
            "services": {"postgresql-main": "postgres", "redis-cache": "redis"},
        }
    }
    off_hosts = {
        service["id"]: service["backup"]["offHost"]
        for service in host["cloudfall_services"]
    }
    assert off_hosts == {
        "postgresql-main": {
            "target": TARGET,
            "retentionDays": 30,
            "recipients": [RECIPIENT],
        },
        "redis-cache": {"target": TARGET, "retentionDays": 30, "recipients": []},
    }
    other = rendered["all"]["children"]["cloudfall_servers"]["hosts"]["h2"]
    assert "cloudfall_backup_targets" not in other


# proves: S-026-8
def test_s026_8_the_key_reaches_services_yml_as_a_staged_file_only(
    tmp_path: Path,
) -> None:
    key = _key()
    encoded = base64.b64encode(key).decode("ascii")
    project = _project(tmp_path, key)

    runner = _converge(project)

    assert runner.staged == {f"h1/{TARGET}": (encoded, 0o600)}
    extra = json.loads(
        _services_step(runner).argv[
            _services_step(runner).argv.index("--extra-vars") + 1
        ]
    )
    (source,) = extra["cloudfall_services_backup_target_keys"]["h1"].values()
    assert not Path(source).exists()
    inventory = (project / "tmp" / "ansible-inventory.json").read_text(encoding="utf-8")
    for step in runner.steps:
        said = " ".join(step.argv)
        assert encoded not in said
        for line in key.decode("ascii").splitlines()[1:-1]:
            assert line not in said
            assert line not in inventory
    assert encoded not in inventory


def test_s026_3_a_project_without_off_host_stages_no_key(tmp_path: Path) -> None:
    project = copy_examples(tmp_path / "project")

    runner = _converge(project)

    services = _services_step(runner)
    assert "cloudfall_services_backup_target_keys" not in " ".join(services.argv)
    rendered = (project / "tmp" / "ansible-inventory.json").read_text(encoding="utf-8")
    assert "cloudfall_backup_targets" not in rendered
    assert "offHost" not in rendered
