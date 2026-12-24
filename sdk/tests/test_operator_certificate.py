"""#704: ``logging operator-certificate`` issues the operator's gateway identity."""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

from cloudfall.domain import ResourceId
from cloudfall.pki import ProjectCa, load_or_create_ca
from cloudfall.secret_store import SecretStore
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from examples_project import copy_examples

CLOUDFALL = Path(sys.executable).with_name("cloudfall")
FAKE_SOPS = f"""#!{sys.executable}
'''Stand in for sops: "encrypts" by appending sops metadata, values stay in clear.'''
import sys

args = sys.argv[1:]
if args[0] == "--decrypt":
    with open(args[1], encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    kept = [line for line in lines if not line.startswith("sops_")]
    sys.stdout.write("".join(f"{{line}}\\n" for line in kept))
elif args[0] == "--encrypt":
    sys.stdout.write(sys.stdin.read() + "sops_mac=fake\\n")
else:
    sys.exit(f"unexpected sops call: {{args}}")
"""


def _decrypt(source: Path) -> str:
    return "".join(
        f"{line}\n"
        for line in source.read_text(encoding="utf-8").splitlines()
        if not line.startswith("sops_")
    )


def _encrypt(_target: Path, plaintext: str) -> str:
    return plaintext + "sops_mac=fake\n"


def _project(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Copy the examples; the CLI's environment points HOME into ``tmp_path``."""
    project = copy_examples(tmp_path / "project")
    tools = tmp_path / "tools"
    tools.mkdir()
    sops = tools / "sops"
    sops.write_text(FAKE_SOPS, encoding="utf-8")
    sops.chmod(0o755)
    (tmp_path / "home").mkdir()
    environment = {
        **os.environ,
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path / "home"),
    }
    return project, environment


def _operator_directory(environment: dict[str, str]) -> Path:
    home = Path(environment["HOME"])
    return home / ".config" / "cloudfall" / "operator" / "production" / "operations"


def _tree(directory: Path) -> set[Path]:
    return set(directory.rglob("*"))


def _project_ca(project: Path) -> ProjectCa:
    store = SecretStore(project / "secrets", decrypt=_decrypt, encrypt=_encrypt)
    ca, _ = load_or_create_ca(store, ResourceId("production"), dt.datetime.now(dt.UTC))
    return ca


def _issue(
    project: Path, environment: dict[str, str], *argv: str
) -> tuple[int, dict[str, object]]:
    done = subprocess.run(  # noqa: S603 - the installed CLI, fixed arguments
        [
            str(CLOUDFALL),
            "logging",
            "operator-certificate",
            *argv,
            "--project",
            str(project),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        stdin=subprocess.DEVNULL,
        timeout=300,
    )
    assert "PRIVATE KEY" not in done.stdout + done.stderr
    return done.returncode, json.loads(done.stdout)


def _error_code(envelope: dict[str, object]) -> object:
    error = envelope["error"]
    assert isinstance(error, dict)
    return error["context"]["code"]


def test_the_certificate_is_one_the_gateway_ca_verifies(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    ca = _project_ca(project)
    before = _tree(project)

    code, envelope = _issue(project, environment)

    assert code == 0
    directory = _operator_directory(environment)
    data = envelope["data"]
    assert isinstance(data, dict)
    assert data["logging_stack"] == "operations"
    assert data["gateway_ca"] == str(directory / "ca.crt")
    assert data["gateway_cert"] == str(directory / "operator.crt")
    assert data["gateway_key"] == str(directory / "operator.key")
    assert data["effect"] == "created"
    assert (directory / "ca.crt").read_text(encoding="utf-8") == ca.certificate_pem
    certificate = x509.load_pem_x509_certificate(
        (directory / "operator.crt").read_bytes()
    )
    certificate.verify_directly_issued_by(ca.certificate)
    usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert list(usages.value) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    key = serialization.load_pem_private_key(
        (directory / "operator.key").read_bytes(), password=None
    )
    assert key.public_key() == certificate.public_key()
    assert (directory / "operator.key").stat().st_mode & 0o777 == 0o600
    home = Path(environment["HOME"])
    for created in (directory, *directory.parents):
        if created == home:
            break
        assert created.stat().st_mode & 0o777 == 0o700
    assert sorted(path.name for path in directory.iterdir()) == [
        "ca.crt",
        "operator.crt",
        "operator.key",
    ]
    assert _tree(project) == before


def test_directory_overrides_where_the_files_go(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    _project_ca(project)
    directory = tmp_path / "elsewhere" / "operator"

    code, envelope = _issue(project, environment, "--directory", str(directory))

    assert code == 0
    data = envelope["data"]
    assert isinstance(data, dict)
    assert data["gateway_key"] == str(directory / "operator.key")
    assert (directory / "operator.key").stat().st_mode & 0o777 == 0o600
    assert not (Path(environment["HOME"]) / ".config").exists()


def test_a_directory_it_cannot_write_is_refused(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    _project_ca(project)
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)

    code, envelope = _issue(project, environment, "--directory", str(locked / "pki"))

    assert code != 0
    assert _error_code(envelope) == "path_not_writable"


def test_an_existing_key_is_kept_unless_replace_is_asked(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    _project_ca(project)
    _issue(project, environment)
    key = _operator_directory(environment) / "operator.key"
    before = key.read_bytes()

    refused, envelope = _issue(project, environment)

    assert refused != 0
    assert _error_code(envelope) == "operator_key_exists"
    assert key.read_bytes() == before

    code, replaced = _issue(project, environment, "--replace")

    assert code == 0
    data = replaced["data"]
    assert isinstance(data, dict)
    assert data["effect"] == "updated"
    assert key.read_bytes() != before
    assert key.stat().st_mode & 0o777 == 0o600


def test_a_failed_replace_keeps_the_key_and_leaves_no_temporary(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    _project_ca(project)
    _issue(project, environment)
    directory = _operator_directory(environment)
    before = (directory / "operator.key").read_bytes()
    (directory / "operator.crt").unlink()
    (directory / "operator.crt").mkdir()

    code, _ = _issue(project, environment, "--replace")

    assert code != 0
    assert (directory / "operator.key").read_bytes() == before
    assert sorted(path.name for path in directory.iterdir()) == [
        "ca.crt",
        "operator.crt",
        "operator.key",
    ]


def test_no_ca_yet_is_refused_and_nothing_is_written(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    before = _tree(project)

    code, envelope = _issue(project, environment)

    assert code != 0
    assert _error_code(envelope) == "pki_ca_missing"
    assert _tree(project) == before
    assert not (Path(environment["HOME"]) / ".config").exists()
