"""An absolute path refuses every control character (#917)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
import yaml
from cloudfall.domain import AbsolutePath
from cloudfall.validation import ConfigValidationError, validate_config
from examples_project import copy_examples

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
)

CONTROL_PATHS = [
    pytest.param("/home/backups\n", id="trailing newline"),
    pytest.param("/home/\tbackups", id="tab"),
    pytest.param("/home/back\rups", id="carriage return"),
    pytest.param("/home/backups\x00", id="NUL"),
    pytest.param("/home/backups\x7f", id="DEL"),
    pytest.param("/home/backups\x85", id="C1 next line"),
    pytest.param("/home/backups\x9f", id="C1 last"),
]
GOOD_PATHS = ["/home/backups", "/home/bäckups/2026", "/", "/srv/app/"]


def _schema_patterns() -> dict[str, str]:
    """Return the schema patterns an AbsolutePath field validates against."""
    common = json.loads((SCHEMAS / "common.schema.json").read_text(encoding="utf-8"))
    proposal = json.loads(
        (SCHEMAS / "operator-proposal.schema.json").read_text(encoding="utf-8")
    )
    owned_role = proposal["properties"]["spec"]["properties"]["outcome"]["properties"][
        "ownedRoles"
    ]["items"]
    password_path = owned_role["properties"]["passwordRef"]["properties"]["path"]
    return {
        "common absolutePath": common["$defs"]["absolutePath"]["pattern"],
        "operator-proposal passwordRef.path": password_path["pattern"],
    }


@pytest.mark.parametrize("path", CONTROL_PATHS)
def test_917_absolute_path_refuses_a_control_character(path: str) -> None:
    with pytest.raises(ValueError, match="control character") as error:
        AbsolutePath(path)

    # The repr shows the hidden character
    assert repr(path) in str(error.value)


@pytest.mark.parametrize("path", GOOD_PATHS)
def test_917_absolute_path_keeps_accepting_a_plain_path(path: str) -> None:
    assert AbsolutePath(path).value == path


@pytest.mark.parametrize("path", CONTROL_PATHS)
def test_917_schema_patterns_refuse_a_control_character(path: str) -> None:
    # jsonschema matches a pattern with re.search, whose `$` matches before a
    # final newline
    for name, pattern in _schema_patterns().items():
        assert re.search(pattern, path) is None, name


@pytest.mark.parametrize("path", GOOD_PATHS)
def test_917_schema_patterns_keep_accepting_a_plain_path(path: str) -> None:
    for name, pattern in _schema_patterns().items():
        assert re.search(pattern, path) is not None, name


def test_917_common_pattern_keeps_refusing_a_relative_path() -> None:
    pattern = _schema_patterns()["common absolutePath"]

    assert re.search(pattern, "home/backups") is None


@pytest.mark.parametrize("path", CONTROL_PATHS)
def test_917_config_validate_names_the_control_character_and_the_field(
    tmp_path: Path, path: str
) -> None:
    project = copy_examples(tmp_path / "project")
    targets = project / "backup-targets"
    targets.mkdir(exist_ok=True)
    document = {
        "apiVersion": "cloudfall/v1",
        "kind": "BackupTarget",
        "metadata": {"id": "tenant-acme", "description": "Tenant Acme"},
        "spec": {
            "sftp": {
                "host": "u123456-sub1.your-storagebox.de",
                "user": "u123456-sub1",
                "path": path,
                "hostKey": HOST_KEY,
            }
        },
    }
    (targets / "tenant-acme.yaml").write_text(
        yaml.safe_dump(document, sort_keys=False), encoding="utf-8"
    )

    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)

    issue = error.value.issue
    assert issue.code == "absolute_path_control_character"
    assert issue.field_path == ("spec", "sftp", "path")
    assert repr(path) in issue.message
