"""ServerType became Baseline (#198, D-11), and the old names went in 0.9.0 (#918).

The old kind, folder and Server field kept working through 0.8.x with a
warning. From 0.9.0 config validation refuses them, naming
``cloudfall config upgrade``, which still rewrites them. Records keep their
old field: an observed snapshot's ``spec.serverType`` is still read.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from cloudfall.audit import audit_inventory
from cloudfall.cli import main
from cloudfall.domain import ResourceId, ResourceKind
from cloudfall.inventory import PlatformInventory
from cloudfall.observation import load_observations
from cloudfall.project_format import ProjectFormat
from cloudfall.upgrade import former_names
from cloudfall.validation import ConfigValidationError, validate_config
from examples_project import copy_examples

if TYPE_CHECKING:
    from collections.abc import Callable

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
OLD_OBSERVED = ROOT / "config" / "tests" / "observed" / "server-type"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
DEPRECATED = ROOT / "config" / "tests" / "deprecated" / "server-type"
BOTH_FIELDS = ROOT / "config" / "tests" / "invalid" / "baseline-both-fields"
OLD_BASELINE = Path("server-types") / "debian-application.yaml"
NEW_BASELINE = Path("baselines") / "debian-application.yaml"
SERVER = Path("servers") / "h1.yaml"


def _run(
    capsys: pytest.CaptureFixture[str], *argv: str
) -> tuple[int, dict[str, object]]:
    exit_code = main([*argv, "--schemas", str(SCHEMAS)])
    return exit_code, json.loads(capsys.readouterr().out)


def _copy(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    shutil.copytree(DEPRECATED, project)
    return project


def _refusal(project: Path) -> ConfigValidationError:
    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)
    return error.value


def test_the_old_folder_is_refused_naming_the_rewrite() -> None:
    issue = _refusal(DEPRECATED).issue

    assert issue.code == "name_removed"
    assert "server-types/ was removed in 0.9.0" in issue.message
    assert "baselines/" in issue.message
    assert "`cloudfall config upgrade`" in issue.message


def test_the_old_kind_is_refused_in_the_current_folder(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    (project / "server-types").rename(project / "baselines")
    (project / SERVER).write_text(
        (project / SERVER)
        .read_text(encoding="utf-8")
        .replace("  serverType: ", "  baseline: "),
        encoding="utf-8",
    )

    issue = _refusal(project).issue

    assert issue.code == "name_removed"
    assert issue.field_path == ("kind",)
    assert "kind: ServerType was removed in 0.9.0" in issue.message
    assert "`cloudfall config upgrade`" in issue.message


def test_the_old_server_field_is_refused(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    (project / "server-types").rename(project / "baselines")
    baseline = project / NEW_BASELINE
    baseline.write_text(
        baseline.read_text(encoding="utf-8").replace(
            "kind: ServerType", "kind: Baseline"
        ),
        encoding="utf-8",
    )

    issue = _refusal(project).issue

    assert issue.code == "name_removed"
    assert issue.field_path == ("spec", "serverType")
    assert "spec.serverType was removed in 0.9.0" in issue.message
    assert "spec.baseline" in issue.message


def test_config_validate_refuses_the_old_names_with_config_invalid(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code, payload = _run(
        capsys, "config", "validate", "--project", str(DEPRECATED)
    )

    assert exit_code == 80
    error_body = payload["error"]
    assert isinstance(error_body, dict)
    assert error_body["code"] == "CONFIG_INVALID"
    assert error_body["context"]["code"] == "name_removed"
    assert "cloudfall config upgrade" in error_body["message"]


def test_a_server_naming_both_fields_is_refused_by_validate_and_upgrade(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert _refusal(BOTH_FIELDS).issue.code == "name_removed"
    with pytest.raises(ConfigValidationError) as error:
        validate_config(BOTH_FIELDS, SCHEMAS, former_names(ProjectFormat(0)))
    assert error.value.issue.code == "server_baseline_conflict"
    assert error.value.issue.field_path == ("spec", "serverType")

    exit_code, payload = _run(
        capsys, "config", "validate", "--project", str(BOTH_FIELDS)
    )

    assert exit_code == 80
    error_body = payload["error"]
    assert isinstance(error_body, dict)
    assert error_body["code"] == "CONFIG_INVALID"
    assert error_body["context"]["code"] == "name_removed"


def test_one_baseline_id_in_both_folders_is_a_duplicate(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    (project / "baselines").mkdir()
    shutil.copy(project / OLD_BASELINE, project / NEW_BASELINE)

    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS, former_names(ProjectFormat(0)))

    assert error.value.issue.code == "resource_duplicate"
    assert "Baseline/debian-application" in error.value.issue.message


def test_only_a_format_0_project_is_read_under_the_old_names() -> None:
    assert former_names(ProjectFormat(1)) is None
    state = validate_config(DEPRECATED, SCHEMAS, former_names(ProjectFormat(0)))

    assert state.counts_by_kind() == {"Baseline": 1, "Server": 1}
    inventory = PlatformInventory.from_state(state)
    assert inventory.servers[0].baseline_id == ResourceId("debian-application")


def test_config_upgrade_rewrites_only_the_old_names_and_a_second_run_is_a_noop(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _copy(tmp_path)
    old_baseline = (project / OLD_BASELINE).read_text(encoding="utf-8")
    old_server = (project / SERVER).read_text(encoding="utf-8")

    exit_code, payload = _run(capsys, "config", "upgrade", "--project", str(project))

    assert exit_code == 0
    data = payload["data"]
    assert isinstance(data, dict)
    assert data["effect"] == "updated"
    assert data["upgraded"] == [
        {
            "path": SERVER.as_posix(),
            "moved_from": None,
            "renamed": ["spec.serverType -> spec.baseline"],
        },
        {
            "path": NEW_BASELINE.as_posix(),
            "moved_from": OLD_BASELINE.as_posix(),
            "renamed": ["kind: ServerType -> kind: Baseline"],
        },
    ]
    assert not (project / "server-types").exists()
    # Comments and every other line stay as they were.
    assert (project / NEW_BASELINE).read_text(encoding="utf-8") == old_baseline.replace(
        "kind: ServerType  #", "kind: Baseline  #"
    )
    assert (project / SERVER).read_text(encoding="utf-8") == old_server.replace(
        "  serverType: debian-application", "  baseline: debian-application"
    )
    state = validate_config(project, SCHEMAS)
    assert state.get(ResourceKind.BASELINE, ResourceId("debian-application"))

    exit_code, payload = _run(capsys, "config", "upgrade", "--project", str(project))

    assert exit_code == 0
    data = payload["data"]
    assert isinstance(data, dict)
    assert data["effect"] == "noop"
    assert data["upgraded"] == []


def test_config_upgrade_keeps_a_quoted_kind_quoted(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    path = project / OLD_BASELINE
    path.write_text(
        path.read_text(encoding="utf-8").replace(
            "kind: ServerType  #", 'kind: "ServerType"  #'
        ),
        encoding="utf-8",
    )

    exit_code = main(
        ["config", "upgrade", "--project", str(project), "--schemas", str(SCHEMAS)]
    )

    assert exit_code == 0
    assert 'kind: "Baseline"  #' in (project / NEW_BASELINE).read_text(encoding="utf-8")


def test_config_upgrade_keeps_crlf_line_endings(tmp_path: Path) -> None:
    project = _copy(tmp_path)
    path = project / SERVER
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    before = path.read_bytes()

    exit_code = main(
        ["config", "upgrade", "--project", str(project), "--schemas", str(SCHEMAS)]
    )

    assert exit_code == 0
    assert path.read_bytes() == before.replace(b"serverType:", b"baseline:")


def _link_server(project: Path, outside: Path) -> None:
    shutil.move(project / SERVER, outside / "h1.yaml")
    (project / SERVER).symlink_to(outside / "h1.yaml")


def _link_old_folder(project: Path, outside: Path) -> None:
    shutil.move(project / "server-types", outside / "server-types")
    (project / "server-types").symlink_to(outside / "server-types")


def _link_new_folder(project: Path, outside: Path) -> None:
    (outside / "baselines").mkdir()
    (project / "baselines").symlink_to(outside / "baselines")


@pytest.mark.parametrize("link", [_link_server, _link_old_folder, _link_new_folder])
def test_config_upgrade_never_follows_a_symlink_out_of_the_project(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    link: Callable[[Path, Path], None],
) -> None:
    project = _copy(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    link(project, outside)
    before = _contents(tmp_path)

    exit_code, payload = _run(capsys, "config", "upgrade", "--project", str(project))

    assert exit_code == 6
    error_body = payload["error"]
    assert isinstance(error_body, dict)
    assert error_body["context"]["code"] == "upgrade_symlink"
    assert _contents(tmp_path) == before


def _contents(directory: Path) -> dict[Path, bytes]:
    return {
        path: path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def test_config_upgrade_refuses_to_overwrite_a_baseline(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    project = _copy(tmp_path)
    (project / "baselines").mkdir()
    (project / NEW_BASELINE).write_text(
        (project / OLD_BASELINE)
        .read_text(encoding="utf-8")
        .replace("ServerType", "Baseline")
        .replace("id: debian-application", "id: other-baseline"),
        encoding="utf-8",
    )
    before = (project / NEW_BASELINE).read_bytes()

    exit_code, payload = _run(capsys, "config", "upgrade", "--project", str(project))

    assert exit_code == 6
    error_body = payload["error"]
    assert isinstance(error_body, dict)
    assert error_body["context"]["code"] == "upgrade_target_exists"
    assert (project / NEW_BASELINE).read_bytes() == before
    assert (project / OLD_BASELINE).exists()


def test_config_upgrade_refuses_a_project_that_does_not_validate(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    project = tmp_path / "project"
    shutil.copytree(BOTH_FIELDS, project)
    before = (project / SERVER).read_text(encoding="utf-8")

    exit_code, payload = _run(capsys, "config", "upgrade", "--project", str(project))

    assert exit_code == 80
    assert payload["ok"] is False
    error_body = payload["error"]
    assert isinstance(error_body, dict)
    assert error_body["context"]["code"] == "server_baseline_conflict"
    assert (project / SERVER).read_text(encoding="utf-8") == before


def test_add_server_type_is_gone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "project"
    copy_examples(project)

    exit_code, payload = _run(
        capsys, "add", "server-type", "debian-minimal", "--project", str(project)
    )

    assert exit_code == 2
    assert payload["ok"] is False
    assert not (project / "baselines" / "debian-minimal.yaml").exists()


def test_add_server_refuses_a_project_still_in_the_old_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _copy(tmp_path)

    exit_code, payload = _run(
        capsys,
        "add",
        "server",
        "h2",
        "--address",
        "192.0.2.20",
        "--project",
        str(project),
    )

    assert exit_code == 80
    error_body = payload["error"]
    assert isinstance(error_body, dict)
    assert error_body["context"]["code"] == "name_removed"
    assert not (project / "servers" / "h2.yaml").exists()


def test_s017_14_add_server_type_flag_is_gone_in_0_9_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """S-017-14's deprecated ``--type`` held through 0.8.x; 0.9.0 removed it."""
    project = tmp_path / "project"
    copy_examples(project)
    server = ("add", "server", "h3", "--address", "192.0.2.30")

    exit_code, payload = _run(
        capsys, *server, "--type", "debian-minimal", "--project", str(project)
    )

    assert exit_code == 2
    assert payload["ok"] is False
    assert not (project / "servers" / "h3.yaml").exists()

    exit_code, payload = _run(
        capsys, *server, "--baseline", "debian-minimal", "--project", str(project)
    )

    assert exit_code == 0, payload
    text = (project / "servers" / "h3.yaml").read_text(encoding="utf-8")
    assert "baseline: debian-minimal" in text


def _old_observations(tmp_path: Path) -> Path:
    """h1 recorded before 0.8.0, with spec.serverType, beside a current h2."""
    observed = tmp_path / "observed"
    observed.mkdir()
    shutil.copy(OLD_OBSERVED / "h1.json", observed / "h1.json")
    shutil.copy(COMPLIANT / "h2.json", observed / "h2.json")
    return observed


def test_a_snapshot_recorded_with_server_type_reads_as_baseline(
    tmp_path: Path,
) -> None:
    observations = load_observations(_old_observations(tmp_path), SCHEMAS)

    snapshot = observations.for_server(ResourceId("h1"))
    assert snapshot is not None
    assert snapshot.baseline_id == ResourceId("debian-application")
    assert "serverType" not in snapshot.spec
    inventory = PlatformInventory.from_state(
        validate_config(ROOT / "config" / "examples", SCHEMAS)
    )
    report = audit_inventory(inventory, observations)
    h1 = next(server for server in report.servers if server.server_id == "h1")
    baseline_check = next(check for check in h1.checks if check.check == "baseline.id")
    assert baseline_check.status.value == "compliant"


def test_a_snapshot_naming_both_fields_is_refused(tmp_path: Path) -> None:
    observed = _old_observations(tmp_path)
    path = observed / "h1.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["spec"]["baseline"] = "debian-application"
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ConfigValidationError) as error:
        load_observations(observed, SCHEMAS)

    assert error.value.issue.code == "observation_baseline_conflict"
    assert error.value.issue.field_path == ("spec", "serverType")


def test_json_answers_carry_only_the_new_keys_from_0_9_0(
    capsys: pytest.CaptureFixture[str],
) -> None:
    examples = str(ROOT / "config" / "examples")

    exit_code, payload = _run(capsys, "config", "validate", "--project", examples)
    assert exit_code == 0
    data = payload["data"]
    assert isinstance(data, dict)
    assert data["by_kind"]["Baseline"] == 1
    assert "ServerType" not in data["by_kind"]

    exit_code, payload = _run(capsys, "inventory", "show", "--project", examples)
    assert exit_code == 0
    inventory = payload["data"]["inventory"]  # type: ignore[index]
    assert "server_types" not in inventory
    assert inventory["baselines"][0]["id"] == "debian-application"
    for server in inventory["servers"]:
        assert server["baseline"] == "debian-application"
        assert "server_type" not in server


def test_the_audit_report_carries_baseline_alone() -> None:
    inventory = PlatformInventory.from_state(
        validate_config(ROOT / "config" / "examples", SCHEMAS)
    )
    report = audit_inventory(inventory, load_observations(COMPLIANT, SCHEMAS))

    for server in report.as_dict()["servers"]:  # type: ignore[attr-defined]
        assert server["baseline"] == "debian-application"
        assert "serverType" not in server
