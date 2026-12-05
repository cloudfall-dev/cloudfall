"""S-029: an application declares its metrics endpoint and its log sources."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cloudfall.cli import main
from cloudfall.inventory import PlatformInventory
from cloudfall.validation import ConfigValidationError, validate_config
from examples_project import copy_examples

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
APPLICATION = """---
apiVersion: cloudfall/v1
kind: Application
metadata:
  id: crm
  description: Example customer relationship management product
spec:
  linuxUser: crm
  approval: manual
  components:
    - crm-backend
"""
TELEMETRY = """  telemetry:
    metrics:
      prometheus:
        - component: crm-backend
          port: 9464
          path: /metrics
    logs:
      - component: crm-backend
        format: json
        errorClassField: error.fingerprint
      - file: crm-backend
        format: text
"""
DECLARED = {
    "metrics": {
        "prometheus": [{"component": "crm-backend", "port": 9464, "path": "/metrics"}]
    },
    "logs": [
        {
            "component": "crm-backend",
            "format": "json",
            "errorClassField": "error.fingerprint",
        },
        {"file": "crm-backend", "format": "text"},
    ],
}


def _project(tmp_path: Path, telemetry: str | None = TELEMETRY) -> Path:
    project = copy_examples(tmp_path / "config")
    (project / "applications" / "crm.yaml").write_text(
        APPLICATION + (telemetry or ""), encoding="utf-8"
    )
    return project


def _replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def _code(project: Path) -> str:
    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)
    return error.value.issue.code


def _application(project: Path) -> dict[str, object]:
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    (application,) = inventory.applications
    return application.as_dict()


def test_s029_1_a_declared_telemetry_validates_and_is_carried(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)

    assert main(["config", "validate", "--project", str(project)]) == 0
    capsys.readouterr()
    assert _application(project)["telemetry"] == DECLARED


def test_s029_1_the_metrics_path_defaults_to_metrics(tmp_path: Path) -> None:
    telemetry = TELEMETRY.replace("          path: /metrics\n", "")
    project = _project(tmp_path, telemetry)

    application = _application(project)

    assert application["telemetry"] == DECLARED


def test_s029_1_an_application_without_telemetry_serializes_as_before(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, telemetry=None)

    assert _application(project) == {
        "id": "crm",
        "linuxUser": "crm",
        "approval": "manual",
        "components": ["crm-backend"],
    }


def test_s029_1_metrics_alone_and_logs_alone_validate(tmp_path: Path) -> None:
    metrics, logs = TELEMETRY.split("    logs:\n", maxsplit=1)
    metrics_only = metrics
    logs_only = "  telemetry:\n    logs:\n" + logs

    validate_config(_project(tmp_path / "metrics", metrics_only), SCHEMAS)
    validate_config(_project(tmp_path / "logs", logs_only), SCHEMAS)


def test_s029_2_a_component_outside_the_application_is_refused(
    tmp_path: Path,
) -> None:
    telemetry = TELEMETRY.replace(
        "        - component: crm-backend\n          port",
        "        - component: billing-backend\n          port",
    )

    assert _code(_project(tmp_path, telemetry)) == (
        "telemetry_component_not_in_application"
    )


def test_s029_2_a_log_component_outside_the_application_is_refused(
    tmp_path: Path,
) -> None:
    telemetry = TELEMETRY.replace(
        "      - component: crm-backend\n        format: json",
        "      - component: billing\n        format: json",
    )

    assert _code(_project(tmp_path, telemetry)) == (
        "telemetry_component_not_in_application"
    )


def test_s029_2_a_component_of_another_application_is_refused(
    tmp_path: Path,
) -> None:
    # billing lists crm's component too: its telemetry would make the collector
    # render a second scrape of crm-backend, which Alloy refuses to start with
    project = _project(tmp_path)
    billing = APPLICATION.replace("id: crm\n", "id: billing\n").replace(
        "linuxUser: crm\n", "linuxUser: billing\n"
    )
    metrics_only = TELEMETRY.split("    logs:\n", maxsplit=1)[0]
    (project / "applications" / "billing.yaml").write_text(
        billing + metrics_only, encoding="utf-8"
    )

    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)
    assert error.value.issue.code == "telemetry_component_not_in_application"
    assert "Application/crm" in error.value.issue.message


@pytest.mark.parametrize(
    "telemetry",
    [
        TELEMETRY.replace(
            "    logs:\n",
            "        - component: crm-backend\n          port: 9465\n    logs:\n",
        ),
        TELEMETRY + "      - component: crm-backend\n        format: text\n",
        TELEMETRY + "      - file: crm-backend\n        format: json\n",
    ],
    ids=["prometheus-component", "log-component", "log-file"],
)
def test_s029_2_a_component_or_file_named_twice_is_refused(
    tmp_path: Path, telemetry: str
) -> None:
    assert _code(_project(tmp_path, telemetry)) == "telemetry_component_duplicated"


def test_s029_2_a_file_no_stack_declares_is_refused(tmp_path: Path) -> None:
    telemetry = TELEMETRY.replace("- file: crm-backend", "- file: crm-worker")

    assert _code(_project(tmp_path, telemetry)) == "telemetry_log_file_missing"


def _declare_billing(project: Path) -> None:
    """Add Application/billing with one component of its own."""
    (project / "applications" / "billing.yaml").write_text(
        APPLICATION.replace("id: crm", "id: billing")
        .replace("linuxUser: crm", "linuxUser: billing")
        .replace("- crm-backend", "- billing-backend"),
        encoding="utf-8",
    )
    component = (project / "components" / "crm-backend.yaml").read_text(
        encoding="utf-8"
    )
    (project / "components" / "billing-backend.yaml").write_text(
        component.replace("crm-backend", "billing-backend")
        .replace("application: crm", "application: billing")
        .replace("/srv/apps/crm/", "/srv/apps/billing/")
        .replace("8100", "8200"),
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    ("owner", "said"),
    [
        (
            "        application: billing\n        component: billing-backend\n",
            "gives it Application/billing",
        ),
        ("", "gives it no application"),
    ],
    ids=["another-application", "no-application"],
)
def test_s029_2_a_file_of_another_application_or_none_is_refused(
    tmp_path: Path, owner: str, said: str
) -> None:
    project = _project(tmp_path)
    _declare_billing(project)
    _replace(
        project / "logging-stacks" / "operations.yaml",
        "        application: crm\n        component: crm-backend\n",
        owner,
    )

    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)

    assert error.value.issue.code == "telemetry_log_file_missing"
    assert said in error.value.issue.message


def test_s029_2_a_component_on_an_uncollected_server_is_refused(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path)
    stack = project / "logging-stacks" / "operations.yaml"
    _replace(
        stack, "    servers:\n      - h1\n      - h2\n", "    servers:\n      - h1\n"
    )
    _replace(
        stack,
        "        servers:\n          - h1\n          - h2\n",
        "        servers:\n          - h1\n",
    )

    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)

    assert error.value.issue.code == "telemetry_server_not_collected"
    assert "h2" in error.value.issue.message


@pytest.mark.parametrize(
    "resource",
    [
        Path("components") / "crm-backend.yaml",
        Path("logging-stacks") / "operations.yaml",
    ],
    ids=["component-server", "collector-server"],
)
def test_s029_2_an_undeclared_server_is_refused_as_missing_not_uncollected(
    tmp_path: Path, resource: Path
) -> None:
    project = _project(tmp_path)
    _replace(
        project / resource,
        "    servers:\n      - h1\n      - h2\n",
        "    servers:\n      - h1\n      - h9\n",
    )

    with pytest.raises(ConfigValidationError) as error:
        validate_config(project, SCHEMAS)

    assert error.value.issue.code == "resource_reference_missing"
    assert "Server/h9" in error.value.issue.message


def test_s029_2_the_refusals_reach_config_validate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    telemetry = TELEMETRY.replace("- file: crm-backend", "- file: crm-worker")

    exit_code = main(
        ["config", "validate", "--project", str(_project(tmp_path, telemetry))]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code != 0
    assert payload["error"]["code"] == "CONFIG_INVALID"
    assert payload["error"]["context"]["code"] == "telemetry_log_file_missing"


@pytest.mark.parametrize(
    "telemetry",
    [
        TELEMETRY + "        errorClassField: error\n",
        TELEMETRY.replace(
            "      - file: crm-backend\n",
            "      - file: crm-backend\n        component: crm-backend\n",
        ),
        TELEMETRY.replace("port: 9464", "port: 0"),
        "  telemetry: {}\n",
        TELEMETRY.replace(
            "      - file: crm-backend\n        format", "      - format"
        ),
        TELEMETRY.replace("error.fingerprint", "error..fingerprint"),
        TELEMETRY.replace("path: /metrics", "path: metrics"),
        # The schema's `$` matches before a final newline in Python's `re`
        TELEMETRY.replace("path: /metrics", 'path: "/metrics\\n"'),
        TELEMETRY.replace("error.fingerprint", '"error.fingerprint\\n"'),
    ],
    ids=[
        "error-class-field-under-text",
        "component-and-file",
        "port-zero",
        "empty-telemetry",
        "neither-component-nor-file",
        "error-class-field-not-dotted",
        "relative-path",
        "path-trailing-newline",
        "error-class-field-trailing-newline",
    ],
)
def test_s029_2_schema_errors_are_refused(tmp_path: Path, telemetry: str) -> None:
    assert _code(_project(tmp_path, telemetry)) == "schema_validation_failed"
