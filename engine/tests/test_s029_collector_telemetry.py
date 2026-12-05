"""S-029-5, S-029-6: Alloy collects what an application declares, and only that."""

from __future__ import annotations

from typing import TYPE_CHECKING

from examples_project import copy_examples
from test_examples_render_unchanged import render_examples

if TYPE_CHECKING:
    from pathlib import Path

    import pytest

APPLICATION = """---
apiVersion: cloudfall/v1
kind: Application
metadata:
  id: crm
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
        format: {file_format}
"""


def _replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def _project(
    tmp_path: Path,
    *,
    telemetry: bool = True,
    file_format: str = "json\n        errorClassField: error",
) -> Path:
    """Return the examples with crm-backend on h1 only: h2 runs nothing of crm."""
    project = copy_examples(tmp_path / "config")
    _replace(
        project / "components" / "crm-backend.yaml",
        "    servers:\n      - h1\n      - h2\n",
        "    servers:\n      - h1\n",
    )
    _replace(
        project / "logging-stacks" / "operations.yaml",
        "        servers:\n          - h1\n          - h2\n",
        "        servers:\n          - h1\n",
    )
    declared = TELEMETRY.format(file_format=file_format) if telemetry else ""
    (project / "applications" / "crm.yaml").write_text(
        APPLICATION + declared, encoding="utf-8"
    )
    return project


def _alloy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], **options: object
) -> dict[str, str]:
    project = _project(tmp_path, **options)  # type: ignore[arg-type]
    output = tmp_path / "output"
    output.mkdir()
    rendered = render_examples(output, project)
    capsys.readouterr()
    return {host: rendered[f"{host}/cloudfall.alloy"] for host in ("h1", "h2")}


def _block(text: str, header: str) -> str:
    """Return the top-level Alloy block that starts with ``header``."""
    start = text.index(f"\n{header} {{\n") + 1
    end = text.index("\n}\n", start)
    return text[start : end + 2]


def test_s029_5_a_declared_endpoint_is_scraped_on_loopback_with_its_labels(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    h1 = _alloy(tmp_path, capsys)["h1"]

    scrape = _block(h1, 'prometheus.scrape "component__crm_backend"')
    relabel = _block(h1, 'prometheus.relabel "component__crm_backend"')
    assert 'targets         = [{"__address__" = "127.0.0.1:9464"}]' in scrape
    assert 'metrics_path    = "/metrics"' in scrape
    assert "forward_to      = [prometheus.relabel.component__crm_backend.receiver]" in (
        scrape
    )
    assert 'scrape_interval = "60s"' in scrape
    assert "forward_to = [prometheus.remote_write.cloudfall.receiver]" in relabel
    assert '    target_label = "application"\n    replacement  = "crm"\n' in relabel
    assert (
        '    target_label = "component"\n    replacement  = "crm-backend"\n' in relabel
    )


def test_s029_5_a_server_with_no_component_renders_as_without_telemetry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    declared = _alloy(tmp_path / "declared", capsys)
    bare = _alloy(tmp_path / "bare", capsys, telemetry=False)

    assert declared["h2"] == bare["h2"]
    assert declared["h1"] != bare["h1"]
    assert "component__" not in declared["h2"]


def test_s029_6_journal_lines_of_the_component_unit_only_get_its_labels(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    h1 = _alloy(tmp_path, capsys)["h1"]

    relabel = _block(h1, 'loki.relabel "journal"')
    assert relabel.count('regex         = "crm-backend\\\\.service"') == 2
    assert '    target_label  = "application"\n    replacement   = "crm"\n' in relabel
    assert (
        '    target_label  = "component"\n    replacement   = "crm-backend"\n'
        in relabel
    )
    # Every other unit keeps exactly the label it had before: unit
    bare = _alloy(tmp_path / "bare", capsys, telemetry=False)["h1"]
    assert _block(bare, 'loki.relabel "journal"').count("rule {") == 1


def test_s029_6_the_error_class_field_goes_to_structured_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    h1 = _alloy(tmp_path, capsys)["h1"]

    source = _block(h1, 'loki.source.journal "systemd"')
    process = _block(h1, 'loki.process "journal"')
    assert "forward_to    = [loki.process.journal.receiver]" in source
    assert "forward_to = [loki.write.cloudfall.receiver]" in process
    assert (
        'selector = "{application=\\"crm\\", component=\\"crm-backend\\"}"' in process
    )
    assert 'expressions = { error_class = "\\"error\\".\\"fingerprint\\"" }' in process
    assert "stage.structured_metadata {" in process
    assert 'values = { error_class = "" }' in process
    # Never a stream label: no stage writes labels, no relabel targets it
    assert "stage.labels" not in h1
    assert 'target_label  = "error_class"' not in h1


def test_s029_6_a_json_file_source_gets_the_same_stage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    h1 = _alloy(tmp_path, capsys)["h1"]

    source = _block(h1, 'loki.source.file "crm_backend"')
    process = _block(h1, 'loki.process "file__crm_backend"')
    assert "forward_to    = [loki.process.file__crm_backend.receiver]" in source
    assert 'expressions = { error_class = "\\"error\\"" }' in process
    assert 'values = { error_class = "" }' in process


def test_s029_6_a_text_source_gets_no_stage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    h1 = _alloy(tmp_path, capsys, file_format="text")["h1"]

    source = _block(h1, 'loki.source.file "crm_backend"')
    assert "forward_to    = [loki.write.cloudfall.receiver]" in source
    assert 'loki.process "file__crm_backend"' not in h1
    # The journal source of the same application still has its stage
    assert 'loki.process "journal"' in h1


def test_s029_6_a_file_source_named_journal_gets_its_own_stage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)
    _replace(
        project / "logging-stacks" / "operations.yaml",
        "      - id: crm-backend\n",
        "      - id: journal\n",
    )
    _replace(
        project / "applications" / "crm.yaml", "file: crm-backend", "file: journal"
    )
    output = tmp_path / "output"
    output.mkdir()
    h1 = render_examples(output, project)["h1/cloudfall.alloy"]
    capsys.readouterr()

    # Alloy refuses two blocks of one name: the journal's and the file's differ
    assert h1.count('loki.process "journal" {') == 1
    source = _block(h1, 'loki.source.file "journal"')
    process = _block(h1, 'loki.process "file__journal"')
    assert "forward_to    = [loki.process.file__journal.receiver]" in source
    assert 'expressions = { error_class = "\\"error\\"" }' in process


def test_s029_5_a_metrics_path_with_quotes_and_backslashes_stays_one_string(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)
    _replace(
        project / "applications" / "crm.yaml",
        "          path: /metrics\n",
        "          path: '/m\"x\\y'\n",
    )
    output = tmp_path / "output"
    output.mkdir()
    h1 = render_examples(output, project)["h1/cloudfall.alloy"]
    capsys.readouterr()

    scrape = _block(h1, 'prometheus.scrape "component__crm_backend"')
    assert 'metrics_path    = "/m\\"x\\\\y"' in scrape


def test_s029_6_a_file_id_another_stack_also_declares_keeps_its_stage(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A staging stack's crm-backend entry leaves production's its stage.

    A file id is unique only within a stack.
    """
    project = _project(tmp_path)
    server = (project / "servers" / "h2.yaml").read_text(encoding="utf-8")
    for old, new in (
        ("id: h2", "id: h3"),
        ("h2.example", "h3.example"),
        ("environment: production", "environment: staging"),
        ("203.0.113.12", "203.0.113.13"),
        ("db8:12", "db8:13"),
    ):
        server = server.replace(old, new)
    (project / "servers" / "h3.yaml").write_text(server, encoding="utf-8")
    stack = (project / "logging-stacks" / "operations.yaml").read_text(encoding="utf-8")
    stack = (
        stack[: stack.index("  alerting:\n")] + stack[stack.index("  collectors:\n") :]
    )
    for old, new in (
        ("id: operations", "id: staging"),
        ("environment: production", "environment: staging"),
        ("server: h1", "server: h3"),
        ("    servers:\n      - h1\n      - h2\n", "    servers:\n      - h3\n"),
        ("        servers:\n          - h1\n", "        servers:\n          - h3\n"),
        ("        component: crm-backend\n", ""),
    ):
        assert old in stack
        stack = stack.replace(old, new)
    (project / "logging-stacks" / "staging.yaml").write_text(stack, encoding="utf-8")
    output = tmp_path / "output"
    output.mkdir()
    rendered = render_examples(output, project)
    capsys.readouterr()

    for host in ("h1", "h3"):
        alloy = rendered[f"{host}/cloudfall.alloy"]
        source = _block(alloy, 'loki.source.file "crm_backend"')
        assert "forward_to    = [loki.process.file__crm_backend.receiver]" in source
        assert 'loki.process "file__crm_backend" {' in alloy
