"""The example project renders byte-identical to the committed golden files.

The golden files under ``golden/examples`` were captured from main before
S-006 changed the PostgreSQL role, so any drift in what a project without an
owned database renders shows up here as a diff.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, cast

import yaml
from cloudfall.ansible_data import unmarked
from cloudfall.cli import main as cloudfall_main
from cloudfall_engine.cli import main
from examples_project import copy_examples
from role_templates import role_environment

if TYPE_CHECKING:
    import pytest
    from jinja2 import Environment

ROOT = Path(__file__).parents[2]
EXAMPLES = ROOT / "config" / "examples"
SCHEMAS = ROOT / "config" / "schemas" / "v1"
ROLES = ROOT / "engine" / "ansible" / "roles"
GOLDEN = Path(__file__).parent / "golden" / "examples"
# What main rendered for the examples before spec 029, the renders S-029-4
# keeps byte for byte for a project that declares none of its fields
BEFORE_S029 = Path(__file__).parent / "golden" / "before-s029"
# S-029-4: the logging files a project without application telemetry or a
# log rule renders byte for byte as before spec 029
# S-030-4: the Alertmanager and gateway files a project without receivers, a
# bridge or a host alert renders byte for byte as before spec 030
LOGGING_BACKEND_TEMPLATES = {
    "loki.yaml": "loki.yaml.j2",
    "cloudfall-rules.yaml": "prometheus-rules.yaml.j2",
    "cloudfall-alertmanager.yaml": "alertmanager.yaml.j2",
    "nginx-loki-gateway.conf": "nginx-loki-gateway.conf.j2",
}
POSTGRESQL_TEMPLATES = {
    "cloudfall.conf": "cloudfall.conf.j2",
    "backup.sh": "backup.sh.j2",
    "restore-check.sh": "restore-check.sh.j2",
}


def _environment(role: str) -> Environment:
    """Jinja with the whitespace rules Ansible's template module applies."""
    return role_environment(ROLES / role / "templates")


def render_examples(output: Path, project: Path = EXAMPLES) -> dict[str, str]:
    """Render the example inventory and the files S-006-12 names, by name."""
    inventory_path = output / "ansible-inventory.json"
    exit_code = main(
        [
            "inventory",
            "render",
            "--project",
            str(project),
            "--schemas",
            str(SCHEMAS),
            "--output",
            str(inventory_path),
        ]
    )
    assert exit_code == 0
    inventory_text = inventory_path.read_text(encoding="utf-8")
    rendered = {"ansible-inventory.json": inventory_text}
    # Read the values back as Ansible's loader does: an unsafe string is text.
    document = cast(
        "dict[str, dict[str, object]]",
        json.loads(inventory_text, object_hook=unmarked),
    )
    servers = cast(
        "dict[str, dict[str, dict[str, dict[str, object]]]]",
        document["all"]["children"],
    )["cloudfall_servers"]["hosts"]
    firewall = _environment("cloudfall_firewall").get_template("nftables.conf.j2")
    postgresql = _environment("cloudfall_postgresql")
    for host, variables in sorted(servers.items()):
        rendered.update(_render_logging(host, variables))
        if "cloudfall_firewall" in variables:
            rendered[f"{host}/nftables.conf"] = firewall.render(
                cloudfall_firewall_ruleset=variables["cloudfall_firewall"]
            )
        services = cast("list[dict[str, object]]", variables["cloudfall_services"])
        for service in services:
            if service["serviceKind"] != "postgresql":
                continue
            for name, template in POSTGRESQL_TEMPLATES.items():
                rendered[f"{host}/{service['id']}/{name}"] = postgresql.get_template(
                    template
                ).render(cloudfall_postgresql_service=service)
    return rendered


def _role_defaults(role: str) -> dict[str, object]:
    defaults = ROLES / role / "defaults" / "main.yml"
    return cast("dict[str, object]", yaml.safe_load(defaults.read_text("utf-8")))


def _render_logging(host: str, variables: dict[str, object]) -> dict[str, str]:
    """Render what S-029-4 keeps byte for byte: Loki, the rules and Alloy."""
    rendered: dict[str, str] = {}
    if "cloudfall_logging_backend" in variables:
        backend = _environment("cloudfall_logging_backend")
        context = {
            **_role_defaults("cloudfall_logging_backend"),
            **variables,
            "cloudfall_logging_backend_stack": variables["cloudfall_logging_backend"],
        }
        stack = cast("dict[str, object]", variables["cloudfall_logging_backend"])
        for name, template in LOGGING_BACKEND_TEMPLATES.items():
            # The role installs Alertmanager's file only for a stack with alerting
            if template == "alertmanager.yaml.j2" and "alerting" not in stack:
                continue
            rendered[f"{host}/{name}"] = backend.get_template(template).render(
                **context
            )
    if "cloudfall_logging_collector" in variables:
        collector = _environment("cloudfall_logging_collector")
        context = {
            **_role_defaults("cloudfall_logging_collector"),
            **variables,
            "cloudfall_logging_collector_stack": variables[
                "cloudfall_logging_collector"
            ],
        }
        rendered[f"{host}/cloudfall.alloy"] = collector.get_template(
            "config.alloy.j2"
        ).render(**context)
    return rendered


def _golden(directory: Path = GOLDEN) -> dict[str, str]:
    return {
        path.relative_to(directory).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def examples_without_s029(destination: Path) -> Path:
    """Copy the examples without what spec 029 added to them.

    The application's ``telemetry`` goes, and so do the alert rules that
    declare ``measure``: what is left is the examples as they were before.
    """
    project = copy_examples(destination)
    application = project / "applications" / "crm.yaml"
    text = application.read_text(encoding="utf-8")
    application.write_text(text[: text.index("  telemetry:\n")], encoding="utf-8")
    for rule in (project / "alert-rules").glob("*.yaml"):
        if "\n  measure: " in rule.read_text(encoding="utf-8"):
            rule.unlink()
    return project


# proves: S-006-12
# proves: S-030-4
def test_s006_12_examples_render_byte_identical(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rendered = render_examples(tmp_path)
    capsys.readouterr()

    golden = _golden()
    assert sorted(rendered) == sorted(golden)
    assert {"h1/nftables.conf", "h1/postgresql-main/cloudfall.conf"} <= set(golden)
    for name, text in rendered.items():
        assert text == golden[name], name


def test_examples_under_the_removed_server_type_names_render_once_upgraded(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """ServerType went in 0.9.0: refused, then rendered the same once upgraded."""
    project = tmp_path / "project"
    copy_examples(project)
    (project / "baselines").rename(project / "server-types")
    for path in (project / "server-types").glob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        path.write_text(
            text.replace("kind: Baseline", "kind: ServerType"), encoding="utf-8"
        )
    for path in (project / "servers").glob("*.yaml"):
        text = path.read_text(encoding="utf-8")
        assert "  baseline: " in text
        path.write_text(
            text.replace("  baseline: ", "  serverType: "), encoding="utf-8"
        )
    output = tmp_path / "output"
    output.mkdir()
    render = ["inventory", "render", "--project", str(project)]
    render += ["--schemas", str(SCHEMAS), "--output", str(output / "refused.json")]

    assert main(render) == 80
    refused = json.loads(capsys.readouterr().out)
    assert refused["error"]["context"]["code"] == "name_removed"
    assert not (output / "refused.json").exists()

    upgrade = ["config", "upgrade", "--project", str(project)]
    assert cloudfall_main([*upgrade, "--schemas", str(SCHEMAS)]) == 0
    capsys.readouterr()
    rendered = render_examples(output, project)
    capsys.readouterr()

    assert rendered == _golden()


# proves: S-029-4
def test_s029_4_examples_without_its_fields_render_as_before_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = examples_without_s029(tmp_path / "project")
    output = tmp_path / "output"
    output.mkdir()

    rendered = render_examples(output, project)
    capsys.readouterr()

    before = _golden(BEFORE_S029)
    assert {
        "h1/loki.yaml",
        "h1/cloudfall-rules.yaml",
        "h1/cloudfall.alloy",
        "h2/cloudfall.alloy",
        "ansible-inventory.json",
    } == set(before)
    for name, text in before.items():
        assert rendered[name] == text, name
