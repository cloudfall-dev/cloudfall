"""The logging backend's alerting files, rendered from a project (S-032).

``backend_files`` renders, with Ansible's own templar and the host variables
the SDK renders for the stack's backend, the five files S-032-4 keeps byte
for byte for a project without heartbeats or an outside watch: the rule
file, the Prometheus configuration, the Alertmanager configuration, the
gateway configuration and the bridge's configuration. A file the role does
not install for the project (Alertmanager's without ``alerting``, the
bridge's without ``alerting.bridge``) is left out.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from cloudfall.ansible_data import unmarked
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from receivers_project import inventory_of

ROLE = (
    Path(__file__).parents[2]
    / "engine"
    / "ansible"
    / "roles"
    / "cloudfall_logging_backend"
)
RULES = "cloudfall-rules.yaml"
PROMETHEUS = "prometheus.yaml"
ALERTMANAGER = "cloudfall-alertmanager.yaml"
GATEWAY = "nginx-loki-gateway.conf"
BRIDGE = "receivers.json"
TEMPLATES = {
    RULES: "prometheus-rules.yaml.j2",
    PROMETHEUS: "prometheus.yaml.j2",
    ALERTMANAGER: "alertmanager.yaml.j2",
    GATEWAY: "nginx-loki-gateway.conf.j2",
    BRIDGE: "receivers.json.j2",
}


def backend_context(project: Path) -> dict[str, Any]:
    """Return the backend's variables as the role sees them in ``logging.yml``."""
    rendered = render_ansible_inventory(inventory_of(project))
    # Read the values back as Ansible's loader does: an unsafe string is text.
    document = json.loads(json.dumps(rendered), object_hook=unmarked)
    hosts = cast(
        "dict[str, dict[str, Any]]",
        document["all"]["children"]["cloudfall_servers"]["hosts"],
    )
    (host,) = [each for each in hosts.values() if "cloudfall_logging_backend" in each]
    defaults = cast(
        "dict[str, Any]",
        yaml.safe_load((ROLE / "defaults" / "main.yml").read_text(encoding="utf-8")),
    )
    return {
        **defaults,
        **host,
        "cloudfall_logging_backend_stack": host["cloudfall_logging_backend"],
    }


def render(template: str, context: dict[str, Any]) -> str:
    """Render one of the role's templates with Ansible's templar."""
    text = (ROLE / "templates" / template).read_text(encoding="utf-8")
    rendered = Templar(loader=DataLoader(), variables=context).template(
        trust_as_template(text)
    )
    assert isinstance(rendered, str)
    return rendered


def backend_files(project: Path) -> dict[str, str]:
    """Render the five alerting files the role installs for a project, by name."""
    context = backend_context(project)
    alerting = context["cloudfall_logging_backend_stack"].get("alerting")
    files: dict[str, str] = {}
    for name, template in TEMPLATES.items():
        if name == ALERTMANAGER and alerting is None:
            continue
        if name == BRIDGE and (alerting is None or "bridge" not in alerting):
            continue
        files[name] = render(template, context)
    return files
