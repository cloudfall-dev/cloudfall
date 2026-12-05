"""The example project with application receivers and a bridge (S-030).

``receivers_project`` copies the examples and declares what spec 030's
example does: the ``crm`` application's two receivers, a bridge on the
stack, and one log rule of the application for the bridge's configuration to
carry. ``add_application`` declares a second application with one component,
so a test can give two applications receivers.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cloudfall.inventory import PlatformInventory
from cloudfall.validation import validate_config
from examples_project import ROOT, copy_examples

if TYPE_CHECKING:
    from pathlib import Path

SCHEMAS = ROOT / "config" / "schemas" / "v1"
BRIDGE_PORT = 9095
# The two receivers of the spec's example
RECEIVERS = """  alerting:
    receivers:
      - id: incidents
        match:
          kind: [symptom, cause]
        githubIssue:
          repository: acme/crm
          label: incident
          key: [error_class]
          issuesPerHour: 5
          tokenSecret: github-issues-token
      - id: wake
        match:
          severity: [critical]
        webhook:
          url: https://automation.example.com/hooks/cloudfall
          signingSecret: wake-signing-key
"""
ALERTMANAGER = """    alertmanager:
      listenAddress: 127.0.0.1
      port: 9093
"""
BRIDGE = f"""    bridge:
      listenAddress: 127.0.0.1
      port: {BRIDGE_PORT}
"""
HOST_DOWN = """    hostDown:
      afterSeconds: 300
"""
LOG_RULE_EXPR = (
    'sum by (error_class) (count_over_time({application="crm"}'
    ' | error_class="PaymentDeclined" [5m])) > 0'
)
LOG_RULE = f"""---
apiVersion: cloudfall/v1
kind: AlertRule
metadata:
  id: crm-payment-declined
spec:
  environment: production
  source: logs
  expr: '{LOG_RULE_EXPR}'
  for: 0m
  severity: warning
  summary: Payments are being declined
  application: crm
  measure: error-class
  kind: cause
"""


def replace_in(path: Path, old: str, new: str) -> None:
    """Replace the one occurrence of ``old`` in a file."""
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, (path, old)
    path.write_text(text.replace(old, new), encoding="utf-8")


def declare_receivers(project: Path, application: str, receivers: str) -> None:
    """Append an ``alerting`` block to an application's ``spec``."""
    path = project / "applications" / f"{application}.yaml"
    path.write_text(path.read_text(encoding="utf-8") + receivers, encoding="utf-8")


def declare_in_alerting(project: Path, block: str) -> None:
    """Add a block (``BRIDGE``, ``HOST_DOWN``) to the stack's ``alerting``."""
    stack = project / "logging-stacks" / "operations.yaml"
    replace_in(stack, ALERTMANAGER, ALERTMANAGER + block)


def receivers_project(
    destination: Path, *, receivers: str | None = RECEIVERS, bridge: bool = True
) -> Path:
    """Copy the examples; declare the receivers, the bridge and a log rule."""
    project = copy_examples(destination)
    if receivers is not None:
        declare_receivers(project, "crm", receivers)
    if bridge:
        declare_in_alerting(project, BRIDGE)
    (project / "alert-rules" / "crm-payment-declined.yaml").write_text(
        LOG_RULE, encoding="utf-8"
    )
    return project


def add_application(project: Path, application: str, receivers: str = "") -> None:
    """Declare a second application with one component on ``h2``."""
    (project / "applications" / f"{application}.yaml").write_text(
        f"""---
apiVersion: cloudfall/v1
kind: Application
metadata:
  id: {application}
spec:
  linuxUser: {application}
  approval: manual
  components:
    - {application}-api
{receivers}""",
        encoding="utf-8",
    )
    (project / "components" / f"{application}-api.yaml").write_text(
        f"""---
apiVersion: cloudfall/v1
kind: Component
metadata:
  id: {application}-api
spec:
  application: {application}
  repository:
    url: https://github.com/example/{application}-api.git
  runtime:
    type: python
    version: "3.14"
    packageManager: uv
  deployment:
    strategy: artifact-symlink
    servers:
      - h2
    installRoot: /srv/apps/{application}/api
    retainUntilCleanup: true
  service:
    manager: systemd
    name: {application}-api
    command:
      - .venv/bin/uvicorn
      - app.asgi:application
  healthCheck:
    type: http
    scheme: http
    port: 8200
    path: /health
    expectedStatuses:
      - 200
    timeoutSeconds: 5
    attempts: 5
""",
        encoding="utf-8",
    )


def inventory_of(project: Path) -> PlatformInventory:
    """Validate a project and return its typed inventory."""
    return PlatformInventory.from_state(validate_config(project, SCHEMAS))
