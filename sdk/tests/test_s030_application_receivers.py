"""S-030: an application declares its receivers, a stack its bridge and host alert."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from cloudfall.cli import main
from cloudfall.domain import (
    AlertKind,
    AlertSeverity,
    GithubIssueLabel,
    GithubRepository,
    HostDownAfterSeconds,
    HttpsWebhookUrl,
    IpAddress,
    IssueKeyLabel,
    IssuesPerHour,
    ResourceId,
    SecretName,
    TcpPort,
)
from cloudfall.inventory import (
    ApplicationAlerting,
    ApplicationReceiver,
    GithubIssueReceiver,
    HostDownAlert,
    PlatformInventory,
    ReceiverMatch,
    ReceiversBridge,
    WebhookWakeReceiver,
)
from cloudfall.validation import validate_config
from examples_project import copy_examples

if TYPE_CHECKING:
    from collections.abc import Callable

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
DECLARED = {
    "receivers": [
        {
            "id": "incidents",
            "match": {"kind": ["symptom", "cause"]},
            "githubIssue": {
                "repository": "acme/crm",
                "label": "incident",
                "key": ["error_class"],
                "issuesPerHour": 5,
                "tokenSecret": "github-issues-token",
            },
        },
        {
            "id": "wake",
            "match": {"severity": ["critical"]},
            "webhook": {
                "url": "https://automation.example.com/hooks/cloudfall",
                "signingSecret": "wake-signing-key",
            },
        },
    ]
}
ALERTMANAGER = """    alertmanager:
      listenAddress: 127.0.0.1
      port: 9093
"""
BRIDGE = """    bridge:
      listenAddress: 127.0.0.1
      port: 9095
"""
HOST_DOWN = """    hostDown:
      afterSeconds: 300
"""
# What the examples serialize to on the default branch before this spec
EXAMPLE_APPLICATION = {
    "id": "crm",
    "linuxUser": "crm",
    "approval": "manual",
    "components": ["crm-backend"],
}
EXAMPLE_STACK_ALERTING = {
    "alertmanager": {"listenAddress": "127.0.0.1", "port": 9093},
    "receivers": [
        {
            "id": "operations-webhook",
            "webhook": {"url": "https://hooks.example.internal/cloudfall"},
        },
        {
            "id": "operations-email",
            "email": {
                "smarthost": "smtp.example.internal:587",
                "from": "alerts@example.internal",
                "to": "oncall@example.internal",
                "authUsername": "alerts@example.internal",
                "authPasswordFile": "/etc/cloudfall/logging/smtp-password",
            },
        },
    ],
}


def _replace(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def _project(
    tmp_path: Path,
    receivers: str | None = RECEIVERS,
    stack_alerting: str = BRIDGE + HOST_DOWN,
) -> Path:
    """Copy the examples, declare the receivers and add to the stack's alerting."""
    project = copy_examples(tmp_path / "config")
    (project / "applications" / "crm.yaml").write_text(
        APPLICATION + (receivers or ""), encoding="utf-8"
    )
    _replace(
        project / "logging-stacks" / "operations.yaml",
        ALERTMANAGER,
        ALERTMANAGER + stack_alerting,
    )
    return project


def _inventory(project: Path) -> PlatformInventory:
    return PlatformInventory.from_state(validate_config(project, SCHEMAS))


def _refusal(project: Path, capsys: pytest.CaptureFixture[str]) -> tuple[str, str]:
    """Run ``config validate`` and return its error code and context code."""
    exit_code = main(["config", "validate", "--project", str(project)])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code != 0
    return payload["error"]["code"], payload["error"]["context"]["code"]


def test_s030_1_declared_receivers_bridge_and_host_down_validate_and_are_carried(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)

    assert main(["config", "validate", "--project", str(project)]) == 0
    capsys.readouterr()
    inventory = _inventory(project)
    (application,) = inventory.applications
    (stack,) = inventory.logging_stacks
    alerting = stack.as_dict()["alerting"]
    assert application.as_dict()["alerting"] == DECLARED
    assert alerting == {
        **EXAMPLE_STACK_ALERTING,
        "bridge": {"listenAddress": "127.0.0.1", "port": 9095},
        "hostDown": {"afterSeconds": 300},
    }


def test_s030_1_the_typed_inventory_holds_value_objects(tmp_path: Path) -> None:
    inventory = _inventory(_project(tmp_path))
    (application,) = inventory.applications
    (stack,) = inventory.logging_stacks

    assert application.alerting == ApplicationAlerting(
        receivers=(
            ApplicationReceiver(
                resource_id=ResourceId("incidents"),
                match=ReceiverMatch(kinds=(AlertKind.SYMPTOM, AlertKind.CAUSE)),
                github_issue=GithubIssueReceiver(
                    repository=GithubRepository("acme/crm"),
                    label=GithubIssueLabel("incident"),
                    token_secret=SecretName("github-issues-token"),
                    issues_per_hour=IssuesPerHour(5),
                    key=(IssueKeyLabel.ERROR_CLASS,),
                ),
                webhook=None,
            ),
            ApplicationReceiver(
                resource_id=ResourceId("wake"),
                match=ReceiverMatch(severities=(AlertSeverity.CRITICAL,)),
                github_issue=None,
                webhook=WebhookWakeReceiver(
                    url=HttpsWebhookUrl(
                        "https://automation.example.com/hooks/cloudfall"
                    ),
                    signing_secret=SecretName("wake-signing-key"),
                ),
            ),
        )
    )
    assert GithubRepository("acme/crm").owner == "acme"
    assert GithubRepository("acme/crm").name == "crm"
    assert stack.alerting is not None
    assert stack.alerting.bridge == ReceiversBridge(
        listen_address=IpAddress("127.0.0.1"), port=TcpPort(9095)
    )
    assert stack.alerting.host_down == HostDownAlert(
        after_seconds=HostDownAfterSeconds(300)
    )


def test_s030_1_the_defaults_live_in_the_typed_model(tmp_path: Path) -> None:
    receivers = """  alerting:
    receivers:
      - id: incidents
        githubIssue:
          repository: acme/crm
          label: incident
          tokenSecret: github-issues-token
"""
    inventory = _inventory(_project(tmp_path, receivers, BRIDGE + "    hostDown: {}\n"))
    (application,) = inventory.applications
    (stack,) = inventory.logging_stacks

    assert application.alerting is not None
    (receiver,) = application.alerting.receivers
    assert receiver.match is None
    assert receiver.github_issue is not None
    assert receiver.github_issue.key is None
    assert receiver.github_issue.issues_per_hour == IssuesPerHour(5)
    assert receiver.as_dict() == {
        "id": "incidents",
        "githubIssue": {
            "repository": "acme/crm",
            "label": "incident",
            "issuesPerHour": 5,
            "tokenSecret": "github-issues-token",
        },
    }
    assert stack.alerting is not None
    assert stack.alerting.host_down == HostDownAlert(
        after_seconds=HostDownAfterSeconds(120)
    )
    assert stack.alerting.as_dict()["hostDown"] == {"afterSeconds": 120}


def test_s030_1_every_match_field_and_both_key_labels_are_carried(
    tmp_path: Path,
) -> None:
    receivers = RECEIVERS.replace(
        "          kind: [symptom, cause]\n",
        "          measure: [error-class, request-errors]\n"
        "          kind: [symptom]\n"
        "          severity: [warning, critical]\n",
    ).replace("key: [error_class]", "key: [error_class, component]")
    (application,) = _inventory(_project(tmp_path, receivers)).applications

    assert application.alerting is not None
    incidents = application.alerting.receivers[0]
    assert incidents.as_dict()["match"] == {
        "measure": ["error-class", "request-errors"],
        "kind": ["symptom"],
        "severity": ["warning", "critical"],
    }
    assert incidents.github_issue is not None
    assert incidents.github_issue.as_dict()["key"] == ["error_class", "component"]


def test_s030_1_a_webhook_url_of_500_characters_is_carried(tmp_path: Path) -> None:
    url = "https://automation.example.com/" + "a" * 469
    receivers = RECEIVERS.replace("https://automation.example.com/hooks/cloudfall", url)
    (application,) = _inventory(_project(tmp_path, receivers)).applications

    assert len(url) == 500
    assert application.alerting is not None
    assert application.alerting.receivers[1].webhook == WebhookWakeReceiver(
        url=HttpsWebhookUrl(url), signing_secret=SecretName("wake-signing-key")
    )


def test_s030_1_the_examples_without_the_new_fields_serialize_as_before(
    tmp_path: Path,
) -> None:
    project = copy_examples(tmp_path / "config")
    inventory = _inventory(project)
    (application,) = inventory.applications
    (stack,) = inventory.logging_stacks

    for resource in ("applications/crm.yaml", "logging-stacks/operations.yaml"):
        text = (project / resource).read_text(encoding="utf-8")
        assert "bridge" not in text
        assert "hostDown" not in text
        assert "githubIssue" not in text
    assert application.alerting is None
    # The example also declares its telemetry (S-029), which this spec leaves alone
    declared = application.as_dict()
    assert "telemetry" in declared
    del declared["telemetry"]
    assert declared == EXAMPLE_APPLICATION
    assert stack.alerting is not None
    assert stack.alerting.bridge is None
    assert stack.alerting.host_down is None
    assert stack.as_dict()["alerting"] == EXAMPLE_STACK_ALERTING


@pytest.mark.parametrize(
    "stack_alerting", [BRIDGE, HOST_DOWN], ids=["bridge-alone", "host-down-alone"]
)
def test_s030_1_a_bridge_and_a_host_alert_each_validate_alone(
    tmp_path: Path, stack_alerting: str
) -> None:
    project = _project(tmp_path, receivers=None, stack_alerting=stack_alerting)
    (application,) = _inventory(project).applications

    assert application.as_dict() == EXAMPLE_APPLICATION


def test_s030_2_receivers_without_a_bridge_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, stack_alerting=HOST_DOWN)

    assert _refusal(project, capsys) == (
        "CONFIG_INVALID",
        "application_receivers_without_bridge",
    )


def test_s030_2_receivers_without_any_logging_stack_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)
    # The stack, and the resources that need one in their environment
    (project / "logging-stacks" / "operations.yaml").unlink()
    for rule in ("postgresql-down", "crm-request-errors", "crm-payment-declined"):
        (project / "alert-rules" / f"{rule}.yaml").unlink()
    (project / "operator-policies" / "production.yaml").unlink()

    assert _refusal(project, capsys) == (
        "CONFIG_INVALID",
        "application_receivers_without_bridge",
    )


def test_s030_2_a_receiver_id_used_twice_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    receivers = RECEIVERS.replace("- id: wake", "- id: incidents")

    assert _refusal(_project(tmp_path, receivers), capsys) == (
        "CONFIG_INVALID",
        "application_receiver_duplicated",
    )


@pytest.mark.parametrize(
    "port",
    [3100, 3101, 3000, 9090, 9093],
    ids=["backend", "gateway", "grafana", "metrics-backend", "alertmanager"],
)
def test_s030_2_a_bridge_port_the_stack_already_declares_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], port: int
) -> None:
    bridge = BRIDGE.replace("port: 9095", f"port: {port}")

    assert _refusal(_project(tmp_path, stack_alerting=bridge), capsys) == (
        "CONFIG_INVALID",
        "logging_bridge_port_taken",
    )


def _declare_host_down_rule(project: Path) -> None:
    rule = (project / "alert-rules" / "postgresql-down.yaml").read_text(
        encoding="utf-8"
    )
    assert "id: postgresql-down" in rule
    (project / "alert-rules" / "host-down.yaml").write_text(
        rule.replace("id: postgresql-down", "id: host-down"), encoding="utf-8"
    )


def test_s030_2_a_rule_with_the_host_alerts_id_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path)
    _declare_host_down_rule(project)

    assert _refusal(project, capsys) == ("CONFIG_INVALID", "alert_rule_id_reserved")


def test_s030_2_a_host_down_rule_stays_valid_without_the_host_alert(
    tmp_path: Path,
) -> None:
    project = _project(tmp_path, stack_alerting=BRIDGE)
    _declare_host_down_rule(project)

    rules = _inventory(project).alert_rules

    assert sorted(rule.resource_id.value for rule in rules) == [
        "crm-payment-declined",
        "crm-request-errors",
        "host-down",
        "postgresql-down",
    ]


WEBHOOK = """        webhook:
          url: https://automation.example.com/hooks/cloudfall
          signingSecret: wake-signing-key
"""


@pytest.mark.parametrize(
    "receivers",
    [
        RECEIVERS.replace("        githubIssue:\n", WEBHOOK + "        githubIssue:\n"),
        RECEIVERS.replace(WEBHOOK, ""),
        RECEIVERS.replace("repository: acme/crm", "repository: acme"),
        RECEIVERS.replace("repository: acme/crm", "repository: acme/crm/issues"),
        RECEIVERS.replace("repository: acme/crm", "repository: -acme/crm"),
        RECEIVERS.replace("repository: acme/crm", "repository: acme/.."),
        RECEIVERS.replace("repository: acme/crm", 'repository: "acme/crm\\n"'),
        RECEIVERS.replace("url: https://", "url: http://"),
        RECEIVERS.replace("/hooks/cloudfall", "/hooks/cloud fall"),
        RECEIVERS.replace("/hooks/cloudfall", "/hooks/" + "a" * 470),
        RECEIVERS.replace(
            "url: https://automation.example.com/hooks/cloudfall",
            'url: "https://automation.example.com/hooks/cloudfall\\n"',
        ),
        RECEIVERS.replace("kind: [symptom, cause]", "kind: [other]"),
        RECEIVERS.replace("kind: [symptom, cause]", "kind: []"),
        RECEIVERS.replace("kind: [symptom, cause]", "kind: [symptom, symptom]"),
        RECEIVERS.replace("kind: [symptom, cause]", "kind: symptom"),
        RECEIVERS.replace("severity: [critical]", "severity: [page]"),
        RECEIVERS.replace("kind: [symptom, cause]", "measure: [Error_Class]"),
        RECEIVERS.replace("kind: [symptom, cause]", "application: [crm]"),
        RECEIVERS.replace("key: [error_class]", "key: [server]"),
        RECEIVERS.replace("key: [error_class]", "key: [component, component]"),
        RECEIVERS.replace("issuesPerHour: 5", "issuesPerHour: 0"),
        RECEIVERS.replace("issuesPerHour: 5", "issuesPerHour: 61"),
        RECEIVERS.replace("issuesPerHour: 5", "issuesPerHour: 5.5"),
        RECEIVERS.replace("label: incident", 'label: "incident,urgent"'),
        RECEIVERS.replace("label: incident", f"label: {'i' * 51}"),
        RECEIVERS.replace("label: incident", 'label: ""'),
        RECEIVERS.replace("label: incident", 'label: "incident\\n"'),
        RECEIVERS.replace("          label: incident\n", ""),
        RECEIVERS.replace("          tokenSecret: github-issues-token\n", ""),
        RECEIVERS.replace("github-issues-token", "GITHUB_ISSUES_TOKEN"),
        RECEIVERS.replace("github-issues-token", '"github-issues-token\\n"'),
        RECEIVERS.replace("          signingSecret: wake-signing-key\n", ""),
        RECEIVERS.replace("wake-signing-key", "wake signing key"),
        RECEIVERS.replace("- id: wake", "- id: Wake"),
        RECEIVERS.replace("- id: wake\n        match:", "- match:"),
        RECEIVERS.replace("label: incident", "label: incident\n          token: abc"),
        "  alerting:\n    receivers: []\n",
        "  alerting: {}\n",
    ],
    ids=[
        "github-issue-and-webhook",
        "neither-github-issue-nor-webhook",
        "repository-without-owner",
        "repository-with-a-third-part",
        "repository-owner-starts-with-a-hyphen",
        "repository-named-dot-dot",
        "repository-trailing-newline",
        "http-webhook-url",
        "webhook-url-with-a-space",
        "webhook-url-over-500-characters",
        "webhook-url-trailing-newline",
        "match-kind-outside-its-enum",
        "match-kind-empty",
        "match-kind-twice",
        "match-kind-not-a-list",
        "match-severity-outside-its-enum",
        "match-measure-not-a-slug",
        "match-on-another-label",
        "key-label-outside-its-enum",
        "key-label-twice",
        "issues-per-hour-zero",
        "issues-per-hour-over-60",
        "issues-per-hour-not-an-integer",
        "label-with-a-comma",
        "label-over-50-characters",
        "label-empty",
        "label-trailing-newline",
        "label-missing",
        "token-secret-missing",
        "token-secret-not-a-slug",
        "token-secret-trailing-newline",
        "signing-secret-missing",
        "signing-secret-not-a-slug",
        "receiver-id-not-a-slug",
        "receiver-id-missing",
        "unknown-field",
        "no-receivers",
        "empty-alerting",
    ],
)
def test_s030_2_application_schema_errors_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], receivers: str
) -> None:
    assert _refusal(_project(tmp_path, receivers), capsys) == (
        "CONFIG_INVALID",
        "schema_validation_failed",
    )


@pytest.mark.parametrize(
    "stack_alerting",
    [
        HOST_DOWN.replace("afterSeconds: 300", "afterSeconds: 59"),
        HOST_DOWN.replace("afterSeconds: 300", "afterSeconds: 3601"),
        HOST_DOWN.replace("afterSeconds: 300", "afterSeconds: 2m"),
        HOST_DOWN + "      severity: warning\n",
        BRIDGE.replace("port: 9095", "port: 1023"),
        BRIDGE.replace("port: 9095", "port: 65536"),
        BRIDGE.replace("127.0.0.1", "192.0.2.10"),
        BRIDGE.replace("      port: 9095\n", ""),
        BRIDGE.replace("      listenAddress: 127.0.0.1\n", ""),
        BRIDGE + "      packageVersion: 1.0.0\n",
    ],
    ids=[
        "after-seconds-under-60",
        "after-seconds-over-3600",
        "after-seconds-not-an-integer",
        "host-down-unknown-field",
        "bridge-port-under-1024",
        "bridge-port-over-65535",
        "bridge-not-on-loopback",
        "bridge-without-port",
        "bridge-without-listen-address",
        "bridge-unknown-field",
    ],
)
def test_s030_2_logging_stack_schema_errors_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], stack_alerting: str
) -> None:
    project = _project(tmp_path, receivers=None, stack_alerting=stack_alerting)

    assert _refusal(project, capsys) == ("CONFIG_INVALID", "schema_validation_failed")


@pytest.mark.parametrize(
    "stack_alerting", [BRIDGE, HOST_DOWN], ids=["bridge", "host-down"]
)
def test_s030_2_a_block_without_alertmanager_is_a_schema_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], stack_alerting: str
) -> None:
    project = _project(tmp_path, receivers=None, stack_alerting=stack_alerting)
    _replace(project / "logging-stacks" / "operations.yaml", ALERTMANAGER, "")

    assert _refusal(project, capsys) == ("CONFIG_INVALID", "schema_validation_failed")


@pytest.mark.parametrize(
    ("value_object", "value"),
    [
        (GithubRepository, "acme"),
        (GithubRepository, "acme/crm\n"),
        (GithubRepository, "acme/."),
        (GithubIssueLabel, "incident,urgent"),
        (GithubIssueLabel, "i" * 51),
        (GithubIssueLabel, "incident\n"),
        (HttpsWebhookUrl, "http://automation.example.com/hooks"),
        (HttpsWebhookUrl, "https://automation.example.com/" + "a" * 470),
        (HttpsWebhookUrl, "https://automation.example.com/hooks\n"),
        (SecretName, "GITHUB_ISSUES_TOKEN"),
        (SecretName, "github-issues-token\n"),
    ],
)
def test_s030_2_the_text_value_objects_refuse_what_the_schema_refuses(
    value_object: Callable[[str], object], value: str
) -> None:
    with pytest.raises(ValueError, match="invalid"):
        value_object(value)


# --- What the receivers bridge refuses when it starts is refused here --------

URL_LINE = "url: https://automation.example.com/hooks/cloudfall"
# URLs the schema's pattern lets through and ``Url.parse`` of
# ``cloudfall-receivers.py`` refuses; one of them in ``receivers.json`` stops
# the bridge for every application
URLS_THE_BRIDGE_REFUSES = [
    "https:///hooks",
    "https://:8443/hooks",
    "https://hook-user@automation.example.com/hooks",
    "https://hook-user:word@automation.example.com/hooks",
    "https://@automation.example.com/hooks",
    "https://automation.example.com/hooks?token=s3cret-token",
    "https://automation.example.com/hooks#s3cret-fragment",
    "https://automation.example.com:65536/hooks",
    "https://automation.example.com:-1/hooks",
    "https://automation.example.com:https/hooks",
    "https://automatización.example.com/hooks",
    "https://automation.example.com/höoks",
    "https://[::1/hooks",
]
# What those URLs hold that may be a secret: a user, a password, a query's or
# a fragment's value. A refusal repeats none of it
URL_PRIVATE_PARTS = ("hook-user", ":word@", "s3cret")
# URLs it accepts, the unusual ones included: nothing wider is refused here
URLS_THE_BRIDGE_ACCEPTS = [
    "https://automation.example.com",
    "https://automation.example.com:8443/hooks",
    "https://automation.example.com:/hooks",
    "https://automation.example.com:0/hooks",
    "https://203.0.113.7/hooks",
    "https://[2001:db8::7]:8443/hooks",
    "https://xn--automatizacin-kkb.example.com/hooks",
    "https://automation.example.com/hooks?",
    "https://automation.example.com/hooks%3Ftoken%3Dvalue",
]


def _with_url(url: str) -> str:
    """Return the spec's receivers with the webhook's URL replaced."""
    assert URL_LINE in RECEIVERS
    # A JSON string is a YAML one: no character of the URL is read as YAML
    return RECEIVERS.replace(URL_LINE, f"url: {json.dumps(url)}")


@pytest.mark.parametrize("url", URLS_THE_BRIDGE_REFUSES)
def test_s030_2_a_webhook_url_the_bridge_refuses_is_refused_by_config_validate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], url: str
) -> None:
    project = _project(tmp_path, _with_url(url))

    exit_code = main(["config", "validate", "--project", str(project)])
    captured = capsys.readouterr()
    error = json.loads(captured.out)["error"]

    assert exit_code == 80
    assert error["code"] == "CONFIG_INVALID"
    assert error["context"]["code"] == "application_receiver_url_invalid"
    assert error["context"]["field"] == "spec.alerting.receivers.1.webhook.url"
    assert "applications/crm.yaml" in error["context"]["source"]
    assert error["context"]["message"].startswith("invalid https webhook url: it must")
    # One line for the operator, and nothing a URL may carry as a secret
    printed = captured.out + captured.err
    assert "Traceback" not in printed
    assert not [part for part in URL_PRIVATE_PARTS if part in printed]


@pytest.mark.parametrize("url", URLS_THE_BRIDGE_REFUSES)
def test_s030_2_the_webhook_url_value_object_refuses_what_the_bridge_refuses(
    url: str,
) -> None:
    with pytest.raises(ValueError, match="invalid https webhook url") as refusal:
        HttpsWebhookUrl(url)

    assert not [part for part in URL_PRIVATE_PARTS if part in str(refusal.value)]


@pytest.mark.parametrize("url", URLS_THE_BRIDGE_ACCEPTS)
def test_s030_1_a_webhook_url_the_bridge_accepts_is_carried_as_written(
    tmp_path: Path, url: str
) -> None:
    (application,) = _inventory(_project(tmp_path, _with_url(url))).applications

    assert application.alerting is not None
    webhook = application.alerting.receivers[1].webhook
    assert webhook is not None
    assert webhook.url == HttpsWebhookUrl(url)
    assert webhook.url.value == url


@pytest.mark.parametrize("repository", ["acme/.", "acme/..", "./crm", "../crm"])
def test_s030_2_a_repository_whose_owner_or_name_is_dots_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], repository: str
) -> None:
    receivers = RECEIVERS.replace("repository: acme/crm", f"repository: {repository}")

    assert _refusal(_project(tmp_path, receivers), capsys) == (
        "CONFIG_INVALID",
        "schema_validation_failed",
    )
    with pytest.raises(ValueError, match="invalid"):
        GithubRepository(repository)


@pytest.mark.parametrize(
    ("value_object", "value"),
    [
        (IssuesPerHour, 0),
        (IssuesPerHour, 61),
        (HostDownAfterSeconds, 59),
        (HostDownAfterSeconds, 3601),
    ],
)
def test_s030_2_the_bounded_value_objects_refuse_what_the_schema_refuses(
    value_object: Callable[[int], object], value: int
) -> None:
    with pytest.raises(ValueError, match="must be"):
        value_object(value)


def test_s030_2_the_typed_model_refuses_a_malformed_receiver() -> None:
    github_issue = GithubIssueReceiver(
        repository=GithubRepository("acme/crm"),
        label=GithubIssueLabel("incident"),
        token_secret=SecretName("github-issues-token"),
        issues_per_hour=IssuesPerHour(5),
    )
    webhook = WebhookWakeReceiver(
        url=HttpsWebhookUrl("https://automation.example.com/hooks/cloudfall"),
        signing_secret=SecretName("wake-signing-key"),
    )
    receiver = ApplicationReceiver(
        resource_id=ResourceId("incidents"),
        match=None,
        github_issue=github_issue,
        webhook=None,
    )

    with pytest.raises(ValueError, match="exactly one"):
        ApplicationReceiver(
            resource_id=ResourceId("incidents"),
            match=None,
            github_issue=github_issue,
            webhook=webhook,
        )
    with pytest.raises(ValueError, match="exactly one"):
        ApplicationReceiver(
            resource_id=ResourceId("incidents"),
            match=None,
            github_issue=None,
            webhook=None,
        )
    with pytest.raises(ValueError, match="twice"):
        ApplicationAlerting(receivers=(receiver, receiver))
    with pytest.raises(ValueError, match="twice"):
        ReceiverMatch(kinds=(AlertKind.SYMPTOM, AlertKind.SYMPTOM))
    with pytest.raises(ValueError, match="at least one"):
        ApplicationAlerting(receivers=())
    with pytest.raises(ValueError, match="twice"):
        GithubIssueReceiver(
            repository=GithubRepository("acme/crm"),
            label=GithubIssueLabel("incident"),
            token_secret=SecretName("github-issues-token"),
            issues_per_hour=IssuesPerHour(5),
            key=(IssueKeyLabel.COMPONENT, IssueKeyLabel.COMPONENT),
        )
