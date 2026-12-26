"""What the receivers bridge of a LoggingStack is given (S-030).

An application declares where its alerts go; the stack that declares
``alerting.bridge`` runs ``cloudfall-receivers.service`` on its backend to
deliver them. This module derives, from the typed inventory and nothing else,
the three things that unit is given:

- its configuration, ``receivers.json`` (``receivers_config``), in the shape
  the program documents and refuses any departure from
- its credentials (``receiver_credentials``): each ``tokenSecret`` and
  ``signingSecret`` an application names, once, with where the store keeps
  it and where it lands on the backend
- Alertmanager's route to it, one per application (``receiver_routes``)

Nothing here reads or carries a secret value: a credential is a name, a
path and a store reference.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from cloudfall.domain import AbsolutePath, IssueKeyLabel, SecretKeyName
from cloudfall.inventory import SecretValueReference

if TYPE_CHECKING:
    from cloudfall.domain import ResourceId, SecretName
    from cloudfall.inventory import (
        AlertRuleInventory,
        ApplicationInventory,
        ApplicationReceiver,
        LoggingStackInventory,
        PlatformInventory,
        ReceiversBridge,
    )

RECEIVERS_VARIABLE = "cloudfall_logging_receivers"
"""Host variable of a backend whose stack declares a bridge: what the role installs."""
RECEIVERS_DIRECTORY = "/etc/cloudfall/receivers"
"""Where the backend keeps ``receivers.json`` and each application's credentials."""
BRIDGE_GROUP = "cloudfall-receivers"
"""The unit's own user and group; the group reads the credential files."""
FINE_GRAINED_TOKEN_PREFIX = "github_pat_"  # noqa: S105 - a prefix, not a token
"""How a GitHub fine-grained personal access token starts; a classic one does not."""
ROUTE_GROUP_LABELS = ("environment", "application", "measure")
"""The fixed part of an issue's key, and of the Alertmanager group that feeds it."""


@dataclass(frozen=True, slots=True)
class ReceiverCredential:
    """One secret an application's receivers name: never its value.

    Two receivers of one application that name the same secret share one
    credential. ``is_token`` says a ``githubIssue`` receiver uses it as its
    token, which ``logging deploy`` holds to the fine-grained prefix.
    """

    application: ResourceId
    secret: SecretName
    is_token: bool

    @property
    def name(self) -> str:
        """Return the name the unit loads it under: ``<application>.<secret>``."""
        return credential_name(self.application, self.secret)

    @property
    def path(self) -> AbsolutePath:
        """Return where the backend keeps it, ``0640`` for the unit's group."""
        return AbsolutePath(
            f"{RECEIVERS_DIRECTORY}/{self.application.value}/{self.secret.value}"
        )

    def reference(self, environment: ResourceId) -> SecretValueReference:
        """Return where the store keeps it, in the stack's environment.

        ``secrets/<environment>/application-receivers/<application>.env``,
        under the secret's name upper-cased with ``-`` turned to ``_``.
        """
        return SecretValueReference(
            environment=environment,
            path=AbsolutePath(f"/application-receivers/{self.application.value}"),
            key=SecretKeyName(self.secret.value.upper().replace("-", "_")),
        )

    def as_dict(self) -> dict[str, object]:
        """Serialize what the role needs: the credential's name and its file."""
        return {"name": self.name, "path": self.path.value}


def credential_name(application: ResourceId, secret: SecretName) -> str:
    """Return a credential's name in the unit and in ``receivers.json``."""
    return f"{application.value}.{secret.value}"


def declared_bridge(stack: LoggingStackInventory) -> ReceiversBridge | None:
    """Return the stack's ``alerting.bridge``, or ``None`` when it declares none."""
    return None if stack.alerting is None else stack.alerting.bridge


def receiving_applications(
    inventory: PlatformInventory, stack: LoggingStackInventory
) -> tuple[ApplicationInventory, ...]:
    """Return the applications the stack's bridge serves, by id.

    Every application that declares receivers, when the stack declares a
    bridge; none otherwise.
    """
    if declared_bridge(stack) is None:
        return ()
    return tuple(
        sorted(
            (item for item in inventory.applications if item.alerting is not None),
            key=lambda item: item.resource_id.value,
        )
    )


def receiver_credentials(
    inventory: PlatformInventory, stack: LoggingStackInventory
) -> tuple[ReceiverCredential, ...]:
    """Return each secret the stack's bridge is given, once, by application and name."""
    found: dict[tuple[str, str], ReceiverCredential] = {}
    for application in receiving_applications(inventory, stack):
        for receiver in _receivers(application):
            for secret, is_token in _named_secrets(receiver):
                key = (application.resource_id.value, secret.value)
                held = found.get(key)
                found[key] = ReceiverCredential(
                    application.resource_id,
                    secret,
                    is_token=is_token or (held is not None and held.is_token),
                )
    return tuple(found[key] for key in sorted(found))


def receiver_routes(
    inventory: PlatformInventory, stack: LoggingStackInventory
) -> list[dict[str, object]]:
    """Return Alertmanager's route to the bridge for each application.

    ``groupBy`` is the fixed part of an issue's key and every label a
    ``key`` of the application's receivers names, in ``IssueKeyLabel``'s
    order, so one notification never mixes two issues' alerts.
    """
    routes: list[dict[str, object]] = []
    for application in receiving_applications(inventory, stack):
        named = {
            label
            for receiver in _receivers(application)
            if receiver.github_issue is not None
            for label in receiver.github_issue.key or ()
        }
        routes.append(
            {
                "application": application.resource_id.value,
                "groupBy": [
                    *ROUTE_GROUP_LABELS,
                    *(label.value for label in IssueKeyLabel if label in named),
                ],
            }
        )
    return routes


def receivers_config(
    inventory: PlatformInventory, stack: LoggingStackInventory
) -> dict[str, object]:
    """Build the bridge's configuration, ``receivers.json``, as a plain dict.

    The one place it is built: the role writes this dict, and ``config_sha256``
    of it is what the running bridge reports and what a test of a receiver
    is held to. It holds what the project declares and nothing else: where
    GitHub's API is called is the program's own default. It names each
    credential and holds no secret value. A stack without a bridge serves no
    application, so its configuration lists none. ``heartbeats`` lists the
    ids of the stack's heartbeats (S-032), in declared order, and is there
    only when the stack declares any, so a stack without them builds the
    configuration, and its digest, as before.
    """
    config: dict[str, object] = {
        "environment": stack.environment.value,
        "servers": [server.value for server in stack.collectors.server_ids],
        "applications": {
            application.resource_id.value: {
                "components": [item.value for item in application.component_ids],
                "rules": _rules(application, inventory.alert_rules, stack),
                "receivers": [
                    _receiver(application, receiver)
                    for receiver in _receivers(application)
                ],
            }
            for application in receiving_applications(inventory, stack)
        },
    }
    heartbeats = None if stack.alerting is None else stack.alerting.heartbeats
    if heartbeats is not None:
        config["heartbeats"] = [item.resource_id.value for item in heartbeats]
    return config


def config_sha256(config: dict[str, object]) -> str:
    """Return the digest the bridge's ``GET /v1/status`` reports for ``config``."""
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def receivers_variable(
    inventory: PlatformInventory, stack: LoggingStackInventory
) -> dict[str, object]:
    """Return what the backend role installs for a stack that declares a bridge."""
    return {
        "config": receivers_config(inventory, stack),
        "credentials": [
            item.as_dict() for item in receiver_credentials(inventory, stack)
        ],
        "routes": receiver_routes(inventory, stack),
    }


def _receivers(application: ApplicationInventory) -> tuple[ApplicationReceiver, ...]:
    return () if application.alerting is None else application.alerting.receivers


def _named_secrets(receiver: ApplicationReceiver) -> list[tuple[SecretName, bool]]:
    """Return each secret a receiver names, and whether it is a GitHub token."""
    named: list[tuple[SecretName, bool]] = []
    if receiver.github_issue is not None:
        named.append((receiver.github_issue.token_secret, True))
    if receiver.webhook is not None:
        named.append((receiver.webhook.signing_secret, False))
    return named


def _rules(
    application: ApplicationInventory,
    alert_rules: tuple[AlertRuleInventory, ...],
    stack: LoggingStackInventory,
) -> dict[str, object]:
    """Return the application's alert rules in the stack's environment, by id."""
    rules: dict[str, object] = {}
    for rule in sorted(alert_rules, key=lambda item: item.resource_id.value):
        if (
            rule.application_id != application.resource_id
            or rule.environment != stack.environment
        ):
            continue
        if rule.measure is None or rule.kind is None:
            message = (
                f"alert rule {rule.resource_id.value} of application "
                f"{application.resource_id.value} has no measure and kind"
            )
            raise ValueError(message)
        rules[rule.resource_id.value] = {
            "measure": rule.measure.value,
            "kind": rule.kind.value,
            "severity": rule.severity.value,
            "summary": rule.summary.value,
        }
    return rules


def _receiver(
    application: ApplicationInventory, receiver: ApplicationReceiver
) -> dict[str, object]:
    result: dict[str, object] = {"id": receiver.resource_id.value}
    if receiver.match is not None:
        result["match"] = receiver.match.as_dict()
    issue = receiver.github_issue
    if issue is not None:
        declared: dict[str, object] = {
            "repository": issue.repository.value,
            "label": issue.label.value,
        }
        if issue.key is not None:
            declared["key"] = [label.value for label in issue.key]
        declared["issuesPerHour"] = issue.issues_per_hour.value
        declared["tokenCredential"] = credential_name(
            application.resource_id, issue.token_secret
        )
        result["githubIssue"] = declared
    webhook = receiver.webhook
    if webhook is not None:
        result["webhook"] = {
            "url": webhook.url.value,
            "signingCredential": credential_name(
                application.resource_id, webhook.signing_secret
            ),
        }
    return result
