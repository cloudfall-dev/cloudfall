"""The ``simple`` and ``cluster`` profiles of a RabbitMQ service (S-023, #817)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from cloudfall.cli import main
from cloudfall.inventory import PlatformInventory
from cloudfall.validation import validate_config
from rabbitmq_project import (
    CLUSTER,
    SCHEMAS,
    edit_server,
    rabbitmq_service,
    write_project,
)

if TYPE_CHECKING:
    from pathlib import Path

ONE_NODE = ("h1",)


def _validate(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any]]:
    exit_code = main(
        ["config", "validate", "--project", str(project), "--schemas", str(SCHEMAS)]
    )
    document: dict[str, Any] = json.loads(capsys.readouterr().out)
    return exit_code, document


def _one_node(
    environment: str = "production", *, profile: str | None
) -> dict[str, Any]:
    return rabbitmq_service(
        environment=environment, nodes=None, clientAccess=None, profile=profile
    )


def _single_node_warnings(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        warning
        for warning in document["warnings"]
        if warning["code"] == "RABBITMQ_SINGLE_NODE"
    ]


# proves: S-023-24
@pytest.mark.parametrize(
    ("profile", "rendered"),
    [(None, "simple"), ("simple", "simple"), ("cluster", "cluster")],
    ids=["absent", "simple", "cluster"],
)
def test_s023_24_the_inventory_carries_the_profile_simple_when_absent(
    tmp_path: Path, profile: str | None, rendered: str
) -> None:
    project = write_project(
        tmp_path / "project", _one_node(profile=profile), servers=ONE_NODE
    )

    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))

    (service,) = inventory.services
    block = service.as_dict()["rabbitmq"]
    assert isinstance(block, dict)
    assert block["profile"] == rendered


# proves: S-023-24
def test_s023_24_profile_replicated_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = write_project(
        tmp_path / "project", _one_node(profile="replicated"), servers=ONE_NODE
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 80, document
    assert document["error"]["code"] == "CONFIG_INVALID"


# proves: S-023-24
@pytest.mark.parametrize("profile", [None, "simple"], ids=["absent", "simple"])
def test_s023_24_three_nodes_without_profile_cluster_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], profile: str | None
) -> None:
    project = write_project(
        tmp_path / "project", rabbitmq_service(profile=profile), servers=CLUSTER
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 80, document
    assert document["error"]["code"] == "CONFIG_INVALID"
    context = document["error"]["context"]
    assert context["code"] == "service_rabbitmq_profile"
    assert context["field"] == "spec.rabbitmq.profile"
    assert "profile: cluster" in context["message"]
    assert "copied" in context["message"]


# proves: S-023-24
def test_s023_24_one_node_on_cluster_warns_single_node_in_production(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = write_project(
        tmp_path / "project", _one_node(profile="cluster"), servers=ONE_NODE
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 0, document
    (warning,) = _single_node_warnings(document)
    assert warning["context"]["service"] == "rabbitmq-main"


# proves: S-023-24
def test_s023_24_one_node_on_cluster_outside_production_does_not_warn(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = write_project(
        tmp_path / "project",
        _one_node(environment="staging", profile="cluster"),
        servers=ONE_NODE,
    )
    edit_server(project, "h1", environment="staging")

    exit_code, document = _validate(project, capsys)

    assert exit_code == 0, document
    assert _single_node_warnings(document) == []


# proves: S-023-24
@pytest.mark.parametrize("profile", [None, "simple"], ids=["absent", "simple"])
def test_s023_24_one_node_without_profile_cluster_does_not_warn_in_production(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], profile: str | None
) -> None:
    project = write_project(
        tmp_path / "project", _one_node(profile=profile), servers=ONE_NODE
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 0, document
    assert _single_node_warnings(document) == []


# proves: S-023-24
def test_s023_24_three_nodes_on_cluster_validate_without_a_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = write_project(
        tmp_path / "project", rabbitmq_service(profile="cluster"), servers=CLUSTER
    )

    exit_code, document = _validate(project, capsys)

    assert exit_code == 0, document
    assert _single_node_warnings(document) == []
