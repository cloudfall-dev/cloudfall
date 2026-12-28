"""The port an Elasticsearch Service's remoteAccess listens on (#906)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from cloudfall.cli import main
from elasticsearch_project import (
    SCHEMAS,
    SNAPSHOT_REPOSITORY,
    elasticsearch_service,
    write_project,
)

if TYPE_CHECKING:
    from pathlib import Path


def _validate(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any]]:
    exit_code = main(
        ["config", "validate", "--project", str(project), "--schemas", str(SCHEMAS)]
    )
    document: dict[str, Any] = json.loads(capsys.readouterr().out)
    return exit_code, document


def _cluster_on_the_transport_port(directory: Path, listen_address: str | None) -> Path:
    """Write a two-node cluster whose HTTP port is 9300, its transport's.

    transport.host binds 9300 at each node's IPv4, h1's being 203.0.113.11.
    """
    if listen_address is None:
        service = elasticsearch_service(
            port=9300, nodes=["h1", "h2"], snapshotRepository=SNAPSHOT_REPOSITORY
        )
    else:
        service = elasticsearch_service(
            port=9300,
            nodes=["h1", "h2"],
            snapshotRepository=SNAPSHOT_REPOSITORY,
            remoteAccess={
                "listenAddress": listen_address,
                "allowedSources": ["10.0.0.0/24"],
            },
        )
    return write_project(directory / "project", service, servers=("h1", "h2"))


def test_remote_access_on_a_port_taken_at_its_address_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # http.host adds the listen address, h1's IPv4, where transport.host
    # already binds 9300
    project = _cluster_on_the_transport_port(tmp_path, "203.0.113.11")

    exit_code, document = _validate(project, capsys)

    assert exit_code == 80, document
    context = document["error"]["context"]
    assert context["code"] == "service_port_conflict", context
    assert context["field"] == "spec.elasticsearch.remoteAccess.listenAddress"


@pytest.mark.parametrize("listen_address", ["10.0.0.2", None])
def test_remote_access_on_another_address_of_the_port_validates(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], listen_address: str | None
) -> None:
    project = _cluster_on_the_transport_port(tmp_path, listen_address)

    exit_code, document = _validate(project, capsys)

    assert exit_code == 0, document
