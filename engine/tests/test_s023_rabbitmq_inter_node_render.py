"""``cloudfall-engine inventory render`` carries ``interNodeTraffic`` (S-023, #550)."""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

import pytest
from rabbitmq_project import CLUSTER, rabbitmq_service, write_project
from test_s023_rabbitmq_render import _render, _services_by_host

if TYPE_CHECKING:
    from pathlib import Path


# proves: S-023-27
@pytest.mark.parametrize(
    ("declaration", "rendered"),
    [
        pytest.param((list(CLUSTER), "cluster", "plain"), "plain", id="three-on-plain"),
        pytest.param((list(CLUSTER), "cluster", None), "tls", id="three-absent"),
        pytest.param((None, "cluster", None), "tls", id="one-on-cluster"),
        pytest.param((None, None, None), None, id="one-on-simple"),
    ],
)
def test_s023_27_render_carries_the_mode_of_every_cluster_tls_when_absent(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    declaration: tuple[list[str] | None, str | None, str | None],
    rendered: str | None,
) -> None:
    # nodes, profile and interNodeTraffic; None leaves the field out
    nodes, profile, declared = declaration
    service = rabbitmq_service(
        clientAccess=None, nodes=nodes, profile=profile, interNodeTraffic=declared
    )
    project = write_project(tmp_path / "project", service)

    text = _render(project, tmp_path / "inventory.json")
    capsys.readouterr()

    blocks = [
        cast("dict[str, object]", service["rabbitmq"])
        for services in _services_by_host(text).values()
        for service in services
        if service["id"] == "rabbitmq-main"
    ]
    assert blocks
    for block in blocks:
        assert block.get("interNodeTraffic") == rendered
