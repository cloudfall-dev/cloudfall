"""A declared service command's variables as the deploy role receives them (#869)."""

from __future__ import annotations

import pytest
from cloudfall.domain import ResourceId, ServiceCommand, ServiceManager
from cloudfall.inventory import ComponentService


def _handed_arguments(*arguments: str) -> object:
    service = ComponentService(
        manager=ServiceManager.SYSTEMD,
        name=ResourceId("web"),
        command=ServiceCommand(("bin/web", *arguments)),
    )
    command = service.as_dict()["command"]
    assert isinstance(command, list)
    return command[1:]


def test_an_in_word_variable_is_braced_so_systemd_expands_it() -> None:
    assert _handed_arguments("127.0.0.1:$PORT", "--port=$PORT", "$HOST:$PORT") == [
        "127.0.0.1:${PORT}",
        "--port=${PORT}",
        "${HOST}:${PORT}",
    ]


@pytest.mark.parametrize(
    "argument",
    [
        "$PORT",
        "${PORT}",
        "127.0.0.1:${PORT}",
        "$$",
        "price=$$5",
        "$$NAME",
        "a$$NAME",
        "$1",
        "a$1",
        "trailing$",
        "a$-b",
        "${unterminated",
        "a${1}",
        "plain",
    ],
)
def test_other_arguments_are_handed_over_as_declared(argument: str) -> None:
    assert _handed_arguments(argument) == [argument]
