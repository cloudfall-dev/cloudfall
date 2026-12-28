"""A declared service command's variables as the deploy role receives them (#869)."""

from __future__ import annotations

import pytest
from cloudfall.domain import ResourceId, ServiceCommand, ServiceManager
from cloudfall.inventory import ComponentService
from cloudfall.systemd_words import systemd_variable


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


def test_a_variable_reference_refuses_a_name_systemd_cannot_expand() -> None:
    assert systemd_variable("PORT", whole_word=True) == "$PORT"
    assert systemd_variable("PORT", whole_word=False) == "${PORT}"
    for name in ("", "1PORT", "PO-RT", "PORT}"):
        with pytest.raises(ValueError, match="invalid environment variable name"):
            systemd_variable(name, whole_word=False)
