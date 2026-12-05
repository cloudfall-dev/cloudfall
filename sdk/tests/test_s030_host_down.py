"""S-030-16: the host alert's rule and what a failed server silences.

The rule's expression and the inhibitions are derived from the typed
inventory of the example project, whose ``crm`` runs on ``h1`` and ``h2``,
with ``billing`` and ``shop`` added on ``h2`` only.
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import TYPE_CHECKING, Any, cast

import pytest
from cloudfall.cli import main
from cloudfall.domain import HostDownAfterSeconds, ResourceId
from cloudfall.host_down import (
    HOST_DOWN_ALERT,
    HostDownRule,
    HostInhibition,
    _quoted,
    _regex_literal,
    declared_host_down,
    host_down_rule,
    host_down_variable,
    host_inhibitions,
)
from examples_project import copy_examples
from host_down_project import (
    HOST_DOWN_DEFAULT,
    collect_h1_only,
    host_down_block,
    host_down_project,
)
from receivers_project import (
    HOST_DOWN,
    add_application,
    declare_in_alerting,
    inventory_of,
    receivers_project,
    replace_in,
)

if TYPE_CHECKING:
    from pathlib import Path

    from cloudfall.inventory import LoggingStackInventory, PlatformInventory

H1 = ResourceId("h1")
H2 = ResourceId("h2")
BILLING = ResourceId("billing")
CRM = ResourceId("crm")
SHOP = ResourceId("shop")


def _expression(servers: str, after_seconds: int) -> str:
    """Return the rule's expression over a server alternation, written out."""
    return (
        "group by (server) (present_over_time(node_uname_info{"
        f'environment="production",server=~"{servers}"}}[24h]))'
        " unless "
        "group by (server) (present_over_time(node_uname_info{"
        f'environment="production"}}[{after_seconds}s]))'
    )


def _stack(inventory: PlatformInventory) -> LoggingStackInventory:
    (stack,) = inventory.logging_stacks
    return stack


def _rule(inventory: PlatformInventory) -> HostDownRule:
    stack = _stack(inventory)
    host_down = declared_host_down(stack)
    assert host_down is not None
    return host_down_rule(stack, host_down)


def _servers_of(inventory: PlatformInventory) -> dict[ResourceId, set[ResourceId]]:
    """Return the servers each application's components run on."""
    placed: dict[ResourceId, set[ResourceId]] = {}
    for component in inventory.components:
        placed.setdefault(component.application_id, set()).update(component.server_ids)
    return placed


def test_s030_16_the_rule_covers_the_stacks_collector_servers(tmp_path: Path) -> None:
    inventory = inventory_of(host_down_project(tmp_path / "project"))

    rule = _rule(inventory)

    assert rule.servers == (H1, H2)
    assert rule.expression == _expression("h1|h2", 300)
    assert HOST_DOWN_ALERT == "cloudfall_host_down"


def test_s030_16_a_server_out_of_the_collectors_is_not_watched(tmp_path: Path) -> None:
    """``h2`` leaves the collectors, and ``crm``'s telemetry with it.

    An application with telemetry cannot run on a server no stack collects,
    so ``collect_h1_only`` drops the example's telemetry; the applications
    stay where they run.
    """
    project = host_down_project(tmp_path / "project")
    collect_h1_only(project)

    inventory = inventory_of(project)
    rule = _rule(inventory)

    # h2 still runs crm, billing and shop; the stack no longer collects it
    assert _servers_of(inventory) == {
        CRM: {H1, H2},
        BILLING: {H2},
        SHOP: {H2},
    }
    assert rule.servers == (H1,)
    assert rule.expression == _expression("h1", 300)


def test_s030_16_the_delay_is_120_seconds_when_none_is_declared(
    tmp_path: Path,
) -> None:
    project = host_down_project(tmp_path / "project", host_down=HOST_DOWN_DEFAULT)

    assert _rule(inventory_of(project)).expression == _expression("h1|h2", 120)


def test_s030_16_the_declared_order_of_the_collectors_changes_nothing(
    tmp_path: Path,
) -> None:
    project = host_down_project(tmp_path / "project")
    replace_in(
        project / "logging-stacks" / "operations.yaml",
        "  collectors:\n    servers:\n      - h1\n      - h2\n",
        "  collectors:\n    servers:\n      - h2\n      - h1\n",
    )

    inventory = inventory_of(project)

    assert [item.value for item in _stack(inventory).collectors.server_ids] == [
        "h2",
        "h1",
    ]
    assert _rule(inventory).expression == _expression("h1|h2", 300)


def test_s030_16_the_only_server_of_two_applications_silences_both(
    tmp_path: Path,
) -> None:
    inventory = inventory_of(host_down_project(tmp_path / "project"))

    inhibitions = host_inhibitions(inventory, _stack(inventory))

    # crm also runs on h1, so it is in no inhibition, and h1, the only
    # server of no application, has none
    assert inhibitions == (HostInhibition(H2, (BILLING, SHOP)),)
    (inhibition,) = inhibitions
    assert inhibition.as_dict() == {
        "serverMatcher": 'server="h2"',
        "applicationsMatcher": 'application=~"billing|shop"',
    }


def test_s030_16_applications_are_named_in_id_order(tmp_path: Path) -> None:
    project = copy_examples(tmp_path / "project")
    for application in ("zeta", "alpha", "midway"):
        add_application(project, application)
    declare_in_alerting(project, host_down_block())

    inventory = inventory_of(project)

    assert host_inhibitions(inventory, _stack(inventory)) == (
        HostInhibition(
            H2, (ResourceId("alpha"), ResourceId("midway"), ResourceId("zeta"))
        ),
    )


def test_s030_16_a_server_the_stack_does_not_collect_silences_nothing(
    tmp_path: Path,
) -> None:
    """``h2`` leaves the collectors, and ``crm``'s telemetry with it.

    ``billing`` and ``shop``, which declare no telemetry, are the
    applications on a server outside the collectors that this case is about.
    """
    project = host_down_project(tmp_path / "project")
    collect_h1_only(project)

    inventory = inventory_of(project)

    # billing and shop run on h2 only, and no host alert can fire for h2
    assert _servers_of(inventory) == {
        CRM: {H1, H2},
        BILLING: {H2},
        SHOP: {H2},
    }
    assert host_inhibitions(inventory, _stack(inventory)) == ()
    assert host_down_variable(inventory, _stack(inventory)) == {
        "expr": _expression("h1", 300),
        "inhibitions": [],
    }


def test_s030_16_an_application_on_no_server_is_in_no_inhibition(
    tmp_path: Path,
) -> None:
    inventory = inventory_of(host_down_project(tmp_path / "project"))
    # Validation holds an application to one component and a component to
    # one server at least; the derivation does not rely on it
    unplaced = replace(
        inventory,
        applications=tuple(
            replace(item, component_ids=()) if item.resource_id == BILLING else item
            for item in inventory.applications
        ),
        components=tuple(
            replace(item, server_ids=()) if item.application_id == SHOP else item
            for item in inventory.components
        ),
    )

    assert host_inhibitions(unplaced, _stack(unplaced)) == ()


def test_s030_16_the_variable_holds_the_expression_and_the_matchers(
    tmp_path: Path,
) -> None:
    inventory = inventory_of(host_down_project(tmp_path / "project"))

    assert host_down_variable(inventory, _stack(inventory)) == {
        "expr": _expression("h1|h2", 300),
        "inhibitions": [
            {
                "serverMatcher": 'server="h2"',
                "applicationsMatcher": 'application=~"billing|shop"',
            }
        ],
    }


def test_s030_16_a_stack_without_host_down_has_no_variable(tmp_path: Path) -> None:
    inventory = inventory_of(copy_examples(tmp_path / "project"))
    stack = _stack(inventory)

    assert declared_host_down(stack) is None
    with pytest.raises(ValueError, match="declares no hostDown"):
        host_down_variable(inventory, stack)


def test_s030_16_a_rule_over_no_server_and_an_inhibition_of_nothing_are_refused() -> (
    None
):
    with pytest.raises(ValueError, match="at least one collector server"):
        HostDownRule(ResourceId("production"), (), HostDownAfterSeconds(120))
    with pytest.raises(ValueError, match="names no application"):
        HostInhibition(H1, ())


@pytest.mark.parametrize(
    ("text", "expression"),
    [
        ("h1", "h1"),
        ("crm-api", "crm-api"),
        ("a.b", r"a\.b"),
        ("a|b", r"a\|b"),
        ("a+b*c?", r"a\+b\*c\?"),
        ("(a)[b]{c}", r"\(a\)\[b\]\{c\}"),
        ("^a$", r"\^a\$"),
        ("a\\b", r"a\\b"),
    ],
)
def test_s030_16_an_id_is_escaped_for_a_regular_expression(
    text: str, expression: str
) -> None:
    """A resource id holds no syntax today; one that did would match itself only."""
    assert _regex_literal(text) == expression


@pytest.mark.parametrize(
    ("text", "quoted"),
    [
        ("h1|h2", '"h1|h2"'),
        (r"a\.b", r'"a\\.b"'),
        ('a"b', r'"a\"b"'),
    ],
)
def test_s030_16_a_matcher_value_is_escaped_for_its_quotes(
    text: str, quoted: str
) -> None:
    assert _quoted(text) == quoted


# --- the delay against the collection interval ------------------------------

COLLECTION = "    collection:\n      intervalSeconds: 60\n"
"""The examples' collection interval, the one field the block has."""


def _delayed(
    tmp_path: Path, *, interval: int, after_seconds: int | None, declared: bool = True
) -> Path:
    """Return the examples with a collection interval and, when declared, hostDown.

    ``after_seconds`` of ``None`` declares the block without a delay.
    """
    project = copy_examples(tmp_path / "project")
    replace_in(
        project / "logging-stacks" / "operations.yaml",
        COLLECTION,
        COLLECTION.replace("60", str(interval)),
    )
    if declared:
        declare_in_alerting(
            project,
            HOST_DOWN_DEFAULT
            if after_seconds is None
            else host_down_block(after_seconds),
        )
    return project


def _validate(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any]]:
    """Run ``config validate``; return its exit code and its answer."""
    exit_code = main(["config", "validate", "--project", str(project)])
    return exit_code, cast("dict[str, Any]", json.loads(capsys.readouterr().out))


@pytest.mark.parametrize(
    ("interval", "after_seconds"),
    [
        # Exactly twice the interval, declared and as the default
        (60, 120),
        (60, None),
        (300, 600),
        (150, 300),
        # The shortest delay there is spans far more than two short intervals
        (5, 60),
        (30, 60),
        (300, 3600),
    ],
)
def test_a_host_down_delay_of_two_collection_intervals_validates(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    interval: int,
    after_seconds: int | None,
) -> None:
    project = _delayed(tmp_path, interval=interval, after_seconds=after_seconds)

    exit_code, _ = _validate(project, capsys)

    assert exit_code == 0


@pytest.mark.parametrize(
    ("interval", "after_seconds", "smallest"),
    [
        # One second under twice the interval
        (60, 119, 120),
        (300, 599, 600),
        (31, 61, 62),
        # The default, 120, under an interval it does not span twice
        (61, None, 122),
        (300, None, 600),
        # A delay under one interval
        (300, 120, 600),
    ],
)
def test_a_host_down_delay_under_two_collection_intervals_is_refused(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    interval: int,
    after_seconds: int | None,
    smallest: int,
) -> None:
    """The window would not hold two reports of a server that still reports.

    Under one interval it is empty between two reports; under two, a late
    or lost report empties it, and the rule's wait covers one evaluation.
    """
    project = _delayed(tmp_path, interval=interval, after_seconds=after_seconds)
    stated = "120 (the default)" if after_seconds is None else str(after_seconds)

    exit_code, answer = _validate(project, capsys)

    error = answer["error"]
    assert exit_code != 0
    assert error["code"] == "CONFIG_INVALID"
    assert error["context"]["code"] == "logging_host_down_after_too_short"
    # It names both values and the smallest delay that passes
    assert f"afterSeconds is {stated}, under twice" in error["message"]
    assert f"intervalSeconds ({interval})" in error["message"]
    assert "would not hold two reports of a server" in error["message"]
    assert f"set afterSeconds to {smallest} or more" in error["message"]


def test_a_stack_without_host_down_is_not_held_to_the_delay(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _delayed(tmp_path, interval=300, after_seconds=None, declared=False)

    exit_code, _ = _validate(project, capsys)

    assert exit_code == 0


def test_host_down_cannot_be_declared_without_a_collection_interval(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The schema requires ``metrics.collection.intervalSeconds``: no default."""
    project = host_down_project(tmp_path / "project")
    replace_in(
        project / "logging-stacks" / "operations.yaml",
        COLLECTION,
        "    collection: {}\n",
    )

    exit_code, answer = _validate(project, capsys)

    assert exit_code != 0
    assert answer["error"]["context"]["code"] == "schema_validation_failed"


def test_the_examples_and_every_host_down_fixture_still_validate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    receivers = receivers_project(tmp_path / "receivers")
    declare_in_alerting(receivers, HOST_DOWN)
    projects = (
        copy_examples(tmp_path / "examples"),
        receivers,
        host_down_project(tmp_path / "host-down"),
        host_down_project(tmp_path / "bridged", bridge=True),
        host_down_project(tmp_path / "default", host_down=HOST_DOWN_DEFAULT),
    )

    for project in projects:
        exit_code, answer = _validate(project, capsys)
        assert exit_code == 0, (project.name, answer)
