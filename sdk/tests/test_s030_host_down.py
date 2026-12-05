"""S-030-16: the host alert's rule and what a failed server silences.

The rule's expression and the inhibitions are derived from the typed
inventory of the example project, whose ``crm`` runs on ``h1`` and ``h2``,
with ``billing`` and ``shop`` added on ``h2`` only.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

import pytest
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
    add_application,
    declare_in_alerting,
    inventory_of,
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


def test_s030_16_the_rule_covers_the_stacks_collector_servers(tmp_path: Path) -> None:
    inventory = inventory_of(host_down_project(tmp_path / "project"))

    rule = _rule(inventory)

    assert rule.servers == (H1, H2)
    assert rule.expression == _expression("h1|h2", 300)
    assert HOST_DOWN_ALERT == "cloudfall_host_down"


def test_s030_16_a_server_out_of_the_collectors_is_not_watched(tmp_path: Path) -> None:
    project = host_down_project(tmp_path / "project")
    collect_h1_only(project)

    rule = _rule(inventory_of(project))

    # h2 still runs crm, billing and shop; the stack no longer collects it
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
    project = host_down_project(tmp_path / "project")
    collect_h1_only(project)

    inventory = inventory_of(project)

    # billing and shop run on h2 only, and no host alert can fire for h2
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
