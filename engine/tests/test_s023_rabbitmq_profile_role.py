"""The ``cloudfall_rabbitmq`` role follows the service's profile (S-023, #817).

As for the role's other tests, the virtual host and owner tasks run for real
on localhost against the stand-in ``rabbitmqctl``, and the role's decisions are
evaluated with Ansible's own templating. What a live broker alone proves (the
type of a queue a client declares with no type, a quorum queue growing to
three members, a classic queue redeclared with no type) is listed in the pull
request as unverified.
"""

from __future__ import annotations

import copy
import json
from typing import TYPE_CHECKING, Any, cast

from cloudfall.rabbitmq import RabbitmqProfile
from test_s023_rabbitmq_cluster_role import THREE, _three
from test_s023_rabbitmq_role import (
    JOBS,
    PASSWORD,
    Node,
    _defaults,
    _holds,
    _login,
    _service,
    _settings,
    _task,
    _tasks,
    _template,
    _variables,
    requires_ansible,
)

if TYPE_CHECKING:
    from pathlib import Path

BEFORE: dict[str, object] = {
    "name": "before",
    "type": "classic",
    "durable": True,
    "leader": "rabbit@h1",
    "online": ["rabbit@h1"],
    "messages": 7,
}
"""A durable classic queue the application declared under ``simple``."""
QUEUE_COMMANDS = (
    "declare_queue",
    "delete_queue",
    "purge_queue",
    "add_member",
    "grow",
    "delete_member",
)


def _default_queue_type(node: Node) -> str:
    jobs = node.vhost("jobs")
    assert jobs is not None
    return cast("str", jobs["metadata"]["default_queue_type"])


def _queue_writes(node: Node) -> list[list[str]]:
    return [
        call for call in node.writes() if any(word in QUEUE_COMMANDS for word in call)
    ]


def _validate_task() -> dict[str, Any]:
    return _task("Validate RabbitMQ service target and declaration", _tasks("main.yml"))


def test_the_default_queue_types_are_the_sdks() -> None:
    assert _defaults()["cloudfall_rabbitmq_default_queue_types"] == {
        profile.value: profile.default_queue_type for profile in RabbitmqProfile
    }


# proves: S-023-22
def test_s023_22_no_profile_is_simple_and_its_default_is_classic() -> None:
    assert (
        _template("{{ cloudfall_rabbitmq_default_queue_type }}", _variables())
        == "classic"
    )
    cluster = _variables(cloudfall_rabbitmq_service=_service(JOBS, profile="cluster"))
    assert _template("{{ cloudfall_rabbitmq_default_queue_type }}", cluster) == (
        "quorum"
    )


# proves: S-023-22
@requires_ansible
def test_s023_22_the_simple_profile_gives_jobs_the_default_type_classic(
    tmp_path: Path,
) -> None:
    node = Node(tmp_path)

    _, changed = node.converge(_service(JOBS), {"jobs": PASSWORD})

    assert changed > 0
    assert _default_queue_type(node) == "classic"
    # jobs logs in with its password, has nothing elsewhere, and guest is gone
    assert _login(node, "jobs", PASSWORD)
    assert not _login(node, "guest", "guest")
    assert [(item["user"], item["vhost"]) for item in node.state["permissions"]] == [
        ("jobs", "jobs")
    ]
    _, again = node.converge(_service(JOBS), {"jobs": PASSWORD})
    assert again == 0


# proves: S-023-23
@requires_ansible
def test_s023_23_one_node_on_cluster_gives_jobs_the_default_type_quorum(
    tmp_path: Path,
) -> None:
    node = Node(tmp_path)
    service = _service(JOBS, profile="cluster")

    _, changed = node.converge(service, {"jobs": PASSWORD})

    assert changed > 0
    assert _default_queue_type(node) == "quorum"
    # One node of the cluster profile is configured as one of three: a quorum
    # queue declared now has one member and grows to three once two join
    settings = _settings(_variables(cloudfall_rabbitmq_service=service))
    assert settings["cluster_formation.classic_config.nodes.1"] == "rabbit@h1"
    assert (
        settings["quorum_queue.continuous_membership_reconciliation.target_group_size"]
        == "3"
    )
    before = node.state
    _, again = node.converge(service, {"jobs": PASSWORD})
    assert again == 0
    assert node.state == before


# proves: S-023-23
@requires_ansible
def test_s023_23_a_changed_profile_updates_the_default_of_an_existing_vhost(
    tmp_path: Path,
) -> None:
    node = Node(tmp_path)
    node.converge(_service(JOBS), {"jobs": PASSWORD})

    node.converge(_service(JOBS, profile="cluster"), {"jobs": PASSWORD})

    assert _default_queue_type(node) == "quorum"
    assert ["update_vhost_metadata", "jobs"] in [call[:2] for call in node.writes()]
    # And back to simple on one node: the default is classic again
    node.converge(_service(JOBS), {"jobs": PASSWORD})
    assert _default_queue_type(node) == "classic"


# proves: S-023-10
@requires_ansible
def test_s023_10_adding_two_nodes_to_one_on_cluster_changes_no_vhost_or_queue(
    tmp_path: Path,
) -> None:
    node = Node(tmp_path)
    node.converge(_service(JOBS, profile="cluster"), {"jobs": PASSWORD})
    held = node.state
    held["queues"] = {"jobs": ["orders"]}
    held["queueDetails"] = {
        "jobs": [{**BEFORE, "name": "orders", "type": "quorum", "messages": 3}]
    }
    node.state_path.write_text(json.dumps(held), encoding="utf-8")
    writes = len(node.writes())

    _, changed = node.converge(_service(JOBS, nodes=THREE), {"jobs": PASSWORD})

    # The virtual host already defaults to quorum: growing changes nothing
    # in the definitions, and no queue is declared, deleted or moved
    assert changed == 0
    assert len(node.writes()) == writes
    assert node.state == held
    assert _default_queue_type(node) == "quorum"
    assert _holds(_validate_task(), _three("h1"))
    # The node that was alone becomes the home of three
    assert _settings(_three("h1"))["cluster_formation.classic_config.nodes.3"] == (
        "rabbit@h3"
    )


# proves: S-023-26
@requires_ansible
def test_s023_26_growing_from_simple_leaves_the_classic_queue_where_it_is(
    tmp_path: Path,
) -> None:
    node = Node(tmp_path)
    node.converge(_service(JOBS), {"jobs": PASSWORD})
    assert _default_queue_type(node) == "classic"
    held = node.state
    held["queues"] = {"jobs": ["before"]}
    held["queueDetails"] = {"jobs": [copy.deepcopy(BEFORE)]}
    node.state_path.write_text(json.dumps(held), encoding="utf-8")
    written = len(node.writes())
    grown = _service(JOBS, nodes=THREE, profile="cluster")

    _, changed = node.converge(grown, {"jobs": PASSWORD})

    assert changed > 0
    assert _default_queue_type(node) == "quorum"
    # before is still a classic queue on h1 with every message, no member
    # elsewhere, and nothing declared, deleted, purged or moved
    assert node.state["queues"] == {"jobs": ["before"]}
    assert node.state["queueDetails"] == {"jobs": [BEFORE]}
    assert _queue_writes(node) == []
    # The one write is the virtual host's new default
    assert [call[:2] for call in node.writes()[written:]] == [
        ["update_vhost_metadata", "jobs"]
    ]
    # Three nodes on cluster pass the role's own check, and h1 lists the three
    assert _holds(_validate_task(), _three("h1"))
    assert _settings(_three("h1"))["cluster_formation.classic_config.nodes.2"] == (
        "rabbit@h2"
    )
    # A second converge changes nothing
    before = node.state
    _, again = node.converge(grown, {"jobs": PASSWORD})
    assert again == 0
    assert node.state == before


# proves: S-023-24
def test_s023_24_the_role_refuses_three_nodes_without_profile_cluster() -> None:
    for server in THREE:
        simple = _three(
            server,
            cloudfall_rabbitmq_service=_service(JOBS, nodes=THREE, profile="simple"),
        )
        assert not _holds(_validate_task(), simple)
        assert _holds(_validate_task(), _three(server))
