"""S-030-21: what inspect records of the receivers bridge, and audit's reading.

Inspect needs a backend to answer, so the evidence it attaches is evaluated
with Ansible's own templating (D-28) from what the real
``cloudfall-receivers.py`` answers on ``GET /v1/status``, run on the
configuration the SDK renders for the backend. The evidence is then put in an
observation, held to the observed-server schema and audited, so the chain
from the declaration to ``alerting.bridge`` is one test.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from cloudfall.alerts_test_receiver import NOT_READY_REASONS
from cloudfall.ansible_data import unmarked
from cloudfall.application_receivers import config_sha256, receivers_config
from cloudfall.audit import AuditCheck, AuditStatus, audit_inventory
from cloudfall.observation import load_observations
from cloudfall.validation import ConfigValidationError
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from examples_project import copy_examples
from receivers_bridge import Bridge, credentials, program_module
from receivers_project import BRIDGE_PORT, inventory_of, receivers_project

if TYPE_CHECKING:
    from collections.abc import Iterator

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
INSPECT = ROOT / "engine" / "ansible" / "roles" / "cloudfall_inspect"
INCLUDE = "Collect receivers bridge evidence"
READ = "Read what the receivers bridge reports"
ATTACH = "Attach receivers bridge evidence"
ANSWER = "cloudfall_inspect_receivers_status"
UNIT = "cloudfall-receivers.service"
RUNNING = {"name": UNIT, "state": "running", "status": "enabled", "source": "systemd"}
STOPPED = {**RUNNING, "state": "stopped"}
DIGEST = "ab" * 32
READY = [
    {"application": "crm", "id": "incidents", "ready": True},
    {"application": "crm", "id": "wake", "ready": True},
]
NOT_READ: dict[str, Any] = {
    "statusAvailable": False,
    "configSha256": None,
    "receivers": [],
}


def _tasks(name: str) -> dict[str, dict[str, Any]]:
    tasks = yaml.safe_load((INSPECT / "tasks" / name).read_text(encoding="utf-8"))
    return {task["name"]: task for task in tasks}


def _backend(project: Path, server: str = "h1") -> dict[str, Any]:
    """Return what ``inspect.yml`` gives the role as the server's logging backend."""
    rendered = render_ansible_inventory(inventory_of(project))
    # Read the values back as Ansible's loader does: an unsafe string is text.
    document = json.loads(json.dumps(rendered), object_hook=unmarked)
    host = document["all"]["children"]["cloudfall_servers"]["hosts"][server]
    return cast("dict[str, Any]", host.get("cloudfall_logging_backend", {}))


def _answered(status: dict[str, Any]) -> dict[str, Any]:
    """Return what ``uri`` registers for a ``200`` with this JSON body."""
    return {"status": 200, "content": json.dumps(status), "json": status}


def _evidence(
    answer: dict[str, Any], services: dict[str, Any], backend: dict[str, Any]
) -> dict[str, Any]:
    """Evaluate the evidence the role attaches for this answer and these units."""
    attach = _tasks("receivers_bridge.yml")[ATTACH]
    earlier = {"spec": {"alerting": {"prometheusAvailable": True}, "services": {}}}
    variables = {
        "cloudfall_inspect_logging_backend": backend,
        "cloudfall_inspect_services": services,
        "cloudfall_inspect_snapshot": earlier,
        ANSWER: answer,
        **{name: trust_as_template(value) for name, value in attach["vars"].items()},
    }
    templar = Templar(loader=DataLoader(), variables=variables)
    module = attach["ansible.builtin.set_fact"]
    snapshot = templar.template(trust_as_template(module["cloudfall_inspect_snapshot"]))
    # What was observed before is kept beside the bridge's evidence
    assert snapshot["spec"]["services"] == {}
    assert snapshot["spec"]["alerting"]["prometheusAvailable"] is True
    return cast("dict[str, Any]", snapshot["spec"]["alerting"]["bridge"])


@pytest.fixture
def bridged(tmp_path: Path) -> Path:
    """Return the example project with the spec's receivers and a bridge."""
    return receivers_project(tmp_path / "bridged")


@pytest.fixture
def started() -> Iterator[list[Bridge]]:
    """Stop every bridge a test started."""
    bridges: list[Bridge] = []
    yield bridges
    for bridge in bridges:
        bridge.stop()


def _start(
    project: Path, directory: Path, started: list[Bridge], *, without: str | None = None
) -> Bridge:
    """Run the real program on the configuration the declaration gives."""
    inventory = inventory_of(project)
    (stack,) = inventory.logging_stacks
    configuration = receivers_config(inventory, stack)
    given = {
        name: value
        for name, value in credentials(configuration).items()
        if name != without
    }
    directory.mkdir()
    bridge = Bridge(directory, configuration, given)
    started.append(bridge)
    return bridge.start()


def _audited(
    tmp_path: Path, project: Path, bridge: dict[str, Any] | None
) -> dict[str, AuditCheck]:
    """Audit the project with the compliant fixtures and this evidence on ``h1``."""
    observations = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observations)
    h1 = observations / "h1.json"
    content = json.loads(h1.read_text(encoding="utf-8"))
    if bridge is not None:
        content["spec"]["alerting"]["bridge"] = bridge
    h1.write_text(json.dumps(content), encoding="utf-8")
    # Loading holds every snapshot to the observed-server schema
    report = audit_inventory(
        inventory_of(project), load_observations(observations, SCHEMAS)
    )
    return {
        f"{server.server_id}:{check.check}": check
        for server in report.servers
        for check in server.checks
    }


# --- What inspect reads ------------------------------------------------------


def test_s030_21_inspect_reads_the_bridge_only_where_the_stack_declares_one(
    bridged: Path, tmp_path: Path
) -> None:
    include = _tasks("main.yml")[INCLUDE]
    assert include["ansible.builtin.include_tasks"] == "receivers_bridge.yml"

    def included(backend: dict[str, Any]) -> bool:
        templar = Templar(
            loader=DataLoader(),
            variables={"cloudfall_inspect_logging_backend": backend},
        )
        return all(
            bool(templar.evaluate_conditional(trust_as_template(condition)))
            for condition in include["when"]
        )

    plain = copy_examples(tmp_path / "plain")
    without_alerting = _backend(plain)
    del without_alerting["alerting"]

    assert included(_backend(bridged))
    # A stack without a bridge, or without alerting, records nothing new
    assert "bridge" not in _backend(plain)["alerting"]
    assert not included(_backend(plain))
    assert not included(without_alerting)
    # Nor does a server that is no backend
    assert _backend(bridged, "h2") == {}
    assert not included({})


def test_s030_21_inspect_asks_the_declared_loopback_address_and_never_fails(
    bridged: Path,
) -> None:
    read = _tasks("receivers_bridge.yml")[READ]
    module = read["ansible.builtin.uri"]
    templar = Templar(
        loader=DataLoader(),
        variables={"cloudfall_inspect_logging_backend": _backend(bridged)},
    )

    assert templar.template(trust_as_template(module["url"])) == (
        f"http://127.0.0.1:{BRIDGE_PORT}/v1/status"
    )
    assert {name: value for name, value in module.items() if name != "url"} == {
        "return_content": True,
        "follow_redirects": "none",
        "use_proxy": False,
    }
    assert read["register"] == ANSWER
    # A bridge that does not answer is evidence, not a failed inspect
    assert read["failed_when"] is False
    assert list(_tasks("receivers_bridge.yml")) == [READ, ATTACH]


def test_s030_21_inspect_records_what_the_running_bridge_reports(
    bridged: Path, tmp_path: Path, started: list[Bridge]
) -> None:
    bridge = _start(bridged, tmp_path / "bridge", started)
    status = bridge.get("/v1/status").json()
    inventory = inventory_of(bridged)
    (stack,) = inventory.logging_stacks

    evidence = _evidence(_answered(status), {UNIT: RUNNING}, _backend(bridged))

    assert evidence == {
        "unitActive": True,
        "statusAvailable": True,
        "configSha256": config_sha256(receivers_config(inventory, stack)),
        "receivers": READY,
    }
    # The digest the program reports is the one audit computes: compliant
    checks = _audited(tmp_path, bridged, evidence)
    assert checks["h1:alerting.bridge"].status is AuditStatus.COMPLIANT
    assert "h2:alerting.bridge" not in checks


def test_s030_21_inspect_records_a_receiver_that_is_not_ready_with_its_reason(
    bridged: Path, tmp_path: Path, started: list[Bridge]
) -> None:
    bridge = _start(
        bridged, tmp_path / "bridge", started, without="crm.github-issues-token"
    )
    status = bridge.get("/v1/status").json()

    evidence = _evidence(_answered(status), {UNIT: RUNNING}, _backend(bridged))

    assert evidence["receivers"] == [
        {
            "application": "crm",
            "id": "incidents",
            "ready": False,
            "reason": "credential-missing",
        },
        {"application": "crm", "id": "wake", "ready": True},
    ]
    check = _audited(tmp_path, bridged, evidence)["h1:alerting.bridge"]
    assert check.status is AuditStatus.DRIFT
    assert check.message == "not ready: crm/incidents (credential-missing)"


@pytest.mark.parametrize(
    "services",
    [
        {UNIT: STOPPED},
        {UNIT: {**RUNNING, "state": "failed"}},
        {UNIT: {**RUNNING, "state": "unknown"}},
        # The unit is not installed at all
        {},
        {"ssh.service": {**RUNNING, "name": "ssh.service"}},
    ],
)
def test_s030_21_inspect_records_a_unit_that_does_not_run(
    bridged: Path, services: dict[str, Any]
) -> None:
    answer = {"status": -1, "msg": "Connection refused"}

    evidence = _evidence(answer, services, _backend(bridged))

    assert evidence == {"unitActive": False, **NOT_READ}


@pytest.mark.parametrize(
    "answer",
    [
        # Nothing answered
        {"status": -1, "msg": "Connection refused"},
        {"failed": True},
        {},
        # Something answered, and it was not the bridge's status
        {"status": 503, "content": ""},
        {"status": 404, "content": "{}", "json": {}},
        {"status": 200, "content": "<html>"},
        {"status": 200, "content": "[]", "json": []},
        {"status": 200, "content": '"ok"', "json": "ok"},
        _answered({"receivers": READY}),
        _answered({"configSha256": DIGEST}),
        _answered({"configSha256": "abc", "receivers": READY}),
        _answered({"configSha256": DIGEST.upper(), "receivers": READY}),
        _answered({"configSha256": 7, "receivers": READY}),
        _answered({"configSha256": None, "receivers": READY}),
        _answered({"configSha256": DIGEST, "receivers": "crm"}),
        _answered({"configSha256": DIGEST, "receivers": {"crm": READY}}),
        _answered({"configSha256": DIGEST, "receivers": None}),
    ],
)
def test_s030_21_inspect_records_no_status_for_what_is_not_the_bridges(
    bridged: Path, answer: dict[str, Any]
) -> None:
    evidence = _evidence(answer, {UNIT: RUNNING}, _backend(bridged))

    assert evidence == {"unitActive": True, **NOT_READ}


def test_s030_21_evidence_is_held_to_the_observed_server_schema(
    bridged: Path, tmp_path: Path
) -> None:
    held: list[dict[str, Any]] = [
        {
            "unitActive": True,
            "statusAvailable": True,
            "configSha256": DIGEST,
            "receivers": READY,
        },
        {
            "unitActive": True,
            "statusAvailable": True,
            "configSha256": DIGEST,
            "receivers": [],
        },
        {"unitActive": False, **NOT_READ},
        *(
            {
                "unitActive": True,
                "statusAvailable": True,
                "configSha256": DIGEST,
                "receivers": [{**READY[0], "ready": False, "reason": reason.value}],
            }
            for reason in NOT_READY_REASONS
        ),
    ]
    for number, evidence in enumerate(held):
        checks = _audited(tmp_path / f"held-{number}", bridged, evidence)
        assert "h1:alerting.bridge" in checks

    refused: list[dict[str, Any]] = [
        {"unitActive": True, "statusAvailable": True, "receivers": READY},
        {
            "unitActive": True,
            "statusAvailable": True,
            "configSha256": "abc",
            "receivers": [],
        },
        {"unitActive": True, **NOT_READ, "token": "x"},
        {
            "unitActive": True,
            "statusAvailable": True,
            "configSha256": DIGEST,
            "receivers": [{**READY[0], "reason": "anything else"}],
        },
        {
            "unitActive": True,
            "statusAvailable": True,
            "configSha256": DIGEST,
            "receivers": [{**READY[0], "more": 1}],
        },
        {
            "unitActive": True,
            "statusAvailable": True,
            "configSha256": DIGEST,
            "receivers": [{"application": "crm", "ready": True}],
        },
    ]
    for number, evidence in enumerate(refused):
        with pytest.raises(ConfigValidationError, match="observation"):
            _audited(tmp_path / f"refused-{number}", bridged, evidence)


def test_the_schema_the_command_and_the_program_name_the_same_reasons() -> None:
    program = program_module()
    schema = json.loads(
        (SCHEMAS / "observed-server.schema.json").read_text(encoding="utf-8")
    )
    alerting = schema["properties"]["spec"]["properties"]["alerting"]
    reasons = alerting["properties"]["bridge"]["properties"]["receivers"]["items"][
        "properties"
    ]["reason"]["enum"]

    assert tuple(reasons) == program.NOT_READY_REASONS
    assert (
        tuple(reason.value for reason in NOT_READY_REASONS) == program.NOT_READY_REASONS
    )
    assert len(set(reasons)) == len(reasons)
    # A stack without a bridge writes no such evidence: the object is optional
    assert "bridge" not in alerting["required"]
