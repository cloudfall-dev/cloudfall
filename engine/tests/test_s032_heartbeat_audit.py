"""S-032-12: inspect's heartbeat and outside watch evidence, and audit's reading.

The evidence inspect attaches is evaluated with Ansible's own templating
(D-28): the bridge's from what the real ``cloudfall-receivers.py`` answers on
``GET /v1/status``, run on the configuration the SDK renders, and the outside
watch's from Alertmanager answers as ``uri`` registers them. Prometheus' rules
are those of the rule file the role renders for the stack, loaded with health
``ok``, as after ``logging deploy``. The evidence is put on ``h1``, the stack's
backend, in the compliant fixtures, held to the observed-server schema as it
loads, and audited.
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
from backend_render import RULES, backend_files
from cloudfall.ansible_data import unmarked
from cloudfall.application_receivers import receivers_config
from cloudfall.audit import AuditCheck, AuditStatus, audit_inventory
from cloudfall.observation import load_observations
from cloudfall.validation import ConfigValidationError
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from receivers_bridge import Bridge, credentials
from receivers_project import BRIDGE, inventory_of, receivers_project, replace_in
from test_s032_heartbeats_declared import HEARTBEATS, OUTSIDE_WATCH

if TYPE_CHECKING:
    from collections.abc import Iterator

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
INSPECT = ROOT / "engine" / "ansible" / "roles" / "cloudfall_inspect"
UNIT = "cloudfall-receivers.service"
RUNNING = {"name": UNIT, "state": "running", "status": "enabled", "source": "systemd"}
DECLARED = ["operator", "crm-agent"]
URL_FILE = "/etc/cloudfall/logging/outside-watch-url"
WATCHDOG = {
    "labels": {
        "alertname": "cloudfall_watchdog",
        "cloudfall_rule": "watchdog",
        "environment": "production",
        "severity": "none",
    },
    "status": {"state": "active", "silencedBy": [], "inhibitedBy": []},
}
HEARTBEATS_CHECK = "alerting.heartbeats"
OUTSIDE_WATCH_CHECK = "alerting.outsideWatch"


def _project(destination: Path, alerting: str = HEARTBEATS + OUTSIDE_WATCH) -> Path:
    """Return the S-030 receivers project with these blocks after its bridge."""
    project = receivers_project(destination)
    if alerting:
        replace_in(
            project / "logging-stacks" / "operations.yaml", BRIDGE, BRIDGE + alerting
        )
    return project


def _tasks(name: str) -> dict[str, dict[str, Any]]:
    tasks = yaml.safe_load((INSPECT / "tasks" / name).read_text(encoding="utf-8"))
    return {task["name"]: task for task in tasks}


def _backend(project: Path) -> dict[str, Any]:
    """Return what ``inspect.yml`` gives the role as ``h1``'s logging backend."""
    rendered = render_ansible_inventory(inventory_of(project))
    document = json.loads(json.dumps(rendered), object_hook=unmarked)
    host = document["all"]["children"]["cloudfall_servers"]["hosts"]["h1"]
    return cast("dict[str, Any]", host.get("cloudfall_logging_backend", {}))


def _attached(
    file: str, task: str, variables: dict[str, Any]
) -> dict[str, Any]:
    """Evaluate one attach task; return the ``alerting`` it leaves on the snapshot."""
    attach = _tasks(file)[task]
    earlier = {"spec": {"alerting": {"prometheusAvailable": True}, "services": {}}}
    templar = Templar(
        loader=DataLoader(),
        variables={
            "cloudfall_inspect_snapshot": earlier,
            **variables,
            **{
                name: trust_as_template(value)
                for name, value in attach["vars"].items()
            },
        },
    )
    module = attach["ansible.builtin.set_fact"]
    snapshot = templar.template(trust_as_template(module["cloudfall_inspect_snapshot"]))
    # What was observed before is kept beside the new evidence
    assert snapshot["spec"]["services"] == {}
    assert snapshot["spec"]["alerting"]["prometheusAvailable"] is True
    return cast("dict[str, Any]", snapshot["spec"]["alerting"])


def _answered(body: object) -> dict[str, Any]:
    """Return what ``uri`` registers for a ``200`` with this JSON body."""
    return {"status": 200, "content": json.dumps(body), "json": body}


REFUSED = {"status": -1, "msg": "Connection refused"}


def _bridge_evidence(project: Path, answer: dict[str, Any]) -> dict[str, Any]:
    alerting = _attached(
        "receivers_bridge.yml",
        "Attach receivers bridge evidence",
        {
            "cloudfall_inspect_logging_backend": _backend(project),
            "cloudfall_inspect_services": {UNIT: RUNNING},
            "cloudfall_inspect_receivers_status": answer,
        },
    )
    return cast("dict[str, Any]", alerting["bridge"])


def _outside_watch_evidence(
    active: dict[str, Any], silenced: dict[str, Any], *, exists: bool = True
) -> dict[str, Any]:
    alerting = _attached(
        "outside_watch.yml",
        "Attach outside watch evidence",
        {
            "cloudfall_inspect_watchdog_active": active,
            "cloudfall_inspect_watchdog_silenced": silenced,
            "cloudfall_inspect_outside_watch_url_file": {
                "changed": False,
                "stat": {"exists": exists, "path": URL_FILE},
            },
        },
    )
    return cast("dict[str, Any]", alerting["outsideWatch"])


WATCHDOG_ACTIVE = _outside_watch_evidence(_answered([WATCHDOG]), _answered([]))


def _deployed_rules(project: Path, **changed: dict[str, Any]) -> str:
    """Return Prometheus' rules API answer for the rule file the role renders.

    Every rule is loaded with health ``ok``; ``changed`` maps a heartbeat to
    what its rule reports instead, and ``{"drop": True}`` leaves it out.
    """
    rendered = cast("dict[str, Any]", yaml.safe_load(backend_files(project)[RULES]))
    groups = []
    for group in rendered["groups"]:
        rules = []
        for rule in group["rules"]:
            loaded = {
                "name": rule["alert"],
                "type": "alerting",
                "state": "inactive",
                "health": "ok",
                "query": rule["expr"],
                "labels": rule.get("labels", {}),
            }
            update = changed.get(loaded["labels"].get("heartbeat", ""), {})
            if update.get("drop"):
                continue
            rules.append({**loaded, **update})
        groups.append({"name": group["name"], "rules": rules})
    return json.dumps({"status": "success", "data": {"groups": groups}})


def _checks(
    tmp_path: Path, project: Path, alerting: dict[str, Any]
) -> dict[str, AuditCheck]:
    """Audit the project with ``alerting`` merged into ``h1``'s evidence."""
    observations = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observations)
    h1 = observations / "h1.json"
    content = json.loads(h1.read_text(encoding="utf-8"))
    content["spec"]["alerting"].update(alerting)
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


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """Return the receivers project with the spec's heartbeats and outside watch."""
    return _project(tmp_path / "project")


@pytest.fixture
def bridge(project: Path, tmp_path: Path) -> Iterator[Bridge]:
    """Run the real bridge on the configuration the declaration gives."""
    inventory = inventory_of(project)
    (stack,) = inventory.logging_stacks
    configuration = receivers_config(inventory, stack)
    directory = tmp_path / "bridge"
    directory.mkdir()
    started = Bridge(directory, configuration, credentials(configuration)).start()
    yield started
    started.stop()


def _evidence(
    project: Path,
    bridge: dict[str, Any],
    *,
    outside_watch: dict[str, Any] | None = None,
    **rules: dict[str, Any],
) -> dict[str, Any]:
    return {
        "prometheusAvailable": True,
        "rulesJson": _deployed_rules(project, **rules),
        "bridge": bridge,
        "outsideWatch": WATCHDOG_ACTIVE if outside_watch is None else outside_watch,
    }


def _status_evidence(heartbeats: list[str]) -> dict[str, Any]:
    """Return bridge evidence whose status lists these heartbeats."""
    return {
        "unitActive": True,
        "statusAvailable": True,
        "configSha256": "ab" * 32,
        "receivers": [],
        "heartbeats": [
            {"id": name, "lastCheckIn": "2026-12-24T10:00:00Z"} for name in heartbeats
        ],
    }


# --- After logging deploy ----------------------------------------------------


def test_s032_12_audit_is_compliant_after_logging_deploy(
    project: Path, bridge: Bridge, tmp_path: Path
) -> None:
    evidence = _bridge_evidence(project, _answered(bridge.get("/v1/status").json()))
    assert [item["id"] for item in evidence["heartbeats"]] == DECLARED
    assert WATCHDOG_ACTIVE == {
        "alertmanagerAvailable": True,
        "watchdog": "active",
        "urlFileExists": True,
    }

    checks = _checks(tmp_path, project, _evidence(project, evidence))

    heartbeats = checks[f"h1:{HEARTBEATS_CHECK}"]
    assert heartbeats.as_dict() == {
        "check": HEARTBEATS_CHECK,
        "status": "compliant",
        "desired": {
            "rules": [
                {"heartbeat": "operator", "health": "ok"},
                {"heartbeat": "crm-agent", "health": "ok"},
            ],
            "bridge": DECLARED,
        },
        "observed": {
            "rules": [
                {"heartbeat": "crm-agent", "health": "ok"},
                {"heartbeat": "operator", "health": "ok"},
            ],
            "bridge": DECLARED,
        },
        "message": (
            "every declared heartbeat has a healthy rule and the bridge lists "
            "exactly the declared heartbeats"
        ),
    }
    outside = checks[f"h1:{OUTSIDE_WATCH_CHECK}"]
    assert outside.status is AuditStatus.COMPLIANT
    assert outside.desired == {"watchdog": "active", "urlFileExists": True}
    # The bridge runs the declaration with the heartbeats in it
    assert checks["h1:alerting.bridge"].status is AuditStatus.COMPLIANT
    # Neither check is on a server that is no backend
    assert f"h2:{HEARTBEATS_CHECK}" not in checks
    assert f"h2:{OUTSIDE_WATCH_CHECK}" not in checks


def test_s032_12_a_late_heartbeat_is_not_drift(project: Path, tmp_path: Path) -> None:
    firing = {"state": "firing", "health": "ok"}

    checks = _checks(
        tmp_path,
        project,
        _evidence(project, _status_evidence(DECLARED), operator=firing),
    )

    assert checks[f"h1:{HEARTBEATS_CHECK}"].status is AuditStatus.COMPLIANT


# --- alerting.heartbeats drift and unknown -----------------------------------


@pytest.mark.parametrize(
    ("rules", "listed", "message"),
    [
        (
            {"crm-agent": {"drop": True}},
            DECLARED,
            "no cloudfall_heartbeat_missed rule for crm-agent",
        ),
        (
            {"operator": {"health": "err", "lastError": "bad"}},
            DECLARED,
            "the rule for operator has health err",
        ),
        (
            {"operator": {"health": "unknown"}},
            DECLARED,
            "the rule for operator has health unknown",
        ),
        (
            {},
            ["operator"],
            "the bridge lists operator instead of operator, crm-agent",
        ),
        (
            {},
            [*DECLARED, "old-agent"],
            (
                "the bridge lists operator, crm-agent, old-agent instead of "
                "operator, crm-agent"
            ),
        ),
        ({}, [], "the bridge lists none instead of operator, crm-agent"),
    ],
)
def test_s032_12_heartbeats_drift_on_a_missing_or_unhealthy_rule_or_another_set(
    project: Path,
    tmp_path: Path,
    rules: dict[str, dict[str, Any]],
    listed: list[str],
    message: str,
) -> None:
    checks = _checks(
        tmp_path, project, _evidence(project, _status_evidence(listed), **rules)
    )

    check = checks[f"h1:{HEARTBEATS_CHECK}"]
    assert check.status is AuditStatus.DRIFT
    assert check.message == message


def test_s032_12_a_rule_for_an_undeclared_heartbeat_is_drift(
    project: Path, tmp_path: Path
) -> None:
    rules = json.loads(_deployed_rules(project))
    rules["data"]["groups"][0]["rules"].append(
        {
            "name": "cloudfall_heartbeat_missed",
            "type": "alerting",
            "health": "ok",
            "labels": {"heartbeat": "old-agent"},
        }
    )
    evidence = _evidence(project, _status_evidence(DECLARED))
    evidence["rulesJson"] = json.dumps(rules)

    check = _checks(tmp_path, project, evidence)[f"h1:{HEARTBEATS_CHECK}"]

    assert check.status is AuditStatus.DRIFT
    assert check.message == (
        "a cloudfall_heartbeat_missed rule for old-agent, which is not declared"
    )


@pytest.mark.parametrize(
    ("changed", "message"),
    [
        (
            {"prometheusAvailable": False, "rulesJson": None},
            "Prometheus' rules were not read",
        ),
        (
            {"bridge": "not read"},
            "the receivers bridge's heartbeats were not read",
        ),
        (
            {"bridge": "absent"},
            "the receivers bridge's heartbeats were not read",
        ),
        (
            {"prometheusAvailable": False, "rulesJson": None, "bridge": "not read"},
            "Prometheus' rules and the receivers bridge's heartbeats were not read",
        ),
    ],
)
def test_s032_12_heartbeats_are_unknown_when_either_was_not_read(
    project: Path, tmp_path: Path, changed: dict[str, Any], message: str
) -> None:
    # Even with a rule missing, what was not read is not reported as drift
    evidence = _evidence(
        project, _status_evidence(["operator"]), operator={"drop": True}
    )
    bridge = changed.pop("bridge", None)
    evidence.update(changed)
    if bridge == "not read":
        evidence["bridge"] = _bridge_evidence(project, REFUSED)
        assert evidence["bridge"]["heartbeats"] is None
    if bridge == "absent":
        del evidence["bridge"]

    check = _checks(tmp_path, project, evidence)[f"h1:{HEARTBEATS_CHECK}"]

    assert check.status is AuditStatus.UNKNOWN
    assert check.message == message


# --- What inspect records of the bridge's heartbeats -------------------------


@pytest.mark.parametrize(
    ("answer", "recorded"),
    [
        # A status without the member lists none: the bridge takes no check-in
        (_answered({"configSha256": "ab" * 32, "receivers": []}), []),
        (
            _answered({"configSha256": "ab" * 32, "receivers": [], "heartbeats": {}}),
            None,
        ),
        (
            _answered({"configSha256": "ab" * 32, "receivers": [], "heartbeats": "x"}),
            None,
        ),
        (REFUSED, None),
        ({"status": 503, "content": ""}, None),
    ],
)
def test_s032_12_inspect_records_no_heartbeats_it_did_not_read(
    project: Path, answer: dict[str, Any], recorded: list[object] | None
) -> None:
    assert _bridge_evidence(project, answer)["heartbeats"] == recorded


def test_s032_12_a_stack_without_heartbeats_records_the_bridge_as_before(
    tmp_path: Path, bridge: Bridge
) -> None:
    plain = _project(tmp_path / "plain", OUTSIDE_WATCH)

    evidence = _bridge_evidence(plain, _answered(bridge.get("/v1/status").json()))

    assert set(evidence) == {
        "unitActive",
        "statusAvailable",
        "configSha256",
        "receivers",
    }


# --- alerting.outsideWatch ---------------------------------------------------


def test_s032_12_inspect_asks_alertmanager_and_stats_the_url_file_only(
    project: Path,
) -> None:
    tasks = _tasks("outside_watch.yml")
    watchdog = (
        "filter=alertname%3D%22cloudfall_watchdog%22"
        "&filter=cloudfall_rule%3D%22watchdog%22"
    )
    urls = []
    for name in (
        "Read the active watchdog alerts from Alertmanager",
        "Read the silenced watchdog alerts from Alertmanager",
    ):
        task = tasks[name]
        variables = {
            "cloudfall_inspect_logging_backend": _backend(project),
            **{key: trust_as_template(value) for key, value in task["vars"].items()},
        }
        templar = Templar(loader=DataLoader(), variables=variables)
        urls.append(
            templar.template(trust_as_template(task["ansible.builtin.uri"]["url"]))
        )
        # An Alertmanager that does not answer is evidence, not a failed inspect
        assert task["failed_when"] is False
    alerts = "http://127.0.0.1:9093/api/v2/alerts"
    suppressed = "inhibited=false&unprocessed=false"
    assert urls == [
        f"{alerts}?active=true&silenced=false&{suppressed}&{watchdog}",
        f"{alerts}?active=false&silenced=true&{suppressed}&{watchdog}",
    ]
    # The URL is a secret: the file is stat-ed, never read or hashed
    stat = tasks["Check the outside watch's URL file exists"]["ansible.builtin.stat"]
    assert stat == {
        "path": URL_FILE,
        "get_checksum": False,
        "get_mime": False,
        "get_attributes": False,
    }
    modules = {
        key
        for task in tasks.values()
        for key in task
        if key.startswith("ansible.builtin.")
    }
    assert modules == {
        "ansible.builtin.uri",
        "ansible.builtin.stat",
        "ansible.builtin.set_fact",
    }


def test_s032_12_inspect_reads_the_outside_watch_only_where_the_stack_declares_one(
    project: Path, tmp_path: Path
) -> None:
    include = _tasks("main.yml")["Collect outside watch evidence"]
    assert include["ansible.builtin.include_tasks"] == "outside_watch.yml"

    def included(backend: dict[str, Any]) -> bool:
        templar = Templar(
            loader=DataLoader(),
            variables={"cloudfall_inspect_logging_backend": backend},
        )
        return all(
            bool(templar.evaluate_conditional(trust_as_template(condition)))
            for condition in include["when"]
        )

    assert included(_backend(project))
    assert not included(_backend(_project(tmp_path / "plain", HEARTBEATS)))
    assert not included({})


@pytest.mark.parametrize(
    ("evidence", "message"),
    [
        (
            _outside_watch_evidence(_answered([]), _answered([WATCHDOG])),
            "the watchdog is silenced in Alertmanager",
        ),
        (
            _outside_watch_evidence(_answered([]), _answered([])),
            "Alertmanager lists no active watchdog",
        ),
        (
            _outside_watch_evidence(_answered([WATCHDOG]), _answered([]), exists=False),
            "the outside watch's URL file is missing",
        ),
        (
            _outside_watch_evidence(_answered([]), _answered([]), exists=False),
            (
                "Alertmanager lists no active watchdog; "
                "the outside watch's URL file is missing"
            ),
        ),
    ],
)
def test_s032_12_outside_watch_drifts_when_silenced_absent_or_the_file_is_missing(
    project: Path, tmp_path: Path, evidence: dict[str, Any], message: str
) -> None:
    checks = _checks(
        tmp_path,
        project,
        _evidence(project, _status_evidence(DECLARED), outside_watch=evidence),
    )

    check = checks[f"h1:{OUTSIDE_WATCH_CHECK}"]
    assert check.status is AuditStatus.DRIFT
    assert check.message == message


@pytest.mark.parametrize(
    ("active", "silenced"),
    [
        (REFUSED, REFUSED),
        (_answered([WATCHDOG]), REFUSED),
        ({"status": 503, "content": ""}, _answered([])),
        (_answered({"data": []}), _answered([])),
        (_answered("ok"), _answered([])),
    ],
)
def test_s032_12_outside_watch_is_unknown_when_alertmanager_was_not_read(
    project: Path, tmp_path: Path, active: dict[str, Any], silenced: dict[str, Any]
) -> None:
    evidence = _outside_watch_evidence(active, silenced, exists=False)
    assert evidence == {
        "alertmanagerAvailable": False,
        "watchdog": None,
        "urlFileExists": False,
    }

    checks = _checks(
        tmp_path,
        project,
        _evidence(project, _status_evidence(DECLARED), outside_watch=evidence),
    )

    check = checks[f"h1:{OUTSIDE_WATCH_CHECK}"]
    assert check.status is AuditStatus.UNKNOWN
    assert check.message == "Alertmanager's alerts were not read"


def test_s032_12_outside_watch_is_unknown_without_its_evidence(
    project: Path, tmp_path: Path
) -> None:
    evidence = _evidence(project, _status_evidence(DECLARED))
    del evidence["outsideWatch"]

    check = _checks(tmp_path, project, evidence)[f"h1:{OUTSIDE_WATCH_CHECK}"]

    assert check.status is AuditStatus.UNKNOWN
    assert check.observed is None


def test_s032_12_the_outside_watch_evidence_holds_nothing_but_its_three_fields(
    project: Path, tmp_path: Path
) -> None:
    for number, extra in enumerate(({"url": "https://x.example"}, {"content": "x"})):
        evidence = _evidence(
            project,
            _status_evidence(DECLARED),
            outside_watch={**WATCHDOG_ACTIVE, **extra},
        )
        with pytest.raises(ConfigValidationError, match="observation"):
            _checks(tmp_path / f"refused-{number}", project, evidence)


# --- A stack without the fields ----------------------------------------------


@pytest.mark.parametrize(
    ("alerting", "present"),
    [
        ("", set()),
        (HEARTBEATS, {HEARTBEATS_CHECK}),
        (OUTSIDE_WATCH, {OUTSIDE_WATCH_CHECK}),
    ],
)
def test_s032_12_a_stack_without_the_fields_has_neither_check(
    tmp_path: Path, alerting: str, present: set[str]
) -> None:
    project = _project(tmp_path / "project", alerting)
    observations = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observations)

    report = audit_inventory(
        inventory_of(project), load_observations(observations, SCHEMAS)
    )

    names = {check.check for server in report.servers for check in server.checks}
    assert names & {HEARTBEATS_CHECK, OUTSIDE_WATCH_CHECK} == present
