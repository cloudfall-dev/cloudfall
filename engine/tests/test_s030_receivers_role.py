"""S-030-4 and S-030-5: what the backend role installs for a receivers bridge.

The role's templates are rendered with Ansible's own templar from the host
variables the SDK renders for the backend, and its tasks' conditions and
loops are evaluated the same way, so nothing here runs a play (D-28). The
rendered ``receivers.json`` is handed to the real ``cloudfall-receivers.py``,
which refuses any key it does not know, with a credentials directory of
stand-in values.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template
from cloudfall.ansible_data import unmarked
from cloudfall.application_receivers import (
    RECEIVERS_VARIABLE,
    config_sha256,
    receivers_config,
)
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from examples_project import copy_examples
from receivers_bridge import Bridge, credentials
from receivers_project import (
    BRIDGE_PORT,
    HOST_DOWN,
    RECEIVERS,
    add_application,
    declare_in_alerting,
    inventory_of,
    receivers_project,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

ROLE = (
    Path(__file__).parents[2]
    / "engine"
    / "ansible"
    / "roles"
    / "cloudfall_logging_backend"
)
BRIDGE_URL = f"http://127.0.0.1:{BRIDGE_PORT}"
INCLUDE = "Install the application receivers bridge"
ALERTMANAGER_CONFIGURATION = (
    "Install declared Alertmanager configuration before package configuration"
)
ENABLE = "Enable logging backend services"
READINESS = "Hold the deploy to a receivers bridge that can deliver"
WAIT = "Wait for the receivers bridge and every receiver to be ready"
NOT_READY = "Name the receivers that are not ready"
ANSWER = "cloudfall_logging_backend_receivers_readiness"
FIRST_READ = "Read what the receivers bridge reports before the wait"
RESTART_NOT_READY = "Restart a receivers bridge that is not ready"
FIRST_ANSWER = "cloudfall_logging_backend_receivers_first"
RESTARTED = "cloudfall_logging_backend_receivers_restarted"
REMEMBER = "Remember the receivers bridge was restarted in this run"
PREFLIGHT = "Check the service users reach their files before anything is installed"
RESTART = "Restart the receivers bridge"
DELIVER = "Deliver the credentials Cloudfall staged for the receivers bridge"
REMOVE = "Remove credentials no receiver declares"
REQUIRE = "Require what the controller rendered for the receivers bridge"
APPLY = "Apply validated logging backend configuration"
UNDECLARED = "Remove a receivers bridge the stack no longer declares"
UNIT_FOUND = "cloudfall_logging_backend_receivers_unit"
UNIT_FILE = "/etc/systemd/system/cloudfall-receivers.service"
PROGRAM_FILE = "/usr/local/lib/cloudfall/cloudfall-receivers.py"
SERVICES = [
    "loki.service",
    "prometheus.service",
    "nginx.service",
    "grafana-server.service",
    "prometheus-alertmanager.service",
]
TOKEN_FILE = "/etc/cloudfall/receivers/crm/github-issues-token"  # noqa: S105 - a path
KEY_FILE = "/etc/cloudfall/receivers/crm/wake-signing-key"
CONFIG_FILE = "/etc/cloudfall/receivers/receivers.json"
# A second application whose receiver names no ``key``
BILLING = RECEIVERS.replace("acme/crm", "acme/billing").replace(
    "          key: [error_class]\n", ""
)


def _context(project: Path) -> dict[str, Any]:
    """Return the backend's variables as the role sees them in ``logging.yml``."""
    rendered = render_ansible_inventory(inventory_of(project))
    # Read the values back as Ansible's loader does: an unsafe string is text.
    document = json.loads(json.dumps(rendered), object_hook=unmarked)
    host = cast(
        "dict[str, Any]",
        document["all"]["children"]["cloudfall_servers"]["hosts"]["h1"],
    )
    return {
        **host,
        "cloudfall_logging_backend_stack": host["cloudfall_logging_backend"],
        "ansible_check_mode": False,
    }


def _templar(context: dict[str, Any]) -> Templar:
    return Templar(loader=DataLoader(), variables=context)


def _render(template: str, context: dict[str, Any]) -> str:
    text = (ROLE / "templates" / template).read_text(encoding="utf-8")
    rendered = _templar(context).template(trust_as_template(text))
    assert isinstance(rendered, str)
    return rendered


def _evaluate(expression: object, context: dict[str, Any]) -> Any:  # noqa: ANN401
    """Template one value of a task: a loop, a path list."""
    assert isinstance(expression, str)
    return _templar(context).template(trust_as_template(expression))


def _holds(conditions: object, context: dict[str, Any]) -> bool:
    """Evaluate a task's ``when`` or an assert's ``that``, a list of conditions."""
    assert isinstance(conditions, list)
    templar = _templar(context)
    return all(
        bool(templar.evaluate_conditional(trust_as_template(condition)))
        for condition in conditions
    )


def _tasks(name: str) -> dict[str, dict[str, Any]]:
    """Read a task file of the role, each task under its name."""
    tasks = yaml.safe_load((ROLE / "tasks" / name).read_text(encoding="utf-8"))
    return {task["name"]: task for task in tasks}


def _alertmanager(context: dict[str, Any]) -> dict[str, Any]:
    return cast(
        "dict[str, Any]", yaml.safe_load(_render("alertmanager.yaml.j2", context))
    )


def _unit(context: dict[str, Any]) -> list[str]:
    """Return the rendered unit's settings, its comments and blank lines left out."""
    rendered = _render("cloudfall-receivers.service.j2", context)
    return [line for line in rendered.splitlines() if line and not line.startswith("#")]


def _location(gateway: str, path: str) -> str:
    """Return the body of one exact-match location of the gateway."""
    found = re.findall(
        rf"^    location = {re.escape(path)} \{{\n(.*?)^    \}}\n",
        gateway,
        flags=re.DOTALL | re.MULTILINE,
    )
    assert len(found) == 1, (path, found)
    return cast("str", found[0])


@pytest.fixture
def bridged(tmp_path: Path) -> Path:
    """Return the example project with the spec's receivers and a bridge."""
    return receivers_project(tmp_path / "bridged")


@pytest.fixture
def plain(tmp_path: Path) -> Path:
    """Return the example project as it is: none of spec 030's fields."""
    return copy_examples(tmp_path / "plain")


@pytest.fixture
def started() -> Iterator[list[Bridge]]:
    """Stop every bridge a test started."""
    bridges: list[Bridge] = []
    yield bridges
    for bridge in bridges:
        bridge.stop()


def _start(
    directory: Path,
    context: dict[str, Any],
    started: list[Bridge],
    *,
    without: str | None = None,
) -> tuple[Bridge, str]:
    """Run the real program on the rendered ``receivers.json``; return it too.

    ``without`` names a credential the program is not given.
    """
    rendered = _render("receivers.json.j2", context)
    configuration = json.loads(rendered)
    directory.mkdir()
    given = {
        name: value
        for name, value in credentials(configuration).items()
        if name != without
    }
    bridge = Bridge(directory, configuration, given)
    # The file the role writes, byte for byte, in place of the helper's own
    (directory / "receivers.json").write_text(rendered, encoding="utf-8")
    started.append(bridge)
    return bridge.start(), rendered


# --- S-030-4 ---------------------------------------------------------------


def test_s030_4_a_project_without_a_bridge_renders_no_receivers_variable(
    plain: Path, bridged: Path
) -> None:
    rendered = render_ansible_inventory(inventory_of(plain))
    hosts = rendered["all"]["children"]["cloudfall_servers"]["hosts"]  # type: ignore[index]
    assert isinstance(hosts, dict)

    for variables in hosts.values():
        assert RECEIVERS_VARIABLE not in variables
    assert (
        "bridge" not in _context(plain)["cloudfall_logging_backend_stack"]["alerting"]
    )
    # The same render does carry it for a stack that declares a bridge
    assert RECEIVERS_VARIABLE in _context(bridged)


def test_s030_4_without_a_bridge_the_role_installs_none(
    plain: Path, bridged: Path
) -> None:
    main = _tasks("main.yml")
    without, with_bridge = _context(plain), _context(bridged)
    readers = main[PREFLIGHT]["vars"]["cloudfall_logging_common_readers"]
    (reader,) = [item for item in readers if item["user"] == "cloudfall-receivers"]

    assert main[INCLUDE]["ansible.builtin.include_tasks"] == {"file": "receivers.yml"}
    assert not _holds(main[INCLUDE]["when"], without)
    assert not _holds(main[READINESS]["when"], without)
    assert _evaluate(main[ENABLE]["loop"], without) == SERVICES
    assert _evaluate(reader["paths"], without) == []
    # Every task that names the bridge is one of those five, so none installs
    # it: the one that runs removes a bridge a past deploy installed (#701)
    naming = [
        name
        for name, task in main.items()
        if re.search(
            r"cloudfall[-_a-z]*receivers|receivers\.yml|bridge", json.dumps(task)
        )
    ]
    assert naming == [PREFLIGHT, INCLUDE, UNDECLARED, ENABLE, READINESS]
    assert _holds(main[UNDECLARED]["when"], without)
    assert not _holds(main[UNDECLARED]["when"], with_bridge)

    # The same conditions do install it for a stack that declares one
    assert _holds(main[INCLUDE]["when"], with_bridge)
    assert _holds(main[READINESS]["when"], with_bridge)
    assert _evaluate(main[ENABLE]["loop"], with_bridge) == [
        *SERVICES,
        "cloudfall-receivers.service",
    ]
    assert _evaluate(reader["paths"], with_bridge) == [CONFIG_FILE]


def test_s030_4_without_a_bridge_alertmanager_and_the_gateway_have_no_bridge_part(
    plain: Path,
) -> None:
    context = _context(plain)

    alertmanager = _alertmanager(context)
    gateway = _render("nginx-loki-gateway.conf.j2", context)

    assert "routes" not in alertmanager["route"]
    assert [item["name"] for item in alertmanager["receivers"]] == ["cloudfall"]
    assert "/api/v1/alerts/wait" not in gateway
    assert gateway.count("proxy_pass") == 3


def test_s030_4_a_stack_without_alerting_has_no_wait_route(plain: Path) -> None:
    context = _context(plain)
    stack = dict(context["cloudfall_logging_backend_stack"])
    del stack["alerting"]
    context["cloudfall_logging_backend_stack"] = stack

    gateway = _render("nginx-loki-gateway.conf.j2", context)

    assert "/api/v1/alerts/wait" not in gateway
    assert not _holds(_tasks("main.yml")[INCLUDE]["when"], context)
    assert _evaluate(_tasks("main.yml")[ENABLE]["loop"], context) == SERVICES[:-1]
    # A bridge a past deploy installed is removed here too (#701)
    assert _holds(_tasks("main.yml")[UNDECLARED]["when"], context)


def test_a_bridge_taken_out_of_the_declaration_is_removed_from_the_backend(
    plain: Path, bridged: Path
) -> None:
    """#701: the deploy that no longer declares a bridge removes what one left."""
    main = _tasks("main.yml")
    names = list(main)
    undeclared = main[UNDECLARED]
    find, stop, remove, reload = undeclared["block"]
    installed = {
        task[module]["dest"]
        for task in _tasks("receivers.yml").values()
        for module in ("ansible.builtin.copy", "ansible.builtin.template")
        if module in task
    }
    (state,) = [
        line.removeprefix("StateDirectory=")
        for line in _unit(_context(bridged))
        if line.startswith("StateDirectory=")
    ]

    # Only for a stack without a bridge: never while one is declared
    assert _holds(undeclared["when"], _context(plain))
    assert not _holds(undeclared["when"], _context(bridged))
    # Once Alertmanager runs its configuration without the bridge's routes,
    # so nothing routes to a bridge that is stopped
    assert names.index(ALERTMANAGER_CONFIGURATION) < names.index(APPLY)
    assert names.index(APPLY) < names.index(UNDECLARED) < names.index(ENABLE)
    # The unit is stopped and disabled only where it is installed, so a host
    # that never had a bridge has nothing to stop
    assert find["ansible.builtin.stat"] == {"path": UNIT_FILE}
    assert find["register"] == UNIT_FOUND
    assert stop["ansible.builtin.systemd_service"] == {
        "name": "cloudfall-receivers.service",
        "state": "stopped",
        "enabled": False,
    }
    assert _holds(stop["when"], {UNIT_FOUND: {"stat": {"exists": True}}})
    assert not _holds(stop["when"], {UNIT_FOUND: {"stat": {"exists": False}}})
    # The unit, the program, every token and signing key, and the state: what
    # the bridge's own tasks install, and the unit's state directory
    assert {UNIT_FILE, PROGRAM_FILE} <= installed
    assert remove["loop"] == [
        UNIT_FILE,
        PROGRAM_FILE,
        CONFIG_FILE.rpartition("/")[0],
        f"/var/lib/{state}",
    ]
    assert remove["ansible.builtin.file"] == {"path": "{{ item }}", "state": "absent"}
    # systemd forgets the unit once its file is gone, and only on a host that
    # had one, so a second deploy changes nothing
    assert reload["ansible.builtin.systemd_service"] == {"daemon_reload": True}
    assert _holds(reload["when"], {UNIT_FOUND: {"stat": {"exists": True}}})
    assert not _holds(reload["when"], {UNIT_FOUND: {"stat": {"exists": False}}})
    # Nothing restarts what is being removed
    assert not [task for task in undeclared["block"] if "notify" in task]


# --- S-030-5 ---------------------------------------------------------------


def test_s030_5_alertmanager_routes_to_cloudfall_the_application_and_the_operator(
    plain: Path, bridged: Path
) -> None:
    alertmanager = _alertmanager(_context(bridged))

    route = alertmanager["route"]
    assert route["receiver"] == "cloudfall"
    assert route["routes"] == [
        # Every alert still reaches the stack's own receivers, and goes on
        {"receiver": "cloudfall", "continue": True},
        {
            "receiver": "cloudfall-application-crm",
            "matchers": ['application="crm"'],
            "group_by": ["environment", "application", "measure", "error_class"],
            "group_wait": "30s",
            "group_interval": "5m",
            "repeat_interval": "4h",
            "continue": True,
        },
        {
            "receiver": "cloudfall-operator",
            "group_by": ["..."],
            "group_wait": "0s",
            "group_interval": "5s",
            "continue": True,
        },
    ]
    own, application, operator = alertmanager["receivers"]
    # The stack's own receiver is the one a project without a bridge renders
    assert [own] == _alertmanager(_context(plain))["receivers"]
    assert application == {
        "name": "cloudfall-application-crm",
        "webhook_configs": [
            {
                "url": f"{BRIDGE_URL}/v1/notify/crm",
                "send_resolved": True,
                "max_alerts": 50,
            }
        ],
    }
    assert operator == {
        "name": "cloudfall-operator",
        "webhook_configs": [
            {"url": f"{BRIDGE_URL}/v1/notify/operator", "send_resolved": True}
        ],
    }


def test_s030_5_only_the_operators_route_looks_again_within_seconds(
    bridged: Path,
) -> None:
    """An alert that fires again after its recovery wakes the operator soon.

    The operator's route has one group per alert, and a group outlives its
    alert's recovery; with the root's five minutes between two looks at a
    group, the second firing was told up to five minutes late. Every other
    route keeps the timing the spec names.
    """
    add_application(bridged, "billing", BILLING)

    route = _alertmanager(_context(bridged))["route"]

    assert {key: value for key, value in route.items() if key != "routes"} == {
        "receiver": "cloudfall",
        "group_by": ["alertname", "environment"],
        "group_wait": "30s",
        "group_interval": "5m",
        "repeat_interval": "4h",
    }
    own, billing, crm, operator = route["routes"]
    timing = ("group_wait", "group_interval", "repeat_interval")
    # The stack's own route takes the root's timing as it stands
    assert not set(timing) & set(own)
    for application in (billing, crm):
        assert {key: application[key] for key in timing} == {
            "group_wait": "30s",
            "group_interval": "5m",
            "repeat_interval": "4h",
        }
    assert operator["group_wait"] == "0s"
    assert operator["group_interval"] == "5s"
    # It still repeats a firing alert as the root does
    assert "repeat_interval" not in operator


def test_s030_5_each_application_has_its_route_before_the_operators(
    bridged: Path,
) -> None:
    add_application(bridged, "billing", BILLING)

    alertmanager = _alertmanager(_context(bridged))

    routes = alertmanager["route"]["routes"]
    assert [item["receiver"] for item in routes] == [
        "cloudfall",
        "cloudfall-application-billing",
        "cloudfall-application-crm",
        "cloudfall-operator",
    ]
    assert routes[1]["matchers"] == ['application="billing"']
    # No receiver of billing names a key, so its groups are the fixed labels
    assert routes[1]["group_by"] == ["environment", "application", "measure"]
    assert all(item["continue"] is True for item in routes)
    urls = {
        item["name"]: [hook["url"] for hook in item["webhook_configs"]]
        for item in alertmanager["receivers"][1:]
    }
    assert urls == {
        "cloudfall-application-billing": [f"{BRIDGE_URL}/v1/notify/billing"],
        "cloudfall-application-crm": [f"{BRIDGE_URL}/v1/notify/crm"],
        "cloudfall-operator": [f"{BRIDGE_URL}/v1/notify/operator"],
    }


def test_s030_5_the_unit_is_sandboxed_and_loads_each_secret_as_a_credential(
    bridged: Path,
) -> None:
    unit = _unit(_context(bridged))

    assert (
        "ExecStart=/usr/bin/python3 /usr/local/lib/cloudfall/cloudfall-receivers.py"
        f" --config {CONFIG_FILE} --listen 127.0.0.1:{BRIDGE_PORT}"
        " --state-dir /var/lib/cloudfall-receivers"
    ) in unit
    assert [line for line in unit if line.startswith("LoadCredential=")] == [
        f"LoadCredential=crm.github-issues-token:{TOKEN_FILE}",
        f"LoadCredential=crm.wake-signing-key:{KEY_FILE}",
    ]
    # D-10: its own user, no write outside its state directory, three
    # address families, and no privilege to gain
    assert {
        "User=cloudfall-receivers",
        "Group=cloudfall-receivers",
        "StateDirectory=cloudfall-receivers",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "RestrictNamespaces=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
    } <= set(unit)
    assert not [line for line in unit if line.startswith("ReadWritePaths=")]
    # Nothing of a template is left, and no secret is on the command line
    assert unit[0] == "[Unit]"
    assert not [line for line in unit if "{" in line or "%" in line]
    assert "--credentials-dir" not in "\n".join(unit)


def test_s030_5_receivers_json_holds_the_receivers_and_rules_and_the_bridge_loads_it(
    bridged: Path, tmp_path: Path, started: list[Bridge]
) -> None:
    inventory = inventory_of(bridged)
    declared = receivers_config(inventory, inventory.logging_stacks[0])
    context = _context(bridged)

    bridge, rendered = _start(tmp_path / "bridge", context, started)

    configuration = json.loads(rendered)
    assert configuration == declared
    crm = configuration["applications"]["crm"]
    assert [item["id"] for item in crm["receivers"]] == ["incidents", "wake"]
    assert crm["receivers"][0]["githubIssue"] == {
        "repository": "acme/crm",
        "label": "incident",
        "key": ["error_class"],
        "issuesPerHour": 5,
        "tokenCredential": "crm.github-issues-token",
    }
    assert crm["receivers"][1]["webhook"] == {
        "url": "https://automation.example.com/hooks/cloudfall",
        "signingCredential": "crm.wake-signing-key",
    }
    assert crm["rules"]["crm-payment-declined"] == {
        "measure": "error-class",
        "kind": "cause",
        "severity": "warning",
        "summary": "Payments are being declined",
    }
    # Each credential the configuration names is one the unit loads
    loaded = {
        line.removeprefix("LoadCredential=").partition(":")[0]
        for line in _unit(context)
        if line.startswith("LoadCredential=")
    }
    assert set(credentials(configuration)) == loaded
    assert bridge.get("/v1/status").json() == {
        "configSha256": config_sha256(declared),
        "receivers": [
            {"application": "crm", "id": "incidents", "ready": True},
            {"application": "crm", "id": "wake", "ready": True},
        ],
    }


def test_s030_5_a_bridge_no_application_uses_still_runs_and_routes_the_operator(
    tmp_path: Path, started: list[Bridge]
) -> None:
    project = receivers_project(tmp_path / "project", receivers=None)
    context = _context(project)

    alertmanager = _alertmanager(context)
    unit = _unit(context)
    bridge, rendered = _start(tmp_path / "bridge", context, started)

    assert context[RECEIVERS_VARIABLE]["credentials"] == []
    assert json.loads(rendered)["applications"] == {}
    assert [item["receiver"] for item in alertmanager["route"]["routes"]] == [
        "cloudfall",
        "cloudfall-operator",
    ]
    assert [item["name"] for item in alertmanager["receivers"]] == [
        "cloudfall",
        "cloudfall-operator",
    ]
    assert not [line for line in unit if line.startswith("LoadCredential=")]
    # systemd sets no $CREDENTIALS_DIRECTORY for a unit that loads none, and
    # the program asks for one at its start
    (command,) = [line for line in unit if line.startswith("ExecStart=")]
    assert command.endswith(" --credentials-dir /etc/cloudfall/receivers")
    assert bridge.get("/v1/status").json()["receivers"] == []
    assert "location = /api/v1/alerts/wait" in _render(
        "nginx-loki-gateway.conf.j2", context
    )


def test_s030_5_the_gateway_serves_the_wait_route_for_get_behind_the_client_check(
    plain: Path, bridged: Path
) -> None:
    gateway = _render("nginx-loki-gateway.conf.j2", _context(bridged))
    before = _render("nginx-loki-gateway.conf.j2", _context(plain))

    wait = _location(gateway, "/api/v1/alerts/wait")
    assert "        if ($request_method != GET) {\n            return 405;\n" in wait
    assert f"proxy_pass {BRIDGE_URL}/v1/wait$is_args$args;" in wait
    assert "proxy_buffering off;" in wait
    (timeout,) = re.findall(r"proxy_read_timeout (\d+)s;", wait)
    # The bridge holds a request for 55 seconds at most
    assert int(timeout) > 55
    # One client-certificate check, the server's, which no location turns off
    assert gateway.count("ssl_verify_client") == 1
    assert gateway.index("ssl_verify_client on;") < gateway.index("location")
    # An exact match beside /api/v1/alerts, which is served as before
    assert _location(gateway, "/api/v1/alerts") == _location(before, "/api/v1/alerts")
    assert gateway.count("proxy_pass") == before.count("proxy_pass") + 1
    assert (
        gateway.replace(
            gateway[
                gateway.index("\n    # S-030") : gateway.index("\n    location / {")
            ],
            "",
        )
        == before
    )


def test_s030_5_the_argument_spec_accepts_what_the_sdk_renders(bridged: Path) -> None:
    declare_in_alerting(bridged, HOST_DOWN)
    context = _context(bridged)
    specs = yaml.safe_load(
        (ROLE / "meta" / "argument_specs.yml").read_text(encoding="utf-8")
    )
    options = specs["argument_specs"]["main"]["options"]
    alerting = options["cloudfall_logging_backend_stack"]["options"]["alerting"]
    stack = context["cloudfall_logging_backend_stack"]

    def errors(variable: str, value: object) -> list[str]:
        validator = ArgumentSpecValidator({variable: options[variable]})
        return list(validator.validate({variable: value}).error_messages)

    assert stack["alerting"]["bridge"] == {
        "listenAddress": "127.0.0.1",
        "port": BRIDGE_PORT,
    }
    assert stack["alerting"]["hostDown"] == {"afterSeconds": 300}
    assert {"bridge", "hostDown"} <= set(alerting["options"])
    assert errors("cloudfall_logging_backend_stack", stack) == []
    assert errors(RECEIVERS_VARIABLE, context[RECEIVERS_VARIABLE]) == []
    assert set(context[RECEIVERS_VARIABLE]) == set(
        options[RECEIVERS_VARIABLE]["options"]
    )
    # The spec holds each to its shape: a loopback bridge, a whole variable
    exposed = {
        **stack,
        "alerting": {
            **stack["alerting"],
            "bridge": {"listenAddress": "0.0.0.0", "port": BRIDGE_PORT},  # noqa: S104
        },
    }
    assert errors("cloudfall_logging_backend_stack", exposed)
    partial = {
        key: value
        for key, value in context[RECEIVERS_VARIABLE].items()
        if key != "config"
    }
    assert errors(RECEIVERS_VARIABLE, partial)


def test_s030_5_the_role_installs_the_bridge_and_restarts_it_on_a_change(
    bridged: Path,
) -> None:
    main = _tasks("main.yml")
    receivers = _tasks("receivers.yml")
    handlers = _tasks("../handlers/main.yml")
    names = list(main)

    # Before Alertmanager's configuration, which routes to it
    assert names.index(INCLUDE) < names.index(ALERTMANAGER_CONFIGURATION)
    assert names.index(ENABLE) < names.index(READINESS)
    installed = {
        task[module]["dest"]: (task[module].get("src"), task[module]["mode"])
        for task in receivers.values()
        for module in ("ansible.builtin.copy", "ansible.builtin.template")
        if module in task and "{{" not in task[module]["dest"]
    }
    assert installed == {
        "/usr/local/lib/cloudfall/cloudfall-receivers.py": (
            "cloudfall-receivers.py",
            "0644",
        ),
        CONFIG_FILE: ("receivers.json.j2", "0640"),
        "/etc/systemd/system/cloudfall-receivers.service": (
            "cloudfall-receivers.service.j2",
            "0644",
        ),
    }
    assert (ROLE / "files" / "cloudfall-receivers.py").is_file()
    # Every task that changes what the unit runs on restarts it, once
    changing = [
        name
        for name, task in receivers.items()
        if {"ansible.builtin.copy", "ansible.builtin.template"} & set(task)
        or name == REMOVE
    ]
    assert len(changing) == 5
    assert all(receivers[name]["notify"] == RESTART for name in changing)
    assert [name for name, task in receivers.items() if "notify" in task] == changing
    assert handlers[RESTART]["ansible.builtin.systemd_service"] == {
        "name": "cloudfall-receivers.service",
        "state": "restarted",
        "daemon_reload": True,
    }
    assert _holds(
        receivers[REQUIRE]["ansible.builtin.assert"]["that"], _context(bridged)
    )


def test_s030_5_a_credential_lands_group_readable_and_only_where_it_is_declared(
    bridged: Path,
) -> None:
    receivers = _tasks("receivers.yml")
    deliver = receivers[DELIVER]
    context = _context(bridged)
    staged = [
        {"role": "backend", "path": "/etc/cloudfall/logging/smtp-password"},
        {"role": "receivers", "path": TOKEN_FILE},
        {"role": "receivers", "path": "/etc/cloudfall/logging/server.key"},
        {"role": "receivers", "path": KEY_FILE},
    ]
    context["cloudfall_logging_delivered_files"] = {
        "h1": [{**item, "source": "/staged", "mode": "0640"} for item in staged],
        "h2": [{"role": "receivers", "path": "/etc/cloudfall/receivers/crm/other"}],
    }

    delivered = _evaluate(deliver["loop"], context)

    assert [item["path"] for item in delivered] == [TOKEN_FILE, KEY_FILE]
    copy = deliver["ansible.builtin.copy"]
    assert (copy["owner"], copy["group"], copy["mode"]) == (
        "root",
        "cloudfall-receivers",
        "0640",
    )
    assert deliver["no_log"] is True
    # A credential outside the bridge's own directory is refused before any change
    outside = {
        **context,
        RECEIVERS_VARIABLE: {
            **context[RECEIVERS_VARIABLE],
            "credentials": [{"name": "crm.key", "path": "/etc/cloudfall/logging/key"}],
        },
    }
    assert next(iter(receivers)) == REQUIRE
    assert not _holds(receivers[REQUIRE]["ansible.builtin.assert"]["that"], outside)


def test_s030_5_a_credential_no_receiver_declares_is_removed(bridged: Path) -> None:
    remove = _tasks("receivers.yml")[REMOVE]
    context = _context(bridged)
    held = [
        "/etc/cloudfall/receivers/crm",
        TOKEN_FILE,
        KEY_FILE,
        "/etc/cloudfall/receivers/crm/retired-token",
        "/etc/cloudfall/receivers/billing",
        "/etc/cloudfall/receivers/billing/github-issues-token",
        CONFIG_FILE,
    ]
    context["cloudfall_logging_backend_receivers_found"] = {
        "files": [{"path": path} for path in held]
    }

    removed = _evaluate(remove["loop"], context)

    assert removed == [
        "/etc/cloudfall/receivers/billing",
        "/etc/cloudfall/receivers/billing/github-issues-token",
        "/etc/cloudfall/receivers/crm/retired-token",
    ]
    assert remove["ansible.builtin.file"] == {"path": "{{ item }}", "state": "absent"}


# --- The deploy holds the bridge to its receivers (Q-1) ---------------------


def _answered(**ready: bool) -> dict[str, Any]:
    """Return a registered ``GET /v1/status`` answer with ``crm``'s receivers."""
    receivers = [
        {"application": "crm", "id": receiver, "ready": state}
        for receiver, state in ready.items()
    ]
    status = {"configSha256": "0" * 64, "receivers": receivers}
    return {"status": 200, "content": json.dumps(status)}


def _readiness() -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the task that waits and the task that fails naming who is not ready."""
    *_, held = _tasks("main.yml")[READINESS]["block"]
    (wait,) = held["block"]
    (refuse,) = held["rescue"]
    assert wait["name"] == WAIT
    assert refuse["name"] == NOT_READY
    assert wait["register"] == ANSWER
    return wait, refuse


@pytest.mark.parametrize(
    ("answer", "ready"),
    [
        (_answered(incidents=True, wake=True), True),
        # A bridge no application uses passes on the status code alone
        (_answered(), True),
        (_answered(incidents=False, wake=True), False),
        (_answered(incidents=True, wake=False), False),
        (_answered(incidents=False, wake=False), False),
        # The bridge does not answer yet: no content to read
        ({"status": -1, "msg": "Connection refused"}, False),
        ({"status": 503, "content": ""}, False),
        ({"failed": True}, False),
    ],
)
def test_the_deploy_waits_until_every_receiver_is_ready(
    bridged: Path,
    answer: dict[str, Any],
    ready: bool,  # noqa: FBT001 - a parametrized outcome
) -> None:
    wait, _ = _readiness()
    context = {**_context(bridged), ANSWER: answer}

    assert _holds(wait["until"], context) is ready
    module = wait["ansible.builtin.uri"]
    assert _evaluate(module["url"], context) == f"{BRIDGE_URL}/v1/status"
    assert module["return_content"] is True
    assert (wait["retries"], wait["delay"]) == (12, 5)


@pytest.mark.parametrize(
    ("answer", "named", "unnamed"),
    [
        (
            _answered(incidents=False, wake=True),
            "not ready (application/receiver): crm/incidents.",
            "crm/wake",
        ),
        (
            _answered(incidents=False, wake=False),
            "not ready (application/receiver): crm/incidents, crm/wake.",
            "did not answer",
        ),
        (
            {"status": -1, "msg": "Connection refused"},
            "did not answer GET /v1/status with 200.",
            "crm/",
        ),
        ({"failed": True}, "did not answer GET /v1/status with 200.", "crm/"),
    ],
)
def test_a_bridge_that_cannot_deliver_fails_the_deploy_naming_its_receivers(
    bridged: Path, answer: dict[str, Any], named: str, unnamed: str
) -> None:
    _, refuse = _readiness()
    context = {**_context(bridged), ANSWER: answer}

    message = _evaluate(refuse["ansible.builtin.fail"]["msg"], context)

    assert message.startswith("The receivers bridge ")
    assert named in message
    assert unnamed not in message
    assert "journalctl -u cloudfall-receivers" in message
    # Ids and where to read on, never a credential's file or value
    assert "/etc/cloudfall" not in message
    assert "{" not in message


def test_a_receiver_without_its_credential_holds_the_deploy(
    bridged: Path, tmp_path: Path, started: list[Bridge]
) -> None:
    # What the program itself answers when a credential did not load, as
    # under a systemd that could not mount the unit's credentials
    wait, refuse = _readiness()
    context = _context(bridged)
    bridge, _ = _start(
        tmp_path / "bridge", context, started, without="crm.github-issues-token"
    )
    status = bridge.get("/v1/status")
    context[ANSWER] = {"status": status.status, "content": status.body.decode("utf-8")}

    assert status.status == 200
    assert not _holds(wait["until"], context)
    message = _evaluate(refuse["ansible.builtin.fail"]["msg"], context)
    assert "not ready (application/receiver): crm/incidents." in message
    # A credential is not what a test issue mends: no command is named
    assert "test-receiver" not in message


def _not_ready(**reasons: str) -> dict[str, Any]:
    """Return a status answer whose receivers are not ready, each for a reason."""
    receivers = [
        {
            "application": name.partition("__")[0],
            "id": name.partition("__")[2],
            "ready": False,
            "reason": reason,
        }
        for name, reason in reasons.items()
    ]
    status = {"configSha256": "0" * 64, "receivers": receivers}
    return {"status": 200, "content": json.dumps(status)}


@pytest.mark.parametrize(
    ("answer", "commands"),
    [
        (
            _not_ready(crm__incidents="label-not-applied"),
            "run `cloudfall alerts test-receiver crm`: a test issue",
        ),
        # One command an application, however many of its receivers stopped
        (
            _not_ready(
                crm__incidents="label-not-applied",
                crm__second="label-not-applied",
                billing__incidents="label-not-applied",
                billing__wake="credential-missing",
            ),
            (
                "run `cloudfall alerts test-receiver crm`,"
                " `cloudfall alerts test-receiver billing`: a test issue"
            ),
        ),
        # Another reason is not what a test issue mends
        (_not_ready(crm__incidents="github-refused"), None),
        (_not_ready(crm__incidents="credential-empty"), None),
        (
            _not_ready(
                crm__incidents="github-refused", billing__incidents="label-not-applied"
            ),
            "run `cloudfall alerts test-receiver billing`: a test issue",
        ),
        # A bridge from before the reason was reported, and one that is silent
        (_answered(incidents=False), None),
        ({"status": -1, "msg": "Connection refused"}, None),
    ],
)
def test_an_unlabelled_stop_fails_the_deploy_naming_the_test_command(
    bridged: Path, answer: dict[str, Any], commands: str | None
) -> None:
    wait, refuse = _readiness()
    context = {**_context(bridged), ANSWER: answer}

    message = _evaluate(refuse["ansible.builtin.fail"]["msg"], context)

    assert not _holds(wait["until"], context)
    assert message.count("test-receiver") == (commands or "").count("test-receiver")
    if commands is not None:
        assert commands in message
        assert "a restart does not end that stop" in message
    assert message.endswith(
        ". Read `journalctl -u cloudfall-receivers` on the backend for the reason"
    )
    # One line, of ids and words: no secret, no path and nothing unrendered
    assert "\n" not in message
    assert "  " not in message
    assert "/etc/cloudfall" not in message
    assert "{" not in message


def test_a_receiver_stopped_without_its_label_holds_the_deploy_past_a_restart(
    bridged: Path, tmp_path: Path, started: list[Bridge]
) -> None:
    # What the program itself answers after a restart, with the stop it kept
    wait, refuse = _readiness()
    _, restart = _first_read_and_restart()
    context = _context(bridged)
    bridge, _ = _start(tmp_path / "bridge", context, started)
    bridge.stop()
    stopped = {"opened": [], "keys": {}, "stopped": "label-not-applied"}
    (bridge.state_dir / "state.json").write_text(
        json.dumps({"version": 1, "receivers": {"crm/incidents": stopped}}),
        encoding="utf-8",
    )
    bridge.start()
    status = bridge.get("/v1/status")
    answer = {"status": status.status, "content": status.body.decode("utf-8")}

    assert status.json()["receivers"][0] == {
        "application": "crm",
        "id": "incidents",
        "ready": False,
        "reason": "label-not-applied",
    }
    # The deploy restarts it once, waits, and fails naming the command
    assert _holds(restart["when"], {**context, FIRST_ANSWER: answer})
    assert not _holds(wait["until"], {**context, ANSWER: answer})
    message = _evaluate(
        refuse["ansible.builtin.fail"]["msg"], {**context, ANSWER: answer}
    )
    assert "not ready (application/receiver): crm/incidents." in message
    assert "run `cloudfall alerts test-receiver crm`: a test issue" in message


# --- A bridge that is not ready is restarted once ---------------------------

# What a skipped task registers: the first read after a restart by the handler
SKIPPED = {"changed": False, "skipped": True, "skip_reason": "Conditional result"}


def _first_read_and_restart() -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the task that reads the status first and the one that restarts."""
    first, restart, _ = _tasks("main.yml")[READINESS]["block"]
    assert first["name"] == FIRST_READ
    assert restart["name"] == RESTART_NOT_READY
    assert first["register"] == FIRST_ANSWER
    return first, restart


@pytest.mark.parametrize(
    ("first_answer", "restarted", "restarts"),
    [
        # A healthy bridge is left running: a second deploy changes nothing
        (_answered(incidents=True, wake=True), None, False),
        (_answered(), None, False),
        (_answered(incidents=True, wake=True), False, False),
        # Not ready recovers only on a restart
        (_answered(incidents=False, wake=True), None, True),
        (_answered(incidents=True, wake=False), None, True),
        (_answered(incidents=False, wake=False), False, True),
        # No answer: the unit is down or refuses its configuration
        ({"status": -1, "msg": "Connection refused"}, None, True),
        ({"status": 503, "content": ""}, None, True),
        ({"failed": True}, None, True),
        # A change in this run already restarted it: not twice
        (SKIPPED, True, False),
        (_answered(incidents=False, wake=True), True, False),
    ],
)
def test_a_bridge_that_is_not_ready_is_restarted_once(
    bridged: Path,
    first_answer: dict[str, Any],
    restarted: bool | None,  # noqa: FBT001 - a parametrized precondition
    restarts: bool,  # noqa: FBT001 - a parametrized outcome
) -> None:
    first, restart = _first_read_and_restart()
    context = {**_context(bridged), FIRST_ANSWER: first_answer}
    if restarted is not None:
        context[RESTARTED] = restarted

    assert _holds(restart["when"], context) is restarts
    # The first read runs only when the handler did not restart the unit
    assert _holds([first["when"]], context) is (restarted is not True)


def test_the_restart_follows_the_first_read_and_precedes_the_wait(
    bridged: Path,
) -> None:
    first, restart = _first_read_and_restart()
    wait, _ = _readiness()
    context = _context(bridged)

    assert restart["ansible.builtin.systemd_service"] == {
        "name": "cloudfall-receivers.service",
        "state": "restarted",
    }
    # No answer must reach the restart task, not fail the deploy before it
    assert first["failed_when"] is False
    module = first["ansible.builtin.uri"]
    assert module["return_content"] is True
    assert _evaluate(module["url"], context) == f"{BRIDGE_URL}/v1/status"
    assert module["url"] == wait["ansible.builtin.uri"]["url"]
    # Neither is a handler's work: no task of the block notifies anything
    assert "notify" not in first
    assert "notify" not in restart


def test_the_restart_handler_leaves_word_that_it_ran() -> None:
    handlers = _tasks("../handlers/main.yml")
    remember = handlers[REMEMBER]

    # Notified with the restart handler, by every task that notifies it
    assert remember["listen"] == RESTART
    assert remember["ansible.builtin.set_fact"] == {RESTARTED: True}
    assert list(handlers).index(RESTART) < list(handlers).index(REMEMBER)
