"""What audit compares on a RabbitMQ node, and the collector scrapes (S-023, #512).

The role's managed files are rendered from its templates with the host
variables the inventory renders, and held to what audit expects of each node.
Inspect's RabbitMQ tasks run for real on localhost against the stand-in
``rabbitmqctl`` and a directory holding the role's rendered files, and audit
reads what they wrote. The collector configuration is rendered with the
template Ansible uses, and the services dashboard is read as shipped. A live
inspect, scrape and dashboard need hosts with RabbitMQ and the logging stack,
and are listed in the pull request as unverified.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from cloudfall.audit import AuditStatus, audit_inventory
from cloudfall.inventory import PlatformInventory
from cloudfall.observation import load_observations
from cloudfall.rabbitmq_settings import (
    ENABLED_PLUGINS,
    MANAGED_FILES,
    METRICS_PATH,
    METRICS_PORT,
    PROMETHEUS_PLUGIN,
    node_settings,
    parse_plugins,
    parse_settings,
)
from cloudfall.validation import validate_config
from cloudfall_engine.ansible_inventory import render_ansible_inventory
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from rabbitmq_node import fresh_state, write_ctl
from rabbitmq_project import EXAMPLES, rabbitmq_service, write_project
from test_s023_rabbitmq_inspect import _tasks as _inspect_tasks
from test_s023_rabbitmq_role import (
    JOBS,
    PASSWORD,
    Node,
    _defaults,
    _render,
    _service,
    _trusted,
    requires_ansible,
)

ROOT = Path(__file__).parents[2]
ROLES = ROOT / "engine" / "ansible" / "roles"
INSPECT = ROLES / "cloudfall_inspect"
COLLECTOR = ROLES / "cloudfall_logging_collector"
SERVICES_DASHBOARD = (
    ROLES
    / "cloudfall_logging_backend"
    / "files"
    / "dashboards"
    / "cloudfall-services.json"
)
PLAYBOOK = ROOT / "engine" / "ansible" / "playbooks" / "inspect.yml"
OBSERVED = ROOT / "config" / "tests" / "observed" / "compliant"
SCHEMAS = ROOT / "config" / "schemas" / "v1"
SERVICE = "rabbitmq-main"


def _yaml(path: Path) -> Any:  # noqa: ANN401 - a YAML document of any shape.
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _project(tmp_path: Path, service: dict[str, object]) -> Path:
    spec = cast("dict[str, object]", service["spec"])
    nodes = cast("list[str]", cast("dict[str, object]", spec["rabbitmq"])["nodes"])
    return write_project(tmp_path / "project", service, servers=tuple(nodes))


def _inventory(project: Path) -> PlatformInventory:
    return PlatformInventory.from_state(validate_config(project, SCHEMAS))


def _hosts(inventory: PlatformInventory) -> dict[str, dict[str, Any]]:
    rendered = json.loads(json.dumps(render_ansible_inventory(inventory)))
    return cast(
        "dict[str, dict[str, Any]]",
        rendered["all"]["children"]["cloudfall_servers"]["hosts"],
    )


def _role_variables(hosts: dict[str, dict[str, Any]], server: str) -> dict[str, object]:
    """Return what the RabbitMQ role sees on ``server``, from the rendered inventory."""
    host = hosts[server]
    (service,) = (
        item for item in host["cloudfall_services"] if item["serviceKind"] == "rabbitmq"
    )
    return {
        **{key: _trusted(value) for key, value in _defaults().items()},
        "ansible_check_mode": False,
        "cloudfall_server_id": server,
        "cloudfall_hostname": host["cloudfall_hostname"],
        "hostvars": {
            name: {"cloudfall_hostname": item["cloudfall_hostname"]}
            for name, item in hosts.items()
        },
        "cloudfall_rabbitmq_service": service,
        **{
            key: host[key]
            for key in (
                "cloudfall_rabbitmq_cluster",
                "cloudfall_rabbitmq_client_access",
            )
            if key in host
        },
    }


def _rendered_files(hosts: dict[str, dict[str, Any]], server: str) -> dict[str, str]:
    """Return the role's managed files on ``server``, by path under /etc/rabbitmq."""
    variables = _role_variables(hosts, server)
    files = {
        path: _render(f"{Path(path).name}.j2", variables) for path in MANAGED_FILES
    }
    files[ENABLED_PLUGINS] = _render("enabled_plugins.j2", variables)
    return files


@pytest.mark.parametrize(
    "service",
    [
        pytest.param(rabbitmq_service(nodes=["h1"], clientAccess=None), id="simple"),
        pytest.param(rabbitmq_service(nodes=["h1"]), id="simple-client-access"),
        pytest.param(
            rabbitmq_service(nodes=["h1"], clientAccess=None, profile="cluster"),
            id="cluster-of-one",
        ),
        pytest.param(rabbitmq_service(clientAccess=None), id="three"),
        pytest.param(rabbitmq_service(), id="three-client-access"),
    ],
)
# proves: S-023-20
def test_s023_20_audit_expects_on_each_node_what_the_role_renders(
    tmp_path: Path, service: dict[str, object]
) -> None:
    inventory = _inventory(_project(tmp_path, service))
    hosts = _hosts(inventory)
    (declared,) = inventory.services
    servers = {item.resource_id.value: item for item in inventory.servers}

    for node in declared.rabbitmq.nodes if declared.rabbitmq else ():
        rendered = _rendered_files(hosts, node.value)
        expected = node_settings(declared, servers[node.value], inventory.servers)

        assert {
            path: parse_settings(rendered[path]) for path in MANAGED_FILES
        } == expected.files, node.value
        assert parse_plugins(rendered[ENABLED_PLUGINS]) == (PROMETHEUS_PLUGIN,)


def test_the_managed_files_and_metrics_endpoint_are_the_sdks() -> None:
    role = _defaults()
    assert [
        f"conf.d/{name}"
        for name in cast("list[str]", role["cloudfall_rabbitmq_managed_files"])
    ] == list(MANAGED_FILES)
    assert role["cloudfall_rabbitmq_metrics_port"] == METRICS_PORT.value
    inspect = _yaml(INSPECT / "defaults" / "main.yml")
    assert inspect["cloudfall_inspect_rabbitmq_managed_files"] == [
        *MANAGED_FILES,
        ENABLED_PLUGINS,
    ]
    collector = _yaml(COLLECTOR / "defaults" / "main.yml")
    assert collector["cloudfall_logging_collector_rabbitmq_metrics_port"] == (
        METRICS_PORT.value
    )
    assert collector["cloudfall_logging_collector_rabbitmq_metrics_path"] == (
        METRICS_PATH
    )


# proves: S-023-25
@requires_ansible
def test_s023_25_the_next_converge_sets_a_changed_default_queue_type_back(
    tmp_path: Path,
) -> None:
    node = Node(tmp_path)
    service = _service(JOBS, profile="cluster")
    node.converge(service, {"jobs": PASSWORD})
    held = node.state
    for vhost in held["vhosts"]:
        if vhost["name"] == "jobs":
            vhost["metadata"]["default_queue_type"] = "classic"
    node.state_path.write_text(json.dumps(held), encoding="utf-8")

    _, changed = node.converge(service, {"jobs": PASSWORD})

    assert changed > 0
    jobs = node.vhost("jobs")
    assert jobs is not None
    assert jobs["metadata"]["default_queue_type"] == "quorum"
    assert ["update_vhost_metadata", "jobs"] in [call[:2] for call in node.writes()]


class Home:
    """``h1``, the home of a service of one node, inspected and audited."""

    def __init__(self, tmp_path: Path, service: dict[str, object]) -> None:
        """Write the project, the role's files on h1 and the stand-in."""
        self.tmp_path = tmp_path
        self.inventory = _inventory(_project(tmp_path, service))
        self.host = _hosts(self.inventory)["h1"]
        self.etc = tmp_path / "etc-rabbitmq"
        for path, content in _rendered_files(_hosts(self.inventory), "h1").items():
            target = self.etc / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        state = fresh_state()
        state["vhosts"] = [
            {
                "name": "jobs",
                "metadata": {
                    "description": "",
                    "tags": ["cloudfall-managed", "cloudfall-owner:jobs"],
                    "default_queue_type": "quorum",
                },
            }
        ]
        state["queueDetails"] = {
            "jobs": [
                {
                    "name": "before",
                    "type": "classic",
                    "durable": True,
                    "exclusive": False,
                    "online": "",
                },
                {
                    "name": "orders",
                    "type": "quorum",
                    "durable": True,
                    "exclusive": False,
                    "online": ["rabbit@h1"],
                },
            ]
        }
        self.ctl, self.state_path, _ = write_ctl(tmp_path / "node", state)
        self.observed = tmp_path / "observed"

    def inspect(self) -> None:
        """Run inspect's RabbitMQ tasks on h1, as the inspect playbook runs them."""
        (play,) = cast("list[dict[str, Any]]", _yaml(PLAYBOOK))
        (role,) = play.pop("roles")
        play |= {
            "become": False,
            "gather_facts": False,
            "vars": {
                **_yaml(INSPECT / "defaults" / "main.yml"),
                "cloudfall_inspect_rabbitmq_services": role[
                    "cloudfall_inspect_rabbitmq_services"
                ],
                "cloudfall_inspect_server_id": role["cloudfall_inspect_server_id"],
                "cloudfall_inspect_rabbitmq_ctl": str(self.ctl),
                "cloudfall_inspect_rabbitmq_diagnostics": str(self.ctl),
                "cloudfall_inspect_rabbitmq_config_directory": str(self.etc),
                "cloudfall_inspect_output_directory": str(self.observed),
            },
            "tasks": _inspect_tasks(),
        }
        playbook = self.tmp_path / "inspect-play.yml"
        playbook.write_text(yaml.safe_dump([play]), encoding="utf-8")
        snapshot = _yaml(OBSERVED / "h1.json")
        snapshot["spec"]["packages"].append(
            {
                "name": "rabbitmq-server",
                "version": "4.4.1-1",
                "source": "dpkg-query",
                "arch": "amd64",
            }
        )
        snapshot["spec"]["services"]["rabbitmq-server.service"] = {
            "name": "rabbitmq-server.service",
            "state": "running",
            "status": "enabled",
            "source": "systemd",
        }
        inventory = self.tmp_path / "inventory.yml"
        inventory.write_text(
            yaml.safe_dump(
                {
                    "all": {
                        "children": {
                            "cloudfall_servers": {
                                "hosts": {
                                    "h1": {
                                        "ansible_connection": "local",
                                        "ansible_python_interpreter": sys.executable,
                                        "cloudfall_server_id": "h1",
                                        "cloudfall_services": self.host[
                                            "cloudfall_services"
                                        ],
                                        "cloudfall_inspect_snapshot": snapshot,
                                    }
                                }
                            }
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        binary = shutil.which("ansible-playbook")
        assert binary is not None
        done = subprocess.run(  # noqa: S603 - fixed binary and arguments.
            [binary, "--inventory", str(inventory), str(playbook)],
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert done.returncode == 0, done.stdout + done.stderr

    def evidence(self) -> dict[str, object]:
        """Return the RabbitMQ evidence inspect wrote, held to the observed schema."""
        (snapshot,) = load_observations(self.observed, SCHEMAS).snapshots
        return {
            key: value
            for key, value in snapshot.spec.items()
            if key.startswith("rabbitmq")
        }

    def audit(self) -> dict[str, tuple[AuditStatus, str]]:
        """Return the RabbitMQ checks of h1, by name."""
        report = audit_inventory(
            self.inventory, load_observations(self.observed, SCHEMAS)
        )
        (home,) = (item for item in report.servers if item.server_id == "h1")
        return {
            check.check.removesuffix(f"[{SERVICE}]"): (check.status, check.message)
            for check in home.checks
            if check.check.startswith("rabbitmq.")
        }


# proves: S-023-20, S-023-25
@requires_ansible
def test_s023_20_inspect_reads_what_audit_compares_and_a_hand_edit_is_drift(
    tmp_path: Path,
) -> None:
    home = Home(
        tmp_path, rabbitmq_service(nodes=["h1"], clientAccess=None, profile="cluster")
    )
    home.inspect()

    evidence = home.evidence()
    (queues,) = cast("list[dict[str, object]]", evidence["rabbitmqQueues"])
    assert queues == {
        "service": SERVICE,
        "available": True,
        "queues": [
            {
                "vhost": "jobs",
                "name": "before",
                "type": "classic",
                "durable": True,
                "exclusive": False,
                "online": [],
            },
            {
                "vhost": "jobs",
                "name": "orders",
                "type": "quorum",
                "durable": True,
                "exclusive": False,
                "online": ["rabbit@h1"],
            },
        ],
    }
    (accounts,) = cast("list[dict[str, object]]", evidence["rabbitmqAccounts"])
    assert accounts["vhostQueueTypes"] == ["jobs|quorum"]
    checks = home.audit()
    assert checks["rabbitmq.configuration"][0] is AuditStatus.COMPLIANT
    assert checks["rabbitmq.plugins"][0] is AuditStatus.COMPLIANT
    assert checks["rabbitmq.defaultQueueTypes"][0] is AuditStatus.COMPLIANT
    # One node on cluster: before is a durable classic queue, not copied
    assert checks["rabbitmq.queues"] == (
        AuditStatus.DRIFT,
        "durable classic queues, not copied to another node: jobs/before",
    )

    # By hand: another plugin, a watermark, and the default queue type
    (home.etc / ENABLED_PLUGINS).write_text(
        "[rabbitmq_management,rabbitmq_prometheus].", encoding="utf-8"
    )
    limits = home.etc / MANAGED_FILES[1]
    limits.write_text(
        limits.read_text(encoding="utf-8").replace("2048MiB", "1024MiB"),
        encoding="utf-8",
    )
    held = json.loads(home.state_path.read_text(encoding="utf-8"))
    held["vhosts"][0]["metadata"]["default_queue_type"] = "classic"
    home.state_path.write_text(json.dumps(held), encoding="utf-8")
    shutil.rmtree(home.observed)
    home.inspect()

    checks = home.audit()
    assert checks["rabbitmq.plugins"] == (
        AuditStatus.DRIFT,
        "another plugin is enabled: rabbitmq_management",
    )
    assert checks["rabbitmq.configuration"][0] is AuditStatus.DRIFT
    assert MANAGED_FILES[1] in checks["rabbitmq.configuration"][1]
    assert checks["rabbitmq.defaultQueueTypes"][0] is AuditStatus.DRIFT


def _logging_stack() -> dict[str, object]:
    inventory = PlatformInventory.from_state(validate_config(EXAMPLES, SCHEMAS))
    return inventory.logging_stacks[0].as_dict()


def _collector(host: dict[str, Any]) -> str:
    """Render a server's collector configuration as the role writes it."""
    environment = Environment(
        loader=FileSystemLoader(COLLECTOR / "templates"),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - configuration files are not HTML.
        keep_trailing_newline=True,
    )
    context = {
        **_yaml(COLLECTOR / "defaults" / "main.yml"),
        "cloudfall_logging_collector_stack": _logging_stack(),
        "cloudfall_server_id": host["cloudfall_server_id"],
        "cloudfall_services": host["cloudfall_services"],
    }
    return environment.get_template("config.alloy.j2").render(**context)


# proves: S-023-21
def test_s023_21_each_node_scrapes_its_own_endpoint_labelled_with_the_service(
    tmp_path: Path,
) -> None:
    hosts = _hosts(_inventory(_project(tmp_path, rabbitmq_service())))

    for server in ("h1", "h2", "h3"):
        rendered = _collector(hosts[server])

        assert rendered.count('prometheus.scrape "rabbitmq_main"') == 1, server
        scrape = rendered.split('prometheus.scrape "rabbitmq_main"', 1)[1]
        scrape = scrape.split("}\n", 1)[0]
        assert '"__address__" = "127.0.0.1:15692"' in scrape
        assert 'metrics_path    = "/metrics/per-object"' in scrape
        assert "forward_to      = [prometheus.relabel.rabbitmq_main.receiver]" in scrape
        relabel = rendered.split('prometheus.relabel "rabbitmq_main"', 1)[1]
        relabel = relabel.split("\n}\n", 1)[0]
        assert 'target_label = "service"' in relabel
        assert 'replacement  = "rabbitmq-main"' in relabel
        # No exporter: the node serves its own metrics
        assert "prometheus.exporter.rabbitmq" not in rendered


# proves: S-023-21
def test_s023_21_no_scrape_without_metrics(tmp_path: Path) -> None:
    service = rabbitmq_service()
    del cast("dict[str, object]", service["spec"])["metrics"]
    hosts = _hosts(_inventory(_project(tmp_path, service)))

    for server in ("h1", "h2", "h3"):
        rendered = _collector(hosts[server])

        assert "rabbitmq_main" not in rendered, server
        assert "15692" not in rendered, server


# proves: S-023-21
def test_s023_21_the_services_dashboard_shows_messages_ready_and_members_online() -> (
    None
):
    dashboard = json.loads(SERVICES_DASHBOARD.read_text(encoding="utf-8"))
    panels = {panel["title"]: panel for panel in dashboard["panels"]}

    ready = panels["RabbitMQ messages ready"]
    assert ready["targets"][0]["expr"] == (
        "sum by (service) (rabbitmq_queue_messages_ready"
        '{environment="$environment", service=~"$service"})'
    )
    (online,) = panels["RabbitMQ quorum queue members online"]["targets"]
    # One series per member whose node runs: counted across the nodes
    assert online["expr"] == (
        "count without (server, instance) (rabbitmq_raft_term_total"
        '{environment="$environment", service=~"$service"})'
    )
    assert online["legendFormat"] == "{{service}} {{vhost}}/{{queue}}"
    (variable,) = (
        item for item in dashboard["templating"]["list"] if item["name"] == "service"
    )
    assert "rabbitmq_identity_info" in variable["definition"]
    # The panels before the RabbitMQ ones are as they were
    assert [panel["id"] for panel in dashboard["panels"]][:11] == list(range(1, 12))
