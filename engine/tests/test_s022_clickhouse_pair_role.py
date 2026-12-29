"""The ``cloudfall_clickhouse`` role for a pair and its third voter (S-022, #571).

A pair needs three Debian 13 hosts with ClickHouse and Keeper, so the role's
decisions are evaluated with Ansible's own templating, its managed files
rendered as the template module renders them and read back as ClickHouse
reads XML, the growth of the Keeper ensemble replayed through the role's own
filters and templates, and the second replica's database tasks run for real
on localhost against the stand-in ``clickhouse-client``. What live servers
alone can prove (a leader elected, parts fetched, TLS handshakes verified,
a connection without the replication credentials refused) is listed in the
pull request as unverified.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import init_plugin_loader
from ansible.template import Templar, trust_as_template
from clickhouse_client import fresh_state, write_client
from cloudfall.clickhouse_cluster import (
    CA_PATH,
    CERTIFICATE_PATH,
    INTERSERVER_USER,
    KEEPER_CLIENT_PORT,
    KEY_PATH,
    RAFT_PORT,
    REPLICATION_PORT,
)
from cloudfall.requirements import (
    CLICKHOUSE_INTERSERVER_PATH,
    CLICKHOUSE_KEEPER_PACKAGE,
    CLICKHOUSE_KEEPER_VOLUME_PATH,
)

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import ModuleType

init_plugin_loader()

ROOT = Path(__file__).parents[2]
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_clickhouse"
CLOUDFALL_PASSWORD = "s3cr3t-cloudfall-value"  # noqa: S105 - grepped for
INTERSERVER_PASSWORD = "s3cr3t-interserver-<&>-value"  # noqa: S105 - grepped for
RECAP = re.compile(r"localhost\s+:\s+ok=\d+\s+changed=(\d+)")
ADDRESSES = {"h1": "203.0.113.11", "h2": "203.0.113.12", "h3": "203.0.113.13"}
EVENTS: dict[str, object] = {
    "name": "events",
    "owner": "events",
    "passwordRef": {
        "environment": "production",
        "path": "/services/clickhouse-main",
        "key": "EVENTS_PASSWORD",
    },
}


def _service(**clickhouse: object) -> dict[str, object]:
    return {
        "id": "clickhouse-main",
        "serviceKind": "clickhouse",
        "environment": "production",
        "server": "h1",
        "bind": {"address": "127.0.0.1", "port": 9000},
        "backup": {
            "directory": "/var/backups/cloudfall/clickhouse-main",
            "onCalendar": "*-*-* 02:40:00 UTC",
            "retentionDays": 14,
        },
        "clickhouse": {
            "version": "26.8.37.168",
            "maxServerMemoryMb": 4096,
            "replicas": ["h1", "h2"],
            "keeper": {"servers": ["h1", "h2", "h3"]},
            "databases": [EVENTS],
            **clickhouse,
        },
    }


def _voters(servers: Iterable[str] = ("h1", "h2", "h3")) -> list[dict[str, object]]:
    return [
        {
            "id": index,
            "server": server,
            "hostname": f"{server}.example.internal",
            "address": ADDRESSES[server],
            "replica": server != "h3",
        }
        for index, server in enumerate(servers, start=1)
    ]


def _node(server: str) -> dict[str, object]:
    """Return the server's entry of cloudfall_clickhouse_cluster, as rendered."""
    return {
        "address": ADDRESSES[server],
        "replica": server != "h3",
        "voters": _voters(),
        "replicationPort": REPLICATION_PORT.value,
        "keeperPort": KEEPER_CLIENT_PORT.value,
        "raftPort": RAFT_PORT.value,
        "interserverUser": INTERSERVER_USER,
        "certificatePath": CERTIFICATE_PATH.value,
        "keyPath": KEY_PATH.value,
        "caPath": CA_PATH.value,
    }


def _load(name: str) -> ModuleType:
    path = ROLE / "filter_plugins" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ACCOUNTS = _load("clickhouse_accounts")
ENSEMBLE = _load("clickhouse_ensemble")


def _tasks(name: str) -> list[dict[str, Any]]:
    tasks = DataLoader().load_from_file(str(ROLE / "tasks" / name))
    assert isinstance(tasks, list)
    return cast("list[dict[str, Any]]", tasks)


def _task(name: str, tasks: Iterable[dict[str, Any]]) -> dict[str, Any]:
    return next(task for task in tasks if task["name"] == name)


def _names(name: str) -> list[str]:
    return [task["name"] for task in _tasks(name)]


def _defaults() -> dict[str, object]:
    defaults = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text("utf-8"))
    assert isinstance(defaults, dict)
    return cast("dict[str, object]", defaults)


def _trusted(value: object) -> object:
    """Trust the role's own defaults as templates, as Ansible trusts a role's files."""
    if isinstance(value, str):
        return trust_as_template(value)
    if isinstance(value, dict):
        return {key: _trusted(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_trusted(item) for item in value]
    return value


def _staged(tmp_path: Path) -> dict[str, object]:
    directory = tmp_path / "controller"
    directory.mkdir(exist_ok=True)
    password = directory / "clickhouse-main-cloudfall.password"
    password.write_text(CLOUDFALL_PASSWORD, encoding="utf-8")
    interserver = directory / "clickhouse-main-interserver.password"
    interserver.write_text(INTERSERVER_PASSWORD, encoding="utf-8")
    return {
        "cloudfallPassword": str(password),
        "interserverPassword": str(interserver),
        "owners": {"events": "/tmp/staged/clickhouse-main-events.sha256"},  # noqa: S108
    }


def _variables(
    tmp_path: Path, server: str = "h1", **extra: object
) -> dict[str, object]:
    service = cast("dict[str, object]", extra.pop("service", _service()))
    return {
        **{key: _trusted(value) for key, value in _defaults().items()},
        "ansible_check_mode": False,
        "cloudfall_server_id": server,
        "ansible_facts": {
            "distribution": "Debian",
            "distribution_major_version": "13",
            "service_mgr": "systemd",
            "memtotal_mb": 8192,
        },
        "cloudfall_clickhouse_service": service,
        "cloudfall_clickhouse_cluster": {"clickhouse-main": _node(server)},
        "cloudfall_clickhouse_files": _staged(tmp_path),
        "cloudfall_clickhouse_ensemble_voters": _voters(),
        "cloudfall_clickhouse_ensemble_target": _node(server),
        **extra,
    }


def _template(expression: str, variables: dict[str, object]) -> object:
    templar = Templar(loader=DataLoader(), variables=variables)
    return templar.template(trust_as_template(expression))


def _holds(task: dict[str, Any], variables: dict[str, object]) -> bool:
    that = cast("dict[str, list[str]]", task["ansible.builtin.assert"])["that"]
    templar = Templar(loader=DataLoader(), variables=variables)
    return all(
        templar.evaluate_conditional(trust_as_template(str(condition)))
        for condition in that
    )


def _render(name: str, variables: dict[str, object]) -> str:
    """Render a template as the template module does: trim_blocks."""
    text = (ROLE / "templates" / name).read_text(encoding="utf-8")
    templar = Templar(loader=DataLoader(), variables=variables)
    return str(
        templar.template(trust_as_template(text), overrides={"trim_blocks": True})
    )


def _xml(name: str, variables: dict[str, object]) -> ET.Element:
    return ET.fromstring(_render(name, variables))  # noqa: S314 - the role's own file


def _texts(root: ET.Element, path: str) -> list[str]:
    return [str(item.text) for item in root.findall(path)]


# proves: S-022-9
def test_s022_9_a_replica_opens_only_the_pair_ports_on_its_ipv4(
    tmp_path: Path,
) -> None:
    listeners = _xml("90-cloudfall-listeners.xml.j2", _variables(tmp_path))

    assert _texts(listeners, "listen_host") == ["127.0.0.1", ADDRESSES["h1"]]
    # The plain client ports leave listen_host for loopback alone
    for port in ("tcp_port", "http_port", "mysql_port", "postgresql_port"):
        (removed,) = listeners.findall(port)
        assert removed.get("remove") == "remove"
    assert listeners.find("interserver_http_port") is not None
    assert [
        (_texts(item, "type"), _texts(item, "host"), _texts(item, "port"))
        for item in listeners.findall("protocols/*")
    ] == [(["tcp"], ["127.0.0.1"], ["9000"]), (["http"], ["127.0.0.1"], ["8123"])]
    # Replication over TLS alone, on the server's IPv4
    assert _texts(listeners, "interserver_https_port") == ["9010"]
    assert _texts(listeners, "interserver_listen_host") == [ADDRESSES["h1"]]
    # The address the other replica fetches parts from. ClickHouse reads
    # interserver_https_host for interserver_https_port, never the http one,
    # and registers the server's hostname in Keeper without it (#840)
    assert _texts(listeners, "interserver_https_host") == [ADDRESSES["h1"]]
    assert listeners.find("interserver_http_host") is None
    keeper = _xml("92-cloudfall-keeper.xml.j2", _variables(tmp_path))
    # Keeper's clients over TLS alone; its voters come from the ensemble file
    assert _texts(keeper, "keeper_server/tcp_port_secure") == ["9281"]
    assert keeper.find("keeper_server/tcp_port") is None
    assert keeper.find("keeper_server/raft_configuration") is None
    assert keeper.find("zookeeper") is None
    assert _texts(keeper, "keeper_server/server_id") == ["1"]
    assert _texts(keeper, "macros/replica") == ["h1"]


# proves: S-022-9
def test_s022_9_every_connection_is_tls_verified_against_the_project_ca(
    tmp_path: Path,
) -> None:
    for server in ("h1", "h3"):
        tls = _xml("96-cloudfall-tls.xml.j2", _variables(tmp_path, server))
        for side in ("server", "client"):
            assert _texts(tls, f"openSSL/{side}/certificateFile") == [
                CERTIFICATE_PATH.value
            ]
            assert _texts(tls, f"openSSL/{side}/privateKeyFile") == [KEY_PATH.value]
            assert _texts(tls, f"openSSL/{side}/caConfig") == [CA_PATH.value]
            assert _texts(tls, f"openSSL/{side}/loadDefaultCAFile") == ["false"]
        # The side that connects verifies the other against the project CA
        assert _texts(tls, "openSSL/client/verificationMode") == ["strict"]
        assert _texts(tls, "openSSL/client/invalidCertificateHandler/name") == [
            "RejectCertificateHandler"
        ]
    ensemble = _xml("95-cloudfall-ensemble.xml.j2", _variables(tmp_path))
    # Raft between the voters over TLS, Keeper's clients over TLS
    assert _texts(ensemble, "keeper_server/raft_configuration/secure") == ["true"]
    assert [
        (_texts(item, "id"), _texts(item, "hostname"), _texts(item, "port"))
        for item in ensemble.findall("keeper_server/raft_configuration/server")
    ] == [
        ([str(index)], [address], ["9234"])
        for index, address in enumerate(ADDRESSES.values(), start=1)
    ]
    assert [
        (_texts(item, "host"), _texts(item, "port"), _texts(item, "secure"))
        for item in ensemble.findall("zookeeper/node")
    ] == [([address], ["9281"], ["1"]) for address in ADDRESSES.values()]
    # The third voter runs no tables: it reaches no Keeper as a client
    voter = _xml("95-cloudfall-ensemble.xml.j2", _variables(tmp_path, "h3"))
    assert voter.find("zookeeper") is None
    assert voter.find("keeper_server/raft_configuration/secure") is not None
    main = _tasks("main.yml")
    assert "Install the server's certificate" in [task["name"] for task in main]
    names = _names("tls.yml")
    assert names.index("Require the server certificate before it serves TLS") < (
        names.index("Let the server alone read its key")
    )


# proves: S-022-6
# proves: S-022-9
def test_s022_9_a_replica_requires_the_replication_credentials(
    tmp_path: Path,
) -> None:
    text = _render("94-cloudfall-interserver.xml.j2", _variables(tmp_path))
    credentials = ET.fromstring(text)  # noqa: S314 - the role's own file

    assert _texts(credentials, "interserver_http_credentials/user") == [
        INTERSERVER_USER
    ]
    # Escaped in the file, the password reads back as it is
    assert _texts(credentials, "interserver_http_credentials/password") == [
        INTERSERVER_PASSWORD
    ]
    install = _task("Install the replication credentials", _tasks("main.yml"))
    assert install["no_log"] is True
    assert install["ansible.builtin.template"]["mode"] == "0640"
    dest = _template(install["ansible.builtin.template"]["dest"], _variables(tmp_path))
    assert dest == CLICKHOUSE_INTERSERVER_PATH.value
    # The server reads them again by itself: no restart
    assert "notify" not in install


# proves: S-022-4
def test_s022_4_one_replica_renders_only_loopback_listeners(tmp_path: Path) -> None:
    one = _service(replicas=["h1"], keeper={"servers": ["h1"]})
    variables = _variables(tmp_path, service=one, cloudfall_clickhouse_cluster={})

    # Every listener is on loopback, and none the package adds stays (#892)
    assert _render("90-cloudfall-listeners.xml.j2", variables) == (
        '<?xml version="1.0"?>\n'
        "<!-- Managed by Cloudfall: service clickhouse-main (S-022).\n"
        "     Clients, replication and Keeper's Raft on loopback only, in plain text. "
        "-->\n"
        "<clickhouse>\n"
        "    <listen_host>127.0.0.1</listen_host>\n"
        "    <interserver_listen_host>127.0.0.1</interserver_listen_host>\n"
        "    <tcp_port>9000</tcp_port>\n"
        "    <http_port>8123</http_port>\n"
        '    <mysql_port remove="remove"/>\n'
        '    <postgresql_port remove="remove"/>\n'
        "    <interserver_http_port>9009</interserver_http_port>\n"
        "</clickhouse>\n"
    )
    assert _render("92-cloudfall-keeper.xml.j2", variables) == (
        '<?xml version="1.0"?>\n'
        "<!-- Managed by Cloudfall: service clickhouse-main (S-022).\n"
        "     Keeper runs inside the server, its voters are keeper.servers, and the\n"
        "     replica is named for the pair it waits to form: its server id in the\n"
        "     service's shard. -->\n"
        "<clickhouse>\n"
        "    <keeper_server>\n"
        "        <tcp_port>9181</tcp_port>\n"
        "        <server_id>1</server_id>\n"
        "        <log_storage_path>/var/lib/clickhouse/coordination/log"
        "</log_storage_path>\n"
        "        <snapshot_storage_path>/var/lib/clickhouse/coordination/snapshots"
        "</snapshot_storage_path>\n"
        "        <raft_configuration>\n"
        "            <server>\n"
        "                <id>1</id>\n"
        "                <hostname>127.0.0.1</hostname>\n"
        "                <port>9234</port>\n"
        "            </server>\n"
        "        </raft_configuration>\n"
        "    </keeper_server>\n"
        "    <zookeeper>\n"
        "        <node>\n"
        "            <host>127.0.0.1</host>\n"
        "            <port>9181</port>\n"
        "        </node>\n"
        "    </zookeeper>\n"
        "    <macros>\n"
        "        <shard>clickhouse-main</shard>\n"
        "        <replica>h1</replica>\n"
        "    </macros>\n"
        "</clickhouse>\n"
    )
    # Nothing but loopback listens, and the pair's files are not installed
    assert _template("{{ cloudfall_clickhouse_allowed_listeners }}", variables) == []
    assert (
        _template(
            _task("Install the managed server settings", _tasks("main.yml"))["loop"],
            variables,
        )
        == _defaults()["cloudfall_clickhouse_managed_config_files"]
    )
    main = _tasks("main.yml")
    # One replica without clientAccess needs no certificate either
    certificate = _task("Install the server's certificate", main)
    assert certificate["when"] == "cloudfall_clickhouse_needs_certificate | bool"
    assert not _template("{{ cloudfall_clickhouse_needs_certificate }}", variables)
    for name in (
        "Install the replication credentials",
        "Install the Keeper ensemble",
        "Read the running Keeper ensemble",
        "Add this server to the running Keeper ensemble",
        "Wait until the Keeper ensemble holds this server",
    ):
        assert "cloudfall_clickhouse_pair | bool" in _task(name, main)["when"]
    require = _task("Require what a server of a pair meets the others with", main)
    assert _holds(require, variables)


# proves: S-022-3
# proves: S-022-9
def test_s022_9_only_the_declared_addresses_may_listen_outside_loopback(
    tmp_path: Path,
) -> None:
    replica = _template(
        "{{ cloudfall_clickhouse_allowed_listeners }}", _variables(tmp_path)
    )
    voter = _template(
        "{{ cloudfall_clickhouse_allowed_listeners }}", _variables(tmp_path, "h3")
    )
    address = ADDRESSES["h1"]
    assert replica == [f"{address}:9010", f"{address}:9281", f"{address}:9234"]
    assert voter == [f"{ADDRESSES['h3']}:9281", f"{ADDRESSES['h3']}:9234"]
    server = 'users:(("clickhouse-serv",pid=9,fd=1))'
    sockets = "\n".join(
        [
            *(
                f"LISTEN 0 4096 127.0.0.1:{port} 0.0.0.0:* {server}"
                for port in (9000, 8123)
            ),
            *(
                f"LISTEN 0 4096 {address}:{port} 0.0.0.0:* {server}"
                for port in (9010, 9281, 9234)
            ),
        ]
    )
    assert ACCOUNTS.public_listeners(sockets, replica) == []
    # A plain client port, or any port on every address, is refused
    for local in (f"{address}:9000", f"{address}:8123", "0.0.0.0:9234", "[::]:9010"):
        exposed = f"{sockets}\nLISTEN 0 4096 {local} 0.0.0.0:* {server}"
        assert ACCOUNTS.public_listeners(exposed, replica) == [
            f"{local} clickhouse-serv"
        ]
    refuse = _task(
        "Refuse a listener of ClickHouse or Keeper outside loopback", _tasks("main.yml")
    )
    assert (
        "cloudfall_clickhouse_allowed_listeners"
        in refuse["vars"]["cloudfall_clickhouse_public"]
    )
    keeper = _task(
        "Refuse a listener of Keeper on an address the declaration does not name",
        _tasks("keeper.yml"),
    )
    assert (
        "cloudfall_clickhouse_allowed_listeners"
        in keeper["vars"]["cloudfall_clickhouse_voter_public"]
    )


# proves: S-022-8
def test_s022_8_the_third_voter_installs_keeper_alone_and_no_server(
    tmp_path: Path,
) -> None:
    main = _names("main.yml")
    # The third voter leaves the role before any task of a replica
    assert main.index("Converge the third voter's Keeper") < main.index(
        "Leave the role on the third voter"
    )
    assert main.index("Leave the role on the third voter") < main.index(
        "Install ClickHouse's repository"
    )
    end = _task("Leave the role on the third voter", _tasks("main.yml"))
    assert end["ansible.builtin.meta"] == "end_role"
    assert end["when"] == "not cloudfall_clickhouse_replica | bool"
    keeper = _tasks("keeper.yml")
    install = _task("Install the pinned ClickHouse Keeper package", keeper)
    variables = _variables(tmp_path, "h3")
    assert _template(install["ansible.builtin.apt"]["name"], variables) == [
        f"{CLICKHOUSE_KEEPER_PACKAGE.value}=26.8.37.168"
    ]
    assert install["ansible.builtin.apt"]["policy_rc_d"] == 101
    hold = _task("Hold the ClickHouse Keeper package", keeper)
    assert hold["ansible.builtin.dpkg_selections"]["selection"] == "hold"
    # Its Keeper data lives on the clickhouse-keeper volume
    storage = _task("Prepare the Keeper volume", keeper)
    assert storage["vars"]["cloudfall_clickhouse_volume_name"] == "clickhouse-keeper"
    assert (
        _template(storage["vars"]["cloudfall_clickhouse_data_path"], variables)
        == CLICKHOUSE_KEEPER_VOLUME_PATH.value
    )
    settings = _xml("90-cloudfall-voter.xml.j2", variables)
    assert _texts(settings, "keeper_server/log_storage_path") == [
        f"{CLICKHOUSE_KEEPER_VOLUME_PATH.value}/coordination/log"
    ]
    assert _texts(settings, "keeper_server/server_id") == ["3"]
    assert _texts(settings, "keeper_server/tcp_port_secure") == ["9281"]
    (plain,) = settings.findall("keeper_server/tcp_port")
    assert plain.get("remove") == "remove"
    assert _texts(settings, "listen_host") == [ADDRESSES["h3"]]
    # A third voter that holds a ClickHouse server is refused before any change
    refuse = _task(
        "Refuse a third voter that holds a ClickHouse server", _tasks("main.yml")
    )
    for stdout, holds in (("", True), ("not-installed", True), ("installed", False)):
        answered = {"rc": 0 if stdout else 1, "stdout": stdout}
        assert (
            _holds(
                refuse,
                _variables(tmp_path, "h3", cloudfall_clickhouse_voter_server=answered),
            )
            is holds
        )
    assert (
        _template("{{ cloudfall_clickhouse_installed_package }}", variables)
        == "clickhouse-keeper"
    )


def test_a_pair_is_refused_without_what_its_servers_meet_with(tmp_path: Path) -> None:
    require = _task(
        "Require what a server of a pair meets the others with", _tasks("main.yml")
    )
    assert _holds(require, _variables(tmp_path))
    # The third voter keeps no replication password
    files = _staged(tmp_path)
    del files["interserverPassword"]
    assert _holds(require, _variables(tmp_path, "h3", cloudfall_clickhouse_files=files))
    assert not _holds(require, _variables(tmp_path, cloudfall_clickhouse_files=files))
    assert not _holds(require, _variables(tmp_path, cloudfall_clickhouse_cluster={}))
    two = _service(keeper={"servers": ["h1", "h2"]})
    assert not _holds(require, _variables(tmp_path, service=two))


LOOPBACK = f"127.0.0.1:{RAFT_PORT.value}"


def _answer(voters: dict[int, str]) -> str:
    """Return what Keeper's client prints for a running ensemble's endpoints."""
    return "".join(
        f"server.{voter}={endpoint};participant;1\n"
        for voter, endpoint in sorted(voters.items())
    )


def _held(*servers: str) -> dict[int, str]:
    """Return the endpoints of voters that joined in this order, from id 1."""
    return {
        voter: f"{ADDRESSES[server]}:{RAFT_PORT.value}"
        for voter, server in enumerate(servers, start=1)
    }


def _plan(
    server: str, running: dict[int, str], declared: Iterable[str] = ("h1", "h2", "h3")
) -> dict[str, Any]:
    held = ENSEMBLE.keeper_running(_answer(running)) if running else []
    return cast(
        "dict[str, Any]", ENSEMBLE.keeper_plan(_voters(declared), held, server, "h1")
    )


class Keeper:
    """What Keeper does with a configuration, in both supported series.

    ``KeeperServer::loadLatestConfig``: a voter that ran takes the ensemble
    from its log, not from the file, unless it starts in recovery mode.
    ``KeeperStateManager::getRaftConfigurationDiff``: a configuration that
    names a voter at another endpoint is ignored as a whole.
    """

    def __init__(self) -> None:
        """Start with an empty log."""
        self.voters: dict[int, str] = {}

    @staticmethod
    def endpoints(configuration: ET.Element) -> dict[int, str]:
        """Return each voter's endpoint as the rendered file names it."""
        return {
            int(_texts(server, "id")[0]): (
                f"{_texts(server, 'hostname')[0]}:{_texts(server, 'port')[0]}"
            )
            for server in configuration.findall(
                "keeper_server/raft_configuration/server"
            )
        }

    def start(self, configuration: ET.Element, *, recovery: bool = False) -> None:
        """Start the home's server."""
        if recovery or not self.voters:
            self.voters = self.endpoints(configuration)

    def reload(self, configuration: ET.Element) -> None:
        """Read the home's file again."""
        named = self.endpoints(configuration)
        if all(named.get(voter, at) == at for voter, at in self.voters.items()):
            self.voters = named


def _ensemble_xml(tmp_path: Path, server: str, plan: dict[str, Any]) -> ET.Element:
    return _xml(
        "95-cloudfall-ensemble.xml.j2",
        _variables(
            tmp_path, server, cloudfall_clickhouse_ensemble_voters=plan["voters"]
        ),
    )


def test_keeper_running_reads_the_running_configuration_strictly() -> None:
    answer = (
        "server.3=h3:9234;participant;1\nserver.1=203.0.113.11:9234;participant;1\n"
    )
    assert ENSEMBLE.keeper_running(answer) == [
        {"id": 1, "address": "203.0.113.11"},
        {"id": 3, "address": "h3"},
    ]
    for broken in (
        "",
        "Coordination error: No node\n",
        "server.1=a:9234;participant;1\nserver.1=b:9234;participant;1\n",
        "server.1=a:9234;participant;1\nserver.2=a:9234;participant;1\n",
        "server.x=a:9234;participant;1\n",
    ):
        with pytest.raises(ENSEMBLE.EnsembleError):
            ENSEMBLE.keeper_running(broken)


# proves: S-022-10
def test_s022_10_each_voter_joins_a_running_ensemble_one_at_a_time() -> None:
    """Replay a fresh pair, then a second converge, through the role's filters."""
    running: dict[int, str] = {}
    order = ("h1", "h2", "h3")
    for count, server in enumerate(order, start=1):
        plan = _plan(server, running)
        assert plan["id"] == count
        assert not plan["held"]
        assert not plan["moves"]
        # The new voter starts with the ensemble's own configuration, in which
        # it alone is never a majority: one leader, the running one's
        assert [voter["server"] for voter in plan["voters"]] == list(order[:count])
        if running:
            assert len(plan["voters"]) // 2 + 1 > 1
        running = _held(*order[:count])
    # A second converge finds every configuration as it is
    for count, server in enumerate(order, start=1):
        plan = _plan(server, running)
        assert (plan["id"], plan["held"], plan["moves"]) == (count, True, False)
        assert [voter["id"] for voter in plan["voters"]] == [1, 2, 3]


# proves: S-022-10
def test_s022_10_growing_moves_the_only_voter_to_an_endpoint_the_others_reach(
    tmp_path: Path,
) -> None:
    """Compare endpoints, not ids: Keeper ignores a voter named elsewhere."""
    one = _service(replicas=["h1"], keeper={"servers": ["h1"]})
    before = _xml(
        "92-cloudfall-keeper.xml.j2",
        _variables(tmp_path, service=one, cloudfall_clickhouse_cluster={}),
    )
    keeper = Keeper()
    keeper.start(before)
    assert keeper.voters == {1: LOOPBACK}
    # No other server joins while the only voter is out of its reach
    for server in ("h2", "h3"):
        with pytest.raises(ENSEMBLE.EnsembleError, match="converge h1 first"):
            _plan(server, keeper.voters)

    plan = _plan("h1", keeper.voters)
    assert plan["moves"]
    assert plan["id"] == 1
    home = _ensemble_xml(tmp_path, "h1", plan)
    # A plain restart leaves the voter on loopback, and h2 is never added
    stuck = Keeper()
    stuck.start(before)
    stuck.start(home)
    stuck.reload(_ensemble_xml(tmp_path, "h2", _plan("h2", _held("h1"))))
    assert stuck.voters == {1: LOOPBACK}
    own = plan["voters"][0]
    assert not ENSEMBLE.keeper_holds(_answer(stuck.voters), own)

    # The role's restart moves it, and each other voter is added after it
    move = _task(
        "Move the only Keeper voter off loopback at the next start",
        _tasks("main.yml"),
    )
    assert move["when"][-1] == "cloudfall_clickhouse_ensemble_plan.moves | bool"
    assert move["notify"] == "Restart ClickHouse"
    # Also when an earlier converge stopped between the file and the restart
    assert move["changed_when"] is True
    recovery = _xml("97-cloudfall-keeper-recovery.xml.j2", _variables(tmp_path))
    assert _texts(recovery, "keeper_server/force_recovery") == ["true"]
    keeper.start(home, recovery=True)
    assert keeper.voters == _held("h1")
    assert ENSEMBLE.keeper_holds(_answer(keeper.voters), own)
    for count, server in enumerate(("h2", "h3"), start=2):
        joining = _plan(server, keeper.voters)
        assert not joining["moves"]
        keeper.reload(_ensemble_xml(tmp_path, server, joining))
        assert keeper.voters == _held(*("h1", "h2", "h3")[:count])
    assert not _plan("h1", keeper.voters)["moves"]
    # Its Keeper keeps its id and its storage on the clickhouse volume
    after = _xml(
        "92-cloudfall-keeper.xml.j2",
        _variables(tmp_path, cloudfall_clickhouse_keeper_server_id=plan["id"]),
    )
    for path in (
        "keeper_server/server_id",
        "keeper_server/log_storage_path",
        "keeper_server/snapshot_storage_path",
    ):
        assert _texts(after, path) == _texts(before, path)


# proves: S-022-10
def test_s022_10_recovery_ends_before_another_voter_joins() -> None:
    """A voter that recovers decides alone: never beside another one."""
    join = _tasks("ensemble_join.yml")
    first = join[0]
    assert first["name"] == "Remove Keeper's recovery setting from the home"
    assert first["ansible.builtin.file"]["state"] == "absent"
    assert first["delegate_to"] == "{{ cloudfall_clickhouse_service.server }}"
    assert first["when"] == "not cloudfall_clickhouse_ensemble_plan.moves | bool"
    # And as soon as the home's Keeper holds its voter at its own address
    last = _tasks("ensemble_wait.yml")[-1]
    assert last["ansible.builtin.file"]["state"] == "absent"
    assert last["ansible.builtin.file"]["path"] == first["ansible.builtin.file"]["path"]
    # Only a voter that is alone on loopback ever recovers
    for running in (_held("h1"), _held("h1", "h2"), _held("h1", "h2", "h3")):
        assert not _plan("h1", running)["moves"]
    # A voter on loopback beside others is no lost voter that leaves
    with pytest.raises(ENSEMBLE.EnsembleError, match="on loopback beside others"):
        _plan("h1", {**_held("h1", "h2"), 1: LOOPBACK})


# proves: S-022-10
def test_s022_10_a_reordered_declaration_keeps_every_running_voters_id(
    tmp_path: Path,
) -> None:
    running = _held("h1", "h2", "h3")
    for declared in (("h1", "h3", "h2"), ("h3", "h2", "h1"), ("h2", "h1", "h3")):
        for voter, server in enumerate(("h1", "h2", "h3"), start=1):
            plan = _plan(server, running, declared)
            assert (plan["id"], plan["held"]) == (voter, True)
            configuration = _ensemble_xml(tmp_path, server, plan)
            assert Keeper.endpoints(configuration) == running
    # Reordered while it grows: no voter takes an id that is in use
    plan = _plan("h2", _held("h1"), ("h2", "h1", "h3"))
    assert [(item["id"], item["server"]) for item in plan["voters"]] == [
        (1, "h1"),
        (2, "h2"),
    ]
    # Both of the role's files take the id from the plan, not from the place
    take = _task(
        "Take this server's Keeper id and ensemble from the plan",
        _tasks("ensemble_read.yml"),
    )
    assert (
        take["ansible.builtin.set_fact"]["cloudfall_clickhouse_keeper_server_id"]
        == "{{ cloudfall_clickhouse_ensemble_plan.id }}"
    )
    swapped = _service(keeper={"servers": ["h1", "h3", "h2"]})
    for name, server, voter in (
        ("92-cloudfall-keeper.xml.j2", "h2", 2),
        ("90-cloudfall-voter.xml.j2", "h3", 3),
    ):
        planned = _plan(server, running, ("h1", "h3", "h2"))["id"]
        settings = _xml(
            name,
            _variables(
                tmp_path,
                server,
                service=swapped,
                cloudfall_clickhouse_keeper_server_id=planned,
            ),
        )
        assert _texts(settings, "keeper_server/server_id") == [str(voter)]


# proves: S-022-15
def test_two_voters_the_declaration_no_longer_names_stop_the_run() -> None:
    with pytest.raises(ENSEMBLE.EnsembleError, match="one voter at a time"):
        _plan("h1", _held("h1", "h2", "h3"), ("h1",))


# proves: S-022-10
def test_s022_10_a_voter_joins_before_it_starts_and_keeper_is_reloaded(
    tmp_path: Path,
) -> None:
    main = _names("main.yml")
    read = main.index("Read the running Keeper ensemble")
    assert read < main.index("Converge the third voter's Keeper")
    assert read < main.index("Install the pinned ClickHouse packages")
    # Joined right before its start, its packages and files in place: Keeper
    # gives up on a voter that does not answer within two minutes
    join = main.index("Add this server to the running Keeper ensemble")
    assert main.index("Install the Keeper ensemble") < join
    assert main[join + 1] == "Start the server with its settings"
    third = _names("keeper.yml")
    join = third.index("Add the third voter to the running Keeper ensemble")
    assert third.index("Install the third voter's Keeper ensemble") < join
    assert third[join + 1] == "Start Keeper with its settings"
    # The other voters are given the configuration on their own hosts
    grow = _task(
        "Give every voter of the ensemble the configuration that names this server",
        _tasks("ensemble_join.yml"),
    )
    assert grow["delegate_to"] == "{{ item.server }}"
    variables = _variables(
        tmp_path,
        "h2",
        cloudfall_clickhouse_ensemble_voters=_plan("h2", _held("h1"))["voters"],
    )
    assert [
        item["server"]
        for item in cast("list[dict[str, object]]", _template(grow["loop"], variables))
    ] == ["h1"]
    replica = {"replica": True}
    voter = {"replica": False}
    assert (
        _template(
            grow["ansible.builtin.template"]["dest"], {**variables, "item": replica}
        )
        == "/etc/clickhouse-server/config.d/95-cloudfall-ensemble.xml"
    )
    assert (
        _template(
            grow["ansible.builtin.template"]["dest"], {**variables, "item": voter}
        )
        == "/etc/clickhouse-keeper/keeper_config.d/95-cloudfall-ensemble.xml"
    )
    # Keeper reads its ensemble again: no restart, a reload on a replica
    for name, file in (
        ("Install the Keeper ensemble", "main.yml"),
        ("Install the third voter's Keeper ensemble", "keeper.yml"),
    ):
        assert "notify" not in _task(name, _tasks(file))
    reload = _task(
        "Have each replica read the configuration that names this server",
        _tasks("ensemble_join.yml"),
    )
    # Until this server is held, whether or not the file changed now: Keeper
    # tries a voter it gave up on again only when it reads the file
    assert reload["when"][-1] == "not cloudfall_clickhouse_ensemble_plan.held | bool"
    assert [
        item["server"]
        for item in cast(
            "list[dict[str, object]]", _template(reload["loop"], variables)
        )
    ] == ["h1"]
    assert reload["ansible.builtin.command"]["argv"][-1] == "SYSTEM RELOAD CONFIG"
    restarting = {task["name"] for task in _tasks("main.yml") if task.get("notify")}
    assert restarting == {
        "Install the pinned ClickHouse packages",
        "Install the managed server settings",
        "Move the only Keeper voter off loopback at the next start",
    }
    # The run moves on only once the leader holds the new voter
    wait = _task(
        "Wait until the home's Keeper holds this server as a voter",
        _tasks("ensemble_wait.yml"),
    )
    assert wait["delegate_to"] == "{{ cloudfall_clickhouse_service.server }}"


requires_ansible = pytest.mark.skipif(
    shutil.which("ansible-playbook") is None, reason="ansible-playbook is not on PATH"
)


READ_KEEPER = """\
import sys
from pathlib import Path

answer = Path(sys.argv[1])
if not answer.is_file():
    sys.exit("Connection refused")
sys.stdout.write(answer.read_text(encoding="utf-8"))
"""


class HomeKeeper:
    """A replay of ensemble_read.yml against a home whose Keeper is a file."""

    def __init__(self, tmp_path: Path) -> None:
        """Lay out the home's data and configuration directories."""
        self.tmp_path = tmp_path
        self.data = tmp_path / "data"
        self.data.mkdir()
        self.config = tmp_path / "config"
        (self.config / "config.d").mkdir(parents=True)
        self.keeper = tmp_path / "keeper_config.d"
        self.keeper.mkdir()
        self.client = tmp_path / "keeper_client.py"
        self.client.write_text(READ_KEEPER, encoding="utf-8")

    def ran(self) -> None:
        """Give the home the state of a Keeper that ran."""
        (self.data / "coordination").mkdir(exist_ok=True)

    def names(self, *servers: str) -> None:
        """Name these voters in the home's ensemble file."""
        path = self.config / "config.d" / "95-cloudfall-ensemble.xml"
        path.write_text("<server>\n</server>\n" * len(servers), encoding="utf-8")

    def answers(self, name: str, voters: dict[int, str] | None) -> None:
        """Have the home answer ``tls`` or ``loopback`` with these endpoints."""
        path = self.tmp_path / name
        path.unlink(missing_ok=True)
        if voters is not None:
            path.write_text(_answer(voters), encoding="utf-8")

    def read(self, server: str = "h1") -> dict[str, Any] | str:
        """Return the plan of ``server``, or the output of a run that stopped."""
        report = self.tmp_path / "plan.json"
        report.unlink(missing_ok=True)
        play = [
            {
                "name": "Replay the read of the running ensemble",
                "hosts": server,
                "gather_facts": False,
                "vars": {
                    **_defaults(),
                    "ansible_connection": "local",
                    "ansible_python_interpreter": sys.executable,
                    "cloudfall_server_id": server,
                    "cloudfall_clickhouse_service": _service(),
                    "cloudfall_clickhouse_cluster": {"clickhouse-main": _node(server)},
                    "cloudfall_clickhouse_installed_version": "26.8.37.168",
                    "cloudfall_clickhouse_data_path": str(self.data),
                    "cloudfall_clickhouse_config_directory": str(self.config),
                    "cloudfall_clickhouse_keeper_config_directory": str(self.keeper),
                    **{
                        f"cloudfall_clickhouse_ensemble_{command}": [
                            sys.executable,
                            str(self.client),
                            str(self.tmp_path / name),
                        ]
                        for command, name in (
                            ("command", "tls"),
                            ("loopback_command", "loopback"),
                        )
                    },
                },
                "tasks": [
                    {
                        "name": "Read the ensemble",
                        "ansible.builtin.include_tasks": str(
                            ROLE / "tasks" / "ensemble_read.yml"
                        ),
                    },
                    {
                        "name": "Report the plan",
                        "ansible.builtin.copy": {
                            "content": (
                                "{{ cloudfall_clickhouse_ensemble_plan | to_json }}"
                            ),
                            "dest": str(report),
                            "mode": "0600",
                        },
                    },
                ],
            }
        ]
        playbook = self.tmp_path / "read-play.yml"
        playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
        binary = shutil.which("ansible-playbook")
        assert binary is not None
        done = subprocess.run(  # noqa: S603 - fixed binary and arguments.
            [binary, "--inventory", "h1,h2,h3,", str(playbook)],
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
            env={**os.environ, "ANSIBLE_FILTER_PLUGINS": str(ROLE / "filter_plugins")},
        )
        if done.returncode != 0:
            return done.stdout + done.stderr
        return cast("dict[str, Any]", json.loads(report.read_text(encoding="utf-8")))


# proves: S-022-10
@requires_ansible
def test_s022_10_the_home_reads_its_only_voter_on_loopback_and_plans_its_move(
    tmp_path: Path,
) -> None:
    home = HomeKeeper(tmp_path)
    home.ran()
    home.answers("loopback", {1: LOOPBACK})
    plan = home.read()
    assert isinstance(plan, dict), plan
    assert (plan["id"], plan["moves"]) == (1, True)
    # h2 waits for the home rather than joining a voter it can't reach
    stopped = home.read("h2")
    assert isinstance(stopped, str)
    assert "converge h1 first" in stopped
    # Once it moved, it answers over TLS
    home.answers("loopback", None)
    home.answers("tls", _held("h1"))
    plan = home.read("h2")
    assert isinstance(plan, dict), plan
    assert (plan["id"], plan["held"], plan["moves"]) == (2, False, False)


# proves: S-022-10
@requires_ansible
def test_s022_10_only_a_home_that_never_ran_starts_an_ensemble(tmp_path: Path) -> None:
    home = HomeKeeper(tmp_path)
    # Its first converge stopped after the packages, or after its files
    for stopped_after in ((), ("h1",)):
        if stopped_after:
            home.names(*stopped_after)
        plan = home.read()
        assert isinstance(plan, dict), plan
        assert (plan["id"], plan["held"], plan["moves"]) == (1, False, False)
    # A rebuilt home starts no second ensemble beside voters that hold one:
    # its own file is gone, or names them still
    voter = home.keeper / "95-cloudfall-ensemble.xml"
    voter.write_text("<server>\n</server>\n" * 3, encoding="utf-8")
    refused = home.read()
    assert isinstance(refused, str)
    assert "two leaders" in " ".join(refused.split())
    voter.unlink()
    # An empty volume beside voters that hold the ensemble starts no second one
    home.names("h1", "h2", "h3")
    refused = home.read()
    assert isinstance(refused, str)
    assert "has no Keeper quorum" in " ".join(refused.split())
    # Nor does a home whose Keeper ran and does not answer
    home.names("h1")
    home.ran()
    refused = home.read()
    assert isinstance(refused, str)
    assert "has no Keeper quorum" in " ".join(refused.split())


# proves: S-022-4
@requires_ansible
def test_s022_4_one_replica_skips_every_task_of_the_ensemble(tmp_path: Path) -> None:
    """Run them for real: Ansible may template a task before it skips it."""
    role = tmp_path / "roles" / "cloudfall_clickhouse"
    shutil.copytree(ROLE, role, ignore=shutil.ignore_patterns("__pycache__"))
    ensemble = [
        "Read the running Keeper ensemble",
        "Install the Keeper ensemble",
        "Move the only Keeper voter off loopback at the next start",
        "Add this server to the running Keeper ensemble",
        "Wait until the Keeper ensemble holds this server",
        "Remove the replaced voter from the Keeper ensemble after this replica",
        "Let a replica that came back empty join again",
        "Remove the registrations of replicas that are no longer declared",
    ]
    tasks = yaml.safe_load((ROLE / "tasks" / "main.yml").read_text(encoding="utf-8"))
    kept = [task for task in tasks if task["name"] in ensemble]
    assert [task["name"] for task in kept] == ensemble
    (role / "tasks" / "main.yml").write_text(yaml.safe_dump(kept), encoding="utf-8")
    play = [
        {
            "name": "Replay the ensemble tasks for one replica",
            "hosts": "h1",
            "gather_facts": False,
            "vars": {
                "ansible_connection": "local",
                "ansible_python_interpreter": sys.executable,
                "cloudfall_server_id": "h1",
                "cloudfall_clickhouse_service": _service(
                    replicas=["h1"], keeper={"servers": ["h1"]}
                ),
            },
            "tasks": [
                {
                    "name": "Converge the service",
                    "ansible.builtin.include_role": {"name": "cloudfall_clickhouse"},
                }
            ],
        }
    ]
    playbook = tmp_path / "one-play.yml"
    playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
    binary = shutil.which("ansible-playbook")
    assert binary is not None
    done = subprocess.run(  # noqa: S603 - fixed binary and arguments.
        [binary, "--inventory", "h1,", str(playbook)],
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env={**os.environ, "ANSIBLE_ROLES_PATH": str(tmp_path / "roles")},
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert re.search(r"h1\s+:\s+ok=\d+\s+changed=0\s", done.stdout), done.stdout


# proves: S-022-10
def test_s022_10_the_ensemble_is_read_with_keepers_own_client(tmp_path: Path) -> None:
    """``system.zookeeper`` lists no ``/keeper/config``: a query finds no row."""
    variables = _variables(tmp_path, "h2")
    command = cast(
        "list[str]", _template("{{ cloudfall_clickhouse_ensemble_command }}", variables)
    )
    assert command[:2] == ["/usr/bin/clickhouse", "keeper-client"]
    assert command[-1] == "get /keeper/config"
    # The home's address over TLS, verified against the project CA
    for option, value in (
        ("--host", ADDRESSES["h1"]),
        ("--port", "9281"),
        ("--tls-ca-file", CA_PATH.value),
    ):
        assert command[command.index(option) + 1] == value
    assert "--secure" in command
    assert "--accept-invalid-certificate" not in command
    for task, file in (
        ("Read the running Keeper ensemble on the home", "ensemble_read.yml"),
        (
            "Wait until the home's Keeper holds this server as a voter",
            "ensemble_wait.yml",
        ),
    ):
        argv = _task(task, _tasks(file))["ansible.builtin.command"]["argv"]
        assert argv == "{{ cloudfall_clickhouse_ensemble_command }}"


class SecondReplica:
    """A replay of the second replica's database tasks against the stand-in."""

    def __init__(self, tmp_path: Path) -> None:
        """Write the stand-in, the client configuration and the tasks."""
        self.tmp_path = tmp_path
        self.client, self.state_path, self.log = write_client(
            tmp_path / "replica", fresh_state()
        )
        self.config = tmp_path / "replica" / "cloudfall-client.xml"
        self.config.write_text("<config/>\n", encoding="utf-8")

    def converge(self, **extra: object) -> tuple[subprocess.CompletedProcess[str], int]:
        """Run replica_join.yml at -vvv; return the run and its change count."""
        play = [
            {
                "name": "Replay the second replica's database tasks",
                "hosts": "localhost",
                "connection": "local",
                "gather_facts": False,
                "vars": {
                    **_defaults(),
                    "cloudfall_server_id": "h2",
                    "cloudfall_clickhouse_service": _service(),
                    "cloudfall_clickhouse_client": str(self.client),
                    "cloudfall_clickhouse_client_config_path": str(self.config),
                    "cloudfall_clickhouse_healthy_retries": 1,
                    "cloudfall_clickhouse_healthy_delay": 0,
                    "cloudfall_clickhouse_replicating_retries": 1,
                    "cloudfall_clickhouse_replicating_delay": 0,
                    "cloudfall_clickhouse_cluster": {"clickhouse-main": _node("h2")},
                    **extra,
                },
                "tasks": [
                    {
                        "name": "Join the declared databases",
                        "ansible.builtin.include_tasks": str(
                            ROLE / "tasks" / "replica_join.yml"
                        ),
                    }
                ],
            }
        ]
        playbook = self.tmp_path / "replica-play.yml"
        playbook.write_text(yaml.safe_dump(play), encoding="utf-8")
        binary = shutil.which("ansible-playbook")
        assert binary is not None
        done = subprocess.run(  # noqa: S603 - fixed binary and arguments.
            [binary, "-vvv", "--inventory", "localhost,", str(playbook)],
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
            env={**os.environ, "ANSIBLE_FILTER_PLUGINS": str(ROLE / "filter_plugins")},
        )
        recap = RECAP.search(done.stdout)
        assert recap is not None, done.stdout + done.stderr
        return done, int(recap[1])

    def state(self) -> dict[str, Any]:
        """Return what the replica holds now."""
        return cast("dict[str, Any]", json.loads(self.state_path.read_text("utf-8")))

    def write_state(self, state: dict[str, Any]) -> None:
        """Change what the replica holds, as its server would."""
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def statements(self) -> list[str]:
        """Return each statement the stand-in was sent, in order."""
        calls = [
            cast("list[str]", json.loads(line))
            for line in self.log.read_text(encoding="utf-8").splitlines()
        ]
        return [call[call.index("--query") + 1] for call in calls if "--query" in call]


# proves: S-022-8
# proves: S-022-10
@requires_ansible
def test_s022_10_the_second_replica_joins_the_homes_database_once(
    tmp_path: Path,
) -> None:
    replica = SecondReplica(tmp_path)

    done, changed = replica.converge()

    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 1
    (events,) = (
        item for item in replica.state()["databases"] if item["name"] == "events"
    )
    # The home's own statement: the same Keeper path, so the server takes
    # the home's tables and their rows rather than making its own
    assert (
        "CREATE DATABASE events ENGINE = Replicated('/clickhouse/databases/events', "
        "'{shard}', '{replica}') COMMENT 'cloudfall-managed'"
    ) in replica.statements()
    assert events["path"] == "/clickhouse/databases/events"
    assert events["engine"] == "Replicated"
    # Its tables exist before their health is read
    statements = replica.statements()
    assert statements.index("SYSTEM SYNC DATABASE REPLICA events") < next(
        index
        for index, statement in enumerate(statements)
        if "system.replicas" in statement
    )

    # A second converge changes nothing and fetches nothing again
    before = len(replica.statements())
    done, changed = replica.converge()
    assert done.returncode == 0, done.stdout + done.stderr
    assert changed == 0
    writes = [
        statement
        for statement in replica.statements()[before:]
        if statement.startswith("CREATE")
    ]
    assert writes == []


# proves: S-022-10
@requires_ansible
def test_s022_10_the_join_waits_until_every_table_is_healthy(tmp_path: Path) -> None:
    replica = SecondReplica(tmp_path)
    state = replica.state()
    state["replicas"] = [
        {
            "database": "events",
            "table": "page_views",
            "is_readonly": False,
            "absolute_delay": 900,
            "queue_size": 3,
            "queue_age": 900,
        }
    ]
    replica.write_state(state)

    done, _ = replica.converge()

    # Still behind after the wait: the converge stops naming the table
    assert done.returncode != 0
    assert "page_views" in done.stdout
    state = replica.state()
    state["replicas"][0].update(absolute_delay=1, queue_size=0)
    replica.write_state(state)
    done, _ = replica.converge()
    assert done.returncode == 0, done.stdout + done.stderr


def _registered(hosts: dict[str, str]) -> list[dict[str, object]]:
    return [
        {
            "database": "events",
            "table": None,
            "replica": server,
            "active": 1,
            "host": host,
        }
        for server, host in hosts.items()
    ]


def _fetch(error: str, tries: int, age: int) -> dict[str, object]:
    return {
        "database": "events",
        "table": "page_views",
        "error": error,
        "tries": tries,
        "age": age,
    }


FULL_POOL = "Not executing fetch of part all_0_0_0 because 16 fetches already executing"
REFUSED = "Code: 210. Connection refused (NETWORK_ERROR), Stack trace (when copying)"


# proves: S-022-8
@requires_ansible
@pytest.mark.parametrize(
    ("broken", "said"),
    [
        (
            {"registrations": _registered({"h2": "h2.example.internal"})},
            "h2 is registered at h2.example.internal, not at 203.0.113.12",
        ),
        (
            {"parts": ["page_views"], "fetches": [_fetch(REFUSED, 3, 5)]},
            "a fetch of events.page_views failed: Code: 210. Connection refused",
        ),
        (
            {"fetches": [_fetch("", 0, 0)]},
            "no part of events.page_views arrived yet",
        ),
        (
            {"fetches": [{**_fetch("", 0, 0), "postponed": FULL_POOL}]},
            f"no part of events.page_views arrived yet: {FULL_POOL}",
        ),
    ],
    ids=["registered-elsewhere", "fetch-fails", "nothing-arrives", "pool-hangs"],
)
def test_s022_8_a_pair_that_is_formed_but_does_not_replicate_stops_the_converge(
    tmp_path: Path, broken: dict[str, object], said: str
) -> None:
    """None is unhealthy by S-022 yet: nothing in the queue is old (#840)."""
    replica = SecondReplica(tmp_path)
    replica.write_state({**replica.state(), **broken})

    done, _ = replica.converge()

    assert done.returncode != 0
    output = " ".join(done.stdout.split())
    assert "formed, but h2 does not replicate" in output
    assert said in output
    # ClickHouse named the cause; the port may be fine
    assert "9010" not in output.split("does not replicate", 1)[1]


# proves: S-022-8
@requires_ansible
def test_s022_8_a_pair_that_replicates_passes_the_check(tmp_path: Path) -> None:
    replica = SecondReplica(tmp_path)
    replica.write_state(
        {
            **replica.state(),
            # A run limited to h2 may find the home as it was before #840
            "registrations": _registered(
                {"h1": "h1.example.internal", "h2": ADDRESSES["h2"]}
            ),
            # Part of a table is here; one fetch failed once, one long ago,
            # and one part is on no active replica
            "parts": ["page_views"],
            "fetches": [
                _fetch(REFUSED, 1, 1),
                _fetch(REFUSED, 9, 200),
                _fetch("No active replica has part (NO_REPLICA_HAS_PART)", 9, 1),
            ],
        }
    )

    done, _ = replica.converge()

    assert done.returncode == 0, done.stdout + done.stderr


# proves: S-022-8, S-022-16
@requires_ansible
def test_s022_8_a_table_that_waits_for_a_large_copy_does_not_stop_the_converge(
    tmp_path: Path,
) -> None:
    """ClickHouse fetches 16 parts at once for the whole server.

    While those of one large table arrive, another table waits with no part, no
    fetch and no error.
    """
    replica = SecondReplica(tmp_path)
    waiting = {**_fetch("", 0, 0), "postponed": FULL_POOL}
    replica.write_state(
        {
            **replica.state(),
            "receiving": True,
            "fetches": [{**_fetch("", 1, 0), "table": "archive"}, waiting],
        }
    )

    done, _ = replica.converge()

    assert done.returncode == 0, done.stdout + done.stderr


def test_a_replica_refuses_a_declared_database_that_is_not_replicated() -> None:
    plan = ACCOUNTS.replica_database_plan(
        {"databases": ['{"name": "events", "engine": "Atomic", "comment": ""}']},
        {
            "databases": [EVENTS],
            "managedComment": "cloudfall-managed",
            "databasePath": "/clickhouse/databases/",
        },
    )
    assert plan["create"] == []
    (refused,) = plan["refused"]
    assert "database events exists with the Atomic engine" in refused


def test_a_replica_refuses_a_declared_database_cloudfall_did_not_create() -> None:
    row = '{"name": "events", "engine": "Replicated", "comment": ""}'
    plan = ACCOUNTS.replica_database_plan(
        {"databases": [row]},
        {
            "databases": [EVENTS],
            "managedComment": "cloudfall-managed",
            "databasePath": "/clickhouse/databases/",
        },
    )
    assert plan["create"] == []
    (refused,) = plan["refused"]
    assert "database events exists and Cloudfall did not create it" in refused
