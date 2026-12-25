"""The ClickHouse role and the firewall for ``clientAccess`` (S-022, #570).

A replica needs a Debian 13 host with ClickHouse, so the role's decisions are
evaluated with Ansible's own templating and its managed files rendered as
the template module renders them and read back as ClickHouse reads XML; the
firewall template is rendered as the firewall role renders it. What a live
host alone can prove (a client's TLS login on 9440 and 8443 verifying the
project CA, a plain connection from outside refused) is listed in the pull
request as unverified.
"""

from __future__ import annotations

import importlib.util
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import yaml
from ansible.parsing.dataloader import DataLoader
from ansible.plugins.loader import init_plugin_loader
from ansible.template import Templar, trust_as_template
from cloudfall.clickhouse_access import CA_PATH, CERTIFICATE_PATH, KEY_PATH
from jinja2 import Environment, FileSystemLoader, StrictUndefined

if TYPE_CHECKING:
    from collections.abc import Iterable
    from types import ModuleType

init_plugin_loader()

ROOT = Path(__file__).parents[2]
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_clickhouse"
FIREWALL = ROOT / "engine" / "ansible" / "roles" / "cloudfall_firewall"
ADDRESS = "203.0.113.11"
ACCESS: dict[str, object] = {
    "address": ADDRESS,
    "nativePort": 9440,
    "httpsPort": 8443,
    "certificatePath": CERTIFICATE_PATH.value,
    "keyPath": KEY_PATH.value,
    "caPath": CA_PATH.value,
}


def _service(**clickhouse: object) -> dict[str, object]:
    return {
        "id": "clickhouse-main",
        "serviceKind": "clickhouse",
        "environment": "production",
        "server": "h1",
        "bind": {"address": "127.0.0.1", "port": 9000},
        "clickhouse": {
            "version": "26.8.37.168",
            "maxServerMemoryMb": 4096,
            "replicas": ["h1"],
            "keeper": {"servers": ["h1"]},
            "databases": [],
            **clickhouse,
        },
    }


REACHABLE = _service(clientAccess={"allowedSources": ["10.0.0.0/24"]})


def _filters() -> ModuleType:
    path = ROLE / "filter_plugins" / "clickhouse_accounts.py"
    spec = importlib.util.spec_from_file_location("clickhouse_accounts", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FILTERS = _filters()


def _tasks(name: str) -> list[dict[str, Any]]:
    tasks = DataLoader().load_from_file(str(ROLE / "tasks" / name))
    assert isinstance(tasks, list)
    return cast("list[dict[str, Any]]", tasks)


def _task(name: str, tasks: Iterable[dict[str, Any]]) -> dict[str, Any]:
    return next(task for task in tasks if task["name"] == name)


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


def _variables(
    service: dict[str, object] = REACHABLE, **extra: object
) -> dict[str, object]:
    reachable = "clientAccess" in cast("dict[str, object]", service["clickhouse"])
    return {
        **{key: _trusted(value) for key, value in _defaults().items()},
        "ansible_check_mode": False,
        "cloudfall_server_id": "h1",
        "cloudfall_clickhouse_service": service,
        "cloudfall_clickhouse_client_access": (
            {"clickhouse-main": ACCESS} if reachable else {}
        ),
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


# proves: S-022-20
def test_s022_20_tls_on_the_declared_ipv4_and_plain_on_loopback_only() -> None:
    listeners = _xml("90-cloudfall-listeners.xml.j2", _variables())

    # Loopback stays plain: the native port and HTTP on 127.0.0.1 alone
    assert _texts(listeners, "listen_host") == ["127.0.0.1"]
    # Replication and Keeper's Raft of one replica stay on loopback (#839)
    assert _texts(listeners, "interserver_listen_host") == ["127.0.0.1"]
    assert _texts(listeners, "tcp_port") == ["9000"]
    assert _texts(listeners, "http_port") == ["8123"]
    # The same two over TLS alone, on the server's IPv4
    assert [
        (
            _texts(item, "type"),
            _texts(item, "impl"),
            _texts(item, "host"),
            _texts(item, "port"),
        )
        for item in listeners.findall("protocols/*")
    ] == [
        (["tls"], ["tcp"], [ADDRESS], ["9440"]),
        (["tls"], ["http"], [ADDRESS], ["8443"]),
    ]
    tls = _xml("96-cloudfall-tls.xml.j2", _variables())
    assert _texts(tls, "openSSL/server/certificateFile") == [CERTIFICATE_PATH.value]
    assert _texts(tls, "openSSL/server/privateKeyFile") == [KEY_PATH.value]
    assert _texts(tls, "openSSL/server/caConfig") == [CA_PATH.value]
    assert _texts(tls, "openSSL/server/disableProtocols") == [
        "sslv2,sslv3,tlsv1,tlsv1_1"
    ]
    assert _texts(tls, "openSSL/client/verificationMode") == ["strict"]
    # The TLS settings are installed with clientAccess alone, and restart
    install = _task("Install the managed server settings", _tasks("main.yml"))
    assert _template(install["loop"], _variables()) == [
        *cast("list[str]", _defaults()["cloudfall_clickhouse_managed_config_files"]),
        "96-cloudfall-tls.xml",
    ]
    assert install["notify"] == "Restart ClickHouse"
    names = [task["name"] for task in _tasks("main.yml")]
    assert names.index("Install the server's certificate") < names.index(
        "Install the managed server settings"
    )
    tls_tasks = [task["name"] for task in _tasks("tls.yml")]
    assert tls_tasks.index(
        "Require the server certificate before it serves TLS"
    ) < tls_tasks.index("Let the server alone read its key")


# proves: S-022-3
# proves: S-022-20
def test_s022_20_only_the_tls_ports_may_listen_outside_loopback() -> None:
    allowed = _template("{{ cloudfall_clickhouse_allowed_listeners }}", _variables())
    assert allowed == [f"{ADDRESS}:9440", f"{ADDRESS}:8443"]
    server = 'users:(("clickhouse-serv",pid=9,fd=1))'
    sockets = "\n".join(
        [
            f"LISTEN 0 4096 127.0.0.1:9000 0.0.0.0:* {server}",
            f"LISTEN 0 4096 127.0.0.1:8123 0.0.0.0:* {server}",
            f"LISTEN 0 4096 127.0.0.1:9181 0.0.0.0:* {server}",
            f"LISTEN 0 4096 {ADDRESS}:9440 0.0.0.0:* {server}",
            f"LISTEN 0 4096 {ADDRESS}:8443 0.0.0.0:* {server}",
        ]
    )
    assert FILTERS.public_listeners(sockets, allowed) == []
    # A plain port outside loopback, or a TLS port on every address, is refused
    for local in (f"{ADDRESS}:9000", f"{ADDRESS}:8123", "0.0.0.0:9440", "[::]:8443"):
        exposed = f"{sockets}\nLISTEN 0 4096 {local} 0.0.0.0:* {server}"
        assert FILTERS.public_listeners(exposed, allowed) == [
            f"{local} clickhouse-serv"
        ]
    refuse = _task(
        "Refuse a listener of ClickHouse or Keeper outside loopback", _tasks("main.yml")
    )
    assert (
        "cloudfall_clickhouse_allowed_listeners"
        in refuse["vars"]["cloudfall_clickhouse_public"]
    )


# proves: S-022-4
def test_s022_4_without_client_access_the_files_render_as_before() -> None:
    variables = _variables(_service())

    # A converge after this release changes no file and restarts no server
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
        "</clickhouse>\n"
    )
    assert _template("{{ cloudfall_clickhouse_allowed_listeners }}", variables) == []
    install = _task("Install the managed server settings", _tasks("main.yml"))
    assert (
        _template(install["loop"], variables)
        == _defaults()["cloudfall_clickhouse_managed_config_files"]
    )
    certificate = _task("Install the server's certificate", _tasks("main.yml"))
    assert certificate["when"] == "cloudfall_clickhouse_needs_certificate | bool"
    assert _template("{{ cloudfall_clickhouse_needs_certificate }}", variables) is False


def test_client_access_needs_the_address_the_inventory_renders() -> None:
    require = _task(
        "Require where a replica with client access takes its clients",
        _tasks("main.yml"),
    )
    assert _holds(require, _variables())
    assert _holds(require, _variables(_service()))
    assert not _holds(require, _variables(cloudfall_clickhouse_client_access={}))


def _nftables(ruleset: dict[str, object]) -> str:
    environment = Environment(
        loader=FileSystemLoader(FIREWALL / "templates"),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701 - configuration files are not HTML.
        keep_trailing_newline=True,
        trim_blocks=True,
    )
    return environment.get_template("nftables.conf.j2").render(
        cloudfall_firewall_ruleset=ruleset
    )


SINGLE = [
    {"port": 22, "protocol": "tcp", "description": "ssh"},
    {"port": 5000, "protocol": "udp"},
    {
        "port": 5432,
        "protocol": "tcp",
        "sources": ["10.0.0.0/24", "2001:db8::/64"],
        "description": "postgresql-main remoteAccess",
    },
    {"port": 6000, "protocol": "tcp", "sources": ["10.1.0.7/32"]},
]


# proves: S-022-20
def test_s022_20_a_port_set_renders_as_one_rule_per_source() -> None:
    reachable = {
        "port": 8443,
        "ports": [8443, 9440],
        "protocol": "tcp",
        "sources": ["10.0.0.0/24", "2001:db8:99::/64"],
        "description": "clickhouse-main clientAccess",
    }
    before = _nftables({"policy": "default-deny", "allowedInbound": SINGLE})
    after = _nftables(
        {"policy": "default-deny", "allowedInbound": [*SINGLE, reachable]}
    )

    lines = after.splitlines()
    comment = 'comment "clickhouse-main clientAccess"'
    assert (
        f"        ip saddr 10.0.0.0/24 tcp dport {{ 8443, 9440 }} accept {comment}"
        in lines
    )
    v6 = "ip6 saddr 2001:db8:99::/64"
    assert f"        {v6} tcp dport {{ 8443, 9440 }} accept {comment}" in lines
    # Every single-port rule renders as it did, line for line
    assert [line for line in lines if "8443" not in line] == before.splitlines()
    bare = {key: value for key, value in reachable.items() if key != "description"}
    undescribed = _nftables({"policy": "default-deny", "allowedInbound": [bare]})
    assert (
        "        ip saddr 10.0.0.0/24 tcp dport { 8443, 9440 } accept"
        in undescribed.splitlines()
    )
    # The firewall role takes the set
    specs = yaml.safe_load(
        (FIREWALL / "meta" / "argument_specs.yml").read_text("utf-8")
    )
    options = specs["argument_specs"]["main"]["options"]["cloudfall_firewall_ruleset"]
    rule = options["options"]["allowedInbound"]["options"]
    assert rule["ports"] == {
        "type": "list",
        "elements": "int",
        "description": rule["ports"]["description"],
    }
