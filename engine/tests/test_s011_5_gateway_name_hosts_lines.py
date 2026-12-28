"""S-011-5: the collector leaves one hosts line naming the logging gateway.

The tasks run on the controller against a scratch hosts file. The resolver
takes the first line naming a host, so an earlier line Cloudfall did not
write would win over its pin.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[2]
TASKS = ROOT / "engine/ansible/roles/cloudfall_logging_collector/tasks/gateway_name.yml"
PINNED = "10.0.0.5 logs.gateway.internal # cloudfall logging gateway"


def _pin(tmp_path: Path, hosts: Path) -> str:
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "cloudfall_logging_collector_hosts_file": str(hosts),
                        "cloudfall_logging_gateway_address": "10.0.0.5",
                        "cloudfall_logging_collector_stack": {
                            "gateway": {"serverName": "logs.gateway.internal"}
                        },
                    },
                    "tasks": [{"ansible.builtin.include_tasks": str(TASKS)}],
                }
            ]
        ),
        encoding="utf-8",
    )
    done = subprocess.run(  # noqa: S603 - the venv's ansible-playbook
        [
            str(Path(sys.executable).with_name("ansible-playbook")),
            "--inventory",
            "localhost,",
            "--connection",
            "local",
            str(playbook),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )
    return done.stdout


def test_an_earlier_line_naming_the_gateway_is_removed(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "127.0.0.1 localhost\n"
        "10.0.0.9 logs.gateway.internal\n"
        "10.0.0.7 other logs.gateway.internal # an alias\n"
        "# 10.0.0.8 logs.gateway.internal\n"
        "10.1.1.1 logs.gateway.internal2\n"
        f"{PINNED}\n",
        encoding="utf-8",
    )

    _pin(tmp_path, hosts)
    second = _pin(tmp_path, hosts)

    assert hosts.read_text(encoding="utf-8").splitlines() == [
        "127.0.0.1 localhost",
        "# 10.0.0.8 logs.gateway.internal",
        "10.1.1.1 logs.gateway.internal2",
        PINNED,
    ]
    assert "changed=0" in second


def test_a_commented_line_below_the_pin_stays(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text(f"{PINNED}\n# 10.0.0.8 logs.gateway.internal\n", encoding="utf-8")

    _pin(tmp_path, hosts)

    assert hosts.read_text(encoding="utf-8").splitlines() == [
        PINNED,
        "# 10.0.0.8 logs.gateway.internal",
    ]


def test_a_stale_line_below_the_pin_is_removed(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "10.0.0.8 logs.gateway.internal\n"
        f"{PINNED}\n"
        "10.1.1.1 logs.gateway.internal2\n"
        "10.0.0.9\tlogs.gateway.internal\t# old\n"
        f"{PINNED}\n",
        encoding="utf-8",
    )

    _pin(tmp_path, hosts)
    second = _pin(tmp_path, hosts)

    assert hosts.read_text(encoding="utf-8").splitlines() == [
        PINNED,
        "10.1.1.1 logs.gateway.internal2",
    ]
    assert "changed=0" in second


def test_a_line_naming_the_gateway_in_another_case_is_removed(tmp_path: Path) -> None:
    # The resolver matches names case-insensitively, so this line wins too
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "10.0.0.9 LOGS.gateway.internal\n"
        f"{PINNED}\n"
        "10.0.0.8\tother Logs.Gateway.Internal # old\n",
        encoding="utf-8",
    )

    _pin(tmp_path, hosts)
    second = _pin(tmp_path, hosts)

    assert hosts.read_text(encoding="utf-8").splitlines() == [PINNED]
    assert "changed=0" in second


def test_a_stale_marked_line_is_replaced_by_the_pin(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "10.0.0.9 logs.gateway.internal # cloudfall logging gateway\n"
        "10.0.0.6 logs.gateway.internal # cloudfall logging gateway\n",
        encoding="utf-8",
    )

    _pin(tmp_path, hosts)

    assert hosts.read_text(encoding="utf-8").splitlines() == [PINNED]
