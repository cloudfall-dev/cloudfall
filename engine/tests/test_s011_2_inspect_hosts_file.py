"""S-011-2: inspect records the hosts-file lines the DNS provider wrote.

The plan reads them to give the gateway DNS name its state without
contacting a server. The tasks run on the controller against a scratch hosts
file, and their evidence is held to the observed-server schema.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from cloudfall.observation import load_observations

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
TASKS = ROOT / "engine/ansible/roles/cloudfall_inspect/tasks/hosts_file.yml"


def _inspect(tmp_path: Path, hosts: Path) -> dict[str, object]:
    output = tmp_path / "out.json"
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "cloudfall_inspect_snapshot": {"spec": {"server": "h2"}},
                        "cloudfall_inspect_hosts_file": str(hosts),
                    },
                    "tasks": [
                        {"ansible.builtin.include_tasks": str(TASKS)},
                        {
                            "ansible.builtin.copy": {
                                "content": "{{ cloudfall_inspect_snapshot | to_json }}",
                                "dest": str(output),
                            }
                        },
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    subprocess.run(  # noqa: S603 - the venv's ansible-playbook
        [
            str(Path(sys.executable).with_name("ansible-playbook")),
            "--inventory",
            "localhost,",
            "--connection",
            "local",
            str(playbook),
        ],
        capture_output=True,
        check=True,
        timeout=300,
    )
    spec: dict[str, object] = json.loads(output.read_text(encoding="utf-8"))["spec"]
    return spec


def test_s011_2_inspect_records_only_the_lines_the_dns_provider_wrote(
    tmp_path: Path,
) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "127.0.0.1 localhost\n"
        "10.1.1.1 logs.example.internal2\n"
        "203.0.113.11 logs.example.internal # cloudfall logging gateway\n"
        "# 10.9.9.9 old.example.internal # cloudfall logging gateway\n",
        encoding="utf-8",
    )

    evidence = _inspect(tmp_path, hosts)["hostsFile"]

    assert evidence == {
        "path": str(hosts),
        "managedEntries": [
            {"address": "203.0.113.11", "name": "logs.example.internal"}
        ],
    }
    observed = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observed)
    path = observed / "h2.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["spec"]["hostsFile"] = evidence
    path.write_text(json.dumps(document), encoding="utf-8")
    snapshot = load_observations(observed, SCHEMAS).snapshots
    assert any(item.spec.get("hostsFile") == evidence for item in snapshot)


def test_s011_2_an_earlier_unmarked_line_naming_the_gateway_is_recorded(
    tmp_path: Path,
) -> None:
    # The resolver takes the first line naming a host, so the pin below it
    # does not hold, and the plan must not call the name met
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "# 10.0.0.8 logs.gateway.internal\n"
        "10.0.0.9 other logs.gateway.internal\n"
        "10.0.0.5 logs.gateway.internal # cloudfall logging gateway\n",
        encoding="utf-8",
    )

    evidence = _inspect(tmp_path, hosts)["hostsFile"]

    assert evidence == {
        "path": str(hosts),
        "managedEntries": [{"address": "10.0.0.9", "name": "logs.gateway.internal"}],
    }


def test_s011_2_an_earlier_line_naming_the_gateway_in_another_case_is_recorded(
    tmp_path: Path,
) -> None:
    # The resolver matches names case-insensitively
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "10.0.0.9 LOGS.gateway.internal\n"
        "10.0.0.5 logs.gateway.internal # cloudfall logging gateway\n",
        encoding="utf-8",
    )

    evidence = _inspect(tmp_path, hosts)["hostsFile"]

    assert evidence == {
        "path": str(hosts),
        "managedEntries": [{"address": "10.0.0.9", "name": "logs.gateway.internal"}],
    }


def test_s011_2_a_stale_line_below_the_pin_is_recorded(tmp_path: Path) -> None:
    # getaddrinfo returns every line naming the host, so the pin alone does
    # not hold
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "10.0.0.5 logs.gateway.internal # cloudfall logging gateway\n"
        "# 10.0.0.8 logs.gateway.internal\n"
        "10.0.0.9\tother\tLogs.Gateway.Internal # old\n",
        encoding="utf-8",
    )

    evidence = _inspect(tmp_path, hosts)["hostsFile"]

    assert evidence == {
        "path": str(hosts),
        "managedEntries": [{"address": "10.0.0.9", "name": "logs.gateway.internal"}],
    }


def test_s011_2_lines_agreeing_with_the_pin_record_the_pin(tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    hosts.write_text(
        "fd00::5 logs.gateway.internal # cloudfall logging gateway\n"
        "fd00::5\tother LOGS.gateway.internal\n",
        encoding="utf-8",
    )

    evidence = _inspect(tmp_path, hosts)["hostsFile"]

    assert evidence == {
        "path": str(hosts),
        "managedEntries": [{"address": "fd00::5", "name": "logs.gateway.internal"}],
    }


def test_s011_2_inspect_records_no_lines_without_a_hosts_file(
    tmp_path: Path,
) -> None:
    # The provider's lineinfile fails on a missing file, so recording no pins
    # would make the plan promise a pin the deploy cannot write
    assert "hostsFile" not in _inspect(tmp_path, tmp_path / "gone")
