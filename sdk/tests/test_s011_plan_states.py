"""S-011-2: the plan states each requirement from the project and the observation."""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from examples_project import copy_examples

ROOT = Path(__file__).parents[2]
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
CLOUDFALL = Path(sys.executable).with_name("cloudfall")
NOW = dt.datetime.now(dt.UTC)
FAKE_PLAYBOOK = f"""#!{sys.executable}
'''Stand in for ansible-playbook: any run is recorded, so the test sees host contact.'''
import os
import sys

if sys.argv[1:] == ["--version"]:
    print("ansible-playbook [core 2.21.0]")
    sys.exit(0)
open(os.environ["CLOUDFALL_TEST_RECORD"], "w").close()
"""
OBSERVED = {
    "volume": "observation",
    "port": "observation",
    "certificate": "observation",
    "package": "observation",
    "secret": "project",
    "dns-name": "unobserved",
}


def _project(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    project = copy_examples(tmp_path / "project")
    shutil.copytree(COMPLIANT, project / "tmp" / "observed")
    tools = tmp_path / "tools"
    tools.mkdir()
    playbook = tools / "ansible-playbook"
    playbook.write_text(FAKE_PLAYBOOK, encoding="utf-8")
    playbook.chmod(0o755)
    environment = {
        **os.environ,
        "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
        "CLOUDFALL_TEST_RECORD": str(tmp_path / "record"),
    }
    return project, environment


def _plan(
    project: Path, environment: dict[str, str], *argv: str
) -> list[dict[str, object]]:
    done = subprocess.run(  # noqa: S603 - the installed CLI, fixed arguments
        [str(CLOUDFALL), *argv, "--project", str(project)],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        stdin=subprocess.DEVNULL,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    servers = json.loads(done.stdout)["data"]["servers"]
    assert isinstance(servers, list)
    return servers


def _observation(project: Path, host: str) -> tuple[Path, dict[str, object]]:
    path = project / "tmp" / "observed" / f"{host}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    spec = document["spec"]
    assert isinstance(spec, dict)
    return path, spec


def _edit(project: Path, host: str, change: object) -> None:
    path = project / "tmp" / "observed" / f"{host}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document["spec"])  # type: ignore[operator]
    path.write_text(json.dumps(document), encoding="utf-8")


def _fresh_host(spec: dict[str, object]) -> None:
    """Nothing the stack needs is on the host yet: observed just now."""
    spec["observedAt"] = NOW.isoformat(timespec="seconds").replace("+00:00", "Z")
    spec["volumes"] = {"lvsJson": json.dumps({"report": [{"lv": []}]}), "mounts": {}}
    for item in spec["certificates"]:  # type: ignore[attr-defined]
        item["certificate"] = None
        item["exists"] = False
    spec["packages"] = [
        item
        for item in spec["packages"]  # type: ignore[attr-defined]
        if item["name"] not in {"loki", "grafana", "alloy"}
    ]
    firewall = spec["firewall"]
    assert isinstance(firewall, dict)
    table = json.loads(firewall["managedTableJson"])
    table["nftables"] = [
        item
        for item in table["nftables"]
        if item.get("rule", {}).get("comment") != "operations logging gateway"
    ]
    firewall["managedTableJson"] = json.dumps(table)


def _states(servers: list[dict[str, object]]) -> dict[str, list[tuple[str, ...]]]:
    return {
        str(server["server"]): [
            (str(item["type"]), str(item["name"]), str(item["state"]))
            for item in server["requirements"]  # type: ignore[attr-defined]
        ]
        for server in servers
    }


def test_s011_2_the_plan_lists_each_requirement_with_its_state(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    for host in ("h1", "h2"):
        _edit(project, host, _fresh_host)

    servers = _plan(project, environment, "logging", "deploy")

    assert _states(servers) == {
        "h1": [
            ("volume", "loki", "will-create"),
            ("volume", "prometheus", "will-create"),
            ("port", "logging-gateway", "will-create"),
            ("secret", "grafana-admin-password", "will-create"),
            ("secret", "smtp-password-operations-email", "needs-input"),
            ("certificate", "logging-gateway", "will-create"),
            ("certificate", "logging-collector", "will-create"),
            # No observation reads the hosts file the DNS provider writes
            ("dns-name", "logging-gateway", "unchecked"),
            ("package", "loki", "will-create"),
            ("package", "grafana", "will-create"),
            ("package", "alloy", "will-create"),
        ],
        "h2": [
            ("certificate", "logging-collector", "will-create"),
            ("package", "alloy", "will-create"),
        ],
    }
    for server in servers:
        observation = server["observation"]
        assert isinstance(observation, dict)
        assert observation["stale"] is False
        assert observation["source"].endswith(f"{server['server']}.json")
        for item in server["requirements"]:  # type: ignore[attr-defined]
            assert item["basis"] == OBSERVED[item["type"]]
    # Read only: no playbook ran, nothing was written to the store
    assert not (tmp_path / "record").exists()
    assert not (project / "secrets" / "production" / "logging-stacks").exists()
    assert _plan(project, environment, "requirements", "show") == servers


def _certificate(
    issuer: x509.Name, name: str, usage: x509.ObjectIdentifier, days: int
) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=days))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False
        )
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )


def test_s011_2_states_from_an_old_observation_say_it_is_old(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    # The environment's CA is stored: its key names are all the plan reads
    ca = project / "secrets" / "production" / "pki" / "ca.env"
    ca.parent.mkdir(parents=True)
    ca.write_text("CA_KEY=x\nCA_CERTIFICATE=y\nsops_mac=fake\n", encoding="utf-8")
    project_ca = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Cloudfall"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Cloudfall production CA"),
        ]
    )

    def h1(spec: dict[str, object]) -> None:
        volumes = spec["volumes"]
        assert isinstance(volumes, dict)
        report = json.loads(volumes["lvsJson"])
        for row in report["report"][0]["lv"]:
            if row["lv_name"] == "lv_prometheus":
                row["lv_size"] = str(5 * 1024**3)
        volumes["lvsJson"] = json.dumps(report)
        for item in spec["certificates"]:  # type: ignore[attr-defined]
            if item["name"] == "logging-gateway":
                item["certificate"] = _certificate(
                    project_ca,
                    "logs.example.internal",
                    ExtendedKeyUsageOID.SERVER_AUTH,
                    80,
                )

    def h2(spec: dict[str, object]) -> None:
        for item in spec["certificates"]:  # type: ignore[attr-defined]
            item["certificate"] = _certificate(
                project_ca,
                "h2.example.internal",
                ExtendedKeyUsageOID.CLIENT_AUTH,
                10,
            )

    _edit(project, "h1", h1)
    _edit(project, "h2", h2)

    servers = _plan(project, environment, "logging", "deploy")

    assert _states(servers) == {
        "h1": [
            ("volume", "loki", "met"),
            ("volume", "prometheus", "will-grow"),
            ("port", "logging-gateway", "met"),
            ("secret", "grafana-admin-password", "will-create"),
            ("secret", "smtp-password-operations-email", "needs-input"),
            ("certificate", "logging-gateway", "met"),
            # Another CA signed it: kept as it is, as --yes keeps it
            ("certificate", "logging-collector", "foreign"),
            ("dns-name", "logging-gateway", "unchecked"),
            ("package", "loki", "met"),
            ("package", "grafana", "met"),
            ("package", "alloy", "met"),
        ],
        "h2": [
            ("certificate", "logging-collector", "will-renew"),
            ("package", "alloy", "met"),
        ],
    }
    observed_at = _observation(project, "h1")[1]["observedAt"]
    observation = servers[0]["observation"]
    assert isinstance(observation, dict)
    assert (observation["observed_at"], observation["stale"]) == (observed_at, True)
    assert not (tmp_path / "record").exists()


def test_s011_2_without_an_observation_host_states_stay_unchecked(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    shutil.rmtree(project / "tmp" / "observed")

    servers = _plan(project, environment, "logging", "deploy")

    for server in servers:
        assert server["observation"] is None
        for item in server["requirements"]:  # type: ignore[attr-defined]
            if item["type"] == "secret":
                assert item["basis"] == "project"
                continue
            assert (item["state"], item["basis"]) == ("unchecked", "unobserved")
