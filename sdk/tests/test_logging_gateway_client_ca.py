"""S-011-10: a hand-provided gateway client CA trusts what deploy signs (#797).

Logging deploy never writes the client CA file of a gateway whose certificate
was provided by hand. When it would sign a collector certificate that file does
not trust, it refuses before any staged file is written or any host changed.
"""

from __future__ import annotations

import datetime as dt
import grp
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest
from cloudfall.domain import ResourceId
from cloudfall.inventory import PlatformInventory
from cloudfall.logging_deploy import (
    ERROR_REQUEST_MISSING,
    LoggingDeployError,
    declared_stack,
    read_requests,
    stack_requirements,
)
from cloudfall.pki import ProjectCa, ca_certificate_command, load_or_create_ca
from cloudfall.requirements import CertificateRequirement, ServerRequirements
from cloudfall.secret_store import SecretStore
from cloudfall.validation import validate_config
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from examples_project import copy_examples
from test_logging_deploy import FAKE_PLAYBOOK as LOGGING_PLAYBOOK
from test_logging_deploy import FAKE_SOPS

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
PRODUCTION = ResourceId("production")
CLOUDFALL = Path(sys.executable).with_name("cloudfall")
ANSIBLE_PLAYBOOK = Path(sys.executable).with_name("ansible-playbook")
SMTP_VALUE = "synthetic-smtp-value"
CLIENT_CA = "/etc/cloudfall/logging/client-ca.crt"
WRAPPER = f"""#!{sys.executable}
'''Run the logging stand-in, then report what the hosts hold by hand.'''
import json
import os
import subprocess
import sys

args = sys.argv[1:]
here = os.path.dirname(os.path.abspath(__file__))
inner = os.path.join(here, "ansible-playbook-logging")
done = subprocess.run([inner, *args], check=False)
if done.returncode != 0:
    sys.exit(done.returncode)
if args and args[-1].endswith("logging-requests.yml"):
    extra = json.loads(args[args.index("--extra-vars") + 1])
    root = extra["cloudfall_logging_request_directory"]
    with open(os.environ["CLOUDFALL_TEST_HELD"], encoding="utf-8") as handle:
        held = json.load(handle)
    for name, fields in held.items():
        path = os.path.join(root, name + ".json")
        with open(path, encoding="utf-8") as handle:
            report = json.load(handle)
        report.update(fields)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(report, handle)
"""


def _store(root: Path) -> SecretStore:
    """Open a store whose stand-in sops keeps values in clear, as FAKE_SOPS does."""

    def decrypt(source: Path) -> str:
        return "".join(
            f"{line}\n"
            for line in source.read_text(encoding="utf-8").splitlines()
            if not line.startswith("sops_")
        )

    def encrypt(_target: Path, plaintext: str) -> str:
        return plaintext + "sops_mac=fake\n"

    return SecretStore(root / "secrets", decrypt=decrypt, encrypt=encrypt)


def _request(common_name: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    request = x509.CertificateSigningRequestBuilder().subject_name(name)
    return (
        request.sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )


class Deploy:
    """The examples project, its project CA, the operator's own CA, and the CLI."""

    def __init__(self, tmp_path: Path) -> None:
        """Copy the examples, install the stand-ins, store the SMTP input."""
        self.tmp_path = tmp_path
        self.project = copy_examples(tmp_path / "project")
        (self.project / ".sops.yaml").write_text(
            "creation_rules:\n"
            "  - path_regex: secrets/.*\\.env$\n"
            "    age: age1example\n",
            encoding="utf-8",
        )
        tools = tmp_path / "tools"
        tools.mkdir()
        for name, script in (
            ("sops", FAKE_SOPS),
            ("ansible-playbook-logging", LOGGING_PLAYBOOK),
            ("ansible-playbook", WRAPPER),
        ):
            (tools / name).write_text(script, encoding="utf-8")
            (tools / name).chmod(0o755)
        self.held = tmp_path / "held.json"
        self.held.write_text("{}", encoding="utf-8")
        self.record = tmp_path / "record.json"
        self.environment = {
            **os.environ,
            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "CLOUDFALL_TEST_SMTP": SMTP_VALUE,
            "CLOUDFALL_TEST_RECORD": str(self.record),
            "CLOUDFALL_TEST_HELD": str(self.held),
        }
        self.now = dt.datetime.now(dt.UTC)
        self.ca, _ = load_or_create_ca(_store(self.project), PRODUCTION, self.now)
        self.own_ca, _ = load_or_create_ca(
            _store(tmp_path / "own-ca"), PRODUCTION, self.now
        )
        inventory = PlatformInventory.from_state(
            validate_config(self.project, SCHEMAS)
        )
        self.inventory = inventory
        self.specs = {
            f"{server.server_id.value}/{item.spec.name.value}": item.spec
            for server in stack_requirements(inventory, declared_stack(inventory))
            for item in server.requirements
            if isinstance(item.spec, CertificateRequirement)
        }
        code, envelope = self.run(
            "secrets",
            "input",
            "smtp-password-operations-email",
            "--owner",
            "operations",
            "--value-from-env",
            "CLOUDFALL_TEST_SMTP",
        )
        assert code == 0, envelope

    def by_hand(self, name: str) -> str:
        """Return a certificate for ``name`` the operator's own CA signed."""
        spec = self.specs[name]
        return self.own_ca.sign(_request(spec.subject_names[0].value), spec, self.now)

    def hold(self, held: dict[str, dict[str, str]]) -> None:
        """Have the hosts report these fields beside their fresh requests."""
        self.held.write_text(json.dumps(held), encoding="utf-8")

    def run(self, *argv: str) -> tuple[int, dict[str, object]]:
        """Run the installed CLI on the project."""
        done = subprocess.run(  # noqa: S603 - the installed CLI, fixed arguments
            [str(CLOUDFALL), *argv, "--project", str(self.project)],
            capture_output=True,
            text=True,
            check=False,
            env=self.environment,
            stdin=subprocess.DEVNULL,
            timeout=300,
        )
        return done.returncode, json.loads(done.stdout)

    def staged(self) -> set[str]:
        """Return each ``server:path`` the logging.yml run was handed."""
        record = json.loads(self.record.read_text(encoding="utf-8"))
        return set(record["files"])


def _fingerprint(ca: ProjectCa) -> str:
    return ca.certificate.fingerprint(hashes.SHA256()).hex(":").upper()


@pytest.mark.parametrize("client_ca", ["another CA", "absent"])
def test_an_untrusting_hand_provided_client_ca_refuses_before_any_change(
    tmp_path: Path, client_ca: str
) -> None:
    deploy = Deploy(tmp_path)
    gateway: dict[str, str] = {"certificate": deploy.by_hand("h1/logging-gateway")}
    if client_ca == "another CA":
        gateway["ca"] = deploy.own_ca.certificate_pem
    deploy.hold({"h1/logging-gateway": gateway})

    code, envelope = deploy.run("logging", "deploy", "--yes")

    assert code == 4, envelope
    error = envelope["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "logging_gateway_client_ca_untrusted"
    message = error["message"]
    assert "h1" in message
    assert CLIENT_CA in message
    assert deploy.ca.certificate.subject.rfc4514_string() in message
    assert _fingerprint(deploy.ca) in message
    assert ca_certificate_command(PRODUCTION) in message
    # logging.yml never ran, so nothing was staged or copied to any host
    assert (tmp_path / "record.json.requests").exists()
    assert not deploy.record.exists()


def test_a_client_ca_bundle_that_holds_the_project_ca_is_kept(
    tmp_path: Path,
) -> None:
    deploy = Deploy(tmp_path)
    bundle = deploy.own_ca.certificate_pem + deploy.ca.certificate_pem
    deploy.hold(
        {
            "h1/logging-gateway": {
                "certificate": deploy.by_hand("h1/logging-gateway"),
                "ca": bundle,
            }
        }
    )

    code, envelope = deploy.run("logging", "deploy", "--yes")

    assert code == 0, envelope
    staged = deploy.staged()
    assert f"h1:{CLIENT_CA}" not in staged
    assert "h1:/etc/cloudfall/logging/server.crt" not in staged
    assert "h2:/etc/cloudfall/logging/client.crt" in staged


def test_hand_provided_collectors_need_no_trust_from_the_client_ca(
    tmp_path: Path,
) -> None:
    deploy = Deploy(tmp_path)
    deploy.hold(
        {
            name: {"certificate": deploy.by_hand(name), "ca": "not the project CA"}
            for name in deploy.specs
        }
    )

    code, envelope = deploy.run("logging", "deploy", "--yes")

    assert code == 0, envelope
    assert not any(path.endswith(".crt") for path in deploy.staged())


def test_a_malformed_client_ca_in_a_report_is_refused(tmp_path: Path) -> None:
    deploy = Deploy(tmp_path)
    gateway = deploy.specs["h1/logging-gateway"]
    servers = (
        ServerRequirements(
            ResourceId("h1"),
            tuple(
                item
                for server in stack_requirements(
                    deploy.inventory, declared_stack(deploy.inventory)
                )
                for item in server.requirements
                if item.spec == gateway
            ),
        ),
    )
    report = tmp_path / "reports" / "h1" / "logging-gateway.json"
    report.parent.mkdir(parents=True)
    report.write_text(
        json.dumps({"request": _request("x"), "certificate": None, "ca": 5}),
        encoding="utf-8",
    )

    with pytest.raises(LoggingDeployError) as caught:
        read_requests(tmp_path / "reports", servers)

    assert caught.value.code == ERROR_REQUEST_MISSING
    assert str(report) in caught.value.message


def test_the_hosts_hand_over_the_ca_file_when_it_exists(tmp_path: Path) -> None:
    host = tmp_path / "host"
    host.mkdir()
    reports = tmp_path / "reports"
    held_ca = host / "client-ca.crt"
    held_ca.write_text("-----BEGIN CERTIFICATE-----\nheld\n", encoding="utf-8")
    inventory = tmp_path / "inventory.json"
    inventory.write_text(
        json.dumps(
            {
                "all": {
                    "children": {
                        "cloudfall_logging_backends": {
                            "hosts": {
                                "h1": {
                                    "ansible_connection": "local",
                                    "ansible_become": False,
                                    "ansible_python_interpreter": sys.executable,
                                    "cloudfall_server_id": "h1",
                                }
                            }
                        },
                        "cloudfall_logging_collectors": {"hosts": {"h1": {}}},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    extra = {
        "cloudfall_logging_key_owner": pwd.getpwuid(os.getuid()).pw_name,
        "cloudfall_logging_key_group": grp.getgrgid(os.getgid()).gr_name,
        "cloudfall_logging_request_directory": str(reports),
        "cloudfall_logging_certificate_requests": {
            "h1": [
                {
                    "name": name,
                    "keyPath": str(host / "keys" / f"{name}.key"),
                    "certificatePath": str(host / f"{name}.crt"),
                    "caPath": str(ca_path),
                    "commonName": "logs.example.internal",
                }
                for name, ca_path in (
                    ("held", held_ca),
                    ("missing", host / "missing-ca.crt"),
                )
            ]
        },
    }

    subprocess.run(  # noqa: S603 - the venv's ansible-playbook
        [
            str(ANSIBLE_PLAYBOOK),
            "--inventory",
            str(inventory),
            "--extra-vars",
            json.dumps(extra),
            "--skip-tags",
            "packages",
            str(ROOT / "engine/ansible/playbooks/logging-requests.yml"),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )

    held = json.loads((reports / "h1" / "held.json").read_text(encoding="utf-8"))
    missing = json.loads((reports / "h1" / "missing.json").read_text(encoding="utf-8"))
    assert held["ca"] == held_ca.read_text(encoding="utf-8")
    assert "ca" not in missing
    assert missing["certificate"] is None
