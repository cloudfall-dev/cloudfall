"""S-011: deploy the LoggingStack with what Cloudfall provides for it."""

from __future__ import annotations

import datetime as dt
import grp
import hashlib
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
    HeldCertificate,
    LoggingDeployError,
    certificate_files,
    declared_stack,
    read_requests,
    stack_requirements,
)
from cloudfall.pki import CertificateState, load_or_create_ca
from cloudfall.requirements import CertificateRequirement
from cloudfall.secret_store import SecretStore
from cloudfall.validation import validate_config
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from examples_project import copy_examples, without_telemetry

ROOT = Path(__file__).parents[2]
EXAMPLES = ROOT / "config" / "examples"
SCHEMAS = ROOT / "config" / "schemas" / "v1"
PRODUCTION = ResourceId("production")
CLOUDFALL = Path(sys.executable).with_name("cloudfall")
ANSIBLE_PLAYBOOK = Path(sys.executable).with_name("ansible-playbook")
ROLES = ROOT / "engine/ansible/roles"
DELIVER = {
    "ansible.builtin.include_role": {
        "name": "cloudfall_logging_common",
        "tasks_from": "deliver",
    },
    "vars": {"cloudfall_logging_common_role": "backend"},
}
SMTP_VALUE = "synthetic-smtp-value"
FAKE_SOPS = f"""#!{sys.executable}
'''Stand in for sops: "encrypts" by appending sops metadata, values stay in clear.'''
import sys

args = sys.argv[1:]
if args[0] == "--decrypt":
    with open(args[1], encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    kept = [line for line in lines if not line.startswith("sops_")]
    sys.stdout.write("".join(f"{{line}}\\n" for line in kept))
elif args[0] == "--encrypt":
    sys.stdout.write(sys.stdin.read() + "sops_mac=fake\\n")
else:
    sys.exit(f"unexpected sops call: {{args}}")
"""
FAKE_PLAYBOOK = f"""#!{sys.executable}
'''Stand in for ansible-playbook.

logging-requests.yml: answer each certificate request with a fresh CSR, as a
host would. logging.yml: record each staged file as the run sees it.
'''
import json
import os
import sys

args = sys.argv[1:]
if args == ["--version"]:
    print("ansible-playbook [core 2.21.0]")
    sys.exit(0)
extra = json.loads(args[args.index("--extra-vars") + 1])
if args[-1].endswith("logging-volumes.yml"):
    open(os.environ["CLOUDFALL_TEST_RECORD"] + ".volumes", "w").close()
    root = extra["cloudfall_volume_report_directory"]
    for server, items in extra["cloudfall_volume_requests"].items():
        def report(rows):
            return json.dumps({{"report": [rows]}})
        pvs = [
            {{"pv_name": device, "vg_name": "vg_data", "pv_free": str(100 * 1024**3)}}
            for device in ("/dev/nvme0n1p5", "/dev/nvme1n1p5")
        ]
        group = os.environ.get("CLOUDFALL_TEST_VG", "vg_data")
        content = {{
            "vgs": report({{"vg": [{{"vg_name": group}}]}}),
            "pvs": report({{"pv": pvs}}),
            "lvs": report({{"lv": []}}),
            "filesystems": {{item["logicalVolume"]: None for item in items}},
            "paths": {{
                item["path"]: {{"mountedFrom": None, "empty": True}} for item in items
            }},
            # Kernel names resolve to themselves, as realpath prints them
            "devices": {{
                path: {{"device": path, "error": None}}
                for path in [pv["pv_name"] for pv in pvs]
                + [path for item in items for path in item["physicalVolumes"]]
            }},
        }}
        # A host's report with fields it garbled, as JSON by field name
        garbled = os.environ.get("CLOUDFALL_TEST_VOLUME_FIELDS", "{{}}")
        content.update(json.loads(garbled))
        with open(os.path.join(root, server + ".json"), "w") as out:
            json.dump(content, out)
    sys.exit(0)
if args[-1].endswith("logging-requests.yml"):
    open(os.environ["CLOUDFALL_TEST_RECORD"] + ".requests", "w").close()
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    root = extra["cloudfall_logging_request_directory"]
    for server, requests in extra["cloudfall_logging_certificate_requests"].items():
        os.makedirs(os.path.join(root, server), exist_ok=True)
        for item in requests:
            key = ec.generate_private_key(ec.SECP256R1())
            common = x509.NameAttribute(NameOID.COMMON_NAME, item["commonName"])
            name = x509.Name([common])
            csr = x509.CertificateSigningRequestBuilder().subject_name(name).sign(
                key, hashes.SHA256()
            )
            report = {{
                "request": csr.public_bytes(serialization.Encoding.PEM).decode(),
                "certificate": None,
            }}
            with open(os.path.join(root, server, item["name"] + ".json"), "w") as out:
                json.dump(report, out)
    sys.exit(0)
seen = {{}}
for server, files in extra.get("cloudfall_logging_delivered_files", {{}}).items():
    for item in files:
        with open(item["source"], encoding="utf-8") as handle:
            seen[server + ":" + item["path"]] = {{
                **item,
                "value": handle.read(),
                "staged_mode": oct(os.stat(item["source"]).st_mode & 0o777),
            }}
with open(os.environ["CLOUDFALL_TEST_RECORD"], "w", encoding="utf-8") as handle:
    json.dump(
        {{
            "playbook": args[-1],
            "files": seen,
            "volumes": extra.get("cloudfall_volume_actions", {{}}),
        }},
        handle,
    )
"""


def _tools(tmp_path: Path) -> Path:
    tools = tmp_path / "tools"
    tools.mkdir()
    for name, script in (("sops", FAKE_SOPS), ("ansible-playbook", FAKE_PLAYBOOK)):
        path = tools / name
        path.write_text(script, encoding="utf-8")
        path.chmod(0o755)
    return tools


def _project(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    project = tmp_path / "project"
    copy_examples(project)
    (project / ".sops.yaml").write_text(
        "creation_rules:\n  - path_regex: secrets/.*\\.env$\n    age: age1example\n",
        encoding="utf-8",
    )
    environment = {
        **os.environ,
        "PATH": f"{_tools(tmp_path)}{os.pathsep}{os.environ['PATH']}",
        "CLOUDFALL_TEST_SMTP": SMTP_VALUE,
        "CLOUDFALL_TEST_RECORD": str(tmp_path / "record.json"),
    }
    return project, environment


def _cloudfall(
    project: Path, environment: dict[str, str], *argv: str
) -> tuple[int, dict[str, object]]:
    done = subprocess.run(  # noqa: S603 - the installed CLI, fixed arguments
        [str(CLOUDFALL), *argv, "--project", str(project)],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        stdin=subprocess.DEVNULL,
        timeout=300,
    )
    assert SMTP_VALUE not in done.stdout + done.stderr
    return done.returncode, json.loads(done.stdout)


def _data(envelope: dict[str, object]) -> dict[str, object]:
    data = envelope["data"]
    assert isinstance(data, dict)
    return data


def _single_host_project(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """Cut the examples to h1 as backend and only collector, migration ``none``.

    The example application's telemetry needs its server h2 collected, so it goes too.
    """
    project, environment = _project(tmp_path)
    without_telemetry(project)
    stack = project / "logging-stacks" / "operations.yaml"
    lines = stack.read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [line for line in lines if line.strip() != "- h2"]
    assert len(lines) - len(kept) == 2
    text = "".join(kept)
    legacy = "  migration:\n    mode: parallel\n    preserveLegacyAgents: true\n"
    assert legacy in text
    stack.write_text(
        text.replace(legacy, "  migration:\n    mode: none\n"), encoding="utf-8"
    )
    return project, environment


def test_s011_1_a_single_host_stack_with_a_pool_validates(tmp_path: Path) -> None:
    project, environment = _single_host_project(tmp_path)

    code, envelope = _cloudfall(project, environment, "config", "validate")

    assert code == 0, envelope
    assert _data(envelope)["status"] == "ok"


def test_s011_2_the_plan_lists_each_requirement_with_its_state(
    tmp_path: Path,
) -> None:
    project, environment = _single_host_project(tmp_path)

    code, envelope = _cloudfall(project, environment, "logging", "deploy")

    assert code == 0, envelope
    servers = _data(envelope)["servers"]
    assert isinstance(servers, list)
    assert [server["server"] for server in servers] == ["h1"]
    requirements = servers[0]["requirements"]
    assert {item["type"] for item in requirements} == {
        "volume",
        "secret",
        "certificate",
        "dns-name",
        "package",
    }
    assert all(item["name"] and item["state"] for item in requirements)
    states = {
        item["name"]: item["state"]
        for item in requirements
        if item["type"] == "secret"
    }
    assert states == {
        "grafana-admin-password": "will-create",
        "smtp-password-operations-email": "needs-input",
    }


def test_s011_3_the_plan_off_a_terminal_names_the_input_and_its_command(
    tmp_path: Path,
) -> None:
    project, environment = _single_host_project(tmp_path)

    code, envelope = _cloudfall(project, environment, "logging", "deploy", "--yes")

    assert code == 4
    error = envelope["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "INPUT_REQUIRED"
    assert error["context"]["missing"] == ["smtp-password-operations-email"]
    assert "cloudfall secrets input" in error["suggestion"]
    assert not (project / "secrets" / "production" / "logging-stacks").exists()
    assert not (tmp_path / "record.json").exists()


def test_the_plan_names_what_it_would_generate_and_what_is_missing(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)

    code, envelope = _cloudfall(project, environment, "logging", "deploy")

    assert code == 0
    data = _data(envelope)
    assert data["status"] == "plan"
    assert data["logging_stack"] == "operations"
    assert "first generate grafana-admin-password" in str(data["would_run"])
    missing = data["missing"]
    assert isinstance(missing, list)
    assert [item["name"] for item in missing] == ["smtp-password-operations-email"]
    assert data["channels"] == []
    assert not (project / "secrets" / "production" / "logging-stacks").exists()
    assert not (tmp_path / "record.json").exists()


def test_a_missing_input_stops_the_deploy_before_anything_changes(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)

    code, envelope = _cloudfall(project, environment, "logging", "deploy", "--yes")

    assert code == 4
    error = envelope["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "INPUT_REQUIRED"
    assert error["context"]["missing"] == ["smtp-password-operations-email"]
    assert not (project / "secrets" / "production" / "logging-stacks").exists()
    assert not (tmp_path / "record.json").exists()


_CHANNEL = """---
apiVersion: cloudfall/v1
kind: AlertChannel
metadata:
  id: operations
  description: The operators' chat
spec:
  telegram:
    chatId: "-100123"
"""


def _add_channel_receiver(project: Path) -> None:
    (project / "alert-channels").mkdir()
    (project / "alert-channels" / "operations.yaml").write_text(
        _CHANNEL, encoding="utf-8"
    )
    stack = project / "logging-stacks" / "operations.yaml"
    text = stack.read_text(encoding="utf-8")
    old = "    receivers:\n"
    assert old in text
    stack.write_text(
        text.replace(old, old + "      - id: chat\n        channel: operations\n"),
        encoding="utf-8",
    )


def _tree(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


@pytest.mark.parametrize("smtp_stored", [False, True])
def test_a_missing_channel_token_refuses_before_any_secret_is_generated(
    tmp_path: Path,
    smtp_stored: bool,  # noqa: FBT001 - a parametrized precondition
) -> None:
    # 289: --yes generated grafana-admin-password, ran the volume facts, and
    # only then refused on the channel token, naming it alone
    project, environment = _project(tmp_path)
    _add_channel_receiver(project)
    if smtp_stored:
        code, _ = _cloudfall(
            project,
            environment,
            "secrets",
            "input",
            "smtp-password-operations-email",
            "--owner",
            "operations",
            "--value-from-env",
            "CLOUDFALL_TEST_SMTP",
        )
        assert code == 0
    secrets = project / "secrets"
    before = _tree(secrets)

    code, envelope = _cloudfall(project, environment, "logging", "deploy")
    assert code == 0
    planned = _data(envelope)["missing"]
    assert isinstance(planned, list)
    assert "first generate grafana-admin-password" in str(
        _data(envelope)["would_run"]
    )

    code, envelope = _cloudfall(project, environment, "logging", "deploy", "--yes")

    assert code == 4
    error = envelope["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "INPUT_REQUIRED"
    expected = ["telegram-bot-token of operations"]
    if not smtp_stored:
        expected.insert(0, "smtp-password-operations-email")
    assert error["context"]["missing"] == expected
    assert error["context"]["missing"] == [item["name"] for item in planned]
    assert _tree(secrets) == before
    assert not (tmp_path / "record.json.volumes").exists()
    assert not (tmp_path / "record.json.requests").exists()
    assert not (tmp_path / "record.json").exists()


def test_s011_3_off_a_terminal_the_refusal_names_each_input_and_its_command(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    _add_channel_receiver(project)
    expected = [
        {
            "name": "smtp-password-operations-email",
            "command": (
                "cloudfall secrets input smtp-password-operations-email "
                "--owner LoggingStack/operations"
            ),
        },
        {
            "name": "telegram-bot-token of operations",
            "command": (
                "cloudfall secrets input telegram-bot-token "
                "--owner AlertChannel/operations"
            ),
        },
    ]

    code, envelope = _cloudfall(project, environment, "logging", "deploy", "--yes")

    assert code == 4
    error = envelope["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "INPUT_REQUIRED"
    assert error["context"]["missing"] == [item["name"] for item in expected]
    assert error["context"]["inputs"] == expected
    # Each command is the CLI's own spelling: run as named, it supplies the input
    for item in expected:
        program, *argv = item["command"].split()
        assert program == "cloudfall"
        code, _ = _cloudfall(
            project,
            environment,
            *argv,
            "--value-from-env",
            "CLOUDFALL_TEST_SMTP",
        )
        assert code == 0
    code, envelope = _cloudfall(project, environment, "logging", "deploy")
    assert _data(envelope)["missing"] == []


# proves: S-011-4
def test_the_deploy_generates_stages_and_removes_each_secret(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    code, _ = _cloudfall(
        project,
        environment,
        "secrets",
        "input",
        "smtp-password-operations-email",
        "--owner",
        "operations",
        "--value-from-env",
        "CLOUDFALL_TEST_SMTP",
    )
    assert code == 0

    code, envelope = _cloudfall(project, environment, "logging", "deploy", "--yes")

    assert code == 0, envelope
    data = _data(envelope)
    generated = data["generated"]
    assert isinstance(generated, list)
    assert [item["key"] for item in generated] == ["GRAFANA_ADMIN_PASSWORD"]
    record = json.loads((tmp_path / "record.json").read_text(encoding="utf-8"))
    assert record["playbook"].endswith("logging.yml")
    files = record["files"]
    secrets_dir = "/etc/cloudfall/logging/"
    assert set(files) == {
        f"h1:{secrets_dir}grafana-admin-password",
        f"h1:{secrets_dir}smtp-password",
        f"h1:{secrets_dir}server.crt",
        f"h1:{secrets_dir}client-ca.crt",
        f"h1:{secrets_dir}client.crt",
        f"h1:{secrets_dir}ca.crt",
        f"h2:{secrets_dir}client.crt",
        f"h2:{secrets_dir}ca.crt",
    }
    smtp = files[f"h1:{secrets_dir}smtp-password"]
    assert (smtp["value"], smtp["mode"], smtp["force"], smtp["role"]) == (
        SMTP_VALUE,
        "0600",
        False,
        "backend",
    )
    grafana = files[f"h1:{secrets_dir}grafana-admin-password"]
    assert len(grafana["value"]) == 43
    gateway = files[f"h1:{secrets_dir}server.crt"]
    assert (gateway["role"], gateway["mode"], gateway["force"]) == (
        "backend",
        "0644",
        True,
    )
    assert files[f"h2:{secrets_dir}client.crt"]["role"] == "collector"
    ca = files[f"h2:{secrets_dir}ca.crt"]["value"]
    assert files[f"h1:{secrets_dir}client-ca.crt"]["value"] == ca
    certificate = x509.load_pem_x509_certificate(gateway["value"].encode())
    certificate.verify_directly_issued_by(x509.load_pem_x509_certificate(ca.encode()))
    assert all(item["staged_mode"] == "0o600" for item in files.values())
    assert all(not Path(item["source"]).exists() for item in files.values())
    assert data["ca_created"] is True
    volumes = record["volumes"]["h1"]
    assert [(item["logicalVolume"], item["action"]) for item in volumes] == [
        ("lv_loki", "create"),
        ("lv_prometheus", "create"),
    ]
    planned = data["volumes"]
    assert isinstance(planned, list)
    assert [item["logical_volume"] for item in planned] == [
        "lv_loki",
        "lv_prometheus",
    ]
    states = data["certificates"]
    assert isinstance(states, list)
    assert {(item["server"], item["name"], item["state"]) for item in states} == {
        ("h1", "logging-gateway", "will-create"),
        ("h1", "logging-collector", "will-create"),
        ("h2", "logging-collector", "will-create"),
    }
    delivered = data["delivered"]
    assert isinstance(delivered, list)
    assert len(delivered) == len(files)
    assert grafana["value"] not in json.dumps(envelope)
    assert "PRIVATE KEY" not in json.dumps(envelope)


def test_s011_9_secret_values_stay_in_the_store(tmp_path: Path) -> None:
    project, environment = _project(tmp_path)
    code, typed = _cloudfall(
        project,
        environment,
        "secrets",
        "input",
        "smtp-password-operations-email",
        "--owner",
        "operations",
        "--value-from-env",
        "CLOUDFALL_TEST_SMTP",
    )
    assert code == 0

    code, envelope = _cloudfall(project, environment, "logging", "deploy", "--yes")

    assert code == 0, envelope
    stored = (
        project / "secrets" / "production" / "logging-stacks" / "operations.env"
    ).read_text(encoding="utf-8")
    grafana = next(
        line.removeprefix("GRAFANA_ADMIN_PASSWORD=")
        for line in stored.splitlines()
        if line.startswith("GRAFANA_ADMIN_PASSWORD=")
    )
    answers = json.dumps(typed) + json.dumps(envelope)
    assert grafana not in answers
    # The rendered inventory, any record and every other project file
    assert (project / "tmp" / "ansible-inventory.json").is_file()
    for path in project.rglob("*"):
        if path.is_file() and "secrets" not in path.relative_to(project).parts:
            content = path.read_bytes()
            assert grafana.encode() not in content, path
            assert SMTP_VALUE.encode() not in content, path
    generated = _data(envelope)["generated"]
    assert isinstance(generated, list)
    assert generated[0]["reference"]["key"] == "GRAFANA_ADMIN_PASSWORD"
    assert generated[0]["sha256"] == hashlib.sha256(grafana.encode()).hexdigest()
    written = _data(typed)["written"]
    assert isinstance(written, list)
    assert written[0]["sha256"] == hashlib.sha256(SMTP_VALUE.encode()).hexdigest()
    delivered = _data(envelope)["delivered"]
    assert isinstance(delivered, list)
    assert all(len(str(item["sha256"])) == 64 for item in delivered)


def test_s011_10_a_hand_provided_certificate_is_kept(tmp_path: Path) -> None:
    project, _ = _project(tmp_path)
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    servers = stack_requirements(inventory, declared_stack(inventory))
    now = dt.datetime.now(dt.UTC)
    ca, _ = load_or_create_ca(_store(tmp_path / "project-ca"), PRODUCTION, now)
    own_ca, _ = load_or_create_ca(_store(tmp_path / "own-ca"), PRODUCTION, now)
    certificates = [
        (server.server_id.value, item.spec)
        for server in servers
        for item in server.requirements
        if isinstance(item.spec, CertificateRequirement)
    ]
    assert certificates
    held = {}
    for index, (server, spec) in enumerate(certificates):
        # The operator's own PKI, or one the project CA signed earlier
        signer = own_ca if index % 2 == 0 else ca
        request = _request(spec.subject_names[0].value)
        held[(server, spec.name.value)] = HeldCertificate(
            request, signer.sign(request, spec, now)
        )

    files, outcomes = certificate_files(servers, held, ca, now)

    assert files == []
    assert {item.state for item in outcomes} == {
        CertificateState.FOREIGN,
        CertificateState.MET,
    }


@pytest.mark.parametrize("report", ["[]", '"x"', "null", "not json"])
def test_a_signing_request_report_that_is_not_an_object_is_refused(
    tmp_path: Path, report: str
) -> None:
    project, _ = _project(tmp_path)
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    servers = stack_requirements(inventory, declared_stack(inventory))
    directory = tmp_path / "requests"
    for server in servers:
        for item in server.requirements:
            if isinstance(item.spec, CertificateRequirement):
                name = f"{item.spec.name.value}.json"
                source = directory / server.server_id.value / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text(report, encoding="utf-8")

    with pytest.raises(LoggingDeployError) as refused:
        read_requests(directory, servers)

    assert refused.value.code == ERROR_REQUEST_MISSING
    assert refused.value.message.endswith("is not a signing request report")


@pytest.mark.parametrize(
    "report",
    [b"\xff{}", b'{"request": ' + b"1" * 5000 + b"}", b"[" * 100_000],
    ids=["not utf-8", "long integer", "deep nesting"],
)
def test_a_signing_request_report_that_cannot_be_parsed_is_refused(
    tmp_path: Path, report: bytes
) -> None:
    project, _ = _project(tmp_path)
    inventory = PlatformInventory.from_state(validate_config(project, SCHEMAS))
    servers = stack_requirements(inventory, declared_stack(inventory))
    directory = tmp_path / "requests"
    for server in servers:
        for item in server.requirements:
            if isinstance(item.spec, CertificateRequirement):
                name = f"{item.spec.name.value}.json"
                source = directory / server.server_id.value / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(report)

    with pytest.raises(LoggingDeployError) as refused:
        read_requests(directory, servers)

    assert refused.value.code == ERROR_REQUEST_MISSING
    assert refused.value.message.endswith("is not a signing request report")


def _store(root: Path) -> SecretStore:
    """Open a store whose stand-in sops keeps values in clear."""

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


# proves: S-011-5, S-011-9, S-011-10
def test_the_role_delivers_a_missing_file_and_keeps_an_existing_one(
    tmp_path: Path,
) -> None:
    host = tmp_path / "host"
    (host / "kept").mkdir(parents=True)
    (host / "kept" / "secret").write_text("by hand", encoding="utf-8")
    sources = {}
    for name in ("kept", "fresh"):
        source = tmp_path / f"source-{name}"
        source.write_text(f"from cloudfall {name}", encoding="utf-8")
        source.chmod(0o600)
        sources[name] = source
    files = [
        {
            "role": "backend",
            "path": str(host / name / "secret"),
            "source": str(sources[name]),
            "mode": "0600",
            "force": False,
        }
        for name in ("kept", "fresh")
    ]
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "cloudfall_server_id": "h1",
                        "cloudfall_logging_delivered_files": {"h1": files},
                        "cloudfall_logging_common_file_owner": pwd.getpwuid(
                            os.getuid()
                        ).pw_name,
                        "cloudfall_logging_common_file_group": grp.getgrgid(
                            os.getgid()
                        ).gr_name,
                    },
                    "tasks": [DELIVER],
                }
            ]
        ),
        encoding="utf-8",
    )

    def run() -> str:
        done = subprocess.run(  # noqa: S603 - the venv's ansible-playbook
            [
                str(ANSIBLE_PLAYBOOK),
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
            env={**os.environ, "ANSIBLE_ROLES_PATH": str(ROLES)},
        )
        return done.stdout

    first = run()
    second = run()

    assert (host / "kept" / "secret").read_text(encoding="utf-8") == "by hand"
    fresh = host / "fresh" / "secret"
    assert fresh.read_text(encoding="utf-8") == "from cloudfall fresh"
    assert fresh.stat().st_mode & 0o777 == 0o600
    assert "from cloudfall" not in first
    assert "changed=0" not in first
    assert "changed=0" in second


def test_the_role_replaces_a_certificate_signed_in_this_run(tmp_path: Path) -> None:
    held = tmp_path / "host" / "server.crt"
    held.parent.mkdir()
    held.write_text("old certificate", encoding="utf-8")
    source = tmp_path / "signed"
    source.write_text("new certificate", encoding="utf-8")
    source.chmod(0o600)
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "cloudfall_server_id": "h1",
                        "cloudfall_logging_delivered_files": {
                            "h1": [
                                {
                                    "role": "backend",
                                    "path": str(held),
                                    "source": str(source),
                                    "mode": "0644",
                                    "force": True,
                                },
                                {
                                    "role": "collector",
                                    "path": str(tmp_path / "host" / "other.crt"),
                                    "source": str(source),
                                    "mode": "0644",
                                    "force": True,
                                },
                            ]
                        },
                        "cloudfall_logging_common_file_owner": pwd.getpwuid(
                            os.getuid()
                        ).pw_name,
                        "cloudfall_logging_common_file_group": grp.getgrgid(
                            os.getgid()
                        ).gr_name,
                    },
                    "tasks": [DELIVER],
                }
            ]
        ),
        encoding="utf-8",
    )

    subprocess.run(  # noqa: S603 - the venv's ansible-playbook
        [
            str(ANSIBLE_PLAYBOOK),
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
        env={**os.environ, "ANSIBLE_ROLES_PATH": str(ROLES)},
    )

    assert held.read_text(encoding="utf-8") == "new certificate"
    assert held.stat().st_mode & 0o777 == 0o644
    assert not (tmp_path / "host" / "other.crt").exists()


# proves: S-011-6, S-011-10
def test_hosts_make_their_own_keys_and_hand_over_requests_only(
    tmp_path: Path,
) -> None:
    host = tmp_path / "host"
    host.mkdir()
    reports = tmp_path / "reports"
    held_key = host / "held.key"
    key = ec.generate_private_key(ec.SECP256R1())
    held_key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    held_key.chmod(0o600)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "held")])
    now = dt.datetime.now(dt.UTC)
    held_certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    (host / "held.crt").write_bytes(
        held_certificate.public_bytes(serialization.Encoding.PEM)
    )
    before = held_key.read_bytes()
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
                    "name": "fresh",
                    "keyPath": str(host / "keys" / "fresh.key"),
                    "certificatePath": str(host / "fresh.crt"),
                    "commonName": "logs.example.internal",
                },
                {
                    "name": "held",
                    "keyPath": str(held_key),
                    "certificatePath": str(host / "held.crt"),
                    "commonName": "held",
                },
            ]
        },
    }
    done = subprocess.run(  # noqa: S603 - the venv's ansible-playbook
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

    fresh_key = host / "keys" / "fresh.key"
    assert fresh_key.stat().st_mode & 0o777 == 0o600
    assert held_key.read_bytes() == before
    fresh = json.loads((reports / "h1" / "fresh.json").read_text(encoding="utf-8"))
    held = json.loads((reports / "h1" / "held.json").read_text(encoding="utf-8"))
    request = x509.load_pem_x509_csr(fresh["request"].encode())
    assert request.is_signature_valid
    assert fresh["certificate"] is None
    assert held["certificate"].startswith("-----BEGIN CERTIFICATE-----")
    reported = "".join(
        path.read_text(encoding="utf-8") for path in (reports / "h1").iterdir()
    )
    assert "PRIVATE KEY" not in reported + done.stdout


def test_a_refused_volume_stops_the_deploy_before_any_host_change(
    tmp_path: Path,
) -> None:
    project, environment = _project(tmp_path)
    environment["CLOUDFALL_TEST_VG"] = "vg_other"
    code, _ = _cloudfall(
        project,
        environment,
        "secrets",
        "input",
        "smtp-password-operations-email",
        "--owner",
        "operations",
        "--value-from-env",
        "CLOUDFALL_TEST_SMTP",
    )
    assert code == 0

    code, envelope = _cloudfall(project, environment, "logging", "deploy", "--yes")

    assert code == 4
    error = envelope["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "volume_refused"
    assert error["context"]["server"] == "h1"
    assert error["context"]["pool"] == "data"
    assert "vg_data does not exist" in error["context"]["reason"]
    assert not (tmp_path / "record.json.requests").exists()
    assert not (tmp_path / "record.json").exists()


@pytest.mark.parametrize(
    "fields",
    [{"vgs": "not json"}, {"vgs": "[]"}, {"lvs": '{"lv": []}'}],
    ids=["not json", "not an object", "no report"],
)
def test_a_malformed_volume_report_ends_the_deploy_with_its_own_error(
    tmp_path: Path, fields: dict[str, str]
) -> None:
    """#889: a field the host garbled is refused, naming the server and file."""
    project, environment = _project(tmp_path)
    environment["CLOUDFALL_TEST_VOLUME_FIELDS"] = json.dumps(fields)
    code, _ = _cloudfall(
        project,
        environment,
        "secrets",
        "input",
        "smtp-password-operations-email",
        "--owner",
        "operations",
        "--value-from-env",
        "CLOUDFALL_TEST_SMTP",
    )
    assert code == 0

    code, envelope = _cloudfall(project, environment, "logging", "deploy", "--yes")

    assert code == 4
    error = envelope["error"]
    assert isinstance(error, dict)
    assert error["context"]["code"] == "volume_refused"
    assert error["context"]["server"] == "h1"
    assert "h1.json is not a volume report" in error["context"]["reason"]
    (text,) = fields.values()
    assert text not in f"{error['message']} {error['context']['reason']}"
    assert not (tmp_path / "record.json.requests").exists()
    assert not (tmp_path / "record.json").exists()
