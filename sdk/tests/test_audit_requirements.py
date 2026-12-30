"""S-011-7: audit reports drift when what a requirement provided goes away."""

from __future__ import annotations

import datetime as dt
import json
import shutil
import subprocess
import sys
from pathlib import Path

from cloudfall.audit import AuditCheck, AuditStatus, audit_inventory
from cloudfall.inventory import PlatformInventory
from cloudfall.observation import load_observations
from cloudfall.validation import validate_config
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).parents[2]
SCHEMAS = ROOT / "config" / "schemas" / "v1"
EXAMPLES = ROOT / "config" / "examples"
COMPLIANT = ROOT / "config" / "tests" / "observed" / "compliant"
OBSERVED_AT = dt.datetime(2026, 7, 15, 10, 0, tzinfo=dt.UTC)


def _observations(tmp_path: Path) -> Path:
    observations = tmp_path / "observed"
    shutil.copytree(COMPLIANT, observations)
    return observations


def _edit(observations: Path, host: str) -> tuple[Path, dict[str, object]]:
    path = observations / f"{host}.json"
    return path, json.loads(path.read_text(encoding="utf-8"))


def _check(observations: Path, host: str, name: str) -> AuditCheck:
    inventory = PlatformInventory.from_state(validate_config(EXAMPLES, SCHEMAS))
    report = audit_inventory(inventory, load_observations(observations, SCHEMAS))
    server = next(item for item in report.servers if item.server_id == host)
    return next(check for check in server.checks if check.check == name)


def _certificate(name: str, not_after: dt.datetime) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(OBSERVED_AT - dt.timedelta(days=60))
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False
        )
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )


def _replace_certificate(
    observations: Path, host: str, name: str, certificate: str | None
) -> None:
    path, document = _edit(observations, host)
    spec = document["spec"]
    assert isinstance(spec, dict)
    for item in spec["certificates"]:
        if item["name"] == name:
            item["certificate"] = certificate
            item["exists"] = certificate is not None
    path.write_text(json.dumps(document), encoding="utf-8")


def test_the_compliant_fixture_passes_every_requirement_check() -> None:
    gateway = _check(COMPLIANT, "h1", "certificate.logging-gateway")
    collector = _check(COMPLIANT, "h2", "certificate.logging-collector")
    firewall = _check(COMPLIANT, "h1", "firewall.allowedInbound")

    assert {gateway.status, collector.status, firewall.status} == {
        AuditStatus.COMPLIANT
    }


# proves: S-011-7
def test_a_removed_gateway_rule_is_drift(tmp_path: Path) -> None:
    observations = _observations(tmp_path)
    path, document = _edit(observations, "h1")
    spec = document["spec"]
    assert isinstance(spec, dict)
    table = json.loads(spec["firewall"]["managedTableJson"])
    table["nftables"] = [
        item
        for item in table["nftables"]
        if item.get("rule", {}).get("comment") != "operations logging gateway"
    ]
    spec["firewall"]["managedTableJson"] = json.dumps(table)
    path.write_text(json.dumps(document), encoding="utf-8")

    check = _check(observations, "h1", "firewall.allowedInbound")

    assert check.status is AuditStatus.DRIFT
    assert any("3101" in str(rule) for rule in check.desired)  # type: ignore[attr-defined]


# proves: S-011-7
def test_a_certificate_within_30_days_of_expiry_is_drift(tmp_path: Path) -> None:
    observations = _observations(tmp_path)
    _replace_certificate(
        observations,
        "h1",
        "logging-gateway",
        _certificate(
            "logs.example.internal", OBSERVED_AT + dt.timedelta(days=29)
        ),
    )

    check = _check(observations, "h1", "certificate.logging-gateway")

    assert check.status is AuditStatus.DRIFT
    assert check.observed["names"] == ["logs.example.internal"]  # type: ignore[index]


def test_a_certificate_for_other_names_is_drift(tmp_path: Path) -> None:
    observations = _observations(tmp_path)
    _replace_certificate(
        observations,
        "h2",
        "logging-collector",
        _certificate("old.example.internal", OBSERVED_AT + dt.timedelta(days=80)),
    )

    check = _check(observations, "h2", "certificate.logging-collector")

    assert check.status is AuditStatus.DRIFT


def test_a_missing_certificate_is_drift(tmp_path: Path) -> None:
    observations = _observations(tmp_path)
    _replace_certificate(observations, "h2", "logging-collector", None)

    check = _check(observations, "h2", "certificate.logging-collector")

    assert check.status is AuditStatus.DRIFT
    assert check.observed == {"present": False}


def test_an_observation_without_certificate_evidence_is_unknown(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    path, document = _edit(observations, "h2")
    spec = document["spec"]
    assert isinstance(spec, dict)
    del spec["certificates"]
    path.write_text(json.dumps(document), encoding="utf-8")

    check = _check(observations, "h2", "certificate.logging-collector")

    assert check.status is AuditStatus.UNKNOWN


def test_inspect_reads_each_named_certificate_and_marks_a_missing_one(
    tmp_path: Path,
) -> None:
    held = tmp_path / "held.crt"
    held.write_text(_certificate("h1.example.internal", OBSERVED_AT), encoding="utf-8")
    output = tmp_path / "out.json"
    tasks = ROOT / "engine/ansible/roles/cloudfall_inspect/tasks/certificates.yml"
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "cloudfall_inspect_snapshot": {"spec": {"server": "h1"}},
                        "cloudfall_inspect_certificates": [
                            {"name": "held", "path": str(held)},
                            {"name": "gone", "path": str(tmp_path / "gone.crt")},
                        ],
                    },
                    "tasks": [
                        {"ansible.builtin.include_tasks": str(tasks)},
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

    evidence = json.loads(output.read_text(encoding="utf-8"))["spec"]["certificates"]
    assert [(item["name"], item["exists"]) for item in evidence] == [
        ("held", True),
        ("gone", False),
    ]
    assert evidence[0]["certificate"] == held.read_text(encoding="utf-8")
    assert evidence[1]["certificate"] is None


# Chain to the CA file that should trust each certificate (#798)

FIXTURE_CA_PATHS = {
    "logging-gateway": "/etc/cloudfall/logging/client-ca.crt",
    "logging-collector": "/etc/cloudfall/logging/ca.crt",
}


def _ca(name: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(OBSERVED_AT - dt.timedelta(days=60))
        .not_valid_after(OBSERVED_AT + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def _pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def _signed_by(
    ca: tuple[ec.EllipticCurvePrivateKey, x509.Certificate], name: str
) -> str:
    key, authority = ca
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(authority.subject)
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(2)
        .not_valid_before(OBSERVED_AT - dt.timedelta(days=1))
        .not_valid_after(OBSERVED_AT + dt.timedelta(days=80))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False
        )
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )


def _fixture_ca() -> str:
    _, document = _edit(COMPLIANT, "h1")
    spec = document["spec"]
    assert isinstance(spec, dict)
    ca = spec["certificates"][0]["ca"]
    assert isinstance(ca, str)
    return ca


def _set_ca(observations: Path, host: str, name: str, ca: str | None) -> None:
    """Record ``ca`` as the content of the CA file beside the certificate."""
    path, document = _edit(observations, host)
    spec = document["spec"]
    assert isinstance(spec, dict)
    for item in spec["certificates"]:
        if item["name"] == name:
            item["caPath"] = FIXTURE_CA_PATHS[name]
            item["ca"] = ca
    path.write_text(json.dumps(document), encoding="utf-8")


def _drop_ca(observations: Path, host: str, name: str) -> None:
    """Make the certificate's evidence one inspect took before #798."""
    path, document = _edit(observations, host)
    spec = document["spec"]
    assert isinstance(spec, dict)
    for item in spec["certificates"]:
        if item["name"] == name:
            del item["caPath"]
            del item["ca"]
    path.write_text(json.dumps(document), encoding="utf-8")


def test_the_compliant_fixture_carries_ca_evidence_its_certificates_chain_to() -> None:
    for host, name in (
        ("h1", "certificate.logging-gateway"),
        ("h1", "certificate.logging-collector"),
        ("h2", "certificate.logging-collector"),
    ):
        check = _check(COMPLIANT, host, name)
        assert check.status is AuditStatus.COMPLIANT, (host, name, check.message)
        assert check.observed["trusted"] is True  # type: ignore[index]


def test_a_collector_certificate_from_an_unrelated_ca_is_drift(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    _replace_certificate(
        observations,
        "h2",
        "logging-collector",
        _signed_by(_ca("Unrelated CA"), "h2.example.internal"),
    )

    check = _check(observations, "h2", "certificate.logging-collector")

    assert check.status is AuditStatus.DRIFT
    assert check.observed["issuer"] == "CN=Unrelated CA"  # type: ignore[index]
    assert check.observed["trusted"] is False  # type: ignore[index]
    assert "CN=Unrelated CA" in check.message
    assert "h1" in check.message


def test_a_gateway_certificate_from_the_operators_own_ca_with_its_ca_file_is_compliant(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    own = _ca("Operator CA")
    _replace_certificate(
        observations, "h1", "logging-gateway", _signed_by(own, "logs.example.internal")
    )
    # Each collector's CA file holds the operator's CA beside the fixture's
    bundle = _fixture_ca() + _pem(own[1])
    for host in ("h1", "h2"):
        _set_ca(observations, host, "logging-collector", bundle)

    gateway = _check(observations, "h1", "certificate.logging-gateway")
    collector = _check(observations, "h2", "certificate.logging-collector")

    assert gateway.status is AuditStatus.COMPLIANT, gateway.message
    assert gateway.observed["issuer"] == "CN=Operator CA"  # type: ignore[index]
    assert collector.status is AuditStatus.COMPLIANT, collector.message


def test_a_certificate_without_ca_evidence_is_unknown_never_drift(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    # The backend's observation predates #798: no client CA file evidence
    _drop_ca(observations, "h1", "logging-gateway")

    check = _check(observations, "h2", "certificate.logging-collector")

    assert check.status is AuditStatus.UNKNOWN
    assert check.observed["names"] == ["h2.example.internal"]  # type: ignore[index]
    assert check.observed["trusted"] is None  # type: ignore[index]


def test_a_certificate_without_ca_evidence_still_reads_drift_for_its_names(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    _drop_ca(observations, "h1", "logging-gateway")
    _replace_certificate(
        observations,
        "h2",
        "logging-collector",
        _certificate("old.example.internal", OBSERVED_AT + dt.timedelta(days=80)),
    )

    check = _check(observations, "h2", "certificate.logging-collector")

    assert check.status is AuditStatus.DRIFT


def test_a_missing_ca_file_is_drift(tmp_path: Path) -> None:
    observations = _observations(tmp_path)
    _set_ca(observations, "h1", "logging-gateway", None)

    check = _check(observations, "h2", "certificate.logging-collector")

    assert check.status is AuditStatus.DRIFT
    assert "/etc/cloudfall/logging/client-ca.crt" in check.message


def test_the_gateway_is_checked_against_the_collectors_that_carry_ca_evidence(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    # h2's observation predates #798; h1, also a collector, carries its CA file
    _drop_ca(observations, "h2", "logging-collector")

    gateway = _check(observations, "h1", "certificate.logging-gateway")

    assert gateway.status is AuditStatus.COMPLIANT, gateway.message


def test_the_gateway_is_unknown_when_no_collector_carries_ca_evidence(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    for host in ("h1", "h2"):
        _drop_ca(observations, host, "logging-collector")

    gateway = _check(observations, "h1", "certificate.logging-gateway")

    assert gateway.status is AuditStatus.UNKNOWN


def test_the_gateway_is_drift_when_one_collector_does_not_trust_it(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    # The collectors disagree: h2's CA file holds another CA only
    _set_ca(observations, "h2", "logging-collector", _pem(_ca("Other CA")[1]))

    gateway = _check(observations, "h1", "certificate.logging-gateway")

    assert gateway.status is AuditStatus.DRIFT
    assert "h2" in gateway.message
    assert "CN=Cloudfall production CA" in gateway.message


def test_the_gateway_is_unknown_when_no_collector_was_observed(
    tmp_path: Path,
) -> None:
    observations = _observations(tmp_path)
    (observations / "h2.json").unlink()
    _drop_ca(observations, "h1", "logging-collector")

    gateway = _check(observations, "h1", "certificate.logging-gateway")

    assert gateway.status is AuditStatus.UNKNOWN


def test_inspect_reads_the_ca_file_beside_each_certificate_and_never_a_key(
    tmp_path: Path,
) -> None:
    held = tmp_path / "held.crt"
    held.write_text(_certificate("h1.example.internal", OBSERVED_AT), encoding="utf-8")
    ca_pem = _pem(_ca("Operator CA")[1])
    bundle = tmp_path / "ca.crt"
    # A CA file that also holds a key: only its certificates are recorded
    bundle.write_text(
        ca_pem
        + "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    output = tmp_path / "out.json"
    tasks = ROOT / "engine/ansible/roles/cloudfall_inspect/tasks/certificates.yml"
    playbook = tmp_path / "play.yml"
    playbook.write_text(
        json.dumps(
            [
                {
                    "hosts": "localhost",
                    "gather_facts": False,
                    "vars": {
                        "cloudfall_inspect_snapshot": {"spec": {"server": "h1"}},
                        "cloudfall_inspect_certificates": [
                            {"name": "held", "path": str(held), "caPath": str(bundle)},
                            {
                                "name": "lost",
                                "path": str(held),
                                "caPath": str(tmp_path / "gone-ca.crt"),
                            },
                            {"name": "old", "path": str(held)},
                        ],
                    },
                    "tasks": [
                        {"ansible.builtin.include_tasks": str(tasks)},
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

    evidence = json.loads(output.read_text(encoding="utf-8"))["spec"]["certificates"]
    by_name = {item["name"]: item for item in evidence}
    assert by_name["held"]["caPath"] == str(bundle)
    assert by_name["held"]["ca"] == ca_pem
    assert "PRIVATE KEY" not in output.read_text(encoding="utf-8")
    assert by_name["lost"]["caPath"] == str(tmp_path / "gone-ca.crt")
    assert by_name["lost"]["ca"] is None
    assert "caPath" not in by_name["old"]
    assert "ca" not in by_name["old"]
