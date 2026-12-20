"""TLS material for a local stand-in of the logging gateway.

``issue_material`` writes one CA, a gateway certificate for ``127.0.0.1``
and an operator client certificate, and ``server_context`` is the stand-in's
side: it asks for a client certificate the CA signed, as the gateway's mTLS
does.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import ssl
from dataclasses import dataclass
from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True)
class Material:
    """The files of one CA, a gateway certificate and an operator certificate."""

    ca: Path
    certificate: Path
    key: Path
    gateway_certificate: Path
    gateway_key: Path


def _issue(
    name: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: tuple[x509.Certificate, ec.EllipticCurvePrivateKey] | None,
) -> x509.Certificate:
    now = dt.datetime.now(dt.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    public = key.public_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject if issuer is None else issuer[0].subject)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                public if issuer is None else issuer[1].public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=issuer is None,
                crl_sign=issuer is None,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if issuer is not None:
        address = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
        builder = builder.add_extension(
            x509.SubjectAlternativeName([address]), critical=False
        )
    return builder.sign(key if issuer is None else issuer[1], hashes.SHA256())


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> Path:
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path


def _write_certificate(path: Path, certificate: x509.Certificate) -> Path:
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return path


def issue_material(directory: Path) -> Material:
    """Write a CA, a gateway certificate and an operator certificate."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _issue("stand-in ca", ca_key, None)
    gateway_key = ec.generate_private_key(ec.SECP256R1())
    operator_key = ec.generate_private_key(ec.SECP256R1())
    return Material(
        ca=_write_certificate(directory / "ca.pem", ca),
        certificate=_write_certificate(
            directory / "operator.pem", _issue("operator", operator_key, (ca, ca_key))
        ),
        key=_write_key(directory / "operator.key", operator_key),
        gateway_certificate=_write_certificate(
            directory / "gateway.pem", _issue("gateway", gateway_key, (ca, ca_key))
        ),
        gateway_key=_write_key(directory / "gateway.key", gateway_key),
    )


def server_context(material: Material) -> ssl.SSLContext:
    """Return the stand-in's TLS context, which requires a client certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(material.gateway_certificate, material.gateway_key)
    context.load_verify_locations(material.ca)
    context.verify_mode = ssl.CERT_REQUIRED
    return context
