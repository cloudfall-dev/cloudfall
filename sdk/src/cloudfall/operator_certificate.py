"""The management host's client certificate for the logging gateway (#704).

``operator run`` and ``operator watch`` read alerts through the gateway,
which takes only a client certificate the project CA signed, the CA that
signs every collector's. The management host is no collector, so no
requirement gives it one: this module makes its key here, on the host that
uses it, and has the project CA sign the key's request for client use only.
The key never leaves the file it is written to, with mode ``0600``.

The files go outside the project, under ``~/.config/cloudfall/`` beside the
age key, in ``operator/<environment>/<logging stack>/``, so no checkout ever
holds the key; the answer prints their paths for the operator's options.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING, Self

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cloudfall.domain import AbsolutePath, Hostname
from cloudfall.requirements import (
    CertificateRequirement,
    CertificateUsage,
    RequirementName,
)

if TYPE_CHECKING:
    import datetime as dt
    from pathlib import Path

    from cloudfall.domain import ResourceId
    from cloudfall.pki import ProjectCa

ERROR_KEY_EXISTS = "operator_key_exists"
OPERATOR_NAME = Hostname("cloudfall-operator")
"""The name the certificate is signed for; the gateway checks only its CA."""
_REQUIREMENT_NAME = RequirementName("logging-operator")
_KEY_MODE = 0o600
_PUBLIC_MODE = 0o644
_DIRECTORY_MODE = 0o700


def default_directory(home: Path, environment: ResourceId, stack: ResourceId) -> Path:
    """Return where the files go by default: one folder per stack, outside the project.

    ``~/.config/cloudfall/`` holds the age key too; the environment and the
    logging stack's name keep two stacks on one host from sharing files.
    """
    return home / ".config" / "cloudfall" / "operator" / environment.value / stack.value


class OperatorCertificateError(RuntimeError):
    """The certificate cannot be issued, named by a stable code."""

    def __init__(self, code: str, message: str) -> None:
        """Capture the code beside the message."""
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class OperatorCertificateFiles:
    """Where the three files go, named as the operator's options name them."""

    gateway_ca: Path
    gateway_cert: Path
    gateway_key: Path

    @classmethod
    def in_directory(cls, directory: Path) -> Self:
        """Return the files' places in ``directory``."""
        return cls(
            directory / "ca.crt", directory / "operator.crt", directory / "operator.key"
        )

    def as_dict(self) -> dict[str, object]:
        """Serialize the paths; never a file's content."""
        return {
            "gatewayCa": str(self.gateway_ca),
            "gatewayCert": str(self.gateway_cert),
            "gatewayKey": str(self.gateway_key),
        }


@dataclass(frozen=True, slots=True)
class IssuedOperatorCertificate:
    """What was written, and until when the certificate is good."""

    files: OperatorCertificateFiles
    subject_name: Hostname
    expires_at: dt.datetime
    replaced: bool
    """A key was already there and ``--replace`` replaced it."""

    def as_dict(self) -> dict[str, object]:
        """Serialize the answer; it carries no key material."""
        return {
            **self.files.as_dict(),
            "subjectName": self.subject_name.value,
            "expiresAt": self.expires_at.isoformat(timespec="seconds"),
        }


def issue_operator_certificate(
    ca: ProjectCa,
    files: OperatorCertificateFiles,
    now: dt.datetime,
    *,
    replace: bool,
) -> IssuedOperatorCertificate:
    """Make a key, have ``ca`` sign it for client use, write the three files.

    An existing key is kept and the call refused unless ``replace``.
    """
    held = files.gateway_key.exists() or files.gateway_key.is_symlink()
    if held and not replace:
        message = (
            f"{files.gateway_key} already holds a key; pass --replace to issue a "
            "new key and certificate in its place"
        )
        raise OperatorCertificateError(ERROR_KEY_EXISTS, message)
    key = ec.generate_private_key(ec.SECP256R1())
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, OPERATOR_NAME.value)])
        )
        .sign(key, hashes.SHA256())
    )
    requirement = CertificateRequirement(
        _REQUIREMENT_NAME,
        CertificateUsage.CLIENT,
        (OPERATOR_NAME,),
        AbsolutePath(str(files.gateway_cert.absolute())),
        AbsolutePath(str(files.gateway_key.absolute())),
        AbsolutePath(str(files.gateway_ca.absolute())),
    )
    certificate_pem = ca.sign(
        request.public_bytes(serialization.Encoding.PEM).decode(), requirement, now
    )
    _make_directories(files.gateway_key.parent)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _write_together(
        (
            (files.gateway_ca, ca.certificate_pem.encode(), _PUBLIC_MODE),
            (files.gateway_cert, certificate_pem.encode(), _PUBLIC_MODE),
            (files.gateway_key, key_pem, _KEY_MODE),
        )
    )
    expires_at = x509.load_pem_x509_certificate(
        certificate_pem.encode()
    ).not_valid_after_utc
    return IssuedOperatorCertificate(files, OPERATOR_NAME, expires_at, replaced=held)


def _make_directories(directory: Path) -> None:
    """Create ``directory`` and each missing parent with mode ``0700``.

    A directory already there keeps its mode.
    """
    missing = [path for path in (directory, *directory.parents) if not path.exists()]
    for path in reversed(missing):
        path.mkdir(mode=_DIRECTORY_MODE)
        path.chmod(_DIRECTORY_MODE)


def _write_together(contents: tuple[tuple[Path, bytes, int], ...]) -> None:
    """Stage every file beside its place, then move each in, the key last.

    A failure while staging leaves every file as it was, so a replaced key
    never sits beside a certificate for another; no temporary file is left.
    """
    staged: list[tuple[Path, Path]] = []
    try:
        for path, content, mode in contents:
            staged.append((_stage(path, content, mode), path))
        for temporary, path in staged:
            temporary.replace(path)
    finally:
        for temporary, _ in staged:
            temporary.unlink(missing_ok=True)


def _stage(path: Path, content: bytes, mode: int) -> Path:
    """Write ``content`` beside ``path`` with ``mode`` and return that file.

    The file is created with its final mode, so a key is never readable by
    others, not even while it is written.
    """
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(content)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise
    return temporary
