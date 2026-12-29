"""One OpenSSH private key, the login key of a backup target (S-026, #912).

The secrets store keeps one line per value, so the key is stored base64-encoded
on one line; the engine decodes it where it writes the key file on the host.
The key never appears in a message or a repr.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import load_ssh_private_key

OPENSSH_BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----"
OPENSSH_END = "-----END OPENSSH PRIVATE KEY-----"
_MAGIC = b"openssh-key-v1\x00"
_MIN_LINES = 3
_BODY_LINE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_REFUSAL = (
    f"not one OpenSSH private key, from {OPENSSH_BEGIN} to {OPENSSH_END} "
    "and nothing else"
)
_ENCRYPTED_REFUSAL = "an OpenSSH private key whose cipher is not none"
_LENGTH_BYTES = 4


class PassphraseProtectedKeyError(ValueError):
    """An OpenSSH private key whose cipher is not ``none``: it needs a passphrase."""


def _cipher_name(header: bytes) -> bytes:
    """Return the cipher name, the first string after ``openssh-key-v1``."""
    if len(header) < _LENGTH_BYTES:
        raise ValueError(_REFUSAL)
    length = int.from_bytes(header[:_LENGTH_BYTES], "big")
    name = header[_LENGTH_BYTES : _LENGTH_BYTES + length]
    if len(name) != length:
        raise ValueError(_REFUSAL)
    return name


@dataclass(frozen=True, slots=True, repr=False)
class OpenSshPrivateKey:
    """One OpenSSH private key file: LF line ends, the last line ending in one."""

    value: str

    def __post_init__(self) -> None:
        """Accept the armor lines around a base64 ``openssh-key-v1`` body only."""
        lines = self.value.removesuffix("\n").split("\n")
        if (
            not self.value.endswith("\n")
            or len(lines) < _MIN_LINES
            or lines[0] != OPENSSH_BEGIN
            or lines[-1] != OPENSSH_END
            or not all(_BODY_LINE.fullmatch(line) for line in lines[1:-1])
        ):
            raise ValueError(_REFUSAL)
        try:
            decoded = base64.b64decode("".join(lines[1:-1]), validate=True)
        except binascii.Error as error:
            raise ValueError(_REFUSAL) from error
        if not decoded.startswith(_MAGIC):
            raise ValueError(_REFUSAL)
        if _cipher_name(decoded[len(_MAGIC) :]) != b"none":
            raise PassphraseProtectedKeyError(_ENCRYPTED_REFUSAL)
        try:
            # The whole key, not only its header: a key cut short is refused
            load_ssh_private_key(self.value.encode("ascii"), password=None)
        except (ValueError, UnsupportedAlgorithm) as error:
            raise ValueError(_REFUSAL) from error

    def __repr__(self) -> str:
        """Name the type, never the key."""
        return "OpenSshPrivateKey(<redacted>)"

    @classmethod
    def from_file_text(cls, text: str) -> OpenSshPrivateKey:
        """Read a key file's text: CRLF becomes LF, and the last line ends in one."""
        lines = text.replace("\r\n", "\n")
        return cls(lines if lines.endswith("\n") else f"{lines}\n")

    def encoded(self) -> str:
        """Return the key file's bytes base64-encoded on one line."""
        return base64.b64encode(self.value.encode("ascii")).decode("ascii")
