"""The uv release a deploy installs, for each host architecture (#703).

The role needs a Debian host with systemd, so these tests replay what it
decides with Ansible's own templating: which archive the install downloads,
the checksum it verifies, where it copies the binary from, and which hosts
its first assert accepts.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template

ROOT = Path(__file__).parents[2]
ROLE = ROOT / "engine" / "ansible" / "roles" / "cloudfall_deploy"
VALIDATE = "Validate deployment target and declaration"
INSTALL = "Install the pinned uv release"
DOWNLOAD = "Download the pinned uv archive"
COPY = "Install the uv binary"
UV_RELEASE = "https://github.com/astral-sh/uv/releases/download/0.12.10"
# The SHA-256 of each archive, as uv's 0.12.10 release publishes it in the
# .sha256 file beside the archive.
UV_ARCHIVES = {
    "x86_64": (
        "uv-x86_64-unknown-linux-gnu",
        "173d95a0c32d18c896c46ba6fafbf3cf9c14ab74b033f81b76c883ef492a976b",
    ),
    "aarch64": (
        "uv-aarch64-unknown-linux-gnu",
        "9ff6b9d4665edcdd3a88dcc73cd1eb641754deb927f14e8c62ebfde6bf4f5f5e",
    ),
}


def _load(path: Path) -> object:
    return DataLoader().load_from_file(str(path))


def _main() -> list[dict[str, object]]:
    tasks = _load(ROLE / "tasks" / "main.yml")
    assert isinstance(tasks, list)
    return tasks


def _task(name: str, tasks: list[dict[str, object]]) -> dict[str, object]:
    return next(task for task in tasks if task["name"] == name)


def _variables(architecture: str) -> dict[str, object]:
    """Give the role's defaults and the install block's own vars on such a host."""
    defaults = _load(ROLE / "defaults" / "main.yml")
    assert isinstance(defaults, dict)
    install = _task(INSTALL, _main())
    block_vars = install.get("vars", {})
    assert isinstance(block_vars, dict)
    return {
        **{
            name: trust_as_template(value) if isinstance(value, str) else value
            for name, value in {**defaults, **block_vars}.items()
        },
        "ansible_facts": {"architecture": architecture},
    }


def _render(value: object, architecture: str) -> str:
    templar = Templar(loader=DataLoader(), variables=_variables(architecture))
    return str(templar.template(trust_as_template(str(value)))).strip()


def _install_step(name: str, module: str) -> dict[str, object]:
    block = _task(INSTALL, _main())["block"]
    assert isinstance(block, list)
    arguments = _task(name, block)[module]
    assert isinstance(arguments, dict)
    return arguments


@pytest.mark.parametrize("architecture", sorted(UV_ARCHIVES))
def test_the_install_downloads_and_verifies_the_archive_of_the_host(
    architecture: str,
) -> None:
    """x86_64 renders the archive and checksum it always did; aarch64 its own."""
    archive, sha256 = UV_ARCHIVES[architecture]
    download = _install_step(DOWNLOAD, "ansible.builtin.get_url")

    assert _render(download["url"], architecture) == f"{UV_RELEASE}/{archive}.tar.gz"
    assert _render(download["checksum"], architecture) == f"sha256:{sha256}"


@pytest.mark.parametrize("architecture", sorted(UV_ARCHIVES))
def test_the_install_copies_the_binary_out_of_the_host_archive(
    architecture: str,
) -> None:
    archive, _ = UV_ARCHIVES[architecture]
    copy = _install_step(COPY, "ansible.builtin.copy")

    unpacked = f"/tmp/{archive}/uv"  # noqa: S108 - the role's path on the host.

    assert _render(copy["src"], architecture) == unpacked


def _validate() -> dict[str, object]:
    assertion = _task(VALIDATE, _main())["ansible.builtin.assert"]
    assert isinstance(assertion, dict)
    return assertion


def _accepts(architecture: str) -> bool:
    """Whether the first assert holds for an otherwise supported host."""
    variables: dict[str, object] = {
        **_variables(architecture),
        "ansible_facts": {
            "distribution": "Debian",
            "service_mgr": "systemd",
            "architecture": architecture,
        },
        "cloudfall_deploy_component": {
            "service": {"manager": "systemd"},
            "runtime": {"type": "python", "packageManager": "uv"},
        },
        "cloudfall_deploy_release": "20261206T000000Z-abcdef1",
        "cloudfall_deploy_artifact_sha256": "0" * 64,
    }
    templar = Templar(loader=DataLoader(), variables=variables)
    that = _validate()["that"]
    assert isinstance(that, list)
    return all(
        templar.evaluate_conditional(trust_as_template(str(condition)))
        for condition in that
    )


@pytest.mark.parametrize("architecture", sorted(UV_ARCHIVES))
def test_a_supported_architecture_passes_the_first_assert(architecture: str) -> None:
    assert _accepts(architecture)


@pytest.mark.parametrize("architecture", ["armv7l", "riscv64", "i386"])
def test_any_other_architecture_is_refused(architecture: str) -> None:
    assert not _accepts(architecture)


def test_the_refusal_names_every_supported_architecture() -> None:
    message = _render(_validate()["fail_msg"], "riscv64")

    assert "riscv64" in message
    assert "x86_64" in message
    assert "aarch64" in message
