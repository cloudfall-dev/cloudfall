"""Each SDK caller builds the same ``ansible-playbook`` command line as before."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from cloudfall.decision import PlaybookInvocation, run_command
from cloudfall.domain import ResourceId
from cloudfall.lifecycle import EngineContext, _playbook_step
from cloudfall.observe import ObservationRequest, observation_command
from cloudfall.playbook_invocation import PlaybookCommand, find_ansible_playbook
from cloudfall.resources import default_engine_directory


def _binary() -> str:
    binary = shutil.which("ansible-playbook")
    assert binary is not None, "these tests need ansible-playbook on PATH"
    return binary


def test_the_binary_is_the_one_on_path() -> None:
    assert find_ansible_playbook() == _binary()


def test_a_lifecycle_step_runs_one_inventory_limit_and_vars(tmp_path: Path) -> None:
    playbooks = tmp_path / "engine" / "ansible" / "playbooks"
    playbooks.mkdir(parents=True)
    (playbooks / "deploy.yml").write_text("[]\n", encoding="utf-8")
    context = EngineContext(
        project_directory=tmp_path,
        schema_directory=tmp_path / "schemas",
        engine_directory=tmp_path / "engine",
        inventory_file=tmp_path / "inventory.json",
    )

    step = _playbook_step(
        context,
        "deploy.yml",
        {"b": 2, "a": "x"},
        ResourceId.from_boundary("web-1"),
    )
    unlimited = _playbook_step(context, "deploy.yml", {})

    assert step.argv == (
        _binary(),
        "--inventory",
        str(tmp_path / "inventory.json"),
        "--limit",
        "web-1",
        "--extra-vars",
        '{"a": "x", "b": 2}',
        str(playbooks / "deploy.yml"),
    )
    assert unlimited.argv == (
        _binary(),
        "--inventory",
        str(tmp_path / "inventory.json"),
        "--extra-vars",
        "{}",
        str(playbooks / "deploy.yml"),
    )


def test_an_observation_passes_every_source_then_the_overlay(tmp_path: Path) -> None:
    first = tmp_path / "hosts.ini"
    second = tmp_path / "more.ini"
    overlay = tmp_path / "overlay.json"
    for source in (first, second, overlay):
        source.write_text("", encoding="utf-8")
    engine = default_engine_directory()
    request = ObservationRequest(
        inventory_sources=(first, second),
        output_directory=tmp_path / "out",
        engine_directory=engine,
        limit="web-1",
    )

    argv, _ = observation_command(request, overlay)

    assert argv == (
        _binary(),
        "--inventory",
        str(first),
        "--inventory",
        str(second),
        "--inventory",
        str(overlay),
        "--limit",
        "web-1",
        "--extra-vars",
        f'{{"cloudfall_inspect_output_directory": "{tmp_path / "out"}"}}',
        str(engine / "ansible" / "playbooks" / "inspect.yml"),
    )


@pytest.mark.parametrize("flags", [("--check", "--diff"), ("--diff",)])
def test_a_decision_run_diffs_and_checks_on_request(
    tmp_path: Path, flags: tuple[str, ...]
) -> None:
    check = "--check" in flags
    invocation = PlaybookInvocation(
        playbook=Path("playbooks/deploy.yml"),
        repository=tmp_path,
        host_stats=tmp_path / "host-stats",
        pattern="web-1",
        inputs={"version": "1.2", "count": 3},
    )

    argv, _ = run_command(invocation, check=check)

    assert argv == (
        _binary(),
        *flags,
        "--limit",
        "web-1",
        "--extra-vars",
        '{"count": 3, "version": {"__ansible_unsafe": "1.2"}}',
        str(tmp_path / "playbooks" / "deploy.yml"),
    )


def test_a_decision_run_without_inputs_or_pattern_passes_neither(
    tmp_path: Path,
) -> None:
    invocation = PlaybookInvocation(
        playbook=Path("deploy.yml"),
        repository=tmp_path,
        host_stats=tmp_path / "host-stats",
    )

    argv, _ = run_command(invocation)

    assert argv == (_binary(), "--diff", str(tmp_path / "deploy.yml"))


def test_a_command_without_a_binary_is_refused() -> None:
    with pytest.raises(ValueError, match="needs the ansible-playbook binary"):
        PlaybookCommand(binary="", playbook=Path("deploy.yml"))
