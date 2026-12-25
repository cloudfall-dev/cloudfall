"""CI runs main's ci.yml on a release line's tree, so it fits an older one (D-30)."""

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from jinja2 import ChainableUndefined, Environment

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
RUNNING = f"{sys.version_info.major}.{sys.version_info.minor}"
SHARDED = (
    "uv run pytest -n auto --splits 4 --group ${{ matrix.shard }} "
    "--splitting-algorithm least_duration"
)


def _steps(job: str) -> dict[str, dict[str, Any]]:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return {
        step.get("name", step.get("uses")): step
        for step in workflow["jobs"][job]["steps"]
    }


def _run(
    command: list[str], tree: Path, env: dict[str, str]
) -> tuple[subprocess.CompletedProcess[str], str]:
    output = tree / "github-output"
    output.write_text("", encoding="utf-8")
    done = subprocess.run(  # noqa: S603 - the workflow's own step, fixed arguments
        command,
        cwd=tree,
        env={"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": str(output), **env},
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return done, output.read_text(encoding="utf-8").strip()


def _check_python(
    job: str, tree: Path, requires: str, matrix_python: str, ref: str = "a-release"
) -> tuple[subprocess.CompletedProcess[str], str]:
    (tree / "pyproject.toml").write_text(
        f'[project]\nrequires-python = "{requires}"\n', encoding="utf-8"
    )
    script = _steps(job)["Check the tree supports this Python"]["run"]
    env = {"MATRIX_PYTHON": matrix_python, "REF": ref}
    return _run([sys.executable, "-c", script], tree, env)


def _check_shards(tree: Path, packages: list[str], shard: int) -> str:
    (tree / "uv.lock").write_text(
        "".join(f'[[package]]\nname = "{name}"\n\n' for name in packages),
        encoding="utf-8",
    )
    script = _steps("tests")["Check the tree can run in shards"]["run"]
    done, output = _run(["/bin/bash", "-e", "-c", script], tree, {"SHARD": str(shard)})
    assert done.returncode == 0, done.stderr
    assert ("::notice::" in done.stdout) == (output != "suite=sharded")
    return output


@pytest.mark.parametrize("job", ["tests", "static"])
def test_d30_a_python_the_tree_excludes_is_skipped_with_a_notice(
    job: str, tmp_path: Path
) -> None:
    done, output = _check_python(job, tmp_path, f"!={RUNNING}.*", "3.15")

    assert done.returncode == 0, done.stderr
    assert output == "supported=false"
    assert "::notice::" in done.stdout
    assert "(D-30)" in done.stdout


@pytest.mark.parametrize("job", ["tests", "static"])
def test_d30_a_python_the_tree_supports_runs(job: str, tmp_path: Path) -> None:
    done, output = _check_python(job, tmp_path, f">={RUNNING}", "3.15")

    assert done.returncode == 0, done.stderr
    assert output == "supported=true"
    assert "::notice::" not in done.stdout


# 3.14 is what every line runs: a tree that skipped it would pass untested
@pytest.mark.parametrize("job", ["tests", "static"])
def test_d30_a_tree_that_excludes_python_3_14_fails(job: str, tmp_path: Path) -> None:
    done, output = _check_python(job, tmp_path, f"!={RUNNING}.*", "3.14")

    assert done.returncode != 0
    assert output == ""


# a push or a pull request has no ref: main never drops a Python unnoticed
@pytest.mark.parametrize("job", ["tests", "static"])
def test_d30_main_skips_no_python(job: str, tmp_path: Path) -> None:
    done, output = _check_python(job, tmp_path, f"!={RUNNING}.*", "3.15", ref="")

    assert done.returncode != 0
    assert output == ""


def test_d30_the_suite_runs_in_shards_only_with_both_plugins_locked(
    tmp_path: Path,
) -> None:
    both = ["pytest", "pytest-split", "pytest-xdist"]
    for shard in (1, 2, 3, 4):
        assert _check_shards(tmp_path, both, shard) == "suite=sharded"

    # 0.7.x: the first shard runs everything, once
    for packages in (["pytest"], ["pytest", "pytest-xdist"], ["pytest-split"]):
        assert _check_shards(tmp_path, packages, 1) == "suite=whole"
        for shard in (2, 3, 4):
            assert _check_shards(tmp_path, packages, shard) == "suite=none"


# every condition skips on an explicit answer only, so a lost output runs the steps
def test_d30_a_step_is_skipped_only_on_an_explicit_answer() -> None:
    supported = "steps.python.outputs.supported != 'false'"
    some = "steps.suite.outputs.suite != 'none'"
    sharded = f"{supported} && {some} && steps.suite.outputs.suite != 'whole'"
    checks = {}
    for job in ("tests", "static"):
        steps = _steps(job)
        check = checks[job] = steps["Check the tree supports this Python"]
        assert check["id"] == "python"
        assert "if" not in check
        assert check["shell"].endswith(" python {0}")
        assert check["env"]["REF"] == "${{ inputs.ref }}"
    assert checks["tests"] == checks["static"]

    tests = _steps("tests")
    names = list(tests)
    assert tests["Check the tree can run in shards"]["id"] == "suite"
    assert {
        name: tests[name]["if"]
        for name in names[names.index("Check the tree supports this Python") + 1 :]
    } == {
        "Check the tree can run in shards": supported,
        "Install dependencies": f"{supported} && {some}",
        "Install promtool": sharded,
        "Test": sharded,
        "Test in one process": "steps.suite.outputs.suite == 'whole'",
    }
    assert tests["Test"]["run"] == SHARDED
    assert tests["Test in one process"]["run"] == "uv run pytest"

    static = _steps("static")
    names = list(static)
    after = names[names.index("Check the tree supports this Python") + 1 :]
    assert after[0] == "Install dependencies"
    bridge = "Receivers bridge on Python 3.11"
    assert static[bridge]["if"] == f"{supported} && matrix.python == '3.14'"
    assert static[bridge]["env"]["REF"] == "${{ inputs.ref }}"
    for name in after:
        if name != bridge:
            assert static[name]["if"] == supported, name


# 0.7.x has no receivers bridge; on main its test file must not go missing unnoticed
@pytest.mark.parametrize(("ref", "code"), [("a-release", 0), ("", 1)])
def test_d30_only_a_release_tree_may_lack_the_receivers_bridge(
    ref: str, code: int, tmp_path: Path
) -> None:
    script = _steps("static")["Receivers bridge on Python 3.11"]["run"]

    done, _ = _run(["/bin/bash", "-e", "-c", script], tmp_path, {"REF": ref})

    assert done.returncode == code, done.stderr
    assert ("::notice::" in done.stdout) == (code == 0)
    assert ("::error::" in done.stdout) == (code == 1)


# GitHub's expressions differ from Jinja's only in the operators, for what this file
# uses; in a called workflow the `github` context is the caller's
def _evaluate(value: str, github: dict[str, Any], ref: str) -> str:
    for theirs, ours in (("&&", " and "), ("||", " or "), ("!inputs", "not inputs")):
        value = value.replace(theirs, ours)
    template = Environment(  # noqa: S701 - renders no HTML
        variable_start_string="${{", undefined=ChainableUndefined
    ).from_string(value)
    return template.render(github=github, inputs={"ref": ref})


def _concurrency(github: dict[str, Any], ref: str = "") -> tuple[str, str]:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    concurrency = workflow["concurrency"]
    return (
        _evaluate(concurrency["group"], github, ref),
        _evaluate(concurrency["cancel-in-progress"], github, ref),
    )


def _pull_request(number: int, run_id: int) -> dict[str, Any]:
    event = {"pull_request": {"number": number}}
    return {"event_name": "pull_request", "event": event, "run_id": run_id}


def _push_to_main(run_id: int) -> dict[str, Any]:
    return {"event_name": "push", "event": {}, "run_id": run_id}


def test_a_newer_run_of_a_pull_request_cancels_its_older_one() -> None:
    older = _concurrency(_pull_request(718, run_id=1))
    newer = _concurrency(_pull_request(718, run_id=2))
    another = _concurrency(_pull_request(626, run_id=3))

    assert older == newer == ("ci-718", "True")
    assert another == ("ci-626", "True")


# GitHub also cancels a queued run when a newer one joins its group, whatever
# cancel-in-progress says, so each run on main has a group of its own
def test_a_run_on_main_shares_its_group_with_no_other() -> None:
    assert _concurrency(_push_to_main(run_id=1)) == ("ci-1", "False")
    assert _concurrency(_push_to_main(run_id=2)) == ("ci-2", "False")


# release.yml and publish.yml pass a ref: whatever event started the caller, its checks
# share a group with no other run, nor with the group of a workflow that calls them
@pytest.mark.parametrize(
    "caller",
    [
        _push_to_main(run_id=1),
        {"event_name": "schedule", "event": {}, "run_id": 1},
        {"event_name": "workflow_dispatch", "event": {}, "run_id": 1},
        _pull_request(718, run_id=1),
    ],
    ids=lambda caller: str(caller["event_name"]),
)
def test_a_release_run_shares_its_group_with_no_other(caller: dict[str, Any]) -> None:
    assert _concurrency(caller, ref="a-release") == ("ci-1", "False")

    for path in WORKFLOW.parent.glob("*.yml"):
        if path != WORKFLOW:
            other = yaml.safe_load(path.read_text(encoding="utf-8"))
            group = other.get("concurrency", {"group": ""})["group"]
            assert not group.startswith("ci-"), path.name


# always() also holds in a cancelled run, which would then wait for two more runners
# before it ends, with the newer run waiting behind it
def test_checks_run_after_a_failure_but_not_in_a_cancelled_run() -> None:
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))

    assert workflow["jobs"]["checks"]["if"] == "${{ !cancelled() }}"
