"""CI runs main's ci.yml on a release line's tree, so it fits an older one (D-30)."""

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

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
        "Test": f"{supported} && {some} && steps.suite.outputs.suite != 'whole'",
        "Test in one process": "steps.suite.outputs.suite == 'whole'",
    }
    assert tests["Test"]["run"] == SHARDED
    assert tests["Test in one process"]["run"] == "uv run pytest"

    static = _steps("static")
    names = list(static)
    after = names[names.index("Check the tree supports this Python") + 1 :]
    assert after[0] == "Install dependencies"
    for name in after:
        assert static[name]["if"] == supported, name
