"""The composite GitHub Action (``action.yml``): structure, injection hygiene, and its real ``Scan`` script."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.engine.test_ci import CLEAN, SQLI, _git

ACTION = yaml.safe_load((Path(__file__).resolve().parents[2] / "action.yml").read_text(encoding="utf-8"))
STEPS = ACTION["runs"]["steps"]
SCAN = next(s for s in STEPS if s.get("id") == "scan")
EXPR = re.compile(r"\$\{\{\s*(.+?)\s*\}\}")


def test_is_a_composite_action_with_documented_inputs():
    assert ACTION["runs"]["using"] == "composite"
    for name, spec in ACTION["inputs"].items():
        assert spec.get("description"), f"input {name} needs a description"
        assert "default" in spec, f"input {name} needs a default"
    assert {"path", "fail-on", "diff", "upload-sarif"} <= set(ACTION["inputs"])


def test_scripts_never_interpolate_expressions():
    """Template expressions inside ``run`` are shell injection (a branch name or input can contain ``$(...)``)."""
    for step in STEPS:
        if "run" in step:
            assert "${{" not in step["run"], f"step {step.get('name')!r} interpolates an expression into its script"
            assert step.get("shell") == "bash"


def test_every_referenced_input_and_output_exists():
    text = (Path(__file__).resolve().parents[2] / "action.yml").read_text(encoding="utf-8")
    for ref in re.findall(r"inputs\.([\w-]+)", text):
        assert ref in ACTION["inputs"], f"unknown input {ref}"
    from securescan import ci  # noqa: F401 - the outputs below are written by ci.run_ci

    written = {"findings", "blocking", "total", "pre-existing", "diff-aware", "sarif"}
    for name, spec in ACTION["outputs"].items():
        m = re.fullmatch(r"\$\{\{ steps\.scan\.outputs\.([\w-]+) \}\}", spec["value"])
        assert m and m[1] in written and m[1] == name, f"output {name} is not wired to the scan step"


def test_sarif_upload_runs_after_a_failed_gate():
    upload = next(s for s in STEPS if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif"))
    assert "!cancelled()" in upload["if"]  # a failing scan step must still upload the report


# ------------------------------------------------------------------------------------ run the real script
def _find_bash() -> str | None:
    """Return a working bash executable, skipping broken shims such as an uninitialized Windows WSL stub."""
    candidates: list[str] = []
    if sys.platform == "win32" and (git := shutil.which("git")):
        git_root = Path(git).resolve().parents[1]
        for rel in ("bin/bash.exe", "usr/bin/bash.exe"):
            p = git_root / rel
            if p.is_file():
                candidates.append(str(p))
    if found := shutil.which("bash"):
        candidates.append(found)
    seen: set[str] = set()
    for cand in candidates:
        key = os.path.normcase(os.path.abspath(cand))
        if key in seen:
            continue
        seen.add(key)
        try:
            probe = subprocess.run([cand, "-c", "true"], capture_output=True, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0:
            return cand
    return None


BASH = _find_bash()


def _resolve(value: object, inputs: dict[str, str], base_sha: str) -> str:
    def sub(m: re.Match[str]) -> str:
        expr = m[1]
        if expr.startswith("inputs."):
            return inputs[expr.removeprefix("inputs.")]
        if expr == "github.event.pull_request.base.sha":
            return base_sha
        raise AssertionError(f"unmodelled expression {expr}")

    return EXPR.sub(sub, str(value))


@pytest.fixture()
def pr_repo(tmp_path: Path) -> tuple[Path, str]:
    r = tmp_path / "repo"
    (r / "app").mkdir(parents=True)
    (r / "app" / "legacy.py").write_text(SQLI, encoding="utf-8")
    (r / "app" / "ok.py").write_text(CLEAN, encoding="utf-8")
    _git(r, "init", "-q")
    _git(r, "add", "-A")
    _git(r, "commit", "-qm", "base")
    base = _git(r, "rev-parse", "HEAD")
    (r / "app" / "new.py").write_text(SQLI, encoding="utf-8")
    _git(r, "add", "-A")
    _git(r, "commit", "-qm", "pr")
    return r, base


def _run_scan_step(repo: Path, base: str, tmp: Path, **overrides: str) -> tuple[int, str, dict[str, str], str]:
    inputs = {k: str(v.get("default", "")) for k, v in ACTION["inputs"].items()}
    inputs.update({"path": "app", **overrides})
    env = {**os.environ, "GITHUB_WORKSPACE": str(repo), "RUNNER_TEMP": str(tmp),
           "GITHUB_STEP_SUMMARY": str(tmp / "summary.md"), "GITHUB_OUTPUT": str(tmp / "out.txt"),
           "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]}
    env.update({k: _resolve(v, inputs, base) for k, v in SCAN["env"].items()})
    for f in ("summary.md", "out.txt"):
        (tmp / f).unlink(missing_ok=True)
    done = subprocess.run([BASH, "-eo", "pipefail", "-c", SCAN["run"]], cwd=repo, env=env, capture_output=True,
                          text=True, encoding="utf-8", check=False)
    out_file = tmp / "out.txt"
    outputs = dict(ln.split("=", 1) for ln in out_file.read_text(encoding="utf-8").splitlines()) \
        if out_file.exists() else {}
    summary = (tmp / "summary.md").read_text(encoding="utf-8") if (tmp / "summary.md").exists() else ""
    return done.returncode, done.stdout + done.stderr, outputs, summary


@pytest.mark.skipif(BASH is None, reason="bash is required to run the action script")
def test_scan_step_annotates_the_pull_request_and_fails_the_gate(pr_repo, tmp_path):
    repo, base = pr_repo
    code, out, outputs, summary = _run_scan_step(repo, base, tmp_path)
    assert code == 1
    assert "::error file=app/new.py," in out and "legacy.py" not in out.split("SecureScan:")[0]
    assert outputs["diff-aware"] == "true" and outputs["findings"] == "1" and outputs["pre-existing"] == "1"
    assert Path(outputs["sarif"]).exists() and "Failed" in summary


@pytest.mark.skipif(BASH is None, reason="bash is required to run the action script")
def test_scan_step_inputs_are_applied(pr_repo, tmp_path):
    repo, base = pr_repo
    # fail-on above the finding's severity passes; diff=false counts the whole project; globs and rules are split by line
    assert _run_scan_step(repo, base, tmp_path, **{"fail-on": "critical"})[0] == 0
    code, _out, outputs, _s = _run_scan_step(repo, base, tmp_path, diff="false")
    assert code == 1 and outputs["diff-aware"] == "false" and outputs["findings"] == "2"
    code, _out, outputs, _s = _run_scan_step(repo, base, tmp_path, diff="false", exclude="**/legacy.py\n**/new.py")
    assert code == 0 and outputs["findings"] == "0"
    code, _out, outputs, _s = _run_scan_step(repo, base, tmp_path, diff="false", disable="SS001\nsql-injection")
    assert code == 0 and outputs["findings"] == "0"


@pytest.mark.skipif(BASH is None, reason="bash is required to run the action script")
def test_hostile_input_values_are_not_executed(pr_repo, tmp_path):
    repo, base = pr_repo
    marker = tmp_path / "pwned"
    code, out, _o, _s = _run_scan_step(repo, base, tmp_path, path=f"app; touch {marker}",
                                       exclude=f"$(touch {marker})")
    assert not marker.exists()
    assert code == 2 and "not a directory" in out
