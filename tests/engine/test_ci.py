"""``securescan ci``: annotations, job summary and diff-aware gating."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path, PurePosixPath

import pytest

from securescan.ci import Diff, annotation, annotation_lines, git_diff, in_diff, parse_unified_diff
from securescan.cli import main
from securescan.model import Confidence, Finding, Location, Severity
from tests.engine.helpers import findings

SQLI = '''
import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/user")
def user():
    name = request.args.get("name")
    sqlite3.connect("db").cursor().execute("SELECT * FROM t WHERE n = '%s'" % name)
    return "ok"
'''
CLEAN = '''
from flask import Flask
app = Flask(__name__)

@app.route("/")
def index():
    return "ok"
'''


def _finding(sev: Severity, line: int = 1, file: str = "a.py", title: str = "T", message: str = "m") -> Finding:
    return Finding(rule_id="SS999", rule_name="x", title=title, category="pattern", cwe=None, owasp="",
                   severity=sev, confidence=Confidence.HIGH, message=message, location=Location(file, line, 0, line))


# ------------------------------------------------------------------------------------------------ diff
def test_parse_unified_diff_collects_added_line_ranges():
    text = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -3,0 +4,2 @@ def f():
+x
+y
@@ -10 +12 @@ def g():
-old
+new
@@ -20,2 +21,0 @@ def h():
-gone
-gone
diff --git a/gone.py b/gone.py
--- a/gone.py
+++ /dev/null
@@ -1,3 +0,0 @@
-a
diff --git a/new file.py b/new file.py
--- /dev/null
+++ b/new file.py\t
@@ -0,0 +1,5 @@
"""
    d = parse_unified_diff(text)
    assert d.files == {"app.py": [(4, 5), (12, 12)], "new file.py": [(1, 5)]}
    assert d.touches("app.py", 5) and d.touches("app.py", 1, 4) and d.touches("app.py", 12)
    assert not d.touches("app.py", 6, 11) and not d.touches("app.py", 21)  # a pure deletion adds nothing
    assert not d.touches("gone.py", 1) and not d.touches("other.py", 1)


def test_in_diff_counts_trace_steps_not_only_the_primary_location():
    f = findings(SQLI, "SS001")[0]
    sink_line = f.location.line
    src_line = f.traces[0].steps[0].location.line
    assert src_line < sink_line
    root = PurePosixPath(".")
    assert in_diff(f, Diff({"app.py": [(sink_line, sink_line)]}), root)
    assert in_diff(f, Diff({"app.py": [(src_line, src_line)]}), root)  # new source feeding an old sink
    assert not in_diff(f, Diff({"app.py": [(1, 1)]}), root)
    assert in_diff(f, Diff({"pkg/app.py": [(sink_line, sink_line)]}), PurePosixPath("pkg"))  # scan root is a subdir


# ------------------------------------------------------------------------------------------- annotations
def test_annotation_format_and_escaping():
    f = _finding(Severity.HIGH, line=7, file="pkg/a.py", title="Bad: thing, really", message="100% bad\nsecond line")
    f.remediation = "Fix it"
    line = annotation(f, PurePosixPath("src"))
    assert line.startswith("::error file=src/pkg/a.py,line=7,endLine=7,col=1,title=SS999 Bad%3A thing%2C really::")
    assert "100%25 bad%0Asecond line%0AHow to fix: Fix it" in line
    assert "\n" not in line and "\r" not in line
    assert annotation(_finding(Severity.MEDIUM), PurePosixPath(".")).startswith("::warning ")
    assert annotation(_finding(Severity.LOW), PurePosixPath(".")).startswith("::notice ")


def test_annotation_mentions_where_untrusted_input_enters():
    f = findings(SQLI, "SS001")[0]
    assert "Untrusted input enters at app.py:" in annotation(f, PurePosixPath("."))


def test_annotations_are_capped_per_level_keeping_the_most_severe():
    fs = [_finding(Severity.HIGH, line=i + 1) for i in range(15)] + [_finding(Severity.CRITICAL, line=99)]
    lines, omitted = annotation_lines(fs, PurePosixPath("."), per_level=10)
    assert len(lines) == 10 and omitted == 6
    assert "line=99" in lines[0]  # the critical one is kept and ranked first
    lines, omitted = annotation_lines([_finding(Severity.LOW)] * 3 + [_finding(Severity.MEDIUM)], PurePosixPath("."), 2)
    assert (len(lines), omitted) == (3, 1)  # the cap applies per level: 2 notices + 1 warning


# ---------------------------------------------------------------------------------------- git end to end
def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t", "-c", "commit.gpgsign=false",
                           *args], cwd=repo, capture_output=True, text=True, check=True)
    return done.stdout.strip()


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "legacy.py").write_text(SQLI, encoding="utf-8")  # a pre-existing finding
    (r / "src" / "ok.py").write_text(CLEAN, encoding="utf-8")
    _git(r, "init", "-q")
    _git(r, "add", "-A")
    _git(r, "commit", "-qm", "base")
    return r


def _commit_change(repo: Path) -> str:
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "src" / "new.py").write_text(SQLI, encoding="utf-8")  # a new finding
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "change")
    return base


def _ci(repo: Path, monkeypatch, capsys, *extra: str, scan: str = "src"):
    summary, out = repo.parent / "summary.md", repo.parent / "output.txt"
    for p in (summary, out):
        p.unlink(missing_ok=True)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    code = main(["ci", str(repo / scan), "--workspace", str(repo), *extra])
    text = capsys.readouterr().out
    outputs = dict(line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines())
    return code, text, summary.read_text(encoding="utf-8"), outputs


def test_diff_aware_run_reports_only_the_change(repo, monkeypatch, capsys):
    base = _commit_change(repo)
    code, out, summary, outputs = _ci(repo, monkeypatch, capsys, "--diff-base", base, "--sarif-out",
                                      str(repo.parent / "r.sarif"))
    annotations = [ln for ln in out.splitlines() if ln.startswith("::")]
    assert code == 1
    assert len(annotations) == 1 and "file=src/new.py," in annotations[0] and "SQL injection" in annotations[0]
    assert outputs["findings"] == "1" and outputs["blocking"] == "1" and outputs["pre-existing"] == "1"
    assert outputs["total"] == "2" and outputs["diff-aware"] == "true"
    assert "❌ **Failed**" in summary and "pre-existing" in summary
    assert "[`src/new.py:" in summary and "https://github.com/o/r/blob/abc123/src/new.py#L" in summary
    sarif = json.loads((repo.parent / "r.sarif").read_text(encoding="utf-8"))
    assert len(sarif["runs"][0]["results"]) == 2  # SARIF always carries the whole project


def test_a_change_that_adds_no_findings_passes_despite_legacy_ones(repo, monkeypatch, capsys):
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "src" / "ok.py").write_text(CLEAN + "\n# harmless\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "comment")
    code, out, summary, outputs = _ci(repo, monkeypatch, capsys, "--diff-base", base)
    assert code == 0 and not [ln for ln in out.splitlines() if ln.startswith("::")]
    assert outputs["findings"] == "0" and outputs["pre-existing"] == "1"
    assert "✅ **Passed**" in summary


def test_new_untrusted_source_feeding_an_unchanged_sink_is_flagged(repo, monkeypatch, capsys):
    safe = SQLI.replace('request.args.get("name")', '"fixed"')
    (repo / "src" / "legacy.py").write_text(safe, encoding="utf-8")
    _git(repo, "commit", "-qam", "make legacy safe")
    base = _git(repo, "rev-parse", "HEAD")
    (repo / "src" / "legacy.py").write_text(SQLI, encoding="utf-8")  # only the source line changes
    _git(repo, "commit", "-qam", "regress")
    code, out, _summary, outputs = _ci(repo, monkeypatch, capsys, "--diff-base", base)
    assert code == 1 and outputs["findings"] == "1"
    assert "file=src/legacy.py," in out


def test_without_a_diff_base_everything_counts(repo, monkeypatch, capsys):
    code, _out, summary, outputs = _ci(repo, monkeypatch, capsys)
    assert code == 1 and outputs["findings"] == "1" and outputs["diff-aware"] == "false"
    assert "in the project" in summary


def test_fail_on_threshold_decides_the_exit_code(repo, monkeypatch, capsys):
    assert _ci(repo, monkeypatch, capsys, "--fail-on", "critical")[0] == 0  # SQL injection is high, not critical
    assert _ci(repo, monkeypatch, capsys, "--fail-on", "high")[0] == 1


def test_unresolvable_or_hostile_base_falls_back_to_a_full_report(repo, monkeypatch, capsys):
    for bad in ("0" * 40, "--output=pwned.txt", "no/such-branch"):
        code, out, _summary, outputs = _ci(repo, monkeypatch, capsys, f"--diff-base={bad}")  # bound form, as the action does
        assert "::warning title=SecureScan::could not compute the diff" in out
        assert outputs["diff-aware"] == "false" and code == 1
    assert not (repo / "pwned.txt").exists()
    assert git_diff("--output=x", repo) is None


def test_scanning_the_repository_root_uses_plain_paths(repo, monkeypatch, capsys):
    base = _commit_change(repo)
    code, out, _summary, _outputs = _ci(repo, monkeypatch, capsys, "--diff-base", base, scan=".")
    assert code == 1 and "file=src/new.py," in out


def test_bad_path_and_bad_config_are_reported_as_errors(repo, monkeypatch, capsys):
    assert main(["ci", str(repo / "missing"), "--workspace", str(repo)]) == 2
    assert "::error::scan path is not a directory" in capsys.readouterr().out
    (repo / "src" / ".securescan.yml").write_text("min_severity: [not, valid]\n", encoding="utf-8")
    assert main(["ci", str(repo / "src"), "--workspace", str(repo)]) == 2
    assert capsys.readouterr().out.startswith("::error title=SecureScan configuration::")
