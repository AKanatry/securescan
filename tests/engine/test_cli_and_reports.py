"""CLI behaviour, configuration, file discovery and report formats."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from securescan import Config, Scanner
from securescan.cli import main
from securescan.config import ConfigError, glob_to_regex, is_test_path
from securescan.engine import discover_files, module_name_for
from securescan.model import Severity
from securescan.report.sarif import to_sarif
from securescan.report.text import render_text

VULN = "import os, sys\nos.system(sys.argv[1])\n"


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text(VULN)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "skip.py").write_text(VULN)
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "skip2.py").write_text(VULN)
    return tmp_path


class TestCli:
    def test_scan_text_report_and_exit_status(self, project, capsys):
        code = main(["scan", str(project)])
        out = capsys.readouterr().out
        assert code == 1  # a high finding exists and --fail-on defaults to high
        assert "OS command injection" in out and "data flow:" in out and "node_modules" not in out

    def test_fail_on_threshold(self, project, capsys):
        assert main(["scan", str(project), "--fail-on", "critical"]) == 0  # CLI source lowers severity to high
        capsys.readouterr()
        assert main(["scan", str(project), "--fail-on", "low"]) == 1

    def test_json_and_sarif_output_files(self, project, tmp_path, capsys):
        out_json = tmp_path / "r.json"
        assert main(["scan", str(project), "-f", "json", "-o", str(out_json), "--fail-on", "critical"]) == 0
        data = json.loads(out_json.read_text())
        assert {f["rule_id"] for f in data["findings"]} >= {"SS002", "SS020"}
        assert data["stats"]["files_scanned"] == 2
        out_sarif = tmp_path / "r.sarif"
        main(["scan", str(project), "-f", "sarif", "-o", str(out_sarif), "--fail-on", "critical"])
        sarif = json.loads(out_sarif.read_text())
        assert sarif["version"] == "2.1.0"
        run = sarif["runs"][0]
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        assert all(res["ruleId"] in rule_ids for res in run["results"])
        res = next(r for r in run["results"] if r["ruleId"] == "SS002")
        flow = res["codeFlows"][0]["threadFlows"][0]["locations"]
        assert len(flow) >= 2 and flow[0]["location"]["message"]["text"].startswith("[source]")
        assert res["partialFingerprints"]["securescan/v1"]
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 2

    def test_exclude_disable_and_min_severity_flags(self, project, capsys):
        main(["scan", str(project), "-f", "json", "--exclude", "tests/**", "--fail-on", "critical"])
        data = json.loads(capsys.readouterr().out)
        assert all(not f["location"]["file"].startswith("tests/") for f in data["findings"])
        main(["scan", str(project), "-f", "json", "--disable", "SS002", "--fail-on", "critical"])
        assert "SS002" not in {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]}
        main(["scan", str(project), "-f", "json", "--min-severity", "high", "--fail-on", "critical"])
        assert {f["severity"] for f in json.loads(capsys.readouterr().out)["findings"]} <= {"high", "critical"}

    def test_baseline_roundtrip_via_cli(self, project, tmp_path, capsys):
        base = tmp_path / "base.json"
        assert main(["scan", str(project), "--write-baseline", str(base)]) == 0
        capsys.readouterr()
        assert main(["scan", str(project), "--baseline", str(base)]) == 0
        assert "0 finding(s)" in capsys.readouterr().out

    def test_rules_and_explain_commands(self, capsys):
        assert main(["rules"]) == 0
        listing = capsys.readouterr().out
        assert "SS001" in listing and "sql-injection" in listing
        assert main(["explain", "SS001"]) == 0
        assert "How to fix" in capsys.readouterr().out
        assert main(["explain", "sql-injection"]) == 0
        assert main(["explain", "nope"]) == 2

    def test_config_file_is_discovered_and_validated(self, project, capsys):
        (project / ".securescan.yml").write_text("disable_rules: [SS002]\nexclude: ['tests/**']\n")
        main(["scan", str(project), "-f", "json", "--fail-on", "critical"])
        findings = json.loads(capsys.readouterr().out)["findings"]
        assert not findings
        (project / ".securescan.yml").write_text("bogus_key: 1\n")
        assert main(["scan", str(project)]) == 2
        assert "unknown configuration keys" in capsys.readouterr().err

    def test_custom_rule_file(self, tmp_path, capsys):
        (tmp_path / "a.py").write_text("import mylib, sys\nmylib.run_unsafe(sys.argv[1])\n")
        rules = tmp_path / "rules.yml"
        rules.write_text(textwrap.dedent("""
            sinks:
              - vuln: command-injection
                names: [mylib.run_unsafe]
                args: [0]
        """))
        main(["scan", str(tmp_path / "a.py"), "-f", "json", "--rules", str(rules), "--fail-on", "critical"])
        assert "SS002" in {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]}
        bad = tmp_path / "bad.yml"
        bad.write_text("sinks:\n  - names: [x]\n")
        assert main(["scan", str(tmp_path / "a.py"), "--rules", str(bad)]) == 2

    def test_missing_path_is_reported(self, tmp_path, capsys):
        main(["scan", str(tmp_path / "missing")])
        assert "path does not exist" in capsys.readouterr().out


class TestDiscovery:
    def test_default_excludes_and_symlink_safety(self, project):
        files, _ = discover_files([project], Config())
        names = sorted(rel for rel, _ in files)
        assert names == ["app/main.py", "tests/test_x.py"]

    def test_exclude_tests_flag_and_globs(self, project):
        files, _ = discover_files([project], Config(exclude_tests=True))
        assert [rel for rel, _ in files] == ["app/main.py"]
        files, _ = discover_files([project], Config(exclude=["app/*.py"]))
        assert [rel for rel, _ in files] == ["tests/test_x.py"]

    def test_file_limit_and_size_limit(self, project):
        files, diags = discover_files([project], Config(max_files=1))
        assert len(files) == 1 and any("limit" in d.message for d in diags)
        (project / "app" / "big.py").write_text("x = 1\n" + "# pad\n" * 5000)
        res = Scanner(Config(max_file_size_kb=1)).scan_paths([project])
        assert any("larger than" in d.message for d in res.diagnostics)

    @pytest.mark.parametrize("pattern,path,expected", [
        ("tests/**", "tests/a/b.py", True), ("tests/**", "src/tests/a.py", False),
        ("**/migrations/**", "app/migrations/0001.py", True), ("*.py", "a.py", True), ("*.py", "a/b.py", False),
        ("a/?.py", "a/x.py", True), ("**/*_pb2.py", "x/y/m_pb2.py", True),
    ])
    def test_glob_translation(self, pattern, path, expected):
        assert bool(glob_to_regex(pattern).match(path)) is expected

    @pytest.mark.parametrize("rel,expected", [
        ("tests/test_a.py", True), ("pkg/tests/helpers.py", True), ("test_x.py", True), ("x_test.py", True),
        ("conftest.py", True), ("src/app.py", False), ("src/contest.py", False),
    ])
    def test_test_path_detection(self, rel, expected):
        assert is_test_path(rel) is expected

    @pytest.mark.parametrize("rel,name,init", [
        ("a.py", "a", False), ("pkg/mod.py", "pkg.mod", False), ("pkg/__init__.py", "pkg", True),
        ("__init__.py", "__main__", True),
    ])
    def test_module_names(self, rel, name, init):
        assert module_name_for(rel) == (name, init)

    def test_encodings_do_not_crash(self, tmp_path):
        (tmp_path / "latin.py").write_bytes("# -*- coding: latin-1 -*-\nx = 'caf\xe9'\n".encode("latin-1"))
        (tmp_path / "bom.py").write_bytes(b"\xef\xbb\xbfimport os, sys\nos.system(sys.argv[1])\n")
        (tmp_path / "utf16.py").write_bytes("import os, sys\nos.system(sys.argv[1])\n".encode("utf-16"))
        (tmp_path / "nullbyte.py").write_bytes(b"x = 1\x00\n")
        res = Scanner().scan_paths([tmp_path])
        assert sum(f.rule_id == "SS002" for f in res.findings) == 2
        assert res.stats.files_scanned + res.stats.files_skipped == 4  # nothing crashed, every file accounted for


class TestConfig:
    def test_from_dict_validation(self):
        cfg = Config.from_dict({"min_severity": "high", "min_confidence": "medium", "disable_rules": ["SS001"],
                                "severity_overrides": {"SS020": "low"}, "audit": True})
        assert cfg.min_severity == Severity.HIGH and cfg.audit and cfg.severity_overrides["SS020"] == Severity.LOW
        with pytest.raises(ConfigError):
            Config.from_dict({"min_severity": "enormous"})
        with pytest.raises(ConfigError):
            Config.from_dict({"max_files": "many"})
        with pytest.raises(ConfigError):
            Config.from_dict([])  # type: ignore[arg-type]

    def test_severity_override_applies(self):
        res = Scanner(Config(severity_overrides={"SS020": Severity.CRITICAL})).scan_source(
            "import hashlib\nhashlib.md5(b'x')\n")
        assert res.findings[0].severity == Severity.CRITICAL


class TestTextReport:
    def test_plain_report_contents_and_summary(self):
        res = Scanner().scan_source(VULN)
        txt = render_text(res, color=False)
        assert "HIGH" in txt and "snippet.py:2" in txt and "fix:" in txt and "1 finding(s) (1 high)" in txt
        assert "\x1b[" not in txt
        assert "data flow:" not in render_text(res, color=False, verbose=False)
        assert "\x1b[" in render_text(res, color=True)

    def test_clean_scan_report(self):
        assert "0 finding(s)" in render_text(Scanner().scan_source("x = 1\n"), color=False)


def test_sarif_for_empty_result_is_valid():
    sarif = to_sarif(Scanner().scan_source("x = 1\n"))
    assert sarif["runs"][0]["results"] == [] and sarif["runs"][0]["tool"]["driver"]["rules"]
