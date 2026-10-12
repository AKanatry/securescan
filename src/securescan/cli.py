"""Command line interface: ``securescan scan|rules|explain``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from securescan import __version__
from securescan.ci import DEFAULT_MAX_ANNOTATIONS, run_ci
from securescan.config import Config, ConfigError
from securescan.engine import Scanner
from securescan.model import Confidence, ScanResult, Severity
from securescan.report.sarif import to_sarif
from securescan.report.text import render_text
from securescan.rules.catalog import all_rules, get_rule
from securescan.rules.spec import SpecError
from securescan.suppress import write_baseline


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="securescan", description="Static security analysis for Python.")
    p.add_argument("--version", action="version", version=f"securescan {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan files or directories")
    s.add_argument("paths", nargs="+", help="files or directories to scan")
    s.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    s.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    _add_scan_options(s)
    s.add_argument("--write-baseline", help="write the current findings to a baseline file and exit 0")
    s.add_argument("--no-trace", action="store_true", help="omit data-flow traces from the text report")

    c = sub.add_parser("ci", help="scan for CI: GitHub annotations, a job summary and diff-aware gating")
    c.add_argument("path", nargs="?", default=".", help="project directory to scan (default: .)")
    c.add_argument("--diff-base", help="git ref/sha to compare against; only findings on changed lines are reported "
                                       "and counted")
    c.add_argument("--sarif-out", help="also write the full SARIF report (all findings) to this file")
    c.add_argument("--max-annotations", type=int, default=DEFAULT_MAX_ANNOTATIONS,
                   help="annotations per level (error/warning/notice); GitHub renders at most 10")
    c.add_argument("--workspace", help="repository root (default: the current directory)")
    _add_scan_options(c)

    sub.add_parser("rules", help="list all rules")
    e = sub.add_parser("explain", help="describe a rule")
    e.add_argument("rule", help="rule id (SS001) or name (sql-injection)")
    return p


def _add_scan_options(s: argparse.ArgumentParser) -> None:
    """Options shared by ``scan`` and ``ci``."""
    s.add_argument("-c", "--config", help="path to a .securescan.yml (default: discovered in the scan root)")
    s.add_argument("--min-severity", choices=[x.label for x in Severity])
    s.add_argument("--min-confidence", choices=[x.label for x in Confidence])
    s.add_argument("--fail-on", choices=[x.label for x in Severity], default="high",
                   help="exit with status 1 if a finding at or above this severity exists (default: high)")
    s.add_argument("--exclude", action="append", default=[], help="glob to exclude (repeatable)")
    s.add_argument("--disable", action="append", default=[], help="rule id or name to disable (repeatable)")
    s.add_argument("--rules", action="append", default=[], help="extra taint-rule YAML file (repeatable)")
    s.add_argument("--audit", action="store_true", help="include low-confidence, speculative findings")
    s.add_argument("--baseline", help="ignore findings recorded in this baseline file")


def _scan(args: argparse.Namespace, paths: list[str]) -> ScanResult:
    cfg = Config.load(args.config) if args.config else Config.discover(paths[0])
    if args.min_severity:
        cfg.min_severity = Severity.parse(args.min_severity)
    if args.min_confidence:
        cfg.min_confidence = Confidence.parse(args.min_confidence)
    cfg.exclude += args.exclude
    cfg.disable_rules |= set(args.disable)
    cfg.custom_rules += args.rules
    cfg.audit = cfg.audit or args.audit
    if args.baseline:
        cfg.baseline = args.baseline
    return Scanner(cfg).scan_paths(paths)


def cmd_ci(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.is_dir():
        print(f"::error::scan path is not a directory: {args.path}")
        return 2
    try:
        result = _scan(args, [args.path])
    except (ConfigError, SpecError) as exc:
        print(f"::error title=SecureScan configuration::{exc}")
        return 2
    return run_ci(result, scan_root=root, fail_on=Severity.parse(args.fail_on), diff_base=args.diff_base or None,
                  workspace=Path(args.workspace) if args.workspace else None, per_level=args.max_annotations,
                  sarif_out=args.sarif_out)


def cmd_rules() -> int:
    for r in all_rules():
        cwe = f"CWE-{r.cwe}" if r.cwe else ""
        print(f"{r.id}  {r.severity:<8} {cwe:<9} {r.name:<28} {r.title}")
    return 0


def cmd_explain(key: str) -> int:
    try:
        r = get_rule(key)
    except KeyError:
        print(f"unknown rule: {key}", file=sys.stderr)
        return 2
    print(f"{r.id} {r.name} - {r.title}\n  severity: {r.severity}   CWE-{r.cwe}   {r.owasp}\n")
    print(f"{r.description}\n\nHow to fix: {r.remediation}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        result = _scan(args, args.paths)
    except (ConfigError, SpecError) as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2

    if args.write_baseline:
        write_baseline(args.write_baseline, result.findings)
        print(f"baseline with {len(result.findings)} finding(s) written to {args.write_baseline}")
        return 0

    if args.format == "json":
        rendered = json.dumps(result.to_dict(), indent=2)
    elif args.format == "sarif":
        rendered = json.dumps(to_sarif(result), indent=2)
    else:
        rendered = render_text(result, verbose=not args.no_trace, color=False if args.output else None)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"report written to {args.output} ({len(result.findings)} finding(s))", file=sys.stderr)
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(rendered)
    threshold = Severity.parse(args.fail_on)
    return 1 if any(f.severity >= threshold for f in result.findings) else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        return cmd_rules()
    if args.command == "explain":
        return cmd_explain(args.rule)
    if args.command == "ci":
        return cmd_ci(args)
    return cmd_scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
