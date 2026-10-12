"""GitHub Actions integration: pull-request annotations, a job summary and diff-aware gating.

``securescan ci`` runs a normal scan and then reports it the way a CI system wants it:

* workflow commands (``::error file=...``) that GitHub renders as inline annotations on the pull request,
* a Markdown job summary (``$GITHUB_STEP_SUMMARY``) and step outputs (``$GITHUB_OUTPUT``),
* optionally a SARIF file for code scanning.

With a diff base the *change* is judged, not the whole project: a finding is "in scope" when it, or any step of its
data-flow trace, sits on a line the pull request added or modified. The whole project is still analysed (taint
analysis needs it), but findings that were already there are only counted, so a legacy codebase does not fail every PR.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from securescan.model import Finding, Location, ScanResult, Severity
from securescan.report.sarif import to_sarif

# GitHub renders at most 10 annotations of each level per step (and 50 per job).
DEFAULT_MAX_ANNOTATIONS = 10

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "notice", Severity.INFO: "notice"}
_BADGE = {Severity.CRITICAL: "🔴 Critical", Severity.HIGH: "🟠 High", Severity.MEDIUM: "🟡 Medium",
          Severity.LOW: "🔵 Low", Severity.INFO: "⚪ Info"}
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_SAFE_REF = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._/\-]*$")
_SUMMARY_ROWS = 50


# ------------------------------------------------------------------------------------------------ diff
@dataclass
class Diff:
    """Added/modified line ranges per repository-relative path (new side of a ``-U0`` unified diff)."""

    files: dict[str, list[tuple[int, int]]] = field(default_factory=dict)

    def touches(self, path: str, start: int, end: int = 0) -> bool:
        ranges = self.files.get(path)
        if not ranges:
            return False
        end = max(end, start)
        return any(a <= end and start <= b for a, b in ranges)


def _diff_path(raw: str) -> str:
    raw = raw.split("\t", 1)[0].strip()
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        raw = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return raw[2:] if raw.startswith("b/") else raw


def parse_unified_diff(text: str) -> Diff:
    files: dict[str, list[tuple[int, int]]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            current = None if target.strip() == "/dev/null" else _diff_path(target)
            if current is not None:
                files.setdefault(current, [])
        elif current is not None and (m := _HUNK.match(line)):
            start = int(m[1])
            count = 1 if m[2] is None else int(m[2])
            if count:  # a pure deletion adds no lines
                files[current].append((start, start + count - 1))
    return Diff(files)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", check=False)


def git_diff(base: str, cwd: Path) -> Diff | None:
    """Lines changed between ``base`` and ``HEAD``; ``None`` when the base commit cannot be resolved."""
    if not _SAFE_REF.match(base):
        return None
    have = f"{base}^{{commit}}"
    if _git(cwd, "cat-file", "-e", have).returncode != 0:
        _git(cwd, "fetch", "--no-tags", "--depth=1", "origin", base)  # shallow checkouts lack the base commit
        if _git(cwd, "cat-file", "-e", have).returncode != 0:
            return None
    done = _git(cwd, "-c", "core.quotepath=false", "diff", "-U0", "--no-color", "--no-ext-diff", "--no-renames",
                base, "HEAD", "--")
    return parse_unified_diff(done.stdout) if done.returncode == 0 else None


def repo_root(cwd: Path) -> Path:
    done = _git(cwd, "rev-parse", "--show-toplevel")
    return Path(done.stdout.strip()).resolve() if done.returncode == 0 and done.stdout.strip() else cwd.resolve()


def _repo_path(prefix: PurePosixPath, file: str) -> str:
    return (prefix / file).as_posix()


def in_diff(f: Finding, diff: Diff, prefix: PurePosixPath) -> bool:
    """True when the finding or any step of its data-flow trace is on a changed line."""
    locs: list[Location] = [f.location, *(s.location for t in f.traces for s in t.steps)]
    return any(diff.touches(_repo_path(prefix, loc.file), loc.line, loc.end_line) for loc in locs)


# ------------------------------------------------------------------------------------------- annotations
def _esc_data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(s: str) -> str:
    return _esc_data(s).replace(":", "%3A").replace(",", "%2C")


def _ranked(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, -f.confidence, f.location.file, f.location.line))


def annotation(f: Finding, prefix: PurePosixPath) -> str:
    loc = f.location
    props = [f"file={_esc_prop(_repo_path(prefix, loc.file))}", f"line={max(loc.line, 1)}"]
    if loc.end_line >= loc.line > 0:
        props.append(f"endLine={loc.end_line}")
    if loc.col >= 0 and loc.end_line in (0, loc.line):  # columns only make sense on a single line
        props.append(f"col={loc.col + 1}")
    props.append(f"title={_esc_prop(f'{f.rule_id} {f.title}')}")
    text = f.message
    if f.traces and f.traces[0].steps:
        src = f.traces[0].steps[0].location
        if (src.file, src.line) != (loc.file, loc.line):
            text += f"\nUntrusted input enters at {_repo_path(prefix, src.file)}:{src.line}."
    if f.remediation:
        text += f"\nHow to fix: {f.remediation}"
    return f"::{_LEVEL[f.severity]} {','.join(props)}::{_esc_data(text)}"


def annotation_lines(findings: list[Finding], prefix: PurePosixPath,
                     per_level: int = DEFAULT_MAX_ANNOTATIONS) -> tuple[list[str], int]:
    """Annotation commands for the most severe findings, at most ``per_level`` of each level; and the number omitted."""
    used = {"error": 0, "warning": 0, "notice": 0}
    lines: list[str] = []
    omitted = 0
    for f in _ranked(findings):
        level = _LEVEL[f.severity]
        if used[level] >= per_level:
            omitted += 1
            continue
        used[level] += 1
        lines.append(annotation(f, prefix))
    return lines, omitted


# ----------------------------------------------------------------------------------------------- summary
def _cell(text: str, limit: int = 140) -> str:
    one = " ".join(text.split())
    if len(one) > limit:
        one = one[: limit - 1] + "…"
    return one.replace("|", "\\|")


def _location_cell(f: Finding, prefix: PurePosixPath, env: Mapping[str, str]) -> str:
    path = _repo_path(prefix, f.location.file)
    label = f"{path}:{f.location.line}"
    server, repo, sha = env.get("GITHUB_SERVER_URL"), env.get("GITHUB_REPOSITORY"), env.get("GITHUB_SHA")
    if server and repo and sha:
        return f"[`{label}`]({server}/{repo}/blob/{sha}/{path}#L{max(f.location.line, 1)})"
    return f"`{label}`"


def _counts(findings: list[Finding]) -> str:
    parts = [f"{sum(1 for f in findings if f.severity == s)} {s.label}" for s in sorted(Severity, reverse=True)
             if any(f.severity == s for f in findings)]
    return ", ".join(parts) if parts else "none"


def render_summary(result: ScanResult, scoped: list[Finding], pre_existing: list[Finding], *, prefix: PurePosixPath,
                   fail_on: Severity, blocking: int, diff_mode: bool, omitted: int,
                   env: Mapping[str, str] | None = None) -> str:
    env = env or {}
    lines = ["## SecureScan", ""]
    verdict = f"❌ **Failed** — {blocking} finding(s) at or above `{fail_on.label}`" if blocking else \
        f"✅ **Passed** — nothing at or above `{fail_on.label}`"
    scope = "in this change" if diff_mode else "in the project"
    lines += [f"{verdict}  ", f"**{len(scoped)}** finding(s) {scope}: {_counts(scoped)}", ""]
    if diff_mode and pre_existing:
        lines += [f"{len(pre_existing)} pre-existing finding(s) on lines this change does not touch were not "
                  f"counted ({_counts(pre_existing)}).", ""]
    if scoped:
        lines += ["| Severity | Finding | Location | Details |", "| --- | --- | --- | --- |"]
        for f in _ranked(scoped)[:_SUMMARY_ROWS]:
            lines.append(f"| {_BADGE[f.severity]} | {_cell(f'{f.rule_id} {f.title}', 60)} | "
                         f"{_location_cell(f, prefix, env)} | {_cell(f.message)} |")
        if len(scoped) > _SUMMARY_ROWS:
            lines.append(f"\n…and {len(scoped) - _SUMMARY_ROWS} more.")
        lines.append("")
    if omitted:
        lines += [f"> {omitted} finding(s) are not shown as inline annotations (GitHub shows at most "
                  f"{DEFAULT_MAX_ANNOTATIONS} per level). Upload SARIF to see all of them in code scanning.", ""]
    exposed = [e for e in result.entry_points if e.get("findings")]
    st = result.stats
    footer = f"{st.files_scanned} files, {st.lines_of_code:,} lines, {st.functions_analyzed:,} functions analysed"
    if result.entry_points:
        footer += f" · {len(result.entry_points)} entry points, {len(exposed)} with reachable findings"
    if result.suppressed:
        footer += f" · {result.suppressed} suppressed"
    lines += [f"<sub>{footer}</sub>", ""]
    return "\n".join(lines)


# ----------------------------------------------------------------------------------------------- command
def _append(path: str | None, text: str) -> None:
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)


def run_ci(result: ScanResult, *, scan_root: Path, fail_on: Severity, diff_base: str | None = None,
           workspace: Path | None = None, per_level: int = DEFAULT_MAX_ANNOTATIONS, sarif_out: str | None = None,
           summary_file: str | None = None, output_file: str | None = None,
           env: Mapping[str, str] | None = None) -> int:
    """Report ``result`` for CI. Returns the process exit status (1 when a finding in scope reaches ``fail_on``)."""
    env = os.environ if env is None else env
    cwd = (workspace or Path.cwd()).resolve()
    top = repo_root(cwd)
    try:
        prefix = PurePosixPath(scan_root.resolve().relative_to(top).as_posix())
    except ValueError:
        prefix = PurePosixPath(".")
        print("::warning::the scanned path is outside the repository; annotation paths may not resolve")

    diff = git_diff(diff_base, cwd) if diff_base else None
    if diff_base and diff is None:
        print(f"::warning title=SecureScan::could not compute the diff against {_esc_data(diff_base)}; reporting every "
              "finding. Use actions/checkout with fetch-depth: 0 for diff-aware reporting.")
    diff_mode = diff is not None
    if diff is not None:
        flags = [in_diff(f, diff, prefix) for f in result.findings]
        scoped = [f for f, hit in zip(result.findings, flags, strict=True) if hit]
        pre_existing = [f for f, hit in zip(result.findings, flags, strict=True) if not hit]
    else:
        scoped, pre_existing = list(result.findings), []

    lines, omitted = annotation_lines(scoped, prefix, per_level)
    for ln in lines:
        print(ln)
    blocking = sum(1 for f in scoped if f.severity >= fail_on)
    scope = "in this change" if diff_mode else "in the project"
    print(f"SecureScan: {len(scoped)} finding(s) {scope} ({_counts(scoped)}); {blocking} at or above "
          f"{fail_on.label}" + (f"; {len(pre_existing)} pre-existing not counted" if pre_existing else ""))

    _append(summary_file if summary_file is not None else env.get("GITHUB_STEP_SUMMARY"),
            render_summary(result, scoped, pre_existing, prefix=prefix, fail_on=fail_on, blocking=blocking,
                           diff_mode=diff_mode, omitted=omitted, env=env))
    outputs = {"findings": len(scoped), "blocking": blocking, "total": len(result.findings),
               "pre-existing": len(pre_existing), "diff-aware": str(diff_mode).lower()}
    if sarif_out:
        Path(sarif_out).write_text(json.dumps(to_sarif(result), indent=2), encoding="utf-8")
        outputs["sarif"] = sarif_out
    _append(output_file if output_file is not None else env.get("GITHUB_OUTPUT"),
            "".join(f"{k}={v}\n" for k, v in outputs.items()))
    return 1 if blocking else 0
