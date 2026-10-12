"""Verify a proposed fix by applying it in memory and re-running the deterministic engine."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from securescan import Config, Scanner
from securescan.engine import decode_source

MAX_PROJECT_FILES = 400


def apply_fix(source: str, fix: dict[str, Any]) -> str:
    lines = source.splitlines(keepends=True)
    start, end = int(fix["start_line"]), int(fix["end_line"])
    if not (1 <= start <= end <= len(lines)):
        raise ValueError("fix range outside the file")
    repl = fix["replacement"]
    if repl and not repl.endswith("\n"):
        repl += "\n"
    return "".join(lines[: start - 1]) + repl + "".join(lines[end:])


def _signature(f: Any) -> tuple[str, str, str]:
    return f.rule_id, f.location.file, " ".join(f.snippet.split())


def verify_fix(root: Path, rel_file: str, finding_rule: str, finding_line: int, fix: dict[str, Any],
               config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Rescan the project with the fix applied. A fix is *verified* when the targeted finding is gone and no new
    finding (by rule + normalised code) appears."""
    target = root / rel_file
    try:
        original = decode_source(target.read_bytes())
        patched = apply_fix(original, fix)
        compile(patched, rel_file, "exec", dont_inherit=True)  # the patch must at least be valid Python
    except (OSError, ValueError, SyntaxError) as exc:
        return {"verified": False, "finding_resolved": False, "new_findings": 0,
                "detail": f"the proposed change is not applicable: {exc}"}

    files: dict[str, str] = {}
    py_files = [p for p in root.rglob("*.py") if p.is_file()]
    if len(py_files) <= MAX_PROJECT_FILES:
        for p in py_files:
            try:
                files[p.relative_to(root).as_posix()] = decode_source(p.read_bytes())
            except OSError:
                continue
    files[rel_file] = original

    cfg = Config.from_dict({k: v for k, v in (config or {}).items()
                            if k in {"exclude", "exclude_tests", "disable_rules", "audit", "min_severity"}})
    before = Scanner(cfg).scan_sources(files)
    files_after = dict(files)
    files_after[rel_file] = patched
    after = Scanner(cfg).scan_sources(files_after)

    before_sigs = Counter(_signature(f) for f in before.findings)
    after_sigs = Counter(_signature(f) for f in after.findings)
    resolved = not any(
        f.rule_id == finding_rule and f.location.file == rel_file and abs(f.location.line - finding_line) <= 1
        for f in after.findings
    )
    new = sum((after_sigs - before_sigs).values())
    ok = resolved and new == 0
    if ok:
        detail = "Re-scan with the change applied: the finding is gone and no new findings were introduced."
    elif not resolved:
        detail = "Re-scan with the change applied: the finding is still reported."
    else:
        detail = f"The finding is gone, but the change introduces {new} new finding(s)."
    return {"verified": ok, "finding_resolved": resolved, "new_findings": new, "detail": detail}
