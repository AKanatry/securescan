"""Inline suppressions and baseline files.

Inline::

    os.system(cmd)  # securescan: ignore[SS002]        (specific rules)
    os.system(cmd)  # securescan: ignore               (everything on this line)
    os.system(cmd)  # nosec                            (Bandit-compatible, everything)

A suppression comment on its own line applies to the next code line.
"""

from __future__ import annotations

import io
import json
import re
import tokenize
from pathlib import Path

from securescan.model import Finding

_IGNORE = re.compile(r"securescan:\s*ignore(?:\[([^\]]*)\])?", re.I)
_NOSEC = re.compile(r"\bnosec\b", re.I)

Suppressions = dict[int, set[str] | None]  # line -> rule ids/slugs (None = all)


def parse_suppressions(source: str) -> Suppressions:
    """Return the suppression map for a file. ``None`` means the whole line is suppressed."""
    out: Suppressions = {}
    if "securescan" not in source and "nosec" not in source:
        return out
    lines = source.splitlines()
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return out
    for tok in tokens:
        if tok.type != tokenize.COMMENT:
            continue
        text = tok.string
        ids: set[str] | None
        m = _IGNORE.search(text)
        if m:
            ids = {x.strip() for x in m.group(1).split(",") if x.strip()} if m.group(1) else None
        elif _NOSEC.search(text):
            ids = None
        else:
            continue
        line = tok.start[0]
        target = line
        if lines[line - 1][: tok.start[1]].strip() == "":  # comment-only line: applies to next code line
            target = line + 1
            while target <= len(lines) and not lines[target - 1].strip():
                target += 1
        _merge(out, target, ids)
        if target != line:
            _merge(out, line, ids)
    return out


def parse_template_suppressions(source: str) -> Suppressions:
    """Suppressions in template files: ``{# securescan: ignore[SS006] #}`` (same rules as for Python comments)."""
    out: Suppressions = {}
    if "securescan" not in source and "nosec" not in source:
        return out
    lines = source.splitlines()
    for number, text in enumerate(lines, start=1):
        for comment in re.findall(r"\{#(.*?)#\}", text):
            m = _IGNORE.search(comment)
            if m:
                ids: set[str] | None = {x.strip() for x in m.group(1).split(",") if x.strip()} if m.group(1) else None
            elif _NOSEC.search(comment):
                ids = None
            else:
                continue
            target = number
            if text.strip().startswith("{#") and text.strip().endswith("#}"):  # comment-only line: next code line
                target = number + 1
                while target <= len(lines) and not lines[target - 1].strip():
                    target += 1
            _merge(out, target, ids)
            if target != number:
                _merge(out, number, ids)
    return out


def parse_comment_suppressions(source: str) -> Suppressions:
    """Suppressions in JavaScript / TypeScript: ``// securescan: ignore[SS002]`` or ``/* nosec */`` (also ``// nosec``).

    Same meaning as in Python: on the line it ends, or - for a comment alone on its line - on the next code line.
    """
    out: Suppressions = {}
    if "securescan" not in source and "nosec" not in source:
        return out
    lines = source.splitlines()
    for number, text in enumerate(lines, start=1):
        marker = text.find("//")
        block = text.find("/*")
        starts = [i for i in (marker, block) if i >= 0]
        if not starts:
            continue
        comment = text[min(starts):]
        m = _IGNORE.search(comment)
        if m:
            ids: set[str] | None = {x.strip() for x in m.group(1).split(",") if x.strip()} if m.group(1) else None
        elif _NOSEC.search(comment):
            ids = None
        else:
            continue
        target = number
        if text[:min(starts)].strip() == "":
            target = number + 1
            while target <= len(lines) and not lines[target - 1].strip():
                target += 1
        _merge(out, target, ids)
        if target != number:
            _merge(out, number, ids)
    return out


def _merge(out: Suppressions, line: int, ids: set[str] | None) -> None:
    if line in out and out[line] is None:
        return
    if ids is None:
        out[line] = None
    else:
        out[line] = (out.get(line) or set()) | ids


def is_suppressed(finding: Finding, sup: Suppressions) -> bool:
    start = finding.location.line
    end = max(finding.location.end_line or start, start)
    for line in range(start, min(end, start + 8) + 1):
        if line in sup:
            ids = sup[line]
            if ids is None or finding.rule_id in ids or finding.rule_name in ids:
                return True
    return False


def load_baseline(path: str | Path) -> set[str]:
    p = Path(path)
    if not p.is_file():
        return set()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    return set(data.get("fingerprints", []))


def write_baseline(path: str | Path, findings: list[Finding]) -> None:
    payload = {"version": 1, "fingerprints": sorted({f.fingerprint for f in findings})}
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
