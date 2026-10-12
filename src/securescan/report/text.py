"""Human-readable terminal report."""

from __future__ import annotations

import os
import sys
from typing import TextIO

from securescan.model import ScanResult, Severity

_COLORS = {Severity.CRITICAL: "\x1b[1;97;41m", Severity.HIGH: "\x1b[1;31m", Severity.MEDIUM: "\x1b[33m",
           Severity.LOW: "\x1b[36m", Severity.INFO: "\x1b[2m"}
_RESET, _BOLD, _DIM = "\x1b[0m", "\x1b[1m", "\x1b[2m"


def _use_color(stream: TextIO) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ


def render_text(result: ScanResult, *, color: bool | None = None, verbose: bool = True,
                stream: TextIO | None = None) -> str:
    stream = stream or sys.stdout
    use = _use_color(stream) if color is None else color

    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if use else text

    out: list[str] = []
    for f in result.findings:
        badge = paint(_COLORS[f.severity], f" {f.severity.label.upper()} ")
        cwe = f"CWE-{f.cwe}" if f.cwe else ""
        meta = f"{f.rule_id} {cwe} confidence:{f.confidence.label}"
        out.append(f"{badge} {paint(_BOLD, f.title)}  {paint(_DIM, meta)}")
        out.append(f"  {f.location.file}:{f.location.line}:{f.location.col + 1}")
        out.append(f"  {f.message}")
        if f.snippet:
            out.append(paint(_DIM, f"  > {f.snippet}"))
        if verbose and f.traces:
            out.append(paint(_DIM, "  data flow:"))
            for i, s in enumerate(f.traces[0].steps, 1):
                out.append(paint(_DIM, f"    {i}. {s.location.file}:{s.location.line}  {s.message}"))
        out.append(paint(_DIM, f"  fix: {f.remediation}"))
        out.append("")
    counts = result.counts_by_severity()
    summary = ", ".join(f"{counts[s.label]} {s.label}" for s in sorted(Severity, reverse=True) if counts[s.label])
    st = result.stats
    out.append(paint(_BOLD, f"{len(result.findings)} finding(s)") + (f" ({summary})" if summary else "")
               + (f", {result.suppressed} suppressed" if result.suppressed else ""))
    out.append(paint(_DIM, f"{st.files_scanned} files, {st.lines_of_code:,} lines, "
                           f"{st.functions_analyzed} functions analysed in {st.duration_ms / 1000:.2f}s"))
    for d in result.diagnostics:
        if d.level == "error":
            out.append(paint("\x1b[31m", f"error: {d.file}: {d.message}"))
    return "\n".join(out)
