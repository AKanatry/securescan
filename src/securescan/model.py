"""Core data model shared by the engine, reporters and the server."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | int | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        try:
            return cls[value.strip().upper()]
        except (KeyError, AttributeError) as exc:  # unknown name, or not a string at all
            raise ValueError(f"unknown severity: {value!r}") from exc

    @property
    def label(self) -> str:
        return self.name.lower()

    def lowered(self) -> Severity:
        return Severity(max(self.value - 1, Severity.INFO))


class Confidence(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, value: str | int | Confidence) -> Confidence:
        if isinstance(value, Confidence):
            return value
        if isinstance(value, int):
            return cls(value)
        try:
            return cls[value.strip().upper()]
        except (KeyError, AttributeError) as exc:
            raise ValueError(f"unknown confidence: {value!r}") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True, slots=True)
class Location:
    file: str
    line: int
    col: int = 0
    end_line: int = 0
    end_col: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "end_line": self.end_line or self.line,
            "end_col": self.end_col,
        }


@dataclass(frozen=True, slots=True)
class TraceStep:
    """One hop of a data-flow path: a source, a propagation, a call boundary or a sink."""

    kind: str  # source | assign | call | return | sanitizer | sink
    location: Location
    message: str
    code: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "location": self.location.to_dict(),
            "message": self.message,
            "code": self.code,
        }


@dataclass(slots=True)
class Trace:
    """An explainable source-to-sink path."""

    source_kind: str
    steps: list[TraceStep]

    def to_dict(self) -> dict[str, Any]:
        return {"source_kind": self.source_kind, "steps": [s.to_dict() for s in self.steps]}


@dataclass(slots=True)
class Finding:
    rule_id: str
    rule_name: str
    title: str
    category: str  # taint | pattern | secret
    cwe: int | None
    owasp: str
    severity: Severity
    confidence: Confidence
    message: str
    location: Location
    snippet: str = ""
    remediation: str = ""
    traces: list[Trace] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    fingerprint: str = ""

    def compute_fingerprint(self) -> str:
        """Location-stable identity: survives line shifts, changes when the flagged code changes."""
        norm = " ".join(self.snippet.split())
        raw = f"{self.rule_id}|{self.location.file}|{norm}"
        self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:24]
        return self.fingerprint

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "title": self.title,
            "category": self.category,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "severity": self.severity.label,
            "confidence": self.confidence.label,
            "message": self.message,
            "location": self.location.to_dict(),
            "snippet": self.snippet,
            "remediation": self.remediation,
            "traces": [t.to_dict() for t in self.traces],
            "tags": self.tags,
            "fingerprint": self.fingerprint,
        }


@dataclass(slots=True)
class Diagnostic:
    """A non-finding problem encountered while scanning (parse error, skipped file...)."""

    file: str
    level: str  # error | warning | info
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"file": self.file, "level": self.level, "message": self.message}


@dataclass(slots=True)
class ScanStats:
    files_scanned: int = 0
    files_skipped: int = 0
    templates_scanned: int = 0
    lines_of_code: int = 0
    functions_analyzed: int = 0
    taint_iterations: int = 0
    duration_ms: float = 0.0
    phase_ms: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "templates_scanned": self.templates_scanned,
            "lines_of_code": self.lines_of_code,
            "functions_analyzed": self.functions_analyzed,
            "taint_iterations": self.taint_iterations,
            "duration_ms": round(self.duration_ms, 2),
            "phase_ms": {k: round(v, 2) for k, v in self.phase_ms.items()},
        }


@dataclass(slots=True)
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    suppressed: int = 0
    entry_points: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings],
            "entry_points": self.entry_points,
            "diagnostics": [d.to_dict() for d in self.diagnostics],
            "stats": self.stats.to_dict(),
            "suppressed": self.suppressed,
        }

    def counts_by_severity(self) -> dict[str, int]:
        out = {s.label: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.label] += 1
        return out
