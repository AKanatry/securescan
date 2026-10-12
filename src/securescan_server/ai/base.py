"""Provider-neutral AI assistance interface.

The static-analysis engine stays deterministic. AI is used only on top of its output, for explanation,
fix suggestions and triage hints, and every suggested fix can be re-verified by re-running the engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class AIUnavailable(Exception):
    """The provider could not produce an answer (not configured, rate limited, refused, timed out...)."""


@dataclass(slots=True)
class FindingContext:
    rule_id: str
    rule_name: str
    title: str
    cwe: int | None
    owasp: str
    severity: str
    confidence: str
    category: str
    message: str
    remediation: str
    file: str
    line: int
    snippet: str
    trace: list[dict[str, Any]] = field(default_factory=list)  # [{kind, file, line, message, code}]
    code_window: str = ""  # numbered source lines around the finding (already redacted)
    window_start: int = 1
    window_end: int = 1


EXPLANATION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "why_it_matters": {"type": "string"},
        "attack_scenario": {"type": "string"},
        "fix_steps": {"type": "array", "items": {"type": "string"}},
        "fixed_code": {
            "type": "object",
            "properties": {
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
                "replacement": {"type": "string"},
                "explanation": {"type": "string"},
            },
            "required": ["start_line", "end_line", "replacement", "explanation"],
            "additionalProperties": False,
        },
        "false_positive_likelihood": {"type": "string", "enum": ["low", "medium", "high"]},
        "triage_reasoning": {"type": "string"},
        "references": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "why_it_matters", "attack_scenario", "fix_steps", "false_positive_likelihood",
                 "triage_reasoning", "references"],
    "additionalProperties": False,
}


class Explainer(Protocol):
    name: str

    def explain(self, ctx: FindingContext) -> dict[str, Any]: ...


def normalise_explanation(raw: dict[str, Any], ctx: FindingContext) -> dict[str, Any]:
    """Validate/clamp model output: strings are truncated, the fix range must lie inside the shown window."""

    def s(key: str, limit: int = 2000) -> str:
        v = raw.get(key, "")
        return v.strip()[:limit] if isinstance(v, str) else ""

    def strings(key: str, limit: int, count: int) -> list[str]:
        v = raw.get(key)
        return [x.strip()[:limit] for x in v if isinstance(x, str)][:count] if isinstance(v, list) else []

    steps = strings("fix_steps", 500, 8)
    refs = strings("references", 300, 6)
    likelihood = raw.get("false_positive_likelihood")
    out: dict[str, Any] = {
        "summary": s("summary", 600),
        "why_it_matters": s("why_it_matters"),
        "attack_scenario": s("attack_scenario"),
        "fix_steps": steps,
        "false_positive_likelihood": likelihood if likelihood in {"low", "medium", "high"} else "medium",
        "triage_reasoning": s("triage_reasoning"),
        "references": refs,
        "fixed_code": None,
    }
    fc = raw.get("fixed_code")
    if isinstance(fc, dict):
        try:
            start, end = int(fc["start_line"]), int(fc["end_line"])
            repl = fc["replacement"]
        except (KeyError, TypeError, ValueError):
            start = end = 0
            repl = None
        if isinstance(repl, str) and ctx.window_start <= start <= end <= ctx.window_end and len(repl) < 8000:
            out["fixed_code"] = {"start_line": start, "end_line": end, "replacement": repl,
                                 "explanation": str(fc.get("explanation", ""))[:600]}
    return out
