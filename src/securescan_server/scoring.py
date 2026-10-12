"""Explainable prioritisation and project risk scoring."""

from __future__ import annotations

import math
from typing import Any

SEVERITY_WEIGHT = {4: 100.0, 3: 70.0, 2: 40.0, 1: 15.0, 0: 5.0}
CONFIDENCE_FACTOR = {3: 1.0, 2: 0.75, 1: 0.45}
RISK_WEIGHT = {4: 10.0, 3: 5.0, 2: 2.0, 1: 0.5, 0: 0.1}
# Low-severity noise must not be able to out-weigh real problems: counts above the cap stop adding risk.
RISK_COUNT_CAP = {1: 60.0, 0: 20.0}


def priority(finding: dict[str, Any]) -> tuple[float, list[str]]:
    """Return (score 0-100, human-readable factors). Higher means fix sooner."""
    sev = int(finding["severity_value"])
    conf = int(finding["confidence_value"])
    score = SEVERITY_WEIGHT[sev] * CONFIDENCE_FACTOR[conf]
    factors = [f"{finding['severity']} severity", f"{finding['confidence']} confidence"]
    tags = set(finding.get("tags") or [])
    if "source:http" in tags or "source:network" in tags:
        score *= 1.15
        factors.append("reachable from a remote entry point")
    elif finding["category"] == "taint":
        factors.append("requires local access to supply input")
    if finding["category"] == "secret":
        score *= 1.1
        factors.append("live credential exposure")
    if "interprocedural" in tags:
        factors.append("crosses function boundaries")
    if "test-code" in tags:
        score *= 0.4
        factors.append("located in test code")
    if "audit" in tags:
        score *= 0.6
        factors.append("speculative (unvalidated parameter)")
    return round(min(score, 100.0), 1), factors


def risk_score(counts_by_severity: dict[int, float]) -> float:
    """Saturating 0-100 score from confidence-weighted finding counts (0 = clean)."""
    raw = sum(RISK_WEIGHT[s] * min(n, RISK_COUNT_CAP.get(s, float("inf"))) for s, n in counts_by_severity.items())
    return round(100.0 * (1.0 - math.exp(-raw / 40.0)), 1)


def grade(score: float) -> str:
    if score < 5:
        return "A"
    if score < 20:
        return "B"
    if score < 45:
        return "C"
    if score < 70:
        return "D"
    return "F"
