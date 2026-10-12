"""Prioritisation and risk scoring."""

from __future__ import annotations

import pytest

from securescan_server import scoring


def finding(sev: int, conf: int, category="taint", tags=()):
    labels = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
    clabels = {3: "high", 2: "medium", 1: "low"}
    return {"severity_value": sev, "confidence_value": conf, "severity": labels[sev], "confidence": clabels[conf],
            "category": category, "tags": list(tags)}


def test_priority_orders_by_severity_confidence_and_reachability():
    remote = scoring.priority(finding(3, 3, tags=["source:http"]))[0]
    local = scoring.priority(finding(3, 3, tags=["source:cli"]))[0]
    low_conf = scoring.priority(finding(3, 1, tags=["source:http"]))[0]
    crit = scoring.priority(finding(4, 3, tags=["source:http"]))[0]
    assert crit > remote > local > low_conf


def test_priority_penalises_test_code_and_speculative_findings_and_is_bounded():
    base = scoring.priority(finding(4, 3))[0]
    assert scoring.priority(finding(4, 3, tags=["test-code"]))[0] < base
    assert scoring.priority(finding(4, 3, tags=["audit"]))[0] < base
    assert scoring.priority(finding(4, 3, category="secret", tags=["source:http"]))[0] <= 100
    _score, factors = scoring.priority(finding(4, 3, tags=["source:http", "interprocedural"]))
    assert "reachable from a remote entry point" in factors and "crosses function boundaries" in factors


def test_risk_score_is_monotone_saturating_and_graded():
    assert scoring.risk_score({}) == 0
    s1 = scoring.risk_score({4: 1})
    s2 = scoring.risk_score({4: 5})
    s3 = scoring.risk_score({4: 500})
    assert 0 < s1 < s2 < s3 <= 100
    assert scoring.risk_score({0: 1000}) < scoring.risk_score({4: 1})  # info noise never outweighs one critical
    assert scoring.risk_score({1: 10_000}) < scoring.risk_score({4: 5})  # nor can a pile of lows outweigh criticals


@pytest.mark.parametrize("score,grade", [(0, "A"), (4.9, "A"), (5, "B"), (19.9, "B"), (20, "C"), (44, "C"), (45, "D"),
                                         (69, "D"), (70, "F"), (100, "F")])
def test_grade_boundaries(score, grade):
    assert scoring.grade(score) == grade
