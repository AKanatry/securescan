"""Fail the build when detection quality regresses.

    python benchmarks/run_benchmark.py            # writes benchmarks/results/benchmark.json
    python benchmarks/check_thresholds.py

Thresholds are deliberately a little below the current scores so noise-free refactors pass, but a real regression
(a rule that stops firing, or a new false-positive pattern) does not.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

RESULTS = Path(__file__).resolve().parent / "results" / "benchmark.json"

OVERALL_PRECISION = 0.95
OVERALL_RECALL = 0.95
PER_RULE_RECALL = 0.80  # every rule with labeled cases must keep finding most of them
MIN_LABELED = 100  # guards against the corpus silently shrinking


def main() -> int:
    if not RESULTS.exists():
        print("run benchmarks/run_benchmark.py first", file=sys.stderr)
        return 2
    report = json.loads(RESULTS.read_text(encoding="utf-8"))
    ss = report["securescan"]
    problems: list[str] = []
    if report["truth"] < MIN_LABELED:
        problems.append(f"corpus shrank: {report['truth']} labeled lines (< {MIN_LABELED})")
    overall = ss["overall"]
    if overall["precision"] < OVERALL_PRECISION:
        problems.append(f"overall precision {overall['precision']:.3f} < {OVERALL_PRECISION}")
    if overall["recall"] < OVERALL_RECALL:
        problems.append(f"overall recall {overall['recall']:.3f} < {OVERALL_RECALL}")
    for rule, c in ss["per_rule"].items():
        if c["tp"] + c["fn"] and c["recall"] < PER_RULE_RECALL:
            problems.append(f"{rule}: recall {c['recall']:.2f} < {PER_RULE_RECALL}")
    for f, line, rule in ss["false_positives"]:
        problems.append(f"false positive: {f}:{line} {rule}") if len(problems) < 15 else None
    print(f"precision={overall['precision']:.3f} recall={overall['recall']:.3f} "
          f"tp={overall['tp']} fp={overall['fp']} fn={overall['fn']} labeled={report['truth']}")
    if problems:
        print("\nBENCHMARK REGRESSION:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1
    print("benchmark thresholds met")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
