"""Accuracy benchmark: precision / recall of SecureScan (and Bandit as a baseline) on a labeled corpus.

Ground truth lives in the corpus itself: a line ending in ``# VULN: SS001 [SS002 ...]`` is a true
positive for those rules; every other line is expected to be clean. Scoring granularity is
(file, line, rule). Bandit has no SecureScan rule IDs, so its findings are matched by CWE.

    python benchmarks/run_benchmark.py                 # SecureScan only
    python benchmarks/run_benchmark.py --bandit        # also run Bandit on the same corpus
    python benchmarks/run_benchmark.py --details       # list every false positive / negative
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from securescan import Config, Scanner  # noqa: E402
from securescan.rules.catalog import RULES  # noqa: E402

PY_SUFFIXES = {".py", ".html", ".htm", ".jinja", ".jinja2", ".j2"}  # templates: {# VULN: SS006 #}
JS_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".ejs", ".hbs", ".handlebars"}  # JavaScript/TypeScript: // VULN: SS006
LABELED_SUFFIXES = PY_SUFFIXES | JS_SUFFIXES
LANGUAGES = {"all": LABELED_SUFFIXES, "python": PY_SUFFIXES, "javascript": JS_SUFFIXES}
ANNOTATION = re.compile(r"(?:#|//)\s*(VULN|AUDIT):\s*((?:SS\d+[\s,]*)+)")
# CWEs that different tools use for the same weakness (Bandit tags MD5 as CWE-327, SecureScan as CWE-328 ...)
CWE_EQUIV = {328: {327, 328, 916}, 327: {327, 328}, 798: {259, 321, 798}, 321: {321, 798}, 78: {78, 77}}
Key = tuple[str, int, str]


def load_truth(corpus: Path, audit: bool, suffixes: set[str] = LABELED_SUFFIXES) -> tuple[set[Key], set[Key]]:
    """Return (required, optional). ``# AUDIT:`` lines are required only in audit mode, optional otherwise."""
    required: set[Key] = set()
    optional: set[Key] = set()
    for path in sorted(p for p in corpus.rglob("*") if p.suffix in suffixes):
        rel = path.relative_to(corpus).as_posix()
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            m = ANNOTATION.search(line)
            if m:
                target = required if (m.group(1) == "VULN" or audit) else optional
                for rule in re.findall(r"SS\d+", m.group(2)):
                    target.add((rel, i, rule))
    return required, optional


def run_securescan(corpus: Path, audit: bool, suffixes: set[str] = LABELED_SUFFIXES) -> tuple[set[Key], dict]:
    t = time.perf_counter()
    skipped = sorted(LABELED_SUFFIXES - suffixes)  # the other language's files stay out of this measurement
    result = Scanner(Config(audit=audit, exclude=[f"**/*{ext}" for ext in skipped])).scan_paths([corpus])
    elapsed = time.perf_counter() - t
    preds = {(f.location.file, f.location.line, f.rule_id) for f in result.findings}
    return preds, {"seconds": round(elapsed, 3), "loc": result.stats.lines_of_code,
                   "diagnostics": [d.to_dict() for d in result.diagnostics]}


def run_bandit(corpus: Path, truth: set[Key]) -> tuple[set[Key], dict]:  # Python only: Bandit does not read JavaScript
    """Map Bandit findings onto SecureScan rules by CWE so both tools are scored identically."""
    cwe_to_rules: dict[int, list[str]] = defaultdict(list)
    for r in RULES.values():
        if r.cwe:
            for equivalent in CWE_EQUIV.get(r.cwe, {r.cwe}):
                cwe_to_rules[equivalent].append(r.id)
    expected_at: dict[tuple[str, int], set[str]] = defaultdict(set)
    for f, ln, rule in truth:
        expected_at[(f, ln)].add(rule)
    t = time.perf_counter()
    proc = subprocess.run([sys.executable, "-m", "bandit", "-r", str(corpus), "-f", "json", "-q"],
                          capture_output=True, text=True)
    elapsed = time.perf_counter() - t
    data = json.loads(proc.stdout or "{}")
    preds: set[Key] = set()
    for issue in data.get("results", []):
        cwe = (issue.get("issue_cwe") or {}).get("id")
        if cwe not in cwe_to_rules:
            continue  # outside the shared vulnerability scope (e.g. B101 assert, B404 import subprocess)
        rel = Path(issue["filename"]).resolve().relative_to(corpus.resolve()).as_posix()
        line = issue["line_number"]
        candidates = cwe_to_rules[cwe]
        hit = [r for r in candidates if r in expected_at.get((rel, line), ())]
        preds.add((rel, line, hit[0] if hit else candidates[0]))
    return preds, {"seconds": round(elapsed, 3)}


def score(truth: set[Key], preds: set[Key], optional: set[Key] | None = None) -> dict:
    preds = preds - (optional or set()) | (preds & (optional or set()) & truth)
    per_rule: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    for k in truth & preds:
        per_rule[k[2]]["tp"] += 1
    for k in preds - truth:
        per_rule[k[2]]["fp"] += 1
    for k in truth - preds:
        per_rule[k[2]]["fn"] += 1

    def prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
        p = tp / (tp + fp) if tp + fp else 1.0
        r = tp / (tp + fn) if tp + fn else 1.0
        return p, r, (2 * p * r / (p + r) if p + r else 0.0)

    rows = {}
    totals = {"tp": 0, "fp": 0, "fn": 0}
    for rule, c in sorted(per_rule.items()):
        p, r, f1 = prf(**c)
        rows[rule] = {**c, "precision": round(p, 3), "recall": round(r, 3), "f1": round(f1, 3)}
        for k in totals:
            totals[k] += c[k]
    p, r, f1 = prf(**totals)
    return {"per_rule": rows, "overall": {**totals, "precision": round(p, 3), "recall": round(r, 3),
                                          "f1": round(f1, 3)},
            "false_positives": sorted(preds - truth), "false_negatives": sorted(truth - preds)}


def fmt_table(name: str, s: dict) -> str:
    lines = [f"### {name}", "", "| Rule | Name | TP | FP | FN | Precision | Recall | F1 |", "|---|---|--:|--:|--:|--:|--:|--:|"]
    for rule, c in s["per_rule"].items():
        nm = RULES[rule].name if rule in RULES else rule
        lines.append(f"| {rule} | {nm} | {c['tp']} | {c['fp']} | {c['fn']} | {c['precision']:.2f} | "
                     f"{c['recall']:.2f} | {c['f1']:.2f} |")
    o = s["overall"]
    lines.append(f"| **all** | | **{o['tp']}** | **{o['fp']}** | **{o['fn']}** | **{o['precision']:.2f}** | "
                 f"**{o['recall']:.2f}** | **{o['f1']:.2f}** |")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(ROOT / "corpus"))
    ap.add_argument("--lang", choices=sorted(LANGUAGES), default="all", help="score only the files of one language")
    ap.add_argument("--bandit", action="store_true", help="also evaluate Bandit")
    ap.add_argument("--audit", action="store_true", help="run SecureScan in audit mode")
    ap.add_argument("--details", action="store_true", help="print every false positive/negative")
    ap.add_argument("--out", default=str(ROOT / "results"), help="directory for report files")
    args = ap.parse_args()

    corpus = Path(args.corpus)
    suffixes = LANGUAGES[args.lang]
    truth, optional = load_truth(corpus, args.audit, suffixes)
    ss_preds, ss_meta = run_securescan(corpus, args.audit, suffixes)
    ss = score(truth, ss_preds, optional)
    sections = [fmt_table("SecureScan", ss)]
    report = {"truth": len(truth), "securescan": {**ss, "meta": ss_meta}}
    if args.bandit:
        py_only = {k for k in truth if Path(k[0]).suffix in PY_SUFFIXES}  # Bandit does not read JavaScript
        bd_preds, bd_meta = run_bandit(corpus, py_only)
        bd = score(py_only, bd_preds, {k for k in optional if Path(k[0]).suffix in PY_SUFFIXES})
        sections.append(fmt_table("Bandit (matched by CWE)", bd))
        report["bandit"] = {**bd, "meta": bd_meta}

    text = "\n\n".join(sections)
    print(f"corpus: {corpus}  ({len(truth)} labeled vulnerable lines, {args.lang})\n")
    print(text)
    if args.details:
        for name in ("securescan", "bandit"):
            if name in report:
                print(f"\n--- {name}: false positives ---")
                for f, ln, rule in report[name]["false_positives"]:
                    print(f"  {f}:{ln}  {rule}")
                print(f"--- {name}: false negatives ---")
                for f, ln, rule in report[name]["false_negatives"]:
                    print(f"  {f}:{ln}  {rule}")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / "benchmark.md").write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
