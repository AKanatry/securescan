# Evaluation

How good is SecureScan? This page reports measurements with their limitations. Every number can be reproduced:

```bash
python benchmarks/run_benchmark.py --bandit --details                          # tuned corpus
python benchmarks/run_benchmark.py --corpus benchmarks/holdout --bandit --details   # held-out set
python benchmarks/run_benchmark.py --corpus benchmarks/holdout --audit              # audit mode
python benchmarks/check_thresholds.py                                           # the CI quality gate
```

Raw outputs are committed in [`docs/results/`](results/).

## Method

Ground truth is written *into the code*: a line ending in `# VULN: SS001` is a true positive for that rule, every other
line is expected to be clean (`# AUDIT:` lines are only required in `--audit` mode). Scoring is per
**(file, line, rule)**; any finding on an unlabeled line is a false positive. Precision = TP/(TP+FP), recall = TP/(TP+FN).
The Bandit baseline is scored identically after mapping its findings to rules **by CWE** (with equivalence classes such
as MD5 = CWE-327/328), restricted to CWEs both tools cover.

## Results

### 1. Tuned corpus (`benchmarks/corpus`) - a regression suite, not evidence of accuracy

112 labeled vulnerable lines plus many deliberately safe look-alikes (parameterized queries, allow-lists, sanitizers,
guards) across the taint, crypto/TLS/configuration and secret rules, written as Flask/Django/SQLAlchemy code.

| Tool | TP | FP | FN | Precision | Recall | F1 |
|---|--:|--:|--:|--:|--:|--:|
| **SecureScan** | 112 | 0 | 0 | **1.00** | **1.00** | **1.00** |
| Bandit (by CWE) | 52 | 49 | 60 | 0.52 | 0.46 | 0.49 |

**Read this with care.** I developed the engine *while looking at this corpus*: its first run scored P 0.64 / R 0.96, and
the engine was then improved until it passed. The perfect score therefore shows the engine handles those
constructs, not that it generalises. It is kept as a regression gate (`check_thresholds.py` fails CI below
0.95/0.95).

### 2. Held-out set (`benchmarks/holdout`) - the number to trust

Written afterwards, in a different style (five multi-function services: a FastAPI webhook service, a Django blog, a data
pipeline/CLI, an auth service, a file API) plus a file of deliberately hard constructs. 54 labeled lines originally; 7 more were added with the template analysis
(see ⁴) and 4 with the callback support (see ⁵), for 65 now.

| Run | TP | FP | FN | Precision | Recall | F1 |
|---|--:|--:|--:|--:|--:|--:|
| SecureScan - **first run, untuned** | 41 | 4 | 13 | 0.91 | 0.76 | 0.83 |
| SecureScan - after fixing what the run revealed¹ | 47 | 1 | 7 | 0.98 | 0.87 | 0.92 |
| SecureScan - after resolving calls through callable values² | 50 | 1 | 4 | 0.98 | 0.93 | 0.95 |
| SecureScan - after modelling equality and containment guards against variables³ | 50 | 0 | 4 | **1.00** | **0.93** | **0.96** |
| SecureScan - same engine, 61 lines (adds the template cases)⁴ | 57 | 0 | 4 | 1.00 | 0.93 | 0.97 |
| SecureScan - **65 lines** (adds the callback cases)⁵ | 61 | 0 | 4 | **1.00** | **0.94** | **0.97** |
| SecureScan - `--audit` (65 lines) | 64 | 14 | 1 | 0.82 | 0.98 | 0.90 |
| Bandit (by CWE, 65 lines) | 30 | 22 | 35 | 0.58 | 0.46 | 0.51 |

¹ The second row is *partially tuned* (I fixed the engine gaps the first run exposed: no-return calls such as `abort()`,
open-redirect and `re.sub` idioms, closures and global state, hard-coded key literals, a decorator location bug), so it
is optimistic by construction. The untuned first row is the honest estimate of accuracy on unseen code:
**precision ≈ 0.9, recall ≈ 0.75**.

² Fixes a gap that the held-out set listed as expected misses (`runner = make_runner(...)`, `functools.partial(...)`, named
`lambda`). Two labels were corrected in the same change, and I want that to be visible: the `lambda` case was labeled at the
call site although the engine (like for every helper function) reports at the sink, and the `partial` case
(`partial(os.system, "ping ")(host)`) was not a vulnerability at all - `os.system` takes one argument, so it raises
`TypeError`. It was replaced by `partial(subprocess.run, shell=True)("ping " + host)`. Bandit's row moved by one case for
the same reason. The engine change is therefore worth **+3 true positives**, from the closure, `partial` and `lambda` cases.

³ Removes the one false positive. This is a precision fix with no recall change, and it was driven by the single
remaining miss of that kind, so treat 1.00 as "no known false positive left", not as a measured rate; the held-out set is
small (54 labeled lines).

⁴ `benchmarks/holdout/templated_app.py` and `benchmarks/holdout/templates/` were written **after** the template analysis
existed, to exercise it: 6 template XSS flows (`|safe`, a loop alias, an `include`, a helper function, a Jinja2 `Environment`
without autoescape, Django `autoescape off`), 1 `Environment(...)` without autoescape, and the look-alikes that must stay
clean (`bleach.clean`, `escape`, a constant `|safe` banner, `|tojson|safe`, an escaping environment, a constant-context
variable). It therefore demonstrates behaviour and guards regressions; it is **not** a blind measurement, and the rise from
0.93 to 0.97 F1 must not be read as one. Bandit cannot read templates, so its recall drops on the same lines. The tuned corpus
gained one label too: its SSTI demo uses a bare `jinja2.Environment()`, which is a real SS043 finding that had not been
labeled.

⁵ `benchmarks/holdout/callbacks_app.py` (threads, pools, `map`, a lambda capturing a tainted variable, plus quoted /
constant / shadowed look-alikes) was written **after** the callback support, so like ⁴ it is regression coverage, not a blind
measurement. Writing it exposed a labeling mistake of mine rather than an engine bug: a route returning `map(strip, values)`
from request data is an XSS (user input echoed as HTML), and I had first labeled it clean.

What is still missed in default mode (all documented in [analysis.md](analysis.md#8-known-limitations-by-design)):

| Missed | Why |
|---|---|
| `HANDLERS[name](x)` (a registry filled by a decorator or at run time) | dynamic dispatch is not resolved |
| second-order flow through the database | by design (results of queries are not tainted) |
| `def load(self, table): cur.executemany(f"…{table}…")` with no visible caller | needs a source; caught in `--audit` |

### 3. Real, intentionally vulnerable applications

Cloned from GitHub (`benchmarks/external/`, not vendored). There is no per-line ground truth, so I checked results by
hand.

| Application | Findings | Notes |
|---|--:|---|
| `we45/Vulnerable-Flask-App` | 13 | SQLi, SSTI, pickle/YAML deserialization, JWT `none`, weak hash, hard-coded keys, TLS verification disabled |
| `erev0s/VAmPI` (connexion/OpenAPI) | 4 | its SQL injection is found **only** through OpenAPI entry-point discovery |
| `anxolerd/dvpwa` (aiohttp) | 2 | SQL injection, weak hash |
| `adeyosemanputra/pygoat` (Django) | 90 | 13 data-flow findings, hand-reviewed below |

**pygoat, manual review of all 13 taint findings:** 12 true positives (3 insecure deserialization, 2 `eval`, 2 command
injection, 2 SQL injection, XXE, SSRF, local-file read) and 1 false positive (`Image.open(request.FILES[...])` receives a
file object, not a path) - **92 % precision on data-flow findings**. The other 77 are secrets (24), CSRF exemptions (25),
insecure cookies (17), debug/misconfiguration and weak crypto (11); these are pattern rules and were spot-checked, not
exhaustively reviewed. Recall on real apps is not measurable without a complete list of their vulnerabilities (template-level
XSS such as `|safe` is out of scope for the engine).

### 4. Dogfooding

SecureScan scanning its own 7.5k lines (`securescan scan src`) initially reported **16 findings**, all false positives.
Triaging them produced engine improvements, each with a regression test (`tests/engine/test_dogfooding.py`): `compile()`
alone is not code injection; CLI/environment input does not drive path/SSRF/redirect classes; database results are not
the query parameters; SQLAlchemy builder chains bind their arguments; `resolve()` + `parents`/`relative_to` containment
guards; FastAPI `Depends(...)` parameters are not user input; a marker-only private-key header is not a key. The result
is **0 findings**, and CI now fails if that regresses (`selfscan` job).

### 5. Performance and robustness

| Input | Size | Time | Throughput |
|---|---|--:|--:|
| CPython 3.14 standard library (excluding tests) | 653 files, 316,451 LOC, 16,752 functions | 24.9 s | **≈ 12.7k LOC/s** |
| SecureScan itself | 53 files, 7.5k LOC | 1.5 s | ≈ 5k LOC/s |

Phases for the stdlib run (best of three): parse + index 4.3 s, detectors 4.2 s, taint analysis 15.8 s. No internal errors on
any file. The same input took 31.6 s (≈ 10.0k LOC/s) before the changes below; the taint phase, which is half of the time
now, did not move. (Earlier revisions of this page quoted 30.2 s for an older, smaller standard library; the figures here
were re-measured with the commands in `docs/analysis.md` §9.)
Profiling-driven fixes along the way: a single cached AST traversal per function (3× faster), one-pass per-class field
typing, and the discovery of an infinite recursion on self-referential constants (`flags = list(flags)`), now guarded and
tested. The latest round: imports are collected by walking statements instead of every AST node, a per-module cache for
`uses_framework`, and a one-regex prefilter in front of the twelve provider-token patterns (all behaviour-preserving, with
tests that pin the two assumptions).

**Parallelism was measured and rejected.** Parsing in worker processes would have to send the trees back; on 200 stdlib
modules `ast.parse` took 1.67 s, pickling the trees 0.86 s and unpickling them 1.53 s, so the parent would spend about as
long receiving a tree as parsing it. The detectors need the whole project index and would pay the same transfer. Memoising
`Qualifier.qualify` was tried too and reverted: the A/B difference (3 %) was inside the run-to-run noise (±20 %).

### 6. Test suite

| Layer | Count | Notes |
|---|--:|---|
| Engine + server (pytest) | 313 | unit, integration, regression, property-style, migrations, real-socket server test; ~89 % line coverage |
| Web unit/component (Vitest) | 37 | tokenizer, trend math, API client refresh logic, chart accessibility, modal focus trap |
| End-to-end (Playwright) | 8 | full workflow through the real stack, keyboard navigation, command palette |
| Accessibility (axe-core) | 9 views × 2 themes | WCAG 2.1 A/AA in dark and light themes, all finding tabs |

Bugs these suites caught that would otherwise have shipped: a commit/response ordering race (project created, next
request `404`), a CSP violation by an inline script, list settings that could not be parsed from environment variables,
insufficient colour contrast in several design tokens and syntax colours (found by the axe audit), and a duplicate-function-name collision that silently dropped
an analysis.

## Threats to validity

* **Same author, same worldview.** The corpus, the held-out set and the engine were written by the same person (with an
  AI assistant). The held-out set mitigates tuning but not shared blind spots. An independent labeler would be better.
* **Small samples.** 54 held-out lines give wide confidence intervals; a single case moves recall by ~2 points.
* **Bandit is a weak baseline here.** It is a pattern linter without taint tracking, and CWE matching is lenient to it in
  some places and harsh in others (many of its findings are hygiene rules outside this scope). A comparison with CodeQL or
  Semgrep (taint mode) would be more informative; neither runs natively in the development environment.
* **Intentionally vulnerable apps are not representative** of production code, where the main problem is false positives
  at scale.
* **Python only**; framework coverage follows what is modelled in `python_taint.yml`.

## Planned evaluation work

1. Scan a set of popular open-source Python projects and have an independent reviewer triage a random sample (precision
   at scale).
2. Compare with Semgrep/CodeQL on the same corpora in CI.
3. Mutation testing of the guard and sanitizer logic.
