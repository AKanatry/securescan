# Contributing

## Setup

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[server,dev,postgres]"
cd web && npm ci && cd ..
```

## The checks that must pass (CI runs all of them)

```bash
ruff check . && mypy                                       # style and types
pytest --cov=src --cov-fail-under=85                       # engine + server
python benchmarks/run_benchmark.py && python benchmarks/check_thresholds.py   # detection-quality gate
securescan scan src --fail-on medium                       # SecureScan must scan itself clean
cd web && npm run lint && npm run typecheck && npm test && npm run build
cd web && npx playwright test                              # e2e + accessibility (needs the built SPA)
```

## Changing the analysis

1. **Reproduce first**: add a failing test in `tests/engine/` (use `tests.engine.helpers.scan/rule_ids` with a small
   source string). Prefer a *general* case over the one project that exposed it.
2. Fix it by improving the **model** (spec YAML, guard, sanitizer, transfer function), never by special-casing names.
3. Run the benchmark. A new false positive on the corpus or held-out set, or a recall drop, fails CI.
4. If the change fixes a pattern you found in real code, add a labeled case to `benchmarks/holdout/` (not the tuned
   corpus) so the improvement is measured on code the engine was not developed against.
5. Update [docs/analysis.md](docs/analysis.md) when you add a modelled construct or a known limitation.

Adding a rule: `rules/catalog.py` (id, CWE, severity, remediation) → detector (`detectors/patterns.py`) or taint spec
(`rules/data/python_taint.yml`) → tests → corpus cases (vulnerable **and** safe) → README rule table.

## Changing the platform

* Every new endpoint needs ownership checks and a test in `tests/server/test_security.py::TestTenantIsolation`.
* Schema changes need an Alembic revision (`alembic revision --autogenerate -m "…"`); `test_migrations.py` enforces that
  models and migrations agree.
* UI: keep text as React text nodes (never HTML), pair colour with a label/icon, run the axe audit.

## Commit style

Imperative subject line, a body that explains *why*. One logical change per commit.
