# Changelog

## Unreleased

- Attack-surface inventory: every discovered entry point (HTTP route, OpenAPI operation, CLI) is stored per scan and
  exposed through the API (migration `0002_entry_points`) and shown on the scan page with the findings reachable from each
- Web: redesigned shell (brand, breadcrumbs, account menu with theme and shortcuts), dashboard and project pages,
  data-flow graph view for findings

## 0.1.0 - 2026-10-12

First release.

**Engine**
- Inter-procedural taint analysis for Python (CFG, worklist solver, function summaries, class-field/global/closure flow)
- Guards, sanitizers and provenance markers; framework entry points for Flask, Django, DRF, FastAPI, Tornado, aiohttp and OpenAPI/connexion
- 31 rules (SS001-SS042) mapped to CWE and OWASP Top 10; secret scanning with masked values
- CLI with text/JSON/SARIF output, config file, inline suppressions, baselines, custom rule files, `--audit`

**Platform**
- FastAPI service: accounts, projects, hardened ZIP upload, background scans, triage lifecycle, dashboard, exports
- AI explanations and fix suggestions (built-in or Claude), with fix verification by re-scan
- Prometheus metrics, structured logs, Alembic migrations, Docker image and compose stack

**Web**
- React/TypeScript UI: dashboard, finding explorer with data-flow timeline and code viewer, playground, rules catalogue,
  command palette, dark/light themes, WCAG 2.1 AA audited

**Quality**
- ~350 automated tests, labeled benchmark with held-out evaluation, CI quality gates
