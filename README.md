# SecureScan

**Static security analysis for Python, JavaScript and TypeScript, with explainable data-flow findings.**

SecureScan finds injection flaws, unsafe deserialization, weak cryptography, hard-coded secrets and
misconfigurations in Python, JavaScript and TypeScript code (Flask/Django/FastAPI, Express/Fastify/Koa/NestJS, browser
code), and shows *exactly how* untrusted data reaches the dangerous call: every finding carries the full path from
source to sink, across functions and files.

|  |  |
|---|---|
| **Engine** | Deterministic, dependency-light static analyzer for Python and JavaScript/TypeScript (CFG construction, inter-procedural taint analysis with function summaries, guard/sanitizer modelling, pattern and secret detectors). Usable as a CLI or library. |
| **Platform** | FastAPI backend (auth, projects, background scans from ZIP uploads or a connected Git repository (public or private) with push webhooks and commit statuses back to GitHub or GitLab, triage lifecycle, single sign-on (OpenID Connect), alerts to Slack, e-mail or a signed webhook, project teams with viewer/developer/maintainer roles, scale-out with external scan workers and a shared rate limiter, per-owner quotas, SARIF export, Prometheus metrics) and a React/TypeScript UI with a custom design system. |
| **AI** | Explanations, attack scenarios and fix suggestions on top of the deterministic engine. Every suggested fix is **re-verified by re-running the engine** (the finding must disappear and no new one may appear). Works offline; optionally uses Claude. |
| **Quality** | Labeled accuracy benchmark with a held-out set and a Bandit baseline, real-world app evaluation, ~950 automated tests (unit, integration, real-server, e2e, WCAG audits). |

![Dashboard](docs/screenshots/dark-dashboard.png)

## Quick start

### CLI

```bash
pip install -e .                      # engine only: PyYAML and the tree-sitter grammars
securescan scan path/to/project       # human-readable report with data-flow traces
securescan scan . -f sarif -o results.sarif --fail-on high
securescan rules                      # list the rule catalogue
securescan explain SS001
```

Exit status is `1` when a finding at or above `--fail-on` exists, so it drops straight into CI. Inline
suppressions (`# securescan: ignore[SS002]`), baselines (`--write-baseline` / `--baseline`) and a
`.securescan.yml` are supported - see [docs/usage.md](docs/usage.md).

### GitHub Action

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- uses: OWNER/securescan@v0.1.0     # replace OWNER with the account hosting this repository
```

Annotates pull requests inline, writes a job summary, and fails the check only for findings on lines the change
touches (including a new untrusted source that reaches an old sink). See [docs/github-action.md](docs/github-action.md).

### Platform (Docker)

```bash
cp .env.example .env                  # set SECURESCAN_SECRET_KEY and POSTGRES_PASSWORD
docker compose up --build             # http://localhost:8000  (first account becomes admin)
```

Just trying it out? A single container with an embedded SQLite database works too:

```bash
docker build -t securescan .
docker run -p 8000:8000 -e SECURESCAN_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \n  -e SECURESCAN_COOKIE_SECURE=false -v securescan-data:/data securescan
```

Optional Prometheus + Grafana: `docker compose -f docker-compose.yml -f docker/monitoring/compose.monitoring.yml up`.

### Platform (development)

```bash
python -m venv .venv && .venv/bin/pip install -e ".[server,dev]"
cd web && npm ci && npm run build && cd ..          # or `npm run dev` for hot reload on :5173
SECURESCAN_WEB_DIST=web/dist uvicorn securescan_server.main:app_factory --factory --reload
python scripts/seed_demo.py                         # optional demo data
```

## What it detects

| Class | Rules | Technique |
|---|---|---|
| SQL / command / code injection, path traversal, SSRF, XSS, SSTI, open redirect, unsafe deserialization, XXE, ReDoS, XPath / LDAP injection, prototype pollution (JavaScript) | SS001-SS014 | inter-procedural taint analysis |
| Weak hashes & ciphers, insecure randomness, TLS misuse, debug mode, unsafe YAML, JWT verification, archive extraction, file modes, cookies, CSRF | SS020-SS036 | AST pattern rules |
| Template output without escaping: tainted data reaching `|safe` / `autoescape off` in Jinja2, Django, EJS and Handlebars templates (reported at the template line), Jinja2 environments without autoescape | SS006, SS043-SS044 | taint flow across the render call into the template |
| Hard-coded credentials, provider tokens, private keys | SS040-SS042 | name heuristics + token formats + entropy (values are masked in reports) |

Frameworks understood out of the box: Flask, Django, DRF, FastAPI/Starlette, aiohttp, Tornado, plus
OpenAPI/connexion specs (handlers are discovered from `operationId`). Extend the taint model with your own YAML:
`securescan scan . --rules my_rules.yml`.

## How it works (short version)

```
source files ──parse──▶ AST ──▶ per-function CFG ──▶ worklist taint analysis ──▶ function summaries
                                  (guards on edges)    (facts: origin × sanitized-for)   (global fixpoint, SCCs)
                                                                  │
pattern + secret detectors ───────────────────────────────────────┴──▶ findings (+ traces) ──▶ SARIF / JSON / UI
```

Read [docs/architecture.md](docs/architecture.md) for the design and [docs/analysis.md](docs/analysis.md) for the
algorithms, precision features, and known limitations.

## Accuracy

On the labeled corpus in [`benchmarks/corpus`](benchmarks/corpus) SecureScan scores precision / recall of
**1.00 / 1.00**, but I developed the engine against that corpus, so it is a regression suite, not evidence. On a
**held-out set** written afterwards, the *first untuned run* scored precision **0.91** / recall **0.76** (Bandit:
0.58 / 0.48), and **1.00 / 0.93** after fixing what it revealed. It scans about 12k lines of code per second and finds its own
code clean. Full methodology, real-application review and limitations: [docs/evaluation.md](docs/evaluation.md).

## Project layout

```
src/securescan/          the analysis engine (library + CLI)
src/securescan_server/   FastAPI service (auth, scans, triage, AI, metrics)
web/                     React + TypeScript single-page app, unit tests, Playwright e2e + axe audits
tests/                   engine and server test suites
benchmarks/              labeled corpus, benchmark runner, external-app evaluation
migrations/              Alembic schema migrations
docker/                  entrypoint, Prometheus/Grafana provisioning
docs/                    architecture, analysis, API, GitHub Action, security, operations, evaluation
```

## Development

```bash
pytest                                     # engine + server suites
ruff check . && mypy                       # lint + types
cd web && npm test && npm run lint && npm run typecheck
cd web && npx playwright test             # e2e + accessibility (needs a built SPA)
python benchmarks/run_benchmark.py --bandit --details
```

## License

MIT
