# Architecture

SecureScan is three layers with strictly one-way dependencies:

```
┌──────────────────────────────────────────────────────────────────────────────────────┐
│  web/  React + TypeScript SPA          (talks to the API only; no business logic)      │
└───────────────▲──────────────────────────────────────────────────────────────────────┘
                │ JSON over HTTPS, JWT bearer + httpOnly refresh cookie
┌───────────────┴──────────────────────────────────────────────────────────────────────┐
│  securescan_server/  FastAPI service                                                   │
│   routes ─▶ services (ingest, triage) ─▶ SQLAlchemy models ─▶ PostgreSQL / SQLite      │
│        │                                                                               │
│        ├─▶ worker (ThreadPool) ─▶ runner subprocess ──┐   ai/ (offline | Claude)       │
│        └─▶ archive (safe ZIP extraction)               │        └─▶ verify (re-scan)    │
└───────────────────────────────────────────────────────┼───────────────────────────────┘
                                                        ▼
┌──────────────────────────────────────────────────────────────────────────────────────┐
│  securescan/  analysis engine  (pure library, depends only on PyYAML, deterministic)   │
│   discover ▶ parse ▶ symbol tables ▶ { pattern detectors | secret scanner | taint }    │
│                                       ▶ findings ▶ policy (suppress, baseline) ▶ report│
└──────────────────────────────────────────────────────────────────────────────────────┘
```

The **engine never imports the server**. It can be used as a CLI (`securescan scan`), as a library
(`Scanner(Config()).scan_paths([...])`) or behind the platform. Everything the server adds (users, history, triage,
AI) lives on top of the engine's `ScanResult`.

## Engine

| Module | Responsibility |
|---|---|
| `engine.py` | Orchestration: file discovery, parsing, phase timing, suppression/baseline policy |
| `analysis/scope.py` | Per-module symbol tables: imports, functions, classes, handler detection, `scope_nodes` |
| `analysis/project.py` | Whole-project index, cross-module lookup, call resolution, light type inference |
| `analysis/cfg.py` | Control-flow graph construction (branch conditions on edges, exceptional edges) |
| `analysis/lattice.py` | The abstract domain: `Taint` facts, `TaintSet`, state join |
| `analysis/guards.py` | Recognition of validation guards in branch conditions |
| `analysis/taint.py` | Intraprocedural solver, expression/call transfer functions, summaries, global worklist |
| `analysis/openapi.py` | Entry points discovered from OpenAPI/connexion specs |
| `frontends/` | JavaScript/TypeScript: tree-sitter parse + lowering into the engine's AST (`js_lower.py`); `analysis/js_frameworks.py` finds Express/Fastify/Koa/NestJS handlers by registration |
| `detectors/patterns.py` | AST pattern rules (weak crypto, TLS, debug, cookies, ...) |
| `detectors/secrets.py` | Hard-coded credentials, provider tokens, private keys (values are masked) |
| `rules/` | Rule catalogue (`catalog.py`) and the declarative taint models (`data/python_taint.yml`, `data/javascript_taint.yml`, loader in `spec.py`) |
| `findings.py` | Hits → findings (grouping, severity/confidence, traces), de-duplication and overlap resolution |
| `report/` | Text, JSON and SARIF 2.1.0 (with code flows) writers |

The detailed algorithms are in [analysis.md](analysis.md).

### Design decisions

1. **Deterministic core, AI on top.** Detection never depends on a model: results are reproducible, testable and
   auditable. AI only *explains*, *suggests* and *triages*, and every suggested fix is verified by re-running the
   engine (`ai/verify.py`).
2. **Declarative taint model.** Sources, sinks, sanitizers, propagators and framework conventions live in YAML
   (`python_taint.yml`), with name patterns (`exact`, `prefix.*`, `*.suffix`) resolved through import aliases. Users can
   extend it without touching the engine (`--rules my_rules.yml`).
3. **Summaries over inlining.** Inter-procedural flow uses per-function summaries computed with a global worklist, so
   cost grows with the number of functions, not with call-site contexts, and recursion terminates by fixpoint.
4. **Precision through *modelling*, not suppression.** False positives are removed by teaching the engine real
   semantics (guards on CFG edges, sanitizers, provenance markers, typed receivers), never by hard-coding project names.
   The benchmark gate in CI protects both directions.
5. **Untrusted input is parsed, never executed.** The platform nevertheless runs scans in a child process with a wall-clock
   limit (and a memory limit on POSIX) so pathological inputs cannot take the API down.

## Platform

### Data model

```
users 1──* projects 1──* scans 1──* findings
  │             │                      (denormalised copy of status for fast filtering)
  │             └──* finding_states  (project_id, fingerprint) PK: triage status, note, first/last seen, fixed_at
  └──* refresh_tokens (jti, revoked)          triage_events: append-only audit trail
```

* A **fingerprint** (`sha256(rule | file | normalised snippet)`) identifies a finding *across* scans, independent of
  line numbers. `finding_states` holds the triage decision once per fingerprint, so a "false positive" survives
  re-scans, and a finding that disappears is marked **fixed** (with time-to-fix = `fixed_at − first_seen_at`) and
  re-opens if it regresses.
* `findings.status` is a denormalised copy of that state to keep list queries index-friendly.
* Active counts (open + confirmed) are computed in SQL at read time, so triage actions are reflected immediately
  everywhere.

### Scan lifecycle

```
POST /projects/{id}/scans (ZIP)          queued ──▶ running ──▶ completed
   │ extract_zip (zip-slip, bombs,                      │            │ ingest_result:
   │   symlinks, suffix allow-list)                     │            │  - findings → rows
   ▼                                                    ▼            │  - new / fixed vs previous scan
 data/sources/<scan-id>/            ScanExecutor ──▶ python -m securescan_server.runner
                                    (thread pool)       (timeout, kill on cancel, memory limit)
```

On start-up `recover()` marks interrupted `running` scans as failed and re-queues `queued` ones. Sources are kept for
the retention window (default 30 days) to power the code viewer and fix verification.

### Authentication

* Access token: JWT (HS256), 30 min, sent as `Authorization: Bearer` and kept **in memory** by the SPA.
* Refresh token: JWT in an `httpOnly; SameSite=Strict; Path=/api/auth` cookie, 7 days, **rotated on every use** and
  tracked server-side (`refresh_tokens`); replaying an already-rotated token revokes the user's whole token family.
* `/auth/refresh` and `/auth/logout` additionally require `X-Requested-With: securescan` (forces a CORS pre-flight for
  cross-site callers).
* Passwords: scrypt (`n=2^14, r=8, p=1`), constant-time verification, timing-equalised for unknown accounts.

See [security.md](security.md) for the complete threat model.

## Front end

React 18 + TypeScript (strict), Vite, TanStack Query for server state, React Router. A small hand-written design
system (`styles/*.css`, tokens for dark/light) and hand-built SVG charts (no chart library) keep the bundle at ≈100 KB
gzipped. Accessibility is enforced by an axe-core audit in the e2e suite (WCAG 2.1 A/AA, both themes).

| Concern | Choice |
|---|---|
| Server state | TanStack Query (stale-while-revalidate, polling for running scans, `keepPreviousData` for filters) |
| Auth | Access token in memory, silent session restore via the refresh cookie, single-flight refresh on 401 |
| URL as state | Finding filters, selected finding and sort live in the query string (shareable links) |
| Rendering untrusted text | Always as React text nodes; code is tokenised client-side, never injected as HTML |
| Theming | CSS custom properties; `data-theme` plus `prefers-color-scheme`; severity colours always paired with a label and glyph |

## Concurrency and scaling

The default deployment is **one API process** with an in-process scan executor and an in-process rate limiter: simple, and
enough for a team. Scaling out reuses what is already there instead of adding a broker:

* **The database is the work queue.** `ScanExecutor` claims a queued scan with one conditional `UPDATE` (a lease with a
  heartbeat; a reaper requeues the scans of dead workers up to a bounded number of attempts; results are only written by the
  current owner; cancellation is a flag in the row). `securescan-worker` is a thin loop around the same executor, so a
  scan runs identically whether it was started in the API process or by a worker (`SCAN_EXECUTOR=local|external`).
* **Rate limiting has a backend.** `RateLimiter` (exact, in memory) remains the default; `DatabaseRateLimiter` and
  `RedisRateLimiter` share a two-bucket atomic counter so every replica sees the same numbers (`RATE_LIMIT_BACKEND`).
* **Everything else was already stateless**: tokens are JWTs, sessions are rows, the dashboard is computed from the database.

Do not run several uvicorn workers or replicas in `local` executor mode: each would run its own scans. Use `external`
workers and a shared database and sources directory (see [operations.md](operations.md#scaling-and-limits)). Why a database
queue rather than Redis/Celery: it adds no service to operate, transactional claims and the scan rows can never disagree, and
the volume (scans, not requests) is far below what a database queue handles; the claim and lease logic is isolated in
`worker.py` should a broker ever be needed.
