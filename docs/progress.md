# Development log and roadmap

This is the engineering journal of the project: what was built in which order, the decisions that mattered, the bugs that
taught something, and what is next. Dates are 2026.

## Timeline

| Phase | What was built | Verified by |
|---|---|---|
| **1. Engine core** | `Finding`/`Trace` model; rule catalogue (CWE/OWASP); declarative taint model (YAML); AST → CFG; intraprocedural worklist taint analysis; guards on edges; pattern detectors; secret scanner; text/JSON/SARIF reports; CLI | 150+ unit tests |
| **2. Inter-procedural analysis** | symbolic parameters and summaries; call resolution (modules, methods, constructors, inheritance); class-field flow; module globals; Tarjan SCC ordering; recursion by fixpoint; OpenAPI entry points | multi-module tests, VAmPI |
| **3. Measurement** | labeled corpus + runner (P/R/F1), Bandit baseline, real-app scans, stdlib robustness run, profiling → 2.6× faster | `benchmarks/`, CI gate |
| **4. Platform backend** | FastAPI, SQLAlchemy models, JWT auth with rotating refresh tokens, hardened ZIP upload, subprocess scan executor, triage lifecycle (new/fixed/regressed, time-to-fix), SARIF/CSV export, Prometheus metrics, structured logs | 100+ API/security tests |
| **5. AI layer** | provider abstraction; deterministic offline explainer with mechanical auto-fixes; Claude provider (structured output, redaction, prompt-injection framing); **fix verification by re-scan** | stubbed-SDK tests |
| **6. Web UI** | design system (tokens, dark/light), dashboard, finding explorer, data-flow timeline, code viewer, playground, command palette, hand-built accessible charts | Vitest, Playwright, axe |
| **7. Productionisation** | Alembic, multi-stage Docker, compose + Postgres, monitoring stack, CI/CD, docs | image run against PostgreSQL |
| **8. Honesty pass** | held-out evaluation; dogfooding (16 → 0 findings); fixes driven by what both revealed | `docs/evaluation.md` |

## Decisions worth remembering

* **Why Python/`ast` for Python?** The standard-library parser is exact, free and fast; the engine's effort goes into
  analysis, not parsing. Trade-off: the target language is fixed (a language-neutral IR is a roadmap item).
* **Summaries, not inlining.** A function is analysed once per summary change instead of once per call site.
* **`@opaque` instead of dropping taint through unknown calls.** Dropping taint at every unmodelled call would kill recall;
  keeping it everywhere flooded XSS/path findings with database-derived data. A provenance marker keeps the taint for
  injection classes and removes it where it makes no sense.
* **Audit mode.** Speculative findings (parameters with no known caller) are valuable for libraries but noise for
  applications; making them opt-in kept default precision high without hiding the capability.
* **No chart library, no UI kit.** ≈100 KB gzipped total; every chart has a table alternative and keyboard support.
* **Single-process by default.** Simpler to operate and test; the executor/limiter seams are explicit for scale-out.

## Bugs that taught something

| Bug | Lesson |
|---|---|
| Duplicate function names in one module overwrote each other's summaries (corpus FN) | analysis identity must be unique, never derived from names alone |
| Project created (201) but the next request returned 404 | FastAPI runs `yield`-dependency teardown *after* the response by default; commit-on-exit needs `scope="function"`. The in-process test client hid it → added a real-socket test |
| Inline `<script>` for theming blocked by the strict CSP | verify security headers against the real UI, not just the API |
| `SECURESCAN_CORS_ORIGINS=a,b` crashed production start-up | `pydantic-settings` JSON-decodes list fields; found only by deploying the container |
| Infinite recursion on `flags = list(flags)` (stdlib scan) | any "resolve name → expression → name" helper needs a depth bound |
| Risk score: 1,000 info findings outscored one critical | per-severity saturation caps |
| Axe found failing contrast in tokens and syntax colours | measure, don't eyeball: contrast is computed in CI |
| `nul.py` "missing" in a test | Windows reserved device names; test on the platform you run on |

## Roadmap

**Engine**
- [ ] Language-neutral IR; JavaScript/TypeScript front end
- [x] Resolve calls through variables holding functions (aliases, `partial`, returned closures, named lambdas)
- [x] Inline lambdas and callbacks (`map(lambda ...)`, `executor.submit(fn, x)`, `threading.Thread(target=fn)`)
- [ ] Callback registries (`HANDLERS[name] = fn` filled by decorators, event emitters)
- [x] Equality/containment guards against non-constant trusted values
- [x] Template analysis (`|safe`, autoescape off) for Jinja/Django templates
- [ ] Template inheritance blocks, custom template tags/filters, other engines (Mako, Tornado)
- [ ] Incremental analysis (re-analyse only changed files + dependants). Not started on purpose: a file's findings depend on
  other files in both directions (callee summaries, caller taint into its parameters, imported class types used by the
  pattern detectors), so a sound cache needs a dependency graph and invalidation that is as hard to get right as the
  analysis itself, and a scan of a 50k-line repository already takes about 4 s. A whole-input cache (identical inputs ->
  stored result) would be sound but only helps re-scans of the same commit
- [x] Faster parse/index and detectors (-40 % / -49 %; whole stdlib scan 31.6 s -> 24.9 s)
- [x] Parallel parsing: measured and rejected (unpickling a tree costs as much as parsing it; see evaluation.md §5)

**Platform**
- [x] External scan workers (database-backed queue with leases) and a shared rate limiter (database or Redis) for multi-replica deployments
- [ ] Per-project fairness in the queue, worker autoscaling signals, object storage for sources (no shared volume)
- [x] PR annotations (GitHub Action: `securescan ci`, diff-aware gating)
- [x] Git integration: connect a public repository, clone-and-scan, GitHub/GitLab push webhooks (SSRF-guarded)
- [ ] Check runs / commit statuses back to the Git host, private repositories (stored credentials, GitHub App)
- [x] Per-project members and roles (viewer / developer / maintainer / owner), per-tenant quotas
- [x] SSO (OpenID Connect, authorization code + PKCE): account linking, domain allow-list, optional SSO-only mode
- [ ] SAML, group/role mapping from the provider, provider-initiated logout, ownership transfer, invitations for people without an account yet, per-organisation tenants
- [x] Trend alerts and notifications (Slack, signed webhook, e-mail): new findings, grade drops, failed scans
- [ ] Scheduled digests, per-user notification preferences, Microsoft Teams / PagerDuty formats

**Quality**
- [ ] Independent labeling of the held-out set; larger corpora from real projects
- [ ] Comparison with Semgrep/CodeQL in CI
- [ ] Mutation testing of guard/sanitizer logic
