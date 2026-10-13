# Changelog

## Unreleased

- **Private repositories and commit statuses.** A project can store an access token (encrypted with a key derived from
  `SECURESCAN_SECRET_KEY`, never returned by the API) that is used for authenticated clones - passed to git only through
  `GIT_CONFIG_*` environment variables scoped to the repository's host, never in the URL or the command line. With
  `report_status` on, every repository scan posts a `securescan` commit status to GitHub, GitHub Enterprise or GitLab: `pending`
  when the commit is known, then success/failure (failure = new findings at or above `status_fail_on`; the first scan is a
  baseline) or error. A pull request shows the status of its head commit. New settings `STATUS_*`; migration `0008`; UI on the
  repository card. Git 2.31+ is required for authenticated clones
- JavaScript/TypeScript coverage: Hapi (`server.route({...})`), Next.js (pages API routes and app-router route handlers),
  AWS Lambda handlers; EJS and Handlebars templates (raw output of a request value passed to `res.render`, reported at the
  template line); new rules **SS012 XPath injection**, **SS013 LDAP injection**, **SS014 prototype pollution**
  (`obj[a][b] = v` with both keys from the request, `lodash.set` with an attacker path). Python results unchanged
- JavaScript, first blind evaluation of seven unfamiliar projects (see `docs/evaluation.md` §7): first-scan precision on data-flow
  findings was 0.40 and Juice Shop produced none. Fixes: route registrations that call a handler factory or wrap handlers
  (`app.post(path, login())`, `asyncHandler(search())`) are followed; `req.session`/`req.user`/`req.app` (and Fastify/Koa
  equivalents) are server state, not input; a redirect with a fixed leading path (`"/products/" + id`) stays on the site;
  `Object.values/keys(TABLE)` of a constant table and `!x.includes("/")` / `indexOf("..") === -1` act as guards; functions
  shaped like handlers that no registration reached are entry points at one confidence level lower. Python benchmarks and the
  standard-library scan are unchanged
- **JavaScript and TypeScript.** `.js .jsx .mjs .cjs .ts .tsx` are analysed with the same engine: a tree-sitter front end
  (`securescan/frontends/`) lowers them into the AST the analysis already understands, so CFGs, guards, summaries and reports are
  shared. Route handlers are found by registration (Express, Fastify, Koa; NestJS decorators), including controllers exported
  from other files, constructor-function "classes" (`function Handler(db) { this.show = ... }`, `Handler.prototype.m`), default
  exports and typed parameters. A new rule file (`javascript_taint.yml`) covers SQL/NoSQL (`$where`), command and code injection
  (`eval`, `vm`, `setTimeout(string)`, `mathjs`), path traversal, SSRF, XSS (response sinks, `innerHTML`, jQuery, `document.write`),
  open redirect, SSTI, deserialization and XXE (`noent`); pattern rules gained JavaScript forms (weak hash/cipher, `Math.random`
  for tokens, TLS verification off, `jwt.verify` accepting `none`, insecure cookies); `// securescan: ignore[...]` and
  `/* nosec */` suppress. Guards understand `/^re$/.test`, `includes`/`has`/`indexOf` allow-lists, `path.resolve` +
  `startsWith`, `charAt(0) === "/"`, `new URL(x).hostname` allow-lists and ternaries. See `docs/analysis.md` §11 and
  `docs/evaluation.md` §7 (held-out first run P 0.86 / R 0.62; three real Node apps reviewed by hand)
- Engine, shared by both languages: a guard on a field read straight from a source (`req.query.x`) now refines that field
  (views joined by intersection at control-flow merges); a sink in a callback that captures a parameter of its enclosing
  function becomes a sink of that function (`Summary.outer_sinks`); types of variables captured from an enclosing function are
  resolved; rule sets are per language (`TaintSpec.for_language`) - a Python function called `fetch` was briefly an SSRF sink.
  Python benchmarks (112/0/0, held-out 61/0/4) and the standard-library scan (47 findings, same time) are unchanged
- Secrets: `credentials: "include"` (the fetch option), two-word option values (`"same-origin"`) and capitalised labels
  (`secret: "Secrets"`) are no longer hard-coded credentials; the JS cookie check no longer skips cookies without options
- Dependencies: `tree-sitter>=0.25,<0.26`, `tree-sitter-javascript`, `tree-sitter-typescript` (0.26.0 crashed the interpreter
  while walking a tree on Windows/CPython 3.14). Upload and Git scans, the playground and the code viewer accept and highlight
  JavaScript/TypeScript; `benchmarks/run_benchmark.py --lang python|javascript`
- Scale-out: scans can run in separate `securescan-worker` processes (`SECURESCAN_SCAN_EXECUTOR=external`) while any number of
  API replicas only enqueue. The database is the queue: workers claim a scan with one conditional update, keep it with a
  heartbeat lease, a reaper requeues the scans of dead workers (bounded attempts), results are written only by the current
  owner, and cancellation is a database flag that reaches whichever process runs the scan. Graceful shutdown hands unfinished
  scans back. `/metrics` reports `securescan_queue_depth` and `securescan_queue_oldest_seconds` from any replica
- Rate limiting can be shared across replicas: `SECURESCAN_RATE_LIMIT_BACKEND=database|redis` (atomic two-bucket counters;
  fails open by default). Compose gets a `scale` profile (workers + Redis), the image includes the `redis` extra, workers skip
  migrations. Migration `0007_scan_queue`
- Engine: a function recognised as a handler only because it takes a `Request` parameter (it may be a route, a dependency or a plain
  helper) no longer has its *other* parameters treated as HTTP input - the request object remains the source; decorated routes are
  unaffected. The open-redirect guard model accepts `startswith(("//", "/\\"))` (browsers treat a leading `/\` like `//`). Both came
  from the project's own scan flagging the new SSO code; benchmarks and the stdlib results are unchanged
- Single sign-on: OpenID Connect (authorization code + PKCE) with any provider that publishes discovery - Okta, Entra ID, Google,
  Keycloak, Auth0 and so on. ID tokens are verified (signature against the provider's keys with an asymmetric-only algorithm
  allow-list, issuer, audience/azp, expiry, nonce), state is bound to the browser by a signed cookie, accounts are matched by
  provider subject, and linking to an existing password account requires a verified e-mail and **discards that account's password
  and sessions**. Options: e-mail domain allow-list, auto-create or invite-only, admin e-mails, `PASSWORD_LOGIN_ENABLED=false` for
  SSO-only. The sign-in page shows the SSO button and explains failures. Migration `0006_oidc_identity`; `pyjwt[crypto]`
  (cryptography) is now a dependency
- Teams: a project can be shared with other accounts by e-mail with a role - **viewer** (read), **developer** (+ scan, triage, AI),
  **maintainer** (+ settings, repository, alerts, members, delete scans) - the creator stays **owner**. All access checks now go
  through one function that distinguishes "no access" (404) from "role too low" (403). Shared projects appear in the project
  list and dashboard with the caller's role; the web UI hides what a role cannot do (upload, triage, AI, settings) and members
  can leave. Migration `0005_project_members`
- Quotas: per owner, `QUOTA_MAX_PROJECTS` (403) and `QUOTA_MAX_SCANS_PER_DAY` (429 + `Retry-After`; collaborator-, repository- and
  webhook-triggered scans count), admins exempt, `GET /api/quota` for usage
- Alerts: a project can notify Slack-compatible webhooks, a signed generic webhook (HMAC-SHA256) or its owner by e-mail when a
  scan brings **new findings** at or above a severity, the **grade drops**, or a **scan fails** (the first scan is a baseline).
  Channels have a test button and a delivery log. Delivery is hardened: public hosts only, the request is pinned to the
  validated IP (no DNS rebinding), no redirects, one retry, an hourly cap, escaped Slack/e-mail content, secrets and URLs never
  returned. Migration `0004_notifications`. The URL-safety code is now shared with the Git integration (`netguard`)
- Fix: projects fed from Git are full scans - they now get a latest scan, grade, dashboard entry, and new/fixed deltas
- Git integration: a project can be connected to a public repository (`PUT /api/projects/{id}/repository`), scanned on demand
  (`POST …/scans/repository`) and scanned automatically by GitHub / GitLab push webhooks (`POST /api/webhooks/{project_id}`,
  HMAC-SHA256 or token verified before the payload is read). Scans record the branch and commit. Cloning is hardened: https
  only, public addresses only (SSRF), strict URL/branch grammar, no shell, scrubbed git environment, shallow, no symlinks or
  submodules, only analysable files copied, timeout and cancel. Migration `0003_repository`; the container image now
  includes git
- Performance: scanning is about 20 % faster end to end (stdlib: 31.6 s -> 24.9 s, parse+index -40 %, detectors -49 %) with
  identical findings - imports are collected from statements instead of every AST node, `uses_framework` is cached, and
  secrets scanning prefilters lines before the provider patterns. Parallel parsing was evaluated and rejected with numbers
  (docs/evaluation.md)
- Engine: functions handed to other code are followed. `Thread(target=f, args=...)`, `Timer`, `Process`, `executor.submit` / `map`,
  `loop.run_in_executor`, `pool.apply_async`, `asyncio.to_thread`, `atexit.register`, `map` / `filter` are evaluated as the call
  `f(...)` they make, and lambda bodies are evaluated inline (parameters bound to the real arguments; a lambda given to an
  unknown API still sees the variables it captures). Result propagation only for callables the engine can resolve
- Templates: Jinja2 and Django templates are scanned with the Python code. A lexer finds what each template writes without
  escaping (`|safe`, `{% autoescape off %}`, with `for`/`set`/`with` aliases, macro parameters and `include`/`extends`
  handled), and the taint engine follows tainted values across `render_template` / Django `render` / `get_template().render` /
  Starlette `TemplateResponse` into those outputs: **XSS (SS006) is reported at the template line** with the full trace,
  including through helper functions. Jinja2 `Environment(...)` without autoescape is SS043 (and makes plain `{{ x }}`
  outputs sinks); SS044 lists unescaped outputs in audit mode. Template files are discovered, uploaded, suppressible
  (`{# securescan: ignore #}`) and counted in `stats.templates_scanned`
- Engine: equality and containment guards against variables (`if base not in candidate.parents and candidate != base: abort()`,
  `if name not in ALLOWED: abort()`) sanitize the checked value while the other operand carries no attacker-controlled data;
  "either branch" guards (`and`/`or`) now combine an unconditional effect with a conditional one. Removes the last false
  positive on the held-out set (precision 1.00, recall 0.93)
- Engine: calls through variables that hold functions are resolved - aliases (`run = os.system; run(x)`, also at module level and
  across modules), `functools.partial` (bound positional and keyword arguments), functions returned from factories
  (`runner = make_runner(p); runner(x)`) and named lambdas (`f = lambda c: os.system(c)`, analysed as a function). A name
  is followed only when it is bound exactly once in its scope. Held-out recall 0.87 -> 0.93 at unchanged precision (corpus
  still 1.00/1.00); two held-out labels were corrected and the change is documented in `docs/evaluation.md`
- GitHub Action (`action.yml`) and `securescan ci`: inline pull-request annotations (capped per level, escaped per
  GitHub's workflow-command rules), a Markdown job summary with links to the lines, step outputs, optional SARIF upload
  and **diff-aware gating** - only findings whose location or data-flow trace touches a changed line count, so legacy
  findings do not fail unrelated pull requests. Inputs never reach the shell by interpolation; the action's own script
  is executed in tests
- Fix: a non-string `min_severity` / `min_confidence` in `.securescan.yml` crashed with `AttributeError` instead of the
  "configuration error" message

- Attack-surface inventory: every discovered entry point (HTTP route, OpenAPI operation, CLI) is stored per scan and
  exposed through the API (migration `0002_entry_points`) and shown on the scan page with the findings reachable from each
- Entry-point auth is evidence-based and tri-state: `required` with the evidence (`auth_via`: a decorator, an injected
  credential, an in-handler check such as `token_validator()` / `abort(401)` / `is_authenticated`, or an OpenAPI
  `security` requirement), otherwise `unknown` - never "public", because middleware is not modelled
- Dashboard and project list issue a constant number of queries however many projects exist (window-function and
  grouped queries instead of one query per project), guarded by a test
- Web: attack-surface panel opens by default when something is exposed, with filter, "exposed only" and paging;
  route-level code splitting (entry bundle 340 kB -> 249 kB); hidden source maps; trend-chart axis labels resolve to
  seconds on short spans; dashboard cards no longer stretch to equal height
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
