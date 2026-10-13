# Evaluation

How good is SecureScan? This page reports measurements with their limitations. Every number can be reproduced:

```bash
python benchmarks/run_benchmark.py --lang python --bandit --details                          # tuned corpus
python benchmarks/run_benchmark.py --corpus benchmarks/holdout --lang python --bandit --details   # held-out set
python benchmarks/run_benchmark.py --corpus benchmarks/holdout --lang python --audit              # audit mode
python benchmarks/run_benchmark.py --lang javascript --details                                    # JavaScript/TypeScript, tuned corpus
python benchmarks/run_benchmark.py --corpus benchmarks/holdout --lang javascript --details        # JavaScript/TypeScript, held-out
python benchmarks/check_thresholds.py                                           # the CI quality gate (both languages)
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
| Engine + server (pytest) | 850 | unit, integration, regression, property-style, migrations, real-socket server test, JavaScript front end |
| Web unit/component (Vitest) | 87 | tokenizer, trend math, API client refresh logic, chart accessibility, modal focus trap |
| End-to-end (Playwright) | 10 | full workflow through the real stack, keyboard navigation, command palette |
| Accessibility (axe-core) | 9 views × 2 themes | WCAG 2.1 A/AA in dark and light themes, all finding tabs |

Bugs these suites caught that would otherwise have shipped: a commit/response ordering race (project created, next
request `404`), a CSP violation by an inline script, list settings that could not be parsed from environment variables,
insufficient colour contrast in several design tokens and syntax colours (found by the axe audit), and a duplicate-function-name collision that silently dropped
an analysis.

### 7. JavaScript and TypeScript

The JavaScript/TypeScript front end ([analysis.md §11](analysis.md#11-javascript-and-typescript-frontends-analysisjs_frameworkspy)) was measured
the same way as the Python engine: a tuned corpus, a held-out set written afterwards in other styles, and real applications
checked by hand. Run them with `--lang javascript`; the Python numbers above are produced with `--lang python`, and the engine
change left both unchanged (Python corpus 112/0/0, held-out 61/0/4, standard library 47 findings).

| Set | Labeled lines | First run (untuned) | After modelling the gaps it showed |
|---|--:|---|---|
| Tuned corpus `benchmarks/corpus/js` (Express, TypeScript services, NestJS, Next.js, Hapi, Lambda, EJS/Handlebars, XPath/LDAP/pollution, cross-file controllers, crypto/config, blind-evaluation regressions) | 80 | 48 lines: TP 42 / FP 4 / FN 6 (P 0.91, R 0.88); the 13 crypto/config lines: TP 12 / FN 1 | 80 / 0 / 0 |
| **Held-out `benchmarks/holdout/js`** (a CommonJS blog, Fastify + Koa in ES modules, a layered TypeScript Express app, browser code) | 29 → 27⁶ | **TP 18 / FP 3 / FN 11 (P 0.86, R 0.62, F1 0.72)** | 27 / 0 / 0 |

Read the second row as the honest estimate: **on code written in styles the engine had not been tuned on, the JavaScript
front end found about 6 in 10 labeled flaws at 0.86 precision**, which is clearly below the Python held-out first run (0.91 /
0.76) because the corpus and the framework models were younger. The 27 / 0 / 0 afterwards only says the gaps it exposed
are closed; it is not a second blind measurement. What the first run revealed, and the fix (all by modelling, none by
special-casing a test):

| Gap | Fix |
|---|---|
| a Fastify handler whose parameter is named `request` never received taint (a Django-era rule treated a parameter called `request` as "the request object") | the rule applies to Python only; regression test |
| no sinks for Fastify `reply.send/redirect`, Koa `ctx.redirect/ctx.body =`; a module using both frameworks took the type of the first import | sinks added; the framework is decided per receiver (`Fastify()` vs `new Router()`) |
| TypeScript parameter types were dropped, so `db: Pool` and `service: AccountService` were untyped; types of variables captured from an enclosing function were not resolved | annotations are kept as names and resolved through imports; free variables take the type of the enclosing scope |
| `spawn("sh", ["-c", cmd])` and `{shell: true}` | a sink condition for shell wrappers |
| `URLSearchParams.get`, jQuery `.html()`/`.append()` | propagator methods; a jQuery type with its chaining methods |
| three guard idioms: `s.charAt(0) === "/" && s.charAt(1) !== "/"`, `list.indexOf(x) >= 0 ? x : fallback` (a ternary branch ignored its condition), `allowed.has(new URL(u).hostname)` | modelled in `guards.py` and `ev_ifexp` |

⁶ Two labels were withdrawn after the run, and both were my mistakes, not engine behaviour: `yaml.load` of *js-yaml 4* is safe
(only v3 was dangerous), and `insertAdjacentHTML(u.bio)` with `u` taken from a `fetch()` response is stored XSS, which the
tool does not claim to find. I would rather say so than let a withdrawn label flatter the recall.

**Real applications** (cloned to `benchmarks/external/`, hand-reviewed; there is no per-line ground truth):

| Application | First scan | After the fixes it motivated | Misses (known from the project's own guide / by reading the code) |
|---|---|---|---|
| `snoopysecurity/dvws-node` (Express, 3.4k LOC) | 10 findings outside tests, all correct (SQLi ×2, command injection, path traversal, deserialization, open redirect, XML injection reported as XSS, a default password, bind-all); 7 more are fixtures in test files | **26** outside tests: + JWT accepting `none` ×13 (an options object built elsewhere), XXE ×2 (`noent: true`), NoSQL `$where` | XPath and LDAP injection, SSRF through the XML-RPC dispatcher, prototype pollution, CSRF/CORS/rate-limit issues (no rules) |
| `OWASP/NodeGoat` (Express, constructor-function style, 3.8k LOC) | 10 findings: the open redirect, 6 default credentials, 2 environment-driven flows (`exec`, `require`), 1 test fixture | **15**: + `eval(req.body.*)` ×3, `$where` injection, SSRF in `research.js` | ReDoS through a static regex (`/([0-9]+)+\#/` tested against input), XSS in the Swig templates, the `marked` Markdown flows |
| `appsecco/dvna` (Express + Sequelize, 0.8k LOC) | 6 findings, all correct (SQLi, command injection, open redirect, deserialization, XXE, session secret) | **7**: + `mathjs.eval` code injection | XSS in the EJS templates, IDOR, CSRF |

NodeGoat is the instructive one. Written in the pre-2015 style (`function Handler(db) { this.show = ... }`, `new Handler(db)`,
`module.exports = Handler`), it produced almost nothing on the first scan because the engine saw no handlers: the three
`eval` calls, the `$where` injection and the SSRF - NodeGoat's headline flaws - were all invisible. Supporting constructor
functions and prototype methods (as classes), default exports, and sinks reached through a parameter captured by a callback
brought them in. Because I fixed what these three applications showed, they are **no longer a blind test**; their value is the
list of what real code does that a corpus written by one person does not. The precision claim they support is modest: of
the findings outside test code, none was false except two environment-driven flows in NodeGoat that I would call
low-impact rather than wrong (local trust, one level lower in severity as for Python).

Throughput is lower than for Python (3.4–3.8k LOC in 0.7–1.2 s, ≈ 3–5k LOC/s; the Python standard library runs at ≈ 12k LOC/s)
because the lowering adds a pass and callback-heavy code produces many small functions. Minified bundles and `.d.ts` files
are skipped. The project's own React/TypeScript front end (58 files, 7.5k LOC) scans in 2.8 s with no internal errors and
only test-fixture secrets; a tree-sitter 0.26.0 crash that this run of real code exposed (access violation while walking a
tree on Windows/CPython 3.14) is the reason `pyproject.toml` pins `tree-sitter>=0.25,<0.26`.

#### Blind evaluation on unfamiliar projects

Seven projects the engine had never been shown were cloned and scanned **before any change**, then every finding was read
(`benchmarks/external/`, not vendored): the Express examples (`expressjs/express`, 141 files), `juice-shop/juice-shop` (TypeScript,
655 files, 104k LOC), `sahat/hackathon-starter` (a realistic application), `gothinkster/node-express-realworld-example-app`
(a clean application: any finding is a false positive), `snyk-labs/nodejs-goof`, `cr0hn/vulnerable-node`, `payatu/vuln-nodejs-app`.

| Project | Data-flow findings, first scan | After the fixes below | What the first scan showed |
|---|--:|--:|---|
| Express examples | 9 (2 correct) | 2 | `res.send("..." + req.session.views)`, `req.user.name`: 7 false positives |
| hackathon-starter | 23 (0 correct) | 1 | 17 redirects to `req.session.returnTo` or `` `/auth/${provider}` ``, 6 `fetch(url)` built from `req.user`: all false |
| vulnerable-node | 17 (15 correct) | 16 | an allow-list through `Object.values(TABLE).includes(x)` and a redirect to `"/products/" + id` were flagged; its path-traversal seed (a handler wired dynamically) was missed |
| vuln-nodejs-app | 10 (6 correct) | 6 | `res.send(req.user)` and paths built from `req.user.username` flagged |
| nodejs-goof | 1 (1 correct) | 1 | - |
| node-express-realworld-example-app (clean) | 0 | 0 | no false positive |
| **juice-shop** | **0** | **15** | the headline gap: not one data-flow finding in 104k lines of an application full of them |
| **Total** | **60 (24 correct, precision 0.40)** | **41 (41 correct)** | |

The first scan's precision on data-flow findings was **0.40**, well below the held-out figure for Python, and almost all of it
came from two modelling errors: the *whole request object* was treated as attacker input, including what the server stores
on it (`req.session`, `req.user`, `req.app`), and a redirect to `"/fixed/prefix/" + x` was not recognised as staying on the
site. The recall gap was structural: Juice Shop registers `app.post("/rest/user/login", login())` and
`app.get(path, utils.asyncHandler(searchProducts()))`, handler *factories* and wrappers, so no function was ever recognised as a
route. What changed (all modelling, none specific to these projects): factories and wrappers are followed to the function they
return or wrap; `req.session`, `req.user`, `req.app` and the like (and Fastify's/Koa's equivalents) are server state; a
redirect with a fixed leading path stays on the site; `Object.values(TABLE)` / `Object.keys(TABLE)` of a constant table is an
allow-list; `!name.includes("/")` and `indexOf("..") === -1` rule out path traversal; and a function shaped like a handler
(`(req, res)` that calls `res.send/json/...`) that no registration reached is an entry point one confidence level lower.

Juice Shop afterwards yields both SQL injections (login, product search), both `$where` NoSQL injections, the SSRF in the
profile-image upload, the open redirect and the path traversal in the coding-challenge endpoints (plus the same SQL
injection in its intentionally vulnerable "code fix" snippet files, at low confidence). It still misses what needs more than
flow tracking: the second-order `eval` of a stored user name, data handed to `vm.runInContext` through a sandbox object (its XXE
and YAML cases), NoSQL *operator* injection, and everything client-side (Angular). These numbers are not a recall
estimate: the projects have no complete list of their flaws.

**These seven are no longer blind** - the 41 are the result after fixing what they showed - so the precision of 41/41 is not
evidence of generalisation. They are the honest account of what the first scan of real code looked like, and the regressions
they motivated live in `benchmarks/corpus/js/blind_fixes.js` and `tests/engine/test_javascript.py`.

## Threats to validity

* **Same author, same worldview.** The corpus, the held-out set and the engine were written by the same person (with an
  AI assistant). The held-out set mitigates tuning but not shared blind spots. An independent labeler would be better.
* **Small samples.** 54 held-out lines give wide confidence intervals; a single case moves recall by ~2 points.
* **Bandit is a weak baseline here.** It is a pattern linter without taint tracking, and CWE matching is lenient to it in
  some places and harsh in others (many of its findings are hygiene rules outside this scope). A comparison with CodeQL or
  Semgrep (taint mode) would be more informative; neither runs natively in the development environment.
* **Intentionally vulnerable apps are not representative** of production code, where the main problem is false positives
  at scale.
* **Framework coverage follows what is modelled** in `python_taint.yml` and `javascript_taint.yml`. The JavaScript held-out set
  is small (27 lines in four files), was written after the front end, and the three real Node applications were used to
  improve it, so the JavaScript numbers carry less weight than the Python ones. There is no baseline tool for JavaScript in
  this evaluation (Bandit does not read it; ESLint security plugins and Semgrep were not run).

## Planned evaluation work

1. Scan a set of popular open-source Python projects and have an independent reviewer triage a random sample (precision
   at scale).
2. Compare with Semgrep/CodeQL on the same corpora in CI.
3. Mutation testing of the guard and sanitizer logic (done by hand for the JavaScript guards and closure forwarding: 14 deliberate
   breakages, all caught after two missing tests were added).
4. Repeat the blind evaluation with another seven projects, now that these are spent, and have a second person review the findings.
