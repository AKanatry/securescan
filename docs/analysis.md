# Analysis engine: algorithms, precision features and limits

This document explains *how* SecureScan finds vulnerabilities. The code references are to `src/securescan/`.

## 1. Pipeline

```
files ─▶ ast.parse ─▶ ModuleInfo (imports, functions, classes, handlers) ─▶ Project index
                                                        │
              ┌─────────────────────────────────────────┼───────────────────────────────┐
              ▼                                         ▼                               ▼
     pattern detectors                        secret scanner                  TaintEngine (§3-§6)
     (per function scope)                     (text + AST)                    (global worklist)
              └──────────────────────────────┬──────────┴───────────────────────────────┘
                                             ▼
                          findings → de-duplicate → policy (disable, severity, suppress, baseline)
```

## 2. Control-flow graphs (`analysis/cfg.py`)

Every function body (and every module body) becomes a graph of basic blocks.

* `if`/`while`/`for`/`try`/`with`/`match`/`assert` are lowered to blocks; `break`/`continue`/`return`/`raise` terminate
  the current block.
* **Branch conditions live on the edges** (`Edge.test`, `Edge.polarity`). The solver uses them to apply *guard effects*
  (§5) to the state flowing along that edge.
* **Exceptional control flow:** inside a `try` body every statement is its own block with an exceptional edge to every
  handler (and to `finally`), so a handler's entry state is the join of all intermediate states of the protected region.
* **No-return calls** (`abort()`, `sys.exit()`, `parser.error()`, ...) terminate the path, so `if not valid: abort(400)`
  is a real guard.
* A `for` target / `with … as` / `except … as` / `match` capture is a synthetic `Bind` statement.

## 3. The abstract domain (`analysis/lattice.py`)

A **fact** says: *this value may carry data from this source site, already neutralised for these vulnerability classes.*

```
Taint = (origin, site, sanitized: frozenset[str])      + trace (explanation only, not part of identity)
```

* `origin` is a source id (`http.flask.request`) or the symbolic `$param` (§4); `site` is the source location.
* `sanitized` holds vulnerability classes (`"sql-injection"`, `"*"` = all) plus a few *provenance markers* (§6).
* A **TaintSet** maps fact-key → fact; the **state** maps variable paths (`x`, `self.q`) → TaintSet.
* The order is set inclusion per variable and the join is union: a *may* analysis. Because the trace is excluded from
  fact identity, the lattice is finite (sources × subsets of classes), so the worklist **terminates**; a size cap
  (`MAX_FACTS`) and a visit budget guard against pathological blow-ups.

### Transfer functions (`FunctionAnalyzer`)

| Construct | Rule |
|---|---|
| `x = e` | strong update of `x`; stale `x.field` keys are dropped |
| `a.b = e` | strong update of the path `a.b`; `self.f = e` also publishes to the class-field store |
| `a[i] = e`, `lst.append(e)` | weak update (union) of the container |
| `a.b` (read) | `state[a.b] ∪ state[a]` (an object's taint flows to its fields) |
| `a[i]`, `d.get(k)` | the *container's* taint; the key selects, it does not flow into the value |
| literals, comparisons, `len()`, `isinstance()`, `str.isdigit()`... | no taint |
| f-strings, `+`, `%`, `.format`, `join`, str methods, `json`, `os.path.*`, ... | union of operands (the *propagators*) |
| `x, y = a, b` | element-wise |
| comprehensions | iterate with a scoped copy of the state |
| `try/except`, loops | via CFG edges and the solver |

Unknown external calls propagate receiver and arguments to the result but tag it **`@opaque`** (§6).

## 4. Inter-procedural analysis: summaries

Each function is analysed with **symbolic parameters**: parameter *i* starts as the fact `$param#i`. The result of
analysing a function is a **summary**:

```
Summary = ( ret:         facts returned (real source facts + $param#i facts that flow to the return value),
            param_sinks: for each parameter i, the sinks it reaches inside the function, with the in-function trace )
```

At a call site the summary is *instantiated*:

* `ret`: each `$param#i` fact is replaced by the facts of argument *i* (union their sanitized sets); real facts are copied.
* `param_sinks`: for each fact of argument *i* not already sanitized for that sink class, a finding is created **at the
  sink location**, with the trace `caller path → call → callee path → sink`.
* If the argument fact is itself symbolic (the caller's own parameter), the sink is added to the *caller's* summary
  instead, so flows are stitched across any call depth.

Argument mapping handles methods (receiver → `self`), constructors (`Foo(x)` → `__init__`), keyword and `*args/**kwargs`
arguments, nested functions and class-hierarchy method resolution (`self.m()`, `super().m()`, typed receivers).

### Global fixpoint

Functions are ordered **callee-first** by Tarjan SCCs of the static call graph and processed from a worklist. When a
function's summary changes, its callers are re-queued; recursion and mutual recursion converge because summaries only
grow in a finite lattice. Three more channels are tracked with the same re-queue mechanism:

* **class fields** - `self.x = tainted` in one method is visible to `self.x` reads in the others;
* **module globals** - top-level assignments and `global x; x = ...` writes inside functions;
* **closures** - a nested function sees the taint of the enclosing function's variables (threads, callbacks).

### Entry points (where real taint begins)

Handlers get **real** source facts for their parameters instead of symbolic ones:
Flask/Bottle/FastAPI route decorators, Django views and class-based views, DRF `api_view`, Tornado handlers, and
**OpenAPI/connexion** `operationId`s (`analysis/openapi.py`). Parameters validated by the framework are treated as
sanitized: Flask converters (`<int:id>`), numeric annotations (`n: int`), OpenAPI `integer`/`number`/`boolean`
schemas. **Dependency-injected parameters** (`Depends(...)`) are *not* user input.

## 5. Guards: validation on CFG edges (`analysis/guards.py`)

When a branch condition proves a value safe on one side, the solver applies a *sanitization effect* to the state
flowing along that edge. Recognised conditions (combined through `not`, `and`, `or`):

| Condition | Effect on `x` |
|---|---|
| `x.isdigit()` / `isalnum()` / `isalpha()` / `isidentifier()` ... | all classes |
| `x in ("a", "b")`, `x in ALLOWED`, `x == "literal"` | all classes |
| `re.fullmatch(r"[A-Za-z0-9_]+", x)` (anchored safe character class) | all classes |
| `isinstance(x, int)` | all classes |
| `".." not in x` | path traversal |
| `x.startswith(base)` / `base in x.parents` / `x.relative_to(base)` after `realpath`/`resolve` | path traversal |
| `x.startswith("/") and not x.startswith("//")`, `url_has_allowed_host_and_scheme(x)` | open redirect |
| `urlparse(x).netloc in ALLOWED` (transparent through `strip`, `lower`, `urlparse`...) | all classes |

`A and B` being **false** (or `A or B` true) only guarantees what *every* child would have established, so the
effects are intersected. `assert cond` is a branch whose false edge leaves the function.

## 6. Precision features

**Sanitizers** (`python_taint.yml › sanitizers`) neutralise specific classes: `shlex.quote` → command injection,
`html.escape`/`markupsafe.escape`/`jsonify`/`render_template` → XSS, `os.path.basename`/`secure_filename` → path
traversal, `int()`/`float()`/`uuid.UUID` → everything, `re.sub(r"[^a-z0-9]", "", x)` → everything.

**Provenance markers** live inside the `sanitized` set but never *neutralise* a class on their own:

| Marker | Set by | Meaning |
|---|---|---|
| `@opaque` | results of I/O sinks and unmodelled library calls | the value is *derived from* the input (a DB row, a file's content), not the input itself → ignored for `xss` and `path-traversal` |
| `@normalized` | `realpath`, `abspath`, `Path.resolve` | a prefix check on this value is meaningful |
| `@rel-slash`, `@no-dslash` | `startswith("/")`, `not startswith("//")` | both together make an open-redirect target safe |

**Typed receivers.** A flow-insensitive pass infers types for locals, module globals and `self.x` fields from
constructor calls (`cur = conn.cursor()` → `dbapi.Cursor`), so `cur.execute(q)` resolves to the exact sink instead of
a name-only guess; SQLAlchemy `select(...)` builder chains are typed `Statement` and treat their arguments as bound
parameters; `request.files["f"]` is a `FileStorage`.

**Local-trust sources.** CLI arguments and environment variables are attacker-controlled only for classes where a local
user is the threat (command/code injection, SQL, deserialization). Path traversal, SSRF, redirect, XSS... from `argv`
or `os.environ` are not reported (use `--audit` to include them).

**Fixed-origin URLs.** `"https://api.example.com/" + tainted` can only change the path, not the host, so it is not SSRF.

**Pattern findings are subsumed by taint findings** on the same line and CWE (one finding, with the trace).

### Templates (`analysis/templates.py`, `analysis/render.py`)

Jinja2 and Django templates (`.html`, `.htm`, `.jinja`, `.jinja2`, `.j2`) are scanned together with the Python code. A
template is not parsed into a full syntax tree: a lexer reads `{{ ... }}` and `{% ... %}` and keeps exactly what decides
escaping - `|safe`, `{% autoescape off %}` regions, the aliases made by `for` / `set` / `with` (so `{{ c.text|safe }}`
inside `{% for c in comments %}` is attributed to `comments`), macro parameters (which are not context variables),
`include` / `extends` (they share the rendering context), and comments / `raw` / `verbatim` blocks (skipped). Each unescaped
output is reduced to the *context variables* it is built from.

The data flow is closed on the Python side. A render call - `flask.render_template`, Django `render` /
`render_to_string` / `get_template(...).render` / `TemplateResponse`, Starlette `TemplateResponse`, a Jinja2
`env.get_template(...).render` - with a constant template name hands its context to that template. For every context
variable the template writes unescaped, a tainted value is reported as **XSS (SS006) at the template line**, with the
trace *source -> render call -> template output*. The check runs inside the normal sink machinery, so it works across
function boundaries through summaries (a helper that wraps `render_template` is reported for its tainted callers) and
respects sanitizers (`bleach.clean`, `escape`, ...).

* Context shapes understood: keyword arguments, dict literals, `dict(...)`, a variable bound once to one of those,
  `locals()`, and `**spread`. Anything else is one wildcard entry that may feed every variable; such findings get
  *medium* confidence instead of *high*.
* A Jinja2 `Environment(...)` without `autoescape` (Jinja's default is **off**) writes *every* `{{ value }}` raw. Rendering
  through one makes plain outputs sinks too (unless the template escapes explicitly), and the creation itself is SS043.
* SS044 ("template writes a value without escaping") lists every `|safe` / `autoescape off` on a variable *without* a
  data-flow requirement. It is audit-mode only, because most uses are intentional.
* Suppress in a template with `{# securescan: ignore[SS006] #}` (same line, or alone on the line above).

## 7. Confidence, severity and priority

* **Confidence**: `high` for exact-name sinks reached from a concrete source; `medium` for name-only (suffix) sinks and
  flows that crossed a sanitizer for another class; `low` for speculative (audit) findings.
* **Severity** comes from the rule, lowered one level when the source is local (CLI/env).
* **Priority** (platform, `scoring.py`): `severity × confidence`, +15 % when reachable from a remote entry point,
  −60 % in test code, −40 % for speculative findings; the contributing factors are shown in the UI.

## 8. Known limitations (by design)

| Pattern | Behaviour |
|---|---|
| Dynamic dispatch: registries (`HANDLERS[name](x)`), `getattr(obj, name)(x)` | not resolved (flows into the callee are only reported in `--audit`) |
| Callable values: `f = helper`, `f = functools.partial(g, a)`, `f = make_runner()` (a function returning one nested function), `f = lambda ...: ...` | resolved when `f` is bound exactly once in its scope. Not resolved: values chosen at run time (`a if c else b`, containers, parameters), `partial` with `*args`/`**kwargs` |
| Callbacks | `Thread(target=f, args=...)`, `Timer`, `Process`, `executor.submit/map`, `loop.run_in_executor`, `pool.apply_async`, `asyncio.to_thread`, `atexit.register`, `map`/`filter` are evaluated as the call `f(...)` they make (`analysis/callbacks.py`); lambdas are evaluated inline, with their parameters bound to those arguments. A lambda handed to any other API is still evaluated once with untainted parameters, so captured variables can reach sinks. Callbacks stored in containers or registered by decorators (`HANDLERS[name](x)`, `@app.on_event`) are not followed |
| Second-order flows (data stored in a database, then used) | not modelled; database results are `@opaque` |
| Parameter-only flows with no known caller (`def load(self, table): ...execute(...)`) | reported only in `--audit` (low confidence) |
| Templates | only Jinja2/Django syntax, only when the template name is a string literal and the context can be read statically; template inheritance blocks, custom tags/filters that mark output safe (`mark_safe` inside a tag), `{% include variable %}`, and values written inside `<script>` without `|tojson` are not modelled. `mark_safe`/`Markup` calls in Python are |
| Custom validators the engine cannot see (`if not is_valid(x): abort()`) | treated as no validation → potential false positive |
| Open-redirect guards | `not v.startswith("/") or v.startswith("//")` is accepted as making `v` a same-host path; browsers also treat a leading `/\` as protocol-relative, so a check that rejects only `//` is a false negative (a tuple such as `("//", "/\\")` is the complete form and is recognised) |
| Equality and containment against non-literals (`candidate != base`, `name in ALLOWED`) | accepted as a guard only while the other operand is a plain variable path carrying no attacker-controlled data at that point; a parameter counts as trusted (the caller's data is not known inside the callee), so `check(user_a, user_b)` can be a false negative |
| Languages other than Python, JavaScript and TypeScript | not supported. JavaScript/TypeScript are analysed by lowering to the engine's AST (§11) and have their own limits listed there |
| Soundness | this is a bug *finder* (high precision, deliberately incomplete), not a verifier |

## 9. Complexity and performance

Per function: the worklist visits each block a bounded number of times (monotone growth in a finite lattice, budget
`40·|blocks|`). Globally each function is analysed at most 12 times. Measured on the CPython standard library
(316k LOC, 17k functions, 653 files): **25 s ≈ 12.7k LOC/s** end to end (parse+index 4.3 s, detectors 4.2 s, taint 15.8 s),
single process, no internal errors. Hot paths use a single cached traversal per function (`FuncInfo.nodes`) and
one-pass per-class field typing; imports are collected from statements only, and secrets scanning prefilters lines before
running the provider patterns. Taint analysis is now half of the time and is inherently whole-program, so the remaining
speed-ups would have to come from the analysis itself (see the evaluation page for why parallel parsing was rejected).

## 10. Extending the model

```yaml
# my_rules.yml  -  passed with --rules, or `custom_rules:` in .securescan.yml
sources:
  - {id: http.myframework, kind: http, trust: remote, names: [myframework.request.params, "*.get_param"]}
sinks:
  - {vuln: command-injection, names: [mylib.run_unsafe], args: [0]}
  - {vuln: sql-injection, names: ["*.run_query"], args: [0], kwargs: [sql], confidence: medium}
sanitizers:
  - {classes: [command-injection], names: [mylib.quote]}
propagators: [mylib.transform]
```

Name patterns: `a.b.c` (exact, import-resolved), `a.b.*` (prefix), `*.b.c` (suffix: any receiver, medium confidence).
`vuln` values are the rule slugs (`securescan rules`).

## 11. JavaScript and TypeScript (`frontends/`, `analysis/js_frameworks.py`)

Node.js, browser and TypeScript code goes through the same analysis as Python. The way to do that is **lowering**, not a
second engine: a [tree-sitter](https://tree-sitter.github.io/) parse tree is rewritten into the subset of Python's `ast` the
engine already understands (`frontends/js_lower.py`), and everything after the front end - CFGs, guards, summaries, the
fixpoint, reports - is shared. That kept the Python results untouched (the Python benchmarks and the standard-library scan
are identical before and after) and gave JavaScript the whole precision machinery for free. The honest cost is that the
"intermediate representation" is Python's AST in disguise rather than a designed language-neutral IR; a construct with no
Python counterpart is either approximated or lowered to a tuple of its children, so that values still flow through it.

What the lowering does:

| JavaScript / TypeScript | Lowered to |
|---|---|
| `require("m")`, `import ... from "m"`, `export default` | `import` statements (module paths resolved like Python's, `node:` prefix removed); `module.exports = X` is recorded as the module's default export, so `require("./handler")` is the class `Handler` |
| `` `ls ${dir}` `` | f-string |
| `const { a, b: c = 1 } = req.query` | assignments `a = req.query.a`, `c = req.query.b or 1` |
| arrow and function expressions | hoisted `def` before the statement; at module level named after what they are assigned to (`exports.list = function...` becomes `def list`), so other files can refer to `controllers.users.list` |
| `function Handler(db) { this.show = (req, res) => ... }`, `Handler.prototype.m = ...` | a class: the body is `__init__`, `this.x = fn` and prototype members become methods; constructor locals that methods use (`const dao = new Dao(db)`) become fields (`self.dao`) |
| TypeScript parameter types, parameter properties (`constructor(private db: Pool)`), decorators | annotations resolved through imports, fields, decorators (NestJS) |
| `el.innerHTML = x`, `location = y`, `ctx.body = z`, `{ $where: s }` | the assignment plus a call (`el.__set_innerHTML(x)`, `__redirect(y)`, `ctx.__set_body(z)`, `__where(s)`) that the rule file names as a sink |
| anything else | a tuple of the lowered children |

**Entry points.** Python frameworks announce handlers with decorators; Node frameworks *register* functions. After indexing,
`js_frameworks.py` finds `app.get(path, ...handlers)`, `router.route(p).post(fn)`, `app.use(fn)` (Express, Fastify, Koa -
decided per receiver, because a module may use several) and NestJS decorators, resolves the function arguments (a local
function, an imported controller method, an instance method of an exported class) and marks the **request parameter**
as the source. The response and `next` are not input. Names do not matter (`req`, `request`, `ctx`).

Besides `app.get(...)`-style registrations the entry points are: handler *factories* and wrappers in a registration
(`app.post(p, login())`, `asyncHandler(search())` - the function that is returned or wrapped), Hapi's `server.route({ method, path,
handler })` configuration objects, Next.js (`pages/api/**` default exports and `app/**/route.ts` verb functions, found by file
location), AWS Lambda (`exports.handler = async (event) => ...`), and - one confidence level lower - any function shaped like a
handler (`(req, res)` that calls `res.send/json/...`) that no registration reached (routes loaded dynamically, helper modules).
What the server stores on the request (`req.session`, `req.user`, `req.app`, Hapi's `request.auth`, Koa's `ctx.state`) is not
input.

**Rules** live in `rules/data/javascript_taint.yml`. A module is analysed with the rule set of its own language
(`TaintSpec.for_language`): names such as `fetch`, `filter` or `get` mean different things in Python and JavaScript, and
sharing one set made a Python function called `fetch` an SSRF sink.

**Guards** understand the idioms of the language: `/^[a-z0-9-]+$/.test(x)` (both anchors required; a charset that admits `.`
protects against injection but not path traversal, SSRF or redirects), `["a", "b"].includes(x)` / `new Set([...]).has(x)` /
`indexOf(x) >= 0`, `x.startsWith(base + path.sep)` after `path.resolve`, `s.charAt(0) === "/"` with `s.charAt(1) !== "/"`, host
allow-lists on `new URL(x).hostname`, and the ternary `ok(x) ? x : fallback` (each branch is evaluated under what its condition
proves).

Two mechanisms were needed because JavaScript is written differently from the Python the engine was first built for:

* **Refined views of source chains.** `if (!ALLOWED.includes(req.query.name)) return` guards a *field of the request*, which is
  not a variable that can be sanitised. The guard stores a refined view of the chain (`@o:req.query.name`) in the state,
  reads of the chain use it, and the join at control-flow merges takes the **intersection** of such views (a view only holds
  if it holds on every path), the opposite of how taint is joined.
* **Parameters captured by callbacks.** In `function archive(user) { db.query(sql, (e, rows) => exec("tar " + user)) }` the
  sink is in a nested function and the attacker value arrives through the *outer* function's parameter. Captured
  parameters are now `OUTER` facts in the nested function; sinks they reach are recorded in `Summary.outer_sinks` and
  applied by the enclosing function to its own parameters, so a caller that passes tainted data reaches them.

**Templates.** EJS (`<%- x %>` raw output, `include`, `forEach`/`for...of` aliases) and Handlebars (`{{{ x }}}`, `{{#each}}`,
partials) are analysed like Jinja: the unescaped outputs of a view are matched against what `res.render("view", {...})`
(also Fastify `reply.view`, Hapi `h.view`) passes in, and a tainted one is an XSS reported at the template line. A view name
without extension resolves to `.ejs`, `.hbs`, `.handlebars` or `.html`.

**More classes.** XPath injection (`xpath.select/evaluate/parse`), LDAP injection (`ldapjs` `search`/`bind`, with `ldap-escape`
as the sanitizer) and prototype pollution (`obj[a][b] = v` where *both* keys are attacker data - the lowering emits a
`__proto_write(a, b)` call and the sink requires real taint on both - and `lodash.set` with an attacker path). `lodash.merge` and
`defaultsDeep` are deliberately not sinks: current versions are patched, and without reading `package.json` a rule would only
produce noise.

**Limits.** The front end is not a JavaScript semantics: no `this` binding beyond constructor functions and methods, no
prototype chains beyond `F.prototype.m = fn`, no `eval`-built code, no getters/setters, no `async` ordering (an `await` is
transparent), no module bundling or path aliases beyond relative imports, no JSX component data flow beyond the values written
into elements (`dangerouslySetInnerHTML`). Frameworks that are not recognised (Sails, Meteor, GraphQL resolvers, Next.js server actions) produce no entry points
unless a function is shaped like a handler, so mostly their pattern findings appear. Vulnerability classes without a rule
(ReDoS from a static regex, NoSQL operator injection, client-side framework sinks) are not found. Browser sources are the URL
(`location.*`, `document.referrer`, `URLSearchParams` built from it) and `localStorage`; values from `fetch` responses are not
treated as attacker input (stored XSS is out of scope for the whole tool).
