"""Inter-procedural taint analysis.

Per function: a forward may-analysis over the CFG solved with a worklist (reverse post-order).
Across functions: *summaries* (``Summary``) describing which parameters flow to the return value and
which reach a sink. Summaries are computed with a global worklist that re-queues callers whenever a
callee summary changes, which handles recursion and mutual recursion by fixpoint iteration.

Parameters are modelled as *symbolic* facts (``$param``). A sink reached by a symbolic fact becomes a
``ParamSink`` in the summary; when a caller passes real tainted data the hit is materialised there,
with a trace that stitches caller and callee paths together.
"""

from __future__ import annotations

import ast
import heapq
import re
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from securescan.analysis.callbacks import callback_invocation
from securescan.analysis.cfg import CFG, Bind, Edge, build_cfg
from securescan.analysis.guards import NORMALIZED, GuardContext, guard_effects, regex_sub_sanitizes
from securescan.analysis.lattice import (
    EMPTY,
    OPAQUE,
    PARAM,
    REFINED,
    State,
    Taint,
    TaintSet,
    state_join_into,
    ts_extend,
    ts_from,
    ts_sanitize,
    ts_union,
)
from securescan.analysis.project import STATEMENT_TYPE, UNKNOWN, Project, Resolved
from securescan.analysis.render import describe_render
from securescan.analysis.scope import FuncInfo
from securescan.model import Location, TraceStep
from securescan.rules.spec import ALL, NameMatcher, SinkSpec, TaintSpec

_NUMERIC_CASTS = frozenset({"int", "float", "bool"})
_OPAQUE_SET = frozenset({OPAQUE})
_ORIGIN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://[^/\s?#{}%]+[/?#]")
_ORIGIN_VULNS = frozenset({"ssrf", "open-redirect"})


def _leading_text(node: ast.expr) -> str:
    """Compile-time prefix of a string-building expression ('' when it starts with dynamic data)."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else ""
    if isinstance(node, ast.JoinedStr):
        first = node.values[0] if node.values else None
        return str(first.value) if isinstance(first, ast.Constant) else ""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        return _leading_text(node.left)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"             and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str):
        return node.func.value.value.split("{", 1)[0]
    return ""


_PATH_RE = re.compile(r"^/[A-Za-z0-9_~%.\-]")


def has_fixed_path(node: ast.expr | None) -> bool:
    """True for ``"/products/" + x``: a path on this site (the second character is not a slash or backslash)."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "URL" and node.args:
        return has_fixed_path(node.args[0])  # new URL("/done", base): the path is fixed, only the base is open
    return node is not None and bool(_PATH_RE.match(_leading_text(node)))


def has_fixed_origin(node: ast.expr | None) -> bool:
    """True for URLs like ``"https://api.example.com/" + x``: only the path can be influenced."""
    return node is not None and bool(_ORIGIN_RE.match(_leading_text(node)))
MAX_VISITS_PER_FUNCTION = 12
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"})
_SHELL_FLAGS = frozenset({"-c", "-lc", "/c", "/k", "-command", "-encodedcommand"})


@dataclass(slots=True)
class Hit:
    """A source-to-sink flow with a concrete (non-symbolic) source."""

    vuln: str
    sink_name: str
    location: Location
    snippet: str
    confidence: str
    fact: Taint
    sink_step: TraceStep
    func_key: str


@dataclass(slots=True)
class ParamSink:
    param: int
    vuln: str
    sink_name: str
    location: Location
    snippet: str
    confidence: str
    trace: tuple[TraceStep, ...]  # path inside the function; last step is the sink
    owner: str | None = None  # set for a parameter of an enclosing function (reached through a closure)

    @property
    def key(self) -> tuple:
        return (self.owner, self.param, self.vuln, self.location.file, self.location.line, self.location.col)


@dataclass(slots=True)
class Summary:
    ret: TaintSet = field(default_factory=dict)
    param_sinks: dict[tuple, ParamSink] = field(default_factory=dict)
    outer_sinks: dict[tuple, ParamSink] = field(default_factory=dict)  # sinks fed by a parameter of an enclosing function

    def signature(self) -> tuple:
        return (frozenset(self.ret), frozenset(self.param_sinks), frozenset(self.outer_sinks))


@dataclass(slots=True)
class FunctionResult:
    summary: Summary
    hits: list[Hit]
    field_writes: dict[tuple[str, str], TaintSet]
    final_state: State | None = None  # only kept for module bodies (globals)
    global_writes: dict[str, TaintSet] = field(default_factory=dict)  # names declared `global` and assigned here
    closure_vars: dict[str, TaintSet] = field(default_factory=dict)  # variables visible to nested functions


class TaintContext:
    """Shared mutable state of one whole-project analysis run."""

    def __init__(self, project: Project, spec: TaintSpec) -> None:
        self.project = project
        self.spec = spec
        self.summaries: dict[str, Summary] = {}
        self.callers: defaultdict[str, set[str]] = defaultdict(set)
        self.class_fields: dict[tuple[str, str], TaintSet] = {}
        self.field_readers: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
        self.module_globals: dict[str, State] = {}
        self.global_readers: defaultdict[str, set[str]] = defaultdict(set)
        # taint written to module globals from inside functions (`global x; x = ...`), per module
        self.global_writes: dict[str, dict[str, TaintSet]] = {}
        # taint of variables a nested function can capture, per enclosing function
        self.closure_state: dict[str, dict[str, TaintSet]] = {}
        self.closure_readers: defaultdict[str, set[str]] = defaultdict(set)
        self.cfgs: dict[str, CFG] = {}
        self.visits: defaultdict[str, int] = defaultdict(int)
        self.iterations = 0

    def cfg_for(self, fn: FuncInfo) -> CFG:
        cfg = self.cfgs.get(fn.key)
        if cfg is None:
            cfg = build_cfg(fn.body)
            self.cfgs[fn.key] = cfg
        return cfg


def _short(name: str) -> str:
    return name[2:] if name.startswith(UNKNOWN + ".") else name


class FunctionAnalyzer:
    def __init__(self, ctx: TaintContext, fn: FuncInfo) -> None:
        self.ctx = ctx
        self.fn = fn
        self.m = fn.module
        self.spec = ctx.spec.for_language(self.m.language)
        self.project = ctx.project
        self.q = ctx.project.qualifier(fn)
        self.guard_ctx = GuardContext(self.q.qualify, self.m, _single_assignments(fn))
        self.reporting = False
        self.ret: TaintSet = {}
        self.hits: list[Hit] = []
        self.param_sinks: dict[tuple, ParamSink] = {}
        self.outer_sinks: dict[tuple, ParamSink] = {}
        self.field_writes: dict[tuple[str, str], TaintSet] = {}
        self.global_decl: set[str] = {n for node in fn.nodes if isinstance(node, ast.Global) for n in node.names}
        self.global_writes: dict[str, TaintSet] = {}
        self.closure_acc: dict[str, TaintSet] = {}
        self.reporting_children = bool(fn.children)
        self._edge_cache: dict[int, list] = {}
        self._ifexp_cache: dict[tuple[int, bool], list] = {}
        self._chain_exprs: dict[str, ast.expr] = {}
        self.has_refined = False
        self._synthetic: dict[int, ast.Call] = {}
        self._dispatch: dict[type, Callable[[Any, State], TaintSet]] = {
            ast.Name: self.ev_name, ast.Attribute: self.ev_attribute, ast.Subscript: self.ev_subscript,
            ast.Call: self.ev_call, ast.BinOp: self.ev_binop, ast.BoolOp: self.ev_boolop,
            ast.UnaryOp: self.ev_unary, ast.IfExp: self.ev_ifexp, ast.Compare: self.ev_compare,
            ast.JoinedStr: self.ev_union_children, ast.FormattedValue: self.ev_union_children,
            ast.Dict: self.ev_dict, ast.List: self.ev_union_children, ast.Tuple: self.ev_union_children,
            ast.Set: self.ev_union_children, ast.Starred: self.ev_union_children,
            ast.Await: self.ev_union_children, ast.NamedExpr: self.ev_namedexpr,
            ast.Yield: self.ev_yield, ast.YieldFrom: self.ev_yield, ast.Lambda: self.ev_lambda,
            ast.Constant: self.ev_empty, ast.ListComp: self.ev_comp, ast.SetComp: self.ev_comp,
            ast.GeneratorExp: self.ev_comp, ast.DictComp: self.ev_comp, ast.Slice: self.ev_union_children,
        }

    # ------------------------------------------------------------------ helpers
    def loc(self, node: ast.AST) -> Location:
        return Location(self.m.path, getattr(node, "lineno", 1), getattr(node, "col_offset", 0),
                        getattr(node, "end_lineno", 0) or 0, getattr(node, "end_col_offset", 0) or 0)

    def code(self, node: ast.AST) -> str:
        return self.m.line_text(getattr(node, "lineno", 0)).strip()[:200]

    def step(self, kind: str, node: ast.AST, message: str) -> TraceStep:
        return TraceStep(kind, self.loc(node), message, self.code(node))

    def make_source(self, spec_src, name: str, node: ast.AST) -> TaintSet:
        loc = self.loc(node)
        step = TraceStep("source", loc, f"Untrusted input: `{_short(name)}` ({spec_src.kind})", self.code(node))
        t = Taint(spec_src.id, (loc.file, loc.line, loc.col), frozenset(), (step,), spec_src.kind,
                  spec_src.trust)
        return {t.key: t}

    # ------------------------------------------------------------------ driver
    def run(self) -> FunctionResult:
        cfg = self.ctx.cfg_for(self.fn)
        rpo = cfg.reverse_postorder()
        index = {b.id: i for i, b in enumerate(rpo)}
        in_states: dict[int, State] = {cfg.entry.id: self.initial_state()}
        work: list[int] = [0] if rpo else []
        queued = {0} if rpo else set()
        visited: set[int] = set()
        total_budget = budget = 40 * max(len(rpo), 1) + 200
        while work and budget > 0:
            budget -= 1
            i = heapq.heappop(work)
            queued.discard(i)
            block = rpo[i]
            visited.add(block.id)
            state = dict(in_states.get(block.id, {}))
            for s in block.stmts:
                self.transfer(s, state)
            for edge in block.succ:
                j = index.get(edge.dst)
                if j is None:
                    continue
                out = self.refine(edge, state)
                dst = in_states.get(edge.dst)
                if dst is None:
                    in_states[edge.dst] = dict(out)
                    grew = True
                else:
                    grew = state_join_into(dst, out)
                if (grew or edge.dst not in visited) and j not in queued:
                    heapq.heappush(work, j)
                    queued.add(j)
        self.ctx.iterations += total_budget - budget

        # final pass over converged states: collect hits / return taint / summary data
        self.reporting = True
        for var, ts in in_states.get(cfg.entry.id, {}).items():
            self.note_binding(var, ts)  # real taint on handler parameters is visible to nested functions
        final_state: State | None = None
        for block in rpo:
            state = dict(in_states.get(block.id, {}))
            for s in block.stmts:
                self.transfer(s, state)
            if self.fn.is_module_body and block.id == cfg.exit.id:
                final_state = state
        if self.fn.is_module_body:
            merged: State = {}
            for b in rpo:
                if b.id == cfg.exit.id or not b.succ:
                    state_join_into(merged, in_states.get(b.id, {}))
            final_state = merged
        if self.reporting_children and self.fn.params and not self.fn.is_module_body:
            self.forward_closure_sinks(in_states, cfg)
        summary = Summary(self.ret, self.param_sinks, self.outer_sinks)
        return FunctionResult(summary, self.hits, self.field_writes, final_state, self.global_writes,
                              self.closure_acc)

    def forward_closure_sinks(self, in_states, cfg) -> None:
        """Sinks that nested functions reach through this function's parameters become sinks of this function.

        A callback defined here (``db.query(sql, (err, rows) => exec(userId))``) runs with the parameters of the
        enclosing function; so a caller that passes attacker data for ``userId`` reaches the sink inside it.
        """
        entry = in_states.get(cfg.entry.id, {})
        by_index = {p.index: p.name for p in self.fn.params}
        for child in self.fn.children.values():
            self.ctx.callers[child.key].add(self.fn.key)  # re-analyse this function when the nested one's summary changes
            summ = self.ctx.summaries.get(child.key)
            if summ is None:
                continue
            for ps in summ.outer_sinks.values():
                if ps.owner != self.fn.key:
                    if ps.key not in self.outer_sinks:  # deeper nesting: pass it up to the function that owns the parameter
                        self.outer_sinks[ps.key] = ps
                    continue
                for fact in entry.get(by_index.get(ps.param, ""), EMPTY).values():
                    if fact.is_sanitized_for(ps.vuln):
                        continue
                    self.record(fact.extend_many(ps.trace[:-1]), ps.vuln, ps.sink_name, ps.location, ps.snippet,
                                ps.confidence, ps.trace[-1])

    def initial_state(self) -> State:
        st: State = {}
        fn = self.fn
        h = fn.handler
        for p in fn.params:
            facts: list[Taint] = []
            if not fn.is_module_body:
                facts.append(Taint(PARAM, (PARAM, p.index), frozenset(), ()))
            if h is not None and h.certain and p.name != fn.self_name and p.name not in {"self", "cls"}                     and not p.injected:
                real = self.handler_param_taint(p, h)
                if real is not None:
                    facts = [real]
            if facts:
                st[p.name] = ts_from(facts)
        return st

    def handler_param_taint(self, p, h) -> Taint | None:
        ann = p.annotation
        hs = self.spec.handlers
        if h.request_params and p.index not in h.request_params:
            return None  # JavaScript routes: only the request object (or the decorated parameters) is attacker input
        for anns in hs.request_annotations.values():
            if ann in anns:
                return None  # request object: its *attributes* are the sources
        if p.name == "request" and self.q.var_types.get("request") and not h.request_params:
            return None
        sanitized: frozenset[str] = frozenset()
        conv = h.path_params.get(p.name)
        if conv in {"int", "float", "uuid", "bool"} or (ann is not None and ann.split(".")[-1] in hs.safe_annotations):
            sanitized = frozenset({ALL})
        node = self.fn.node
        loc = Location(self.m.path, node.lineno, node.col_offset) if node is not None else Location(self.m.path, 1)
        step = TraceStep("source", loc, f"HTTP parameter `{p.name}` of handler `{self.fn.name}` ({h.kind})",
                         self.m.line_text(loc.line).strip()[:200])
        return Taint(f"http.{h.kind}.param", (loc.file, loc.line, loc.col, p.name), sanitized, (step,), "http",
                     "remote")

    # ------------------------------------------------------------------ edges
    def refine(self, edge: Edge, state: State) -> State:
        if edge.test is None or edge.kind not in {"true", "false"}:
            return state
        key = id(edge)
        effects = self._edge_cache.get(key)
        if effects is None:
            effects = guard_effects(edge.test, edge.polarity, self.guard_ctx)
            self._edge_cache[key] = effects
        return self.apply_effects(effects, state)

    def apply_effects(self, effects: list, state: State) -> State:
        if not effects:
            return state
        out: State | None = None
        for var, classes, requires, trusted in effects:
            if trusted and not all(self.is_trusted(expr, state) for expr in trusted):
                continue
            if "." in var and var not in state:
                # a chain read straight from a source (`req.query.name`): keep a refined view of it
                cur = self.ev(self._chain_expr(var), out if out is not None else state)
                if cur:
                    if requires is not None:
                        ns = ts_from([t.sanitize(classes) if requires in t.sanitized else t for t in cur.values()])
                    else:
                        ns = ts_sanitize(cur, classes)
                    if out is None:
                        out = dict(state)
                    out[REFINED + var] = ns
                    self.has_refined = True
            prefix = var + "."
            for k in state:
                if k == var or k.startswith(prefix):
                    cur = (out if out is not None else state)[k]
                    if requires is not None:
                        ns = ts_from([t.sanitize(classes) if requires in t.sanitized else t for t in cur.values()])
                    else:
                        ns = ts_sanitize(cur, classes)
                    if ns is not cur and set(ns) != set(cur):
                        if out is None:
                            out = dict(state)
                        out[k] = ns
        return out if out is not None else state

    def _chain_expr(self, key: str) -> ast.expr:
        expr = self._chain_exprs.get(key)
        if expr is None:
            parts = key.split(".")  # built by hand: a JavaScript name such as `$el` is not parseable Python
            expr = ast.Name(id=parts[0], ctx=ast.Load())
            for attr in parts[1:]:
                expr = ast.Attribute(value=expr, attr=attr, ctx=ast.Load())
            self._chain_exprs[key] = expr
        return expr

    def is_trusted(self, expr: ast.expr, state: State) -> bool:
        """``expr`` is a plain variable path that carries no attacker-controlled data in ``state``.

        Taint that only says "this is a parameter" does not count: whether a caller passes untrusted data is the
        caller's business, and treating every parameter as hostile would make comparisons against them useless.
        """
        key = self.q.chain_key(expr)
        if key is None:
            return False
        parts = key.split(".")
        for i in range(1, len(parts) + 1):  # the path itself and every prefix of it (`a.b`, then `a`)
            for t in state.get(".".join(parts[:i]), EMPTY).values():
                if not t.symbolic and ALL not in t.sanitized:
                    return False
        return True

    # ------------------------------------------------------------------ statements
    def transfer(self, s, st: State) -> None:
        if isinstance(s, Bind):
            self.transfer_bind(s, st)
        elif isinstance(s, ast.Assign):
            self.transfer_assign(s, st)
        elif isinstance(s, ast.Expr):
            self.ev(s.value, st)
        elif isinstance(s, ast.Return):
            ts = self.ev(s.value, st) if s.value is not None else EMPTY
            if self.reporting:
                self.ret = ts_union(self.ret, ts)
                if s.value is not None:
                    self.check_html_return(s, ts)
        elif isinstance(s, ast.AugAssign):
            ts = ts_union(self.ev(s.value, st), self.ev(s.target, st))
            self.assign(s.target, ts, st, s, weak=isinstance(s.target, ast.Subscript))
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self.assign(s.target, self.ev(s.value, st), st, s)
        elif isinstance(s, ast.Raise):
            if s.exc is not None:
                self.ev(s.exc, st)
        elif isinstance(s, ast.Delete):
            for t in s.targets:
                if isinstance(t, ast.Name):
                    st.pop(t.id, None)
        # remaining statement kinds carry no data flow we model

    def transfer_assign(self, s: ast.Assign, st: State) -> None:
        value = s.value
        if len(s.targets) == 1:
            target = s.targets[0]
            if isinstance(target, ast.Tuple | ast.List) and isinstance(value, ast.Tuple | ast.List)                     and len(target.elts) == len(value.elts)                     and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts)):
                tss = [self.ev(v, st) for v in value.elts]  # element-wise: a, b = x, y
                for t, ts in zip(target.elts, tss, strict=True):
                    self.assign(t, ts, st, s)
                return
        self.assign_all(s.targets, self.ev(value, st), st, s)

    def assign_all(self, targets, ts: TaintSet, st: State, node: ast.AST) -> None:
        for t in targets:
            self.assign(t, ts, st, node)

    def transfer_bind(self, s: Bind, st: State) -> None:
        if s.kind == "except" or s.value is None:
            for t in s.targets:
                if isinstance(t, ast.Name):
                    st.pop(t.id, None)
            return
        ts = self.ev(s.value, st)
        for t in s.targets:
            self.assign(t, ts, st, s.node)

    def assign(self, target: ast.expr, ts: TaintSet, st: State, node: ast.AST, weak: bool = False) -> None:
        if isinstance(target, ast.Name):
            name = target.id
            if not weak:
                self.kill_fields(st, name)
            if ts:
                step = self.step("assign", node, f"Flows into `{name}`")
                new = ts_extend(ts, step)
                st[name] = ts_union(st[name], new) if weak and name in st else new
                self.note_binding(name, new)
            elif not weak:
                st.pop(name, None)
        elif isinstance(target, ast.Attribute):
            key = self.q.chain_key(target)
            if key is None:
                self.ev(target.value, st)
                return
            if ts:
                new = ts_extend(ts, self.step("assign", node, f"Stored in `{key}`"))
                st[key] = ts_union(st[key], new) if weak and key in st else new
            elif not weak:
                st.pop(key, None)
            if not weak:
                st.pop(REFINED + key, None)
            self.publish_field(target, ts, node)
        elif isinstance(target, ast.Subscript):
            self.ev(target.slice, st)
            key = self.q.chain_key(target.value)
            if key is None:
                self.ev(target.value, st)
                return
            if ts:
                new = ts_extend(ts, self.step("assign", node, f"Stored in `{key}[...]`"))
                st[key] = ts_union(st.get(key, EMPTY), new)
        elif isinstance(target, ast.Tuple | ast.List):
            for e in target.elts:
                self.assign(e, ts, st, node)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, ts, st, node)

    def note_binding(self, name: str, ts: TaintSet) -> None:
        """Record real taint bound to ``name`` for nested functions (closures) and `global` writes."""
        if not self.reporting or not ts:
            return
        if self.reporting_children:  # only nested functions read what is captured
            self.closure_acc[name] = ts_union(self.closure_acc.get(name, EMPTY), ts)
        real = {k: t for k, t in ts.items() if not t.symbolic}
        if real and name in self.global_decl:
            self.global_writes[name] = ts_union(self.global_writes.get(name, EMPTY), real)

    @staticmethod
    def kill_fields(st: State, name: str) -> None:
        prefix = name + "."
        stale = [k for k in st if k.startswith(prefix) or k.startswith(REFINED + prefix)]
        for k in stale:
            del st[k]

    def publish_field(self, target: ast.Attribute, ts: TaintSet, node: ast.AST) -> None:
        fn = self.fn
        if not self.reporting or fn.cls is None or not isinstance(target.value, ast.Name) \
                or target.value.id != fn.self_name:
            return
        real = {k: t for k, t in ts.items() if not t.symbolic}
        if not real:
            return
        key = (fn.cls.key, target.attr)
        step = self.step("assign", node, f"Stored in field `self.{target.attr}`")
        self.field_writes[key] = ts_union(self.field_writes.get(key, EMPTY), ts_extend(real, step))

    # ------------------------------------------------------------------ expressions
    def ev(self, node: ast.expr | None, st: State) -> TaintSet:
        if node is None:
            return EMPTY
        fn = self._dispatch.get(type(node))
        if fn is not None:
            return fn(node, st)
        return self.ev_union_children(node, st)

    def ev_empty(self, node, st):
        return EMPTY

    def ev_union_children(self, node, st):
        out = EMPTY
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                out = ts_union(out, self.ev(child, st))
        return out

    def ev_name(self, node: ast.Name, st: State) -> TaintSet:
        ts = st.get(node.id)
        if ts is not None:
            return ts
        name = node.id
        if name in self.fn.local_names:
            return EMPTY
        parent = self.fn.parent
        while parent is not None:  # a free variable of a nested function: captured from the enclosing scope
            if name in parent.local_names:
                self.ctx.closure_readers[parent.key].add(self.fn.key)
                captured = self.ctx.closure_state.get(parent.key, {}).get(name, EMPTY)
                if any(t.origin == PARAM for t in captured.values()):  # the parent's parameters, as this function sees them
                    captured = ts_from([t.outer_of(parent.key) for t in captured.values()])
                return captured
            parent = parent.parent
        out = EMPTY
        imp = self.m.imports.get(name)
        if imp is not None:
            for spec_src, how in self.spec.sources.match(imp):
                if how != NameMatcher.SUFFIX:
                    out = ts_union(out, self.make_source(spec_src, imp, node))
        if name not in self.m.global_names:
            return out
        self.ctx.global_readers[self.m.name].add(self.fn.key)
        mg = self.ctx.module_globals.get(self.m.name)
        if mg:
            g = mg.get(name)
            if g:
                out = ts_union(out, g)
        gw = self.ctx.global_writes.get(self.m.name, {}).get(name)
        if gw:
            out = ts_union(out, gw)
        return out

    def ev_attribute(self, node: ast.Attribute, st: State) -> TaintSet:
        if self.has_refined:
            key = self.q.chain_key(node)
            refined = st.get(REFINED + key) if key else None
            if refined is not None:
                return refined
        q = self.q.qualify(node)
        out = EMPTY
        if self.m.language == "javascript" and self.spec.neutral and self.spec.neutral.match(q):
            return EMPTY  # e.g. req.session / req.user: filled in by the server, not by the request
        if not q.startswith(UNKNOWN):
            for spec_src, how in self.spec.sources.match(q):
                if how != NameMatcher.SUFFIX:
                    return self.make_source(spec_src, q, node)
        base = self.ev(node.value, st)
        key = self.q.chain_key(node)
        own = st.get(key) if key else None
        out = ts_union(base, own) if own else base
        fn = self.fn
        if fn.cls is not None and isinstance(node.value, ast.Name) and node.value.id == fn.self_name:
            fkey = (fn.cls.key, node.attr)
            self.ctx.field_readers[fkey].add(fn.key)
            ft = self.ctx.class_fields.get(fkey)
            if ft:
                out = ts_union(out, ft)
        return out

    def ev_subscript(self, node: ast.Subscript, st: State) -> TaintSet:
        self.ev(node.slice, st)
        return self.ev(node.value, st)

    def ev_binop(self, node: ast.BinOp, st: State) -> TaintSet:
        return ts_union(self.ev(node.left, st), self.ev(node.right, st))

    def ev_boolop(self, node: ast.BoolOp, st: State) -> TaintSet:
        out = EMPTY
        for v in node.values:
            out = ts_union(out, self.ev(v, st))
        return out

    def ev_unary(self, node: ast.UnaryOp, st: State) -> TaintSet:
        ts = self.ev(node.operand, st)
        return EMPTY if isinstance(node.op, ast.Not) else ts

    def ev_ifexp(self, node: ast.IfExp, st: State) -> TaintSet:
        self.ev(node.test, st)
        branches = []
        for polarity, branch in ((True, node.body), (False, node.orelse)):  # each side sees what the condition proves
            key = (id(node), polarity)
            effects = self._ifexp_cache.get(key)
            if effects is None:
                effects = self._ifexp_cache[key] = guard_effects(node.test, polarity, self.guard_ctx)
            branches.append(self.ev(branch, self.apply_effects(effects, st)))
        return ts_union(branches[0], branches[1])

    def ev_compare(self, node: ast.Compare, st: State) -> TaintSet:
        self.ev(node.left, st)
        for c in node.comparators:
            self.ev(c, st)
        return EMPTY

    def ev_dict(self, node: ast.Dict, st: State) -> TaintSet:
        out = EMPTY
        for k in node.keys:
            if k is not None:
                out = ts_union(out, self.ev(k, st))
        for v in node.values:
            out = ts_union(out, self.ev(v, st))
        return out

    def ev_namedexpr(self, node: ast.NamedExpr, st: State) -> TaintSet:
        ts = self.ev(node.value, st)
        self.assign(node.target, ts, st, node)
        return ts

    def ev_yield(self, node, st) -> TaintSet:
        ts = self.ev(getattr(node, "value", None), st)
        if self.reporting:
            self.ret = ts_union(self.ret, ts)
        return EMPTY

    def ev_comp(self, node, st: State) -> TaintSet:
        inner: State = dict(st)
        for gen in node.generators:
            its = self.ev(gen.iter, inner)
            self.assign(gen.target, its, inner, node)
            for cond in gen.ifs:
                self.ev(cond, inner)
        if isinstance(node, ast.DictComp):
            return ts_union(self.ev(node.key, inner), self.ev(node.value, inner))
        return self.ev(node.elt, inner)

    # ------------------------------------------------------------------ calls
    def ev_call(self, node: ast.Call, st: State) -> TaintSet:
        result = self.ev_plain_call(node, st)
        expanded = self.project.expand_call(node, self.fn)
        invocation = callback_invocation(expanded, self.q.qualify(expanded.func), self.m.language == "javascript")
        if invocation is None:
            return result
        return ts_union(result, self.ev_callback(expanded, *invocation, st))

    def ev_callback(self, node: ast.Call, target: ast.expr, args: list[ast.expr], keywords: list[ast.keyword],
                    st: State) -> TaintSet:
        """``pool.submit(f, x)`` / ``Thread(target=f, args=(x,))`` / ``map(f, xs)`` call ``f`` with those arguments."""
        if isinstance(target, ast.Lambda):
            return self.call_lambda(target, args, keywords, st)
        call = self._synthetic.get(id(node))
        if call is None:
            call = ast.Call(func=target, args=args, keywords=keywords)
            ast.copy_location(call, node)
            self._synthetic[id(node)] = call
        result = self.ev(call, st)
        # the result of a callable we cannot see says nothing about what it returns
        return result if self.project.resolve_call(target, self.fn) is not None else EMPTY

    def ev_lambda(self, node: ast.Lambda, st: State) -> TaintSet:
        """Evaluate the body once with its parameters untainted: variables it captures can still reach sinks."""
        self.call_lambda(node, [], [], st)
        return EMPTY

    def call_lambda(self, lam: ast.Lambda, args: list[ast.expr], keywords: list[ast.keyword], st: State) -> TaintSet:
        a = lam.args
        positional = [p.arg for p in (*a.posonlyargs, *a.args)]
        names = [*positional, *(p.arg for p in a.kwonlyargs)]
        inner: State = dict(st)
        for name in (*names, *(p.arg for p in (a.vararg, a.kwarg) if p is not None)):
            inner.pop(name, None)  # a parameter shadows the enclosing variable of the same name
        star = EMPTY
        index = 0
        for arg in args:
            if isinstance(arg, ast.Starred):
                star = ts_union(star, self.ev(arg.value, st))
                continue
            ts = self.ev(arg, st)
            if index < len(positional):
                if ts:
                    inner[positional[index]] = ts
                index += 1
            elif a.vararg is not None and ts:
                inner[a.vararg.arg] = ts_union(inner.get(a.vararg.arg, EMPTY), ts)
        if star:
            for name in (*positional[index:], *(p.arg for p in (a.vararg,) if p is not None)):
                inner[name] = ts_union(inner.get(name, EMPTY), star)
        for kw in keywords:
            ts = self.ev(kw.value, st)
            if not ts:
                continue
            targets = [kw.arg] if kw.arg in names else [a.kwarg.arg] if kw.arg and a.kwarg else                 names if kw.arg is None else []
            for name in targets:
                inner[name] = ts_union(inner.get(name, EMPTY), ts)
        return self.ev(lam.body, inner)

    def ev_plain_call(self, node: ast.Call, st: State) -> TaintSet:
        node = self.project.expand_call(node, self.fn)  # `f = os.system; f(x)` / `partial(g, a)(x)` see the real callee
        func = node.func
        q = self.q.qualify(func)
        recv = EMPTY
        if isinstance(func, ast.Attribute):
            recv = self.ev(func.value, st)
        elif not isinstance(func, ast.Name):
            recv = self.ev(func, st)

        arg_ts: list[TaintSet] = []
        has_star = False
        for a in node.args:
            ts = self.ev(a.value if isinstance(a, ast.Starred) else a, st)
            has_star = has_star or isinstance(a, ast.Starred)
            arg_ts.append(ts)
        kw_ts: dict[str, TaintSet] = {}
        star_kw = EMPTY
        for kw in node.keywords:
            ts = self.ev(kw.value, st)
            if kw.arg is None:
                star_kw = ts_union(star_kw, ts)
            else:
                kw_ts[kw.arg] = ts

        everything = recv
        for ts in arg_ts:
            everything = ts_union(everything, ts)
        for ts in kw_ts.values():
            everything = ts_union(everything, ts)
        everything = ts_union(everything, star_kw)

        if self.reporting:
            self.check_sinks(node, q, recv, arg_ts, kw_ts, has_star, star_kw)
            if self.project.templates:
                self.check_templates(node, q, st)

        result: TaintSet = EMPTY
        # 1. sources (calls such as input(), os.getenv(), flask.request.get_json())
        for spec_src, _how in self.spec.sources.match(q):
            result = ts_union(result, self.make_source(spec_src, q, node))
        # 2. results that never carry taint
        if self.spec.neutral and self.spec.neutral.match(q):
            return result
        # 2b. re.sub(<negated safe class>, "", x) strips everything but safe characters
        if q in {"re.sub", "re.subn"} and len(node.args) >= 3 and everything:
            pat, rep = node.args[0], node.args[1]
            if isinstance(pat, ast.Constant) and isinstance(pat.value, str) and isinstance(rep, ast.Constant) \
                    and isinstance(rep.value, str) and regex_sub_sanitizes(pat.value, rep.value):
                return ts_union(result, ts_sanitize(everything, frozenset({ALL})))
        # 3. sanitizers
        san = self.spec.sanitizers.match(q)
        if san:
            classes: frozenset[str] = frozenset()
            for spec_s, _ in san:
                classes |= spec_s.classes
            step = self.step("sanitizer", node, f"Passed through `{_short(q)}` (neutralises {', '.join(sorted(classes))})")
            return ts_union(result, ts_extend(ts_sanitize(everything, classes), step) if everything else EMPTY)
        # 4. project functions: apply their summary
        resolved = self.project.resolve_call(func, self.fn)
        if resolved is not None:
            mapped = self.map_args(resolved, node, recv, arg_ts, kw_ts, star_kw)
            applied = self.apply_summary(resolved, node, mapped)
            if resolved.ctor:
                return ts_union(ts_union(result, applied), everything)
            return ts_union(result, applied)
        if isinstance(func, ast.Attribute) and func.attr in self.spec.neutral_methods:
            return result
        if isinstance(func, ast.Attribute) and func.attr == "relative_to":
            key = self.q.chain_key(func.value)  # `p.relative_to(base)` raised no exception => p stays inside base
            if key and key in st:
                st[key] = ts_from([t.sanitize(frozenset({"path-traversal"})) if NORMALIZED in t.sanitized else t
                                   for t in st[key].values()])
        # 5. in-place mutators (list.append, dict.update, ...)
        if isinstance(func, ast.Attribute) and func.attr in self.spec.mutators:
            key = self.q.chain_key(func.value)
            args_only = EMPTY
            for ts in arg_ts:
                args_only = ts_union(args_only, ts)
            for ts in kw_ts.values():
                args_only = ts_union(args_only, ts)
            if key and args_only:
                st[key] = ts_union(st.get(key, EMPTY), ts_extend(args_only, self.step(
                    "assign", node, f"Added to `{key}`")))
            return result
        # 6. unknown external call: the result may depend on receiver and arguments
        if isinstance(func, ast.Attribute) and func.attr == "get" and len(node.args) >= 2                 and isinstance(node.args[0], ast.Name) and node.args[0].id[:1].isupper()                 and not node.args[0].id.isupper():
            # ORM lookup `session.get(Model, pk)`: the row comes from the database, not from the primary key
            return ts_union(result, ts_sanitize(everything, _OPAQUE_SET)) if everything else result
        if isinstance(func, ast.Attribute) and func.attr in {"get", "pop"} and node.args:
            # mapping lookup: the key *selects* a value, it does not flow into it
            data = recv
            for ts in arg_ts[1:]:
                data = ts_union(data, ts)
            for ts in kw_ts.values():
                data = ts_union(data, ts)
            everything = ts_union(data, star_kw)
        if not everything:
            return result
        if isinstance(func, ast.Attribute) and func.attr == "get" and any(
                k.arg == "type" and isinstance(k.value, ast.Name) and k.value.id in _NUMERIC_CASTS
                for k in node.keywords):
            return ts_union(result, ts_sanitize(everything, frozenset({ALL})))
        if isinstance(func, ast.Attribute) and func.attr in self.spec.query_builder_methods                 and self.q.type_of(func.value) == STATEMENT_TYPE:
            return ts_union(result, ts_sanitize(everything, frozenset({"sql-injection"})))  # bound parameters
        if not self.spec.sinks.match(q) and self.is_propagator(q, func):
            return ts_union(result, everything)
        # I/O calls (sinks) and unmodelled library calls produce data *derived from* the input, not the input
        return ts_union(result, ts_sanitize(everything, _OPAQUE_SET))

    def is_propagator(self, q: str, func: ast.expr) -> bool:
        if self.spec.propagators.match(q):
            return True
        return isinstance(func, ast.Attribute) and func.attr in self.spec.propagator_methods

    def map_args(self, r: Resolved, node: ast.Call, recv: TaintSet, arg_ts: list[TaintSet],
                 kw_ts: dict[str, TaintSet], star_kw: TaintSet) -> dict[int, TaintSet]:
        params = r.callee.params
        pos = [p for p in params if p.kind == "pos"]
        vararg = next((p for p in params if p.kind == "vararg"), None)
        kwarg = next((p for p in params if p.kind == "kwarg"), None)
        by_name = {p.name: p for p in params if p.kind in {"pos", "kwonly"}}
        out: dict[int, TaintSet] = {}

        def put(p, ts: TaintSet) -> None:
            if ts:
                out[p.index] = ts_union(out.get(p.index, EMPTY), ts)

        i = 0
        if r.bind_receiver and pos:
            put(pos[0], recv)
            i = 1
        star = EMPTY
        for a, ts in zip(node.args, arg_ts, strict=True):
            if isinstance(a, ast.Starred):
                star = ts_union(star, ts)
                continue
            if i < len(pos):
                put(pos[i], ts)
                i += 1
            elif vararg is not None:
                put(vararg, ts)
        if star:
            for p in pos[i:]:
                put(p, star)
            if vararg is not None:
                put(vararg, star)
        for name, ts in kw_ts.items():
            target = by_name.get(name)
            if target is not None:
                put(target, ts)
            elif kwarg is not None:
                put(kwarg, ts)
        if star_kw:
            for p in params:
                if p.kind in {"pos", "kwonly", "kwarg"} and p.index not in out:
                    put(p, star_kw)
        return out

    def apply_summary(self, r: Resolved, node: ast.Call, mapped: dict[int, TaintSet]) -> TaintSet:
        callee = r.callee
        self.ctx.callers[callee.key].add(self.fn.key)
        summ = self.ctx.summaries.get(callee.key)
        if summ is None:
            return EMPTY
        call_step = self.step("call", node, f"Passed to `{callee.qual}()`")
        ret_step = self.step("return", node, f"Returned from `{callee.qual}()`")
        result: dict = {}
        for t in summ.ret.values():
            if t.symbolic:
                for a in mapped.get(t.param_index, EMPTY).values():
                    nt = a.sanitize(t.sanitized).extend(call_step).extend_many(t.trace).extend(ret_step)
                    _put(result, nt)
            else:
                _put(result, t.extend(ret_step))
        if self.reporting:
            for ps in summ.param_sinks.values():
                for a in mapped.get(ps.param, EMPTY).values():
                    if a.is_sanitized_for(ps.vuln):
                        continue
                    self.record(a.extend(call_step).extend_many(ps.trace[:-1]), ps.vuln, ps.sink_name,
                                ps.location, ps.snippet, ps.confidence, ps.trace[-1])
        return result

    # ------------------------------------------------------------------ sinks
    def check_sinks(self, node: ast.Call, q: str, recv: TaintSet, arg_ts: list[TaintSet],
                    kw_ts: dict[str, TaintSet], has_star: bool, star_kw: TaintSet) -> None:
        matches = self.spec.sinks.match(q)
        if not matches:
            return
        for sink, how in matches:
            if sink.when and not self.condition_holds(sink.when, node):
                continue
            conf = sink.confidence
            if how == NameMatcher.SUFFIX and conf == "high":
                conf = "medium"
            selected: list[tuple[TaintSet, ast.expr | None]] = []
            for idx in sink.args:
                if has_star:
                    selected.extend((ts, None) for ts in arg_ts)  # *args: positions unknowable, be conservative
                    break
                if idx < len(arg_ts):
                    selected.append((arg_ts[idx], node.args[idx]))
            kw_nodes = {k.arg: k.value for k in node.keywords if k.arg}
            for name in sink.kwargs:
                if name in kw_ts:
                    selected.append((kw_ts[name], kw_nodes.get(name)))
            if star_kw and sink.kwargs:
                selected.append((star_kw, None))
            if sink.receiver:
                selected.append((recv, None))
            if how == NameMatcher.SUFFIX and sink.args and node.args and                     isinstance(node.args[0], ast.Constant):
                continue
            if sink.when == "all_real" and not all(any(not t.symbolic for t in ts.values()) for ts, _ in selected):
                continue  # every selected argument must carry attacker data (`obj[a][b] = v` needs both keys)
            sink_step = self.step("sink", node, f"Reaches `{_short(q)}` ({sink.vuln})")
            for ts, arg_node in selected:
                if sink.vuln in _ORIGIN_VULNS and has_fixed_origin(arg_node):
                    continue
                if sink.vuln == "open-redirect" and has_fixed_path(arg_node):
                    continue
                for fact in ts.values():
                    if fact.is_sanitized_for(sink.vuln) or (sink.when == "all_real" and fact.symbolic):
                        continue
                    self.record(fact, sink.vuln, q, self.loc(node), self.code(node), conf, sink_step)

    def check_templates(self, node: ast.Call, q: str, st: State) -> None:
        """A render call hands context variables to a template; tainted ones that the template writes unescaped are XSS."""
        call = describe_render(node, q, self.fn, self.project)
        if call is None:
            return
        index = self.project.templates
        templates = index.resolve(call.template, self.m.path)
        if not templates:
            return
        values: dict[str | None, TaintSet] = {}
        for key, expr in call.entries:
            ts = self.ev(expr, st)
            if ts:
                values[key] = ts_union(values.get(key, EMPTY), ts)
        if call.from_locals:
            for name, ts in st.items():
                if "." not in name and ts:
                    values[name] = ts_union(values.get(name, EMPTY), ts)
        if not values:
            return
        for template in templates:
            for out in index.outputs(template, include_plain=call.autoescape_off):
                sink_loc = Location(out.template, out.line, out.col)
                sink_step = TraceStep("sink", sink_loc,
                                      f"Written to the page without escaping ({out.reason}) in `{out.template}`",
                                      out.snippet)
                for root in out.roots:
                    for key in (root, None):
                        for fact in values.get(key, EMPTY).values():
                            if fact.is_sanitized_for("xss"):
                                continue
                            via = f"as `{root}`" if key is not None else "in a context that is not a literal"
                            hop = self.step("call", node, f"Passed to template `{template.path}` {via}")
                            conf = "high" if key is not None and not out.plain else "medium"
                            self.record(fact.extend(hop), "xss", f"{{{{ {root} }}}} in {out.template}", sink_loc,
                                        out.snippet, conf, sink_step)

    def condition_holds(self, cond: str, node: ast.Call) -> bool:
        kws = {k.arg: k.value for k in node.keywords if k.arg}
        if cond == "shell_true":
            v = kws.get("shell")
            if v is None:
                return False
            return not (isinstance(v, ast.Constant) and not v.value)
        if cond == "yaml_unsafe":
            loader = kws.get("Loader")
            if loader is None and len(node.args) > 1:
                loader = node.args[1]
            if loader is None:
                return True
            name = self.q.qualify(loader)
            return name.split(".")[-1] not in {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}
        if cond == "not_container":  # res.send({...}) / res.send([...]) sends JSON, not HTML
            first = node.args[0] if node.args else None
            return not isinstance(first, ast.Dict | ast.List | ast.Tuple)
        if cond == "shell_wrapper":  # spawn("sh", ["-c", cmd]) / spawn(cmd, args, {shell: true})
            first = node.args[0] if node.args else None
            if isinstance(first, ast.Constant) and isinstance(first.value, str) \
                    and first.value.rsplit("/", 1)[-1].lower() in _SHELLS and len(node.args) > 1:
                flags = node.args[1]
                if isinstance(flags, ast.List) and flags.elts and isinstance(flags.elts[0], ast.Constant) \
                        and str(flags.elts[0].value).lower() in _SHELL_FLAGS:
                    return True
            for arg in node.args[1:]:
                if isinstance(arg, ast.Dict) and any(
                        isinstance(k, ast.Constant) and k.value == "shell" and not (
                            isinstance(v, ast.Constant) and not v.value) for k, v in zip(arg.keys, arg.values, strict=True)):
                    return True
            return False
        if cond == "allow_pickle":
            v = kws.get("allow_pickle")
            return isinstance(v, ast.Constant) and bool(v.value)
        return True

    def record(self, fact: Taint, vuln: str, sink_name: str, loc: Location, snippet: str, conf: str,
               sink_step: TraceStep) -> None:
        if fact.symbolic:
            ps = ParamSink(fact.param_index, vuln, _short(sink_name), loc, snippet, conf,
                           fact.trace + (sink_step,), fact.owner)
            bucket = self.outer_sinks if fact.owner is not None else self.param_sinks
            cur = bucket.get(ps.key)
            if cur is None or len(ps.trace) < len(cur.trace):
                bucket[ps.key] = ps
        else:
            h = self.fn.handler
            if h is not None and h.inferred and fact.trust == "remote":
                conf = {"high": "medium", "medium": "low"}.get(conf, conf)
            self.hits.append(Hit(vuln, _short(sink_name), loc, snippet, conf, fact, sink_step, self.fn.key))

    def check_html_return(self, s: ast.Return, ts: TaintSet) -> None:
        h = self.fn.handler
        if h is None or not h.returns_html or not ts:
            return
        value = s.value
        if isinstance(value, ast.Tuple) and value.elts:
            value = value.elts[0]
        if isinstance(value, ast.Dict | ast.List | ast.Constant):
            return
        htmlish = value is not None and any(
            isinstance(n, ast.Constant) and isinstance(n.value, str) and "<" in n.value for n in ast.walk(value))
        step = self.step("sink", s, "Returned in an HTML response without escaping")
        for fact in ts.values():
            if fact.is_sanitized_for("xss"):
                continue
            self.record(fact, "xss", "return (HTML response)", self.loc(s), self.code(s),
                        "high" if htmlish else "medium", step)


def _put(ts: dict, t: Taint) -> None:
    cur = ts.get(t.key)
    if cur is None or len(t.trace) < len(cur.trace):
        ts[t.key] = t


# ----------------------------------------------------------------------------------------------
class TaintEngine:
    """Drives the whole-project fixpoint over function summaries."""

    def __init__(self, project: Project, spec: TaintSpec) -> None:
        self.project = project
        self.spec = spec
        self.ctx = TaintContext(project, spec)
        self.results: dict[str, FunctionResult] = {}
        self.errors: list[tuple[str, str]] = []

    def order(self, fns: list[FuncInfo]) -> list[FuncInfo]:
        """Callee-first ordering via Tarjan SCCs over the static call graph."""
        by_key = {f.key: f for f in fns}
        edges: dict[str, set[str]] = {}
        for fn in fns:
            targets: set[str] = set()
            if fn.node is not None or fn.is_module_body:
                for n in _calls_in(fn):
                    try:
                        r = self.project.resolve_call(n.func, fn)
                    except RecursionError:
                        continue
                    if r is not None and r.callee.key in by_key:
                        targets.add(r.callee.key)
                        self.ctx.callers[r.callee.key].add(fn.key)
            edges[fn.key] = targets
        index: dict[str, int] = {}
        low: dict[str, int] = {}
        on_stack: set[str] = set()
        stack: list[str] = []
        out: list[str] = []
        counter = 0
        for root in edges:
            if root in index:
                continue
            work = [(root, iter(edges[root]))]
            index[root] = low[root] = counter
            counter += 1
            stack.append(root)
            on_stack.add(root)
            while work:
                v, it = work[-1]
                advanced = False
                for w in it:
                    if w not in index:
                        index[w] = low[w] = counter
                        counter += 1
                        stack.append(w)
                        on_stack.add(w)
                        work.append((w, iter(edges[w])))
                        advanced = True
                        break
                    if w in on_stack:
                        low[v] = min(low[v], index[w])
                if advanced:
                    continue
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[v])
                if low[v] == index[v]:
                    while True:
                        w = stack.pop()
                        on_stack.discard(w)
                        out.append(w)  # SCCs come out callee-first
                        if w == v:
                            break
        return [by_key[k] for k in out]

    def run(self, fns: list[FuncInfo] | None = None) -> None:
        fns = fns if fns is not None else self.project.all_functions()
        ordered = self.order(fns)
        # module bodies first: their global taint feeds the functions of that module
        ordered.sort(key=lambda f: 0 if f.is_module_body else 1)
        queue: deque[FuncInfo] = deque(ordered)
        queued = {f.key for f in ordered}
        by_key = {f.key: f for f in fns}
        ctx = self.ctx
        while queue:
            fn = queue.popleft()
            queued.discard(fn.key)
            if ctx.visits[fn.key] >= MAX_VISITS_PER_FUNCTION:
                continue
            ctx.visits[fn.key] += 1
            try:
                res = FunctionAnalyzer(ctx, fn).run()
            except RecursionError:
                self.errors.append((fn.key, "analysis depth exceeded (deeply nested expression)"))
                continue
            except Exception as exc:  # pragma: no cover - defensive: never let one function kill a scan
                self.errors.append((fn.key, f"internal error: {type(exc).__name__}: {exc}"))
                continue
            self.results[fn.key] = res
            old = ctx.summaries.get(fn.key)
            ctx.summaries[fn.key] = res.summary
            requeue: set[str] = set()
            if old is None or old.signature() != res.summary.signature():
                requeue |= ctx.callers.get(fn.key, set())
            for fkey, ts in res.field_writes.items():
                cur = ctx.class_fields.get(fkey, EMPTY)
                merged = ts_union(cur, ts)
                if len(merged) != len(cur):
                    ctx.class_fields[fkey] = merged
                    requeue |= ctx.field_readers.get(fkey, set())
                elif merged is not cur:
                    ctx.class_fields[fkey] = merged
            for gname, gts in res.global_writes.items():
                bucket = ctx.global_writes.setdefault(fn.module.name, {})
                cur_g = bucket.get(gname, EMPTY)
                merged_g = ts_union(cur_g, gts)
                if len(merged_g) != len(cur_g):
                    bucket[gname] = merged_g
                    requeue |= ctx.global_readers.get(fn.module.name, set())
            prev_closure = ctx.closure_state.get(fn.key, {})
            if {k: frozenset(v) for k, v in res.closure_vars.items()} != {k: frozenset(v) for k, v in prev_closure.items()}:
                ctx.closure_state[fn.key] = res.closure_vars
                requeue |= ctx.closure_readers.get(fn.key, set())
            if fn.is_module_body and res.final_state is not None:
                real: State = {}
                for var, ts in res.final_state.items():
                    r = {k: t for k, t in ts.items() if not t.symbolic}
                    if r:
                        real[var] = r
                prev = ctx.module_globals.get(fn.module.name, {})
                if {k: frozenset(v) for k, v in real.items()} != {k: frozenset(v) for k, v in prev.items()}:
                    ctx.module_globals[fn.module.name] = real
                    requeue |= ctx.global_readers.get(fn.module.name, set())
            for key in requeue:
                target = by_key.get(key)
                if target is not None and key not in queued and key != fn.key:
                    queue.append(target)
                    queued.add(key)

    def all_hits(self) -> list[Hit]:
        out: list[Hit] = []
        for res in self.results.values():
            out.extend(res.hits)
        return out


def _single_assignments(fn: FuncInfo) -> dict[str, ast.expr]:
    """Names bound exactly once, by a plain assignment, in this function (resolves local constants)."""
    stores: dict[str, int] = {}
    values: dict[str, ast.expr] = {}
    for n in fn.nodes:
        t = type(n)
        if t is ast.Name:
            if isinstance(n.ctx, ast.Store):
                stores[n.id] = stores.get(n.id, 0) + 1
        elif t is ast.Assign and len(n.targets) == 1 and type(n.targets[0]) is ast.Name:
            values[n.targets[0].id] = n.value
    return {k: v for k, v in values.items() if stores.get(k) == 1}


def _calls_in(fn: FuncInfo):
    return [n for n in fn.nodes if type(n) is ast.Call]


__all__ = ["FunctionAnalyzer", "Hit", "ParamSink", "SinkSpec", "Summary", "TaintContext", "TaintEngine"]
