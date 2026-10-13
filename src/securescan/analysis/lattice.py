"""Abstract domain for the taint analysis.

A *fact* (``Taint``) says "this value may carry data from <source site>, already neutralised for the
vulnerability classes in ``sanitized``". Facts are identified by ``(origin, site, sanitized)``;
the explanatory ``trace`` is deliberately **not** part of the identity, which keeps the lattice
finite (so the fixpoint terminates) while still giving every finding a human-readable path.

* A ``TaintSet`` maps fact-key -> fact (the representative with the shortest trace).
* The abstract state maps variable paths (``x``, ``self.q``) to TaintSets.
* The partial order is set inclusion per variable; join is union (a *may* analysis).
"""

from __future__ import annotations

from securescan.model import TraceStep
from securescan.rules.spec import ALL

PARAM = "$param"
OUTER = "$outer"  # a parameter of an *enclosing* function, seen from a nested function through a closure
OPAQUE = "@opaque"  # provenance marker: value derived from an I/O or unmodelled library call
# vulnerability classes about *reflecting the input itself*; data merely derived from I/O does not count
OPAQUE_BLOCKS = frozenset({"xss", "path-traversal"})
MAX_TRACE = 28
MAX_FACTS = 48

FactKey = tuple


class Taint:
    __slots__ = ("key", "kind", "origin", "sanitized", "site", "trace", "trust")

    def __init__(self, origin: str, site: tuple, sanitized: frozenset[str], trace: tuple[TraceStep, ...],
                 kind: str = "", trust: str = "remote") -> None:
        self.origin = origin
        self.site = site
        self.sanitized = sanitized
        self.trace = trace
        self.kind = kind
        self.trust = trust
        self.key: FactKey = (origin, site, sanitized)

    @property
    def symbolic(self) -> bool:
        return self.origin == PARAM or self.origin == OUTER

    @property
    def param_index(self) -> int:
        return self.site[-1]

    @property
    def owner(self) -> str | None:
        """The function whose parameter an ``OUTER`` fact stands for."""
        return self.site[1] if self.origin == OUTER else None

    def outer_of(self, owner: str) -> Taint:
        """This fact as a nested function sees it: a parameter of ``owner`` (facts that already are stay as they are)."""
        if self.origin != PARAM:
            return self
        return Taint(OUTER, (OUTER, owner, self.site[1]), self.sanitized, self.trace, self.kind, self.trust)

    def is_sanitized_for(self, vuln: str) -> bool:
        s = self.sanitized
        if ALL in s or vuln in s or (OPAQUE in s and vuln in OPAQUE_BLOCKS):
            return True
        return vuln == "open-redirect" and "@rel-slash" in s and "@no-dslash" in s

    def sanitize(self, classes: frozenset[str]) -> Taint:
        if ALL in self.sanitized or classes <= self.sanitized:
            return self
        merged = frozenset({ALL}) if ALL in classes else self.sanitized | classes
        return Taint(self.origin, self.site, merged, self.trace, self.kind, self.trust)

    def extend(self, step: TraceStep) -> Taint:
        trace = self.trace + (step,)
        if len(trace) > MAX_TRACE:
            trace = trace[:2] + trace[-(MAX_TRACE - 2):]
        return Taint(self.origin, self.site, self.sanitized, trace, self.kind, self.trust)

    def extend_many(self, steps: tuple[TraceStep, ...]) -> Taint:
        if not steps:
            return self
        trace = self.trace + steps
        if len(trace) > MAX_TRACE:
            trace = trace[:2] + trace[-(MAX_TRACE - 2):]
        return Taint(self.origin, self.site, self.sanitized, trace, self.kind, self.trust)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Taint({self.origin}@{self.site}, san={sorted(self.sanitized)})"


TaintSet = dict[FactKey, Taint]
State = dict[str, TaintSet]

EMPTY: TaintSet = {}


def ts_union(a: TaintSet, b: TaintSet) -> TaintSet:
    """Union; never mutates its inputs. Returns an input unchanged when it already subsumes the other."""
    if not b:
        return a
    if not a:
        return b
    if a is b:
        return a
    missing = [k for k in b if k not in a]
    shorter = [k for k, t in b.items() if k in a and len(t.trace) < len(a[k].trace)]
    if not missing and not shorter:
        return a
    out = dict(a)
    for k in missing:
        out[k] = b[k]
    for k in shorter:
        out[k] = b[k]
    if len(out) > MAX_FACTS:
        keep = sorted(out.values(), key=lambda t: (len(t.trace), str(t.site)))[:MAX_FACTS]
        out = {t.key: t for t in keep}
    return out


def ts_from(facts: list[Taint] | tuple[Taint, ...]) -> TaintSet:
    out: TaintSet = {}
    for f in facts:
        cur = out.get(f.key)
        if cur is None or len(f.trace) < len(cur.trace):
            out[f.key] = f
    return out


def ts_sanitize(ts: TaintSet, classes: frozenset[str]) -> TaintSet:
    if not ts:
        return ts
    return ts_from([t.sanitize(classes) for t in ts.values()])


def ts_extend(ts: TaintSet, step: TraceStep) -> TaintSet:
    if not ts:
        return ts
    return {t.key: t for t in (f.extend(step) for f in ts.values())}


def ts_keys(ts: TaintSet) -> frozenset[FactKey]:
    return frozenset(ts)


# State keys that start with this hold the *refined* view of an attribute chain such as ``req.query.name`` after a guard
# (the chain itself is read from a source, so the guard cannot clear a variable). A refined view only holds if it
# holds on every path, so unlike taint it is joined by intersection.
REFINED = "@o:"


def state_join_into(dst: State, src: State) -> bool:
    """dst <- dst U src. Returns True when dst grew (monotone accumulation used by the solver)."""
    changed = False
    for var in [k for k in dst if k.startswith(REFINED) and k not in src]:
        del dst[var]  # a path without the guard reaches this point: the unrefined, more tainted view applies again
        changed = True
    for var, ts in src.items():
        cur = dst.get(var)
        if cur is None:
            if var.startswith(REFINED):
                continue
            if ts:
                dst[var] = ts
                changed = True
            continue
        merged = ts_union(cur, ts)
        if merged is not cur:
            # growth only counts when new fact *keys* appear; shorter traces alone must not re-queue
            if len(merged) != len(cur):
                changed = True
            dst[var] = merged
    return changed
