"""Intraprocedural control-flow graph construction.

Each function body becomes a graph of basic blocks. Branch conditions are kept on the *edges*
(``test`` + ``polarity``) so that the data-flow engine can refine facts along guarded paths
(``if not x.isdigit(): return`` ... ``use(x)``). Exceptional control flow is modelled inside
``try`` bodies: every statement is its own block and has an exceptional edge to each handler,
so handler entry states are the join of all intermediate states of the protected region.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any


class Bind:
    """Synthetic statement: ``targets <- value`` (for-loop variable, with-item, except-name, pattern)."""

    __slots__ = ("kind", "lineno", "node", "targets", "value")

    def __init__(self, kind: str, targets: list[ast.expr], value: ast.expr | None, node: ast.AST) -> None:
        self.kind = kind  # for | with | except | pattern
        self.targets = targets
        self.value = value
        self.node = node
        self.lineno = getattr(node, "lineno", 0)


Stmt = ast.stmt | Bind


@dataclass(slots=True, eq=False)
class Edge:
    src: int
    dst: int
    kind: str = "normal"  # normal | true | false | exc
    test: ast.expr | None = None
    polarity: bool = True


@dataclass(slots=True, eq=False)
class Block:
    id: int
    stmts: list[Stmt] = field(default_factory=list)
    succ: list[Edge] = field(default_factory=list)
    pred: list[Edge] = field(default_factory=list)


@dataclass(slots=True)
class CFG:
    blocks: list[Block]
    entry: Block
    exit: Block

    def reverse_postorder(self) -> list[Block]:
        """Reverse post-order from the entry (iterative DFS). Unreachable blocks are omitted."""
        seen: set[int] = set()
        order: list[Block] = []
        stack: list[tuple[Block, Iterator[Edge]]] = [(self.entry, iter(self.entry.succ))]
        seen.add(self.entry.id)
        while stack:
            block, it = stack[-1]
            for edge in it:
                if edge.dst not in seen:
                    seen.add(edge.dst)
                    nxt = self.blocks[edge.dst]
                    stack.append((nxt, iter(nxt.succ)))
                    break
            else:
                order.append(block)
                stack.pop()
        order.reverse()
        return order


NORETURN_NAMES = frozenset({"abort", "exit", "_exit", "quit", "fatal"})


def _is_noreturn(call: ast.Call) -> bool:
    f = call.func
    name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
    return name in NORETURN_NAMES


def _expr_stmt(expr: ast.expr) -> ast.Expr:
    node = ast.Expr(value=expr)
    return ast.copy_location(node, expr)


class _Builder:
    def __init__(self) -> None:
        self.blocks: list[Block] = []
        self.loops: list[tuple[Block, Block]] = []  # (continue target, break target)
        self.handlers: list[list[Block]] = []
        self.exit: Block = self.new()

    def new(self) -> Block:
        b = Block(len(self.blocks))
        self.blocks.append(b)
        return b

    def link(self, a: Block | None, b: Block, kind: str = "normal", test: ast.expr | None = None,
             polarity: bool = True) -> None:
        if a is None:
            return
        e = Edge(a.id, b.id, kind, test, polarity)
        a.succ.append(e)
        b.pred.append(e)

    # -- statements ---------------------------------------------------------------------------
    def build(self, body: list[ast.stmt]) -> CFG:
        entry = self.new()
        end = self.stmts(body, entry)
        self.link(end, self.exit)
        return CFG(self.blocks, entry, self.exit)

    def stmts(self, body: list[ast.stmt], cur: Block | None) -> Block | None:
        for s in body:
            if cur is None:
                break  # unreachable code after return/raise/break/continue
            cur = self.stmt(s, cur)
        return cur

    def emit(self, stmt: Stmt, cur: Block) -> Block:
        if self.handlers:
            nb = self.new()
            self.link(cur, nb)
            self.exc_edges(cur)
            nb.stmts.append(stmt)
            return nb
        cur.stmts.append(stmt)
        return cur

    def exc_edges(self, cur: Block) -> None:
        for hs in self.handlers:
            for h in hs:
                self.link(cur, h, "exc")

    def stmt(self, s: ast.stmt, cur: Block) -> Block | None:
        if isinstance(s, ast.If):
            return self.if_(s, cur)
        if isinstance(s, ast.While):
            return self.while_(s, cur)
        if isinstance(s, ast.For | ast.AsyncFor):
            return self.for_(s, cur)
        if isinstance(s, ast.Try) or type(s).__name__ == "TryStar":
            return self.try_(s, cur)  # type: ignore[arg-type]
        if isinstance(s, ast.With | ast.AsyncWith):
            for item in s.items:
                if item.optional_vars is not None:
                    cur = self.emit(Bind("with", [item.optional_vars], item.context_expr, s), cur)
                else:
                    cur = self.emit(_expr_stmt(item.context_expr), cur)
            return self.stmts(s.body, cur)
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and _is_noreturn(s.value):
            cur = self.emit(s, cur)  # abort(403), sys.exit(1), parser.error(...): control never continues
            if self.handlers:
                self.exc_edges(cur)
            else:
                self.link(cur, self.exit)
            return None
        if isinstance(s, ast.Return):
            cur = self.emit(s, cur)
            self.link(cur, self.exit)
            return None
        if isinstance(s, ast.Raise):
            cur = self.emit(s, cur)
            if self.handlers:
                self.exc_edges(cur)
            else:
                self.link(cur, self.exit)
            return None
        if isinstance(s, ast.Break):
            if self.loops:
                self.link(cur, self.loops[-1][1])
            return None
        if isinstance(s, ast.Continue):
            if self.loops:
                self.link(cur, self.loops[-1][0])
            return None
        if isinstance(s, ast.Assert):
            cur = self.emit(_expr_stmt(s.test), cur)
            ok = self.new()
            self.link(cur, ok, "true", s.test, True)
            fail = self.new()
            self.link(cur, fail, "false", s.test, False)
            if s.msg is not None:
                fail.stmts.append(_expr_stmt(s.msg))
            if self.handlers:
                self.exc_edges(fail)
            else:
                self.link(fail, self.exit)
            return ok
        if type(s).__name__ == "Match":
            return self.match_(s, cur)
        if isinstance(s, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Import
                      | ast.ImportFrom | ast.Global | ast.Nonlocal | ast.Pass):
            return cur
        return self.emit(s, cur)

    def if_(self, s: ast.If, cur: Block) -> Block | None:
        cur = self.emit(_expr_stmt(s.test), cur)
        then_b, else_b = self.new(), self.new()
        self.link(cur, then_b, "true", s.test, True)
        self.link(cur, else_b, "false", s.test, False)
        t_end = self.stmts(s.body, then_b)
        e_end = self.stmts(s.orelse, else_b)
        if t_end is None and e_end is None:
            return None
        join = self.new()
        self.link(t_end, join)
        self.link(e_end, join)
        return join

    def while_(self, s: ast.While, cur: Block) -> Block | None:
        header = self.new()
        self.link(cur, header)
        header.stmts.append(_expr_stmt(s.test))
        body_b, after = self.new(), self.new()
        else_b = self.new() if s.orelse else None
        self.link(header, body_b, "true", s.test, True)
        always = isinstance(s.test, ast.Constant) and bool(s.test.value)
        if not always:
            self.link(header, else_b or after, "false", s.test, False)
        self.loops.append((header, after))
        b_end = self.stmts(s.body, body_b)
        self.loops.pop()
        self.link(b_end, header)
        if else_b is not None:
            self.link(self.stmts(s.orelse, else_b), after)
        return after

    def for_(self, s: ast.For | ast.AsyncFor, cur: Block) -> Block | None:
        pre = self.emit(_expr_stmt(s.iter), cur)
        header = self.new()
        self.link(pre, header)
        header.stmts.append(Bind("for", [s.target], s.iter, s))
        body_b, after = self.new(), self.new()
        else_b = self.new() if s.orelse else None
        self.link(header, body_b)
        self.link(header, else_b or after)
        self.loops.append((header, after))
        b_end = self.stmts(s.body, body_b)
        self.loops.pop()
        self.link(b_end, header)
        if else_b is not None:
            self.link(self.stmts(s.orelse, else_b), after)
        return after

    def try_(self, s: ast.Try, cur: Block) -> Block | None:
        handler_entries = [self.new() for _ in s.handlers]
        fin = self.new() if s.finalbody else None
        guard_targets = list(handler_entries) + ([fin] if fin is not None else [])
        entry = self.new()
        self.link(cur, entry)
        self.handlers.append(guard_targets)
        for h in guard_targets:
            self.link(entry, h, "exc")
        body_end = self.stmts(s.body, entry)
        if body_end is not None:
            for h in guard_targets:
                self.link(body_end, h, "exc")
        self.handlers.pop()

        ends: list[Block | None] = []
        if s.orelse and body_end is not None:
            ends.append(self.stmts(s.orelse, body_end))
        else:
            ends.append(body_end)
        for handler, hb in zip(s.handlers, handler_entries, strict=True):
            if handler.name:
                hb.stmts.append(Bind("except", [ast.Name(id=handler.name, ctx=ast.Store())], None, handler))
            ends.append(self.stmts(handler.body, hb))

        live = [e for e in ends if e is not None]
        if fin is not None:
            for e in live:
                self.link(e, fin)
            return self.stmts(s.finalbody, fin)
        if not live:
            return None
        join = self.new()
        for e in live:
            self.link(e, join)
        return join

    def match_(self, s: ast.AST, cur: Block) -> Block | None:
        cur = self.emit(_expr_stmt(s.subject), cur)  # type: ignore[attr-defined]
        join = self.new()
        self.link(cur, join)  # no case matched
        for case in s.cases:  # type: ignore[attr-defined]
            cb = self.new()
            self.link(cur, cb)
            names: list[Any] = [n for n in ast.walk(case.pattern) if isinstance(n, ast.MatchAs | ast.MatchStar)
                     and getattr(n, "name", None)]
            names += [n for n in ast.walk(case.pattern) if isinstance(n, ast.MatchMapping) and n.rest]
            targets: list[ast.expr] = []
            for n in names:
                nm = n.name if hasattr(n, "name") and n.name else n.rest
                targets.append(ast.Name(id=nm, ctx=ast.Store()))
            if targets:
                cb.stmts.append(Bind("pattern", targets, s.subject, case))  # type: ignore[attr-defined]
            if case.guard is not None:
                cb.stmts.append(_expr_stmt(case.guard))
            self.link(self.stmts(case.body, cb), join)
        return join


def build_cfg(body: list[ast.stmt]) -> CFG:
    return _Builder().build(body)
