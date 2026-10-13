"""JavaScript / TypeScript front end: parse with tree-sitter, lower into the engine's statement/expression form.

The analysis core (CFG, inter-procedural summaries, guards, closures, class fields) works on a small set of constructs:
functions, classes, assignments, calls, attribute and subscript access, string formatting, branches, loops, exception
handling. A front end's job is to express its language in those constructs, with the original source positions, so
that one analysis serves every language. Lowering choices (and what each buys):

* ``require("m")`` and ES ``import`` become import statements, so rules written against module-qualified names
  (``child_process.exec``) match however the module was imported;
* function expressions and arrows are *hoisted* into nested function definitions placed before the statement that
  uses them, so closures, callbacks and route-handler detection work on them;
* ``this`` is ``self`` inside classes (constructor -> ``__init__``, TypeScript parameter properties become
  ``self.x = x``), so class-field flow works;
* template literals become f-strings; destructuring becomes plain assignments; optional chaining, ``as``/``!``
  type assertions and parentheses vanish; ``a.innerHTML = x`` additionally becomes a call so it can be a sink;
* syntax the lowering does not understand becomes a tuple of its children's values: data still flows through it, and a
  file with syntax errors is still analysed (tree-sitter recovers).
"""

from __future__ import annotations

import ast
import copy
import re
from typing import Any

# fields that hold lists, so that hand-built nodes are always complete (older Pythons demand every field)
_LIST_FIELDS = frozenset({
    "body", "orelse", "finalbody", "handlers", "targets", "decorator_list", "bases", "keywords", "args", "elts", "keys",
    "values", "names", "ops", "comparators", "generators", "ifs", "type_ignores", "items", "cases", "type_params",
    "posonlyargs", "kwonlyargs", "kw_defaults", "defaults", "patterns",
})
_BINOPS = {"+": ast.Add, "-": ast.Sub, "*": ast.Mult, "/": ast.Div, "%": ast.Mod, "**": ast.Pow, "<<": ast.LShift,
           ">>": ast.RShift, ">>>": ast.RShift, "&": ast.BitAnd, "|": ast.BitOr, "^": ast.BitXor}
_COMPARE = {"==": ast.Eq, "===": ast.Eq, "!=": ast.NotEq, "!==": ast.NotEq, "<": ast.Lt, "<=": ast.LtE, ">": ast.Gt,
            ">=": ast.GtE}
# assignments to these properties write HTML into the page; they are also emitted as a call so a rule can name the sink
_DOM_SINK_PROPERTIES = frozenset({"innerHTML", "outerHTML", "body"})  # `body`: Koa's ``ctx.body = "<p>...</p>"``
# assigning to these navigates the browser: also emitted as a call so a rule can name the sink
_REDIRECT_TARGETS = frozenset({"location", "window.location", "document.location", "location.href", "window.location.href",
                               "document.location.href", "self.location", "top.location"})
_JS_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".json")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def mk(cls: Any, ts: Any = None, **kw: Any) -> Any:
    """Build an AST node with every field present and the position of the tree-sitter node ``ts``."""
    for field in cls._fields:
        if field not in kw:
            kw[field] = [] if field in _LIST_FIELDS else None
    node = cls(**kw)
    if ts is not None:
        place(node, ts)
    return node


def place(node: ast.AST, ts: Any) -> ast.AST:
    (r1, c1), (r2, c2) = ts.start_point, ts.end_point
    node.lineno, node.col_offset, node.end_lineno, node.end_col_offset = r1 + 1, c1, r2 + 1, c2  # type: ignore[attr-defined]
    return node


def ident(part: str) -> str:
    """A path segment or package name as a valid Python identifier (so dotted module names stay unambiguous)."""
    return re.sub(r"\W", "_", part) or "_"


def module_spec(raw: str) -> tuple[str | None, int, str]:
    """``"./db/pool.js"`` -> ``(package path, relative level, imported name)``; packages have level 0.

    The result feeds ``ImportFrom(module=path, names=[name], level=level)``; for a package ``name`` is the whole dotted name
    and ``path`` is None.
    """
    raw = raw.removeprefix("node:")
    if raw.startswith("."):
        level = 1
        while raw.startswith("../"):
            level += 1
            raw = raw[3:]
        raw = raw.removeprefix("./")
        parts = [p for p in raw.split("/") if p and p != "."]
        if parts:
            last = parts[-1]
            for ext in _JS_EXTENSIONS:
                if last.endswith(ext) and len(last) > len(ext):
                    last = last[: -len(ext)]
                    break
            parts[-1] = last
            if parts[-1] == "index" and len(parts) > 1:
                parts.pop()
        parts = [ident(p) for p in parts]
        if not parts:
            return None, level, ""
        return (".".join(parts[:-1]) or None), level, parts[-1]
    parts = [ident(p.lstrip("@")) for p in raw.split("/") if p]
    return None, 0, ".".join(parts)


def kids(n: Any) -> list[Any]:
    """The children of a syntax node (indexed access: ``Node.children`` crashed the interpreter on some inputs)."""
    return [c for i in range(n.child_count) if (c := n.child(i)) is not None]


_FUNCTION_VALUES = frozenset({"arrow_function", "function_expression", "function", "generator_function",
                              "method_definition"})


class JsLowerer:
    def __init__(self, source: bytes, path: str) -> None:
        self.src = source
        self.path = path
        self.counter = 0
        self.pending: list[list[ast.stmt]] = []
        self.module_imports: list[ast.stmt] = []
        self.req_alias: dict[str, str] = {}
        self.class_depth = 0
        self.method_has_self = False
        self.fn_depth = 0
        self.ctor_scope: frozenset[str] = frozenset()  # constructor locals that `this.x = function` methods close over
        self.shadow: list[set[str]] = []  # names declared by the functions being lowered inside such a method
        self.constructor_body = False  # the next function() lowers a constructor body: its locals are the fields
        self.skip: set[int] = set()  # start bytes of statements that were lowered elsewhere (class members)
        self.prototype_methods: dict[str, list[Any]] = {}  # ``F.prototype.m = function`` statements, by constructor
        self.named_functions: set[str] = set()
        self.top_names: set[str] = set()  # names declared at module level: a hoisted function must not shadow them
        self.hint: tuple[int, int, str, bool] | None = None  # (start, end, name, own) for the next function value

    # ------------------------------------------------------------------------------------------ helpers
    def text(self, n: Any) -> str:
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace")

    def uid(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}{self.counter}"

    def name(self, ident_: str, ts: Any, store: bool = False) -> ast.Name:
        return mk(ast.Name, ts, id=ident_, ctx=ast.Store() if store else ast.Load())

    def hoist(self, stmt: ast.stmt) -> None:
        (self.pending[-1] if self.pending else self.module_imports).append(stmt)

    def named(self, n: Any) -> list[Any]:
        return [c for c in kids(n) if c.is_named and c.type != "comment"]

    def field(self, n: Any, name: str) -> Any:
        return n.child_by_field_name(name)

    def store(self, node: ast.expr) -> ast.expr:
        """Switch an expression to a store context (assignment targets)."""
        if isinstance(node, ast.Name | ast.Attribute | ast.Subscript | ast.Starred):
            node.ctx = ast.Store()
        if isinstance(node, ast.Tuple | ast.List):
            node.ctx = ast.Store()
            for e in node.elts:
                self.store(e)
        return node

    # ------------------------------------------------------------------------------------------ module & statements
    def module(self, root: Any) -> ast.Module:
        body: list[ast.stmt] = []
        self.top_names = self.declared_names(root)
        self.collect_prototype_methods(root)
        self.pending.append([])  # hoists that happen outside any statement (none expected) still land somewhere
        for child in self.named(root):
            body.extend(self.stmt(child))
        self.pending.pop()
        return ast.Module(body=[*self.module_imports, *body], type_ignores=[])

    def declared_names(self, root: Any) -> set[str]:
        names: set[str] = set()
        for child in self.named(root):
            node = self.field(child, "declaration") if child.type == "export_statement" else child
            if node is None:
                continue
            if node.type in {"function_declaration", "generator_function_declaration", "class_declaration"}:
                n = self.field(node, "name")
                if n is not None:
                    names.add(self.text(n))
            elif node.type in {"lexical_declaration", "variable_declaration"}:
                for d in self.named(node):
                    n = self.field(d, "name") if d.type == "variable_declarator" else None
                    if n is not None and n.type == "identifier":
                        names.add(self.text(n))
        return names

    def stmt(self, ts: Any) -> list[ast.stmt]:
        """Lower one statement; function expressions and requires found in it are placed in front of it."""
        if ts.start_byte in self.skip:
            return []
        self.pending.append([])
        try:
            out = self._stmt(ts)
        finally:
            before = self.pending.pop()
        return [*before, *out]

    def block(self, ts: Any | None) -> list[ast.stmt]:
        if ts is None:
            return []
        if ts.type == "statement_block":
            out: list[ast.stmt] = []
            for c in self.named(ts):
                out.extend(self.stmt(c))
            return out
        return self.stmt(ts)

    def _stmt(self, ts: Any) -> list[ast.stmt]:
        handler = getattr(self, "s_" + ts.type, None)
        if handler is not None:
            result = handler(ts)
            return result if isinstance(result, list) else [result]
        if ts.type.endswith(("_declaration", "_statement")) and ts.type not in {"expression_statement"}:
            return []  # interfaces, type aliases, enums, empty statements, ...
        return [self.expr_stmt(ts)]

    def expr_stmt(self, ts: Any) -> ast.stmt:
        return mk(ast.Expr, ts, value=self.expr(ts))

    def s_comment(self, ts: Any) -> list[ast.stmt]:
        return []

    def s_empty_statement(self, ts: Any) -> list[ast.stmt]:
        return []

    def s_statement_block(self, ts: Any) -> list[ast.stmt]:
        return self.block(ts)

    def s_expression_statement(self, ts: Any) -> list[ast.stmt]:
        out: list[ast.stmt] = []
        for child in self.named(ts):
            out.extend(self.expression_as_statements(child))
        return out

    def expression_as_statements(self, e: Any) -> list[ast.stmt]:
        t = e.type
        if t == "assignment_expression":
            return self.assignment(e)
        if t == "augmented_assignment_expression":
            return self.augmented(e)
        if t == "update_expression":
            return self.update(e)
        if t == "sequence_expression":
            out: list[ast.stmt] = []
            for c in self.named(e):
                out.extend(self.expression_as_statements(c))
            return out
        if t == "parenthesized_expression":
            return [x for c in self.named(e) for x in self.expression_as_statements(c)]
        return [mk(ast.Expr, e, value=self.expr(e))]

    # -- declarations -------------------------------------------------------------------------------------
    def s_lexical_declaration(self, ts: Any) -> list[ast.stmt]:
        out: list[ast.stmt] = []
        for d in self.named(ts):
            if d.type == "variable_declarator":
                out.extend(self.declarator(d))
        return out

    s_variable_declaration = s_lexical_declaration

    def declarator(self, d: Any) -> list[ast.stmt]:
        target, value = self.field(d, "name"), self.field(d, "value")
        if value is None:
            return []
        imp = self.require_declaration(target, value, d)
        if imp is not None:
            return imp
        if target.type == "identifier" and value.type in {"function_expression", "function"} and self.fn_depth == 0:
            members = self.constructor_members(value, self.text(target))  # ``const Dao = function (db) { this.x = ... }``
            if members is not None:
                return [self.constructor_class(value, self.text(target), members)]
        if target.type == "identifier":
            self.hint_function(value, self.text(target), own=True)
        lowered = self.expr(value)
        if target.type == "identifier":
            if isinstance(lowered, ast.Name) and lowered.id == self.text(target):
                return []  # the function was defined under the variable's own name
            return [mk(ast.Assign, d, targets=[self.ref(self.text(target), target, store=True)], value=lowered)]
        return self.destructure(target, lowered, d)

    def require_declaration(self, target: Any, value: Any, d: Any) -> list[ast.stmt] | None:
        """``const x = require("m")`` / ``const {a, b: c} = require("m")`` / ``const f = require("m").f`` as imports."""
        member = None
        call = value
        if value.type == "member_expression" and (obj := self.field(value, "object")) is not None \
                and (prop := self.field(value, "property")) is not None:
            call, member = obj, self.text(prop)
        spec = self.require_target(call)
        if spec is None:
            return None
        if member is not None and target.type == "identifier":
            return [self.import_from(spec, [(member, self.text(target))], d)]
        if member is None and target.type == "identifier":
            return [self.import_module(spec, self.text(target), d)]
        if member is None and target.type == "object_pattern":
            names: list[tuple[str, str | None]] = []
            for p in self.named(target):
                if p.type == "shorthand_property_identifier_pattern":
                    names.append((self.text(p), None))
                elif p.type == "pair_pattern":
                    key, val = self.field(p, "key"), self.field(p, "value")
                    if val is not None and val.type == "identifier":
                        names.append((self.text(key).strip("'\""), self.text(val)))
                    else:
                        return None
                elif p.type == "object_assignment_pattern":
                    names.append((self.text(self.field(p, "left")), None))
                else:
                    return None
            return [self.import_from(spec, names, d)]
        return None

    def require_target(self, call: Any) -> str | None:
        if call.type != "call_expression":
            return None
        fn, args = self.field(call, "function"), self.field(call, "arguments")
        if fn is None or fn.type != "identifier" or self.text(fn) != "require" or args is None:
            return None
        a = self.named(args)
        if len(a) != 1 or a[0].type != "string":
            return None
        return self.string_value(a[0])

    def import_module(self, spec: str, alias: str, ts: Any) -> ast.stmt:
        """Bind ``alias`` to the module ``spec`` (a package: ``import m as alias``; a project file: ``from . import m``)."""
        path, level, leaf = module_spec(spec)
        if level == 0:
            return mk(ast.Import, ts, names=[mk(ast.alias, ts, name=leaf, asname=alias)])
        return mk(ast.ImportFrom, ts, module=path, level=level, names=[mk(ast.alias, ts, name=leaf or alias, asname=alias)])

    def import_from(self, spec: str, names: list[tuple[str, str | None]], ts: Any) -> ast.stmt:
        path, level, leaf = module_spec(spec)
        if level == 0:
            module: str | None = leaf
        else:
            module = ".".join(p for p in (path, leaf) if p) or None
        return mk(ast.ImportFrom, ts, module=module, level=level,
                  names=[mk(ast.alias, ts, name=ident(n), asname=a) for n, a in names])

    def s_import_statement(self, ts: Any) -> list[ast.stmt]:
        source = self.field(ts, "source")
        if source is None:
            return []
        spec = self.string_value(source)
        out: list[ast.stmt] = []
        clause = next((c for c in self.named(ts) if c.type == "import_clause"), None)
        if clause is None:
            return []
        named: list[tuple[str, str | None]] = []
        for c in self.named(clause):
            if c.type == "identifier":  # default import: the module (or its default export) under this name
                out.append(self.import_module(spec, self.text(c), c))
            elif c.type == "namespace_import":
                ident_ = next(x for x in self.named(c) if x.type == "identifier")
                out.append(self.import_module(spec, self.text(ident_), c))
            elif c.type == "named_imports":
                for s in self.named(c):
                    if s.type == "import_specifier":
                        nm, alias = self.field(s, "name"), self.field(s, "alias")
                        named.append((self.text(nm), self.text(alias) if alias is not None else None))
        if named:
            out.append(self.import_from(spec, named, ts))
        return out

    def s_export_statement(self, ts: Any) -> list[ast.stmt]:
        out: list[ast.stmt] = []
        decl = self.field(ts, "declaration")
        value = self.field(ts, "value")
        default_name: str | None = None
        if decl is not None:
            out.extend(self.stmt(decl))
            default_name = self.function_name(decl)
        elif value is not None:
            if value.type in {"function_expression", "arrow_function", "generator_function", "function_declaration"}:
                default_name = self.function_name(value) or "default"
                out.append(self.function(value, name=default_name))
            else:
                out.append(mk(ast.Expr, value, value=self.expr(value)))
                if value.type == "identifier":
                    default_name = self.text(value)
        if default_name and any(c.type == "default" for c in kids(ts)):
            # ``export default X`` is what ``require(module)`` yields: recorded the CommonJS way
            exports = mk(ast.Attribute, ts, value=self.name("module", ts), attr="exports", ctx=ast.Store())
            out.append(mk(ast.Assign, ts, targets=[exports], value=self.name(default_name, ts)))
        return out

    # -- functions & classes ------------------------------------------------------------------------------
    def s_function_declaration(self, ts: Any) -> list[ast.stmt]:
        name = self.text(self.field(ts, "name"))
        if self.fn_depth == 0 and (members := self.constructor_members(ts, name)) is not None:
            return [self.constructor_class(ts, name, members)]
        return [self.function(ts, name=name)]

    # -- constructor functions: ``function Handler(db) { this.show = (req, res) => {...} }`` ----------------
    _THIS_ASSIGN = re.compile(r"^this\.([A-Za-z_$][\w$]*)$")
    _PROTOTYPE_ASSIGN = re.compile(r"([A-Za-z_$][\w$]*)\.prototype\.([A-Za-z_$][\w$]*)")

    def collect_prototype_methods(self, root: Any) -> None:
        for child in self.named(root):
            if child.type != "expression_statement" or not self.named(child):
                continue
            e = self.named(child)[0]
            if e.type != "assignment_expression":
                continue
            left, right = self.field(e, "left"), self.field(e, "right")
            if left.type == "member_expression" and right is not None and right.type in _FUNCTION_VALUES:
                m = self._PROTOTYPE_ASSIGN.fullmatch(re.sub(r"\s+", "", self.text(left)))
                if m is not None and m.group(1) in self.top_names:
                    self.prototype_methods.setdefault(m.group(1), []).append((m.group(2), right, child))

    def constructor_members(self, ts: Any, name: str) -> list[tuple[str, Any, Any]] | None:
        """The ``this.x = <function>`` statements of a constructor function's body (None: it is a plain function)."""
        if not name[:1].isupper():
            return None
        body = self.field(ts, "body")
        members: list[tuple[str, Any, Any]] = []
        for stmt in self.named(body) if body is not None else []:
            if stmt.type != "expression_statement" or not self.named(stmt):
                continue
            e = self.named(stmt)[0]
            if e.type != "assignment_expression":
                continue
            left, right = self.field(e, "left"), self.field(e, "right")
            m = self._THIS_ASSIGN.match(re.sub(r"\s+", "", self.text(left)))
            if m is not None and right is not None and right.type in _FUNCTION_VALUES:
                members.append((m.group(1), right, stmt))
        if not members and name not in self.prototype_methods:
            return None
        return members

    def constructor_class(self, ts: Any, name: str, members: list[tuple[str, Any, Any]]) -> ast.stmt:
        """Lower a constructor function into a class: its body is ``__init__``, ``this.x = fn`` become methods.

        Constructor locals the methods use (``const dao = new Dao(db)``) become fields, so ``dao`` in a method reads
        ``self.dao``.
        """
        used = {self.text(n) for _, value, _ in members
                for n in self.walk_type(value, {"identifier", "shorthand_property_identifier"})}
        captured = frozenset(used & self.local_names(ts))
        for _, _, stmt in [*members, *self.prototype_methods.get(name, [])]:
            self.skip.add(stmt.start_byte)
        defs: list[ast.stmt] = []
        self.class_depth += 1
        saved_scope, saved_shadow = self.ctor_scope, self.shadow
        try:
            # in the constructor and in the methods alike, a captured local is the field of the same name
            self.ctor_scope, self.shadow, self.constructor_body = captured, [], True
            init = self.function(ts, name="__init__", method=True)
            assert isinstance(init, ast.FunctionDef | ast.AsyncFunctionDef)
            params = {a.arg for a in init.args.args}
            init.body = [*(self.field_store(n, ts) for n in sorted(captured & params)), *init.body]
            defs.append(init)
            for member, value, _ in members:
                defs.append(self.function(value, name=member, method=True))
            self.ctor_scope = frozenset()
            for member, value, _ in self.prototype_methods.get(name, []):
                defs.append(self.function(value, name=member, method=True))
        finally:
            self.class_depth -= 1
            self.ctor_scope, self.shadow = saved_scope, saved_shadow
        return mk(ast.ClassDef, ts, name=name, bases=[], keywords=[], body=defs, decorator_list=[], type_params=[])

    def field_store(self, attr: str, at: Any) -> ast.stmt:
        """``self.attr = attr``"""
        target = self.store(mk(ast.Attribute, at, value=self.name("self", at), attr=attr, ctx=ast.Load()))
        return mk(ast.Assign, at, targets=[target], value=self.name(attr, at))

    def walk_type(self, node: Any, types: set[str]) -> list[Any]:
        out: list[Any] = []
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in types:
                out.append(n)
            stack.extend(kids(n))
        return out

    def local_names(self, fn_ts: Any) -> set[str]:
        """Names declared by a function (its parameters and the declarations of its own body, not of nested functions)."""
        pattern_names = {"identifier", "shorthand_property_identifier_pattern"}
        names: set[str] = set()
        params = self.field(fn_ts, "parameters")
        if params is None:
            params = self.field(fn_ts, "parameter")
        if params is not None:
            names.update(self.text(n) for n in self.walk_type(params, pattern_names))
        body = self.field(fn_ts, "body")
        stack = [body] if body is not None else []
        while stack:
            n = stack.pop()
            if n.type == "variable_declarator":
                target = self.field(n, "name")
                if target is not None:
                    names.update(self.text(x) for x in self.walk_type(target, pattern_names))
            elif n.type in {"function_declaration", "generator_function_declaration", "class_declaration"}:
                nm = self.field(n, "name")
                if nm is not None:
                    names.add(self.text(nm))
                continue
            elif n.type in _FUNCTION_VALUES or n.type == "class":
                continue
            elif n.type == "catch_clause":
                param = self.field(n, "parameter")
                if param is not None:
                    names.update(self.text(x) for x in self.walk_type(param, {"identifier"}))
            elif n.type in {"for_in_statement", "for_of_statement"}:
                left = self.field(n, "left")
                if left is not None and left.type == "identifier":
                    names.add(self.text(left))
            stack.extend(kids(n))
        return names

    s_generator_function_declaration = s_function_declaration

    def function_name(self, ts: Any) -> str | None:
        n = self.field(ts, "name")
        return self.text(n) if n is not None else None

    def function(self, ts: Any, name: str, *, method: bool = False, static: bool = False,
                 decorators: list[ast.expr] | None = None) -> ast.stmt:
        is_async = any(c.type == "async" for c in kids(ts))
        params_ts = self.field(ts, "parameters")
        if params_ts is None:
            params_ts = self.field(ts, "parameter")
        arg_objs, prologue = self.parameters(params_ts, ts)
        takes_self = method and not static
        if takes_self:
            arg_objs.insert(0, mk(ast.arg, ts, arg="self", annotation=None))
        args = ast.arguments(posonlyargs=[], args=[a for a in arg_objs if getattr(a, "_kind", "pos") == "pos"],
                             vararg=next((a for a in arg_objs if getattr(a, "_kind", "") == "vararg"), None),
                             kwonlyargs=[], kw_defaults=[], kwarg=None, defaults=[])
        saved = (self.pending, self.method_has_self)
        self.pending = []
        self.method_has_self = takes_self or self.method_has_self
        self.fn_depth += 1
        pushed = bool(self.ctor_scope) and not self.constructor_body
        if pushed:
            self.shadow.append(self.local_names(ts))
        self.constructor_body = False
        try:
            body_ts = self.field(ts, "body")
            if body_ts is None:
                body: list[ast.stmt] = []
            elif body_ts.type == "statement_block":
                body = self.block(body_ts)
            else:  # an arrow function with an expression body
                self.pending.append([])
                value = self.expr(body_ts)
                before = self.pending.pop()
                body = [*before, mk(ast.Return, body_ts, value=value)]
        finally:
            self.pending, self.method_has_self = saved
            self.fn_depth -= 1
            if pushed:
                self.shadow.pop()
        body = [*prologue, *body] or [mk(ast.Pass, ts)]
        cls = ast.AsyncFunctionDef if is_async else ast.FunctionDef
        fd = mk(cls, ts, name=name, args=args, body=body, decorator_list=list(decorators or []), returns=None,
                type_comment=None, type_params=[])
        if static:
            fd.decorator_list.append(self.name("staticmethod", ts))
        return fd

    def hint_function(self, value: Any, name: str, *, own: bool) -> None:
        """Ask for the function expression ``value`` to be defined under ``name`` (``exports.list = function ...``)."""
        if value is not None and value.type in _FUNCTION_VALUES and name.isidentifier():
            self.hint = (value.start_byte, value.end_byte, name, own)

    def hoisted_function(self, ts: Any, **kw: Any) -> ast.expr:
        """A function used as a value: define it just before the statement and refer to it by name.

        At module level it takes the name of what it is assigned to, so other modules (and route registrations)
        can refer to it as ``controllers.users.list``; elsewhere, or on a clash, it gets a generated name.
        """
        name = f"_fn_{ts.start_point.row + 1}_{ts.start_point.column}_{self.counter}"
        self.counter += 1
        hint, self.hint = self.hint, None
        if hint is not None and hint[:2] == (ts.start_byte, ts.end_byte) and self.fn_depth == 0:
            wanted, own = hint[2], hint[3]
            if (own or wanted not in self.top_names) and wanted not in self.named_functions:
                name = wanted
                self.named_functions.add(wanted)
        fd = self.function(ts, name=name, **kw)
        self.hoist(fd)
        return self.name(name, ts)

    def parameters(self, params: Any, fn_ts: Any) -> tuple[list[ast.arg], list[ast.stmt]]:
        out: list[ast.arg] = []
        prologue: list[ast.stmt] = []
        if params is None:
            return out, prologue
        children = [params] if params.type == "identifier" else self.named(params)
        for i, p in enumerate(children):
            pattern, deco, modifiers, declared = p, [], False, None
            if p.type in {"required_parameter", "optional_parameter"}:
                pattern = self.field(p, "pattern")
                declared = self.field(p, "type")
                deco = [c for c in kids(p) if c.type == "decorator"]
                modifiers = any(c.type in {"accessibility_modifier", "override_modifier"} or
                                (c.type == "readonly") for c in kids(p))
            if pattern is None:
                continue
            if pattern.type == "this":
                continue
            kind = "pos"
            if pattern.type == "rest_pattern":
                inner = self.named(pattern)
                pattern, kind = (inner[0] if inner else pattern), "vararg"
            if pattern.type == "assignment_pattern":
                pattern = self.field(pattern, "left")
            if pattern.type == "identifier":
                arg = mk(ast.arg, pattern, arg=self.text(pattern), annotation=self.param_annotation(deco, declared))
                if modifiers:  # TypeScript parameter property: ``constructor(private db: Db)``
                    prologue.append(mk(ast.Assign, p, targets=[self.store(mk(
                        ast.Attribute, p, value=self.name("self", p), attr=self.text(pattern), ctx=ast.Store()))],
                        value=self.name(self.text(pattern), pattern)))
            else:
                tmp = f"_p{i}_{self.uid('')}"
                arg = mk(ast.arg, pattern, arg=tmp, annotation=self.param_annotation(deco, declared))
                prologue.extend(self.destructure(pattern, self.name(tmp, pattern), pattern))
            arg._kind = kind
            out.append(arg)
        return out, prologue

    def type_expr(self, ts: Any | None) -> ast.expr | None:
        """The class a TypeScript type annotation names (``Pool``, ``jwt.JwtPayload``, ``Repo<User>``, ``Pool | undefined``)."""
        if ts is None:
            return None
        if ts.type == "type_annotation":
            inner = self.named(ts)
            return self.type_expr(inner[0]) if inner else None
        if ts.type == "type_identifier":
            return self.name(self.text(ts), ts)
        if ts.type == "nested_type_identifier":
            module, name = self.field(ts, "module"), self.field(ts, "name")
            base = self.type_expr(module) if module is not None and module.type != "identifier" else (
                self.name(self.text(module), module) if module is not None else None)
            if base is None or name is None:
                return None
            return mk(ast.Attribute, ts, value=base, attr=ident(self.text(name)), ctx=ast.Load())
        if ts.type == "generic_type":
            return self.type_expr(self.field(ts, "name"))
        if ts.type == "union_type":  # `Pool | undefined`: the one real alternative
            real = [c for c in self.named(ts) if c.type not in {"literal_type", "predefined_type"}]
            return self.type_expr(real[0]) if len(real) == 1 else None
        if ts.type == "parenthesized_type":
            inner = self.named(ts)
            return self.type_expr(inner[0]) if inner else None
        return None

    def param_annotation(self, decorators: list[Any], type_ts: Any | None = None) -> ast.expr | None:
        """A parameter decorator (``@Query()``, ``@Body()`` in NestJS) or else its declared type, resolved via imports."""
        for d in decorators:
            inner = self.named(d)
            if not inner:
                continue
            target = inner[0]
            if target.type == "call_expression":
                target = self.field(target, "function")
            if target is not None and target.type in {"identifier", "member_expression"}:
                return self.expr(target)
        return self.type_expr(type_ts)

    def assign_name(self, nm: str, value: ast.expr, ts: Any) -> ast.stmt:
        return mk(ast.Assign, ts, targets=[self.name(nm, ts, store=True)], value=value)

    def destructure(self, pattern: Any, value: ast.expr, at: Any) -> list[ast.stmt]:
        t = pattern.type
        if t == "identifier":
            return [mk(ast.Assign, at, targets=[self.name(self.text(pattern), pattern, store=True)], value=value)]
        if t == "assignment_pattern":
            left, right = self.field(pattern, "left"), self.field(pattern, "right")
            return self.destructure(left, mk(ast.BoolOp, pattern, op=ast.Or(), values=[value, self.expr(right)]), at)
        if t == "rest_pattern":
            inner = self.named(pattern)
            return self.destructure(inner[0], value, at) if inner else []
        simple = isinstance(value, ast.Name | ast.Attribute | ast.Subscript)
        out: list[ast.stmt] = []
        if not simple:
            tmp = self.uid("_d")
            out.append(mk(ast.Assign, at, targets=[self.name(tmp, at, store=True)], value=value))
            value = self.name(tmp, at)

        def member(key: str | ast.expr) -> ast.expr:
            if isinstance(key, str):
                return mk(ast.Attribute, pattern, value=copy.deepcopy(value), attr=ident(key), ctx=ast.Load())
            return mk(ast.Subscript, pattern, value=copy.deepcopy(value), slice=key, ctx=ast.Load())

        if t == "object_pattern":
            for p in self.named(pattern):
                if p.type == "shorthand_property_identifier_pattern":
                    out.append(self.assign_name(self.text(p), member(self.text(p)), p))
                elif p.type == "object_assignment_pattern":
                    left, right = self.field(p, "left"), self.field(p, "right")
                    out.append(self.assign_name(self.text(left), mk(
                        ast.BoolOp, p, op=ast.Or(), values=[member(self.text(left)), self.expr(right)]), p))
                elif p.type == "pair_pattern":
                    key, val = self.field(p, "key"), self.field(p, "value")
                    if key.type == "computed_property_name":
                        k: str | ast.expr = self.expr(self.named(key)[0])
                    else:
                        k = self.text(key).strip("'\"")
                    out.extend(self.destructure(val, member(k), at))
                elif p.type == "rest_pattern":
                    out.extend(self.destructure(p, copy.deepcopy(value), at))
        elif t == "array_pattern":
            for i, p in enumerate(self.named(pattern)):
                if p.type == "rest_pattern":
                    out.extend(self.destructure(p, copy.deepcopy(value), at))
                else:
                    out.extend(self.destructure(p, member(mk(ast.Constant, p, value=i, kind=None)), at))
        return out

    def s_class_declaration(self, ts: Any) -> list[ast.stmt]:
        return [self.class_def(ts, self.text(self.field(ts, "name")))]

    s_abstract_class_declaration = s_class_declaration

    def class_def(self, ts: Any, name: str) -> ast.stmt:
        bases: list[ast.expr] = []
        for c in kids(ts):
            if c.type == "class_heritage":
                for h in self.named(c):
                    if h.type == "extends_clause":
                        target = self.field(h, "value")
                        if target is None and self.named(h):
                            target = self.named(h)[0]
                    elif h.type == "implements_clause":
                        continue
                    else:  # the JavaScript grammar puts the base expression directly in the heritage clause
                        target = h
                    if target is not None:
                        bases.append(self.expr(target))
        decorators = [self.expr(self.named(d)[0]) for d in kids(ts) if d.type == "decorator" and self.named(d)]
        body: list[ast.stmt] = []
        self.class_depth += 1
        try:
            body_ts = self.field(ts, "body")
            pending_decorators: list[ast.expr] = []
            for m in self.named(body_ts) if body_ts is not None else []:
                if m.type == "decorator":
                    inner = self.named(m)
                    if inner:
                        pending_decorators.append(self.expr(inner[0]))
                    continue
                body.extend(self.class_member(m, pending_decorators))
                pending_decorators = []
        finally:
            self.class_depth -= 1
        return mk(ast.ClassDef, ts, name=name, bases=bases, keywords=[], body=body or [mk(ast.Pass, ts)],
                  decorator_list=decorators, type_params=[])

    def class_member(self, m: Any, decorators: list[ast.expr]) -> list[ast.stmt]:
        t = m.type
        inline = [self.expr(self.named(d)[0]) for d in kids(m) if d.type == "decorator" and self.named(d)]
        decorators = [*decorators, *inline]
        static = any(c.type == "static" for c in kids(m))
        if t == "method_definition":
            key = self.field(m, "name")
            nm = self.text(key) if key is not None else "_anonymous"
            if nm == "constructor":
                nm = "__init__"
            return [self.function(m, name=ident(nm.strip("'\"#")), method=True, static=static, decorators=decorators)]
        if t in {"public_field_definition", "field_definition"}:
            key, value = self.field(m, "name"), self.field(m, "value")
            if key is None or value is None:
                return []
            nm = ident(self.text(key).lstrip("#"))
            if value.type in {"arrow_function", "function_expression"}:  # ``handle = async (req, res) => {...}`` is a method
                return [self.function(value, name=nm, method=not static, static=static, decorators=decorators)]
            self.pending.append([])
            lowered = self.expr(value)
            before = self.pending.pop()
            return [*before, mk(ast.Assign, m, targets=[self.name(nm, key, store=True)], value=lowered)]
        return []

    # -- control flow ---------------------------------------------------------------------------------------
    def cond(self, ts: Any) -> ast.expr:
        return self.expr(ts)

    def s_if_statement(self, ts: Any) -> list[ast.stmt]:
        test = self.cond(self.field(ts, "condition"))
        body = self.block(self.field(ts, "consequence")) or [mk(ast.Pass, ts)]
        orelse: list[ast.stmt] = []
        alt = self.field(ts, "alternative")
        if alt is not None:
            inner = self.named(alt)
            for c in inner[:1]:
                orelse = self.block(c)
        return [mk(ast.If, ts, test=test, body=body, orelse=orelse)]

    def s_while_statement(self, ts: Any) -> list[ast.stmt]:
        test = self.cond(self.field(ts, "condition"))
        return [mk(ast.While, ts, test=test, body=self.block(self.field(ts, "body")) or [mk(ast.Pass, ts)], orelse=[])]

    def s_do_statement(self, ts: Any) -> list[ast.stmt]:
        body = self.block(self.field(ts, "body"))
        test = self.cond(self.field(ts, "condition"))
        return [*body, mk(ast.While, ts, test=test, body=copy.deepcopy(body) or [mk(ast.Pass, ts)], orelse=[])]

    s_do_while_statement = s_do_statement

    def s_for_statement(self, ts: Any) -> list[ast.stmt]:
        out: list[ast.stmt] = []
        init = self.field(ts, "initializer")
        if init is not None:
            out.extend(self.stmt(init))
        cond = self.field(ts, "condition")
        incr = self.field(ts, "increment")
        test = self.cond(cond) if cond is not None and cond.type != "empty_statement" \
            else mk(ast.Constant, ts, value=True, kind=None)
        if cond is not None and cond.type == "expression_statement" and self.named(cond):
            test = self.cond(self.named(cond)[0])
        body = self.block(self.field(ts, "body"))
        if incr is not None:
            body.extend(self.expression_as_statements(incr))
        out.append(mk(ast.While, ts, test=test, body=body or [mk(ast.Pass, ts)], orelse=[]))
        return out

    def s_for_in_statement(self, ts: Any) -> list[ast.stmt]:
        left, right = self.field(ts, "left"), self.field(ts, "right")
        iterable = self.expr(right)
        prologue: list[ast.stmt] = []
        if left.type == "identifier":
            target: ast.expr = self.name(self.text(left), left, store=True)
        elif left.type == "array_pattern" and all(c.type == "identifier" for c in self.named(left)):
            target = self.store(mk(ast.Tuple, left, elts=[self.name(self.text(c), c) for c in self.named(left)], ctx=ast.Store()))
        else:
            tmp = self.uid("_it")
            target = self.name(tmp, left, store=True)
            prologue = self.destructure(left, self.name(tmp, left), left)
        body = [*prologue, *self.block(self.field(ts, "body"))]
        return [mk(ast.For, ts, target=target, iter=iterable, body=body or [mk(ast.Pass, ts)], orelse=[], type_comment=None)]

    s_for_of_statement = s_for_in_statement

    def s_switch_statement(self, ts: Any) -> list[ast.stmt]:
        value = self.expr(self.field(ts, "value"))
        out: list[ast.stmt] = []
        if not isinstance(value, ast.Name):
            tmp = self.uid("_sw")
            out.append(mk(ast.Assign, ts, targets=[self.name(tmp, ts, store=True)], value=value))
            value = self.name(tmp, ts)
        groups: list[tuple[list[ast.expr], list[ast.stmt]]] = []
        default_body: list[ast.stmt] | None = None
        tests: list[ast.expr | None] = []
        for case in self.named(self.field(ts, "body")):
            if case.type == "switch_case":
                v = self.field(case, "value")
                tests.append(mk(ast.Compare, case, left=copy.deepcopy(value), ops=[ast.Eq()], comparators=[self.expr(v)]))
            elif case.type == "switch_default":
                tests.append(None)
            else:
                continue
            body = [s_ for c in case.children_by_field_name("body") for s_ in self.stmt(c)]
            if body:
                body = [s_ for s_ in body if not isinstance(s_, ast.Break)]
                real = [t for t in tests if t is not None]
                if None in tests:
                    default_body = body
                else:
                    groups.append((real, body))
                tests = []
        chain: list[ast.stmt] = default_body or []
        for group_tests, body in reversed(groups):
            test = group_tests[0] if len(group_tests) == 1 else mk(ast.BoolOp, ts, op=ast.Or(), values=group_tests)
            chain = [mk(ast.If, ts, test=test, body=body or [mk(ast.Pass, ts)], orelse=chain)]
        return [*out, *chain]

    def s_try_statement(self, ts: Any) -> list[ast.stmt]:
        body = self.block(self.field(ts, "body")) or [mk(ast.Pass, ts)]
        handlers: list[ast.ExceptHandler] = []
        catch = self.field(ts, "handler")
        if catch is not None:
            param = self.field(catch, "parameter")
            prologue: list[ast.stmt] = []
            nm = None
            if param is not None:
                if param.type == "identifier":
                    nm = self.text(param)
                else:
                    nm = self.uid("_e")
                    prologue = self.destructure(param, self.name(nm, param), param)
            hb = [*prologue, *self.block(self.field(catch, "body"))] or [mk(ast.Pass, catch)]
            handlers.append(mk(ast.ExceptHandler, catch, type=None, name=nm, body=hb))
        fin = self.field(ts, "finalizer")
        final = self.block(self.field(fin, "body")) if fin is not None else []
        if not handlers and not final:
            return body
        return [mk(ast.Try, ts, body=body, handlers=handlers, orelse=[], finalbody=final)]

    def s_return_statement(self, ts: Any) -> list[ast.stmt]:
        inner = self.named(ts)
        return [mk(ast.Return, ts, value=self.expr(inner[0]) if inner else None)]

    def s_throw_statement(self, ts: Any) -> list[ast.stmt]:
        inner = self.named(ts)
        return [mk(ast.Raise, ts, exc=self.expr(inner[0]) if inner else None, cause=None)]

    def s_break_statement(self, ts: Any) -> list[ast.stmt]:
        return [mk(ast.Break, ts)]

    def s_continue_statement(self, ts: Any) -> list[ast.stmt]:
        return [mk(ast.Continue, ts)]

    def s_labeled_statement(self, ts: Any) -> list[ast.stmt]:
        inner = [c for c in self.named(ts) if c.type != "statement_identifier"]
        return self.stmt(inner[0]) if inner else []

    # TypeScript-only declarations carry no behaviour
    def s_interface_declaration(self, ts: Any) -> list[ast.stmt]:
        return []

    s_type_alias_declaration = s_interface_declaration
    s_enum_declaration = s_interface_declaration
    s_ambient_declaration = s_interface_declaration
    s_import_alias = s_interface_declaration

    # ------------------------------------------------------------------------------------------ assignments
    def target_expr(self, left: Any) -> ast.expr:
        if left.type == "identifier":
            return self.ref(self.text(left), left, store=True)
        if left.type in {"member_expression", "subscript_expression"}:
            return self.store(self.expr(left))
        if left.type in {"parenthesized_expression", "non_null_expression", "as_expression"}:
            return self.target_expr(self.named(left)[0])
        return self.store(self.expr(left))

    def assignment(self, e: Any) -> list[ast.stmt]:
        left, right = self.field(e, "left"), self.field(e, "right")
        exported = re.fullmatch(r"(?:module\.)?exports\.([A-Za-z_$][\w$]*)", re.sub(r"\s+", "", self.text(left)))
        if exported is not None:
            self.hint_function(right, exported.group(1), own=False)
        value = self.expr(right)
        if left.type in {"object_pattern", "array_pattern"}:
            return self.destructure(left, value, e)
        # ``x = require("m")`` rebinds x to a module
        if left.type == "identifier" and (spec := self.require_target(right)) is not None:
            return [self.import_module(spec, self.text(left), e)]
        target = self.target_expr(left)
        out: list[ast.stmt] = [mk(ast.Assign, e, targets=[target], value=value)]
        if left.type == "subscript_expression":
            # ``obj[a][b] = v`` with computed keys: if ``a`` can be "__proto__" the write lands on Object.prototype
            inner = self.field(left, "object")
            keys = [self.field(left, "index"), self.field(inner, "index") if inner is not None
                    and inner.type == "subscript_expression" else None]
            if all(k is not None and k.type not in {"string", "number"} for k in keys):
                out.append(mk(ast.Expr, e, value=mk(ast.Call, e, func=self.name("__proto_write", e),
                                                      args=[self.expr(k) for k in keys], keywords=[])))
        if re.sub(r"\s+", "", self.text(left)) in _REDIRECT_TARGETS:
            out.append(mk(ast.Expr, e, value=mk(ast.Call, e, func=self.name("__redirect", e), args=[copy.deepcopy(value)],
                                                  keywords=[])))
        if left.type == "member_expression":
            prop = self.field(left, "property")
            if prop is not None and self.text(prop) in _DOM_SINK_PROPERTIES:
                obj = self.expr(self.field(left, "object"))
                call = mk(ast.Call, e, func=mk(ast.Attribute, e, value=obj, attr=f"__set_{self.text(prop)}", ctx=ast.Load()),
                          args=[copy.deepcopy(value)], keywords=[])
                out.append(mk(ast.Expr, e, value=call))
        return out

    def augmented(self, e: Any) -> list[ast.stmt]:
        left, right = self.field(e, "left"), self.field(e, "right")
        op = self.text(self.field(e, "operator")) if self.field(e, "operator") is not None else "+="
        base = op[:-1]
        target = self.target_expr(left)
        value = self.expr(right)
        if base in {"||", "&&", "??"}:
            return [mk(ast.Assign, e, targets=[target], value=mk(
                ast.BoolOp, e, op=ast.Or() if base != "&&" else ast.And(), values=[self.expr(left), value]))]
        cls = _BINOPS.get(base, ast.Add)
        return [mk(ast.AugAssign, e, target=target, op=cls(), value=value)]

    def update(self, e: Any) -> list[ast.stmt]:
        arg = self.field(e, "argument")
        op = self.text(self.field(e, "operator")) if self.field(e, "operator") is not None else "++"
        return [mk(ast.AugAssign, e, target=self.target_expr(arg), op=ast.Add() if op == "++" else ast.Sub(),
                   value=mk(ast.Constant, e, value=1, kind=None))]

    # ------------------------------------------------------------------------------------------ expressions
    def expr(self, ts: Any) -> ast.expr:
        handler = getattr(self, "e_" + ts.type, None)
        if handler is not None:
            return handler(ts)
        kids = [self.expr(c) for c in self.named(ts) if c.type != "comment"]
        return mk(ast.Tuple, ts, elts=kids, ctx=ast.Load())  # unknown syntax: its values still flow through

    def ref(self, nm: str, ts: Any, store: bool = False) -> ast.expr:
        """A variable reference; a constructor local seen from one of its ``this.x = function`` methods is a field."""
        if nm in self.ctor_scope and not any(nm in scope for scope in self.shadow):
            attr = mk(ast.Attribute, ts, value=self.name("self", ts), attr=nm, ctx=ast.Load())
            return self.store(attr) if store else attr
        return self.name(nm, ts, store=store)

    def e_identifier(self, ts: Any) -> ast.expr:
        nm = self.text(ts)
        if nm == "undefined":
            return mk(ast.Constant, ts, value=None, kind=None)
        return self.ref(nm, ts)

    def e_shorthand_property_identifier(self, ts: Any) -> ast.expr:
        return self.ref(self.text(ts), ts)

    def e_type_identifier(self, ts: Any) -> ast.expr:
        return self.name(self.text(ts), ts)

    e_property_identifier = e_type_identifier

    def e_this(self, ts: Any) -> ast.expr:
        return self.name("self" if self.method_has_self else "this", ts)

    def e_super(self, ts: Any) -> ast.expr:
        return self.name("super", ts)

    def e_parenthesized_expression(self, ts: Any) -> ast.expr:
        inner = self.named(ts)
        return self.expr(inner[0]) if len(inner) == 1 else mk(ast.Tuple, ts, elts=[self.expr(c) for c in inner], ctx=ast.Load())

    def e_as_expression(self, ts: Any) -> ast.expr:
        return self.expr(self.named(ts)[0])

    e_satisfies_expression = e_as_expression
    e_non_null_expression = e_as_expression
    e_type_assertion = e_as_expression

    def e_number(self, ts: Any) -> ast.expr:
        raw = self.text(ts).replace("_", "")
        try:
            value: Any = int(raw, 0) if raw[:2].lower() in {"0x", "0o", "0b"} else (float(raw) if "." in raw or "e" in raw.lower() else int(raw))
        except ValueError:
            value = 0
        return mk(ast.Constant, ts, value=value, kind=None)

    def string_value(self, ts: Any) -> str:
        raw = self.text(ts)
        if len(raw) >= 2 and raw[0] in "'\"`":
            raw = raw[1:-1]
        return self.unescape(raw)

    @staticmethod
    def unescape(s: str) -> str:
        def repl(m: re.Match[str]) -> str:
            g = m.group(1)
            if g[0] == "u" and len(g) > 1:
                try:
                    return chr(int(g[1:].strip("{}"), 16))
                except ValueError:
                    return ""
            if g[0] == "x":
                try:
                    return chr(int(g[1:], 16))
                except ValueError:
                    return ""
            return _ESCAPES.get(g, g)
        return re.sub(r"\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)", repl, s, flags=re.S)

    def e_string(self, ts: Any) -> ast.expr:
        return mk(ast.Constant, ts, value=self.string_value(ts), kind=None)

    def e_template_string(self, ts: Any) -> ast.expr:
        values: list[ast.expr] = []
        text_parts: list[str] = []

        def flush() -> None:
            if text_parts:
                values.append(mk(ast.Constant, ts, value="".join(text_parts), kind=None))
                text_parts.clear()

        for c in kids(ts):
            if c.type in {"string_fragment", "escape_sequence"}:
                text_parts.append(self.unescape(self.text(c)) if c.type == "escape_sequence" else self.text(c))
            elif c.type == "template_substitution":
                flush()
                inner = self.named(c)
                if inner:
                    values.append(mk(ast.FormattedValue, c, value=self.expr(inner[0]), conversion=-1, format_spec=None))
        flush()
        return mk(ast.JoinedStr, ts, values=values)

    def e_regex(self, ts: Any) -> ast.expr:
        pattern = self.field(ts, "pattern")
        return mk(ast.Constant, ts, value=self.text(pattern) if pattern is not None else "", kind=None)

    def e_true(self, ts: Any) -> ast.expr:
        return mk(ast.Constant, ts, value=True, kind=None)

    def e_false(self, ts: Any) -> ast.expr:
        return mk(ast.Constant, ts, value=False, kind=None)

    def e_null(self, ts: Any) -> ast.expr:
        return mk(ast.Constant, ts, value=None, kind=None)

    e_undefined = e_null

    def e_array(self, ts: Any) -> ast.expr:
        return mk(ast.List, ts, elts=[self.element(c) for c in self.named(ts)], ctx=ast.Load())

    def element(self, c: Any) -> ast.expr:
        if c.type == "spread_element":
            return mk(ast.Starred, c, value=self.expr(self.named(c)[0]), ctx=ast.Load())
        return self.expr(c)

    def e_object(self, ts: Any) -> ast.expr:
        keys: list[ast.expr | None] = []
        values: list[ast.expr] = []
        for p in self.named(ts):
            if p.type == "pair":
                k, v = self.field(p, "key"), self.field(p, "value")
                keys.append(self.property_key(k))
                if self.text(k).strip("'\"") == "$where":  # MongoDB evaluates this string as server-side JavaScript
                    where = self.expr(v)
                    self.hoist(mk(ast.Expr, v, value=mk(ast.Call, v, func=self.name("__where", v),
                                                       args=[copy.deepcopy(where)], keywords=[])))
                    values.append(where)
                    continue
                if k.type in {"property_identifier", "string"}:
                    self.hint_function(v, ident(self.text(k).strip("'\"")), own=False)
                values.append(self.expr(v))
            elif p.type == "shorthand_property_identifier":
                keys.append(mk(ast.Constant, p, value=self.text(p), kind=None))
                values.append(self.ref(self.text(p), p))
            elif p.type == "spread_element":
                keys.append(None)
                values.append(self.expr(self.named(p)[0]))
            elif p.type == "method_definition":
                nm = self.field(p, "name")
                keys.append(mk(ast.Constant, p, value=self.text(nm).strip("'\"") if nm is not None else "", kind=None))
                if nm is not None and nm.type == "property_identifier":
                    self.hint_function(p, ident(self.text(nm)), own=False)
                values.append(self.hoisted_function(p))
        return mk(ast.Dict, ts, keys=keys, values=values)

    def property_key(self, k: Any) -> ast.expr:
        if k.type == "computed_property_name":
            return self.expr(self.named(k)[0])
        if k.type == "string":
            return mk(ast.Constant, k, value=self.string_value(k), kind=None)
        return mk(ast.Constant, k, value=self.text(k), kind=None)

    def e_member_expression(self, ts: Any) -> ast.expr:
        obj, prop = self.field(ts, "object"), self.field(ts, "property")
        value = self.expr(obj)
        attr = ident(self.text(prop).lstrip("#")) if prop is not None else "_"
        return mk(ast.Attribute, ts, value=value, attr=attr, ctx=ast.Load())

    def e_subscript_expression(self, ts: Any) -> ast.expr:
        obj, idx = self.field(ts, "object"), self.field(ts, "index")
        return mk(ast.Subscript, ts, value=self.expr(obj), slice=self.expr(idx) if idx is not None else mk(ast.Constant, ts, value=0, kind=None),
                  ctx=ast.Load())

    def call_args(self, args: Any) -> list[ast.expr]:
        if args is None:
            return []
        if args.type == "template_string":  # a tagged template: the substitutions are the arguments
            subs = [self.expr(self.named(c)[0]) for c in kids(args) if c.type == "template_substitution" and self.named(c)]
            return [self.e_template_string(args), *subs]
        return [self.element(c) for c in self.named(args)]

    def e_call_expression(self, ts: Any) -> ast.expr:
        fn, args = self.field(ts, "function"), self.field(ts, "arguments")
        if (spec := self.require_target(ts)) is not None:
            return self.require_value(spec, ts)
        func = self.expr(fn)
        return mk(ast.Call, ts, func=func, args=self.call_args(args), keywords=[])

    def require_value(self, spec: str, ts: Any) -> ast.expr:
        alias = self.req_alias.get(spec)
        if alias is None:
            alias = self.req_alias[spec] = f"_req_{ident(spec.removeprefix('node:'))}"
            self.module_imports.append(self.import_module(spec, alias, ts))
        return self.name(alias, ts)

    def e_new_expression(self, ts: Any) -> ast.expr:
        ctor, args = self.field(ts, "constructor"), self.field(ts, "arguments")
        return mk(ast.Call, ts, func=self.expr(ctor), args=self.call_args(args), keywords=[])

    def e_await_expression(self, ts: Any) -> ast.expr:
        return mk(ast.Await, ts, value=self.expr(self.named(ts)[0]))

    def e_yield_expression(self, ts: Any) -> ast.expr:
        inner = self.named(ts)
        return mk(ast.Yield, ts, value=self.expr(inner[0]) if inner else None)

    def e_ternary_expression(self, ts: Any) -> ast.expr:
        return mk(ast.IfExp, ts, test=self.expr(self.field(ts, "condition")), body=self.expr(self.field(ts, "consequence")),
                  orelse=self.expr(self.field(ts, "alternative")))

    def e_unary_expression(self, ts: Any) -> ast.expr:
        op = self.text(self.field(ts, "operator"))
        arg = self.expr(self.field(ts, "argument"))
        if op == "!":
            return mk(ast.UnaryOp, ts, op=ast.Not(), operand=arg)
        if op in {"-", "+", "~"}:
            return mk(ast.UnaryOp, ts, op={"-": ast.USub, "+": ast.UAdd, "~": ast.Invert}[op](), operand=arg)
        if op == "typeof":
            return mk(ast.Call, ts, func=self.name("typeof", ts), args=[arg], keywords=[])
        if op == "void":
            return mk(ast.Constant, ts, value=None, kind=None)
        return arg

    def e_binary_expression(self, ts: Any) -> ast.expr:
        op = self.text(self.field(ts, "operator"))
        left, right = self.expr(self.field(ts, "left")), self.expr(self.field(ts, "right"))
        if op in {"&&", "||", "??"}:
            return mk(ast.BoolOp, ts, op=ast.And() if op == "&&" else ast.Or(), values=[left, right])
        if op in _COMPARE:
            return mk(ast.Compare, ts, left=left, ops=[_COMPARE[op]()], comparators=[right])
        if op == "in":
            return mk(ast.Compare, ts, left=left, ops=[ast.In()], comparators=[right])
        if op == "instanceof":
            return mk(ast.Call, ts, func=self.name("isinstance", ts), args=[left, right], keywords=[])
        return mk(ast.BinOp, ts, left=left, op=_BINOPS.get(op, ast.Add)(), right=right)

    def e_assignment_expression(self, ts: Any) -> ast.expr:
        left = self.field(ts, "left")
        stmts = self.assignment(ts)
        if left.type == "identifier":
            last = stmts[-1]
            if isinstance(last, ast.Assign):
                return mk(ast.NamedExpr, ts, target=self.name(self.text(left), left, store=True), value=last.value)
        for s in stmts:
            self.hoist(s)
        return self.expr(left)

    def e_augmented_assignment_expression(self, ts: Any) -> ast.expr:
        for s in self.augmented(ts):
            self.hoist(s)
        return self.expr(self.field(ts, "left"))

    def e_update_expression(self, ts: Any) -> ast.expr:
        for s in self.update(ts):
            self.hoist(s)
        return self.expr(self.field(ts, "argument"))

    def e_sequence_expression(self, ts: Any) -> ast.expr:
        parts = self.named(ts)
        for c in parts[:-1]:
            for s in self.expression_as_statements(c):
                self.hoist(s)
        return self.expr(parts[-1])

    def e_spread_element(self, ts: Any) -> ast.expr:
        return mk(ast.Starred, ts, value=self.expr(self.named(ts)[0]), ctx=ast.Load())

    def e_arrow_function(self, ts: Any) -> ast.expr:
        return self.hoisted_function(ts)

    e_function_expression = e_arrow_function
    e_function = e_arrow_function
    e_generator_function = e_arrow_function

    def e_class(self, ts: Any) -> ast.expr:
        nm = f"_cls_{ts.start_point.row + 1}_{ts.start_point.column}"
        self.hoist(self.class_def(ts, nm))
        return self.name(nm, ts)

    # JSX: the values flow into the element; dangerouslySetInnerHTML is an explicit HTML sink
    def e_jsx_element(self, ts: Any) -> ast.expr:
        elts: list[ast.expr] = []
        for c in kids(ts):
            self.collect_jsx(c, elts)
        return mk(ast.Tuple, ts, elts=elts, ctx=ast.Load())

    e_jsx_self_closing_element = e_jsx_element
    e_jsx_fragment = e_jsx_element

    def collect_jsx(self, c: Any, elts: list[ast.expr]) -> None:
        if c.type in {"jsx_element", "jsx_self_closing_element", "jsx_fragment", "jsx_opening_element"}:
            for k in kids(c):
                self.collect_jsx(k, elts)
        elif c.type == "jsx_expression":
            inner = self.named(c)
            if inner:
                elts.append(self.expr(inner[0]))
        elif c.type == "jsx_attribute":
            parts = self.named(c)
            attr_name = self.text(parts[0]) if parts else ""
            for v in parts[1:]:
                inner = [x for x in self.named(v)] if v.type == "jsx_expression" else []
                if inner:
                    lowered = self.expr(inner[0])
                    elts.append(mk(ast.Call, c, func=self.name("dangerouslySetInnerHTML", c), args=[lowered], keywords=[])
                                if attr_name == "dangerouslySetInnerHTML" else lowered)

    e_jsx_expression = lambda self, ts: self.expr(self.named(ts)[0]) if self.named(ts) else mk(ast.Constant, ts, value=None, kind=None)  # noqa: E731

