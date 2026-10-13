"""Whole-project index: cross-module symbol lookup, light type inference and call resolution."""

from __future__ import annotations

import ast
from dataclasses import dataclass

from securescan.analysis.js_frameworks import mark_js_handlers, request_types
from securescan.analysis.scope import (
    ClassInfo,
    FuncInfo,
    HandlerInfo,
    ModuleInfo,
    _auth_evidence,
    _chain,
    _framework_kind,
)
from securescan.analysis.templates import TemplateIndex
from securescan.rules.spec import TaintSpec

UNKNOWN = "?"
_MAX_ALIAS_HOPS = 3
STATEMENT_TYPE = "sqlalchemy.Statement"  # result of select()/insert()/... and of builder calls chained on it
_BINDING_NODES = frozenset({ast.Assign, ast.AnnAssign, ast.With, ast.AsyncWith})
_DJANGO_REQUEST = "django.http.HttpRequest"
_DRF_REQUEST = "rest_framework.request.Request"


@dataclass(slots=True)
class Resolved:
    callee: FuncInfo
    bind_receiver: bool  # True when the receiver expression becomes parameter 0 (self/cls)
    ctor: bool = False


@dataclass(slots=True)
class _Alias:
    target: ast.expr  # the aliased callee expression (a Name / Attribute chain)
    pre_args: tuple[ast.expr, ...] = ()  # positional arguments bound by functools.partial
    pre_kw: tuple[ast.keyword, ...] = ()


def _owner_scope(name: str, fn: FuncInfo) -> FuncInfo | None:
    """The innermost enclosing function in which ``name`` is a local variable."""
    scope: FuncInfo | None = fn
    while scope is not None:
        if name in scope.local_names:
            return scope
        scope = scope.parent
    return None


def _returned_closure(callee: FuncInfo) -> FuncInfo | None:
    """The nested function that ``callee`` returns on every path, if it does so unambiguously."""
    found: FuncInfo | None = None
    for n in callee.nodes:
        if type(n) is ast.Return and n.value is not None:
            child = callee.children.get(n.value.id) if isinstance(n.value, ast.Name) else None
            if child is None or (found is not None and child is not found):
                return None
            found = child
    return found


class Project:
    def __init__(self, spec: TaintSpec) -> None:
        self.spec = spec
        self.templates = TemplateIndex()
        self._known_types: dict[int, frozenset[str]] = {}
        self._expanded: dict[int, tuple[ast.Call, ast.Call]] = {}
        self._resolving: set[tuple[str, str]] = set()
        self.modules: dict[str, ModuleInfo] = {}
        self._suffix: dict[str, list[ModuleInfo]] = {}
        self._qualifiers: dict[str, Qualifier] = {}
        self._class_field_types: dict[str, dict[str, str]] = {}
        self._module_types: dict[str, dict[str, str]] = {}
        self._lookup_cache: dict[str, FuncInfo | ClassInfo | None] = {}

    # -- indexing -----------------------------------------------------------------------------
    def add_module(self, module: ModuleInfo) -> None:
        self.modules[module.name] = module

    def finalize(self) -> None:
        for m in self.modules.values():
            parts = m.name.split(".")
            for i in range(len(parts)):
                self._suffix.setdefault(".".join(parts[i:]), []).append(m)
        self._mark_handler_classes()
        mark_js_handlers(self)

    def all_functions(self) -> list[FuncInfo]:
        return [fn for m in self.modules.values() for fn in m.all_funcs]

    def _mark_handler_classes(self) -> None:
        hs = self.spec.handlers
        for _ in range(3):  # propagate through project-internal inheritance chains
            for m in self.modules.values():
                for ci in m.classes.values():
                    if ci.handler_base:
                        continue
                    for b in ci.bases:
                        if b in hs.base_classes:
                            ci.handler_base = True
                        else:
                            target = self.lookup_qualified(b) if "." in b else m.classes.get(b)
                            if isinstance(target, ClassInfo) and target.handler_base:
                                ci.handler_base = True
        for m in self.modules.values():
            kind = _framework_kind(m)
            for ci in m.classes.values():
                if not ci.handler_base:
                    continue
                for name, fn in ci.methods.items():
                    if fn.handler is None and name in hs.method_names:
                        fn.handler = HandlerInfo(kind=kind if kind != "generic" else "tornado",
                                                 methods=[name.upper()], auth=_auth_evidence(fn))

    # -- symbol lookup ----------------------------------------------------------------------
    def _module_for(self, dotted: str) -> ModuleInfo | None:
        m = self.modules.get(dotted)
        if m is not None:
            return m
        cands = self._suffix.get(dotted)
        if cands and len(cands) == 1:
            return cands[0]
        return None

    def lookup_qualified(self, q: str, _depth: int = 0) -> FuncInfo | ClassInfo | None:
        """Resolve ``pkg.mod.func`` / ``pkg.mod.Class`` / ``pkg.mod.Class.method`` to a project symbol."""
        if q in self._lookup_cache:
            return self._lookup_cache[q]
        result = self._lookup(q, _depth)
        self._lookup_cache[q] = result
        return result

    def _lookup(self, q: str, depth: int) -> FuncInfo | ClassInfo | None:
        if depth > 4 or not q or q.startswith(UNKNOWN):
            return None
        whole = self._module_for(q)
        if whole is not None and whole.default_export:  # `require("./handler")` is the class the module exports
            return self.lookup_qualified(f"{whole.name}.{whole.default_export}", depth + 1)
        parts = q.split(".")
        for i in range(len(parts) - 1, 0, -1):
            m = self._module_for(".".join(parts[:i]))
            if m is None:
                continue
            rest = ".".join(parts[i:])
            fn = m.functions.get(rest)
            if fn is not None and "<locals>" not in rest:
                return fn
            ci = m.classes.get(rest)
            if ci is not None:
                return ci
            head = rest.split(".")[0]
            if head in m.imports and m.imports[head] != q:  # re-export through __init__
                forwarded = m.imports[head] + rest[len(head):]
                got = self.lookup_qualified(forwarded, depth + 1)
                if got is not None:
                    return got
            if "." in rest:  # Class.method on a class defined in that module
                cname, _, mname = rest.rpartition(".")
                ci = m.classes.get(cname)
                if ci is not None:
                    return self.find_method(ci, mname)
        return None

    def find_method(self, ci: ClassInfo, name: str, _seen: set[str] | None = None) -> FuncInfo | None:
        seen = _seen or set()
        if ci.key in seen:
            return None
        seen.add(ci.key)
        m = ci.methods.get(name)
        if m is not None:
            return m
        for b in ci.bases:
            base = self.lookup_qualified(b) if "." in b else ci.module.classes.get(b)
            if isinstance(base, ClassInfo):
                got = self.find_method(base, name, seen)
                if got is not None:
                    return got
        return None

    def class_for_type(self, type_name: str | None) -> ClassInfo | None:
        if not type_name or not type_name.startswith("@"):
            return None
        mod, _, qual = type_name[1:].partition(":")
        m = self.modules.get(mod)
        return m.classes.get(qual) if m else None

    # -- types ----------------------------------------------------------------------------------
    def qualifier(self, fn: FuncInfo) -> Qualifier:
        q = self._qualifiers.get(fn.key)
        if q is None:
            q = Qualifier(self, fn)
            self._qualifiers[fn.key] = q
        return q

    def known_types(self, spec: TaintSpec) -> frozenset[str]:
        cached = self._known_types.get(id(spec))
        if cached is None:
            cached = self._known_types[id(spec)] = frozenset(spec.types.values())
        return cached

    def module_types(self, module: ModuleInfo) -> dict[str, str]:
        cached = self._module_types.get(module.name)
        if cached is not None:
            return cached
        out: dict[str, str] = {}
        self._module_types[module.name] = out  # break recursion
        if module.module_func is not None:
            q = Qualifier(self, module.module_func, scan=False)
            conflicts: set[str] = set()
            for stmt in module.tree.body:
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                        and isinstance(stmt.targets[0], ast.Name):
                    t = q.type_of(stmt.value)
                    name = stmt.targets[0].id
                    if t is None or name in conflicts:
                        continue
                    if name in out and out[name] != t:
                        conflicts.add(name)
                        out.pop(name, None)
                    else:
                        out[name] = t
        return out

    def field_type(self, cls: ClassInfo, attr: str) -> str | None:
        """Type of ``self.<attr>``, inferred once per class from all ``self.attr = <expr>`` assignments."""
        table = self._class_field_types.get(cls.key)
        if table is None:
            table = self._class_field_types[cls.key] = {}  # recursion guard: partial table while computing
            conflicts: set[str] = set()
            quals = {name: Qualifier(self, m, scan=False) for name, m in cls.methods.items()}
            for _ in range(2):  # second round resolves fields defined in terms of other fields
                for name, method in cls.methods.items():
                    self_name = method.self_name
                    if self_name is None:
                        continue
                    for node in method.nodes:
                        if type(node) is ast.Assign and len(node.targets) == 1:
                            t = node.targets[0]
                            if type(t) is ast.Attribute and type(t.value) is ast.Name and t.value.id == self_name                                     and t.attr not in conflicts:
                                ty = quals[name].type_of(node.value)
                                if ty is None:
                                    continue
                                if t.attr in table and table[t.attr] != ty:
                                    conflicts.add(t.attr)
                                    table.pop(t.attr, None)
                                else:
                                    table[t.attr] = ty
        return table.get(attr)

    # -- callable aliases ---------------------------------------------------------------------
    def _alias_of(self, name: str, fn: FuncInfo) -> _Alias | None:
        """``name`` is bound exactly once, to a function reference or a ``functools.partial`` of one."""
        owner = _owner_scope(name, fn)
        if owner is not None:
            value = self.qualifier(owner).single_binding(name)
        else:
            m = fn.module
            if name not in m.global_names or name in m.imports or name in m.functions or name in m.classes:
                return None
            value, owner = m.const_values.get(name), m.module_func
        if value is None or owner is None:
            return None
        pre_args: tuple[ast.expr, ...] = ()
        pre_kw: tuple[ast.keyword, ...] = ()
        target = value
        if isinstance(value, ast.Call):
            if self.qualifier(owner).qualify(value.func) != "functools.partial" or not value.args:
                return None
            if owner is not fn or any(isinstance(a, ast.Starred) for a in value.args) \
                    or any(k.arg is None for k in value.keywords):
                return None
            target, pre_args, pre_kw = value.args[0], tuple(value.args[1:]), tuple(value.keywords)
        chain = _chain(target)
        if not chain or chain[0] == name:
            return None
        root = chain[0]
        if owner is fn:
            if self.qualifier(owner).store_count(root) > 1:
                return None  # the receiver is rebound: the alias may not mean the same thing at the call
        elif root in owner.local_names or root in fn.local_names:
            return None
        return _Alias(target, pre_args, pre_kw)

    def follow_aliases(self, func: ast.expr, fn: FuncInfo) -> tuple[ast.expr, tuple[ast.expr, ...], tuple[ast.keyword, ...]]:
        """Callee expression after ``f = os.system`` / ``f = partial(g, a)`` indirections (a few hops at most)."""
        pre_args: tuple[ast.expr, ...] = ()
        pre_kw: tuple[ast.keyword, ...] = ()
        for _ in range(_MAX_ALIAS_HOPS):
            if not isinstance(func, ast.Name):
                break
            alias = self._alias_of(func.id, fn)
            if alias is None:
                break
            func, pre_args, pre_kw = alias.target, alias.pre_args + pre_args, alias.pre_kw + pre_kw
        return func, pre_args, pre_kw

    def expand_call(self, node: ast.Call, fn: FuncInfo) -> ast.Call:
        """The call with callable aliases substituted, so sources, sinks and summaries see the real callee."""
        if not isinstance(node.func, ast.Name):
            return node
        cached = self._expanded.get(id(node))
        if cached is not None:
            return cached[1]
        func, pre_args, pre_kw = self.follow_aliases(node.func, fn)
        out = node
        if func is not node.func:
            out = ast.Call(func=func, args=[*pre_args, *node.args], keywords=[*pre_kw, *node.keywords])
            ast.copy_location(out, node)
        self._expanded[id(node)] = (node, out)  # keeps `node` alive so its id cannot be reused
        return out

    def _resolve_local_callable(self, name: str, fn: FuncInfo) -> Resolved | None:
        """``runner = make_runner(...)`` where ``make_runner`` returns one of its nested functions."""
        owner = _owner_scope(name, fn)
        if owner is None or (owner.key, name) in self._resolving:
            return None
        value = self.qualifier(owner).single_binding(name)
        if not isinstance(value, ast.Call):
            return None
        self._resolving.add((owner.key, name))
        try:
            factory = self.resolve_call(value.func, owner)
        finally:
            self._resolving.discard((owner.key, name))
        if factory is None or factory.ctor:
            return None
        closure = _returned_closure(factory.callee)
        return Resolved(closure, False) if closure is not None else None

    # -- call resolution --------------------------------------------------------------------
    def resolve_call(self, func: ast.expr, fn: FuncInfo) -> Resolved | None:
        func, _, _ = self.follow_aliases(func, fn)
        q = self.qualifier(fn)
        m = fn.module
        if isinstance(func, ast.Name):
            name = func.id
            scope: FuncInfo | None = fn
            while scope is not None:
                child = scope.children.get(name)
                if child is not None:
                    return Resolved(child, False)
                scope = scope.parent
            if name in fn.local_names and name not in m.imports:
                return self._resolve_local_callable(name, fn)
            target: FuncInfo | ClassInfo | None = m.functions.get(name) or m.classes.get(name)
            if target is None and name in m.imports:
                target = self.lookup_qualified(m.imports[name])
            return self._as_resolved(target, bound=False)
        if isinstance(func, ast.Attribute):
            base = func.value
            # super().method()
            if isinstance(base, ast.Call) and isinstance(base.func, ast.Name) and base.func.id == "super" \
                    and fn.cls is not None:
                for b in fn.cls.bases:
                    bc = self.lookup_qualified(b) if "." in b else fn.module.classes.get(b)
                    if isinstance(bc, ClassInfo):
                        meth = self.find_method(bc, func.attr)
                        if meth is not None:
                            return Resolved(meth, True)
                return None
            # self.method() / cls.method()
            if isinstance(base, ast.Name) and fn.cls is not None and base.id in {"self", "cls"} \
                    and base.id in fn.local_names:
                meth = self.find_method(fn.cls, func.attr)
                if meth is not None:
                    return Resolved(meth, True)
            # typed receiver: obj = Foo(); obj.method()
            ty = q.type_of(base)
            cls = self.class_for_type(ty)
            if cls is not None:
                meth = self.find_method(cls, func.attr)
                if meth is not None:
                    return Resolved(meth, True)
            qn = q.qualify(func)
            if not qn.startswith(UNKNOWN):
                target = self.lookup_qualified(qn)
                return self._as_resolved(target, bound=False)  # module.func() / Class.method(obj, ...)
        return None

    def _as_resolved(self, target: FuncInfo | ClassInfo | None, bound: bool) -> Resolved | None:
        if isinstance(target, FuncInfo):
            return Resolved(target, bound)
        if isinstance(target, ClassInfo):
            init = self.find_method(target, "__init__")
            if init is not None:
                return Resolved(init, True, ctor=True)
        return None


class Qualifier:
    """Qualified-name and light type inference for one function scope (flow-insensitive)."""

    def __init__(self, project: Project, fn: FuncInfo, scan: bool = True) -> None:
        self.p = project
        self.fn = fn
        self.m = fn.module
        self.spec = project.spec.for_language(self.m.language)
        self.var_types: dict[str, str] = {}
        self._conflicts: set[str] = set()
        self._bindings: tuple[dict[str, int], dict[str, ast.expr]] | None = None
        self._init_params()
        if scan:
            self._scan_assignments()

    # -- helpers --------------------------------------------------------------------------------
    def _is_local(self, name: str) -> bool:
        scope: FuncInfo | None = self.fn
        while scope is not None:
            if name in scope.local_names:
                return True
            scope = scope.parent
        return False

    def _init_params(self) -> None:
        hs = self.spec.handlers
        fn = self.fn
        is_django = self.m.uses_framework("django")
        is_drf = self.m.uses_framework("rest_framework")
        for p in fn.params:
            ann = p.annotation
            if ann is not None:
                for anns in hs.request_annotations.values():
                    if ann in anns:
                        self.var_types[p.name] = ann
                        break
                else:
                    target = self.p.lookup_qualified(ann) or self.m.classes.get(ann)  # `ann` may be a class of this module
                    if isinstance(target, ClassInfo):
                        self.var_types[p.name] = "@" + target.key
                    elif ann in self.p.known_types(self.spec):  # a library class named by the annotation (`db: Pool`)
                        self.var_types[p.name] = ann
                if p.name in self.var_types:
                    continue
            if p.name == "request" and p.index <= 1 and (is_django or is_drf):
                self.var_types[p.name] = _DRF_REQUEST if (is_drf and not is_django) else _DJANGO_REQUEST
        if fn.cls is not None and fn.self_name:
            self.var_types[fn.self_name] = "@" + fn.cls.key
        if fn.handler is not None and fn.handler.request_params:
            self.var_types.update(request_types(fn))  # Express: req -> express.Request, res -> express.Response

    def _scan_assignments(self) -> None:
        assigns = [n for n in self.fn.nodes if type(n) in _BINDING_NODES]
        if not assigns:
            return
        for _ in range(2):
            for node in assigns:
                t = type(node)
                if t is ast.Assign:
                    if len(node.targets) == 1:
                        self._record(node.targets[0], node.value)
                elif t is ast.AnnAssign:
                    if node.value is not None:
                        self._record(node.target, node.value)
                else:
                    for item in node.items:
                        if item.optional_vars is not None:
                            self._record(item.optional_vars, item.context_expr)

    def _record(self, target: ast.expr, value: ast.expr) -> None:
        if not isinstance(target, ast.Name):
            return
        t = self.type_of(value)
        name = target.id
        if t is None:
            # reassignment to something untyped invalidates a previous guess
            if name in self.var_types and name not in self._param_names():
                self._conflicts.add(name)
                self.var_types.pop(name, None)
            return
        if name in self._conflicts:
            return
        if name in self.var_types and self.var_types[name] != t:
            self._conflicts.add(name)
            self.var_types.pop(name, None)
        else:
            self.var_types[name] = t

    def _param_names(self) -> set[str]:
        return {p.name for p in self.fn.params}

    def _binding_table(self) -> tuple[dict[str, int], dict[str, ast.expr]]:
        if self._bindings is None:
            stores: dict[str, int] = {p.name: 1 for p in self.fn.params}
            values: dict[str, ast.expr] = {}
            for n in self.fn.nodes:
                t = type(n)
                if t is ast.Name:
                    if not isinstance(n.ctx, ast.Load):
                        stores[n.id] = stores.get(n.id, 0) + 1
                elif t is ast.Assign:
                    if len(n.targets) == 1 and type(n.targets[0]) is ast.Name:
                        values[n.targets[0].id] = n.value
                elif t is ast.FunctionDef or t is ast.AsyncFunctionDef or t is ast.ClassDef:
                    stores[n.name] = stores.get(n.name, 0) + 1
            self._bindings = (stores, values)
        return self._bindings

    def store_count(self, name: str) -> int:
        """How many times ``name`` is bound in this scope (parameters and definitions included)."""
        return self._binding_table()[0].get(name, 0)

    def single_binding(self, name: str) -> ast.expr | None:
        """The value ``name`` is assigned, when this scope binds it exactly once with a plain assignment."""
        stores, values = self._binding_table()
        return values.get(name) if stores.get(name) == 1 else None

    # -- public API ---------------------------------------------------------------------------
    def type_of(self, node: ast.expr) -> str | None:
        if isinstance(node, ast.Name):
            t = self.var_types.get(node.id)
            if t is not None:
                return t
            if node.id in self._conflicts:
                return None
            if node.id not in self.fn.local_names:  # a variable of an enclosing function (`service` in a route handler)
                scope = self.fn.parent
                while scope is not None:
                    if node.id in scope.local_names:
                        return self.p.qualifier(scope).type_of(node)
                    scope = scope.parent
            if not self._is_local(node.id):
                mt = self.p.module_types(self.m).get(node.id)
                if mt:
                    return mt
                imp = self.m.imports.get(node.id)
                if imp and imp in self.spec.types:
                    return self.spec.types[imp]
            return None
        if isinstance(node, ast.Call):
            q = self.qualify(node.func)
            t = self.spec.types.get(q)
            if t:
                return t
            if isinstance(node.func, ast.Attribute):
                rt = self.type_of(node.func.value)
                if rt == STATEMENT_TYPE and node.func.attr in self.spec.query_builder_methods:
                    return STATEMENT_TYPE
                if rt:
                    t = self.spec.types.get(f"{rt}.{node.func.attr}")
                    if t:
                        return t
            if not q.startswith(UNKNOWN):
                target = self.p.lookup_qualified(q)
                if isinstance(target, ClassInfo):
                    return "@" + target.key
            if isinstance(node.func, ast.Name) and node.func.id in self.fn.module.classes:
                return "@" + self.fn.module.classes[node.func.id].key
            return None
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == self.fn.self_name and self.fn.cls:
                ft = self.p.field_type(self.fn.cls, node.attr)
                if ft:
                    return ft
            base = self.type_of(node.value)
            if base:
                if base.startswith("@"):
                    cls = self.p.class_for_type(base)
                    if cls is not None:
                        return self.p.field_type(cls, node.attr)
                    return None
                return self.spec.types.get(f"{base}.{node.attr}")
            q = self.qualify(node)
            return self.spec.types.get(q)
        if isinstance(node, ast.Subscript):
            return self.spec.types.get(self.qualify(node.value) + "[]")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            lt = self.type_of(node.left)
            return lt if lt == "pathlib.Path" else None
        if isinstance(node, ast.Await):
            return self.type_of(node.value)
        return None

    def qualify(self, node: ast.expr) -> str:
        """Best-effort qualified name; unresolvable receivers are rendered as ``?``."""
        if isinstance(node, ast.Name):
            t = self.var_types.get(node.id)
            if t is not None:
                return t
            if self._is_local(node.id):
                return UNKNOWN
            mt = self.p.module_types(self.m).get(node.id) if node.id in self.m.global_names else None
            if mt:
                return mt
            imp = self.m.imports.get(node.id)
            if imp is not None:
                return imp
            if node.id in self.m.global_names:
                return UNKNOWN
            return node.id
        if isinstance(node, ast.Attribute):
            base_t = self.type_of(node.value) if not isinstance(node.value, ast.Name) else None
            if base_t:
                return f"{base_t}.{node.attr}"
            return f"{self.qualify(node.value)}.{node.attr}"
        if isinstance(node, ast.Call):
            t = self.type_of(node)
            return t if t else UNKNOWN
        if isinstance(node, ast.Subscript):
            return UNKNOWN
        if isinstance(node, ast.Await):
            return self.qualify(node.value)
        return UNKNOWN

    def chain_key(self, node: ast.expr) -> str | None:
        """Variable-path key (``a``, ``a.b``) for state lookup, or None if not a plain path."""
        parts = _chain(node)
        return ".".join(parts) if parts else None
