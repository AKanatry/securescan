"""Per-module symbol tables: imports, functions, classes and HTTP-handler detection."""

from __future__ import annotations

import ast
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, cast

from securescan.rules.spec import TaintSpec

_PATH_PARAM_RE = re.compile(r"<(?:(\w+)(?:\([^>]*\))?:)?(\w+)>|\{(\w+)(?::\w+)?\}")
_SAFE_CONVERTERS = frozenset({"int", "float", "uuid", "bool"})
_FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)
_FIELD_CACHE: dict[type, tuple[str, ...]] = {}


def scope_nodes(body: list[ast.stmt]) -> list[Any]:
    """Every node of one lexical scope, computed with a single fast traversal.

    Nested function bodies and lambdas are *not* entered (they are separate scopes) but their
    decorators and default values, which execute in the enclosing scope, are. Class bodies are entered.
    """
    out: list[Any] = []
    append = out.append
    stack: list[Any] = list(body)
    pop, push = stack.pop, stack.append
    func_t, afunc_t, lambda_t, ast_t = ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.AST
    cache = _FIELD_CACHE
    while stack:
        n = pop()
        append(n)
        t = type(n)
        if t is func_t or t is afunc_t:
            stack.extend(n.decorator_list)
            stack.extend(n.args.defaults)
            stack.extend(d for d in n.args.kw_defaults if d is not None)
            continue
        if t is lambda_t:
            continue
        fields = cache.get(t)
        if fields is None:
            fields = cache[t] = tuple(f for f in t._fields if f not in {"ctx", "op", "ops", "type_comment"})
        for f in fields:
            v = getattr(n, f, None)
            if v is None:
                continue
            if v.__class__ is list:
                for x in v:
                    if isinstance(x, ast_t):
                        push(x)
            elif isinstance(v, ast_t):
                push(v)
    return out


@dataclass(slots=True)
class ParamInfo:
    name: str
    index: int
    kind: str  # pos | vararg | kwonly | kwarg
    annotation: str | None = None  # qualified name of a simple annotation
    injected: bool = False  # supplied by a dependency-injection framework (FastAPI Depends), not by the client


@dataclass(slots=True)
class HandlerInfo:
    kind: str  # flask | fastapi | django | drf | tornado | generic
    path_params: dict[str, str | None] = field(default_factory=dict)  # name -> converter
    returns_html: bool = False  # return values are rendered as text/html (Flask)
    route: str | None = None  # URL path pattern when it is declared in code or in an OpenAPI spec
    methods: list[str] = field(default_factory=list)  # HTTP methods ("GET", "POST", ...)
    auth: str = ""  # evidence that the handler enforces authentication ("@login_required", "calls token_validator()"...)
    # False when the only evidence is a ``Request`` parameter: such a function may be a route, a dependency or a plain
    # helper, so only the request object is a source and its other parameters are not assumed to be HTTP input
    certain: bool = True
    # JavaScript routes: indexes of the parameters that carry attacker input (the request object, ``@Query()`` ...); empty
    # for Python, where every parameter of a decorated route is input
    request_params: tuple[int, ...] = ()
    # JavaScript: not registered anywhere we can see, but shaped like a route handler (``(req, res) => res.send(...)``);
    # its findings are one level less confident
    inferred: bool = False


@dataclass(slots=True, eq=False)
class FuncInfo:
    key: str  # "module:Class.method" / "module:<module>"
    qual: str  # "Class.method"
    name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef | None
    module: ModuleInfo
    cls: ClassInfo | None
    params: list[ParamInfo]
    body: list[ast.stmt]
    parent: FuncInfo | None = None
    children: dict[str, FuncInfo] = field(default_factory=dict)
    handler: HandlerInfo | None = None
    decorators: list[str] = field(default_factory=list)  # qualified decorator names
    is_module_body: bool = False
    _nodes: list[Any] | None = None
    _locals: set[str] | None = None

    @property
    def nodes(self) -> list[Any]:
        """All nodes of this function's scope (computed once, shared by every analysis pass)."""
        if self._nodes is None:
            self._nodes = scope_nodes(self.body)
        return self._nodes

    @property
    def local_names(self) -> set[str]:
        if self._locals is None:
            self._locals = set() if self.is_module_body else _local_names(self.nodes, self.params)
        return self._locals

    @property
    def self_name(self) -> str | None:
        if self.cls is not None and self.params and self.params[0].kind == "pos" and not self.is_static:
            return self.params[0].name
        return None

    @property
    def is_static(self) -> bool:
        return "staticmethod" in self.decorators

    @property
    def line(self) -> int:
        return self.node.lineno if self.node is not None else 1


@dataclass(slots=True, eq=False)
class ClassInfo:
    key: str  # "module:Class"
    qual: str
    name: str
    node: ast.ClassDef
    module: ModuleInfo
    bases: list[str]  # qualified base names
    methods: dict[str, FuncInfo] = field(default_factory=dict)
    handler_base: bool = False


@dataclass(slots=True, eq=False)
class ModuleInfo:
    name: str  # dotted module name
    path: str  # posix path relative to scan root
    tree: ast.Module
    lines: list[str]
    is_package_init: bool = False
    imports: dict[str, str] = field(default_factory=dict)
    imported_modules: set[str] = field(default_factory=set)
    functions: dict[str, FuncInfo] = field(default_factory=dict)  # by local qual name
    classes: dict[str, ClassInfo] = field(default_factory=dict)
    all_funcs: list[FuncInfo] = field(default_factory=list)
    global_names: set[str] = field(default_factory=set)
    const_values: dict[str, ast.expr] = field(default_factory=dict)  # names assigned exactly once at top level
    key_counts: dict[str, int] = field(default_factory=dict)  # disambiguates redefined functions
    module_func: FuncInfo | None = None
    language: str = "python"  # python | javascript (TypeScript is lowered to the same form)
    default_export: str | None = None  # JavaScript: the name ``module.exports = Name`` / ``export default Name`` exposes
    _framework_cache: dict[str, bool] = field(default_factory=dict, repr=False)

    def line_text(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].rstrip()
        return ""

    def uses_framework(self, prefix: str) -> bool:
        known = self._framework_cache.get(prefix)
        if known is None:  # imports are collected before anything asks, and never change afterwards
            known = self._framework_cache[prefix] = any(
                m == prefix or m.startswith(prefix + ".") for m in self.imported_modules)
        return known


# ----------------------------------------------------------------------------------------------
def _resolve_relative(module: ModuleInfo, level: int, target: str | None) -> str:
    parts = module.name.split(".") if module.name else []
    pkg = parts if module.is_package_init else parts[:-1]
    if level > 1:
        pkg = pkg[: len(pkg) - (level - 1)] if len(pkg) >= level - 1 else []
    base = ".".join(pkg)
    if target:
        return f"{base}.{target}" if base else target
    return base


def _statements(body: list[ast.stmt]):
    """Every statement of a module, nested ones included, in the order ``ast.walk`` would reach them.

    Imports are statements, so walking statements only skips the (much larger) expression trees.
    """
    queue: deque[Any] = deque(body)
    while queue:
        stmt = queue.popleft()
        yield stmt
        if type(stmt) in {ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef}:
            queue.extend(stmt.body)
        else:
            for sub in _child_stmt_lists(stmt):
                queue.extend(sub)


def collect_imports(module: ModuleInfo) -> None:
    for node in _statements(module.tree.body):
        if isinstance(node, ast.Import):
            for a in node.names:
                module.imported_modules.add(a.name)
                if a.asname:
                    module.imports[a.asname] = a.name
                else:
                    top = a.name.split(".")[0]
                    module.imports.setdefault(top, top)
        elif isinstance(node, ast.ImportFrom):
            base = _resolve_relative(module, node.level, node.module) if node.level else (node.module or "")
            if base:
                module.imported_modules.add(base)
            for a in node.names:
                if a.name == "*":
                    continue
                full = f"{base}.{a.name}" if base else a.name
                module.imports[a.asname or a.name] = full
                module.imported_modules.add(full)


def _annotation_name(ann: ast.expr | None, module: ModuleInfo) -> str | None:
    """Qualified name for a simple annotation (``int``, ``Request``, ``Optional[int]`` -> int)."""
    if ann is None:
        return None
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        try:
            ann = ast.parse(ann.value, mode="eval").body
        except SyntaxError:
            return None
    if isinstance(ann, ast.Subscript):
        outer = _annotation_name(ann.value, module)
        if outer and outer.split(".")[-1] in {"Optional", "Annotated", "Union"}:
            inner = ann.slice
            if isinstance(inner, ast.Tuple) and inner.elts:
                inner = inner.elts[0]
            return _annotation_name(inner, module)
        return outer
    chain = _chain(ann)
    if chain is None:
        return None
    head = chain[0]
    base = module.imports.get(head, head)
    return ".".join([base, *chain[1:]])


def _chain(node: ast.AST) -> list[str] | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        parts.reverse()
        return parts
    return None


_INJECTORS = frozenset({"Depends", "Security", "Provide", "Inject"})


def _is_injection(node: ast.expr | None) -> bool:
    """``= Depends(get_db)`` style defaults and ``Annotated[T, Depends(...)]`` metadata."""
    if isinstance(node, ast.Call):
        chain = _chain(node.func)
        return chain is not None and chain[-1] in _INJECTORS
    if isinstance(node, ast.Subscript):
        inner = node.slice
        elts = inner.elts if isinstance(inner, ast.Tuple) else [inner]
        return any(_is_injection(e) for e in elts[1:])
    return False


def _params(node: ast.FunctionDef | ast.AsyncFunctionDef, module: ModuleInfo) -> list[ParamInfo]:
    a = node.args
    out: list[ParamInfo] = []
    positional = [*a.posonlyargs, *a.args]
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
    for arg, default in zip(positional, defaults, strict=True):
        p = ParamInfo(arg.arg, len(out), "pos", _annotation_name(arg.annotation, module))
        p.injected = _is_injection(default) or _is_injection(arg.annotation)
        out.append(p)
    if a.vararg:
        out.append(ParamInfo(a.vararg.arg, len(out), "vararg", None))
    for arg, default in zip(a.kwonlyargs, a.kw_defaults, strict=True):
        p = ParamInfo(arg.arg, len(out), "kwonly", _annotation_name(arg.annotation, module))
        p.injected = _is_injection(default) or _is_injection(arg.annotation)
        out.append(p)
    if a.kwarg:
        out.append(ParamInfo(a.kwarg.arg, len(out), "kwarg", None))
    return out


def _local_names(nodes: list[Any], params: list[ParamInfo]) -> set[str]:
    names = {p.name for p in params}
    for n in nodes:
        t = type(n)
        if t is ast.Name:
            if not isinstance(n.ctx, ast.Load):
                names.add(n.id)
        elif t is ast.FunctionDef or t is ast.AsyncFunctionDef or t is ast.ClassDef or (t is ast.ExceptHandler and n.name):
            names.add(n.name)
        # imports (even function-local ones) are resolved through the module-wide import table
    return names


def _decorator_name(dec: ast.expr, module: ModuleInfo) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    chain = _chain(target)
    if chain is None:
        return ""
    head = module.imports.get(chain[0], chain[0])
    return ".".join([head, *chain[1:]])


def _framework_kind(module: ModuleInfo) -> str:
    if module.uses_framework("fastapi") or module.uses_framework("starlette"):
        return "fastapi"
    if module.uses_framework("flask") or module.uses_framework("flask_restful"):
        return "flask"
    if module.uses_framework("rest_framework"):
        return "drf"
    if module.uses_framework("django"):
        return "django"
    if module.uses_framework("tornado"):
        return "tornado"
    if module.uses_framework("aiohttp"):
        return "aiohttp"
    return "generic"


_AUTH_HINTS = ("login_required", "permission_required", "jwt_required", "auth_required", "requires_auth",
               "authenticated", "admin_required", "user_passes_test", "token_required", "roles_required",
               "permission_classes", "has_permission")
_AUTH_PARAM_HINTS = ("user", "token", "auth", "principal", "credentials", "session")
_VERB_ATTRS = {"get", "post", "put", "delete", "patch", "head", "options"}


_AUTH_CALL_HINTS = ("token_validator", "validate_token", "verify_token", "verify_jwt", "decode_token", "check_auth",
                    "authenticate", "require_auth", "login_required", "jwt_required", "check_permission", "has_perm",
                    "get_current_user", "verify_password_token")
_AUTH_ATTRS = frozenset({"is_authenticated", "is_staff", "is_superuser"})
_DENY_CALLS = frozenset({"abort", "HTTPException", "PermissionDenied", "Forbidden", "Unauthorized"})
_DENY_STATUS = frozenset({401, 403})


def _auth_evidence(fn: FuncInfo) -> str:
    """Why the handler looks authenticated ("" when there is no evidence, which means *unknown*, not *public*).

    Recognised: a decorator such as ``@login_required``, an injected ``current_user`` dependency, and checks inside the
    handler body (a call to ``token_validator(...)``/``verify_jwt(...)``, ``request.user.is_authenticated``, or
    ``abort(401)``/``HTTPException(status_code=403)``). Middleware and ``before_request`` hooks are not modelled.
    """
    node = fn.node
    if node is None:
        return ""
    for dec in node.decorator_list:
        chain = _chain(dec.func if isinstance(dec, ast.Call) else dec)
        if chain and any(h in chain[-1].lower() for h in _AUTH_HINTS):
            return f"@{chain[-1]}"
    for p in fn.params:
        if p.injected and any(h in p.name.lower() for h in _AUTH_PARAM_HINTS):
            return f"dependency `{p.name}`"
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            chain = _chain(sub.func)
            callee = chain[-1] if chain else ""
            if callee and any(h in callee.lower() for h in _AUTH_CALL_HINTS):
                return f"calls {callee}()"
            if callee in _DENY_CALLS and _denies(sub):
                return f"rejects with {callee}()"
        elif isinstance(sub, ast.Attribute) and sub.attr in _AUTH_ATTRS:
            return f"checks {sub.attr}"
    return ""


def _denies(call: ast.Call) -> bool:
    """``abort(401)`` / ``HTTPException(status_code=403)`` style rejections."""
    values = [*call.args[:1], *(kw.value for kw in call.keywords if kw.arg in {"status_code", "status", "code"})]
    return any(isinstance(v, ast.Constant) and v.value in _DENY_STATUS for v in values)


def _decorator_methods(node: ast.FunctionDef | ast.AsyncFunctionDef, attr: str) -> list[str]:
    if attr in _VERB_ATTRS:
        return [attr.upper()]
    if attr == "websocket":
        return ["WS"]
    for dec in node.decorator_list:
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg == "methods" and isinstance(kw.value, ast.List | ast.Tuple):
                    return [str(e.value).upper() for e in kw.value.elts if isinstance(e, ast.Constant)]
    return ["GET"]


def _detect_function_handler(fn: FuncInfo, spec: TaintSpec) -> HandlerInfo | None:
    info = _detect_handler_kind(fn, spec)
    if info is not None:
        info.auth = _auth_evidence(fn)
        if not info.methods and fn.node is not None:
            for dec in fn.node.decorator_list:  # DRF @api_view(["GET", "POST"])
                if isinstance(dec, ast.Call) and dec.args and isinstance(dec.args[0], ast.List):
                    info.methods = [str(e.value).upper() for e in dec.args[0].elts if isinstance(e, ast.Constant)]
    return info


def _detect_handler_kind(fn: FuncInfo, spec: TaintSpec) -> HandlerInfo | None:
    module = fn.module
    hs = spec.handlers
    node = fn.node
    if node is None:
        return None
    kind = _framework_kind(module)
    # @app.route("/x/<int:id>") / @router.get("/x/{id}")
    for dec in node.decorator_list:
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) \
                and dec.func.attr in hs.route_decorator_attrs:
            path = None
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                path = dec.args[0].value
            elif dec.args and isinstance(dec.args[0], ast.JoinedStr):
                path = ""
            else:
                for kw in dec.keywords:
                    if kw.arg in {"rule", "path"} and isinstance(kw.value, ast.Constant):
                        path = str(kw.value.value)
            if path is None:
                continue
            info = HandlerInfo(kind=kind if kind != "generic" else "flask", route=path or None,
                               methods=_decorator_methods(node, dec.func.attr))
            for m in _PATH_PARAM_RE.finditer(path):
                conv = m.group(1)
                name = m.group(2) or m.group(3)
                info.path_params[name] = conv
            info.returns_html = info.kind == "flask" and module.uses_framework("flask")
            return info
    for d in fn.decorators:
        if d in hs.decorators:
            return HandlerInfo(kind="drf" if d.startswith("rest_framework") else "django")
    # Django convention: view(request, ...)
    if fn.cls is None and fn.parent is None and fn.params and kind in {"django", "drf"}:
        first = fn.params[0]
        ann_ok = first.annotation in hs.request_annotations.get("django", frozenset()) | \
            hs.request_annotations.get("rest_framework", frozenset())
        if first.name == "request" or ann_ok:
            return HandlerInfo(kind=kind)
    # annotation-based request parameter (FastAPI/Starlette/aiohttp)
    for p in fn.params:
        for fw, anns in hs.request_annotations.items():
            if p.annotation in anns and fw in {"starlette", "aiohttp"} and fn.cls is None:
                return HandlerInfo(kind="fastapi" if fw == "starlette" else "aiohttp", certain=False)
    return None


def _child_stmt_lists(stmt: Any):
    """Statement lists nested directly in a compound statement (never descends into expressions)."""
    t = type(stmt)
    if t in {ast.If, ast.For, ast.AsyncFor, ast.While}:
        yield stmt.body
        yield stmt.orelse
    elif t in {ast.With, ast.AsyncWith}:
        yield stmt.body
    elif t is ast.Try or t.__name__ == "TryStar":
        yield stmt.body
        for h in stmt.handlers:
            yield h.body
        yield stmt.orelse
        yield stmt.finalbody
    elif t.__name__ == "Match":
        for case in stmt.cases:
            yield case.body


def _is_named_lambda(stmt: ast.Assign) -> bool:
    return len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) and isinstance(stmt.value, ast.Lambda)


def _lambda_as_function(stmt: ast.Assign) -> ast.FunctionDef:
    """``name = lambda a: expr`` analysed as ``def name(a): return expr`` (same scope, same parameters).

    The synthetic node is parsed rather than constructed so it stays valid across Python versions' AST fields.
    """
    lam = cast("ast.Lambda", stmt.value)
    fn = cast("ast.FunctionDef", ast.parse("def _():\n    return None").body[0])
    fn.name = cast("ast.Name", stmt.targets[0]).id
    fn.args = lam.args
    ret = ast.Return(value=lam.body)
    ast.copy_location(ret, lam.body)
    fn.body = [ret]
    ast.copy_location(fn, stmt)
    return fn


class _Collector:
    """Registers every function / class / method of a module (statement-level traversal only)."""

    def __init__(self, module: ModuleInfo, spec: TaintSpec) -> None:
        self.m = module
        self.spec = spec.for_language(module.language)

    def run(self) -> None:
        self.walk(self.m.tree.body, None, None)

    def walk(self, body: list[ast.stmt], func: FuncInfo | None, cls: ClassInfo | None) -> None:
        for stmt in body:
            t = type(stmt)
            if t is ast.ClassDef:
                self.visit_class(cast("ast.ClassDef", stmt), func, cls)
            elif t is ast.FunctionDef or t is ast.AsyncFunctionDef:
                self.visit_func(cast("ast.FunctionDef", stmt), func, cls)
            elif t is ast.Assign and cls is None and _is_named_lambda(cast("ast.Assign", stmt)):
                self.visit_func(_lambda_as_function(cast("ast.Assign", stmt)), func, cls)
            else:
                for sub in _child_stmt_lists(stmt):
                    self.walk(sub, func, cls)

    @staticmethod
    def _qual(name: str, func: FuncInfo | None, cls: ClassInfo | None) -> str:
        if func is not None:
            return f"{func.qual}.<locals>.{name}"
        if cls is not None:
            return f"{cls.qual}.{name}"
        return name

    def visit_class(self, node: ast.ClassDef, func: FuncInfo | None, cls: ClassInfo | None) -> None:
        qual = self._qual(node.name, func, cls)
        bases = [b for b in (_decorator_name(x, self.m) for x in node.bases) if b]
        ci = ClassInfo(f"{self.m.name}:{qual}", qual, node.name, node, self.m, bases)
        self.m.classes[qual] = ci
        self.walk(node.body, None, ci)

    def visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef, func: FuncInfo | None,
                   cls: ClassInfo | None) -> None:
        qual = self._qual(node.name, func, cls)
        owner = cls if func is None else None
        params = _params(node, self.m)
        key = f"{self.m.name}:{qual}"
        seen = self.m.key_counts.get(key, 0)
        self.m.key_counts[key] = seen + 1
        if seen:  # the same name defined twice in one scope: keep both analysable
            key = f"{key}#{seen + 1}"
        fn = FuncInfo(
            key=key, qual=qual, name=node.name, node=node, module=self.m, cls=owner,
            params=params, body=node.body, parent=func,
            decorators=[d for d in (_decorator_name(x, self.m) for x in node.decorator_list) if d]
            + [x.id for x in node.decorator_list if isinstance(x, ast.Name)],
        )
        self.m.functions[qual] = fn
        self.m.all_funcs.append(fn)
        if func is not None:
            func.children[node.name] = fn
        if owner is not None:
            owner.methods[node.name] = fn
        self.walk(node.body, fn, None)


def collect_module(module: ModuleInfo, spec: TaintSpec) -> None:
    """Fill ``module`` with imports, functions, classes and a synthetic module-body function."""
    collect_imports(module)
    reassigned: set[str] = set()
    for node in module.tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    if t.id in module.global_names:
                        reassigned.add(t.id)
                    module.global_names.add(t.id)
                    if len(node.targets) == 1:
                        module.const_values[t.id] = node.value
    for name in reassigned:
        module.const_values.pop(name, None)
    _Collector(module, spec).run()
    for fn in module.all_funcs:
        fn.handler = _detect_function_handler(fn, spec)
    body_fn = FuncInfo(
        key=f"{module.name}:<module>", qual="<module>", name="<module>", node=None, module=module,
        cls=None, params=[], body=module.tree.body, is_module_body=True,
    )
    module.module_func = body_fn
    module.all_funcs.append(body_fn)
