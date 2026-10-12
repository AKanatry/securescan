"""Per-module symbol tables: imports, functions, classes and HTTP-handler detection."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from securescan.rules.spec import TaintSpec

_PATH_PARAM_RE = re.compile(r"<(?:(\w+)(?:\([^>]*\))?:)?(\w+)>|\{(\w+)(?::\w+)?\}")
_SAFE_CONVERTERS = frozenset({"int", "float", "uuid", "bool"})
_FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(slots=True)
class ParamInfo:
    name: str
    index: int
    kind: str  # pos | vararg | kwonly | kwarg
    annotation: str | None = None  # qualified name of a simple annotation


@dataclass(slots=True)
class HandlerInfo:
    kind: str  # flask | fastapi | django | drf | tornado | generic
    path_params: dict[str, str | None] = field(default_factory=dict)  # name -> converter
    returns_html: bool = False  # return values are rendered as text/html (Flask)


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
    local_names: set[str] = field(default_factory=set)
    is_module_body: bool = False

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
    module_func: FuncInfo | None = None

    def line_text(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].rstrip()
        return ""

    def uses_framework(self, prefix: str) -> bool:
        return any(m == prefix or m.startswith(prefix + ".") for m in self.imported_modules)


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


def collect_imports(module: ModuleInfo) -> None:
    for node in ast.walk(module.tree):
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


def _params(node: ast.FunctionDef | ast.AsyncFunctionDef, module: ModuleInfo) -> list[ParamInfo]:
    a = node.args
    out: list[ParamInfo] = []
    for arg in [*a.posonlyargs, *a.args]:
        out.append(ParamInfo(arg.arg, len(out), "pos", _annotation_name(arg.annotation, module)))
    if a.vararg:
        out.append(ParamInfo(a.vararg.arg, len(out), "vararg", None))
    for arg in a.kwonlyargs:
        out.append(ParamInfo(arg.arg, len(out), "kwonly", _annotation_name(arg.annotation, module)))
    if a.kwarg:
        out.append(ParamInfo(a.kwarg.arg, len(out), "kwarg", None))
    return out


def _local_names(body: list[ast.stmt], params: list[ParamInfo]) -> set[str]:
    names = {p.name for p in params}
    stack: list[ast.AST] = list(body)
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store | ast.Del):
            names.add(n.id)
        elif isinstance(n, (*_FUNC_TYPES, ast.ClassDef)):
            names.add(n.name)
            for d in n.decorator_list:
                stack.append(d)
            continue  # nested scope
        elif isinstance(n, ast.Lambda | ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp):
            if isinstance(n, ast.Lambda):
                continue
            # comprehension targets are local to the comprehension but harmless to include
        elif isinstance(n, ast.ExceptHandler) and n.name:
            names.add(n.name)
        # imports (even function-local ones) are resolved through the module-wide import table
        stack.extend(ast.iter_child_nodes(n))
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


def _detect_function_handler(fn: FuncInfo, spec: TaintSpec) -> HandlerInfo | None:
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
            info = HandlerInfo(kind=kind if kind != "generic" else "flask")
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
                return HandlerInfo(kind="fastapi" if fw == "starlette" else "aiohttp")
    return None


class _Collector(ast.NodeVisitor):
    """Walks a module and registers every function / class / method."""

    def __init__(self, module: ModuleInfo, spec: TaintSpec) -> None:
        self.m = module
        self.spec = spec
        self.func_stack: list[FuncInfo] = []
        self.class_stack: list[ClassInfo] = []

    def _qual(self, name: str) -> str:
        if self.func_stack:
            return f"{self.func_stack[-1].qual}.<locals>.{name}"
        if self.class_stack:
            return f"{self.class_stack[-1].qual}.{name}"
        return name

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        qual = self._qual(node.name)
        bases = [b for b in (_decorator_name(x, self.m) for x in node.bases) if b]
        ci = ClassInfo(f"{self.m.name}:{qual}", qual, node.name, node, self.m, bases)
        self.m.classes[qual] = ci
        # decorators / bases are evaluated in the enclosing scope; the body is the class scope
        self.class_stack.append(ci)
        saved, self.func_stack = self.func_stack, []
        for stmt in node.body:
            self.visit(stmt)
        self.func_stack = saved
        self.class_stack.pop()

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        qual = self._qual(node.name)
        cls = self.class_stack[-1] if self.class_stack and not self.func_stack else None
        params = _params(node, self.m)
        fn = FuncInfo(
            key=f"{self.m.name}:{qual}", qual=qual, name=node.name, node=node, module=self.m, cls=cls,
            params=params, body=node.body, parent=self.func_stack[-1] if self.func_stack else None,
            decorators=[d for d in (_decorator_name(x, self.m) for x in node.decorator_list) if d]
            + [x.id for x in node.decorator_list if isinstance(x, ast.Name)],
        )
        fn.local_names = _local_names(node.body, params)
        fn.handler = _detect_function_handler(fn, self.spec)
        self.m.functions[qual] = fn
        self.m.all_funcs.append(fn)
        if fn.parent is not None:
            fn.parent.children[node.name] = fn
        if cls is not None:
            cls.methods[node.name] = fn
        self.func_stack.append(fn)
        for stmt in node.body:
            self.visit(stmt)
        self.func_stack.pop()

    visit_FunctionDef = _visit_func
    visit_AsyncFunctionDef = _visit_func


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
    _Collector(module, spec).visit(module.tree)
    body_fn = FuncInfo(
        key=f"{module.name}:<module>", qual="<module>", name="<module>", node=None, module=module,
        cls=None, params=[], body=module.tree.body, is_module_body=True,
    )
    body_fn.local_names = set()
    module.module_func = body_fn
    module.all_funcs.append(body_fn)
