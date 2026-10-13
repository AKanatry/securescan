"""Route-handler detection for JavaScript / TypeScript web frameworks.

Python frameworks announce handlers with decorators; Node frameworks *register* functions: ``app.get("/x", handler)``. After
every module is indexed this pass finds those registrations, resolves the function arguments (a local function, an
imported controller method, ``this.method``) and marks them as handlers:

* Express / Fastify / Koa: ``router.get|post|...(path, [middleware...,] handler)``, ``app.use(fn)`` and the
  ``router.route(path).get(fn)`` chain. The *first* parameter is the request (``req`` / ``request`` / ``ctx``); the
  response and ``next`` are not attacker input. Calls on HTTP-client modules (``axios.get("/x", cb)``) are not routes.
* NestJS: methods decorated ``@Get()``, ``@Post()`` ...; the parameters decorated ``@Query()``, ``@Body()``, ``@Param()``,
  ``@Headers()`` ... are the attacker input.

Authentication is reported as *evidence* only (a middleware whose name says so), never as proof that a route is public.
"""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING, Any

from securescan.analysis.scope import FuncInfo, HandlerInfo, ModuleInfo, _chain

if TYPE_CHECKING:
    from securescan.analysis.project import Project

HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "all"})
# modules whose ``.get(url, callback)`` / ``.post(...)`` *make* requests: these are not route registrations
CLIENT_MODULES = frozenset({"axios", "http", "https", "got", "request", "superagent", "node_fetch", "needle", "undici", "ky",
                           "supertest", "chai_http"})
# the framework a module belongs to decides the types given to the request / response parameters
REQUEST_TYPES: dict[str, tuple[str, str | None]] = {
    "express": ("express.Request", "express.Response"),
    "fastify": ("fastify.FastifyRequest", "fastify.FastifyReply"),
    "koa": ("koa.Context", None),
    "hapi": ("hapi.Request", "hapi.ResponseToolkit"),
    "nextjs": ("express.Request", "express.Response"),  # NextApiRequest / NextApiResponse have the same surface
}
_FRAMEWORK_IMPORTS = (("fastify", "fastify"), ("koa", "koa"), ("koa_router", "koa"), ("express", "express"),
                      ("hapi", "hapi"), ("restify", "express"), ("polka", "express"), ("connect", "express"))
_VERBS_UPPER = frozenset(m.upper() for m in ("get", "post", "put", "delete", "patch", "head", "options"))
_NEXT_API = re.compile(r"(^|/)pages/api/")
_NEXT_ROUTE = re.compile(r"(^|/)app/(.+/)?route\.[cm]?[jt]sx?$")
_AUTH_HINTS = ("auth", "passport", "jwt", "login", "session", "guard", "protect", "verifytoken", "requireuser", "ensure",
               "isloggedin", "checktoken", "bearer")
_NEST_PARAMS = frozenset({"Query", "Body", "Param", "Headers", "Req", "Request", "Cookies", "Ip", "UploadedFile",
                          "UploadedFiles", "Session", "HostParam"})
_PATH_PARAM = re.compile(r":(\w+)")


def framework_kind(module: ModuleInfo) -> str:
    for needle, kind in _FRAMEWORK_IMPORTS:
        if any(m == needle or m.startswith(needle + ".") for m in module.imported_modules):
            return kind
    return "express"


def _receiver_kind(project: Project, fn: FuncInfo, receiver: ast.expr, default: str) -> str:
    """The framework of the object routes are registered on: a module may mix several (``Fastify(...)``, ``new Router()``)."""
    base: ast.expr = receiver
    while isinstance(base, ast.Attribute | ast.Call):
        base = base.value if isinstance(base, ast.Attribute) else base.func
    if not isinstance(base, ast.Name):
        return default
    qualifier = project.qualifier(fn)
    bound = qualifier.single_binding(base.id)
    origin = qualifier.qualify(bound.func if isinstance(bound, ast.Call) else bound) if bound is not None else \
        qualifier.qualify(base)
    for needle, kind in _FRAMEWORK_IMPORTS:
        if origin == needle or origin.startswith(needle + "."):
            return kind
    return default


def _first_positional(fn: FuncInfo) -> int | None:
    params = [p for p in fn.params if p.name != fn.self_name and p.kind == "pos"]
    return params[0].index if params else None


def _mark_file_routes(project: Project, module: ModuleInfo) -> None:
    """Entry points that are announced by *where a file lives* or what a function is called, not by a registration call."""
    rel = module.path.replace("\\", "/")
    funcs = module.functions
    if _NEXT_API.search(rel):  # pages/api/users.ts: its default export is the endpoint
        fn = funcs.get(module.default_export or "default") or funcs.get("handler")
        if fn is not None and fn.handler is None and (index := _first_positional(fn)) is not None:
            fn.handler = HandlerInfo(kind="nextjs", route="/" + re.sub(r"\.[cm]?[jt]sx?$", "", rel.split("pages/", 1)[-1]),
                                     request_params=(index,))
    elif _NEXT_ROUTE.search(rel):  # app/users/route.ts: one exported function per HTTP verb
        for verb in _VERBS_UPPER:
            fn = funcs.get(verb)
            if fn is not None and fn.handler is None and (index := _first_positional(fn)) is not None:
                fn.handler = HandlerInfo(kind="nextjs-app", methods=[verb], route="/" + rel.split("app/", 1)[-1].rsplit("/", 1)[0],
                                         request_params=(index,))
    fn = funcs.get("handler")  # AWS Lambda / serverless: exports.handler = async (event, context) => ...
    if fn is not None and fn.handler is None and fn.params and fn.params[0].name in {"event", "evt"} \
            and not fn.is_module_body and fn.cls is None:
        fn.handler = HandlerInfo(kind="lambda", request_params=(fn.params[0].index,))


def _hapi_routes(project: Project, fn: FuncInfo, call: ast.Call) -> None:
    """``server.route({ method, path, handler })`` and ``server.route([{...}, {...}])``."""
    configs = call.args[0] if call.args else None
    items = configs.elts if isinstance(configs, ast.List) else [configs]
    for config in items:
        if not isinstance(config, ast.Dict):
            continue
        entries = {k.value: v for k, v in zip(config.keys, config.values, strict=True)
                   if isinstance(k, ast.Constant) and isinstance(k.value, str)}
        handler = entries.get("handler")
        options = entries.get("options")
        if handler is None and isinstance(options, ast.Dict):
            handler = next((v for k, v in zip(options.keys, options.values, strict=True)
                            if isinstance(k, ast.Constant) and k.value == "handler"), None)
        if handler is None:
            continue
        path, method = entries.get("path"), entries.get("method")
        for _arg, callee in _handler_targets(project, fn, [handler]):
            if callee is None or callee.is_module_body or callee.handler is not None:
                continue
            if (index := _first_positional(callee)) is None:
                continue
            callee.handler = HandlerInfo(
                kind="hapi", route=path.value if isinstance(path, ast.Constant) and isinstance(path.value, str) else None,
                methods=[method.value.upper()] if isinstance(method, ast.Constant) and isinstance(method.value, str) else [],
                path_params={m: None for m in re.findall(r"\{(\w+)", path.value)} if isinstance(path, ast.Constant)
                and isinstance(path.value, str) else {}, request_params=(index,))


def _name_of(node: ast.expr) -> str:
    target = node.func if isinstance(node, ast.Call) else node
    chain = _chain(target)
    return ".".join(chain) if chain else ""


def _function_args(call: ast.Call, only_after_path: bool) -> list[ast.expr]:
    args: list[ast.expr] = []
    items = call.args[1:] if only_after_path else call.args
    for a in items:
        if isinstance(a, ast.List | ast.Tuple):
            args.extend(a.elts)
        else:
            args.append(a)
    return args


def _handler_targets(project: Project, fn: FuncInfo, args: list[ast.expr], depth: int = 0) -> list[tuple[ast.expr, FuncInfo | None]]:
    """The functions a route registration may run, with the expression that named each.

    Beyond a plain reference this follows ``login()`` (a factory: the function it returns) and wrappers such as
    ``asyncHandler(searchProducts())`` or ``wrap(controller.list)``, whose arguments are the real handlers.
    """
    from securescan.analysis.project import _returned_closure

    out: list[tuple[ast.expr, FuncInfo | None]] = []
    for arg in args:
        resolved = project.resolve_call(arg, fn)
        callee = resolved.callee if resolved is not None else None
        if callee is None and isinstance(arg, ast.Call):
            made = project.resolve_call(arg.func, fn)
            if made is not None and made.callee is not None:
                callee = _returned_closure(made.callee)
            if depth < 3:
                out.extend(_handler_targets(project, fn, [a for a in arg.args if isinstance(a, ast.Call | ast.Name | ast.Attribute)],
                                            depth + 1))
        out.append((arg, callee))
    return out


def mark_js_handlers(project: Project) -> None:
    for module in project.modules.values():
        if module.language != "javascript":
            continue
        kind = framework_kind(module)
        _mark_file_routes(project, module)
        for fn in module.all_funcs:
            _mark_nest(project, fn)
            for node in fn.nodes:
                if type(node) is ast.Call and isinstance(node.func, ast.Attribute) and node.func.attr == "route" \
                        and node.args and isinstance(node.args[0], ast.Dict | ast.List):
                    _hapi_routes(project, fn, node)
                if type(node) is ast.Call and isinstance(node.func, ast.Attribute) \
                        and (node.func.attr in HTTP_METHODS or node.func.attr == "use"):
                    _registration(project, module, fn, node, _receiver_kind(project, fn, node.func.value, kind))
    for module in project.modules.values():  # after every registration was seen: only the leftovers are guesses
        if module.language == "javascript":
            kind = framework_kind(module)
            for fn in module.all_funcs:
                _mark_inferred(fn, kind)


def _registration(project: Project, module: ModuleInfo, fn: FuncInfo, call: ast.Call, kind: str) -> None:
    func = call.func
    assert isinstance(func, ast.Attribute)
    receiver = func.value
    qualified = project.qualifier(fn).qualify(receiver)
    if qualified.split(".")[0] in CLIENT_MODULES:
        return
    path: str | None = None
    if isinstance(receiver, ast.Call) and isinstance(receiver.func, ast.Attribute) and receiver.func.attr == "route" \
            and receiver.args and isinstance(receiver.args[0], ast.Constant) and isinstance(receiver.args[0].value, str):
        path = receiver.args[0].value  # router.route("/x").get(handler)
        candidates = _function_args(call, only_after_path=False)
    elif func.attr == "use":
        first = call.args[0] if call.args else None
        has_path = isinstance(first, ast.Constant) and isinstance(first.value, str)
        path = first.value if has_path else None  # type: ignore[union-attr]
        candidates = _function_args(call, only_after_path=has_path)
    else:
        if len(call.args) < 2:
            return  # ``app.get("setting")`` is a lookup, not a route
        first = call.args[0]
        path = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else None
        candidates = _function_args(call, only_after_path=True)
    methods = ["ANY"] if func.attr in {"all", "use"} else [func.attr.upper()]
    auth = ""
    for arg, callee in _handler_targets(project, fn, candidates):
        if callee is None:
            hint = _name_of(arg).lower()
            if hint and not auth and any(h in hint for h in _AUTH_HINTS):
                auth = f"middleware {_name_of(arg)}"
            continue
        if callee.is_module_body or callee.handler is not None:
            continue
        params = [p for p in callee.params if p.name != callee.self_name and p.kind == "pos"]
        if not params:
            continue
        index = params[0].index
        if params[0].name in {"err", "error"} and len(params) >= 2:
            index = params[1].index  # (err, req, res, next): an Express error handler
        callee.handler = HandlerInfo(
            kind=kind, path_params={m: None for m in _PATH_PARAM.findall(path or "")}, route=path or None,
            methods=methods, auth=auth, request_params=(index,))


_REQ_NAMES = frozenset({"req", "request"})
_RES_NAMES = frozenset({"res", "response", "reply"})
_RES_CALLS = frozenset({"send", "json", "render", "redirect", "status", "end", "sendFile", "sendStatus", "write", "download",
                        "type", "set", "setHeader", "header", "cookie", "jsonp", "code"})


def _mark_inferred(fn: FuncInfo, kind: str) -> None:
    """A function shaped like a route handler that no registration reached (dynamic route loading, helper modules)."""
    if fn.handler is not None or fn.node is None or fn.is_module_body:
        return
    params = [p for p in fn.params if p.name != fn.self_name and p.kind == "pos"]
    if len(params) < 2 or params[0].name not in _REQ_NAMES or params[1].name not in _RES_NAMES:
        return
    res = params[1].name
    if not any(type(n) is ast.Call and isinstance(n.func, ast.Attribute) and n.func.attr in _RES_CALLS
               and isinstance(n.func.value, ast.Name) and n.func.value.id == res for n in fn.nodes):
        return
    fn.handler = HandlerInfo(kind=kind, request_params=(params[0].index,), inferred=True)


def _mark_nest(project: Project, fn: FuncInfo) -> None:
    """NestJS controllers: ``@Get(":id") find(@Param("id") id, @Query() q)``."""
    if fn.handler is not None or fn.cls is None or fn.node is None:
        return
    verb = next((d.rsplit(".", 1)[-1].lower() for d in fn.decorators if d.startswith("nestjs.common.")
                 and d.rsplit(".", 1)[-1].lower() in HTTP_METHODS), None)
    if verb is None:
        return
    indexes = tuple(p.index for p in fn.params if p.annotation and p.annotation.split(".")[-1] in _NEST_PARAMS
                    and p.annotation.startswith("nestjs.common."))
    path = ""
    for dec in fn.node.decorator_list:
        if isinstance(dec, ast.Call) and dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
            path = dec.args[0].value
    fn.handler = HandlerInfo(kind="nestjs", route=("/" + path.lstrip("/")) if path else None, methods=[verb.upper()],
                             path_params={m: None for m in _PATH_PARAM.findall(path)}, request_params=indexes or (-1,))


def request_types(fn: FuncInfo) -> dict[str, str]:
    """Types of the request / response parameters of a JS route handler (``req`` -> ``express.Request``)."""
    h: Any = fn.handler
    out: dict[str, str] = {}
    if h is None or h.kind not in REQUEST_TYPES or not h.request_params:
        return out
    req_type, res_type = REQUEST_TYPES[h.kind]
    by_index = {p.index: p for p in fn.params}
    first = h.request_params[0]
    if first in by_index:
        out[by_index[first].name] = req_type
    if res_type and first + 1 in by_index:
        out[by_index[first + 1].name] = res_type
    return out
