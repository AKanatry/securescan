"""Recognise template render calls (Flask, Django, Starlette, a Jinja2 ``Environment``) and what they pass in."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from securescan.analysis.project import Project, _owner_scope
from securescan.analysis.scope import FuncInfo

_JINJA_ENVIRONMENTS = frozenset({
    "jinja2.Environment", "jinja2.environment.Environment", "jinja2.sandbox.SandboxedEnvironment",
    "jinja2.sandbox.ImmutableSandboxedEnvironment",
})
_GET_TEMPLATE = frozenset({"get_template", "select_template"})
# qualified name -> (index of the template argument, index of the context argument or None)
_FUNCTIONS: dict[str, tuple[int, int | None]] = {
    "flask.render_template": (0, None),
    "flask.templating.render_template": (0, None),
    "django.shortcuts.render": (1, 2),
    "django.shortcuts.render_to_response": (0, 1),
    "django.template.loader.render_to_string": (0, 1),
    "django.template.response.TemplateResponse": (1, 2),
    "django.template.response.SimpleTemplateResponse": (0, 1),
    "express.Response.render": (0, 1),  # res.render("view", { ...context })
    "fastify.FastifyReply.view": (0, 1),
    "hapi.ResponseToolkit.view": (0, 1),
}
_MAX_DEPTH = 3


@dataclass(slots=True)
class RenderCall:
    template: str  # the name the template is rendered under
    entries: list[tuple[str | None, ast.expr]] = field(default_factory=list)  # context key (None: unknown) -> value
    from_locals: bool = False  # the context is ``locals()``
    autoescape_off: bool = False  # rendered by a Jinja2 Environment that does not escape


def _binding(project: Project, name: str, fn: FuncInfo) -> tuple[ast.expr, FuncInfo] | None:
    owner = _owner_scope(name, fn)
    if owner is not None:
        value = project.qualifier(owner).single_binding(name)
        return (value, owner) if value is not None else None
    m = fn.module
    value = m.const_values.get(name) if name in m.global_names else None
    return (value, m.module_func) if value is not None and m.module_func is not None else None


def _const_str(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _is_literal_context(expr: ast.expr) -> bool:
    return isinstance(expr, ast.Dict) or (
        isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id in {"dict", "locals"})


def _entries(expr: ast.expr, project: Project, fn: FuncInfo, depth: int = 0) -> tuple[list[tuple[str | None, ast.expr]], bool]:
    """Context entries of a dict expression; a context that cannot be taken apart is one wildcard entry."""
    if isinstance(expr, ast.Dict):
        return [(_const_str(k) if k is not None else None, v) for k, v in zip(expr.keys, expr.values, strict=True)], False
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
        if expr.func.id == "dict":
            return [(k.arg, k.value) for k in expr.keywords], False
        if expr.func.id == "locals" and not expr.args:
            return [], True
    if isinstance(expr, ast.Name) and depth < _MAX_DEPTH:
        bound = _binding(project, expr.id, fn)
        if bound is not None and bound[1] is fn and _is_literal_context(bound[0]):
            return _entries(bound[0], project, fn, depth + 1)
    return [(None, expr)], False


def _jinja_autoescape_off(env: ast.expr, project: Project, fn: FuncInfo, depth: int = 0) -> bool:
    """The expression is a Jinja2 ``Environment(...)`` created without ``autoescape`` (Jinja's default is off)."""
    if isinstance(env, ast.Name) and depth < _MAX_DEPTH:
        bound = _binding(project, env.id, fn)
        return bound is not None and _jinja_autoescape_off(bound[0], project, bound[1], depth + 1)
    if not isinstance(env, ast.Call):
        return False
    if project.qualifier(fn).qualify(env.func) not in _JINJA_ENVIRONMENTS:
        return False
    for kw in env.keywords:
        if kw.arg == "autoescape":
            return isinstance(kw.value, ast.Constant) and not kw.value.value
    return not any(k.arg is None for k in env.keywords)


def describe_render(node: ast.Call, q: str, fn: FuncInfo, project: Project) -> RenderCall | None:
    """What a call renders, or None when it is not a recognisable render call with a constant template name."""
    args = node.args
    kws = {k.arg: k.value for k in node.keywords if k.arg}
    func = node.func
    spec = _FUNCTIONS.get(q)
    name: str | None = None
    context: ast.expr | None = None
    kwargs_are_context = False
    env_off = False

    if spec is not None:
        t_idx, c_idx = spec
        name = _const_str(args[t_idx]) if len(args) > t_idx else _const_str(kws.get("template_name") or kws.get("template"))
        if c_idx is not None:
            context = args[c_idx] if len(args) > c_idx else kws.get("context")
        else:
            kwargs_are_context = True  # flask.render_template(name, **context)
    elif isinstance(func, ast.Attribute) and func.attr == "TemplateResponse":  # Starlette / FastAPI
        strings = [(i, _const_str(a)) for i, a in enumerate(args) if _const_str(a) is not None]
        if strings:
            idx, name = strings[0]
            context = args[idx + 1] if len(args) > idx + 1 else kws.get("context")
    elif isinstance(func, ast.Attribute) and func.attr == "render":
        recv = func.value
        if isinstance(recv, ast.Name):
            bound = _binding(project, recv.id, fn)
            recv = bound[0] if bound is not None else recv
        if isinstance(recv, ast.Call):
            getter = recv.func
            getter_name = getter.attr if isinstance(getter, ast.Attribute) else getattr(getter, "id", "")
            if getter_name in _GET_TEMPLATE and recv.args:
                name = _const_str(recv.args[0])
                if isinstance(getter, ast.Attribute):
                    env_off = _jinja_autoescape_off(getter.value, project, fn)
                context = args[0] if args else None
                kwargs_are_context = True
    if name is None:
        return None

    call = RenderCall(name, autoescape_off=env_off)
    if context is not None:
        call.entries, call.from_locals = _entries(context, project, fn)
    if kwargs_are_context:
        call.entries.extend((k.arg, k.value) for k in node.keywords)
    return call
