"""APIs that call a function they are given: ``Thread(target=f, args=(x,))``, ``pool.submit(f, x)``, ``map(f, xs)``.

For the data-flow analysis ``pool.submit(f, x)`` is the call ``f(x)``, so the engine evaluates that call as well. This
module only describes *which* argument is the callable and *which* are handed to it; the evaluation lives in the taint
engine.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Callback:
    target: int | str  # position, or keyword name, of the callable
    args_from: int | None = None  # positional arguments from this index on are passed to it
    args_pos: int | None = None  # ... or the argument at this index is a tuple of them (``apply_async(f, (x,))``)
    args_kw: str | None = None  # ... or the keyword holds that tuple (``Thread(args=(x,))``)
    kwargs_pos: int | None = None
    kwargs_kw: str | None = None
    passthrough_kw: bool = False  # the call's own keywords are passed to the callable (``submit(f, x, flag=1)``)
    receiver_arg: bool = False  # the receiver is what the callable is called with (``items.map(fn)``, ``promise.then(fn)``)


# by qualified name
FUNCTIONS: dict[str, Callback] = {
    "threading.Thread": Callback("target", args_kw="args", kwargs_kw="kwargs"),
    "multiprocessing.Process": Callback("target", args_kw="args", kwargs_kw="kwargs"),
    "multiprocessing.context.Process": Callback("target", args_kw="args", kwargs_kw="kwargs"),
    "threading.Timer": Callback(1, args_kw="args", kwargs_kw="kwargs"),
    "asyncio.to_thread": Callback(0, args_from=1, passthrough_kw=True),
    "atexit.register": Callback(0, args_from=1, passthrough_kw=True),
    "map": Callback(0, args_from=1),
    "filter": Callback(0, args_from=1),
    "functools.reduce": Callback(0, args_from=1),
}
# by method name, whatever the receiver is (executors and pools are rarely typed)
METHODS: dict[str, Callback] = {
    "submit": Callback(0, args_from=1, passthrough_kw=True),
    "map": Callback(0, args_from=1),
    "run_in_executor": Callback(1, args_from=2, passthrough_kw=True),
    "apply_async": Callback(0, args_pos=1, kwargs_pos=2),
    "apply": Callback(0, args_pos=1, kwargs_pos=2),
    "callback": Callback(0, args_from=1, passthrough_kw=True),
    "call_soon": Callback(0, args_from=1),
    "call_soon_threadsafe": Callback(0, args_from=1),
    "call_later": Callback(1, args_from=2),
}


# JavaScript: array and promise methods call their callback with the receiver's elements / value
JS_METHODS: dict[str, Callback] = {name: Callback(0, receiver_arg=True) for name in (
    "map", "forEach", "filter", "find", "findIndex", "some", "every", "flatMap", "reduce", "then", "sort")}


def _as_args(expr: ast.expr | None) -> list[ast.expr]:
    if expr is None:
        return []
    if isinstance(expr, ast.Tuple | ast.List):
        return list(expr.elts)
    return [ast.Starred(value=expr, ctx=ast.Load())]  # unknown length: every parameter may receive it


def _as_keywords(expr: ast.expr | None) -> list[ast.keyword]:
    if expr is None:
        return []
    if isinstance(expr, ast.Dict):
        return [
            ast.keyword(arg=k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None, value=v)
            for k, v in zip(expr.keys, expr.values, strict=True)
        ]
    return [ast.keyword(arg=None, value=expr)]


def callback_invocation(node: ast.Call, qualified: str,
                        js: bool = False) -> tuple[ast.expr, list[ast.expr], list[ast.keyword]] | None:
    """``(callable, arguments, keywords)`` of the call this API makes, or None when ``node`` is not such an API."""
    spec = FUNCTIONS.get(qualified)
    if spec is None and isinstance(node.func, ast.Attribute):
        spec = (JS_METHODS.get(node.func.attr) if js else None) or METHODS.get(node.func.attr)
    if spec is None:
        return None
    kws = {k.arg: k.value for k in node.keywords if k.arg}
    if isinstance(spec.target, int):
        target = node.args[spec.target] if len(node.args) > spec.target else kws.get("function")
    else:
        target = kws.get(spec.target)
    if target is None or isinstance(target, ast.Starred):
        return None
    args: list[ast.expr] = []
    keywords: list[ast.keyword] = []
    if spec.receiver_arg and isinstance(node.func, ast.Attribute):
        args = [node.func.value]
    elif spec.args_from is not None:
        args = list(node.args[spec.args_from:])
    elif spec.args_pos is not None:
        args = _as_args(node.args[spec.args_pos] if len(node.args) > spec.args_pos else None)
    elif spec.args_kw is not None:
        args = _as_args(kws.get(spec.args_kw))
    if spec.kwargs_pos is not None and len(node.args) > spec.kwargs_pos:
        keywords = _as_keywords(node.args[spec.kwargs_pos])
    elif spec.kwargs_kw is not None:
        keywords = _as_keywords(kws.get(spec.kwargs_kw))
    if spec.passthrough_kw:
        keywords = [k for k in node.keywords if k.arg not in {"function"}]
    return target, args, keywords
