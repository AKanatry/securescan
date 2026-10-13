"""Language front ends: each turns source text into the statement/expression form the analysis core understands.

Python is parsed by the standard library; JavaScript and TypeScript by tree-sitter and then lowered (``js_lower``). A
front end never reports findings: it only has to say what the code *does*, with the original source positions.
"""

from __future__ import annotations

import ast
import re
import threading
from functools import lru_cache
from typing import Any

JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
# generated or declaration-only files carry no application logic
_SKIP = re.compile(r"([.-]min\.[cm]?js|\.bundle\.[cm]?js|\.d\.[cm]?ts|\.chunk\.[cm]?js)$", re.I)
_lock = threading.Lock()


class FrontendError(Exception):
    """The file cannot be analysed (the message is shown as a diagnostic, never as a finding)."""


def is_js_file(name: str) -> bool:
    low = name.lower()
    return low.endswith(JS_SUFFIXES) and not _SKIP.search(low)


def js_module_name(rel: str) -> tuple[str, bool]:
    """Dotted module name of a JS/TS file and whether it is a package entry (``index.*``); mirrors Python's rules."""
    parts = rel.split("/")
    stem = re.sub(r"\.(m|c)?(js|ts)x?$", "", parts[-1], flags=re.I)
    is_index = stem == "index" and len(parts) > 1
    parts = parts[:-1] if is_index else [*parts[:-1], stem]
    return ".".join(re.sub(r"\W", "_", p) for p in parts if p) or "__main__", is_index


@lru_cache(maxsize=1)
def available() -> bool:
    try:
        import tree_sitter  # noqa: F401
        import tree_sitter_javascript  # noqa: F401
        import tree_sitter_typescript  # noqa: F401
    except ImportError:
        return False
    return True


@lru_cache(maxsize=3)
def _parser(dialect: str) -> Any:
    import tree_sitter_javascript as tsjs
    import tree_sitter_typescript as tsts
    from tree_sitter import Language, Parser

    language = {"javascript": tsjs.language, "typescript": tsts.language_typescript, "tsx": tsts.language_tsx}[dialect]
    return Parser(Language(language()))


def dialect_of(rel: str) -> str:
    low = rel.lower()
    if low.endswith(".tsx"):
        return "tsx"
    if low.endswith((".ts", ".mts", ".cts")):
        return "typescript"
    return "javascript"  # the JavaScript grammar includes JSX


def default_export(tree: ast.Module) -> str | None:
    """The name a module hands to ``require()`` / default ``import`` (``module.exports = Name``), if it is a plain name."""
    found: str | None = None
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.value, ast.Name):
            t = stmt.targets[0]
            if isinstance(t, ast.Attribute) and t.attr == "exports" and isinstance(t.value, ast.Name) \
                    and t.value.id == "module":
                found = stmt.value.id
    return found


def parse_js(rel: str, source: str) -> ast.Module:
    """Parse and lower one JavaScript / TypeScript file. Syntax errors do not stop the analysis (tree-sitter recovers)."""
    if not available():
        raise FrontendError("JavaScript/TypeScript support needs the tree-sitter packages (pip install securescan)")
    from securescan.frontends.js_lower import JsLowerer

    data = source.encode("utf-8", "replace")
    try:
        with _lock:  # a tree-sitter parser instance is not thread-safe; parsing is quick
            tree = _parser(dialect_of(rel)).parse(data)
        return JsLowerer(data, rel).module(tree.root_node)
    except RecursionError:
        raise FrontendError("the file is nested too deeply to analyse") from None
    except FrontendError:
        raise
    except Exception as exc:  # a lowering bug must cost one file, never the scan
        raise FrontendError(f"cannot analyse the file: {type(exc).__name__}: {exc}") from None
