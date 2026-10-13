"""Recognises input-validation guards in branch conditions.

When a branch condition proves that a value is safe on one side of the branch (e.g.
``x.isdigit()``, ``x in ALLOWED``, ``re.fullmatch(r"[a-z0-9_]+", x)``) the taint engine applies a
*sanitization effect* along that CFG edge. This is what lets the analyzer stay quiet on code like::

    if not name.isalnum():
        abort(400)
    os.system("ls " + name)      # safe: name is alphanumeric on every path reaching here
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import NamedTuple

from securescan.analysis.scope import ModuleInfo, _chain
from securescan.rules.spec import ALL


class Effect(NamedTuple):
    """What a branch outcome proves about one variable path."""

    key: str  # variable path ("x", "self.name")
    classes: frozenset[str]  # vulnerability classes neutralised
    requires: str | None  # only taint carrying this marker is affected
    trusted: tuple[ast.expr, ...] = ()  # operands the proof relies on: it holds only while none of them is tainted


NORMALIZED = "@normalized"  # marker set by realpath/abspath/normpath/resolve
REL_SLASH = "@rel-slash"  # value starts with a single "/" ...
NO_DOUBLE_SLASH = "@no-dslash"  # ... and not with "//": together a same-host relative URL

_ALL = frozenset({ALL})
_PATH = frozenset({"path-traversal"})
_CHECK_METHODS = frozenset({"isdigit", "isalnum", "isnumeric", "isdecimal", "isalpha", "isidentifier"})
_TRANSPARENT_METHODS = frozenset({"lower", "upper", "strip", "lstrip", "rstrip", "casefold", "title", "decode",
                                  "encode", "removeprefix", "removesuffix"})
_TRANSPARENT_FUNCS = frozenset({
    "str", "urllib.parse.urlparse", "urllib.parse.urlsplit", "os.path.realpath", "os.path.abspath",
    "os.path.normpath", "os.path.basename", "os.path.splitext", "pathlib.Path", "bytes",
})
_PATH_NORMALIZERS = frozenset({"os.path.realpath", "os.path.abspath", "os.path.normpath"})
_SAFE_NUMERIC_TYPES = frozenset({"int", "float", "bool"})
_STARTS_WITH = frozenset({"startswith", "startsWith"})
_URL_PARTS = frozenset({"hostname", "host", "origin", "protocol", "port"})
_TRAVERSAL_PARTS = frozenset({"..", "/", "\\", "../"})
# a charset that also admits "." (a hostname-like value) still carries no quote, space, separator or markup
# character, but "a/../b"-style traversal needs only dots and slashes, and a hostname is a valid SSRF/redirect target
_DOTTED = frozenset({"sql-injection", "command-injection", "code-injection", "xss", "ssti"})

# a character class made only of alphanumerics/underscore/hyphen, or \w / \d, optionally quantified
_SAFE_CLASS = r"(?:\[(?:[A-Za-z0-9_\-]|\\w|\\d|\\-|[A-Za-z]-[A-Za-z]|[0-9]-[0-9])+\]|\\w|\\d|[A-Za-z0-9_])"
_SAFE_REGEX = re.compile(rf"^(?:{_SAFE_CLASS}(?:[+*?]|\{{\d*,?\d*\}})?)+$")


def regex_is_safe_charset(pattern: str, *, full: bool) -> bool:
    """True if every string accepted by ``pattern`` consists solely of safe characters.

    ``full`` means the match is anchored implicitly (re.fullmatch); otherwise the pattern itself must
    carry both ``^`` and ``$`` / ``\\Z`` anchors, otherwise trailing garbage could slip through.
    """
    p = pattern
    if not full:
        if not (p.startswith("^") or p.startswith("\\A")):
            return False
        if not (p.endswith("$") or p.endswith("\\Z")) or p.endswith("\\$"):
            return False
    p = re.sub(r"^(\^|\\A)", "", p)
    p = re.sub(r"(\$|\\Z)$", "", p)
    if p.startswith("(") and p.endswith(")") and p.count("(") == 1:
        p = p[1:-1]
    return bool(p) and bool(_SAFE_REGEX.match(p))


_CLASS_BODY = re.compile(r"\[([^\]]*)\]")


def regex_charset_classes(pattern: str, *, full: bool) -> frozenset[str] | None:
    """The vulnerability classes a value matching ``pattern`` can no longer carry (None: no guarantee)."""
    if regex_is_safe_charset(pattern, full=full):
        return _ALL
    undotted = _CLASS_BODY.sub(lambda m: "[" + m.group(1).replace("\\.", "").replace(".", "") + "]", pattern)
    if undotted != pattern and regex_is_safe_charset(undotted, full=full):
        return _DOTTED
    return None


@dataclass(slots=True)
class GuardContext:
    qualify: Callable[[ast.expr], str]
    module: ModuleInfo
    local_values: dict[str, ast.expr] | None = None  # names assigned exactly once in the current function

    def value_of(self, name: str) -> ast.expr | None:
        if self.local_values is not None and name in self.local_values:
            return self.local_values[name]
        return self.module.const_values.get(name)

    def const_collection(self, node: ast.expr, _depth: int = 0) -> bool:
        if _depth > 4:  # self-referential assignments such as `flags = list(flags)`
            return False
        if isinstance(node, ast.Tuple | ast.List | ast.Set):
            return bool(node.elts) and all(isinstance(e, ast.Constant) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(isinstance(k, ast.Constant) for k in node.keys if k is not None)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in \
                {"frozenset", "set", "tuple", "list", "Set"} and len(node.args) == 1:
            return self.const_collection(node.args[0], _depth + 1)
        if isinstance(node, ast.Call) and len(node.args) == 1 and self.module.language == "javascript" \
                and self.qualify(node.func) in {"Object.values", "Object.keys"}:
            arg = node.args[0]  # Object.values(TABLE): the constants of a literal table
            table = self.value_of(arg.id) if isinstance(arg, ast.Name) else arg
            if isinstance(table, ast.Dict):
                parts = table.values if self.qualify(node.func) == "Object.values" else [k for k in table.keys if k is not None]
                return bool(parts) and all(isinstance(e, ast.Constant) for e in parts)
            return False
        if isinstance(node, ast.Name):
            value = self.value_of(node.id)
            return value is not None and self.const_collection(value, _depth + 1)
        return False

    def regex_text(self, node: ast.expr) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            value = self.value_of(node.id)
            if value is None:
                return None
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                return value.value
            if isinstance(value, ast.Call) and self.qualify(value.func) == "re.compile" and value.args:
                a = value.args[0]
                if isinstance(a, ast.Constant) and isinstance(a.value, str):
                    return a.value
        return None


def target_key(node: ast.expr, ctx: GuardContext) -> str | None:
    """Map an expression like ``x.strip().lower()`` / ``urlparse(u).netloc`` back to the variable path."""
    if isinstance(node, ast.Attribute) and node.attr in _URL_PARTS and isinstance(node.value, ast.Name):
        built = ctx.value_of(node.value.id)  # `u.hostname` of `const u = new URL(x)` is a check on the whole URL
        if isinstance(built, ast.Call) and ctx.qualify(built.func).rsplit(".", 1)[-1] == "URL":
            return node.value.id
    chain = _chain(node)
    if chain is not None:
        return ".".join(chain)
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _TRANSPARENT_METHODS:
            return target_key(func.value, ctx)
        if node.args and ctx.qualify(func) in _TRANSPARENT_FUNCS:
            return target_key(node.args[0], ctx)
        return None
    if isinstance(node, ast.Attribute):
        return target_key(node.value, ctx)
    return None


def guard_effects(test: ast.expr, polarity: bool, ctx: GuardContext) -> list[Effect]:
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return guard_effects(test.operand, not polarity, ctx)
    if isinstance(test, ast.BoolOp):
        if isinstance(test.op, ast.And) and polarity:
            return [e for v in test.values for e in guard_effects(v, True, ctx)]
        if isinstance(test.op, ast.Or) and not polarity:
            return [e for v in test.values for e in guard_effects(v, False, ctx)]
        # `A and B` is false / `A or B` is true: at least one child decided it, so only effects that EVERY child
        # would have established on the same variable still hold
        per_child = [guard_effects(v, polarity, ctx) for v in test.values]
        if per_child and all(per_child):
            common: list[Effect] = []
            for shared in per_child[0]:
                for other in per_child[1:]:
                    met = [m for e in other if e.key == shared.key and (m := _meet(shared, e)) is not None]
                    if not met:
                        break
                    shared = met[0]
                else:
                    common.append(shared)
            return common
        return []
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        return _compare_effects(test, polarity, ctx)
    if isinstance(test, ast.Call):
        return _call_effects(test, polarity, ctx)
    return []


def _meet(a: Effect, b: Effect) -> Effect | None:
    """The guarantee that both effects give for the same variable (None when they share none)."""
    if ALL in a.classes:
        classes = b.classes
    elif ALL in b.classes:
        classes = a.classes
    else:
        classes = a.classes & b.classes
    if not classes:
        return None
    if a.requires is None or b.requires is None or a.requires == b.requires:
        # an unconditional effect holds for marked taint as well, so the conditional one decides the marker
        requires = a.requires if a.requires is not None else b.requires
    else:
        return None
    return Effect(a.key, classes, requires, a.trusted + b.trusted)


def _compare_effects(test: ast.Compare, polarity: bool, ctx: GuardContext) -> list[Effect]:
    op, left, right = test.ops[0], test.left, test.comparators[0]
    if isinstance(op, ast.In | ast.NotIn):
        holds = polarity if isinstance(op, ast.In) else not polarity
        if holds and ctx.const_collection(right):
            key = target_key(left, ctx)
            return [Effect(key, _ALL, None)] if key else []
        if holds and isinstance(right, ast.Attribute) and right.attr == "parents":
            key = target_key(right.value, ctx)  # `base in resolved.parents`
            return [Effect(key, _PATH, NORMALIZED)] if key else []
        # `".." not in x`: after the check x cannot contain a traversal sequence
        if not holds and isinstance(left, ast.Constant) and left.value in {"..", "../", "/"}:
            key = target_key(right, ctx)
            return [Effect(key, _PATH, None)] if key else []
        if holds and _chain(right) is not None:
            # membership in a collection that is not a literal: safe while that collection is not attacker-controlled
            key = target_key(left, ctx)
            return [Effect(key, _ALL, None, (right,))] if key else []
        return []
    js = _js_compare_effects(test, polarity, ctx)
    if js is not None:
        return js
    if isinstance(op, ast.Eq | ast.NotEq | ast.Is | ast.IsNot):
        holds = polarity if isinstance(op, ast.Eq | ast.Is) else not polarity
        if not holds:
            return []
        for a, b in ((left, right), (right, left)):
            if isinstance(b, ast.Constant) and b.value is not None and isinstance(b.value, str | int | bytes):
                key = target_key(a, ctx)
                if key:
                    return [Effect(key, _ALL, None)]
        if _chain(left) is not None and _chain(right) is not None:
            # `candidate == base`: each side equals the other, so it is as trustworthy as the other side is
            out = []
            for a, b in ((left, right), (right, left)):
                key = target_key(a, ctx)
                if key:
                    out.append(Effect(key, _ALL, None, (b,)))
            return out
    return []


def _int_const(node: ast.expr) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _int_const(node.operand)
        return -inner if inner is not None else None
    return None


def _js_compare_effects(test: ast.Compare, polarity: bool, ctx: GuardContext) -> list[Effect] | None:
    """JavaScript idioms: ``s.charAt(0) === "/"``, ``s[1] !== "/"``, ``ALLOWED.indexOf(s) >= 0``.

    Returns None when ``test`` is none of them (the generic comparison rules then apply).
    """
    if ctx.module.language != "javascript":
        return None
    op, left, right = test.ops[0], test.left, test.comparators[0]
    # position of a character in a string compared with "/"
    if isinstance(op, ast.Eq | ast.NotEq) and isinstance(right, ast.Constant) and right.value == "/":
        holds = polarity if isinstance(op, ast.Eq) else not polarity
        subject: ast.expr | None = None
        index: int | None = None
        if isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute) and left.func.attr == "charAt" \
                and len(left.args) == 1:
            subject, index = left.func.value, _int_const(left.args[0])
        elif isinstance(left, ast.Subscript):
            subject, index = left.value, _int_const(left.slice)
        if subject is not None and index is not None:
            key = target_key(subject, ctx)
            if key and holds and index == 0:
                return [Effect(key, frozenset({REL_SLASH}), None)]
            if key and not holds and index == 1:
                return [Effect(key, frozenset({NO_DOUBLE_SLASH}), None)]
            return []
    if isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute) and left.func.attr == "indexOf"             and len(left.args) == 1 and isinstance(left.args[0], ast.Constant) and left.args[0].value in _TRAVERSAL_PARTS:
        n = _int_const(right)  # `s.indexOf("..") === -1` / `< 0`: the value does not contain it
        absent = (isinstance(op, ast.Eq) and n == -1) or (isinstance(op, ast.Lt) and n == 0) or (isinstance(op, ast.LtE) and n == -1)
        present = (isinstance(op, ast.NotEq) and n == -1) or (isinstance(op, ast.GtE) and n == 0) or (isinstance(op, ast.Gt) and n == -1)
        if absent or present:
            key = target_key(left.func.value, ctx)
            return [Effect(key, _PATH, None)] if key and (absent == polarity) else []
    # membership through indexOf
    if isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute) and left.func.attr == "indexOf" \
            and len(left.args) >= 1 and ctx.const_collection(left.func.value):
        n = _int_const(right)
        found: bool | None = None
        if n is not None:
            if (isinstance(op, ast.GtE) and n == 0) or (isinstance(op, ast.Gt) and n == -1) \
                    or (isinstance(op, ast.NotEq) and n == -1):
                found = True
            elif (isinstance(op, ast.Lt) and n == 0) or (isinstance(op, ast.Eq) and n == -1):
                found = False
        if found is not None:
            key = target_key(left.args[0], ctx)
            if key and found == polarity:
                return [Effect(key, _ALL, None)]
            return []
    return None


def _call_effects(test: ast.Call, polarity: bool, ctx: GuardContext) -> list[Effect]:
    func = test.func
    if isinstance(func, ast.Attribute) and func.attr in _STARTS_WITH and test.args:
        # open-redirect idiom: a value that starts with "/" but not "//" is a relative path on this host
        lit = test.args[0]
        key = target_key(func.value, ctx)
        if key and isinstance(lit, ast.Constant) and isinstance(lit.value, str):
            if lit.value == "/" and polarity:
                return [Effect(key, frozenset({REL_SLASH}), None)]
            if lit.value in {"//", "/\\"} and not polarity:
                return [Effect(key, frozenset({NO_DOUBLE_SLASH}), None)]
        if key and isinstance(lit, ast.Tuple) and not polarity and lit.elts and all(
                isinstance(e, ast.Constant) and isinstance(e.value, str) and e.value.startswith(("//", "/\\"))
                for e in lit.elts):  # browsers treat a leading "/\" like "//"
            return [Effect(key, frozenset({NO_DOUBLE_SLASH}), None)]
    qn0 = ctx.qualify(func)
    if qn0.rsplit(".", 1)[-1] in {"url_has_allowed_host_and_scheme", "is_safe_url", "is_safe_redirect_url"}             and polarity and test.args:
        key = target_key(test.args[0], ctx)
        return [Effect(key, frozenset({"open-redirect"}), None)] if key else []
    if isinstance(func, ast.Attribute):
        if func.attr in _CHECK_METHODS and polarity and not test.args:
            key = target_key(func.value, ctx)
            return [Effect(key, _ALL, None)] if key else []
        if func.attr in {"match", "fullmatch"} and test.args and polarity:
            pat = ctx.regex_text(func.value)
            classes = regex_charset_classes(pat, full=func.attr == "fullmatch") if pat is not None else None
            if classes is not None:
                key = target_key(test.args[0], ctx)
                return [Effect(key, classes, None)] if key else []
        if func.attr == "test" and test.args and polarity and ctx.module.language == "javascript":
            pat = ctx.regex_text(func.value)  # /^[a-z]+$/.test(x): the lowering keeps the regex literal's source
            classes = regex_charset_classes(pat, full=False) if pat is not None else None
            if classes is not None:
                key = target_key(test.args[0], ctx)
                return [Effect(key, classes, None)] if key else []
        if func.attr in {"includes", "indexOf"} and len(test.args) == 1 and not polarity and ctx.module.language == "javascript":
            needle = test.args[0]  # `!file.includes("..")`: the value cannot climb out of a directory
            if isinstance(needle, ast.Constant) and needle.value in _TRAVERSAL_PARTS and func.attr == "includes":
                key = target_key(func.value, ctx)
                return [Effect(key, _PATH, None)] if key else []
        if func.attr in {"includes", "has"} and test.args and polarity and ctx.module.language == "javascript"                 and ctx.const_collection(func.value):  # ["a", "b"].includes(x) / ALLOWED.has(x)
            key = target_key(test.args[0], ctx)
            return [Effect(key, _ALL, None)] if key else []
        if func.attr in {*_STARTS_WITH, "is_relative_to"} and polarity:
            inner = func.value
            if not isinstance(inner, ast.Call):
                key = target_key(inner, ctx)  # variable previously passed through realpath/abspath/resolve
                return [Effect(key, _PATH, NORMALIZED)] if key else []
            if isinstance(inner, ast.Call):
                q = ctx.qualify(inner.func)
                is_norm = q in _PATH_NORMALIZERS or (isinstance(inner.func, ast.Attribute)
                                                     and inner.func.attr == "resolve")
                if is_norm:
                    base = inner.args[0] if inner.args else (
                        inner.func.value if isinstance(inner.func, ast.Attribute) else None)
                    key = target_key(base, ctx) if base is not None else None
                    return [Effect(key, _PATH, None)] if key else []
    qn = ctx.qualify(func)
    if qn == "isinstance" and polarity and len(test.args) == 2:
        types = test.args[1]
        names = [types] if not isinstance(types, ast.Tuple) else list(types.elts)
        if names and all(isinstance(n, ast.Name) and n.id in _SAFE_NUMERIC_TYPES for n in names):
            key = target_key(test.args[0], ctx)
            return [Effect(key, _ALL, None)] if key else []
    if qn in {"re.match", "re.fullmatch"} and len(test.args) >= 2 and polarity:
        pat = ctx.regex_text(test.args[0])
        classes = regex_charset_classes(pat, full=qn == "re.fullmatch") if pat is not None else None
        if classes is not None:
            key = target_key(test.args[1], ctx)
            return [Effect(key, classes, None)] if key else []
    if qn in {"os.path.isabs"} and not polarity and test.args:
        key = target_key(test.args[0], ctx)
        return [Effect(key, _PATH, None)] if key else []
    return []


_NEG_CLASS = re.compile(r"^\[\^(?:[A-Za-z0-9_\-]|\w|\d|[a-z]-[a-z]|[A-Z]-[A-Z]|[0-9]-[0-9])+\]\+?$")
_SAFE_REPLACEMENTS = frozenset({"", "_", "-"})
_WORD_COMPLEMENTS = frozenset({r"\W", r"\W+", r"[^\w]", r"[^\w]+", r"[\W_]", r"[\W_]+"})


def regex_sub_sanitizes(pattern: str, replacement: str) -> bool:
    """Does ``re.sub(pattern, replacement, s)`` leave only safe characters (everything else is removed)?

    Accepts negated character classes of letters/digits/underscore/hyphen and the word-complement shorthands
    (backslash-W and "not word" classes), with an empty (or underscore / hyphen) replacement.
    """
    if replacement not in _SAFE_REPLACEMENTS:
        return False
    return pattern in _WORD_COMPLEMENTS or bool(_NEG_CLASS.match(pattern))
