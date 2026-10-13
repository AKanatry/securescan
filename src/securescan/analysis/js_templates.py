"""EJS and Handlebars templates: which context variables a template writes out without escaping.

* EJS: ``<%- value %>`` is raw output (``<%= value %>`` is escaped and ignored), ``<%- include('part') %>`` shares the context
  with another template, and a loop (``items.forEach((item) => {`` / ``for (const item of items)``) or ``const x = y`` makes
  the new name an alias of the context variable it came from.
* Handlebars: ``{{{ value }}}`` and ``{{& value }}`` are raw output, ``{{#each items}}`` / ``{{#with user}}`` make the fields
  inside the block belong to that variable, ``{{> partial }}`` shares the context.

Like the Jinja analysis this is a lexer with exactly the state escaping needs, not a template engine; an expression is reduced
to the context variables it is built from, and the taint engine matches those against what ``res.render`` passes in.
"""

from __future__ import annotations

import re

from securescan.analysis.templates import Output, TemplateInfo

_JS_WORDS = frozenset({
    "typeof", "new", "null", "undefined", "true", "false", "function", "return", "if", "else", "in", "of", "var", "let", "const",
    "this", "async", "await", "Math", "JSON", "Object", "Array", "String", "Number", "Date", "include", "locals",
})
_STRING = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)""")
_IDENT = re.compile(r"(?<![\w.$])([A-Za-z_$][\w$]*)")
# calls after which the value cannot carry markup
_ESCAPING = re.compile(r"\b(?:escape\w*|sanitize\w*|encodeURI\w*|JSON\.stringify|DOMPurify|xss|striptags|parseInt|Number)\b")

_EJS_TAG = re.compile(r"<%(?P<kind>[-=_#]?)(?P<body>.*?)[-_]?%>", re.S)
_EJS_INCLUDE = re.compile(r"""^\s*include\(\s*['"]([^'"]+)['"]""")
_EJS_FOREACH = re.compile(r"([\w$.]+)\.forEach\(\s*(?:function\s*)?\(?\s*([\w$]+)")
_EJS_FOR = re.compile(r"for\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+(?:of|in)\s+([^)]+)\)")
_EJS_ASSIGN = re.compile(r"(?:const|let|var)\s+([\w$]+)\s*=\s*([^;]+)")

_HBS_TAG = re.compile(r"\{\{!--.*?--\}\}|\{\{!.*?\}\}|\{\{\{(?P<raw>.*?)\}\}\}|\{\{(?P<mark>[#/>&^]?)\s*(?P<body>.*?)\}\}", re.S)
_HBS_RAW_HELPERS = frozenset({"each", "with", "if", "unless", "else", "lookup", "log"})


def _line_index(text: str) -> list[int]:
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    return starts


def _position(starts: list[int], offset: int) -> tuple[int, int]:
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1, offset - starts[lo]


def _roots(expr: str, alias: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    out: list[str] = []
    for name in _IDENT.findall(_STRING.sub('""', expr)):
        if name in _JS_WORDS:
            continue
        for r in alias.get(name, (name,)):
            if r not in out:
                out.append(r)
    return tuple(out)


def _output(info: TemplateInfo, starts: list[int], offset: int, roots: tuple[str, ...], reason: str) -> None:
    line, col = _position(starts, offset)
    snippet = info.lines[line - 1].strip()[:200] if line - 1 < len(info.lines) else ""
    info.outputs.append(Output(roots, line, col, snippet, reason, info.path, False))


def parse_ejs(path: str, text: str) -> TemplateInfo | None:
    if "<%" not in text:
        return None
    info = TemplateInfo(path, text.splitlines())
    starts = _line_index(text)
    alias: dict[str, tuple[str, ...]] = {}
    for m in _EJS_TAG.finditer(text):
        kind, body = m.group("kind"), m.group("body")
        if kind == "#":
            continue
        if kind == "-":
            inc = _EJS_INCLUDE.match(body)
            if inc:
                info.includes.append(inc.group(1))
                continue
            if re.match(r"\s*include\(", body):
                continue  # include(variable): which template to include is not output
            expr = body.strip()
            if not expr or expr[0] in "\"'`" or expr[0].isdigit() or _ESCAPING.search(expr):
                continue
            roots = _roots(expr, alias)
            if roots:
                _output(info, starts, m.start(), roots, "<%- unescaped output")
        elif kind == "":
            for fm in _EJS_FOREACH.finditer(body):
                alias[fm.group(2)] = _roots(fm.group(1), alias)
            for fm in _EJS_FOR.finditer(body):
                alias[fm.group(1)] = _roots(fm.group(2), alias)
            for am in _EJS_ASSIGN.finditer(body):
                alias[am.group(1)] = _roots(am.group(2), alias)
    return info


def parse_handlebars(path: str, text: str) -> TemplateInfo | None:
    if "{{" not in text:
        return None
    info = TemplateInfo(path, text.splitlines())
    starts = _line_index(text)
    blocks: list[tuple[str, ...]] = []  # context variables of the enclosing each / with blocks

    def expression_roots(expr: str) -> tuple[str, ...]:
        cleaned = re.sub(r"(?:\.\./)+|@root\.|\bthis\.?", "", _STRING.sub('""', expr))
        names = [n for n in _IDENT.findall(cleaned) if n not in _JS_WORDS and n not in _HBS_RAW_HELPERS]
        inside = blocks[-1] if blocks else ()
        return tuple(dict.fromkeys([*names, *inside]))

    for m in _HBS_TAG.finditer(text):
        if m.group("raw") is not None:
            expr = m.group("raw").strip()
            mark = "{"
        else:
            mark, expr = m.group("mark"), (m.group("body") or "").strip()
            if not m.group(0).startswith("{{") or m.group(0).startswith("{{!"):
                continue
        if mark == ">":
            info.includes.append(expr.split()[0] if expr else "")
            continue
        if mark == "/":
            if blocks:
                blocks.pop()
            continue
        if mark in {"#", "^"}:
            word, _, rest = expr.partition(" ")
            if word in {"each", "with"}:
                blocks.append(expression_roots(rest) or (blocks[-1] if blocks else ()))
            else:
                blocks.append(blocks[-1] if blocks else ())
            continue
        if mark in {"{", "&"}:
            if not expr or expr[0] in "\"'" or expr[0].isdigit() or _ESCAPING.search(expr):
                continue
            roots = expression_roots(expr)
            if roots:
                _output(info, starts, m.start(), roots, "{{{ }}} unescaped output")
    return info
