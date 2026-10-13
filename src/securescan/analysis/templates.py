"""Jinja2 / Django template analysis: which context variables a template writes out without escaping.

Templates are not parsed into a full syntax tree. A lexer splits ``{{ ... }}`` and ``{% ... %}`` tokens and tracks
exactly what matters for output escaping:

* ``{{ value|safe }}`` (and ``safeseq``) marks the value as already escaped, so the engine does not escape it,
* ``{% autoescape off %}`` / ``{% autoescape false %}`` ... ``{% endautoescape %}`` turns escaping off for a region,
* ``{% for x in items %}``, ``{% set x = y %}`` and ``{% with x=y %}`` make ``x`` an alias of the context variable
  ``y``/``items``, so ``{{ x.body|safe }}`` is attributed to the variable the Python code actually passes in,
* ``{% include %}`` / ``{% extends %}`` / ``{% import %}`` share the rendering context with the template they name.

Each output expression is reduced to the *context variables* it is built from (``roots``). The taint engine matches
those against the arguments of the render call (``render_template("page.html", body=x)``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

TEMPLATE_SUFFIXES = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".handlebars")
_VIEW_SUFFIXES = (".ejs", ".hbs", ".handlebars", ".html")  # a render call may leave the extension out (`res.render("index")`)

# filters that mark a value as already safe
_SAFE_FILTERS = frozenset({"safe", "safeseq"})
# filters after which the output cannot carry markup (escaped, numeric, JSON-encoded, ...)
_NEUTRALISING = frozenset({
    "e", "escape", "force_escape", "forceescape", "striptags", "tojson", "json_script", "escapejs", "urlencode",
    "int", "float", "length", "count", "floatformat", "date", "time", "timesince", "timeuntil", "filesizeformat",
    "yesno", "slugify", "pprint", "wordcount", "intcomma", "random",
})
_KEYWORDS = frozenset({
    "if", "else", "elif", "not", "and", "or", "in", "is", "true", "false", "none", "True", "False", "None", "loop",
    "forloop", "self", "super", "caller", "varargs", "kwargs", "range", "dict", "lipsum", "cycler", "joiner",
    "namespace", "as", "by", "reversed", "with", "only", "ignore", "missing", "context", "without",
})

_TOKEN = re.compile(r"\{#.*?#\}|\{\{-?\+?(?P<out>.*?)[-+]?\}\}|\{%-?\+?(?P<tag>.*?)[-+]?%\}", re.S)
_STRING = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')""")
_IDENT = re.compile(r"(?<![\w.])([A-Za-z_]\w*)")
_FILTER_NAME = re.compile(r"\|\s*([A-Za-z_]\w*)")
_RAW_OPEN = {"raw": "endraw", "verbatim": "endverbatim", "comment": "endcomment"}
_MAX_INCLUDE_DEPTH = 5


@dataclass(slots=True)
class Output:
    """One ``{{ ... }}`` expression that is written without escaping."""

    roots: tuple[str, ...]  # context variables it is built from
    line: int
    col: int
    snippet: str
    reason: str  # "|safe" / "autoescape off"
    template: str = ""  # path of the file this output lives in (set when collected through includes)
    plain: bool = False  # escaped by the engine's defaults: unsafe only when the engine runs with autoescape off


@dataclass(slots=True)
class TemplateInfo:
    path: str
    lines: list[str]
    outputs: list[Output] = field(default_factory=list)
    includes: list[str] = field(default_factory=list)


def is_template_name(name: str) -> bool:
    return name.lower().endswith(TEMPLATE_SUFFIXES)


def _split_filters(expr: str) -> list[str]:
    """Split ``a.b|f1|f2(x)`` on top-level pipes (not inside strings or brackets)."""
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    i = 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0 and expr[i + 1: i + 2] != "|":
            parts.append(expr[start:i])
            start = i + 1
        i += 1
    parts.append(expr[start:])
    return parts


def _identifiers(expr: str) -> list[str]:
    text = _STRING.sub('""', expr)
    text = _FILTER_NAME.sub("|", text)
    return [m for m in _IDENT.findall(text) if m not in _KEYWORDS]


class _Parser:
    def __init__(self, path: str, text: str) -> None:
        self.info = TemplateInfo(path, text.splitlines())
        self.text = text
        self.escape_stack: list[bool] = [True]
        self.alias: dict[str, tuple[str, ...]] = {}
        self.macro_params: list[set[str]] = []
        self.line_starts = [0]
        for m in re.finditer("\n", text):
            self.line_starts.append(m.end())

    def position(self, offset: int) -> tuple[int, int]:
        lo, hi = 0, len(self.line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.line_starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1, offset - self.line_starts[lo]

    def roots(self, expr: str) -> tuple[str, ...]:
        shadowed = set().union(*self.macro_params) if self.macro_params else set()
        out: list[str] = []
        for name in _identifiers(expr):
            if name in shadowed:
                continue
            for r in self.alias.get(name, (name,)):
                if r not in out:
                    out.append(r)
        return tuple(out)

    def run(self) -> TemplateInfo:
        pos = 0
        while True:
            m = _TOKEN.search(self.text, pos)
            if m is None:
                break
            pos = m.end()
            if m.group("out") is not None:
                self.output(m)
            elif m.group("tag") is not None:
                skip = self.tag(m)
                if skip:
                    pos = skip
        return self.info

    def output(self, m: re.Match[str]) -> None:
        parts = _split_filters(m.group("out"))
        base, filters = parts[0].strip(), [re.match(r"\s*(\w+)", f) for f in parts[1:]]
        names = [f.group(1) for f in filters if f]
        if not base or base[0] in "\"'" or base[0].isdigit():
            return  # a literal is not attacker-controlled
        if any(n in _NEUTRALISING for n in names):
            return
        roots = self.roots(m.group("out"))
        if not roots:
            return
        if any(n in _SAFE_FILTERS for n in names):
            reason, plain = "|safe", False
        elif not self.escape_stack[-1]:
            reason, plain = "autoescape off", False
        else:
            reason, plain = "autoescape disabled in the engine", True
        line, col = self.position(m.start())
        snippet = self.info.lines[line - 1].strip()[:200] if line - 1 < len(self.info.lines) else ""
        self.info.outputs.append(Output(roots, line, col, snippet, reason, self.info.path, plain))

    def tag(self, m: re.Match[str]) -> int:
        body = m.group("tag").strip()
        word, _, rest = body.partition(" ")
        rest = rest.strip()
        if word in _RAW_OPEN:
            end = re.compile(r"\{%-?\s*" + _RAW_OPEN[word] + r"\s*-?%\}")
            e = end.search(self.text, m.end())
            return e.end() if e else len(self.text)
        if word == "autoescape":
            self.escape_stack.append(rest.lower() not in {"off", "false"})
        elif word == "endautoescape":
            if len(self.escape_stack) > 1:
                self.escape_stack.pop()
        elif word == "for":
            fm = re.match(r"(.+?)\s+in\s+(.+)$", rest, re.S)
            if fm:
                sources = self.roots(fm.group(2))
                for target in re.split(r"[,\s()]+", fm.group(1)):
                    if target and target not in _KEYWORDS:
                        self.alias[target] = sources
        elif word == "set":
            sm = re.match(r"([\w,\s]+?)\s*=\s*(.+)$", rest, re.S)
            if sm:
                sources = self.roots(sm.group(2))
                for target in re.split(r"[,\s]+", sm.group(1)):
                    if target:
                        self.alias[target] = sources
        elif word == "with":
            for name, value in re.findall(r"(\w+)\s*=\s*([^\s]+)", rest):
                self.alias[name] = self.roots(value)
            for value, name in re.findall(r"(\S+)\s+as\s+(\w+)", rest):
                self.alias[name] = self.roots(value)
        elif word == "macro":
            args = rest[rest.find("(") + 1:] if "(" in rest else ""
            self.macro_params.append({n for n in re.findall(r"(?<![\w.=])([A-Za-z_]\w*)\s*(?:=|,|\))", args)})
        elif word == "endmacro":
            if self.macro_params:
                self.macro_params.pop()
        elif word in {"include", "extends", "import", "from"}:
            s = _STRING.search(rest)
            if s:
                self.info.includes.append(s.group(1)[1:-1])
        return 0


def parse_template(path: str, text: str) -> TemplateInfo | None:
    """Analyse one template file; None when it contains no template syntax at all."""
    low = path.lower()
    if low.endswith((".ejs", ".hbs", ".handlebars")):
        from securescan.analysis.js_templates import parse_ejs, parse_handlebars

        return parse_ejs(path, text) if low.endswith(".ejs") else parse_handlebars(path, text)
    if "{{" not in text and "{%" not in text:
        return None
    return _Parser(path, text).run()


# ---------------------------------------------------------------------------------------------------------------
class TemplateIndex:
    """All templates of a scan, looked up by the name the Python code renders them under."""

    def __init__(self) -> None:
        self.by_path: dict[str, TemplateInfo] = {}

    def __bool__(self) -> bool:
        return bool(self.by_path)

    def add(self, info: TemplateInfo) -> None:
        self.by_path[info.path] = info

    def resolve(self, name: str, near: str = "") -> list[TemplateInfo]:
        """Templates a render call for ``name`` can mean (a suffix match; the closest directory wins)."""
        name = name.lstrip("/")
        if not name:
            return []
        names = [name] if name.lower().endswith(TEMPLATE_SUFFIXES) else [name + s for s in _VIEW_SUFFIXES]
        hits = [t for p, t in self.by_path.items() if any(p == n or p.endswith("/" + n) for n in names)]
        if len(hits) > 1 and near:
            def shared(t: TemplateInfo) -> int:
                n = 0
                for a, b in zip(t.path.split("/"), near.split("/"), strict=False):
                    if a != b:
                        break
                    n += 1
                return n
            best = max(shared(t) for t in hits)
            hits = [t for t in hits if shared(t) == best]
        return hits

    def outputs(self, template: TemplateInfo, *, include_plain: bool) -> list[Output]:
        """Unescaped outputs of ``template`` and of every template that shares its context."""
        out: list[Output] = []
        seen: set[str] = set()

        def visit(t: TemplateInfo, depth: int) -> None:
            if t.path in seen or depth > _MAX_INCLUDE_DEPTH:
                return
            seen.add(t.path)
            out.extend(o for o in t.outputs if include_plain or not o.plain)
            for inc in t.includes:
                for target in self.resolve(inc, t.path):
                    visit(target, depth + 1)

        visit(template, 0)
        return out
