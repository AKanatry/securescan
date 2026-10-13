"""Hard-coded secret detection: provider token formats, private keys and credential-looking assignments.

Findings never contain the full secret: snippets and messages carry a masked form.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from collections.abc import Callable
from itertools import pairwise
from typing import cast

from securescan.analysis.scope import ModuleInfo
from securescan.model import Confidence, Finding, Location, Severity
from securescan.rules.catalog import get_rule

Emit = Callable[[Finding], None]

_PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Stripe webhook secret", re.compile(r"\bwhsec_[A-Za-z0-9]{24,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{40,}\b")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
]
# every provider pattern starts with one of these literals: lines without any cannot match, so skip the twelve searches
_PROVIDER_PREFILTER = re.compile(r"AKIA|ASIA|gh[pousr]_|github_pat_|xox[baprs]-|[sr]k_live_|AIza|SG\.|npm_|whsec_|sk-|eyJ")
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")
_KEY_BODY = re.compile(r"[A-Za-z0-9+/=]{40,}")
_URL_CREDS = re.compile(r"\b[a-z][a-z0-9+.\-]*://([^\s:/@'\"]+):([^\s@/'\"]{3,})@[^\s/'\"]+", re.I)

_SECRET_WORDS = {"password", "passwd", "pwd", "pw", "passphrase", "secret", "token", "apikey", "credential",
                 "credentials", "secretkey", "privatekey", "accesskey", "authkey"}
_PAIRS = {("api", "key"), ("secret", "key"), ("private", "key"), ("access", "key"), ("auth", "key"),
          ("access", "token"), ("client", "secret"), ("auth", "token")}
_NEUTRAL_LAST = {"url", "uri", "path", "file", "name", "field", "label", "prefix", "suffix", "type", "header",
                 "endpoint", "id", "expiry", "expires", "length", "size", "min", "max", "regex", "pattern", "param",
                 "params", "env", "var", "var_name", "help", "prompt", "hint", "required", "enabled", "kind", "mode",
                 "location", "dir", "directory", "claim", "attr", "attribute", "key_name", "text", "message", "error",
                 "format", "algorithm", "alg", "scheme", "ttl", "timeout", "count", "limit", "len", "model", "hash"}
_PLACEHOLDER = re.compile(
    r"(?i)^(?:<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|\*+|x{3,}|\.{3,}|none|null|true|false|changeme|change_me|"
    r"your[_\- ].*|example.*|placeholder.*|dummy.*|redacted|todo|fixme|insert.*|enter.*|secret|password|passwd|"
    r"token|string|value|test|testing|xxx.*|<.*)$")
_WORD_SPLIT = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 8:
        return v[:1] + "*" * (len(v) - 1)
    return f"{v[:4]}{'*' * min(len(v) - 6, 12)}{v[-2:]}"


def is_secret_name(name: str) -> bool:
    words = [w.lower() for w in _WORD_SPLIT.findall(name)]
    if not words:
        return False
    if words[-1] in _NEUTRAL_LAST:
        return False
    if any(w in _SECRET_WORDS for w in words):
        return True
    return any(pair in _PAIRS for pair in pairwise(words))


def _looks_secret_value(v: str) -> tuple[bool, Confidence]:
    s = v.strip()
    if len(s) < 4 or _PLACEHOLDER.match(s) or (" " in s and len(s.split()) > 3):
        return False, Confidence.LOW
    if s.startswith(("http://", "https://", "/")) and "@" not in s:
        return False, Confidence.LOW
    if re.fullmatch(r"[a-z_]+(\.[a-z_]+)+", s):  # dotted identifier / config path
        return False, Confidence.LOW
    if re.fullmatch(r"[A-Z][a-z]+", s):  # a capitalised word is a label ("Secrets"), not a password
        return False, Confidence.LOW
    if re.fullmatch(r"[a-z]+-[a-z]+", s):  # a two-word option value such as "same-origin" or "no-cache"
        return False, Confidence.LOW
    ent = entropy(s)
    mixed = sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")) >= 2
    if len(s) >= 12 and ent >= 3.2 and mixed:
        return True, Confidence.HIGH
    if len(s) >= 6:
        return True, Confidence.MEDIUM
    return True, Confidence.LOW


class SecretScanner:
    def __init__(self, emit: Emit) -> None:
        self.emit = emit

    def finding(self, rule_key: str, module: ModuleInfo, line: int, col: int, message: str, secret: str,
                confidence: Confidence, severity: Severity | None = None) -> None:
        rule = get_rule(rule_key)
        raw_line = module.line_text(line).strip()
        snippet = raw_line.replace(secret, mask(secret)) if secret else raw_line
        loc = Location(module.path, line, col, line, col + len(secret))
        f = Finding(
            rule_id=rule.id, rule_name=rule.name, title=rule.title, category=rule.category, cwe=rule.cwe,
            owasp=rule.owasp, severity=severity or Severity.parse(rule.severity), confidence=confidence,
            message=message, location=loc, snippet=snippet[:300], remediation=rule.remediation,
        )
        f.compute_fingerprint()
        self.emit(f)

    def scan_module(self, module: ModuleInfo) -> None:
        self._scan_text(module)
        self._scan_ast(module)

    # -- raw text: provider tokens, private keys, credentials in URLs -----------------------
    def _scan_text(self, module: ModuleInfo) -> None:
        for i, line in enumerate(module.lines, start=1):
            if len(line) > 4000:
                continue
            m_key = _PRIVATE_KEY.search(line) if "BEGIN" in line and "PRIVATE KEY" in line else None
            if m_key:
                # a header alone (e.g. in code that *searches* for keys) is not a key: require base64 body text
                tail = line[m_key.end():] + " ".join(module.lines[i:i + 3])
                if _KEY_BODY.search(tail):
                    self.finding("private-key", module, i, 0, "Private key material embedded in source", "",
                                 Confidence.HIGH)
            if _PROVIDER_PREFILTER.search(line):
                for label, pat in _PROVIDER_PATTERNS:
                    m = pat.search(line)
                    if m:
                        self.finding("provider-token", module, i, m.start(), f"{label} found in source",
                                     m.group(0), Confidence.HIGH)
                        break
            m = _URL_CREDS.search(line) if "://" in line and "@" in line else None
            if m and not _PLACEHOLDER.match(m.group(2)) and m.group(2).lower() not in {"password", "pass", "pwd"}:
                self.finding("hardcoded-secret", module, i, m.start(), "Credentials embedded in a URL",
                             m.group(2), Confidence.MEDIUM)

    # -- AST: assignments, keyword arguments, dict literals, comparisons -------------------------
    def _scan_ast(self, module: ModuleInfo) -> None:
        for fn in module.all_funcs:
            for node in fn.nodes:  # list[Any]: dispatched on exact node type below
                t = type(node)
                if t is ast.Assign:
                    for tgt in node.targets:
                        self._check_pair(module, _target_name(tgt), node.value, node)
                elif t is ast.AnnAssign:
                    if node.value is not None:
                        self._check_pair(module, _target_name(node.target), node.value, node)
                elif t is ast.keyword:
                    if node.arg:
                        self._check_pair(module, node.arg, node.value, node.value)
                elif t is ast.Dict:
                    for k, v in zip(node.keys, node.values, strict=True):
                        if isinstance(k, ast.Constant) and isinstance(k.value, str):
                            self._check_pair(module, k.value, v, v)
                elif t is ast.Compare:
                    if len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq):
                        left, right = node.left, node.comparators[0]
                        for a, b in ((left, right), (right, left)):
                            nm = _target_name(a)
                            if nm and isinstance(b, ast.Constant) and isinstance(b.value, str):
                                self._check_pair(module, nm, b, node)
                elif t is ast.FunctionDef or t is ast.AsyncFunctionDef:
                    self._check_defaults(module, node.args)

    def _check_defaults(self, module: ModuleInfo, args: ast.arguments) -> None:
        pos = [*args.posonlyargs, *args.args]
        for a, d in zip(pos[len(pos) - len(args.defaults):], args.defaults, strict=False):
            self._check_pair(module, a.arg, d, d)
        for a, kd in zip(args.kwonlyargs, args.kw_defaults, strict=True):
            if kd is not None:
                self._check_pair(module, a.arg, kd, kd)

    def _check_pair(self, module: ModuleInfo, name: str | None, value: ast.expr, at: ast.AST) -> None:
        if not name or not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return
        if not is_secret_name(name):
            return
        ok, conf = _looks_secret_value(value.value)
        if not ok:
            return
        if name.lower().endswith(("credentials", "credential")) and re.fullmatch(r"[a-z]+", value.value):
            return  # `credentials: "include"` is the fetch API's option, not a password
        line = cast("int", getattr(at, "lineno", 0) or getattr(value, "lineno", 1))
        self.finding("hardcoded-secret", module, line, getattr(value, "col_offset", 0),
                     f"Hard-coded value assigned to `{name}`", value.value, conf)


def _target_name(t: ast.AST) -> str | None:
    if isinstance(t, ast.Name):
        return t.id
    if isinstance(t, ast.Attribute):
        return t.attr
    if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
        return t.slice.value
    return None


def detect_secrets(modules: list[ModuleInfo], emit: Emit) -> None:
    sc = SecretScanner(emit)
    for m in modules:
        sc.scan_module(m)
