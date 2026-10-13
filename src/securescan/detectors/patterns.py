"""AST pattern detectors: insecure API usage that does not need data-flow to be recognised."""

from __future__ import annotations

import ast
import re
from collections.abc import Callable

from securescan.analysis.project import UNKNOWN, Project
from securescan.analysis.scope import FuncInfo
from securescan.model import Confidence, Finding, Location, Severity
from securescan.rules.catalog import get_rule

Emit = Callable[[Finding], None]

_SENSITIVE_CTX = re.compile(r"(?i)(token|secret|passw|pwd|nonce|salt|otp|csrf|session|api_?key|auth|reset|"
                            r"activation|verification|invite|credential|private_?key|secret_?key)")
_PASSWORD_CTX = re.compile(r"(?i)(passw|pwd|credential|hash_password|set_password)")
_SQL_WORDS = re.compile(r"(?i)\b(select|insert\s+into|update|delete\s+from|drop|create|alter|where|from|union)\b")
_RANDOM_FUNCS = frozenset({"random", "randint", "choice", "choices", "randrange", "getrandbits", "sample",
                           "randbytes", "uniform"})
_WEAK_HASHES = frozenset({"md5", "sha1", "md4", "md2"})
_WEAK_CIPHER_CALLS = frozenset({
    "Crypto.Cipher.DES.new", "Crypto.Cipher.ARC4.new", "Crypto.Cipher.ARC2.new", "Crypto.Cipher.Blowfish.new",
    "Cryptodome.Cipher.DES.new", "Cryptodome.Cipher.ARC4.new", "Cryptodome.Cipher.ARC2.new",
    "Cryptodome.Cipher.Blowfish.new", "Crypto.Cipher.XOR.new",
})
_WEAK_CIPHER_ATTRS = frozenset({
    "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES",
    "cryptography.hazmat.primitives.ciphers.algorithms.ARC4",
    "cryptography.hazmat.primitives.ciphers.algorithms.Blowfish",
    "cryptography.hazmat.primitives.ciphers.algorithms.IDEA",
    "cryptography.hazmat.decrepit.ciphers.algorithms.ARC4",
})
# call -> index of the key/secret argument
_KEY_ARG = {
    "hmac.new": 0, "hmac.digest": 0, "jwt.encode": 1, "jwt.decode": 1, "cryptography.fernet.Fernet": 0,
    "Crypto.Cipher.AES.new": 0, "Cryptodome.Cipher.AES.new": 0, "itsdangerous.URLSafeSerializer": 0,
    "itsdangerous.URLSafeTimedSerializer": 0, "itsdangerous.TimedSerializer": 0,
    "jsonwebtoken.sign": 1, "jsonwebtoken.verify": 1,
}
_JINJA_ENVIRONMENTS = frozenset({
    "jinja2.Environment", "jinja2.environment.Environment", "jinja2.sandbox.SandboxedEnvironment",
    "jinja2.sandbox.ImmutableSandboxedEnvironment",
})
_SUBPROCESS = frozenset({"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
                         "subprocess.Popen"})
_WEAK_TLS = frozenset({"PROTOCOL_SSLv2", "PROTOCOL_SSLv3", "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1", "SSLv2",
                       "SSLv3", "TLSv1", "TLSv1_1"})
_BIND_FUNCS = frozenset({"run", "bind", "serve", "listen", "start_server", "create_server", "HTTPServer",
                         "TCPServer", "ThreadingHTTPServer", "ThreadingTCPServer", "UDPServer"})


def _const(node: ast.AST | None) -> object:
    return node.value if isinstance(node, ast.Constant) else _MISSING


_MISSING = object()


def _is_static_str(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_static_str(node.left) and _is_static_str(node.right)
    return False


class PatternDetector:
    def __init__(self, project: Project, emit: Emit, audit: bool = False) -> None:
        self.project = project
        self.emit = emit
        self.audit = audit  # enables hygiene rules whose precision depends on data-flow context (SS026/SS027)
        self.fn: FuncInfo | None = None

    # ---------------------------------------------------------------- helpers
    def finding(self, rule_key: str, node: ast.AST, message: str, *, confidence: Confidence = Confidence.HIGH,
                severity: Severity | None = None, tags: list[str] | None = None) -> None:
        assert self.fn is not None
        rule = get_rule(rule_key)
        m = self.fn.module
        line = getattr(node, "lineno", 1)
        loc = Location(m.path, line, getattr(node, "col_offset", 0), getattr(node, "end_lineno", 0) or line,
                       getattr(node, "end_col_offset", 0) or 0)
        f = Finding(
            rule_id=rule.id, rule_name=rule.name, title=rule.title, category=rule.category, cwe=rule.cwe,
            owasp=rule.owasp, severity=severity if severity is not None else Severity.parse(rule.severity),
            confidence=confidence, message=message, location=loc, snippet=m.line_text(line).strip()[:300],
            remediation=rule.remediation, tags=tags or [],
        )
        f.compute_fingerprint()
        self.emit(f)

    def qual(self, node: ast.expr) -> str:
        assert self.fn is not None
        return self.project.qualifier(self.fn).qualify(node)

    @staticmethod
    def kw(call: ast.Call) -> dict[str, ast.expr]:
        return {k.arg: k.value for k in call.keywords if k.arg}

    # ---------------------------------------------------------------- driver
    def run(self, fn: FuncInfo) -> None:
        self.fn = fn
        for node in fn.nodes:
            t = type(node)
            if t is ast.Call:
                self.check_call(node)
            elif t is ast.Assign:
                self.check_assign(node)
            elif t is ast.Attribute:
                self.check_attribute(node)
            elif t is ast.AnnAssign and node.value is not None:
                self.check_assign_target(node.target, node.value, node)
        if fn.node is not None:
            self.check_decorators(fn)

    # ---------------------------------------------------------------- calls
    def check_call(self, call: ast.Call) -> None:
        q = self.qual(call.func)
        kws = self.kw(call)
        tail = q.rsplit(".", 1)[-1]

        # weak hashes
        if q in {f"hashlib.{h}" for h in _WEAK_HASHES} or q in {"Crypto.Hash.MD5.new", "Crypto.Hash.SHA.new",
                                                               "Cryptodome.Hash.MD5.new", "Cryptodome.Hash.SHA.new"} \
                or (q == "hashlib.new" and call.args and _const(call.args[0]) in _WEAK_HASHES) \
                or (q.startswith("cryptography.hazmat.primitives.hashes.") and tail in {"MD5", "SHA1"}):
            ufs = kws.get("usedforsecurity")
            if not (isinstance(ufs, ast.Constant) and ufs.value is False):
                ctx_text = ast.unparse(call)[:200] + " " + (self.fn.name if self.fn else "")
                pw = bool(_PASSWORD_CTX.search(ctx_text))
                algo = tail.upper()
                if tail == "new" and call.args and isinstance(_const(call.args[0]), str):
                    algo = str(_const(call.args[0])).upper()
                self.finding("weak-hash", call,
                             f"{algo} is cryptographically broken" + (" and is being used on credential-like data" if pw else ""),
                             confidence=Confidence.HIGH if pw else Confidence.MEDIUM,
                             severity=Severity.HIGH if pw else Severity.MEDIUM)

        # Jinja2 environments escape nothing unless asked to
        if q in _JINJA_ENVIRONMENTS and not any(k.arg is None for k in call.keywords):
            esc = kws.get("autoescape")
            if esc is None:
                self.finding("jinja-autoescape-disabled", call,
                             "Jinja2 Environment without autoescape: Jinja's default is no escaping",
                             confidence=Confidence.MEDIUM)
            elif isinstance(esc, ast.Constant) and not esc.value:
                self.finding("jinja-autoescape-disabled", call, "Jinja2 Environment created with autoescape disabled",
                             confidence=Confidence.HIGH)

        if self.fn is not None and self.fn.module.language == "javascript":
            self.check_js_call(call, q, kws)

        # weak ciphers / ECB
        if q in _WEAK_CIPHER_CALLS or q in _WEAK_CIPHER_ATTRS:
            self.finding("weak-cipher", call, f"`{tail}` is a broken or obsolete cipher")
        if q.endswith("AES.new"):
            for a in call.args[1:2]:
                if isinstance(a, ast.Attribute) and a.attr == "MODE_ECB":
                    self.finding("weak-cipher", call, "AES in ECB mode leaks plaintext structure")
        if q.endswith("modes.ECB"):
            self.finding("weak-cipher", call, "ECB mode leaks plaintext structure")

        # TLS verification
        v = kws.get("verify")
        if isinstance(v, ast.Constant) and v.value is False and not q.startswith("jwt."):
            self.finding("tls-verification-disabled", call, f"`verify=False` passed to `{_short(q)}`")
        if q in {"ssl._create_unverified_context"}:
            self.finding("tls-verification-disabled", call, "Unverified SSL context created")
        cr = kws.get("cert_reqs")
        if isinstance(cr, ast.Constant) and cr.value in {"CERT_NONE", 0}:
            self.finding("tls-verification-disabled", call, "cert_reqs=CERT_NONE disables certificate validation")
        if q == "ssl.wrap_socket":
            self.finding("weak-tls-version", call, "`ssl.wrap_socket` is deprecated, does not verify hostnames by default",
                         severity=Severity.MEDIUM)

        # debug mode
        if tail == "run" and self._debug_true(kws) and self._uses("flask", "werkzeug", "fastapi", "uvicorn", "aiohttp",
                                                                   "bottle", "starlette"):
            self.finding("debug-enabled", call, "Application started with debug=True")

        # yaml
        if q in {"yaml.load", "yaml.load_all"}:
            loader = kws.get("Loader") or (call.args[1] if len(call.args) > 1 else None)
            lname = self.qual(loader).rsplit(".", 1)[-1] if loader is not None else ""
            if lname not in {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}:
                self.finding("unsafe-yaml-load", call, "yaml.load without a safe loader can instantiate arbitrary objects")

        # subprocess / os.system with dynamic commands
        if not self.audit:
            pass
        elif q in _SUBPROCESS:
            sh = kws.get("shell")
            if sh is not None and not (isinstance(sh, ast.Constant) and not sh.value):
                arg = call.args[0] if call.args else kws.get("args")
                if arg is not None and not _is_static_str(arg) and not isinstance(arg, ast.List | ast.Tuple):
                    self.finding("shell-true", call, f"`{_short(q)}(..., shell=True)` with a dynamically built command",
                                 confidence=Confidence.MEDIUM)
        elif q in {"os.system", "os.popen"} and call.args and not _is_static_str(call.args[0]):
            self.finding("shell-true", call, f"`{q}` runs a dynamically built command through the shell",
                         confidence=Confidence.MEDIUM)

        # SQL string building
        if self.audit and tail in {"execute", "executemany", "executescript"} and call.args:
            self.check_sql_building(call)

        # temp files
        if q == "tempfile.mktemp":
            self.finding("insecure-temp-file", call, "tempfile.mktemp() is race-prone")

        # JWT
        if q in {"jwt.decode", "jose.jwt.decode", "jwt.api_jwt.decode"} or (q.endswith(".decode") and "jwt" in q):
            vf = kws.get("verify")
            opts = kws.get("options")
            off = isinstance(vf, ast.Constant) and vf.value is False
            if isinstance(opts, ast.Dict):
                for k, val in zip(opts.keys, opts.values, strict=True):
                    if isinstance(k, ast.Constant) and k.value == "verify_signature" and \
                            isinstance(val, ast.Constant) and val.value is False:
                        off = True
            algs = kws.get("algorithms")
            if isinstance(algs, ast.List | ast.Tuple) and any(
                    isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in algs.elts):
                off = True
            if off:
                self.finding("jwt-verification-disabled", call, "JWT decoded without signature verification")

        # archive extraction
        if tail == "extractall" and "filter" not in kws:
            recv_t = None
            if isinstance(call.func, ast.Attribute):
                recv_t = self.project.qualifier(self.fn).type_of(call.func.value)  # type: ignore[arg-type]
            if recv_t == "tarfile.TarFile":
                self.finding("archive-traversal", call, "tarfile.extractall() without a `filter` argument")
            elif recv_t is None and self._uses("tarfile") and not self._uses("zipfile"):
                self.finding("archive-traversal", call, "extractall() on an archive without a `filter` argument",
                             confidence=Confidence.LOW)
        if q == "shutil.unpack_archive" and "filter" not in kws:
            self.finding("archive-traversal", call, "shutil.unpack_archive() without a `filter` argument",
                         confidence=Confidence.MEDIUM)

        # permissive modes
        if q in {"os.chmod", "os.fchmod", "os.lchmod"} and len(call.args) >= 2:
            mode = _const(call.args[1])
            if isinstance(mode, int) and mode & 0o002:
                self.finding("permissive-file-mode", call, f"File mode {oct(mode)} is world-writable")
        if q == "os.umask" and call.args and _const(call.args[0]) == 0:
            self.finding("permissive-file-mode", call, "umask(0) creates world-writable files",
                         severity=Severity.LOW, confidence=Confidence.MEDIUM)
        if q in {"os.makedirs", "os.mkdir"}:
            mode = kws.get("mode") or (call.args[1] if len(call.args) > 1 else None)
            m = _const(mode)
            if isinstance(m, int) and m & 0o002:
                self.finding("permissive-file-mode", call, f"Directory mode {oct(m)} is world-writable")

        # bind to all interfaces
        if tail in _BIND_FUNCS:
            candidates: list[ast.expr | None] = [*call.args, kws.get("host"), kws.get("address"), kws.get("bind")]
            for arg_node in candidates:
                if arg_node is None:
                    continue
                for c in ast.walk(arg_node):
                    if isinstance(c, ast.Constant) and c.value in {"0.0.0.0", "::"}:
                        self.finding("bind-all-interfaces", call, "Service binds to all network interfaces",
                                     confidence=Confidence.MEDIUM)
                        break
        # cookies
        if tail == "set_cookie" and isinstance(call.func, ast.Attribute):
            missing = [k for k in ("secure", "httponly") if not self._truthy(kws.get(k))]
            if missing and not any(k.arg is None for k in call.keywords):
                self.finding("insecure-cookie", call, f"Cookie set without {' / '.join(missing)}",
                             confidence=Confidence.MEDIUM)
        key_index = _KEY_ARG.get(q)
        if key_index is not None:
            arg = call.args[key_index] if len(call.args) > key_index else kws.get("key")
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str | bytes) and len(arg.value) >= 8:
                self.finding("hardcoded-secret", call, f"Hard-coded cryptographic key passed to `{_short(q)}`",
                             confidence=Confidence.MEDIUM)
        # insecure random in sensitive call context is handled in assign / return checks

    # ---------------------------------------------------------------- JavaScript / TypeScript
    def check_js_call(self, call: ast.Call, q: str, kws: dict[str, ast.expr]) -> None:
        assert self.fn is not None
        first = call.args[0] if call.args else None
        text = first.value.lower() if isinstance(first, ast.Constant) and isinstance(first.value, str) else ""
        if q == "crypto.createHash" and text in _WEAK_HASHES | {"ripemd160", "md5-sha1"}:
            ctx_text = ast.unparse(call)[:200] + " " + self.fn.name
            pw = bool(_PASSWORD_CTX.search(ctx_text))
            self.finding("weak-hash", call,
                         f"{text.upper()} is cryptographically broken" + (" and is being used on credential-like data" if pw else ""),
                         confidence=Confidence.HIGH if pw else Confidence.MEDIUM,
                         severity=Severity.HIGH if pw else Severity.MEDIUM)
        if q in {"crypto.createCipher", "crypto.createDecipher"}:
            self.finding("weak-cipher", call, f"`{q.split('.')[-1]}` is deprecated: no IV, a weak key derivation")
        if q in {"crypto.createCipheriv", "crypto.createDecipheriv"} and (
                "ecb" in text or text.startswith(("des", "rc4", "bf-", "rc2", "idea"))):
            self.finding("weak-cipher", call, f"`{text}` is a broken or obsolete cipher mode")
        # TLS verification switched off in an options object (https.request, axios, tls.connect, new https.Agent ...)
        for options in [*call.args, *kws.values()]:
            if isinstance(options, ast.Dict):
                for k, val in zip(options.keys, options.values, strict=True):
                    if isinstance(k, ast.Constant) and k.value in {"rejectUnauthorized", "strictSSL"} \
                            and isinstance(val, ast.Constant) and val.value is False:
                        self.finding("tls-verification-disabled", call, f"`{k.value}: false` disables certificate validation")
        # XML parsers that expand external entities (libxmljs: ``parseXml(xml, {noent: true})``)
        if q.endswith((".parseXml", ".parseXmlString")) and q.split(".")[0] in {"libxmljs", "libxmljs2"}:
            for options in [*call.args[1:], *kws.values()]:
                options = self._const_value(options)
                if isinstance(options, ast.Dict) and any(
                        isinstance(k, ast.Constant) and k.value == "noent" and self._truthy(val)
                        for k, val in zip(options.keys, options.values, strict=True)):
                    self.finding("xxe", call, "XML is parsed with entity substitution enabled (`noent: true`), which "
                                              "resolves external entities")
        # JWT
        if q == "jsonwebtoken.verify":
            for options in call.args[2:3]:
                options = self._const_value(options)
                if isinstance(options, ast.Dict):
                    for k, val in zip(options.keys, options.values, strict=True):
                        if isinstance(k, ast.Constant) and k.value == "algorithms" and isinstance(val, ast.List) and any(
                                isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in val.elts):
                            self.finding("jwt-verification-disabled", call, "jwt.verify accepts unsigned tokens (algorithm none)")
        # Express cookies
        if q == "express.Response.cookie":
            cookie_opts: ast.expr | None = call.args[2] if len(call.args) > 2 else None
            flags: dict[str, bool] = {}
            if isinstance(cookie_opts, ast.Dict):
                for k, val in zip(cookie_opts.keys, cookie_opts.values, strict=True):
                    if isinstance(k, ast.Constant) and k.value in {"httpOnly", "secure"}:
                        flags[str(k.value)] = self._truthy(val)
            elif cookie_opts is not None:
                return  # built elsewhere: cannot tell
            missing = [name for name in ("secure", "httpOnly") if not flags.get(name)]
            if missing:
                self.finding("insecure-cookie", call, f"Cookie set without {' / '.join(missing)}", confidence=Confidence.MEDIUM)

    def _const_value(self, node: ast.expr) -> ast.expr:
        """An options object passed by name: follow a module-level constant to its literal."""
        if isinstance(node, ast.Name) and self.fn is not None:
            local = self._resolve_single_assignment(node)
            if local is not node:
                return local
            value = self.fn.module.const_values.get(node.id)
            if value is not None:
                return value
        return node

    def _debug_true(self, kws: dict[str, ast.expr]) -> bool:
        d = kws.get("debug")
        return isinstance(d, ast.Constant) and d.value is True

    @staticmethod
    def _truthy(node: ast.expr | None) -> bool:
        return node is not None and not (isinstance(node, ast.Constant) and not node.value)

    def _uses(self, *prefixes: str) -> bool:
        assert self.fn is not None
        return any(self.fn.module.uses_framework(p) for p in prefixes)

    # ---------------------------------------------------------------- SQL building
    def check_sql_building(self, call: ast.Call) -> None:
        arg = call.args[0]
        expr = self._resolve_single_assignment(arg)
        built = self._built_sql(expr)
        if built is None:
            return
        self.finding("sql-string-building", call, built, confidence=Confidence.MEDIUM)

    def _resolve_single_assignment(self, node: ast.expr) -> ast.expr:
        if isinstance(node, ast.Name) and self.fn is not None:
            values: list[ast.expr] = []
            for n in self.fn.nodes:
                if (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == node.id for t in n.targets)) or (isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == node.id):
                    values.append(n.value)
            if len(values) == 1:
                return values[0]
        return node

    def _built_sql(self, e: ast.expr) -> str | None:
        parts_const: list[str] = []
        dynamic: list[ast.expr] = []

        def collect(n: ast.expr) -> bool:
            if isinstance(n, ast.Constant):
                if isinstance(n.value, str):
                    parts_const.append(n.value)
                return True
            if isinstance(n, ast.JoinedStr):
                for v in n.values:
                    if isinstance(v, ast.Constant):
                        parts_const.append(str(v.value))
                    elif isinstance(v, ast.FormattedValue):
                        dynamic.append(v.value)
                return True
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add | ast.Mod):
                collect(n.left)
                if isinstance(n.op, ast.Mod):
                    r = n.right
                    dynamic.extend(r.elts if isinstance(r, ast.Tuple) else [r])
                else:
                    collect(n.right)
                return True
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "format" \
                    and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str):
                parts_const.append(n.func.value.value)
                dynamic.extend(n.args)
                dynamic.extend(k.value for k in n.keywords)
                return True
            if isinstance(n, ast.Name | ast.Attribute | ast.Call | ast.Subscript):
                dynamic.append(n)
                return True
            return False

        if not isinstance(e, ast.JoinedStr | ast.BinOp | ast.Call):
            return None
        if not collect(e):
            return None
        text = " ".join(parts_const)
        if not dynamic or not _SQL_WORDS.search(text):
            return None
        unsafe = [d for d in dynamic if not _provably_safe(d)]
        if not unsafe:
            return None
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Mod) and not unsafe:
            return None
        return "SQL statement is built with string formatting/concatenation; use parameterized queries"

    # ---------------------------------------------------------------- assignments
    def check_assign(self, node: ast.Assign) -> None:
        for t in node.targets:
            self.check_assign_target(t, node.value, node)

    def check_assign_target(self, target: ast.expr, value: ast.expr, node: ast.AST) -> None:
        name = None
        if isinstance(target, ast.Name):
            name = target.id
        elif isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                and isinstance(target.slice.value, str):
            name = target.slice.value
        if name is None:
            return
        v = value.value if isinstance(value, ast.Constant) else _MISSING
        if name == "DEBUG" and v is True and self._django_settings_like():
            self.finding("debug-enabled", node, "DEBUG = True")
        elif name == "debug" and v is True and isinstance(target, ast.Attribute):
            self.finding("debug-enabled", node, "Application debug flag enabled")
        if name == "ALLOWED_HOSTS" and isinstance(value, ast.List | ast.Tuple) and any(
                isinstance(e, ast.Constant) and e.value == "*" for e in value.elts):
            self.finding("wildcard-allowed-hosts", node, "ALLOWED_HOSTS contains '*'")
        if name in {"WTF_CSRF_ENABLED", "CSRF_ENABLED"} and v is False:
            self.finding("csrf-disabled", node, f"{name} = False")
        if name in {"SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY",
                    "SESSION_COOKIE_HTTP_ONLY"} and v is False:
            self.finding("insecure-cookie", node, f"{name} = False", confidence=Confidence.HIGH)
        if name == "check_hostname" and v is False:
            self.finding("tls-verification-disabled", node, "check_hostname disabled")
        if name == "verify_mode" and isinstance(value, ast.Attribute) and value.attr == "CERT_NONE":
            self.finding("tls-verification-disabled", node, "verify_mode = CERT_NONE")
        if name == "NODE_TLS_REJECT_UNAUTHORIZED" and v in {"0", 0}:
            self.finding("tls-verification-disabled", node, "NODE_TLS_REJECT_UNAUTHORIZED=0 disables certificate validation")
        if name == "_create_default_https_context":
            self.finding("tls-verification-disabled", node, "Default HTTPS context replaced")
        # insecure randomness feeding a sensitive name
        if _SENSITIVE_CTX.search(name):
            for call in ast.walk(value):
                if isinstance(call, ast.Call) and self._is_random_call(call):
                    self.finding("insecure-random", call,
                                 f"`{self._random_name(call)}` used to generate `{name}`")
                    break

    def _random_name(self, call: ast.Call) -> str:
        func = call.func
        return f"{self.qual(func.value)}.{func.attr}" if isinstance(func, ast.Attribute) else "random"

    def _is_random_call(self, call: ast.Call) -> bool:
        if not isinstance(call.func, ast.Attribute) or call.func.attr not in _RANDOM_FUNCS:
            return False
        return self.qual(call.func.value) in {"random", "Math"}

    def _django_settings_like(self) -> bool:
        assert self.fn is not None
        m = self.fn.module
        base = m.path.rsplit("/", 1)[-1]
        return self.fn.is_module_body and (m.uses_framework("django") or "settings" in base or "config" in base)

    # ---------------------------------------------------------------- attributes / decorators
    def check_attribute(self, node: ast.Attribute) -> None:
        if node.attr in _WEAK_TLS and self.qual(node).startswith("ssl."):
            self.finding("weak-tls-version", node, f"Deprecated protocol `{node.attr}` configured")

    def check_decorators(self, fn: FuncInfo) -> None:
        assert fn.node is not None
        for dec in fn.node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            if self.qual(target).endswith("csrf_exempt"):
                self.finding("csrf-disabled", dec, f"`{fn.name}` is exempt from CSRF protection",
                             confidence=Confidence.MEDIUM)

    # ---------------------------------------------------------------- returns in sensitive functions
    def check_returns(self, fn: FuncInfo) -> None:
        if not _SENSITIVE_CTX.search(fn.name) or fn.node is None:
            return
        for n in fn.nodes:
            if isinstance(n, ast.Return) and n.value is not None:
                for call in ast.walk(n.value):
                    if isinstance(call, ast.Call) and self._is_random_call(call):
                        self.finding("insecure-random", call,
                                     f"`{self._random_name(call)}` used inside `{fn.name}()`",
                                     confidence=Confidence.MEDIUM)
                        return


def _provably_safe(d: ast.expr) -> bool:
    """Interpolated expressions that cannot carry an injection payload."""
    if isinstance(d, ast.Constant):
        return not isinstance(d.value, str) or bool(re.fullmatch(r"[A-Za-z0-9_.,\s*()=<>?-]*", d.value))
    if isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id in {"int", "float", "len", "bool"}:
        return True
    # SCREAMING_CASE constants (table names etc.) are programmer-controlled
    return isinstance(d, ast.Name) and d.id.isupper()


def _short(q: str) -> str:
    return q[2:] if q.startswith(UNKNOWN + ".") else q


def detect_patterns(project: Project, emit: Emit, audit: bool = False) -> None:
    det = PatternDetector(project, emit, audit)
    for fn in project.all_functions():
        det.run(fn)
        det.check_returns(fn)
