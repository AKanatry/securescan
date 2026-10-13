"""The rule catalog: stable IDs, CWE/OWASP mapping, default severity and remediation advice."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str  # slug, also used as the taint "vulnerability class" key
    title: str
    category: str  # taint | pattern | secret
    cwe: int | None
    owasp: str
    severity: str
    description: str
    remediation: str


_A01 = "A01:2021-Broken Access Control"
_A02 = "A02:2021-Cryptographic Failures"
_A03 = "A03:2021-Injection"
_A04 = "A04:2021-Insecure Design"
_A05 = "A05:2021-Security Misconfiguration"
_A07 = "A07:2021-Identification and Authentication Failures"
_A08 = "A08:2021-Software and Data Integrity Failures"
_A10 = "A10:2021-Server-Side Request Forgery"

_RULES: list[Rule] = [
    # ---- taint-based rules ------------------------------------------------------------------
    Rule("SS001", "sql-injection", "SQL injection", "taint", 89, _A03, "high",
         "Untrusted data reaches a SQL statement without parameterization, letting an attacker change the query.",
         "Use parameterized queries (placeholders) or the ORM query builder. Never concatenate, format or interpolate input into SQL text. JavaScript: pass values as the second argument (`db.query(\"... WHERE id = $1\", [id])`) or use the query builder's bindings; never build the text with `+` or a template literal."),
    Rule("SS002", "command-injection", "OS command injection", "taint", 78, _A03, "critical",
         "Untrusted data reaches a shell command, allowing arbitrary command execution.",
         "Avoid the shell: pass an argument list to subprocess without shell=True, validate against an allow-list, and use shlex.quote only as a last resort. JavaScript: use execFile/spawn with an argument array (no `shell: true`, no `sh -c`) instead of exec."),
    Rule("SS003", "code-injection", "Code injection", "taint", 94, _A03, "critical",
         "Untrusted data is evaluated as code (eval/exec/compile/dynamic import).",
         "Never evaluate input as code. Use ast.literal_eval for literals, a dispatch table for behaviours, or json for data. JavaScript: never pass input to eval, new Function, vm or a string setTimeout; parse data with JSON.parse."),
    Rule("SS004", "path-traversal", "Path traversal", "taint", 22, _A01, "high",
         "Untrusted data is used to build a file system path, allowing access to files outside the intended directory.",
         "Resolve the path (os.path.realpath) and verify it stays inside the intended base directory; prefer secure_filename or an ID-to-file mapping. JavaScript: path.resolve the result and check it startsWith(base + path.sep), or take path.basename of the input."),
    Rule("SS005", "ssrf", "Server-side request forgery", "taint", 918, _A10, "high",
         "Untrusted data controls the destination of an outbound request, enabling access to internal services.",
         "Validate URLs against an allow-list of hosts, resolve and block private/link-local ranges, and disable redirects. JavaScript: check `new URL(input).hostname` against an allow-list before calling axios/fetch/got."),
    Rule("SS006", "xss", "Cross-site scripting", "taint", 79, _A03, "medium",
         "Untrusted data is written to an HTML response without escaping.",
         "Render with an auto-escaping template engine, escape with markupsafe.escape/html.escape, and avoid Markup()/mark_safe on input. JavaScript: set textContent instead of innerHTML, send JSON with res.json, and escape with a vetted library (escape-html, DOMPurify) before writing HTML."),
    Rule("SS007", "ssti", "Server-side template injection", "taint", 1336, _A03, "high",
         "Untrusted data is compiled as a template, which can lead to remote code execution.",
         "Never build templates from input. Pass input as template variables to a fixed template. JavaScript: never call ejs.render/pug.compile/Handlebars.compile on input."),
    Rule("SS008", "unsafe-deserialization", "Unsafe deserialization", "taint", 502, _A08, "critical",
         "Untrusted data is deserialized with a format that can instantiate arbitrary objects.",
         "Use a data-only format (json) or yaml.safe_load; sign and verify payloads before deserializing anything else. JavaScript: use JSON.parse; never node-serialize, serialize-javascript with eval, or js-yaml's unsafe schema."),
    Rule("SS009", "open-redirect", "Open redirect", "taint", 601, _A01, "medium",
         "Untrusted data controls a redirect target, enabling phishing.",
         "Redirect only to relative paths or allow-listed hosts (e.g. url_has_allowed_host_and_scheme). JavaScript: map a short key to a fixed URL, or accept only paths that start with a single `/` (not `//`)."),
    Rule("SS010", "xxe", "XML external entity processing", "taint", 611, _A05, "high",
         "Untrusted XML is parsed with a parser that may resolve external entities or expand entities exponentially.",
         "Use defusedxml, or disable DTD/entity resolution on the parser. JavaScript: do not pass `noent: true` to libxmljs; prefer a parser without DTD support (fast-xml-parser, xml2js)."),
    Rule("SS011", "redos", "Regular-expression denial of service", "taint", 1333, _A04, "low",
         "Untrusted data is compiled as a regular expression, allowing catastrophic backtracking.",
         "Escape input with re.escape, or use a linear-time regex engine and input length limits."),
    Rule("SS012", "xpath-injection", "XPath injection", "taint", 643, _A03, "high",
         "Untrusted data is concatenated into an XPath expression, letting an attacker change which nodes it selects.",
         "Do not build XPath from input. Select with a fixed expression and filter the result in code, or pass the value as an XPath variable (`xpath.parse(...).select({ variables })`)."),
    Rule("SS013", "ldap-injection", "LDAP injection", "taint", 90, _A03, "high",
         "Untrusted data is concatenated into an LDAP filter or distinguished name.",
         "Escape the value for its context (`ldap-escape`: `filter` for filters, `dn` for names) or use a fixed filter with the value applied after the search."),
    Rule("SS014", "prototype-pollution", "Prototype pollution", "taint", 1321, _A08, "high",
         "Untrusted keys are used to walk or assign nested properties, so `__proto__` / `constructor.prototype` can be written and every object inherits the attacker's values.",
         "Reject `__proto__`, `constructor` and `prototype` keys, build the target with `Object.create(null)` or a `Map`, and keep lodash patched (`merge`/`set`/`defaultsDeep` before 4.17.21 are exploitable)."),
    # ---- pattern-based rules ----------------------------------------------------------------
    Rule("SS020", "weak-hash", "Weak hash algorithm", "pattern", 328, _A02, "medium",
         "MD5/SHA-1 are collision-prone and unsuitable for security purposes.",
         "Use SHA-256+ for integrity and a password KDF (argon2, bcrypt, scrypt, PBKDF2) for passwords."),
    Rule("SS021", "weak-cipher", "Weak or misused cipher", "pattern", 327, _A02, "high",
         "A broken cipher (DES, RC4, Blowfish) or insecure mode (ECB) is in use.",
         "Use AES-GCM or ChaCha20-Poly1305 from a vetted library such as cryptography."),
    Rule("SS022", "insecure-random", "Insecure randomness for secrets", "pattern", 330, _A02, "medium",
         "The random module is not cryptographically secure but is used to generate a security-sensitive value.",
         "Use the secrets module (secrets.token_urlsafe, secrets.choice) or os.urandom. JavaScript: use crypto.randomBytes / crypto.randomUUID / crypto.randomInt, not Math.random."),
    Rule("SS023", "tls-verification-disabled", "TLS certificate verification disabled", "pattern", 295, _A02, "high",
         "Certificate validation is turned off, exposing the connection to man-in-the-middle attacks.",
         "Keep verification enabled; trust a private CA via the verify=<ca-bundle> argument if required."),
    Rule("SS024", "debug-enabled", "Debug mode enabled", "pattern", 489, _A05, "medium",
         "Debug mode exposes stack traces and, for Werkzeug, an interactive console that allows code execution.",
         "Disable debug in production and drive it from configuration/environment."),
    Rule("SS025", "unsafe-yaml-load", "Unsafe YAML loading", "pattern", 502, _A08, "high",
         "yaml.load without a safe loader can construct arbitrary Python objects.",
         "Use yaml.safe_load (or Loader=yaml.SafeLoader)."),
    Rule("SS026", "shell-true", "subprocess with shell=True", "pattern", 78, _A03, "medium",
         "Running a dynamically built command through the shell is fragile and a common injection vector.",
         "Pass an argument list and omit shell=True."),
    Rule("SS027", "sql-string-building", "SQL built with string formatting", "pattern", 89, _A03, "medium",
         "A SQL statement is assembled using string formatting or concatenation with non-constant parts.",
         "Use placeholders and pass values as parameters."),
    Rule("SS028", "insecure-temp-file", "Insecure temporary file", "pattern", 377, _A01, "medium",
         "tempfile.mktemp is vulnerable to race conditions between name generation and file creation.",
         "Use tempfile.mkstemp, NamedTemporaryFile or TemporaryDirectory."),
    Rule("SS029", "jwt-verification-disabled", "JWT signature verification disabled", "pattern", 347, _A07, "high",
         "A JSON Web Token is decoded without verifying its signature, so claims can be forged.",
         "Always verify the signature and pin the accepted algorithms explicitly."),
    Rule("SS030", "weak-tls-version", "Weak TLS/SSL protocol version", "pattern", 326, _A02, "medium",
         "A deprecated SSL/TLS protocol version is configured.",
         "Use ssl.create_default_context() and require TLS 1.2 or newer."),
    Rule("SS031", "archive-traversal", "Unsafe archive extraction", "pattern", 22, _A01, "medium",
         "Extracting tar archives without a filter may write files outside the target directory (path traversal / links).",
         "Pass filter='data' (Python 3.12+) or validate every member path before extraction."),
    Rule("SS032", "permissive-file-mode", "Overly permissive file permissions", "pattern", 732, _A01, "medium",
         "A file or directory is made world-writable or world-accessible.",
         "Grant the minimum permissions necessary, e.g. 0o600 for files, 0o750 for directories."),
    Rule("SS033", "bind-all-interfaces", "Service bound to all interfaces", "pattern", 1327, _A05, "low",
         "Binding to 0.0.0.0 exposes the service on every network interface.",
         "Bind to 127.0.0.1 or a specific interface unless public exposure is intended and protected."),
    Rule("SS034", "insecure-cookie", "Cookie without Secure/HttpOnly", "pattern", 614, _A05, "low",
         "A cookie is set without the Secure and HttpOnly attributes.",
         "Set secure=True, httponly=True and an appropriate samesite value. JavaScript: res.cookie(name, value, { httpOnly: true, secure: true, sameSite: \"lax\" })."),
    Rule("SS035", "csrf-disabled", "CSRF protection disabled", "pattern", 352, _A01, "medium",
         "CSRF protection is explicitly disabled for a view or the whole application.",
         "Remove @csrf_exempt / WTF_CSRF_ENABLED=False, or protect the endpoint with another anti-forgery mechanism."),
    Rule("SS036", "wildcard-allowed-hosts", "Wildcard ALLOWED_HOSTS", "pattern", 1021, _A05, "low",
         "ALLOWED_HOSTS = ['*'] disables Host header validation.",
         "List the exact host names that the application serves."),
    # ---- secret rules -----------------------------------------------------------------------
    Rule("SS043", "jinja-autoescape-disabled", "Jinja2 autoescaping disabled", "pattern", 79, _A03, "medium",
         "A Jinja2 Environment is created without autoescaping (Jinja's default is off), so every {{ value }} it renders is written to the page as raw HTML.",
         "Create the Environment with autoescape=select_autoescape() (or autoescape=True) and mark individual values safe only after sanitising them."),
    Rule("SS044", "template-unescaped-output", "Template writes a value without escaping", "pattern", 79, _A03, "low",
         "A template switches escaping off ({% autoescape off %}) or marks a value as safe (|safe), so whatever the view puts in it reaches the page as raw HTML.",
         "Remove |safe / autoescape off, or sanitise the value in the view (bleach.clean, markupsafe.escape) and mark only the sanitised result safe."),
    Rule("SS040", "hardcoded-secret", "Hard-coded credential", "secret", 798, _A07, "high",
         "A password, key or token is embedded in source code and will leak with the repository.",
         "Load secrets from the environment or a secret manager, and rotate the exposed value."),
    Rule("SS041", "private-key", "Private key in source", "secret", 321, _A02, "critical",
         "A private key is embedded in source code.",
         "Remove the key from the repository history, rotate it, and load it from a secure store."),
    Rule("SS042", "provider-token", "Cloud/provider access token", "secret", 798, _A07, "critical",
         "A token matching a well-known provider format (AWS, GitHub, Slack, Stripe...) is embedded in source.",
         "Revoke the token immediately, purge it from history and load it from a secret manager."),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}
RULES_BY_NAME: dict[str, Rule] = {r.name: r for r in _RULES}


def get_rule(key: str) -> Rule:
    """Look up by ``SS001`` id or by slug name."""
    if key in RULES:
        return RULES[key]
    return RULES_BY_NAME[key]


def all_rules() -> list[Rule]:
    return list(_RULES)
