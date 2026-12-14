# ruff: noqa: E501
"""Rule catalogue: one place for titles, CWE, severity and fix advice.

Bandit findings are mapped onto this catalogue where canary has better fix
advice; unknown Bandit tests keep Bandit's own text.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    cwe: str
    severity: str
    fix: str


_RULES = [
    # ---------------------------------------------------------------- Python (canary-py)
    Rule(
        "CNY-PY-SQL",
        "SQL built from request data",
        "CWE-89",
        "high",
        "Use parameter placeholders (`?` / `%s`) and pass values separately. For ORDER BY or column names, map the input through an allow-list.",
    ),
    Rule(
        "CNY-PY-CMD",
        "Shell command built from request data",
        "CWE-78",
        "critical",
        "Call `subprocess.run([...])` with a list of arguments and `shell=False`. Validate the value against an allow-list.",
    ),
    Rule(
        "CNY-PY-PATH",
        "File path built from request data",
        "CWE-22",
        "high",
        "Resolve the path and check it stays inside the base directory (`resolved.is_relative_to(base)`), or use `werkzeug.utils.safe_join` / `secure_filename`.",
    ),
    Rule(
        "CNY-PY-ZIPSLIP",
        "Archive entry written without a path check",
        "CWE-22",
        "high",
        "Resolve each entry's destination and reject it unless it stays inside the target directory. Skip absolute paths and `..`.",
    ),
    Rule(
        "CNY-PY-SSRF",
        "Server-side request to a user-supplied URL",
        "CWE-918",
        "high",
        "Allow-list the destination host (exact match on the parsed hostname), block private and link-local addresses, and disable redirects.",
    ),
    Rule(
        "CNY-PY-SSRF-SUBSTR",
        "URL allow-list checked with a substring test",
        "CWE-918",
        "high",
        "Parse the URL and compare `urlsplit(url).hostname` exactly against the allowed host. A substring check is bypassed by `https://evil.test/?allowed.host`.",
    ),
    Rule(
        "CNY-PY-REDIRECT",
        "Redirect to a user-supplied URL",
        "CWE-601",
        "medium",
        "Redirect only to relative paths you control, or to an allow-list. Reject `//host` and backslash tricks.",
    ),
    Rule(
        "CNY-PY-REDIRECT-PREFIX",
        "Redirect check only tests for a leading slash",
        "CWE-601",
        "medium",
        "A leading `/` also matches `//evil.example`. Reject values starting with `//` or `/\\` and values with a scheme or netloc.",
    ),
    Rule(
        "CNY-PY-SSTI",
        "Template source built from request data",
        "CWE-1336",
        "critical",
        "Never format user input into template source. Pass it as a variable: `render_template_string(TEMPLATE, name=name)`.",
    ),
    Rule(
        "CNY-PY-JWT-NOVERIFY",
        "JWT decoded without signature verification",
        "CWE-347",
        "critical",
        "Call `jwt.decode(token, key, algorithms=[...])` and keep signature verification on.",
    ),
    Rule(
        "CNY-PY-XXE",
        "XML parser resolves external entities",
        "CWE-611",
        "high",
        "Use `defusedxml`, or create the lxml parser with `resolve_entities=False, no_network=True, load_dtd=False`.",
    ),
    Rule(
        "CNY-PY-TLS",
        "TLS certificate verification disabled",
        "CWE-295",
        "high",
        "Remove `verify = False`. If you need a private CA, pass `verify='/path/to/ca.pem'`.",
    ),
    Rule(
        "CNY-PY-MASSASSIGN",
        "Request fields copied onto a model",
        "CWE-915",
        "high",
        "Copy only an explicit allow-list of fields, or use a form/serializer with declared fields.",
    ),
    Rule(
        "CNY-PY-CSRF-EXEMPT",
        "State-changing view exempt from CSRF protection",
        "CWE-352",
        "medium",
        "Remove `@csrf_exempt` from cookie-authenticated views, or require a CSRF token / SameSite=strict session.",
    ),
    Rule(
        "CNY-PY-LOG-SECRET",
        "Sensitive data written to logs",
        "CWE-532",
        "high",
        "Never log card numbers, CVCs, passwords or tokens. Log an id or a masked value (last 4 digits).",
    ),
    Rule(
        "CNY-PY-CRED-URL",
        "Credentials embedded in a connection URL",
        "CWE-798",
        "high",
        "Load the URL from the environment or a secret manager with no default that contains a password.",
    ),
    Rule(
        "CNY-PY-SECRET",
        "Hardcoded secret or token",
        "CWE-798",
        "high",
        "Move the value to an environment variable or secret manager and rotate the leaked one.",
    ),
    Rule(
        "CNY-PY-AUTOESCAPE",
        "Template autoescaping disabled",
        "CWE-79",
        "high",
        "Keep `autoescape=True` (or `select_autoescape()`), and mark individual values safe only after sanitising them.",
    ),
    Rule(
        "CNY-PY-XFF",
        "Trust decision based on a client-controlled header",
        "CWE-290",
        "medium",
        "`X-Forwarded-For` is set by the client unless a trusted proxy overwrites it. Use `request.remote_addr` behind a configured `ProxyFix`.",
    ),
    Rule(
        "CNY-PY-SQL-FORMAT",
        "SQL built with string formatting",
        "CWE-89",
        "medium",
        "Use parameter placeholders and pass values separately; never build SQL with `%`, `.format()` or f-strings.",
    ),
    # ---------------------------------------------------------------- JS / TS (canary-js)
    Rule(
        "CNY-JS-EVAL",
        "Code evaluated from a string",
        "CWE-95",
        "critical",
        "Never pass request data to `eval`, `new Function` or `vm`. Parse the input (JSON, a safe expression parser) instead.",
    ),
    Rule(
        "CNY-JS-CMD",
        "Shell command built from dynamic data",
        "CWE-78",
        "critical",
        "Use `execFile` / `spawn` with an argument array (no shell), and validate the value against an allow-list.",
    ),
    Rule(
        "CNY-JS-SQL",
        "SQL built with string interpolation",
        "CWE-89",
        "high",
        "Use placeholders (`$1`, `?`) and pass values as parameters. Map ORDER BY input through an allow-list.",
    ),
    Rule(
        "CNY-JS-NOSQL",
        "Request data used directly in a MongoDB query",
        "CWE-943",
        "high",
        'Cast values with `String(...)` (or validate with a schema) so `{"$ne": null}` can\'t become a query operator. Never build `$where`.',
    ),
    Rule(
        "CNY-JS-XSS",
        "Request data written into HTML",
        "CWE-79",
        "medium",
        "Render through a template engine with autoescaping, or escape `& < > \" '` before writing. Prefer `textContent` in the browser.",
    ),
    Rule(
        "CNY-JS-DOMXSS",
        "DOM sink assigned from dynamic HTML",
        "CWE-79",
        "medium",
        "Use `textContent` or build elements with `createElement`. If HTML is required, sanitise it with DOMPurify.",
    ),
    Rule(
        "CNY-JS-REDIRECT",
        "Redirect to a user-supplied URL",
        "CWE-601",
        "medium",
        "Redirect only to known relative paths (an allow-list), never to a raw query or body value.",
    ),
    Rule(
        "CNY-JS-SSRF",
        "Server-side request to a user-supplied URL",
        "CWE-918",
        "high",
        "Allow-list hosts on the parsed URL, block private / link-local ranges, and disable redirect following.",
    ),
    Rule(
        "CNY-JS-PATH",
        "File path built from request data",
        "CWE-22",
        "high",
        "Resolve the path and check it starts with the base directory plus a separator, or use `res.sendFile(name, { root })`.",
    ),
    Rule(
        "CNY-JS-PROTO",
        "Recursive merge without a prototype guard",
        "CWE-1321",
        "high",
        "Skip `__proto__`, `constructor` and `prototype` keys, or merge into `Object.create(null)`.",
    ),
    Rule(
        "CNY-JS-JWT-DECODE",
        "JWT decoded without verification",
        "CWE-347",
        "critical",
        "Use `jwt.verify(token, key, { algorithms: [...] })`; `jwt.decode` does not check the signature.",
    ),
    Rule(
        "CNY-JS-RANDOM",
        "Math.random used for a security value",
        "CWE-338",
        "medium",
        "Use `crypto.randomBytes` / `crypto.randomInt` for tokens, codes and ids.",
    ),
    Rule(
        "CNY-JS-SECRET",
        "Hardcoded secret or token",
        "CWE-798",
        "high",
        "Load the value from the environment or a secret manager and rotate the leaked one.",
    ),
    Rule(
        "CNY-JS-TLS",
        "TLS certificate verification disabled",
        "CWE-295",
        "high",
        "Remove `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED=0`; pass the CA instead.",
    ),
    Rule(
        "CNY-JS-REDOS",
        "Regular expression with nested quantifiers",
        "CWE-1333",
        "medium",
        "Rewrite the pattern without a quantified group that itself contains a quantifier, or use a vetted validator.",
    ),
    Rule(
        "CNY-JS-MASSASSIGN",
        "Request body copied onto a model",
        "CWE-915",
        "high",
        "Pick allowed fields explicitly (`const { title, done } = req.body`) before assigning.",
    ),
    Rule(
        "CNY-JS-HEADER-TRUST",
        "Authorization decided by a client-supplied header",
        "CWE-290",
        "high",
        "Use the role stored server-side for the session or token; never a request header.",
    ),
    Rule(
        "CNY-JS-SUBSTR-ALLOW",
        "URL allow-list checked with a substring test",
        "CWE-601",
        "medium",
        "Parse the URL and compare the origin exactly; `includes()` accepts `https://evil.test/?https://allowed`.",
    ),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}

# Bandit tests that flag an import or a style issue rather than a vulnerability at a line.
# B603/B607: subprocess without a shell / partial executable path (noise once B602 covers shell=True).
BANDIT_SKIP = {"B101", "B110", "B112", "B603", "B607"} | {f"B4{n:02d}" for n in range(1, 16)}

BANDIT_FIX = {
    "B602": RULES["CNY-PY-CMD"].fix,
    "B605": RULES["CNY-PY-CMD"].fix,
    "B604": RULES["CNY-PY-CMD"].fix,
    "B608": RULES["CNY-PY-SQL-FORMAT"].fix,
    "B301": "Never unpickle untrusted data. Use JSON, or sign the payload with `hmac` and verify before loading.",
    "B506": "Use `yaml.safe_load`.",
    "B501": RULES["CNY-PY-TLS"].fix,
    "B324": "For passwords use `bcrypt`, `argon2` or `hashlib.scrypt`. For non-security hashes pass `usedforsecurity=False`.",
    "B303": "For passwords use `bcrypt`, `argon2` or `hashlib.scrypt`.",
    "B311": "Use the `secrets` module (`secrets.token_urlsafe()`) for tokens and codes.",
    "B105": RULES["CNY-PY-SECRET"].fix,
    "B106": RULES["CNY-PY-SECRET"].fix,
    "B107": RULES["CNY-PY-SECRET"].fix,
    "B201": "Never run Flask with `debug=True` in production; the debugger allows code execution.",
    "B307": "Replace `eval` with `ast.literal_eval` or a real parser.",
    "B102": "Avoid `exec` on anything derived from input.",
    "B314": RULES["CNY-PY-XXE"].fix,
    "B320": RULES["CNY-PY-XXE"].fix,
    "B701": RULES["CNY-PY-AUTOESCAPE"].fix,
    "B703": "Avoid `mark_safe` on user data; escape it or sanitise with `bleach`.",
    "B308": "Avoid `mark_safe` on user data; escape it or sanitise with `bleach`.",
    "B113": "Always pass `timeout=` to requests calls so one slow host can't hang the worker.",
    "B104": "Bind to a specific interface unless the service is meant to be public.",
    "B108": "Use `tempfile.mkstemp()` / `TemporaryDirectory()` instead of a fixed path in /tmp.",
    "B202": RULES["CNY-PY-ZIPSLIP"].fix,
}

BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "info"}
# Bandit rates these HIGH even though the code may be fine; keep the user's attention on real sinks.
BANDIT_SEVERITY_OVERRIDE = {
    "B602": "critical",
    "B301": "high",
    "B307": "high",
    "B102": "high",
    "B113": "low",
    "B704": "low",
    "B703": "low",
    "B308": "low",
}
# Bandit's CWE for a few tests is broader than the bug; use the precise id.
BANDIT_CWE_OVERRIDE = {"B307": "CWE-95", "B102": "CWE-95", "B105": "CWE-798", "B106": "CWE-798", "B107": "CWE-798"}
