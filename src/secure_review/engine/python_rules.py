# ruff: noqa: E501, SIM102
"""canary's own Python rules: a small intra-procedural taint analysis on the AST.

Sources: Flask/Django request objects (``request.args``, ``request.form``,
``request.POST``...) and the path parameters of route-decorated functions
(except ``<int:...>``). Taint flows through assignments, f-strings, ``+``,
``%``, ``.format()``, ``os.path.join`` and for-loops, inside one function.

Sanitisers stop taint: ``int()``/``float()``, ``secure_filename``, ``escape``,
lookups in an UPPER_CASE allow-list mapping (``SORT.get(x)``), conditional
expressions guarded by a check, and ``if x not in ALLOWED: abort(...)``.

This is deliberately simple: it finds the common shapes with few false alarms,
and it does not follow data between functions or files (it reports a sink fed
by a plain function parameter at medium confidence instead).
"""

from __future__ import annotations

import ast
import re

from secure_review.engine.model import Finding
from secure_review.engine.rules import RULES

REQUEST_ATTRS = {
    "args",
    "form",
    "values",
    "json",
    "data",
    "files",
    "cookies",
    "headers",
    "GET",
    "POST",
    "body",
    "get_json",
    "get_data",
    "query_params",
    "view_args",
}
ROUTE_METHODS = {"route", "get", "post", "put", "patch", "delete"}
SANITISERS = {
    "int",
    "float",
    "bool",
    "len",
    "secure_filename",
    "escape",
    "quote",
    "quote_plus",
    "abs",
    "round",
    "uuid4",
    "UUID",
    "hash",
}
HTTP_CALLS = {
    ("requests", "get"),
    ("requests", "post"),
    ("requests", "put"),
    ("requests", "delete"),
    ("requests", "request"),
    ("requests", "head"),
    ("httpx", "get"),
    ("httpx", "post"),
    ("urllib.request", "urlopen"),
    ("request", "urlopen"),
}
FILE_SINKS = {
    "open",
    "send_file",
    "FileResponse",
    "remove",
    "unlink",
    "rmtree",
    "read_text",
    "read_bytes",
    "write_text",
}
SQL_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]*\b(FROM|INTO|SET|WHERE|VALUES)\b|\bORDER BY\b", re.I)
SENSITIVE_NAME = re.compile(r"(card|cvc|cvv|passw|secret|ssn|pin\b|token)", re.I)
SECRET_NAME = re.compile(r"(secret|token|api_?key|passw|private_?key|signing_?key)", re.I)
CRED_URL = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s:@]+:[^@\s/]{3,}@", re.I)
SANITISER_NAME = re.compile(r"(safe|valid|sanit|clean|allow|escape|quote)", re.I)
PLACEHOLDER = re.compile(r"^(changeme|change-me|example|dummy|test|xxx+|\*+|<.*>|\{.*\})$", re.I)


def looks_secret(value: str) -> bool:
    """A literal that could be a real credential, not a label, message, path or identifier."""
    return (
        len(value) >= 8
        and not any(ch.isspace() for ch in value)
        and not PLACEHOLDER.match(value)
        and not value.startswith(("http", "/", "$", "./", "%"))
        and not re.fullmatch(r"[a-z_.-]+|[A-Z_.-]+", value)  # identifiers and constant names
    )


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _is_request_source(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in REQUEST_ATTRS:
            base = _dotted(sub.value)
            if base.split(".")[-1] in {"request", "req", "self.request"} or base.endswith("request"):
                return True
    return False


def _route_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    out: set[str] = set()
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in ROUTE_METHODS:
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                for conv, name in re.findall(r"<(?:(\w+):)?(\w+)>", dec.args[0].value):
                    if conv not in {"int", "float", "uuid"}:
                        out.add(name)
    return out


class _FunctionScan(ast.NodeVisitor):
    def __init__(self, analyzer: PythonAnalyzer, fn: ast.AST, params: set[str], route_params: set[str]) -> None:
        self.a = analyzer
        self.fn = fn
        self.tainted: set[str] = set(route_params)
        self.params = params - route_params  # plain parameters: unknown origin
        self.src = ast.get_source_segment
        body_text = ast.unparse(fn) if not isinstance(fn, ast.Module) else ""
        self.contained = any(
            k in body_text
            for k in ("is_relative_to", "commonpath", "safe_join", "realpath(", ".startswith(base", "startswith(root")
        )
        self.substring_guarded: set[str] = set()

    # -------------------------------------------------------------- taint
    def taint_of(self, node: ast.AST | None) -> str | None:
        """'tainted', 'param' or None."""
        if node is None:
            return None
        if isinstance(node, ast.Call):
            name = _dotted(node.func).split(".")[-1]
            if name in SANITISERS or SANITISER_NAME.search(name):
                return None
            if isinstance(node.func, ast.Attribute) and node.func.attr == "get":
                owner = _dotted(node.func.value)
                if owner and owner.split(".")[-1].isupper():
                    return None  # lookup in an allow-list mapping
        if isinstance(node, ast.IfExp):
            if any(isinstance(n, ast.Call | ast.Compare) for n in ast.walk(node.test)):
                return None
        if _is_request_source(node):
            return "tainted"
        best = None
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name):
                if sub.id in self.tainted:
                    return "tainted"
                if sub.id in self.params:
                    best = "param"
        return best

    def _assign(self, targets: list[ast.AST], value: ast.AST) -> None:
        t = self.taint_of(value)
        for target in targets:
            for n in ast.walk(target):
                if isinstance(n, ast.Name):
                    if t == "tainted":
                        self.tainted.add(n.id)
                        self.params.discard(n.id)
                    elif t == "param":
                        self.params.add(n.id)
                    else:
                        self.tainted.discard(n.id)
                        self.params.discard(n.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        self._assign(node.targets, node.value)
        for tgt in node.targets:
            if (
                isinstance(tgt, ast.Attribute)
                and tgt.attr == "verify"
                and isinstance(node.value, ast.Constant)
                and node.value.value is False
            ):
                self.a.add("CNY-PY-TLS", node, "Certificate verification is turned off for this session.")
        self.a.check_secret_assign(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        if node.value is not None:
            self._assign([node.target], node.value)

    def visit_For(self, node: ast.For) -> None:
        if self.taint_of(node.iter) == "tainted":
            self._assign([node.target], ast.Name(id="__src__", ctx=ast.Load()))
            for n in ast.walk(node.target):
                if isinstance(n, ast.Name):
                    self.tainted.add(n.id)
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and _dotted(sub.func) == "setattr" and len(sub.args) >= 2:
                    if self.taint_of(sub.args[1]) == "tainted":
                        self.a.add(
                            "CNY-PY-MASSASSIGN",
                            sub,
                            "Every submitted field is written onto the object, including fields the user should not control.",
                        )
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        test = node.test
        # if x not in ALLOWED: abort / return / raise   -> x is clean afterwards
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn):
            left, right = test.left, test.comparators[0]
            if (
                isinstance(left, ast.Name)
                and isinstance(right, ast.Name | ast.Attribute)
                and _dotted(right).split(".")[-1].isupper()
            ):
                if node.body and isinstance(node.body[-1], ast.Return | ast.Raise | ast.Expr):
                    self.tainted.discard(left.id)
                    self.params.discard(left.id)
            # if "partner.com" not in url: ...  -> substring allow-list
            if isinstance(right, ast.Name) and (
                isinstance(left, ast.Constant) or (isinstance(left, ast.Name) and left.id.isupper())
            ):
                if self.taint_of(right):
                    self.substring_guarded.add(right.id)
        # if value and value.startswith("/"): return value
        for sub in ast.walk(test):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "startswith":
                if sub.args and isinstance(sub.args[0], ast.Constant) and sub.args[0].value == "/":
                    fn_text = ast.unparse(self.fn)
                    if (
                        "'//'" not in fn_text
                        and '"//"' not in fn_text
                        and any(isinstance(s, ast.Return) for s in node.body)
                    ):
                        self.a.add(
                            "CNY-PY-REDIRECT-PREFIX",
                            node,
                            "Only a leading '/' is checked, so '//evil.example' passes as a local path.",
                        )
        self.generic_visit(node)

    # -------------------------------------------------------------- sinks
    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        last = name.split(".")[-1]
        args = node.args
        first = args[0] if args else None
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        if (
            last in {"execute", "executemany", "executescript", "raw", "fetch_all", "fetch_one", "query"}
            and first is not None
        ):
            self._check_sql(node, first)
        if last in {"render_template_string"} and first is not None and self.taint_of(first) == "tainted":
            self.a.add(
                "CNY-PY-SSTI",
                node,
                "Request data becomes part of the template source, so `{{ ... }}` in it is evaluated on the server.",
            )
        if (name.rsplit(".", 1)[0] if "." in name else "", last) in HTTP_CALLS or name in {"urlopen"}:
            t = self.taint_of(first)
            if t:
                var = first.id if isinstance(first, ast.Name) else None
                if var and var in self.substring_guarded:
                    self.a.add(
                        "CNY-PY-SSRF-SUBSTR",
                        node,
                        "The URL passes a substring allow-list check, which any host containing the allowed text satisfies.",
                    )
                elif t == "tainted":  # a plain parameter is how every HTTP client wrapper works: not reported
                    self.a.add("CNY-PY-SSRF", node, "The server fetches a URL that comes from the request.")
        if last == "redirect" and first is not None and self.taint_of(first) == "tainted":
            self.a.add("CNY-PY-REDIRECT", node, "The redirect target comes straight from the request.")
        if last in FILE_SINKS and first is not None and not self.contained:
            t = self.taint_of(first)
            if t == "tainted":
                self.a.add(
                    "CNY-PY-PATH",
                    node,
                    "A file path built from request data is opened without checking it stays inside its directory.",
                )
        if name in {"os.path.join", "path.join", "posixpath.join"}:
            if any(isinstance(a, ast.Attribute) and a.attr == "filename" for a in args) and not self.contained:
                self.a.add(
                    "CNY-PY-ZIPSLIP",
                    node,
                    "Archive entry names can contain '../' and are joined to the destination unchecked.",
                )
        if last == "decode" and "jwt" in name:
            opts = kw.get("options")
            if isinstance(opts, ast.Dict):
                for k, v in zip(opts.keys, opts.values, strict=False):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value == "verify_signature"
                        and isinstance(v, ast.Constant)
                        and v.value is False
                    ):
                        self.a.add(
                            "CNY-PY-JWT-NOVERIFY",
                            node,
                            "The token's claims are trusted without checking its signature.",
                        )
        if last == "XMLParser":
            bad = [
                k
                for k in ("resolve_entities", "load_dtd")
                if isinstance(kw.get(k), ast.Constant) and kw[k].value is True
            ]
            if bad or (isinstance(kw.get("no_network"), ast.Constant) and kw["no_network"].value is False):
                self.a.add(
                    "CNY-PY-XXE",
                    node,
                    "The parser loads DTDs / resolves entities, so uploaded XML can read local files or reach internal hosts.",
                )
        if isinstance(kw.get("autoescape"), ast.Constant) and kw["autoescape"].value is False:
            self.a.add("CNY-PY-AUTOESCAPE", node, "Every template rendered with this setup outputs values unescaped.")
        if last in {"info", "debug", "warning", "error", "exception", "critical", "log", "print"}:
            leaked = [a.id for a in args[1:] if isinstance(a, ast.Name) and SENSITIVE_NAME.search(a.id)]
            if leaked:
                self.a.add("CNY-PY-LOG-SECRET", node, f"Logs the value of {', '.join(leaked)}.")
        for k, v in kw.items():
            if SECRET_NAME.search(k) and isinstance(v, ast.Constant) and isinstance(v.value, str):
                self.a.check_secret_value(v, k, v.value)
        if (
            first is not None
            and isinstance(first, ast.Constant)
            and isinstance(first.value, str)
            and first.value.lower() == "x-forwarded-for"
        ):
            self.a.add("CNY-PY-XFF", node, "The client sets this header; trusting it lets anyone claim any IP address.")
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if (
            isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
            and node.left.value.lower() == "x-forwarded-for"
        ):
            self.a.add("CNY-PY-XFF", node, "The client sets this header; trusting it lets anyone claim any IP address.")
        self.generic_visit(node)

    def _check_sql(self, call: ast.Call, arg: ast.AST) -> None:
        built = arg
        if isinstance(arg, ast.Name):
            built = self.a.string_defs.get((id(self.fn), arg.id), arg)
        if not isinstance(built, ast.JoinedStr | ast.BinOp | ast.Call):
            return
        text = ast.unparse(built)
        if not SQL_RE.search(text):
            return
        dynamic: list[ast.AST] = []
        if isinstance(built, ast.JoinedStr):
            dynamic = [v.value for v in built.values if isinstance(v, ast.FormattedValue)]
        elif isinstance(built, ast.BinOp) and isinstance(built.op, ast.Mod | ast.Add):
            dynamic = [built.right] if isinstance(built.op, ast.Mod) else [built.left, built.right]
        elif isinstance(built, ast.Call) and isinstance(built.func, ast.Attribute) and built.func.attr == "format":
            dynamic = list(built.args) + [k.value for k in built.keywords]
        taints = {self.taint_of(d) for d in dynamic}
        if "tainted" in taints:
            self.a.add("CNY-PY-SQL", call, "Request data is formatted into the SQL text.")
        elif "param" in taints:
            self.a.add(
                "CNY-PY-SQL-FORMAT",
                call,
                "A function argument is formatted into the SQL text; if any caller passes user input, it's injectable.",
                confidence="medium",
            )


class PythonAnalyzer:
    def __init__(self, path: str, source: str) -> None:
        self.path = path
        self.source = source
        self.lines = source.splitlines()
        self.findings: list[Finding] = []
        self.string_defs: dict[tuple[int, str], ast.AST] = {}

    def add(self, rule_id: str, node: ast.AST, message: str, *, confidence: str = "high") -> None:
        rule = RULES[rule_id]
        start = getattr(node, "lineno", 1)
        end = getattr(node, "end_lineno", start) or start
        if end - start > 6:
            end = start
        snippet = "\n".join(self.lines[start - 1 : end])[:400]
        self.findings.append(
            Finding(
                rule.id,
                "canary-py",
                rule.title,
                rule.severity,
                confidence,
                rule.cwe,
                self.path,
                start,
                end,
                message,
                rule.fix,
                snippet,
            )
        )

    def check_secret_value(self, node: ast.AST, name: str, value: str) -> None:
        if CRED_URL.search(value):
            return
        if looks_secret(value):
            self.add("CNY-PY-SECRET", node, f"`{name}` is set to a literal value in source.")

    def check_secret_assign(self, node: ast.Assign) -> None:
        if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            return
        for tgt in node.targets:
            name = ""
            if isinstance(tgt, ast.Name):
                name = tgt.id
            elif isinstance(tgt, ast.Attribute):
                name = tgt.attr
            elif isinstance(tgt, ast.Subscript) and isinstance(tgt.slice, ast.Constant):
                name = str(tgt.slice.value)
            if name and SECRET_NAME.search(name):
                self.check_secret_value(node, name, node.value.value)

    def run(self) -> list[Finding]:
        try:
            tree = ast.parse(self.source)
        except SyntaxError as exc:
            raise ValueError(f"{self.path}: Python syntax error on line {exc.lineno}") from None
        # remember string-building assignments per function, for `execute(query)`
        for fn in [tree, *[n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]]:
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                    if isinstance(n.value, ast.JoinedStr | ast.BinOp | ast.Call):
                        self.string_defs[(id(fn), n.targets[0].id)] = n.value
        # credentials in URLs: any string constant
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and CRED_URL.search(n.value):
                user_pw = n.value.split("://", 1)[1].split("@", 1)[0]
                if not PLACEHOLDER.match(user_pw.split(":", 1)[1]):
                    self.add("CNY-PY-CRED-URL", n, "A username and password are written into a connection string.")
            if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef):
                for dec in n.decorator_list:
                    if _dotted(dec).split(".")[-1] == "csrf_exempt":
                        self.add("CNY-PY-CSRF-EXEMPT", dec, f"`{n.name}` accepts cross-site form posts.")
        # module level, then each function with its own taint state
        module_scan = _FunctionScan(self, tree, set(), set())
        for stmt in tree.body:
            if not isinstance(stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                module_scan.visit(stmt)
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                params = {a.arg for a in fn.args.args + fn.args.kwonlyargs} - {"self", "cls", "request", "req"}
                scan = _FunctionScan(self, fn, params, _route_params(fn))
                for stmt in fn.body:
                    scan.visit(stmt)
        return _dedupe(self.findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    out: list[Finding] = []
    for f in sorted(findings, key=lambda x: (x.file, x.line_start)):
        if any(o.file == f.file and o.rule_id == f.rule_id and abs(o.line_start - f.line_start) <= 3 for o in out):
            continue
        out.append(f)
    return out


def scan_python(path: str, source: str) -> list[Finding]:
    return PythonAnalyzer(path, source).run()
