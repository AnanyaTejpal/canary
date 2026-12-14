# ruff: noqa: E501, SIM102
"""canary's JavaScript / TypeScript rules on a tree-sitter syntax tree (MIT grammars).

A light taint pass per function: values read from ``req.query / body / params /
headers / cookies`` (Express, Koa's ``ctx``), ``location`` and ``URLSearchParams``
are sources; taint follows ``const``/``let`` declarations, destructuring,
assignments, template strings and ``+``. Wrapping a value in ``Number``,
``parseInt``, ``encodeURIComponent`` or a function whose name says it
validates or escapes it removes the taint.

Pattern rules (no taint needed) cover the shapes that are wrong wherever they
appear: ``jwt.decode`` with no ``jwt.verify``, ``Math.random`` for tokens,
literal secrets, ``rejectUnauthorized: false``, nested-quantifier regexes,
recursive merges without a ``__proto__`` guard.

The scanned code is parsed, never executed.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache

import tree_sitter as ts

from secure_review.engine.model import Finding
from secure_review.engine.python_rules import looks_secret
from secure_review.engine.rules import RULES

SOURCE_RE = re.compile(
    r"\b(?:req|request|ctx\.request|ctx)\.(?:query|body|params|headers|cookies|signedCookies|get\s*\()"
    r"|\blocation\.(?:search|hash|href)|\bURLSearchParams\b|\bdocument\.(?:URL|referrer|cookie)\b"
)
# Only these can carry an object ({"$ne": null}) via qs / JSON parsing; route params are always strings.
OBJECT_SOURCE_RE = re.compile(r"(?:req|request|ctx\.request)\.(?:query|body|cookies)\b")
SANITISER_RE = re.compile(
    r"^(?:Number|parseInt|parseFloat|Boolean|Math\.\w+|encodeURIComponent|encodeURI|escape\w*|\w*[Ee]scape\w*|"
    r"\w*[Ss]anitiz\w*|\w*[Vv]alidat\w*|\w*[Ss]afe\w*|\w*[Aa]llow\w*|DOMPurify\.sanitize|validator\.\w+|uuid\w*)$"
)
SQL_RE = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]*\b(FROM|INTO|SET|WHERE|VALUES)\b|\bORDER BY\b", re.I)
SECRET_NAME = re.compile(r"(secret|token|api_?key|apikey|passw|private_?key|signing_?key|client_?secret)", re.I)
PLACEHOLDER = re.compile(r"^(changeme|change-me|example|dummy|test|xxx+|\*+|<.*>|\{.*\}|your[-_ ].*)$", re.I)
RANDOM_CONTEXT = re.compile(r"(token|secret|otp|nonce|salt|reset|passw|session|apikey|api_key|code|invite)", re.I)
ROLE_HEADER = re.compile(r"""['"]x-[\w-]*(role|admin|user|staff|perm|scope)[\w-]*['"]""", re.I)
URLISH = re.compile(r"(url|uri|redirect|next|return|target|origin|host|referr?er|dest|callback|link)", re.I)
# a quantified group whose body *starts* with a quantified atom, e.g. (a+)+, ([a-z]+)*, (\w+\s?)*
NESTED_QUANT = re.compile(r"\((?:\?:)?(?:\[[^\]]+\]|\\[wsdWSD.]|\.|\w)[+*][^()]*\)[+*{]")
GUARD_RE = re.compile(r"!\s*(?:/.+/[a-z]*|[A-Z_][\w.]*)\.(?:test|includes|has)\(\s*(\w+)\s*\)")
LITERALS = {"string", "number", "true", "false", "null", "undefined", "regex", "template_string_no_sub"}
PASS_THROUGH = {
    "String",
    "path.join",
    "path.resolve",
    "path.normalize",
    "join",
    "resolve",
    "decodeURIComponent",
    "decodeURI",
    "JSON.parse",
    "util.format",
    "Buffer.from",
    "url.resolve",
    "url.parse",
    "Object.assign",
    "format",
}
FUNCTION_TYPES = {
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
}
DB_FIND = {
    "find",
    "findOne",
    "findOneAndUpdate",
    "findOneAndDelete",
    "updateOne",
    "updateMany",
    "deleteOne",
    "deleteMany",
    "countDocuments",
    "aggregate",
}
SQL_CALLS = {
    "query",
    "raw",
    "execute",
    "exec",
    "run",
    "all",
    "get",
    "prepare",
    "each",
    "$queryRawUnsafe",
    "$executeRawUnsafe",
    "unsafe",
}
HTTP_CALLEES = re.compile(
    r"^(?:fetch|(?:got|needle|request|superagent|axios)(?:\.(?:get|post|put|patch|delete|head|request))?|https?\.(?:get|request)|undici\.request)$"
)
FS_CALLS = {
    "readFile",
    "readFileSync",
    "createReadStream",
    "writeFile",
    "writeFileSync",
    "unlink",
    "unlinkSync",
    "rm",
    "rmSync",
    "appendFile",
    "createWriteStream",
    "readdir",
    "access",
}


@lru_cache(maxsize=4)
def _language(kind: str) -> ts.Language:
    if kind == "ts":
        import tree_sitter_typescript as tst

        return ts.Language(tst.language_typescript())
    if kind == "tsx":
        import tree_sitter_typescript as tst

        return ts.Language(tst.language_tsx())
    import tree_sitter_javascript as tsj

    return ts.Language(tsj.language())


def _kind_for(path: str) -> str:
    p = path.lower()
    if p.endswith(".tsx"):
        return "tsx"
    if p.endswith(".ts"):
        return "ts"
    return "js"


def _walk(node: ts.Node) -> Iterator[ts.Node]:
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


class JsAnalyzer:
    def __init__(self, path: str, source: str) -> None:
        self.path = path
        self.source = source
        self.bytes = source.encode("utf-8")
        self.lines = source.splitlines()
        self.findings: list[Finding] = []
        self.tainted: dict[int, set[str]] = {}  # function node id -> tainted names

    # ------------------------------------------------------------ helpers
    def text(self, node: ts.Node | None) -> str:
        if node is None:
            return ""
        return self.bytes[node.start_byte : node.end_byte].decode("utf-8", "replace")

    def add(self, rule_id: str, node: ts.Node, message: str, *, confidence: str = "high") -> None:
        rule = RULES[rule_id]
        start = node.start_point[0] + 1
        end = node.end_point[0] + 1
        if end - start > 6:
            end = start
        snippet = "\n".join(self.lines[start - 1 : end])[:400]
        self.findings.append(
            Finding(
                rule.id,
                "canary-js",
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

    def scope_of(self, node: ts.Node) -> ts.Node:
        cur = node.parent
        while cur is not None:
            if cur.type in FUNCTION_TYPES:
                return cur
            cur = cur.parent
        return self.root

    def names_in_scope(self, node: ts.Node) -> set[str]:
        out: set[str] = set()
        cur: ts.Node | None = node
        while cur is not None:
            if cur.type in FUNCTION_TYPES or cur is self.root:
                out |= self.tainted.get(cur.id, set())
            cur = cur.parent
        return out

    def is_tainted(self, node: ts.Node | None) -> bool:
        if node is None:
            return False
        t = node.type
        if t in LITERALS or t in FUNCTION_TYPES or t == "ternary_expression":
            return False  # ternaries are almost always `ok ? x : fallback` guards
        if t == "identifier":
            return self.text(node) in self.names_in_scope(node)
        if t in {"member_expression", "subscript_expression"}:
            if SOURCE_RE.match(self.text(node)):
                return True
            return self.is_tainted(node.child_by_field_name("object"))
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            callee = self.text(fn)
            if SANITISER_RE.match(callee) or SANITISER_RE.match(callee.split(".")[-1]):
                return False
            args = node.child_by_field_name("arguments")
            arg_taint = args is not None and any(self.is_tainted(a) for a in args.named_children)
            if fn is not None and fn.type == "member_expression":
                recv = fn.child_by_field_name("object")
                if self.text(recv) in {"req", "request", "ctx", "ctx.request"} and self.text(
                    fn.child_by_field_name("property")
                ) in {"get", "header", "param"}:
                    return True
                if self.is_tainted(recv):
                    return True  # req.query.q.trim(), url.split(...)
            return callee in PASS_THROUGH and arg_taint
        if t == "new_expression":
            ctor = self.text(node.child_by_field_name("constructor"))
            args = node.child_by_field_name("arguments")
            return (
                ctor in {"URL", "URLSearchParams", "String"}
                and args is not None
                and any(self.is_tainted(a) for a in args.named_children)
            )
        if t == "binary_expression" and self.text(node.child_by_field_name("operator")) in {
            "===",
            "!==",
            "==",
            "!=",
            "<",
            ">",
            "<=",
            ">=",
            "instanceof",
            "in",
        }:
            return False
        return any(self.is_tainted(c) for c in node.named_children)

    def is_safe_value(self, node: ts.Node | None, depth: int = 0) -> bool:
        """True when a value interpolated into SQL is a constant or comes from an allow-list."""
        if node is None or depth > 4:
            return False
        t = node.type
        if t in LITERALS or t == "ternary_expression":
            return True
        if t == "template_string":
            return all(
                self.is_safe_value(c.named_children[0] if c.named_children else None, depth + 1)
                for c in node.children
                if c.type == "template_substitution"
            )
        if t == "identifier":
            name = self.text(node)
            if name.isupper():
                return True
            d = self.defs.get((self.scope_of(node).id, name)) or self.defs.get((self.root.id, name))
            return d is not None and self.is_safe_value(d, depth + 1)
        if t in {"member_expression", "subscript_expression"}:
            obj = self.text(node.child_by_field_name("object"))
            prop = self.text(node.child_by_field_name("property"))
            return obj.split(".")[-1].isupper() or prop == "length"
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            callee = self.text(fn)
            if SANITISER_RE.match(callee) or (callee.split(".")[-1] in {"join", "toFixed"} and "map" not in callee):
                return True
            if (
                fn is not None
                and fn.type == "member_expression"
                and self.text(fn.child_by_field_name("property")) == "get"
            ):
                return self.text(fn.child_by_field_name("object")).split(".")[-1].isupper()
            return False
        if t == "binary_expression":
            op = self.text(node.child_by_field_name("operator"))
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if op in {"||", "??"}:
                return self.is_safe_value(left, depth + 1)
            return self.is_safe_value(left, depth + 1) and self.is_safe_value(right, depth + 1)
        if t == "parenthesized_expression":
            return all(self.is_safe_value(c, depth + 1) for c in node.named_children)
        return False

    def interpolated(self, node: ts.Node) -> list[ts.Node]:
        if node.type == "template_string":
            return [
                c.named_children[0] for c in node.children if c.type == "template_substitution" and c.named_children
            ]
        if node.type == "binary_expression":
            out: list[ts.Node] = []
            for side in (node.child_by_field_name("left"), node.child_by_field_name("right")):
                if side is None or side.type == "string":
                    continue
                out.extend(self.interpolated(side) if side.type in {"binary_expression", "template_string"} else [side])
            return out
        return []

    def is_dynamic_string(self, node: ts.Node | None) -> bool:
        """A template with ${...} or a `+` concatenation that includes a non-literal."""
        if node is None:
            return False
        if node.type == "template_string":
            return any(c.type == "template_substitution" for c in node.children)
        if node.type == "binary_expression" and self.text(node.child_by_field_name("operator")) == "+":
            return any(
                c.type not in {"string", "template_string", "number"} or self.is_dynamic_string(c)
                for c in (node.child_by_field_name("left"), node.child_by_field_name("right"))
                if c is not None
            )
        return False

    def resolve(self, node: ts.Node | None) -> ts.Node | None:
        """Follow `const sql = `...`` once so `db.query(sql)` sees the template."""
        if node is not None and node.type == "identifier":
            return self.defs.get((self.scope_of(node).id, self.text(node)), node)
        return node

    # ------------------------------------------------------------ passes
    def collect(self) -> None:
        """Taint pass, in source order, per enclosing function."""
        self.defs: dict[tuple[int, str], ts.Node] = {}
        for node in _walk(self.root):
            if node.type in FUNCTION_TYPES:
                # route handlers: (req, res) params are the request itself, not tainted names
                continue
            if node.type == "variable_declarator":
                name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
                if value is None or name is None:
                    continue
                scope = self.scope_of(node)
                if name.type == "identifier":
                    self.defs[(scope.id, self.text(name))] = value
                if self.is_tainted(value):
                    bucket = self.tainted.setdefault(scope.id, set())
                    for sub in _walk(name):
                        if sub.type in {"identifier", "shorthand_property_identifier_pattern"}:
                            bucket.add(self.text(sub))
            elif node.type == "if_statement":
                # `if (!/^[a-z]+$/.test(x)) return ...` / `if (!ALLOWED.includes(x)) throw ...` -> x is clean after
                cond = self.text(node.child_by_field_name("condition"))
                body = self.text(node.child_by_field_name("consequence"))
                m = GUARD_RE.search(cond)
                if m and re.search(r"\b(return|throw|next\()", body):
                    self.tainted.get(self.scope_of(node).id, set()).discard(m.group(1))
            elif node.type == "assignment_expression":
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if left is not None and left.type == "identifier" and self.is_tainted(right):
                    self.tainted.setdefault(self.scope_of(node).id, set()).add(self.text(left))

    def run(self) -> list[Finding]:
        parser = ts.Parser(_language(_kind_for(self.path)))
        tree = parser.parse(self.bytes)
        self.root = tree.root_node
        if self.root.has_error:
            errors = sum(1 for n in _walk(self.root) if n.type == "ERROR" or n.is_missing)
            if errors > 20:
                raise ValueError(f"{self.path}: could not parse this file as JavaScript/TypeScript")
        self.collect()
        for node in _walk(self.root):
            t = node.type
            if t == "call_expression":
                self.check_call(node)
            elif t == "new_expression":
                self.check_new(node)
            elif t == "assignment_expression":
                self.check_assignment(node)
            elif t == "variable_declarator":
                self.check_declarator(node)
            elif t == "pair":
                self.check_pair(node)
            elif t == "regex":
                pat = self.text(node.child_by_field_name("pattern"))
                if NESTED_QUANT.search(pat):
                    self.add(
                        "CNY-JS-REDOS",
                        node,
                        "A quantified group contains another quantifier; crafted input makes matching take exponential time.",
                    )
            elif t == "for_in_statement":
                self.check_merge(node)
            elif t == "subscript_expression":
                idx = node.child_by_field_name("index")
                if (
                    idx is not None
                    and ROLE_HEADER.search(self.text(idx))
                    and "headers" in self.text(node.child_by_field_name("object"))
                ):
                    self.add(
                        "CNY-JS-HEADER-TRUST",
                        node,
                        f"Access is decided by the client-supplied {self.text(idx)} header.",
                    )
        return self.findings

    # ------------------------------------------------------------ checks
    def check_call(self, node: ts.Node) -> None:
        fn = node.child_by_field_name("function")
        callee = self.text(fn)
        last = callee.split(".")[-1].split("?.")[-1]
        args_node = node.child_by_field_name("arguments")
        args = [c for c in args_node.named_children if c.type != "comment"] if args_node is not None else []
        first = args[0] if args else None
        obj = self.text(fn.child_by_field_name("object")) if fn is not None and fn.type == "member_expression" else ""

        if callee in {"eval", "setTimeout", "setInterval"} or callee.startswith("vm.run"):
            if (
                first is not None
                and first.type
                not in {"string", "arrow_function", "function_expression", "identifier", "member_expression"}
            ) or (first is not None and callee == "eval" and first.type != "string"):
                if callee == "eval" or self.is_tainted(first) or self.is_dynamic_string(first):
                    self.add(
                        "CNY-JS-EVAL",
                        node,
                        f"`{callee}` runs a string built at runtime as code.",
                        confidence="high" if self.is_tainted(first) else "medium",
                    )
        if re.fullmatch(r"exec(?:Sync|Async|Promise|P)?", last) and (
            obj == "" or re.search(r"child|cp|proc|shell", obj, re.I)
        ):
            arg = self.resolve(first)
            if self.is_dynamic_string(arg) or self.is_tainted(arg):
                self.add(
                    "CNY-JS-CMD",
                    node,
                    "The command string is built from variables and run through a shell.",
                    confidence="high" if self.is_tainted(arg) else "medium",
                )
        if last in SQL_CALLS and first is not None and obj not in {"", "cp", "child_process", "childProcess"}:
            arg = self.resolve(first)
            if arg is not None and self.is_dynamic_string(arg) and SQL_RE.search(self.text(arg)):
                parts = [p for p in self.interpolated(arg) if not self.is_safe_value(p)]
                if any(self.is_tainted(p) for p in parts):
                    self.add(
                        "CNY-JS-SQL",
                        node,
                        "Request data is interpolated into the SQL text instead of being passed as a parameter.",
                    )
                elif parts:
                    self.add(
                        "CNY-JS-SQL",
                        node,
                        "Values are interpolated into the SQL text; if any caller passes user input, it's injectable.",
                        confidence="medium",
                    )
        if last in DB_FIND and first is not None and first.type == "object":
            for pair in first.named_children:
                if pair.type == "pair":
                    key, val = (
                        self.text(pair.child_by_field_name("key")).strip("'\""),
                        pair.child_by_field_name("value"),
                    )
                    if key == "$where":
                        self.add("CNY-JS-NOSQL", pair, "`$where` runs JavaScript on the database server.")
                    elif (
                        val is not None
                        and val.type in {"member_expression", "subscript_expression"}
                        and OBJECT_SOURCE_RE.match(self.text(val))
                    ):
                        self.add(
                            "CNY-JS-NOSQL",
                            pair,
                            f'`{self.text(val)}` can be an object like {{"$ne": null}}, which turns the filter into an operator.',
                        )
                elif (
                    pair.type == "shorthand_property_identifier"
                    and self.text(pair) in self.names_in_scope(pair)
                    and "String(" not in self.text(self.scope_of(pair))
                ):
                    self.add(
                        "CNY-JS-NOSQL",
                        pair,
                        f"`{self.text(pair)}` comes from the request and can be a query operator object.",
                        confidence="medium",
                    )
        if re.match(r"(?:res|ctx|response|reply)\b", obj):
            if (
                last in {"send", "write", "end"}
                and first is not None
                and self.is_tainted(first)
                and (self.is_dynamic_string(first) and "<" in self.text(first))
            ):
                self.add("CNY-JS-XSS", node, "Request data is written into an HTML response without escaping.")
            if last == "redirect" and first is not None and self.is_tainted(first):
                self.add("CNY-JS-REDIRECT", node, "The redirect target comes from the request.")
            if last in {"sendFile", "download"} and first is not None and self.is_tainted(first):
                rest = self.text(args_node)
                if "root" not in rest and not self.has_containment(node):
                    self.add(
                        "CNY-JS-PATH",
                        node,
                        "A file path from the request is served without confining it to a directory.",
                    )
        if last in {"insertAdjacentHTML"} or callee in {"document.write", "document.writeln"}:
            val = args[-1] if args else None
            if val is not None and (self.is_tainted(val) or self.is_dynamic_string(val)):
                self.add(
                    "CNY-JS-DOMXSS",
                    node,
                    "Dynamic HTML is inserted into the page.",
                    confidence="high" if self.is_tainted(val) else "medium",
                )
        if HTTP_CALLEES.match(callee) and first is not None:
            target = first
            if first.type == "object":
                for pair in first.named_children:
                    if pair.type == "pair" and self.text(pair.child_by_field_name("key")) in {"url", "uri", "host"}:
                        target = pair.child_by_field_name("value")
            if self.is_tainted(target):
                self.add("CNY-JS-SSRF", node, "The server makes an HTTP request to a URL taken from the request.")
        if (
            last in FS_CALLS
            and (obj.startswith("fs") or obj.endswith("promises") or obj == "")
            and first is not None
            and self.is_tainted(first)
        ):
            if not self.has_containment(node):
                self.add(
                    "CNY-JS-PATH",
                    node,
                    "A file path built from request data is used without checking it stays inside its directory.",
                )
        if callee == "jwt.decode" and "jwt.verify" not in self.text(self.scope_of(node)):
            self.add("CNY-JS-JWT-DECODE", node, "The token is decoded but its signature is never verified.")
        if callee == "Math.random" and self.random_for_secret(node):
            self.add("CNY-JS-RANDOM", node, "Math.random is predictable; this value is used as a token or code.")
        if callee == "Object.assign" and len(args) >= 2 and args[0].type != "object":
            if any(
                SOURCE_RE.fullmatch(self.text(a).strip()) or re.fullmatch(r"(?:req|ctx\.request)\.body", self.text(a))
                for a in args[1:]
            ):
                self.add(
                    "CNY-JS-MASSASSIGN",
                    node,
                    "The whole request body is copied onto the object, including fields like `role` or `isAdmin`.",
                )
        if last in {"create", "update", "updateOne", "findByIdAndUpdate", "insert", "build"} and args:
            for a in args:
                if re.fullmatch(r"(?:req|ctx\.request)\.body", self.text(a)):
                    self.add("CNY-JS-MASSASSIGN", node, "The whole request body is saved to the model.")
        if last in {"includes", "indexOf"} and first is not None and fn is not None and fn.type == "member_expression":
            recv = fn.child_by_field_name("object")
            scope = self.scope_of(node)
            label = self.function_label(scope)
            if (
                recv is not None
                and recv.type == "identifier"
                and URLISH.search(self.text(recv))
                and (
                    (self.is_tainted(recv) and first.type == "string")
                    or re.search(r"allow|redirect|trust|whitelist", label, re.I)
                )
            ):
                self.add(
                    "CNY-JS-SUBSTR-ALLOW",
                    node,
                    "A substring check on a URL is satisfied by any URL that merely contains the allowed text.",
                )
        if (
            last in {"get", "header"}
            and obj in {"req", "request", "ctx"}
            and first is not None
            and ROLE_HEADER.search(self.text(first))
        ):
            self.add(
                "CNY-JS-HEADER-TRUST", node, f"Access is decided by the client-supplied {self.text(first)} header."
            )

    def check_new(self, node: ts.Node) -> None:
        ctor = self.text(node.child_by_field_name("constructor"))
        args_node = node.child_by_field_name("arguments")
        args = list(args_node.named_children) if args_node is not None else []
        if ctor == "Function" and args and any(self.is_tainted(a) or self.is_dynamic_string(a) for a in args):
            self.add("CNY-JS-EVAL", node, "`new Function` compiles a string built at runtime.")
        if ctor and ctor[0].isupper() and args and re.fullmatch(r"(?:req|ctx\.request)\.body", self.text(args[0])):
            self.add("CNY-JS-MASSASSIGN", node, f"`new {ctor}(req.body)` accepts every field the client sends.")

    def check_assignment(self, node: ts.Node) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        lt = self.text(left)
        if lt.endswith((".innerHTML", ".outerHTML")) and right is not None and right.type != "string":
            if self.is_tainted(right) or self.is_dynamic_string(right):
                self.add(
                    "CNY-JS-DOMXSS",
                    node,
                    "HTML built from dynamic data is assigned to innerHTML.",
                    confidence="high" if self.is_tainted(right) else "medium",
                )
        if "NODE_TLS_REJECT_UNAUTHORIZED" in lt and right is not None and self.text(right).strip("'\"") == "0":
            self.add("CNY-JS-TLS", node, "Certificate checks are turned off for the whole process.")
        if left is not None and left.type == "member_expression" and right is not None and right.type == "string":
            prop = self.text(left.child_by_field_name("property"))
            self.check_secret(node, prop, right)

    def check_declarator(self, node: ts.Node) -> None:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None or value is None or name.type != "identifier":
            return
        n = self.text(name)
        if value.type == "string":
            self.check_secret(node, n, value)
        elif value.type == "binary_expression" and self.text(value.child_by_field_name("operator")) in {"||", "??"}:
            fallback = value.child_by_field_name("right")
            if (
                fallback is not None
                and fallback.type == "string"
                and "process.env" in self.text(value.child_by_field_name("left"))
            ):
                self.check_secret(node, n, fallback, fallback_default=True)

    def check_pair(self, node: ts.Node) -> None:
        key, value = node.child_by_field_name("key"), node.child_by_field_name("value")
        k = self.text(key).strip("'\"")
        if k == "rejectUnauthorized" and self.text(value) == "false":
            self.add("CNY-JS-TLS", node, "TLS certificate verification is disabled for this connection.")
        if k == "__html" and value is not None and value.type not in LITERALS:
            self.add(
                "CNY-JS-DOMXSS",
                node,
                "`dangerouslySetInnerHTML` renders a dynamic value as raw HTML.",
                confidence="high" if self.is_tainted(value) else "medium",
            )
        if k == "$where" and value is not None and value.type != "string":
            if not (
                node.parent is not None and node.parent.parent is not None and node.parent.parent.type == "arguments"
            ):
                self.add(
                    "CNY-JS-NOSQL",
                    node,
                    "`$where` runs a JavaScript string on the database server, and this one is built at runtime.",
                )
        if value is not None and value.type == "string":
            self.check_secret(node, k, value)
        elif (
            value is not None
            and value.type == "binary_expression"
            and self.text(value.child_by_field_name("operator")) in {"||", "??"}
        ):
            fallback = value.child_by_field_name("right")
            if (
                fallback is not None
                and fallback.type == "string"
                and "process.env" in self.text(value.child_by_field_name("left"))
            ):
                self.check_secret(node, k, fallback, fallback_default=True)

    def check_secret(self, node: ts.Node, name: str, value: ts.Node, *, fallback_default: bool = False) -> None:
        if not SECRET_NAME.search(name):
            return
        raw = self.text(value)[1:-1]
        if not looks_secret(raw):
            return
        extra = " as the fallback when the environment variable is missing" if fallback_default else ""
        self.add("CNY-JS-SECRET", node, f"`{name}` is set to a literal value in source{extra}.")

    def check_merge(self, node: ts.Node) -> None:
        fn = self.scope_of(node)
        if fn is self.root:
            return
        body = self.text(fn)
        name_node = fn.child_by_field_name("name")
        fname = self.text(name_node) if name_node is not None else ""
        if not fname and fn.parent is not None and fn.parent.type == "variable_declarator":
            fname = self.text(fn.parent.child_by_field_name("name"))
        recursive = bool(fname) and body.count(fname + "(") >= 2
        guard_names = {name for (_, name), d in self.defs.items() if "__proto__" in self.text(d)}
        guarded = (
            "__proto__" in body
            or "hasOwnProperty" in body
            or "hasOwn(" in body
            or any(re.search(rf"\b{re.escape(g)}\b", body) for g in guard_names)
        )
        if recursive and re.search(r"\w+\[\w+\]\s*=", body) and not guarded:
            self.add(
                "CNY-JS-PROTO",
                node,
                f"`{fname}` copies keys recursively, so a `__proto__` key in the input pollutes Object.prototype.",
            )

    def function_label(self, fn: ts.Node) -> str:
        if fn is self.root:
            return ""
        nm = fn.child_by_field_name("name")
        label = self.text(nm) if nm is not None else ""
        if not label and fn.parent is not None and fn.parent.type == "variable_declarator":
            label = self.text(fn.parent.child_by_field_name("name"))
        return label

    def random_for_secret(self, node: ts.Node) -> bool:
        cur = node.parent
        while cur is not None and cur is not self.root:
            if cur.type == "variable_declarator":
                if RANDOM_CONTEXT.search(self.text(cur.child_by_field_name("name"))):
                    return True
            if cur.type in FUNCTION_TYPES:
                nm = cur.child_by_field_name("name")
                label = self.text(nm) if nm is not None else ""
                if not label and cur.parent is not None and cur.parent.type == "variable_declarator":
                    label = self.text(cur.parent.child_by_field_name("name"))
                return bool(RANDOM_CONTEXT.search(label))
            if cur.type in {"pair", "assignment_expression"}:
                tgt = cur.child_by_field_name("key") or cur.child_by_field_name("left")
                if RANDOM_CONTEXT.search(self.text(tgt)):
                    return True
            cur = cur.parent
        return False

    def has_containment(self, node: ts.Node) -> bool:
        body = self.text(self.scope_of(node))
        return any(k in body for k in (".startsWith(", "path.relative(", "isInside", "realpath", "basename("))


def scan_js(path: str, source: str) -> list[Finding]:
    from secure_review.engine.python_rules import _dedupe

    return _dedupe(JsAnalyzer(path, source).run())
