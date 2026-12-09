"""Bounded Python syntax observations; never imports or executes scanned code."""

import ast
import time
import warnings
from dataclasses import dataclass

MAX_AST_BYTES = 262_144
MAX_AST_NODES = 40_000
MAX_VALUE_DEPTH = 16

# These are API observations, not proof of execution or of the installed package's identity.
APIS = {
    "hashlib.md5": ("weak-hash", "MD5", "hash-purpose-unconfirmed"),
    "hashlib.sha1": ("weak-hash", "SHA1", "hash-purpose-unconfirmed"),
    "Crypto.Hash.MD5.new": ("weak-hash", "MD5", "hash-purpose-unconfirmed"),
    "Crypto.Hash.SHA1.new": ("weak-hash", "SHA1", "hash-purpose-unconfirmed"),
    "cryptography.hazmat.primitives.hashes.MD5": ("weak-hash", "MD5", "hash-purpose-unconfirmed"),
    "cryptography.hazmat.primitives.hashes.SHA1": ("weak-hash", "SHA1", "hash-purpose-unconfirmed"),
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key": ("classical-key-exchange", "RSA", "public-key-purpose-unconfirmed"),
    "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key": ("classical-key-exchange", "elliptic-curve", "public-key-purpose-unconfirmed"),
    "cryptography.hazmat.primitives.asymmetric.ec.ECDSA": ("classical-signature", "ECDSA", "signature"),
    "cryptography.hazmat.primitives.asymmetric.ec.ECDH": ("classical-key-exchange", "ECDH", "key-agreement-reference"),
    "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key": ("classical-signature", "DSA", "signature"),
    "cryptography.hazmat.primitives.asymmetric.dh.generate_parameters": ("classical-key-exchange", "DH", "key-agreement-reference"),
    "Crypto.PublicKey.RSA.generate": ("classical-key-exchange", "RSA", "public-key-purpose-unconfirmed"),
    "Crypto.PublicKey.RSA.import_key": ("classical-key-exchange", "RSA", "public-key-purpose-unconfirmed"),
    "Crypto.Signature.pkcs1_15.new": ("classical-signature", "RSA", "signature"),
    "Crypto.Signature.pss.new": ("classical-signature", "RSA", "signature"),
}
for _module, _algorithm, _purpose in (
    ("ed25519", "Ed25519", "signature"), ("ed448", "Ed448", "signature"),
    ("x25519", "X25519", "key-agreement-reference"), ("x448", "X448", "key-agreement-reference"),
):
    for _suffix in ("PrivateKey.generate", "PrivateKey.from_private_bytes", "PublicKey.from_public_bytes"):
        _rule = "classical-signature" if _purpose == "signature" else "classical-key-exchange"
        APIS[f"cryptography.hazmat.primitives.asymmetric.{_module}.{_algorithm}{_suffix}"] = (_rule, _algorithm, _purpose)

JWT_ALGORITHMS = {
    **{f"{prefix}{size}": algorithm for prefix, algorithm in (("RS", "RSA"), ("PS", "RSA"), ("ES", "ECDSA"))
       for size in (256, 384, 512)},
    "EdDSA": "EdDSA",
}
KNOWN_HASHES = {
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256",
    "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256", "blake2b", "blake2s",
}
SELECTORS = {"hashlib.new", "hmac.new", "jwt.encode", "jwt.decode", "ssl.SSLContext"}


def source_lines(text):
    """Use Python's physical newlines, not Unicode separators inside string literals."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def observation_metadata(analysis):
    """Validate minimized analyzer metadata, including when reading an exported report."""
    if not isinstance(analysis, dict) or set(analysis) != {"method", "api", "algorithm", "crypto_purpose"}:
        return None
    if analysis["method"] != "python-ast" or not isinstance(analysis["api"], str):
        return None
    api, algorithm, purpose = analysis["api"], analysis["algorithm"], analysis["crypto_purpose"]
    if not (algorithm is None or isinstance(algorithm, str)) or not isinstance(purpose, str):
        return None
    spec = APIS.get(api)
    if spec and (algorithm, purpose) == spec[1:]:
        return spec
    if api not in SELECTORS:
        return None
    if algorithm is None and purpose == "crypto-purpose-unconfirmed":
        return "crypto-api-review", None, purpose
    if api in ("hashlib.new", "hmac.new") and algorithm in ("MD5", "SHA1"):
        expected = "message-authentication" if api == "hmac.new" else "hash-purpose-unconfirmed"
        if purpose == expected:
            return "weak-hash", algorithm, purpose
    if api.startswith("jwt.") and algorithm in set(JWT_ALGORITHMS.values()) and purpose == "signature":
        return "classical-signature", algorithm, purpose
    if api == "ssl.SSLContext" and algorithm in ("TLS1.0", "TLS1.1") and purpose == "transport-protocol":
        return "legacy-tls", algorithm, purpose
    return None


@dataclass(frozen=True)
class Symbol:
    name: str


class AnalysisLimit(Exception):
    pass


class Analyzer(ast.NodeVisitor):
    def __init__(self, text, deadline, max_findings):
        self.lines = source_lines(text)
        self.deadline, self.max_findings = deadline, max_findings
        self.nodes = 0
        self.scopes = [{}]
        self.findings = []

    def tick(self):
        self.nodes += 1
        if self.nodes > MAX_AST_NODES:
            raise AnalysisLimit("python-ast-node-limit")
        if time.monotonic() >= self.deadline:
            raise AnalysisLimit("collection-timeout")

    def visit(self, node):
        if node is not None:
            self.tick()
            if type(node).__name__ == "TypeAlias" or getattr(node, "type_params", None):
                raise AnalysisLimit("python-unsupported-binding")
            return super().visit(node)

    def value(self, node, depth=0):
        if node is None or depth > MAX_VALUE_DEPTH:
            return None
        if isinstance(node, ast.Name):
            return next((scope[node.id] for scope in reversed(self.scopes) if node.id in scope), None)
        if isinstance(node, ast.Attribute):
            base = self.value(node.value, depth + 1)
            if isinstance(base, Symbol) and len(base.name) + len(node.attr) < 512:
                return Symbol(f"{base.name}.{node.attr}")
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) <= 128:
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.value(node.left, depth + 1), self.value(node.right, depth + 1)
            if isinstance(left, str) and isinstance(right, str) and len(left) + len(right) <= 128:
                return left + right
        if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) <= 32:
            values = tuple(self.value(item, depth + 1) for item in node.elts)
            if all(isinstance(item, str) for item in values):
                return values
        return None

    def bind(self, target, value=None):
        if isinstance(target, ast.Name):
            self.scopes[-1][target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind(item)
        elif isinstance(target, ast.Starred):
            self.bind(target.value)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            while isinstance(target, (ast.Attribute, ast.Subscript)):
                target = target.value
            if isinstance(target, ast.Name):
                value = self.value(target)
                # Invalidate aliases too; module/list mutation is not modeled as data flow.
                for scope in self.scopes:
                    for name, binding in scope.items():
                        if ((isinstance(value, Symbol) and isinstance(binding, Symbol)
                             and (binding.name == value.name or binding.name.startswith(value.name + ".")))
                                or (isinstance(value, tuple) and binding == value)):
                            scope[name] = None
                self.scopes[-1][target.id] = None

    def visit_Import(self, node):
        for item in node.names:
            name = item.asname or item.name.split(".")[0]
            self.scopes[-1][name] = Symbol(item.name if item.asname else name)

    def visit_ImportFrom(self, node):
        if any(item.name == "*" for item in node.names):
            for scope in self.scopes:
                for name in scope:
                    scope[name] = None
        for item in node.names:
            if item.name != "*":
                self.scopes[-1][item.asname or item.name] = Symbol(f"{node.module}.{item.name}") if node.module and not node.level else None

    def visit_Assign(self, node):
        self.visit(node.value)
        value = self.value(node.value)
        for target in node.targets:
            self.visit(target)
            self.bind(target, value)

    def visit_AnnAssign(self, node):
        self.visit(node.annotation)
        self.visit(node.value)
        self.visit(node.target)
        if node.value is not None:
            self.bind(node.target, self.value(node.value))

    def visit_AugAssign(self, node):
        self.visit(node.target)
        self.visit(node.value)
        self.bind(node.target)

    def visit_NamedExpr(self, node):
        self.visit(node.value)
        self.bind(node.target, self.value(node.value))

    def visit_Delete(self, node):
        for target in node.targets:
            self.visit(target)
            self.bind(target)

    def local_names(self, nodes):
        names, stack = set(), list(nodes)
        while stack:
            self.tick()
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
                continue
            if isinstance(node, ast.Lambda):
                continue
            if isinstance(node, ast.comprehension):
                stack.extend([node.iter, *node.ifs])
                continue
            if isinstance(node, (ast.Name, ast.arg)) and isinstance(getattr(node, "ctx", ast.Store()), (ast.Store, ast.Del)):
                names.add(node.id if isinstance(node, ast.Name) else node.arg)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                names.update(item.asname or item.name.split(".")[0] for item in node.names if item.name != "*")
            elif isinstance(node, ast.ExceptHandler) and node.name:
                names.add(node.name)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                names.update(node.names)
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                names.add(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                names.add(node.rest)
            stack.extend(ast.iter_child_nodes(node))
        return names

    def function(self, node):
        for item in (*node.decorator_list, *node.args.defaults, *node.args.kw_defaults):
            self.visit(item)
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            self.visit(arg.annotation)
        self.visit(node.returns)
        self.scopes[-1][node.name] = None
        arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        arguments += [arg for arg in (node.args.vararg, node.args.kwarg) if arg]
        names = self.local_names(node.body) | {arg.arg for arg in arguments}
        # Method bodies do not resolve unqualified names in the class namespace.
        original = self.scopes
        method_outer = getattr(self, "method_outer_scopes", None)
        self.scopes = [scope.copy() for scope in (method_outer if method_outer is not None else self.scopes)]
        self.scopes.append(dict.fromkeys(names))
        if method_outer is not None:
            del self.method_outer_scopes
        try:
            for item in node.body:
                self.visit(item)
        finally:
            self.scopes = original
            if method_outer is not None:
                self.method_outer_scopes = method_outer

    visit_FunctionDef = function
    visit_AsyncFunctionDef = function

    def visit_Lambda(self, node):
        for item in (*node.args.defaults, *node.args.kw_defaults):
            self.visit(item)
        args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        args += [arg for arg in (node.args.vararg, node.args.kwarg) if arg]
        original = self.scopes
        method_outer = getattr(self, "method_outer_scopes", None)
        outer = method_outer if method_outer is not None else original
        self.scopes = [scope.copy() for scope in outer] + [dict.fromkeys(self.local_names([node.body]) | {arg.arg for arg in args})]
        if method_outer is not None:
            del self.method_outer_scopes
        try:
            self.visit(node.body)
        finally:
            self.scopes = original
            if method_outer is not None:
                self.method_outer_scopes = method_outer

    def visit_ClassDef(self, node):
        for item in (*node.decorator_list, *node.bases, *[key.value for key in node.keywords]):
            self.visit(item)
        self.scopes[-1][node.name] = None
        original = self.scopes
        previous = getattr(self, "method_outer_scopes", None)
        outer = previous if previous is not None else original
        self.method_outer_scopes = [scope.copy() for scope in outer]
        self.scopes = [scope.copy() for scope in outer] + [{}]
        try:
            for item in node.body:
                self.visit(item)
        finally:
            self.scopes = original
            if previous is None:
                del self.method_outer_scopes
            else:
                self.method_outer_scopes = previous

    def branches(self, branches):
        original = self.scopes
        outcomes = []
        for branch in branches:
            self.scopes = [scope.copy() for scope in original]
            for item in branch:
                self.visit(item)
            outcomes.append(self.scopes)
        self.scopes = original
        for index, scope in enumerate(original):
            for name in set().union(*(set(outcome[index]) for outcome in outcomes)):
                values = [outcome[index].get(name) for outcome in outcomes]
                scope[name] = values[0] if all(value == values[0] for value in values) else None

    def visit_If(self, node):
        self.visit(node.test)
        self.branches([node.body, node.orelse])

    def visit_IfExp(self, node):
        self.visit(node.test)
        self.branches([[node.body], [node.orelse]])

    def visit_BoolOp(self, node):
        self.visit(node.values[0])
        for value in node.values[1:]:
            self.branches([[value], []])

    def visit_For(self, node):
        self.visit(node.iter)
        self.bind(node.target)
        self.branches([node.body, []])
        self.branches([node.orelse, []])

    visit_AsyncFor = visit_For

    def visit_While(self, node):
        self.visit(node.test)
        self.branches([node.body, []])
        self.branches([node.orelse, []])

    def visit_With(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            self.bind(item.optional_vars)
        for item in node.body:
            self.visit(item)

    visit_AsyncWith = visit_With

    def visit_Try(self, node):
        # An exception may interrupt any assignment; do not retain stale imported aliases.
        names = self.local_names([*node.body, *node.handlers, *node.orelse])
        for name in names:
            self.scopes[-1][name] = None
        handlers = []
        for handler in node.handlers:
            if handler.name:
                self.scopes[-1][handler.name] = None
            handlers.append(handler.body)
        self.branches([[*node.body, *node.orelse], *handlers])
        for item in node.finalbody:
            self.visit(item)

    visit_TryStar = visit_Try

    def comprehension(self, node):
        original = self.scopes
        self.visit(node.generators[0].iter)
        for name in self.local_names([node]):
            original[-1][name] = None
        method_outer = getattr(self, "method_outer_scopes", None)
        outer = method_outer if method_outer is not None else original
        self.scopes = [scope.copy() for scope in outer] + [{}]
        if method_outer is not None:
            del self.method_outer_scopes
        try:
            for index, generator in enumerate(node.generators):
                if index:
                    self.visit(generator.iter)
                self.bind(generator.target)
                for condition in generator.ifs:
                    self.visit(condition)
            for item in ([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]):
                self.visit(item)
        finally:
            self.scopes = original
            if method_outer is not None:
                self.method_outer_scopes = method_outer

    visit_ListComp = comprehension
    visit_SetComp = comprehension
    visit_DictComp = comprehension
    visit_GeneratorExp = comprehension

    def visit_Match(self, node):
        self.visit(node.subject)
        for name in self.local_names([case.pattern for case in node.cases]):
            self.scopes[-1][name] = None
        self.branches([[*([case.guard] if case.guard else []), *case.body] for case in node.cases] + [[]])

    def emit(self, node, api, spec):
        if len(self.findings) >= self.max_findings:
            raise AnalysisLimit("finding-limit-reached")
        target = node.func
        line = target.end_lineno
        end = target.end_col_offset
        raw = self.lines[line - 1].encode("utf-8")
        end_column = len(raw[:end].decode("utf-8")) + 1
        start = end_column - 1
        # AST identifiers are normalized; their spelling may have a different byte length.
        while start and ("_" + self.lines[line - 1][start - 1]).isidentifier():
            start -= 1
        column = start + 1
        rule, algorithm, purpose = spec
        analysis = {"method": "python-ast", "api": api, "algorithm": algorithm, "crypto_purpose": purpose}
        self.findings.append({
            "line": line, "column": column, "end_column": end_column,
            "rule": rule, "severity": "high" if rule == "legacy-tls" else ("unknown" if algorithm is None else "review"),
            "status": "syntax-observation", "evidence": {"api": api, "algorithm": algorithm},
            "analysis": analysis,
        })

    def visit_Call(self, node):
        symbol = self.value(node.func)
        self.visit(node.func)
        args, keywords = [], {}
        for item in node.args:
            self.visit(item)
            args.append(self.value(item))
        for item in node.keywords:
            self.visit(item.value)
            keywords[item.arg] = self.value(item.value)
        if isinstance(node.func, ast.Attribute) and isinstance(self.value(node.func.value), tuple):
            self.bind(node.func)

        def argument(position, keyword):
            if None in keywords or any(isinstance(item, ast.Starred) for item in node.args):
                return None
            return args[position] if len(args) > position else keywords.get(keyword)

        if not isinstance(symbol, Symbol):
            return
        api = symbol.name
        if api in APIS:
            self.emit(node, api, APIS[api])
        elif api in SELECTORS:
            specs = []
            if api in ("hashlib.new", "hmac.new"):
                value = argument(0 if api == "hashlib.new" else 2, "name" if api == "hashlib.new" else "digestmod")
                if isinstance(value, Symbol):
                    known = APIS.get(value.name)
                    value = (known[1] if known and known[0] == "weak-hash" else
                             value.name[8:] if value.name.startswith("hashlib.") and value.name[8:] in KNOWN_HASHES else None)
                normalized = value.lower().replace("-", "") if isinstance(value, str) else None
                if normalized in ("md5", "sha1"):
                    specs = [("weak-hash", normalized.upper(), "message-authentication" if api == "hmac.new" else "hash-purpose-unconfirmed")]
                elif normalized in KNOWN_HASHES:
                    return
            elif api.startswith("jwt."):
                value = argument(2, "algorithm") if api == "jwt.encode" else argument(2, "algorithms")
                if api == "jwt.encode" and ("headers" in keywords or len(args) > 3):
                    value = None
                values = value if isinstance(value, tuple) else (value,)
                algorithms = {JWT_ALGORITHMS[item] for item in values if isinstance(item, str) and item in JWT_ALGORITHMS}
                specs = [("classical-signature", algorithm, "signature") for algorithm in sorted(algorithms)]
                if any(item not in JWT_ALGORITHMS and item not in ("HS256", "HS384", "HS512") for item in values):
                    specs.append(("crypto-api-review", None, "crypto-purpose-unconfirmed"))
                if not specs and values and all(item in ("HS256", "HS384", "HS512") for item in values):
                    return
            else:
                value = argument(0, "protocol")
                protocols = {"ssl.PROTOCOL_TLSv1": "TLS1.0", "ssl.PROTOCOL_TLSv1_1": "TLS1.1"}
                if isinstance(value, Symbol) and value.name in protocols:
                    specs = [("legacy-tls", protocols[value.name], "transport-protocol")]
                elif isinstance(value, Symbol) and value.name in ("ssl.PROTOCOL_TLS", "ssl.PROTOCOL_TLS_CLIENT", "ssl.PROTOCOL_TLS_SERVER"):
                    return
            for spec in specs or [("crypto-api-review", None, "crypto-purpose-unconfirmed")]:
                self.emit(node, api, spec)


def analyze_python(text, *, deadline, max_findings):
    """Return bounded observations plus a safe fallback reason; never exception/source text."""
    if len(text.encode("utf-8")) > MAX_AST_BYTES:
        return [], "python-ast-byte-limit"
    analyzer = Analyzer(text, deadline, max_findings)
    try:
        analyzer.tick()
        try:
            # Parser warnings can include source text; never send them to stderr.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return [], "python-syntax-error"
        analyzer.visit(tree)
    except RecursionError:
        return analyzer.findings, "python-ast-depth-limit"
    except AnalysisLimit as exc:
        return analyzer.findings, str(exc)
    return analyzer.findings, None
