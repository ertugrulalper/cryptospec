"""Python AST-based static cryptography analyzer."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from cryptospec.analyzers.base import (
    OWASP_MIN_SCRYPT_N,
    extract_snippet,
    is_enum_constant_name,
    is_generic_random_target,
    is_password_context,
    is_pem_public_key,
    is_secret_header_name,
    is_security_hash_context,
    is_security_random_context,
    is_timing_sensitive_identifier,
    is_weak_ecc_curve,
    min_pbkdf2_iterations,
    read_source_file,
    tokenize_identifier,
)
from cryptospec.analyzers.rules import RuleKey, build_finding
from cryptospec.models import (
    Confidence,
    CryptoAsset,
    CryptoCategory,
    CryptoFinding,
    FileAnalysisResult,
    Location,
    PQCStatus,
    Severity,
)


class _ShadowedSentinel:
    """Marks a local parameter or reassigned variable as no longer holding a static value."""


_SHADOWED = _ShadowedSentinel()

_WEAK_HASH_FUNCS: dict[str, str] = {
    "md4": "MD4",
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha": "SHA-1",
    "sha-1": "SHA-1",
}

_FAST_HASH_CANONICAL: dict[str, str] = {
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384",
    "sha3_512": "SHA3-512",
    "blake2b": "BLAKE2b",
    "blake2s": "BLAKE2s",
}

_RANDOM_PRNG_FUNCS: frozenset[str] = frozenset(
    {
        "random",
        "randint",
        "randrange",
        "choice",
        "choices",
        "sample",
        "getrandbits",
        "randbytes",
        "uniform",
    }
)

_LEGACY_CIPHERS: dict[str, tuple[str, Severity]] = {
    "DES": ("DES", Severity.CRITICAL),
    "TripleDES": ("3DES", Severity.HIGH),
    "DES3": ("3DES", Severity.HIGH),
    "ARC4": ("RC4", Severity.CRITICAL),
    "Blowfish": ("Blowfish", Severity.HIGH),
    "IDEA": ("IDEA", Severity.HIGH),
    "CAST5": ("CAST5", Severity.HIGH),
}

# mode -> (algorithm label, severity, is_nonce, is_aead)
_IV_MODES: dict[str, tuple[str, Severity, bool, bool]] = {
    "CBC": ("AES-CBC", Severity.HIGH, False, False),
    "CFB": ("AES-CFB", Severity.CRITICAL, True, False),
    "OFB": ("AES-OFB", Severity.CRITICAL, True, False),
    "CTR": ("AES-CTR", Severity.CRITICAL, True, False),
    "GCM": ("AES-GCM", Severity.CRITICAL, True, True),
}

_PYCRYPTO_NONCE_MODES: frozenset[str] = frozenset(
    {"MODE_CTR", "MODE_OFB", "MODE_CFB", "MODE_GCM", "MODE_CCM", "MODE_EAX", "MODE_OCB"}
)

_PYCRYPTO_AEAD_MODES: frozenset[str] = frozenset(
    {"MODE_GCM", "MODE_CCM", "MODE_EAX", "MODE_OCB"}
)

_AEAD_CLASSES: dict[str, str] = {
    "AESGCM": "AES-GCM",
    "AESCCM": "AES-CCM",
    "ChaCha20Poly1305": "ChaCha20-Poly1305",
}

_PASSWORD_KDF_PARENTS: frozenset[str] = frozenset(
    {
        "bcrypt.hashpw",
        "bcrypt.checkpw",
        "hashlib.scrypt",
        "hashlib.pbkdf2_hmac",
        "argon2.PasswordHasher.hash",
        "PasswordHasher.hash",
    }
)

_SHA1_SAFE_PARENTS: frozenset[str] = frozenset(
    {
        "OAEP",
        "MGF1",
        "PBKDF2HMAC",
        "pbkdf2_hmac",
        "HMAC",
    }
)

_SHA1_SAFE_FUNC_TOKENS: frozenset[str] = frozenset({"totp", "hotp", "hibp", "pwned"})


class _PythonCryptoVisitor(ast.NodeVisitor):
    """AST visitor detecting cryptographic flaws, PQC-tracked primitives, and safe assets."""

    def __init__(self, source: str, file_path: str) -> None:
        self.file_path = file_path
        self.lines = source.splitlines()
        self.findings: list[CryptoFinding] = []
        self.assets: list[CryptoAsset] = []
        self._imports: dict[str, str] = {}

        # Lexical scope stacks (avoid copying full dicts on function entry)
        self._const_scopes: list[dict[str, Any]] = [{}]
        self._dict_scopes: list[dict[str, dict[str, Any] | _ShadowedSentinel]] = [{}]
        self._aead_scopes: list[dict[str, str | _ShadowedSentinel]] = [{}]
        self._hmac_scopes: list[set[str]] = [set()]

        self._func_stack: list[str] = []
        self._assign_stack: list[str] = []
        self._call_stack: list[str] = []
        self._in_return_depth: int = 0
        self._seen_random_lines: set[int] = set()

    # ------------------------------------------------------------------
    # Lexical scope helpers
    # ------------------------------------------------------------------
    def _lookup_const(self, name: str) -> str | bytes | int | None:
        for scope in reversed(self._const_scopes):
            if name in scope:
                val = scope[name]
                if isinstance(val, _ShadowedSentinel):
                    return None
                if isinstance(val, (str, bytes, int)):
                    return val
                return None
        return None

    def _lookup_dict(self, name: str) -> dict[str, Any] | None:
        for scope in reversed(self._dict_scopes):
            if name in scope:
                val = scope[name]
                return None if isinstance(val, _ShadowedSentinel) else val
        return None

    def _lookup_aead(self, name: str) -> str | None:
        for scope in reversed(self._aead_scopes):
            if name in scope:
                val = scope[name]
                return None if isinstance(val, _ShadowedSentinel) else val
        return None

    def _is_hmac_var(self, name: str) -> bool:
        return any(name in scope for scope in reversed(self._hmac_scopes))

    def _shadow_name(self, name: str) -> None:
        self._const_scopes[-1][name] = _SHADOWED
        self._dict_scopes[-1][name] = _SHADOWED
        self._aead_scopes[-1][name] = _SHADOWED
        self._hmac_scopes[-1].discard(name)

    # ------------------------------------------------------------------
    # Scope and symbol tracking
    # ------------------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local_name = alias.asname or alias.name.split(".")[0]
            self._imports[local_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            local_name = alias.asname or alias.name
            full_name = f"{module}.{alias.name}" if module else alias.name
            self._imports[local_name] = full_name
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._func_stack.append(node.name)
        self._const_scopes.append({})
        self._dict_scopes.append({})
        self._aead_scopes.append({})
        self._hmac_scopes.append(set())

        # Shadow all function parameters so module-level constants cannot bleed in
        param_names: list[str] = [
            a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
        ]
        if node.args.vararg is not None:
            param_names.append(node.args.vararg.arg)
        if node.args.kwarg is not None:
            param_names.append(node.args.kwarg.arg)
        for param in param_names:
            self._shadow_name(param)

        try:
            self.generic_visit(node)
        finally:
            self._func_stack.pop()
            self._const_scopes.pop()
            self._dict_scopes.pop()
            self._aead_scopes.pop()
            self._hmac_scopes.pop()

    def visit_Return(self, node: ast.Return) -> None:
        self._in_return_depth += 1
        try:
            self.generic_visit(node)
        finally:
            self._in_return_depth -= 1

    def visit_Assign(self, node: ast.Assign) -> None:
        target_names = [target.id for target in node.targets if isinstance(target, ast.Name)]
        self._record_assignment_value(target_names, node.value)
        self._assign_stack.extend(target_names)
        try:
            self.generic_visit(node)
        finally:
            for _ in target_names:
                self._assign_stack.pop()

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        target_names = [node.target.id] if isinstance(node.target, ast.Name) else []
        if node.value is not None:
            self._record_assignment_value(target_names, node.value)
        self._assign_stack.extend(target_names)
        try:
            self.generic_visit(node)
        finally:
            for _ in target_names:
                self._assign_stack.pop()

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        target_names = [node.target.id] if isinstance(node.target, ast.Name) else []
        for name in target_names:
            self._shadow_name(name)
        self._assign_stack.extend(target_names)
        try:
            self.generic_visit(node)
        finally:
            for _ in target_names:
                self._assign_stack.pop()

    def _record_assignment_value(self, target_names: list[str], value: ast.expr) -> None:
        if not target_names:
            return
        # Clear prior bindings first so reassignment never keeps stale literals
        for name in target_names:
            self._shadow_name(name)

        literal = self._extract_static_value(value)
        if literal is not None:
            for name in target_names:
                self._const_scopes[-1][name] = literal
            return

        dict_val = self._extract_static_dict(value)
        if dict_val is not None:
            for name in target_names:
                self._dict_scopes[-1][name] = dict_val
            return

        if self._is_hmac_call_expr(value):
            for name in target_names:
                self._hmac_scopes[-1].add(name)
            return

        if isinstance(value, ast.Call):
            resolved = self._resolve_expr_name(value.func)
            if resolved:
                leaf = resolved.rsplit(".", 1)[-1]
                if leaf in _AEAD_CLASSES:
                    for name in target_names:
                        self._aead_scopes[-1][name] = _AEAD_CLASSES[leaf]

    # ------------------------------------------------------------------
    # AST resolution helpers
    # ------------------------------------------------------------------
    def _resolve_expr_name(self, expr: ast.expr) -> str | None:
        parts: list[str] = []
        current: ast.expr = expr
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            root = self._imports.get(current.id, current.id)
            parts.append(root)
            parts.reverse()
            return ".".join(parts)
        return None

    def _extract_static_value(self, expr: ast.expr) -> str | bytes | int | None:
        if isinstance(expr, ast.Constant):
            if isinstance(expr.value, bool):
                return None
            if isinstance(expr.value, (str, bytes, int)):
                return expr.value
            return None
        if isinstance(expr, ast.Name):
            return self._lookup_const(expr.id)
        if isinstance(expr, ast.BinOp):
            left = self._extract_static_value(expr.left)
            right = self._extract_static_value(expr.right)
            if isinstance(expr.op, ast.Mult):
                if isinstance(left, (str, bytes)) and isinstance(right, int) and 0 < right <= 4096:
                    return left * right
                if isinstance(right, (str, bytes)) and isinstance(left, int) and 0 < left <= 4096:
                    return right * left
            elif (
                isinstance(expr.op, ast.Pow)
                and isinstance(left, int)
                and isinstance(right, int)
                and 0 <= right <= 30
                and 0 <= left <= 16
            ):
                return int(left**right)
        if isinstance(expr, ast.Call):
            resolved = self._resolve_expr_name(expr.func)
            if resolved == "bytes" and expr.args:
                arg0 = self._extract_static_value(expr.args[0])
                if isinstance(arg0, int) and 0 < arg0 <= 4096:
                    return b"\x00" * arg0
                if isinstance(arg0, str):
                    return arg0.encode("utf-8", errors="ignore")
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "encode":
                base_val = self._extract_static_value(expr.func.value)
                if isinstance(base_val, str):
                    return base_val.encode("utf-8", errors="ignore")
        return None

    def _extract_static_dict(self, expr: ast.expr) -> dict[str, Any] | None:
        if isinstance(expr, ast.Name):
            return self._lookup_dict(expr.id)
        if not isinstance(expr, ast.Dict):
            return None
        result: dict[str, Any] = {}
        for k, v in zip(expr.keys, expr.values, strict=False):
            if k is None:
                continue
            key_str = self._extract_str_value(k)
            if key_str is None:
                continue
            if isinstance(v, ast.Constant):
                result[key_str] = v.value
            else:
                static_v = self._extract_static_value(v)
                if static_v is not None:
                    result[key_str] = static_v
        return result

    def _extract_int_value(self, expr: ast.expr) -> int | None:
        val = self._extract_static_value(expr)
        return val if isinstance(val, int) else None

    def _extract_str_value(self, expr: ast.expr) -> str | None:
        val = self._extract_static_value(expr)
        return val if isinstance(val, str) else None

    def _extract_kwarg(self, call: ast.Call, name: str) -> ast.expr | None:
        for kw in call.keywords:
            if kw.arg == name:
                return kw.value
        return None

    def _has_kwargs_splat(self, call: ast.Call) -> bool:
        return any(kw.arg is None for kw in call.keywords)

    def _collect_identifiers(self, expr: ast.AST) -> list[str]:
        names: list[str] = []
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Name):
                names.append(sub.id)
            elif isinstance(sub, ast.Attribute):
                names.append(sub.attr)
        return names

    def _is_hmac_call_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Call):
            resolved = self._resolve_expr_name(expr.func)
            if resolved in {"hmac.new", "hmac.digest"}:
                return True
            if isinstance(expr.func, ast.Attribute) and expr.func.attr in {"hexdigest", "digest"}:
                return self._is_hmac_call_expr(expr.func.value)
        return False

    def _is_secret_header_expr(self, expr: ast.expr) -> bool:
        # request.headers.get("X-Hub-Signature-256") or headers["X-Signature"]
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "get"
            and expr.args
        ):
            recv = self._resolve_expr_name(expr.func.value) or ""
            if "header" in recv.lower():
                hdr = self._extract_str_value(expr.args[0])
                if is_secret_header_name(hdr):
                    return True
        if isinstance(expr, ast.Subscript):
            recv = self._resolve_expr_name(expr.value) or ""
            if "header" in recv.lower():
                hdr = self._extract_str_value(expr.slice)
                if is_secret_header_name(hdr):
                    return True
        return False

    def _extract_env_fallback_secret(self, expr: ast.expr) -> str | None:
        # os.getenv("JWT_SECRET", "dev-secret") / os.environ.get("JWT_SECRET", "dev-secret")
        if isinstance(expr, ast.Call):
            resolved = self._resolve_expr_name(expr.func)
            if resolved in {"os.getenv", "os.environ.get"}:
                default_expr = (
                    expr.args[1] if len(expr.args) >= 2 else self._extract_kwarg(expr, "default")
                )
                if default_expr is not None:
                    val = self._extract_str_value(default_expr)
                    if val and not is_pem_public_key(val):
                        return val
        # os.getenv("JWT_SECRET") or "dev-secret"
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
            for value in expr.values[1:]:
                val = self._extract_str_value(value)
                if val and not is_pem_public_key(val):
                    return val
        return None

    def _make_location(self, node: ast.AST) -> Location:
        start_line = getattr(node, "lineno", None)
        end_line = getattr(node, "end_lineno", start_line)
        snippet = (
            extract_snippet(self.lines, start_line, end_line)
            if start_line is not None
            else None
        )
        return Location(
            file_path=self.file_path,
            start_line=start_line,
            end_line=end_line,
            snippet=snippet,
        )

    def _add_asset(
        self,
        *,
        node: ast.AST,
        algorithm: str,
        category: CryptoCategory,
        primitive: str,
    ) -> None:
        self.assets.append(
            CryptoAsset(
                algorithm=algorithm,
                category=category,
                pqc_status=PQCStatus.SAFE,
                location=self._make_location(node),
                primitive=primitive,
            )
        )

    # ------------------------------------------------------------------
    # Call inspection (Categories 1, 2, 3, 4, 6)
    # ------------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        resolved = self._resolve_expr_name(node.func)
        if resolved:
            self._check_hashing_and_kdf(node, resolved)
            self._check_symmetric_ciphers(node, resolved)
            self._check_insecure_random(node, resolved)
            self._check_jwt(node, resolved)
            self._check_asymmetric_pqc(node, resolved)
        self._check_aead_encrypt(node)

        call_label = resolved or (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        self._call_stack.append(call_label)
        try:
            self.generic_visit(node)
        finally:
            self._call_stack.pop()

    # ---- Category 1: Weak Hashing & Password Storage ----
    def _is_used_for_security_false(self, call: ast.Call) -> bool:
        kw = self._extract_kwarg(call, "usedforsecurity")
        return isinstance(kw, ast.Constant) and kw.value is False

    def _inside_password_kdf_call(self) -> bool:
        for parent_call in self._call_stack:
            if parent_call in _PASSWORD_KDF_PARENTS:
                return True
            leaf = parent_call.rsplit(".", 1)[-1].lower()
            if leaf in {"hashpw", "checkpw", "scrypt"} or "argon2" in parent_call.lower():
                return True
        return False

    def _is_sha1_safe_context(self) -> bool:
        for parent_call in self._call_stack:
            leaf = parent_call.rsplit(".", 1)[-1]
            if leaf in _SHA1_SAFE_PARENTS or parent_call in {"hmac.new", "hmac.digest"}:
                return True
            if "pyotp" in parent_call.lower():
                return True
        if self._func_stack:
            func_tokens = tokenize_identifier(self._func_stack[-1])
            if any(tok in _SHA1_SAFE_FUNC_TOKENS for tok in func_tokens):
                return True
        return False

    def _check_hashing_and_kdf(self, node: ast.Call, resolved: str) -> None:
        if resolved.startswith("hashlib."):
            func_name = resolved.split(".", 1)[1].lower()
            if func_name in _WEAK_HASH_FUNCS:
                if not self._is_used_for_security_false(node):
                    self._emit_weak_hash(node, _WEAK_HASH_FUNCS[func_name], node.args)
                return

            if func_name == "new" and node.args:
                if self._is_used_for_security_false(node):
                    return
                algo_arg = self._extract_str_value(node.args[0])
                if algo_arg:
                    lowered = algo_arg.strip().lower()
                    if lowered in _WEAK_HASH_FUNCS:
                        self._emit_weak_hash(node, _WEAK_HASH_FUNCS[lowered], node.args[1:])
                    elif lowered in _FAST_HASH_CANONICAL:
                        self._check_fast_hash(node, lowered, node.args[1:], resolved)
                return

            if func_name in _FAST_HASH_CANONICAL:
                self._check_fast_hash(node, func_name, node.args, resolved)
                return

            if func_name == "pbkdf2_hmac":
                self._check_hashlib_pbkdf2(node)
                return

            if func_name == "scrypt":
                self._check_scrypt_asset(node)
                return

        if resolved in {"argon2.PasswordHasher", "PasswordHasher"}:
            self._add_asset(
                node=node,
                algorithm="Argon2id",
                category=CryptoCategory.KDF,
                primitive=resolved,
            )
            return

        if resolved == "hmac.new" and len(node.args) >= 3:
            digest_name = self._resolve_expr_name(node.args[2]) or self._extract_str_value(
                node.args[2]
            )
            if digest_name:
                leaf = digest_name.rsplit(".", 1)[-1].lower()
                if leaf in _FAST_HASH_CANONICAL:
                    self._add_asset(
                        node=node,
                        algorithm=f"HMAC-{_FAST_HASH_CANONICAL[leaf]}",
                        category=CryptoCategory.SIGNATURE,
                        primitive="hmac.new",
                    )
            return

        if resolved in {
            "cryptography.hazmat.primitives.hashes.MD5",
            "cryptography.hazmat.primitives.hashes.SHA1",
        }:
            algo = "MD5" if resolved.endswith(".MD5") else "SHA-1"
            self._emit_weak_hash(node, algo, [])
            return

        if resolved in {
            "Crypto.Hash.MD5.new",
            "Crypto.Hash.SHA1.new",
            "Crypto.Hash.SHA.new",
        }:
            algo = "MD5" if "MD5" in resolved else "SHA-1"
            self._emit_weak_hash(node, algo, node.args)
            return

        if resolved.endswith(".PBKDF2HMAC") or resolved == "PBKDF2HMAC":
            self._check_cryptography_pbkdf2(node)

    def _check_scrypt_asset(self, node: ast.Call) -> None:
        n_expr = self._extract_kwarg(node, "n")
        n_val = self._extract_int_value(n_expr) if n_expr is not None else None
        if n_val is not None and n_val < OWASP_MIN_SCRYPT_N:
            return
        self._add_asset(
            node=node,
            algorithm="scrypt",
            category=CryptoCategory.KDF,
            primitive="hashlib.scrypt",
        )

    def _emit_weak_hash(self, node: ast.Call, algo: str, data_args: list[ast.expr]) -> None:
        # Suppress SHA-1 in collision-irrelevant contexts (OAEP/MGF1, HMAC, PBKDF2, TOTP/HIBP)
        if algo == "SHA-1" and self._is_sha1_safe_context():
            return

        arg_names: list[str] = []
        for arg in data_args:
            arg_names.extend(self._collect_identifiers(arg))

        context_names = [
            *arg_names,
            *(self._func_stack[-1:] if self._func_stack else []),
            *self._assign_stack[-1:],
        ]

        if is_password_context(arg_names):
            severity = Severity.CRITICAL
        elif algo == "SHA-1" or is_security_hash_context(context_names):
            severity = Severity.HIGH
        else:
            severity = Severity.MEDIUM

        self.findings.append(
            build_finding(
                RuleKey.WEAK_HASH,
                language="py",
                location=self._make_location(node),
                algorithm=algo,
                severity=severity,
            )
        )

    def _check_fast_hash(
        self,
        node: ast.Call,
        lowered_func: str,
        data_args: list[ast.expr],
        primitive: str,
    ) -> None:
        arg_names: list[str] = []
        for arg in data_args:
            arg_names.extend(self._collect_identifiers(arg))

        # Require password-like identifier in the DATA argument (not function name alone)
        # and suppress legitimate pre-hashing passed into bcrypt/argon2/scrypt.
        if is_password_context(arg_names) and not self._inside_password_kdf_call():
            self.findings.append(
                build_finding(
                    RuleKey.PASSWORD_FAST_HASH,
                    language="py",
                    location=self._make_location(node),
                    algorithm=lowered_func.upper(),
                )
            )
        else:
            self._add_asset(
                node=node,
                algorithm=_FAST_HASH_CANONICAL[lowered_func],
                category=CryptoCategory.HASH,
                primitive=primitive,
            )

    def _check_hashlib_pbkdf2(self, node: ast.Call) -> None:
        digest_expr = (
            node.args[0] if len(node.args) >= 1 else self._extract_kwarg(node, "hash_name")
        )
        iter_expr = (
            node.args[3] if len(node.args) >= 4 else self._extract_kwarg(node, "iterations")
        )
        digest_name = self._extract_str_value(digest_expr) if digest_expr is not None else None
        iterations = self._extract_int_value(iter_expr) if iter_expr is not None else None
        if iterations is None:
            return
        required = min_pbkdf2_iterations(digest_name)
        algo_label = f"PBKDF2-HMAC-{(digest_name or 'SHA256').upper()}"
        if iterations < required:
            self._emit_weak_pbkdf2(node, algo_label, iterations, required)
        else:
            self._add_asset(
                node=node,
                algorithm=algo_label,
                category=CryptoCategory.KDF,
                primitive="hashlib.pbkdf2_hmac",
            )

    def _check_cryptography_pbkdf2(self, node: ast.Call) -> None:
        iter_expr = self._extract_kwarg(node, "iterations")
        if iter_expr is None and len(node.args) >= 4:
            iter_expr = node.args[3]
        iterations = self._extract_int_value(iter_expr) if iter_expr is not None else None
        if iterations is None:
            return

        algo_expr = self._extract_kwarg(node, "algorithm")
        if algo_expr is None and len(node.args) >= 1:
            algo_expr = node.args[0]
        digest_name: str | None = None
        if isinstance(algo_expr, ast.Call):
            resolved_algo = self._resolve_expr_name(algo_expr.func)
            if resolved_algo:
                digest_name = resolved_algo.rsplit(".", 1)[-1]
        required = min_pbkdf2_iterations(digest_name)
        algo_label = f"PBKDF2-HMAC-{(digest_name or 'SHA256').upper()}"
        if iterations < required:
            self._emit_weak_pbkdf2(node, algo_label, iterations, required)
        else:
            self._add_asset(
                node=node,
                algorithm=algo_label,
                category=CryptoCategory.KDF,
                primitive="PBKDF2HMAC",
            )

    def _emit_weak_pbkdf2(
        self,
        node: ast.Call,
        algorithm: str,
        iterations: int,
        required: int,
    ) -> None:
        self.findings.append(
            build_finding(
                RuleKey.WEAK_PBKDF2,
                language="py",
                location=self._make_location(node),
                algorithm=algorithm,
                context={
                    "iterations": f"{iterations:,}",
                    "required": f"{required:,}",
                    "iterations_raw": str(iterations),
                    "required_raw": str(required),
                },
            )
        )

    # ---- Category 2: Broken Symmetric Ciphers & Modes ----
    def _check_symmetric_ciphers(self, node: ast.Call, resolved: str) -> None:
        parts = resolved.split(".")
        leaf = parts[-1]

        if leaf in _LEGACY_CIPHERS and ("ciphers" in resolved or "algorithms" in resolved):
            algo_name, severity = _LEGACY_CIPHERS[leaf]
            self._emit_legacy_cipher(node, algo_name, severity)
            return

        if leaf == "new" and len(parts) >= 2 and parts[-2] in _LEGACY_CIPHERS:
            algo_name, severity = _LEGACY_CIPHERS[parts[-2]]
            self._emit_legacy_cipher(node, algo_name, severity)
            return

        if leaf == "ECB" and ("modes" in resolved or "ciphers" in resolved):
            self._emit_ecb_mode(node)
            return

        # PyCryptodome AES.new(key, mode, iv_or_nonce, ...) with positional or keyword args
        if leaf == "new" and len(parts) >= 2 and parts[-2] == "AES":
            mode_expr = node.args[1] if len(node.args) >= 2 else self._extract_kwarg(node, "mode")
            mode_leaf: str | None = None
            if mode_expr is not None:
                mode_name = self._resolve_expr_name(mode_expr)
                if mode_name:
                    mode_leaf = mode_name.rsplit(".", 1)[-1]
                    if mode_leaf == "MODE_ECB":
                        self._emit_ecb_mode(node)
                        return

            iv_candidates: list[tuple[str, ast.expr]] = []
            if len(node.args) >= 3:
                iv_candidates.append(("positional", node.args[2]))
            for kw_name in ("iv", "IV", "nonce"):
                kw_val = self._extract_kwarg(node, kw_name)
                if kw_val is not None:
                    iv_candidates.append((kw_name, kw_val))

            for param_kind, expr in iv_candidates:
                if isinstance(self._extract_static_value(expr), (bytes, str)):
                    is_nonce = param_kind == "nonce" or (
                        mode_leaf in _PYCRYPTO_NONCE_MODES if mode_leaf else False
                    )
                    is_aead = mode_leaf in _PYCRYPTO_AEAD_MODES if mode_leaf else False
                    mode_suffix = (
                        mode_leaf.removeprefix("MODE_")
                        if mode_leaf and mode_leaf.startswith("MODE_")
                        else ("GCM" if is_nonce else "CBC")
                    )
                    self._emit_static_iv(
                        node,
                        algorithm=f"AES-{mode_suffix}",
                        severity=Severity.CRITICAL if is_nonce else Severity.HIGH,
                        is_nonce=is_nonce,
                        is_aead=is_aead,
                    )
                    break
            return

        if leaf in _IV_MODES and ("modes" in resolved or "ciphers" in resolved):
            iv_expr = (
                node.args[0]
                if node.args
                else (
                    self._extract_kwarg(node, "initialization_vector")
                    or self._extract_kwarg(node, "nonce")
                )
            )
            if iv_expr is not None and isinstance(
                self._extract_static_value(iv_expr), (bytes, str)
            ):
                algo_label, severity, is_nonce, is_aead = _IV_MODES[leaf]
                self._emit_static_iv(
                    node,
                    algorithm=algo_label,
                    severity=severity,
                    is_nonce=is_nonce,
                    is_aead=is_aead,
                )

    def _check_aead_encrypt(self, node: ast.Call) -> None:
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "encrypt":
            return

        aead_algo: str | None = None
        primitive = "AEAD.encrypt"
        receiver = node.func.value
        if isinstance(receiver, ast.Name):
            aead_algo = self._lookup_aead(receiver.id)
            if aead_algo:
                primitive = f"{aead_algo}.encrypt"
        elif isinstance(receiver, ast.Call):
            resolved_recv = self._resolve_expr_name(receiver.func)
            if resolved_recv:
                leaf = resolved_recv.rsplit(".", 1)[-1]
                aead_algo = _AEAD_CLASSES.get(leaf)
                if aead_algo:
                    primitive = f"{leaf}.encrypt"

        if aead_algo is None:
            return

        nonce_expr = node.args[0] if node.args else self._extract_kwarg(node, "nonce")
        if nonce_expr is not None and isinstance(
            self._extract_static_value(nonce_expr), (bytes, str)
        ):
            self._emit_static_iv(
                node,
                algorithm=aead_algo,
                severity=Severity.CRITICAL,
                is_nonce=True,
                is_aead=True,
            )
        else:
            self._add_asset(
                node=node,
                algorithm=aead_algo,
                category=CryptoCategory.CIPHER,
                primitive=primitive,
            )

    def _emit_legacy_cipher(self, node: ast.Call, algo_name: str, severity: Severity) -> None:
        self.findings.append(
            build_finding(
                RuleKey.LEGACY_CIPHER,
                language="py",
                location=self._make_location(node),
                algorithm=algo_name,
                severity=severity,
            )
        )

    def _emit_ecb_mode(self, node: ast.Call) -> None:
        self.findings.append(
            build_finding(
                RuleKey.ECB_MODE,
                language="py",
                location=self._make_location(node),
                algorithm="AES-ECB",
            )
        )

    def _emit_static_iv(
        self,
        node: ast.Call,
        *,
        algorithm: str,
        severity: Severity,
        is_nonce: bool,
        is_aead: bool = False,
    ) -> None:
        kind = "Nonce" if is_nonce else "IV"
        if is_aead:
            detail = (
                " and in AEAD modes like AES-GCM catastrophically leaks the authentication "
                "key and XOR of plaintexts."
            )
        elif is_nonce:
            detail = (
                " and in stream/counter modes (CTR/OFB/CFB) causes catastrophic keystream "
                "reuse (two-time pad), allowing plaintext recovery."
            )
        else:
            detail = (
                ", exposing identical plaintext prefixes and enabling chosen-plaintext attacks."
            )
        self.findings.append(
            build_finding(
                RuleKey.STATIC_IV_NONCE,
                language="py",
                location=self._make_location(node),
                algorithm=algorithm,
                severity=severity,
                cwe_id="CWE-323" if is_nonce else "CWE-329",
                context={
                    "kind": kind,
                    "kind_lower": kind.lower(),
                    "detail": detail,
                },
            )
        )

    # ---- Category 3: Insecure Randomness (PRNG) ----
    def _check_insecure_random(self, node: ast.Call, resolved: str) -> None:
        if not resolved.startswith("random."):
            return
        func_name = resolved.split(".", 1)[1]
        if func_name not in _RANDOM_PRNG_FUNCS:
            return

        # Narrow context: only check immediate assignment target or return value
        confidence: Confidence | None = None
        if self._assign_stack:
            target = self._assign_stack[-1]
            if is_security_random_context([target]):
                confidence = Confidence.HIGH
            elif (
                is_generic_random_target(target)
                and self._func_stack
                and is_security_random_context([self._func_stack[-1]])
            ):
                confidence = Confidence.MEDIUM
        elif (
            self._in_return_depth > 0
            and self._func_stack
            and is_security_random_context([self._func_stack[-1]])
        ):
            confidence = Confidence.HIGH

        if confidence is None:
            return

        if node.lineno in self._seen_random_lines:
            return
        self._seen_random_lines.add(node.lineno)

        self.findings.append(
            build_finding(
                RuleKey.INSECURE_PRNG,
                language="py",
                location=self._make_location(node),
                algorithm=f"random.{func_name}",
                confidence=confidence,
                context={
                    "prng_reason": (
                        "Python's `random` module uses the Mersenne Twister PRNG, which is "
                        "deterministic and predictable after observing outputs—unsuitable for "
                        "tokens, OTPs, or keys."
                    )
                },
            )
        )

    # ---- Category 4: JWT Misconfigurations ----
    def _check_jwt(self, node: ast.Call, resolved: str) -> None:
        if resolved in {"jwt.encode", "jose.jwt.encode"}:
            self._check_jwt_encode(node)
        elif resolved in {"jwt.decode", "jose.jwt.decode"}:
            self._check_jwt_decode(node)

    def _check_jwt_encode(self, node: ast.Call) -> None:
        alg_expr = self._extract_kwarg(node, "algorithm")
        if alg_expr is None and len(node.args) >= 3:
            alg_expr = node.args[2]
        alg_val = self._extract_str_value(alg_expr) if alg_expr is not None else None

        if alg_val is not None and alg_val.strip().lower() == "none":
            self._emit_jwt_alg_none(node)
            return

        key_expr = node.args[1] if len(node.args) >= 2 else self._extract_kwarg(node, "key")
        self._check_jwt_hardcoded_secret(node, key_expr)

    def _check_jwt_decode(self, node: ast.Call) -> None:
        verify_disabled = False
        verify_kw = self._extract_kwarg(node, "verify")
        if isinstance(verify_kw, ast.Constant) and verify_kw.value is False:
            verify_disabled = True

        options_kw = self._extract_kwarg(node, "options")
        if options_kw is not None:
            opts_dict = self._extract_static_dict(options_kw)
            if opts_dict is not None and opts_dict.get("verify_signature") is False:
                verify_disabled = True

        if verify_disabled:
            self.findings.append(
                build_finding(
                    RuleKey.JWT_UNVERIFIED,
                    language="py",
                    location=self._make_location(node),
                    algorithm="JWT",
                    severity=Severity.CRITICAL,
                    context={
                        "unverified_title": "JWT Signature Verification Disabled",
                        "unverified_why_weak": (
                            "Disabling JWT signature verification allows attackers to forge "
                            "arbitrary claims (such as admin roles or user IDs) without "
                            "possessing the signing key."
                        ),
                    },
                )
            )
            return

        algs_expr = self._extract_kwarg(node, "algorithms")
        if algs_expr is None and len(node.args) >= 3:
            algs_expr = node.args[2]

        if algs_expr is None:
            if not self._has_kwargs_splat(node):
                self.findings.append(
                    build_finding(
                        RuleKey.JWT_MISSING_ALGORITHMS,
                        language="py",
                        location=self._make_location(node),
                        algorithm="JWT",
                    )
                )
        elif self._contains_alg_none(algs_expr):
            self._emit_jwt_alg_none(node)

        key_expr = node.args[1] if len(node.args) >= 2 else self._extract_kwarg(node, "key")
        self._check_jwt_hardcoded_secret(node, key_expr)

    def _contains_alg_none(self, expr: ast.expr) -> bool:
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for elt in expr.elts:
                val = self._extract_str_value(elt)
                if val is not None and val.strip().lower() == "none":
                    return True
        val = self._extract_str_value(expr)
        return val is not None and val.strip().lower() == "none"

    def _emit_jwt_alg_none(self, node: ast.Call) -> None:
        self.findings.append(
            build_finding(
                RuleKey.JWT_ALG_NONE,
                language="py",
                location=self._make_location(node),
                algorithm="JWT-none",
            )
        )

    def _check_jwt_hardcoded_secret(self, node: ast.Call, key_expr: ast.expr | None) -> None:
        if key_expr is None:
            return

        fallback = self._extract_env_fallback_secret(key_expr)
        if fallback is not None:
            self.findings.append(
                build_finding(
                    RuleKey.JWT_HARDCODED_SECRET,
                    language="py",
                    location=self._make_location(node),
                    algorithm="JWT-HMAC",
                    context={
                        "secret_title": "Hardcoded Fallback JWT Signing Secret",
                        "secret_why_weak": (
                            "Providing a hardcoded fallback for an environment variable lets "
                            "misconfigured deployments silently sign and accept tokens with a "
                            "publicly known key."
                        ),
                    },
                )
            )
            return

        val = self._extract_static_value(key_expr)
        if not isinstance(val, (str, bytes)):
            return
        text = val.decode("utf-8", errors="ignore") if isinstance(val, bytes) else val
        if not text or is_pem_public_key(text):
            return

        self.findings.append(
            build_finding(
                RuleKey.JWT_HARDCODED_SECRET,
                language="py",
                location=self._make_location(node),
                algorithm="JWT-HMAC",
                context={
                    "secret_title": "Hardcoded JWT Signing Secret",
                    "secret_why_weak": (
                        "Hardcoding a JWT signing secret in source code exposes the key to "
                        "anyone with repository access and typically uses low-entropy secrets "
                        "vulnerable to offline forging."
                    ),
                },
            )
        )

    # ---- Category 6: Asymmetric & PQC Tracking ----
    def _check_asymmetric_pqc(self, node: ast.Call, resolved: str) -> None:
        if resolved in {
            "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
            "Crypto.PublicKey.RSA.generate",
        }:
            key_size_expr = self._extract_kwarg(node, "key_size")
            if key_size_expr is None:
                if resolved.endswith("RSA.generate") and node.args:
                    key_size_expr = node.args[0]
                elif len(node.args) >= 2:
                    key_size_expr = node.args[1]
            key_size = self._extract_int_value(key_size_expr) if key_size_expr else None
            if key_size is not None and key_size < 2048:
                self.findings.append(
                    build_finding(
                        RuleKey.WEAK_RSA_KEY,
                        language="py",
                        location=self._make_location(node),
                        algorithm=f"RSA-{key_size}",
                        context={"key_size": str(key_size)},
                    )
                )
            else:
                algo_label = f"RSA-{key_size}" if key_size else "RSA"
                self._emit_quantum_vulnerable(
                    node=node,
                    algorithm=algo_label,
                    pqc_alternative=(
                        "NIST ML-KEM (FIPS 203) for key encapsulation or ML-DSA (FIPS 204) "
                        "for signatures"
                    ),
                )
            return

        if resolved in {
            "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key",
            "Crypto.PublicKey.DSA.generate",
        }:
            self.findings.append(
                build_finding(
                    RuleKey.DEPRECATED_DSA,
                    language="py",
                    location=self._make_location(node),
                    algorithm="DSA",
                )
            )
            return

        if resolved == "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key":
            curve_name: str | None = None
            if node.args and isinstance(node.args[0], ast.Call):
                resolved_curve = self._resolve_expr_name(node.args[0].func)
                if resolved_curve:
                    curve_name = resolved_curve.rsplit(".", 1)[-1]
            if is_weak_ecc_curve(curve_name):
                self.findings.append(
                    build_finding(
                        RuleKey.WEAK_ECC_CURVE,
                        language="py",
                        location=self._make_location(node),
                        algorithm=f"ECC-{curve_name}",
                    )
                )
                return
            algo_label = f"ECC-{curve_name}" if curve_name else "ECC"
            self._emit_quantum_vulnerable(
                node=node,
                algorithm=algo_label,
                pqc_alternative=(
                    "NIST ML-DSA (FIPS 204) for signatures or ML-KEM (FIPS 203) for key exchange"
                ),
            )
            return

        if resolved == "cryptography.hazmat.primitives.asymmetric.ec.ECDH":
            self._emit_quantum_vulnerable(
                node=node,
                algorithm="ECDH",
                pqc_alternative="NIST ML-KEM (FIPS 203) or hybrid X25519+ML-KEM-768 key exchange",
            )
            return

        if resolved.endswith(".Ed25519PrivateKey.generate"):
            self._emit_quantum_vulnerable(
                node=node,
                algorithm="Ed25519",
                pqc_alternative="NIST ML-DSA (FIPS 204) for post-quantum digital signatures",
            )
        elif resolved.endswith(".X25519PrivateKey.generate"):
            self._emit_quantum_vulnerable(
                node=node,
                algorithm="X25519",
                pqc_alternative="NIST ML-KEM (FIPS 203) or hybrid X25519+ML-KEM-768 key exchange",
            )

    def _emit_quantum_vulnerable(
        self,
        *,
        node: ast.Call,
        algorithm: str,
        pqc_alternative: str,
    ) -> None:
        self.findings.append(
            build_finding(
                RuleKey.QUANTUM_VULNERABLE_ASYMMETRIC,
                language="py",
                location=self._make_location(node),
                algorithm=algorithm,
                context={"pqc_alternative": pqc_alternative},
            )
        )

    # ------------------------------------------------------------------
    # Category 5: Timing Attack Vulnerabilities
    # ------------------------------------------------------------------
    def visit_Compare(self, node: ast.Compare) -> None:
        left = node.left
        for op, comparator in zip(node.ops, node.comparators, strict=False):
            if isinstance(op, (ast.Eq, ast.NotEq)):
                self._check_timing_comparison(node, left, comparator)
            left = comparator
        self.generic_visit(node)

    def _is_non_secret_operand(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Constant):
            # Comparisons against literals (None, bool, numbers, or fixed strings like "Bearer")
            # are not secret-to-secret timing-attack vectors.
            return True
        if isinstance(expr, ast.Call):
            resolved = self._resolve_expr_name(expr.func)
            if resolved == "len":
                return True
        return isinstance(expr, ast.Attribute) and is_enum_constant_name(expr.attr)

    def _extract_primary_identifier(self, expr: ast.expr) -> str | None:
        if isinstance(expr, ast.Name):
            return expr.id
        if isinstance(expr, ast.Attribute):
            return expr.attr
        return None

    def _is_hmac_operand(self, expr: ast.expr) -> bool:
        if self._is_hmac_call_expr(expr):
            return True
        return isinstance(expr, ast.Name) and self._is_hmac_var(expr.id)

    def _check_timing_comparison(
        self,
        node: ast.Compare,
        left: ast.expr,
        right: ast.expr,
    ) -> None:
        if self._is_non_secret_operand(left) or self._is_non_secret_operand(right):
            return

        enclosing_func = self._func_stack[-1] if self._func_stack else None
        left_name = self._extract_primary_identifier(left)
        right_name = self._extract_primary_identifier(right)

        is_sensitive = (
            self._is_hmac_operand(left)
            or self._is_hmac_operand(right)
            or self._is_secret_header_expr(left)
            or self._is_secret_header_expr(right)
            or is_timing_sensitive_identifier(left_name, enclosing_func)
            or is_timing_sensitive_identifier(right_name, enclosing_func)
        )
        if not is_sensitive:
            return

        self.findings.append(
            build_finding(
                RuleKey.TIMING_COMPARISON,
                language="py",
                location=self._make_location(node),
                algorithm="Non-constant-time equality",
            )
        )


class PythonASTAnalyzer:
    """Static cryptography analyzer for Python source files using stdlib `ast`."""

    supported_extensions: frozenset[str] = frozenset({".py"})

    def analyze_source_detailed(
        self,
        source: str,
        file_path: str = "<memory>",
    ) -> FileAnalysisResult:
        """Parse and analyze Python source code, surfacing parse and recursion errors."""
        clean_source = source.lstrip("\ufeff")
        try:
            tree = ast.parse(clean_source, filename=file_path)
        except SyntaxError as exc:
            line_info = f" (line {exc.lineno})" if exc.lineno is not None else ""
            return FileAnalysisResult(
                parsed=False,
                errors=[f"Syntax error in {file_path}{line_info}: {exc.msg}"],
            )
        except RecursionError:
            return FileAnalysisResult(
                parsed=False,
                errors=[f"Recursion limit exceeded while parsing {file_path}"],
            )

        visitor = _PythonCryptoVisitor(source=clean_source, file_path=file_path)
        try:
            visitor.visit(tree)
        except RecursionError:
            return FileAnalysisResult(
                findings=visitor.findings,
                assets=visitor.assets,
                parsed=False,
                errors=[f"Recursion limit exceeded while analyzing {file_path}"],
            )

        return FileAnalysisResult(
            findings=visitor.findings,
            assets=visitor.assets,
            parsed=True,
        )

    def analyze_file_detailed(self, path: Path) -> FileAnalysisResult:
        """Read (with UTF-8 BOM support) and analyze a Python file from disk."""
        source = read_source_file(path)
        return self.analyze_source_detailed(source, file_path=str(path))

    def analyze_source(self, source: str, file_path: str = "<memory>") -> list[CryptoFinding]:
        """Parse and analyze Python source code, returning findings."""
        return self.analyze_source_detailed(source, file_path=file_path).findings

    def analyze_file(self, path: Path) -> list[CryptoFinding]:
        """Read and analyze a Python file from disk, returning findings."""
        return self.analyze_file_detailed(path).findings
