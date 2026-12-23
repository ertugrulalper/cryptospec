"""Tree-sitter AST-based static cryptography analyzer for JavaScript and TypeScript."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Literal

import tree_sitter_javascript as ts_javascript
import tree_sitter_typescript as ts_typescript
from tree_sitter import Language, Node, Parser

from cryptospec.analyzers.base import (
    extract_snippet,
    is_password_context,
    is_pem_public_key,
    is_security_random_context,
    is_timing_sensitive_identifier,
    min_pbkdf2_iterations,
    read_source_file,
)
from cryptospec.analyzers.rules import RuleKey, build_finding, sanitize_display_text
from cryptospec.models import (
    CryptoAsset,
    CryptoCategory,
    CryptoFinding,
    FileAnalysisResult,
    Location,
    PQCStatus,
    Severity,
)

_JS_LANGUAGE = Language(ts_javascript.language())
_TS_LANGUAGE = Language(ts_typescript.language_typescript())
_TSX_LANGUAGE = Language(ts_typescript.language_tsx())

_WEAK_HASH_ALGOS: dict[str, str] = {
    "md4": "MD4",
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
    "sha": "SHA-1",
}

_FAST_HASH_CANONICAL: dict[str, str] = {
    "sha224": "SHA-224",
    "sha-224": "SHA-224",
    "sha256": "SHA-256",
    "sha-256": "SHA-256",
    "sha384": "SHA-384",
    "sha-384": "SHA-384",
    "sha512": "SHA-512",
    "sha-512": "SHA-512",
    "sha3-256": "SHA3-256",
    "sha3-512": "SHA3-512",
    "blake2b512": "BLAKE2b",
    "blake2s256": "BLAKE2s",
}

_SAFE_AEAD_CIPHERS: dict[str, str] = {
    "aes-128-gcm": "AES-128-GCM",
    "aes-192-gcm": "AES-192-GCM",
    "aes-256-gcm": "AES-256-GCM",
    "chacha20-poly1305": "ChaCha20-Poly1305",
}

_CRYPTO_MODULES: frozenset[str] = frozenset({"crypto", "node:crypto"})
_JWT_MODULES: frozenset[str] = frozenset({"jsonwebtoken"})
_ARGON2_MODULES: frozenset[str] = frozenset({"argon2"})

_StaticKind = Literal["str", "int", "static_bytes"]


class _StaticBinding:
    """Represents a resolved static literal or static buffer binding."""

    def __init__(self, kind: _StaticKind, value: str | int | None = None) -> None:
        self.kind = kind
        self.value = value


class _JsTsCryptoWalker:
    """Iterative tree-sitter AST walker detecting crypto flaws and safe assets."""

    def __init__(self, source: str, file_path: str) -> None:
        self.source = source
        self.source_bytes = source.encode("utf-8")
        self.lines = source.splitlines()
        self.file_path = file_path
        self.findings: list[CryptoFinding] = []
        self.assets: list[CryptoAsset] = []

        self._module_aliases: dict[str, str] = {}
        self._symbol_aliases: dict[str, str] = {}
        self._bindings: dict[str, _StaticBinding] = {}
        self._func_stack: list[str] = []
        self._assign_stack: list[str] = []
        self._seen_random_lines: set[int] = set()

    # ------------------------------------------------------------------
    # Node text & extraction helpers
    # ------------------------------------------------------------------
    def _text(self, node: Node) -> str:
        return self.source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _unquote(self, node: Node) -> str | None:
        if node.type == "string":
            raw = self._text(node)
            if len(raw) >= 2 and raw[0] in {"'", '"'} and raw[-1] == raw[0]:
                return raw[1:-1]
            return raw
        if node.type == "template_string":
            if any(child.type == "template_substitution" for child in node.named_children):
                return None
            raw = self._text(node)
            if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
                return raw[1:-1]
        return None

    def _extract_string(self, node: Node | None) -> str | None:
        if node is None:
            return None
        direct = self._unquote(node)
        if direct is not None:
            return direct
        if node.type == "identifier":
            binding = self._bindings.get(self._text(node))
            if binding and binding.kind == "str" and isinstance(binding.value, str):
                return binding.value
        return None

    def _extract_int(self, node: Node | None) -> int | None:
        if node is None:
            return None
        if node.type == "number":
            raw = self._text(node).replace("_", "")
            try:
                return int(raw, 0)
            except ValueError:
                return None
        if node.type == "identifier":
            binding = self._bindings.get(self._text(node))
            if binding and binding.kind == "int" and isinstance(binding.value, int):
                return binding.value
        return None

    def _is_static_iv_or_nonce(self, node: Node | None) -> bool:
        if node is None or node.type in {"null", "undefined"}:
            return False
        if self._unquote(node) is not None:
            return True
        if node.type == "identifier":
            binding = self._bindings.get(self._text(node))
            return binding is not None and binding.kind in {"str", "static_bytes"}
        if node.type == "call_expression":
            callee = self._resolve_callee(node)
            if callee in {"Buffer.from", "Buffer.alloc", "Buffer.allocUnsafe"}:
                args = self._call_args(node)
                if callee == "Buffer.alloc":
                    return True
                if callee == "Buffer.from" and args:
                    first = args[0]
                    if self._unquote(first) is not None or first.type == "array":
                        return True
                    if first.type == "identifier":
                        binding = self._bindings.get(self._text(first))
                        return binding is not None and binding.kind in {"str", "static_bytes"}
        if node.type == "new_expression":
            ctor = node.child_by_field_name("constructor")
            if ctor is not None and self._text(ctor) == "Uint8Array":
                args_node = node.child_by_field_name("arguments")
                if args_node is not None:
                    args = list(args_node.named_children)
                    if args and args[0].type in {"number", "array"}:
                        return True
        return False

    def _call_args(self, call_node: Node) -> list[Node]:
        args_node = call_node.child_by_field_name("arguments")
        if args_node is None:
            return []
        return list(args_node.named_children)

    def _resolve_callee(self, call_node: Node) -> str | None:
        func_node = call_node.child_by_field_name("function")
        if func_node is None:
            return None
        if func_node.type == "identifier":
            name = self._text(func_node)
            return self._symbol_aliases.get(name, name)
        if func_node.type == "member_expression":
            obj = func_node.child_by_field_name("object")
            prop = func_node.child_by_field_name("property")
            if obj is None or prop is None:
                return None
            prop_name = self._text(prop)
            if obj.type == "identifier":
                obj_name = self._text(obj)
                canonical = self._module_aliases.get(obj_name, obj_name)
                return f"{canonical}.{prop_name}"
            return f"{self._text(obj)}.{prop_name}"
        return None

    def _get_object_property(self, obj_node: Node | None, key_name: str) -> Node | None:
        if obj_node is None or obj_node.type != "object":
            return None
        for child in obj_node.named_children:
            if child.type == "pair":
                key_node = child.child_by_field_name("key")
                val_node = child.child_by_field_name("value")
                if key_node is None or val_node is None:
                    continue
                key_text = self._unquote(key_node) or self._text(key_node)
                if key_text == key_name:
                    return val_node
            elif (
                child.type == "shorthand_property_identifier"
                and self._text(child) == key_name
            ):
                return child
        return None

    def _collect_identifiers(self, node: Node) -> list[str]:
        names: list[str] = []
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type in {"identifier", "property_identifier"}:
                names.append(self._text(current))
            stack.extend(current.named_children)
        return names

    def _current_context_names(self) -> list[str]:
        names: list[str] = []
        if self._func_stack:
            names.append(self._func_stack[-1])
        names.extend(self._assign_stack)
        return names

    def _make_location(self, node: Node) -> Location:
        start_line = node.start_point.row + 1
        end_line = node.end_point.row + 1
        snippet = extract_snippet(self.lines, start_line, end_line)
        return Location(
            file_path=self.file_path,
            start_line=start_line,
            end_line=end_line,
            snippet=snippet,
        )

    def _add_asset(
        self,
        *,
        node: Node,
        algorithm: str,
        category: CryptoCategory,
        primitive: str,
    ) -> None:
        self.assets.append(
            CryptoAsset(
                algorithm=sanitize_display_text(algorithm, max_length=64),
                category=category,
                pqc_status=PQCStatus.SAFE,
                location=self._make_location(node),
                primitive=primitive,
            )
        )

    # ------------------------------------------------------------------
    # Iterative AST traversal & symbol registration (no recursion limit)
    # ------------------------------------------------------------------
    def walk(self, root: Node) -> None:
        """Walk the tree-sitter tree iteratively using an explicit frame stack."""
        stack: list[Node | Callable[[], None]] = [root]

        while stack:
            item = stack.pop()
            if callable(item):
                item()
                continue

            node = item
            node_type = node.type

            if node_type == "import_statement":
                self._handle_import(node)
                continue

            if node_type in {"function_declaration", "method_definition"}:
                name_node = node.child_by_field_name("name")
                func_name = self._text(name_node) if name_node is not None else None
                saved_bindings = dict(self._bindings)
                if func_name:
                    self._func_stack.append(func_name)

                def _exit_func(
                    had_name: bool = bool(func_name),
                    prev_bindings: dict[str, _StaticBinding] = saved_bindings,
                ) -> None:
                    if had_name:
                        self._func_stack.pop()
                    self._bindings = prev_bindings

                stack.append(_exit_func)
                for child in reversed(node.named_children):
                    stack.append(child)
                continue

            if node_type == "variable_declarator":
                var_name, value_node = self._register_variable_declarator(node)
                if value_node is not None:
                    if var_name:
                        self._assign_stack.append(var_name)

                        def _exit_var() -> None:
                            self._assign_stack.pop()

                        stack.append(_exit_var)
                    stack.append(value_node)
                continue

            if node_type == "assignment_expression":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                lhs_name = self._extract_primary_identifier(left) if left is not None else None
                if lhs_name:
                    self._assign_stack.append(lhs_name)

                    def _exit_assign() -> None:
                        self._assign_stack.pop()

                    stack.append(_exit_assign)
                if right is not None:
                    stack.append(right)
                if left is not None:
                    stack.append(left)
                continue

            if node_type == "call_expression":
                self._inspect_call(node)
            elif node_type == "binary_expression":
                self._inspect_binary_expression(node)

            for child in reversed(node.named_children):
                stack.append(child)

    def _canonical_module(self, module_name: str) -> str | None:
        if module_name in _CRYPTO_MODULES:
            return "crypto"
        if module_name in _JWT_MODULES:
            return "jwt"
        if module_name in _ARGON2_MODULES:
            return "argon2"
        return None

    def _handle_import(self, node: Node) -> None:
        source_node = node.child_by_field_name("source")
        if source_node is None:
            return
        module_name = self._unquote(source_node)
        if not module_name:
            return
        canonical = self._canonical_module(module_name)
        if canonical is None:
            return

        for child in node.named_children:
            if child.type != "import_clause":
                continue
            for clause_part in child.named_children:
                if clause_part.type == "identifier":
                    self._module_aliases[self._text(clause_part)] = canonical
                elif clause_part.type == "namespace_import":
                    for sub in clause_part.named_children:
                        if sub.type == "identifier":
                            self._module_aliases[self._text(sub)] = canonical
                elif clause_part.type == "named_imports":
                    for spec in clause_part.named_children:
                        if spec.type != "import_specifier":
                            continue
                        orig = spec.child_by_field_name("name")
                        alias = spec.child_by_field_name("alias")
                        if orig is not None:
                            local = self._text(alias) if alias is not None else self._text(orig)
                            self._symbol_aliases[local] = f"{canonical}.{self._text(orig)}"

    def _register_variable_declarator(self, node: Node) -> tuple[str | None, Node | None]:
        name_node = node.child_by_field_name("name")
        value_node = node.child_by_field_name("value")

        if value_node is not None and value_node.type == "call_expression":
            callee = self._resolve_callee(value_node)
            if callee == "require":
                args = self._call_args(value_node)
                mod_name = self._extract_string(args[0]) if args else None
                canonical = self._canonical_module(mod_name) if mod_name else None
                if canonical and name_node is not None:
                    if name_node.type == "identifier":
                        self._module_aliases[self._text(name_node)] = canonical
                    elif name_node.type == "object_pattern":
                        for prop in name_node.named_children:
                            if prop.type == "shorthand_property_identifier_pattern":
                                sym = self._text(prop)
                                self._symbol_aliases[sym] = f"{canonical}.{sym}"
                            elif prop.type == "pair_pattern":
                                key = prop.child_by_field_name("key")
                                val = prop.child_by_field_name("value")
                                if key is not None and val is not None:
                                    self._symbol_aliases[self._text(val)] = (
                                        f"{canonical}.{self._text(key)}"
                                    )

        var_name = self._text(name_node) if name_node and name_node.type == "identifier" else None
        if var_name and value_node is not None:
            str_val = self._extract_string(value_node)
            int_val = self._extract_int(value_node)
            if str_val is not None:
                self._bindings[var_name] = _StaticBinding("str", str_val)
            elif int_val is not None:
                self._bindings[var_name] = _StaticBinding("int", int_val)
            elif self._is_static_iv_or_nonce(value_node):
                self._bindings[var_name] = _StaticBinding("static_bytes")

        return var_name, value_node

    # ------------------------------------------------------------------
    # Call inspection (Categories 1, 2, 3, 4, 6)
    # ------------------------------------------------------------------
    def _inspect_call(self, node: Node) -> None:
        callee = self._resolve_callee(node)
        if not callee:
            return

        if callee == "crypto.createHash":
            self._check_create_hash(node)
        elif callee in {"crypto.pbkdf2Sync", "crypto.pbkdf2"}:
            self._check_pbkdf2(node, callee)
        elif callee in {"crypto.scryptSync", "crypto.scrypt"}:
            self._add_asset(
                node=node,
                algorithm="scrypt",
                category=CryptoCategory.KDF,
                primitive=callee,
            )
        elif callee == "argon2.hash":
            self._add_asset(
                node=node,
                algorithm="Argon2id",
                category=CryptoCategory.KDF,
                primitive="argon2.hash",
            )
        elif callee == "crypto.createHmac":
            self._check_create_hmac(node)
        elif callee in {"crypto.createCipheriv", "crypto.createCipher"}:
            self._check_symmetric_cipher(node, callee)
        elif callee == "Math.random":
            self._check_math_random(node)
        elif callee in {"jwt.sign", "jwt.verify", "jwt.decode"}:
            self._check_jwt(node, callee)
        elif callee in {"crypto.generateKeyPairSync", "crypto.generateKeyPair"}:
            self._check_generate_key_pair(node)
        elif callee == "crypto.createECDH":
            self._check_create_ecdh(node)

    # ---- Category 1: Weak Hashing & Password Storage ----
    def _check_create_hmac(self, node: Node) -> None:
        args = self._call_args(node)
        if not args:
            return
        alg = self._extract_string(args[0])
        if not alg:
            return
        lowered = alg.strip().lower()
        if lowered in _FAST_HASH_CANONICAL:
            self._add_asset(
                node=node,
                algorithm=f"HMAC-{_FAST_HASH_CANONICAL[lowered]}",
                category=CryptoCategory.SIGNATURE,
                primitive="crypto.createHmac",
            )

    def _check_create_hash(self, node: Node) -> None:
        args = self._call_args(node)
        if not args:
            return
        algo_raw = self._extract_string(args[0])
        if not algo_raw:
            return
        lowered = algo_raw.strip().lower()

        if lowered in _WEAK_HASH_ALGOS:
            self.findings.append(
                build_finding(
                    RuleKey.WEAK_HASH,
                    language="js",
                    location=self._make_location(node),
                    algorithm=_WEAK_HASH_ALGOS[lowered],
                )
            )
            return

        if lowered in _FAST_HASH_CANONICAL:
            context_names = self._current_context_names()
            parent = node.parent
            if parent is not None and parent.type == "member_expression":
                prop = parent.child_by_field_name("property")
                if prop is not None and self._text(prop) == "update":
                    grandparent = parent.parent
                    if grandparent is not None and grandparent.type == "call_expression":
                        for upd_arg in self._call_args(grandparent):
                            context_names.extend(self._collect_identifiers(upd_arg))

            if is_password_context(context_names):
                self.findings.append(
                    build_finding(
                        RuleKey.PASSWORD_FAST_HASH,
                        language="js",
                        location=self._make_location(node),
                        algorithm=lowered.upper(),
                    )
                )
            else:
                self._add_asset(
                    node=node,
                    algorithm=_FAST_HASH_CANONICAL[lowered],
                    category=CryptoCategory.HASH,
                    primitive="crypto.createHash",
                )

    def _check_pbkdf2(self, node: Node, callee: str) -> None:
        args = self._call_args(node)
        if len(args) < 3:
            return
        iterations = self._extract_int(args[2])
        if iterations is None:
            return
        digest = self._extract_string(args[4]) if len(args) >= 5 else None
        required = min_pbkdf2_iterations(digest)
        clean_digest = sanitize_display_text(digest, max_length=24).upper() if digest else "SHA256"
        algo_label = f"PBKDF2-HMAC-{clean_digest}"
        if iterations < required:
            self.findings.append(
                build_finding(
                    RuleKey.WEAK_PBKDF2,
                    language="js",
                    location=self._make_location(node),
                    algorithm=algo_label,
                    context={
                        "iterations": f"{iterations:,}",
                        "required": f"{required:,}",
                        "iterations_raw": str(iterations),
                        "required_raw": str(required),
                    },
                )
            )
        else:
            self._add_asset(
                node=node,
                algorithm=algo_label,
                category=CryptoCategory.KDF,
                primitive=callee,
            )

    # ---- Category 2: Broken Symmetric Ciphers & Modes ----
    def _check_symmetric_cipher(self, node: Node, callee: str) -> None:
        args = self._call_args(node)
        if not args:
            return
        alg_raw = self._extract_string(args[0])
        if not alg_raw:
            return
        clean_alg = sanitize_display_text(alg_raw, max_length=64)
        lowered = clean_alg.strip().lower()

        legacy_match = self._classify_legacy_cipher(lowered)
        if legacy_match is not None:
            algo_label, severity = legacy_match
            self.findings.append(
                build_finding(
                    RuleKey.LEGACY_CIPHER,
                    language="js",
                    location=self._make_location(node),
                    algorithm=algo_label,
                    severity=severity,
                )
            )
            return

        if lowered.endswith("-ecb") or lowered == "ecb":
            self.findings.append(
                build_finding(
                    RuleKey.ECB_MODE,
                    language="js",
                    location=self._make_location(node),
                    algorithm="AES-ECB",
                )
            )
            return

        if callee == "crypto.createCipheriv" and len(args) >= 3:
            iv_arg = args[2]
            if self._is_static_iv_or_nonce(iv_arg):
                is_aead = any(tag in lowered for tag in ("gcm", "ccm", "ocb", "poly1305"))
                kind = "Nonce" if is_aead else "IV"
                detail = (
                    " and in AEAD modes like AES-GCM allows attackers to recover the "
                    "authentication key and forge ciphertexts."
                    if is_aead
                    else (
                        ", revealing identical plaintext prefixes and enabling "
                        "chosen-plaintext attacks."
                    )
                )
                self.findings.append(
                    build_finding(
                        RuleKey.STATIC_IV_NONCE,
                        language="js",
                        location=self._make_location(node),
                        algorithm=clean_alg.upper(),
                        severity=Severity.CRITICAL if is_aead else Severity.HIGH,
                        context={
                            "kind": kind,
                            "kind_lower": kind.lower(),
                            "detail": detail,
                        },
                    )
                )
            elif lowered in _SAFE_AEAD_CIPHERS:
                self._add_asset(
                    node=node,
                    algorithm=_SAFE_AEAD_CIPHERS[lowered],
                    category=CryptoCategory.CIPHER,
                    primitive="crypto.createCipheriv",
                )

    def _classify_legacy_cipher(self, lowered: str) -> tuple[str, Severity] | None:
        if lowered.startswith("des-ede3") or lowered.startswith("des3") or lowered == "3des":
            return ("3DES", Severity.HIGH)
        if lowered == "des" or lowered.startswith("des-"):
            return ("DES", Severity.CRITICAL)
        if lowered == "rc4" or lowered.startswith("rc4-"):
            return ("RC4", Severity.CRITICAL)
        if lowered.startswith("bf-") or lowered == "bf" or "blowfish" in lowered:
            return ("Blowfish", Severity.HIGH)
        if lowered == "rc2" or lowered.startswith("rc2-"):
            return ("RC2", Severity.HIGH)
        return None

    # ---- Category 3: Insecure Randomness (PRNG) ----
    def _check_math_random(self, node: Node) -> None:
        if not is_security_random_context(self._current_context_names()):
            return
        line = node.start_point.row + 1
        if line in self._seen_random_lines:
            return
        self._seen_random_lines.add(line)

        self.findings.append(
            build_finding(
                RuleKey.INSECURE_PRNG,
                language="js",
                location=self._make_location(node),
                algorithm="Math.random",
                context={
                    "prng_reason": (
                        "`Math.random()` is a non-cryptographic PRNG (typically xorshift128+) "
                        "whose internal state can be recovered from observed outputs—unsafe "
                        "for tokens, OTPs, reset IDs, or API keys."
                    )
                },
            )
        )

    # ---- Category 4: JWT Misconfigurations ----
    def _check_jwt(self, node: Node, callee: str) -> None:
        args = self._call_args(node)

        if callee == "jwt.decode":
            self.findings.append(
                build_finding(
                    RuleKey.JWT_UNVERIFIED,
                    language="js",
                    location=self._make_location(node),
                    algorithm="JWT",
                    context={"unverified_title": "Unverified JWT Decode (`jwt.decode`)"},
                )
            )
            return

        if callee == "jwt.sign":
            opts = args[2] if len(args) >= 3 else None
            alg_val = self._extract_string(self._get_object_property(opts, "algorithm"))
            if alg_val is not None and alg_val.strip().lower() == "none":
                self._emit_jwt_alg_none(node)
                return
            secret_arg = args[1] if len(args) >= 2 else None
            self._check_jwt_hardcoded_secret(node, secret_arg)
            return

        if callee == "jwt.verify":
            opts = args[2] if len(args) >= 3 else None
            algs_node = self._get_object_property(opts, "algorithms")
            if algs_node is None:
                self.findings.append(
                    build_finding(
                        RuleKey.JWT_MISSING_ALGORITHMS,
                        language="js",
                        location=self._make_location(node),
                        algorithm="JWT",
                    )
                )
            elif self._array_contains_none(algs_node):
                self._emit_jwt_alg_none(node)

            secret_arg = args[1] if len(args) >= 2 else None
            self._check_jwt_hardcoded_secret(node, secret_arg)

    def _array_contains_none(self, node: Node) -> bool:
        if node.type == "array":
            for child in node.named_children:
                val = self._extract_string(child)
                if val is not None and val.strip().lower() == "none":
                    return True
        val = self._extract_string(node)
        return val is not None and val.strip().lower() == "none"

    def _emit_jwt_alg_none(self, node: Node) -> None:
        self.findings.append(
            build_finding(
                RuleKey.JWT_ALG_NONE,
                language="js",
                location=self._make_location(node),
                algorithm="JWT-none",
            )
        )

    def _check_jwt_hardcoded_secret(self, node: Node, secret_arg: Node | None) -> None:
        secret_val = self._extract_string(secret_arg)
        if not secret_val or is_pem_public_key(secret_val):
            return

        self.findings.append(
            build_finding(
                RuleKey.JWT_HARDCODED_SECRET,
                language="js",
                location=self._make_location(node),
                algorithm="JWT-HMAC",
            )
        )

    # ---- Category 6: Asymmetric & PQC Tracking ----
    def _check_generate_key_pair(self, node: Node) -> None:
        args = self._call_args(node)
        if not args:
            return
        key_type = self._extract_string(args[0])
        if not key_type:
            return
        lowered = key_type.strip().lower()
        opts = args[1] if len(args) >= 2 else None

        if lowered in {"rsa", "rsa-pss"}:
            mod_node = self._get_object_property(opts, "modulusLength")
            mod_len = self._extract_int(mod_node)
            if mod_len is not None and mod_len < 2048:
                self.findings.append(
                    build_finding(
                        RuleKey.WEAK_RSA_KEY,
                        language="js",
                        location=self._make_location(node),
                        algorithm=f"RSA-{mod_len}",
                        context={"key_size": str(mod_len)},
                    )
                )
            else:
                algo_label = f"RSA-{mod_len}" if mod_len else "RSA"
                self._emit_quantum_vulnerable(
                    node=node,
                    algorithm=algo_label,
                    pqc_alternative=(
                        "NIST ML-KEM (FIPS 203) for key encapsulation or ML-DSA (FIPS 204) "
                        "for signatures"
                    ),
                )
            return

        if lowered == "dsa":
            self.findings.append(
                build_finding(
                    RuleKey.DEPRECATED_DSA,
                    language="js",
                    location=self._make_location(node),
                    algorithm="DSA",
                )
            )
            return

        if lowered == "ec":
            curve = self._extract_string(self._get_object_property(opts, "namedCurve"))
            clean_curve = sanitize_display_text(curve, max_length=32) if curve else None
            algo_label = f"ECDSA-{clean_curve}" if clean_curve else "ECDSA"
            self._emit_quantum_vulnerable(
                node=node,
                algorithm=algo_label,
                pqc_alternative="NIST ML-DSA (FIPS 204) or hybrid ECDSA+ML-DSA signatures",
            )
        elif lowered in {"ed25519", "ed448"}:
            self._emit_quantum_vulnerable(
                node=node,
                algorithm=lowered.upper(),
                pqc_alternative="NIST ML-DSA (FIPS 204) for post-quantum digital signatures",
            )
        elif lowered in {"x25519", "x448"}:
            self._emit_quantum_vulnerable(
                node=node,
                algorithm=lowered.upper(),
                pqc_alternative="NIST ML-KEM (FIPS 203) or hybrid X25519+ML-KEM-768 key exchange",
            )

    def _check_create_ecdh(self, node: Node) -> None:
        args = self._call_args(node)
        curve = self._extract_string(args[0]) if args else None
        clean_curve = sanitize_display_text(curve, max_length=32) if curve else None
        algo_label = f"ECDH-{clean_curve}" if clean_curve else "ECDH"
        self._emit_quantum_vulnerable(
            node=node,
            algorithm=algo_label,
            pqc_alternative="NIST ML-KEM (FIPS 203) or hybrid X25519+ML-KEM-768 key exchange",
        )

    def _emit_quantum_vulnerable(
        self,
        *,
        node: Node,
        algorithm: str,
        pqc_alternative: str,
    ) -> None:
        self.findings.append(
            build_finding(
                RuleKey.QUANTUM_VULNERABLE_ASYMMETRIC,
                language="js",
                location=self._make_location(node),
                algorithm=algorithm,
                context={"pqc_alternative": pqc_alternative},
            )
        )

    # ------------------------------------------------------------------
    # Category 5: Timing Attack Vulnerabilities
    # ------------------------------------------------------------------
    def _is_non_secret_operand(self, node: Node) -> bool:
        if node.type in {"null", "undefined", "true", "false", "number"}:
            return True
        if node.type == "string":
            unquoted = self._unquote(node)
            if unquoted == "":
                return True
        if node.type == "member_expression":
            prop = node.child_by_field_name("property")
            if prop is not None and self._text(prop) == "length":
                return True
        return False

    def _extract_primary_identifier(self, node: Node) -> str | None:
        if node.type == "identifier":
            return self._text(node)
        if node.type == "member_expression":
            prop = node.child_by_field_name("property")
            if prop is not None:
                return self._text(prop)
        return None

    def _inspect_binary_expression(self, node: Node) -> None:
        op_node = node.child_by_field_name("operator")
        if op_node is None:
            return
        operator = self._text(op_node)
        if operator not in {"===", "==", "!==", "!="}:
            return

        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return
        if self._is_non_secret_operand(left) or self._is_non_secret_operand(right):
            return

        left_name = self._extract_primary_identifier(left)
        right_name = self._extract_primary_identifier(right)
        if not (
            is_timing_sensitive_identifier(left_name)
            or is_timing_sensitive_identifier(right_name)
        ):
            return

        self.findings.append(
            build_finding(
                RuleKey.TIMING_COMPARISON,
                language="js",
                location=self._make_location(node),
                algorithm="Non-constant-time equality",
            )
        )


class JsTsASTAnalyzer:
    """Static cryptography analyzer for JS/JSX/TS/TSX files using tree-sitter."""

    supported_extensions: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx"})

    def _language_for_path(self, file_path: str) -> Language:
        suffix = Path(file_path).suffix.lower()
        if suffix == ".tsx":
            return _TSX_LANGUAGE
        if suffix == ".ts":
            return _TS_LANGUAGE
        return _JS_LANGUAGE

    def analyze_source_detailed(
        self,
        source: str,
        file_path: str = "<memory>.ts",
    ) -> FileAnalysisResult:
        """Parse and analyze JS/TS source iteratively, surfacing parse errors."""
        clean_source = source.lstrip("\ufeff")
        parser = Parser(self._language_for_path(file_path))
        tree = parser.parse(clean_source.encode("utf-8"))

        errors: list[str] = []
        if tree.root_node.has_error:
            errors.append(
                f"Parse warning in {file_path}: tree-sitter detected syntax errors "
                "(partial analysis performed)"
            )

        walker = _JsTsCryptoWalker(source=clean_source, file_path=file_path)
        try:
            walker.walk(tree.root_node)
        except RecursionError:
            errors.append(f"Recursion limit exceeded while analyzing {file_path}")
            return FileAnalysisResult(
                findings=walker.findings,
                assets=walker.assets,
                errors=errors,
                parsed=False,
            )

        return FileAnalysisResult(
            findings=walker.findings,
            assets=walker.assets,
            errors=errors,
            parsed=True,
        )

    def analyze_file_detailed(self, path: Path) -> FileAnalysisResult:
        """Read (with UTF-8 BOM support) and analyze a JS/JSX/TS/TSX file."""
        source = read_source_file(path)
        return self.analyze_source_detailed(source, file_path=str(path))

    def analyze_source(self, source: str, file_path: str = "<memory>.ts") -> list[CryptoFinding]:
        """Parse and analyze JS/TS source code, returning findings."""
        return self.analyze_source_detailed(source, file_path=file_path).findings

    def analyze_file(self, path: Path) -> list[CryptoFinding]:
        """Read and analyze a JS/JSX/TS/TSX file from disk, returning findings."""
        return self.analyze_file_detailed(path).findings
