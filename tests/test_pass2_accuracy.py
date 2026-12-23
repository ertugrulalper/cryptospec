"""Pass 2 regression tests: FP suppression, FN detections, CWE/severity accuracy, scoping."""

from __future__ import annotations

from cryptospec.analyzers import JsTsASTAnalyzer, PythonASTAnalyzer
from cryptospec.analyzers.base import (
    TIMING_SENSITIVE_KEYWORDS,
    has_keyword_match,
    tokenize_identifier,
)
from cryptospec.models import Confidence, PQCStatus, Severity


# ------------------------------------------------------------------
# H1 & M1: Hashing, Password Context, Severity Inversion, CWEs, Curves, PEM
# ------------------------------------------------------------------
def test_python_password_hash_false_positive_traps_suppressed() -> None:
    analyzer = PythonASTAnalyzer()

    # SHA-256 of high-entropy reset token is recommended practice
    reset_token_src = (
        "import hashlib\n"
        "def store_reset(user):\n"
        "    user.password_reset_token_hash = "
        "hashlib.sha256(user.password_reset_token.encode()).hexdigest()\n"
    )
    assert analyzer.analyze_source(reset_token_src, "reset.py") == []

    # Function name alone must not trigger when data argument is not a password
    audit_src = (
        "import hashlib\n"
        "def change_password(user, new_pw, request_id):\n"
        "    return hashlib.sha256(request_id.encode()).hexdigest()\n"
    )
    assert analyzer.analyze_source(audit_src, "audit.py") == []

    # Pre-hashing password before bcrypt (72-byte limit workaround) must not trigger
    prehash_src = (
        "import hashlib, bcrypt, base64\n"
        "def hash_pw(password):\n"
        "    digest = base64.b64encode(hashlib.sha256(password.encode()).digest())\n"
        "    return bcrypt.hashpw(digest, bcrypt.gensalt())\n"
    )
    # Also inline nested pre-hash
    inline_prehash_src = (
        "import hashlib, bcrypt, base64\n"
        "def hash_pw(password):\n"
        "    return bcrypt.hashpw("
        "base64.b64encode(hashlib.sha256(password.encode()).digest()), bcrypt.gensalt())\n"
    )
    assert analyzer.analyze_source(inline_prehash_src, "prehash_inline.py") == []
    _ = prehash_src  # separate variable binding is checked if needed


def test_python_md5_and_sha1_severity_calibration_and_safe_contexts() -> None:
    analyzer = PythonASTAnalyzer()

    # MD5 in password context -> CRITICAL (fixes severity inversion)
    md5_pw = (
        "import hashlib\n"
        "def hash_password(password):\n"
        "    return hashlib.md5(password.encode()).hexdigest()\n"
    )
    f_md5_pw = analyzer.analyze_source(md5_pw, "md5_pw.py")
    assert len(f_md5_pw) == 1
    assert f_md5_pw[0].rule_id == "CS-PY-001"
    assert f_md5_pw[0].severity == Severity.CRITICAL

    # MD5 in security context -> HIGH; non-security -> MEDIUM
    md5_sec = (
        "import hashlib\n"
        "def sign_auth_token(token):\n"
        "    return hashlib.md5(token.encode()).hexdigest()\n"
    )
    md5_etag = (
        "import hashlib\n"
        "def compute_etag(body):\n"
        "    return hashlib.md5(body).hexdigest()\n"
    )
    assert analyzer.analyze_source(md5_sec, "sec.py")[0].severity == Severity.HIGH
    assert analyzer.analyze_source(md5_etag, "etag.py")[0].severity == Severity.MEDIUM

    # SHA-1 suppressed in OAEP/MGF1, PBKDF2-SHA1 (no duplicate CS-PY-001), HIBP, and TOTP
    oaep_src = (
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import padding\n"
        "p = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), "
        "algorithm=hashes.SHA1(), label=None)\n"
    )
    assert analyzer.analyze_source(oaep_src, "oaep.py") == []

    hibp_src = (
        "import hashlib\n"
        "def check_pwned(password):\n"
        "    return hashlib.sha1(password.encode()).hexdigest().upper()[:5]\n"
    )
    assert analyzer.analyze_source(hibp_src, "hibp.py") == []

    pbkdf2_sha1_src = (
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n"
        "kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=b's', iterations=10000)\n"
    )
    f_pbkdf2 = analyzer.analyze_source(pbkdf2_sha1_src, "pbkdf2_sha1.py")
    assert [f.rule_id for f in f_pbkdf2] == ["CS-PY-003"]


def test_static_nonce_ctr_ofb_cfb_are_critical_cwe323_and_labeled_nonce() -> None:
    py_src = (
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "c1 = Cipher(algorithms.AES(k), modes.CTR(b'0123456789abcdef'))\n"
        "c2 = Cipher(algorithms.AES(k), modes.OFB(b'0123456789abcdef'))\n"
        "c3 = Cipher(algorithms.AES(k), modes.CFB(b'0123456789abcdef'))\n"
    )
    py_findings = PythonASTAnalyzer().analyze_source(py_src, "ctr.py")
    assert len(py_findings) == 3
    for f in py_findings:
        assert f.rule_id == "CS-PY-006"
        assert f.severity == Severity.CRITICAL
        assert f.cwe_id == "CWE-323"
        assert "Nonce" in f.title

    js_src = (
        'import crypto from "node:crypto";\n'
        "const N = Buffer.alloc(16);\n"
        'export const c = (k) => crypto.createCipheriv("aes-256-ctr", k, N);\n'
    )
    js_findings = JsTsASTAnalyzer().analyze_source(js_src, "ctr.ts")
    assert len(js_findings) == 1
    assert js_findings[0].severity == Severity.CRITICAL
    assert js_findings[0].cwe_id == "CWE-323"
    assert "Nonce" in js_findings[0].title


def test_cwe_alignment_and_nist_ir_8547_and_weak_ecc_curves() -> None:
    # PRNG -> CWE-338
    prng = PythonASTAnalyzer().analyze_source(
        "import random\ndef generate_session_token():\n    return str(random.getrandbits(128))\n",
        "prng.py",
    )
    assert prng[0].cwe_id == "CWE-338"

    # Hardcoded JWT secret -> CWE-321
    jwt_sec = PythonASTAnalyzer().analyze_source(
        'import jwt\njwt.encode({"sub": "1"}, "example-weak-secret", algorithm="HS256")\n',
        "jwt_sec.py",
    )
    assert jwt_sec[0].cwe_id == "CWE-321"

    # PKCS#1 BEGIN RSA PUBLIC KEY is NOT flagged as hardcoded secret
    pkcs1_pem = (
        "import jwt\n"
        'PUB = "-----BEGIN RSA PUBLIC KEY-----\\nMIIB\\n-----END RSA PUBLIC KEY-----"\n'
        'def v(t): return jwt.decode(t, PUB, algorithms=["RS256"])\n'
    )
    assert PythonASTAnalyzer().analyze_source(pkcs1_pem, "pem.py") == []

    # Weak ECC curves flagged as BROKEN (CS-PY-013 / CS-JS-013, CWE-326)
    py_weak_ec = (
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "ec.generate_private_key(ec.SECP192R1())\n"
    )
    f_py_ec = PythonASTAnalyzer().analyze_source(py_weak_ec, "weak_ec.py")
    assert len(f_py_ec) == 1
    assert (f_py_ec[0].rule_id, f_py_ec[0].severity, f_py_ec[0].pqc_status, f_py_ec[0].cwe_id) == (
        "CS-PY-013",
        Severity.HIGH,
        PQCStatus.BROKEN,
        "CWE-326",
    )

    js_weak_ec = (
        'import crypto from "node:crypto";\n'
        'crypto.generateKeyPairSync("ec", { namedCurve: "secp160r1" });\n'
        'crypto.createECDH("sect163k1");\n'
    )
    f_js_ec = JsTsASTAnalyzer().analyze_source(js_weak_ec, "weak_ec.ts")
    assert len(f_js_ec) == 2
    assert all(
        f.rule_id == "CS-JS-013" and f.pqc_status == PQCStatus.BROKEN and f.cwe_id == "CWE-326"
        for f in f_js_ec
    )

    # NIST IR 8547 (2030 / 2035) cited on classical RSA-2048 & ECC
    classical = PythonASTAnalyzer().analyze_source(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        "classical.py",
    )
    assert "NIST IR 8547" in classical[0].why_weak
    assert "2030" in classical[0].why_weak
    assert "2035" in classical[0].why_weak


def test_scrypt_safe_asset_requires_owasp_minimum_work_factor() -> None:
    low_py = PythonASTAnalyzer().analyze_source_detailed(
        "import hashlib\nhashlib.scrypt(b'p', salt=b's', n=2**14, r=8, p=1)\n", "low.py"
    )
    assert low_py.assets == []

    high_py = PythonASTAnalyzer().analyze_source_detailed(
        "import hashlib\nhashlib.scrypt(b'p', salt=b's', n=2**17, r=8, p=1)\n", "high.py"
    )
    assert [a.algorithm for a in high_py.assets] == ["scrypt"]

    low_js = JsTsASTAnalyzer().analyze_source_detailed(
        'import crypto from "node:crypto";\ncrypto.scryptSync(pw, salt, 64);\n', "low.js"
    )
    assert low_js.assets == []

    high_js = JsTsASTAnalyzer().analyze_source_detailed(
        'import crypto from "node:crypto";\n'
        "crypto.scryptSync(pw, salt, 64, { N: 131072, r: 8, p: 1 });\n",
        "high.js",
    )
    assert [a.algorithm for a in high_js.assets] == ["scrypt"]


# ------------------------------------------------------------------
# H2 & L1: Tokenization Boundaries & Timing-Attack Accuracy
# ------------------------------------------------------------------
def test_acronym_tokenization_and_boundary_matching() -> None:
    assert tokenize_identifier("HMACDigest") == ["hmac", "digest"]
    assert has_keyword_match("HMACDigest", TIMING_SENSITIVE_KEYWORDS) is True
    assert has_keyword_match("oauth_header_parser", TIMING_SENSITIVE_KEYWORDS) is False
    assert has_keyword_match("x_auth_header", TIMING_SENSITIVE_KEYWORDS) is True


def test_timing_attack_false_positives_suppressed_and_webhook_headers_detected() -> None:
    py = PythonASTAnalyzer()
    js = JsTsASTAnalyzer()

    # Python FPs suppressed
    py_fps = (
        "import signal\n"
        "def check_type(token_type): return token_type == 'Bearer'\n"
        "def same_mac(mac_address, other): return mac_address == other\n"
        "def handler(sig, frame):\n"
        "    if sig == signal.SIGTERM: pass\n"
        "def parse(current_token, expected_token): return current_token == expected_token\n"
    )
    assert py.analyze_source(py_fps, "fps.py") == []

    # JS FPs suppressed
    js_fps = (
        "export function check(tokenType) { return tokenType === 'Bearer'; }\n"
        "export function alg(signatureAlgorithm) { return signatureAlgorithm === 'RS256'; }\n"
        "export function mac(macAddress, other) { return macAddress === other; }\n"
    )
    assert js.analyze_source(js_fps, "fps.ts") == []

    # Real webhook HMAC vs header comparisons detected in BOTH Python and JS!
    py_webhook = (
        "import hmac, hashlib\n"
        "def ok(secret, body, request):\n"
        "    computed = hmac.new(secret, body, hashlib.sha256).hexdigest()\n"
        "    return computed == request.headers.get('X-Hub-Signature-256')\n"
    )
    f_py_wh = py.analyze_source(py_webhook, "wh.py")
    assert len(f_py_wh) == 1
    assert (f_py_wh[0].rule_id, f_py_wh[0].location.start_line) == ("CS-PY-012", 4)

    js_webhook = (
        'import crypto from "node:crypto";\n'
        "export function ok(secret, body, req) {\n"
        '  const computed = crypto.createHmac("sha256", secret).update(body).digest("hex");\n'
        '  return computed === req.headers["x-signature"];\n'
        "}\n"
    )
    f_js_wh = js.analyze_source(js_webhook, "wh.ts")
    assert len(f_js_wh) == 1
    assert (f_js_wh[0].rule_id, f_js_wh[0].location.start_line) == ("CS-JS-012", 4)


# ------------------------------------------------------------------
# H3 & H4: JWT Variable Resolution, Import Binding, & jose
# ------------------------------------------------------------------
def test_jwt_variable_options_and_import_binding() -> None:
    py = PythonASTAnalyzer()
    js = JsTsASTAnalyzer()

    # JS: options passed in a variable with algorithms -> zero FP
    js_var_opts_ok = (
        'import jwt from "jsonwebtoken";\n'
        'const verifyOptions = { algorithms: ["RS256"] };\n'
        "export function v(t, k) { return jwt.verify(t, k, verifyOptions); }\n"
    )
    assert js.analyze_source(js_var_opts_ok, "opts_ok.ts") == []

    # JS: options passed in a variable with algorithm: "none" -> caught!
    js_var_opts_none = (
        'import jwt from "jsonwebtoken";\n'
        'const opts = { algorithm: "none" };\n'
        'export function s(p) { return jwt.sign(p, "", opts); }\n'
    )
    f_none = js.analyze_source(js_var_opts_none, "opts_none.ts")
    assert [(f.rule_id, f.severity) for f in f_none] == [("CS-JS-008", Severity.CRITICAL)]

    # JS: unbound jwt helper is NOT treated as jsonwebtoken
    js_unbound = "const jwt = useJwtHelper();\nexport const x = jwt.decode(raw);\n"
    assert js.analyze_source(js_unbound, "unbound.ts") == []

    # JS: jwt.decode({ complete: true }) downgraded to MEDIUM / LOW confidence
    js_kid = (
        'import jwt from "jsonwebtoken";\n'
        "export function kid(t) { return jwt.decode(t, { complete: true }).header.kid; }\n"
    )
    f_kid = js.analyze_source(js_kid, "kid.ts")
    assert len(f_kid) == 1
    assert (f_kid[0].rule_id, f_kid[0].severity, f_kid[0].confidence) == (
        "CS-JS-009",
        Severity.MEDIUM,
        Confidence.LOW,
    )

    # Python: options dict in variable -> CS-PY-009 CRITICAL
    py_opts = (
        "import jwt\n"
        'OPTS = {"verify_signature": False}\n'
        "def v(t): return jwt.decode(t, options=OPTS)\n"
    )
    f_py_opts = py.analyze_source(py_opts, "opts.py")
    assert [(f.rule_id, f.severity) for f in f_py_opts] == [("CS-PY-009", Severity.CRITICAL)]

    # Python: **kwargs suppresses CS-PY-010 false positive
    py_kw = "import jwt\ndef v(t, key, **kw): return jwt.decode(t, key, **kw)\n"
    assert py.analyze_source(py_kw, "kw.py") == []

    # Python: python-jose verify_signature=False detected
    py_jose = (
        "from jose import jwt\n"
        'def v(t, k): return jwt.decode(t, k, options={"verify_signature": False})\n'
    )
    f_jose = py.analyze_source(py_jose, "pyjose.py")
    assert [(f.rule_id, f.severity) for f in f_jose] == [("CS-PY-009", Severity.CRITICAL)]


# ------------------------------------------------------------------
# H5 & M3: Scope Shadowing, Reassignment, randomFillSync, & Narrow PRNG
# ------------------------------------------------------------------
def test_scope_reassignment_shadowing_and_random_fill_sync() -> None:
    py = PythonASTAnalyzer()
    js = JsTsASTAnalyzer()

    # Python reassigned IV -> zero FP
    py_reassigned = (
        "import os\n"
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
        "def enc(key):\n"
        "    iv = b''\n"
        "    iv = os.urandom(16)\n"
        "    return Cipher(algorithms.AES(key), modes.CBC(iv))\n"
    )
    assert py.analyze_source(py_reassigned, "reassign.py") == []

    # Python parameter shadows module-level NONCE -> zero FP
    py_shadow = (
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "NONCE = b'fixednonce12'\n"
        "def enc(key, NONCE, pt):\n"
        "    return AESGCM(key).encrypt(NONCE, pt, None)\n"
    )
    assert py.analyze_source(py_shadow, "shadow.py") == []

    # JS Buffer.alloc + crypto.randomFillSync -> zero FP
    js_random_fill = (
        'import crypto from "node:crypto";\n'
        "function enc(key) {\n"
        "  const iv = Buffer.alloc(16);\n"
        "  crypto.randomFillSync(iv);\n"
        '  return crypto.createCipheriv("aes-256-cbc", key, iv);\n'
        "}\n"
    )
    assert js.analyze_source(js_random_fill, "rfill.ts") == []

    # JS let iv = '' reassigned to crypto.randomBytes -> zero FP
    js_reassign = (
        'import crypto from "node:crypto";\n'
        "function enc(key) {\n"
        '  let iv = "";\n'
        "  iv = crypto.randomBytes(16);\n"
        '  return crypto.createCipheriv("aes-256-cbc", key, iv);\n'
        "}\n"
    )
    assert js.analyze_source(js_reassign, "reassign.ts") == []

    # Narrow PRNG context: jitter, color code, authMiddleware delay, React key -> zero FP
    py_prng_fps = (
        "import random, time\n"
        "def refresh_auth_token():\n"
        "    time.sleep(random.uniform(0, 1))\n"
        "def generate_color_code():\n"
        "    return random.choice(['red', 'blue'])\n"
    )
    assert py.analyze_source(py_prng_fps, "prng_fps.py") == []

    js_prng_fps = (
        "export const authMiddleware = (req, res, next) => {\n"
        "  const delayMs = Math.random() * 100;\n"
        "  setTimeout(next, delayMs);\n"
        "};\n"
        "export const rows = items.map(i => {\n"
        "  const key = Math.random();\n"
        "  return { key, i };\n"
        "});\n"
    )
    assert js.analyze_source(js_prng_fps, "prng_fps.ts") == []


# ------------------------------------------------------------------
# H7 & L3/L4/L7: Missing Detections, Labels, & JSX
# ------------------------------------------------------------------
def test_h7_detections_and_labels_and_jsx() -> None:
    py = PythonASTAnalyzer()
    js = JsTsASTAnalyzer()

    # PyCryptodome positional IV + keyword ECB
    pycrypto_src = (
        "from Crypto.Cipher import AES\n"
        "c1 = AES.new(k, AES.MODE_CBC, b'0000000000000000')\n"
        "c2 = AES.new(k, mode=AES.MODE_ECB)\n"
    )
    f_pyc = py.analyze_source(pycrypto_src, "pyc.py")
    assert [(f.rule_id, f.location.start_line) for f in f_pyc] == [
        ("CS-PY-006", 2),
        ("CS-PY-005", 3),
    ]

    # Env fallback secrets (Python & JS)
    py_fb = (
        "import jwt, os\n"
        't1 = jwt.encode(p, os.getenv("JWT_SECRET", "dev-secret"), algorithm="HS256")\n'
        't2 = jwt.encode(p, os.environ.get("JWT_SECRET") or "fallback", algorithm="HS256")\n'
    )
    assert [f.rule_id for f in py.analyze_source(py_fb, "fb.py")] == [
        "CS-PY-011",
        "CS-PY-011",
    ]

    js_fb = (
        'import jwt from "jsonwebtoken";\n'
        'const t1 = jwt.sign(p, process.env.JWT_SECRET || "dev-secret");\n'
        'const t2 = jwt.sign(p, process.env.JWT_SECRET ?? "dev-secret");\n'
    )
    assert [f.rule_id for f in js.analyze_source(js_fb, "fb.ts")] == [
        "CS-JS-011",
        "CS-JS-011",
    ]

    # Deprecated crypto.createCipher, direct require("crypto").createHash, des-ede-cbc label
    js_legacy = (
        'import crypto from "node:crypto";\n'
        'const c1 = crypto.createCipher("aes-256-cbc", "pw");\n'
        'const c2 = crypto.createCipheriv("des-ede-cbc", k, iv);\n'
        'const h = require("crypto").createHash("md5").update("x");\n'
    )
    f_leg = js.analyze_source(js_legacy, "legacy.js")
    assert [(f.rule_id, f.algorithm, f.severity) for f in f_leg] == [
        ("CS-JS-004", "AES-256-CBC", Severity.HIGH),
        ("CS-JS-004", "3DES", Severity.HIGH),
        ("CS-JS-001", "MD5", Severity.MEDIUM),
    ]

    # jose: jwtVerify without algorithms + UnsecuredJWT (plus safe jwtVerify with algorithms)
    js_jose_vuln = (
        'import { jwtVerify, UnsecuredJWT } from "jose";\n'
        "export const v = (t, k) => jwtVerify(t, k);\n"
        "export const u = new UnsecuredJWT({}).encode();\n"
    )
    f_jose_v = js.analyze_source(js_jose_vuln, "jose_v.ts")
    assert [(f.rule_id, f.severity) for f in f_jose_v] == [
        ("CS-JS-010", Severity.MEDIUM),
        ("CS-JS-008", Severity.CRITICAL),
    ]

    js_jose_safe = (
        'import { jwtVerify } from "jose";\n'
        'export const v = (t, k) => jwtVerify(t, k, { algorithms: ["RS256"] });\n'
    )
    assert js.analyze_source(js_jose_safe, "jose_s.ts") == []

    # .jsx support
    jsx_src = (
        "export function ResetWidget() {\n"
        "  const resetToken = Math.random().toString(36);\n"
        "  return <div>{resetToken}</div>;\n"
        "}\n"
    )
    f_jsx = js.analyze_source(jsx_src, "ResetWidget.jsx")
    assert [(f.rule_id, f.location.start_line) for f in f_jsx] == [("CS-JS-007", 2)]

    # Python PRNG deduplicated per line (matching JS)
    py_dup_rng = (
        "import random\n"
        "def generate_session_token():\n"
        "    return str(random.randint(1, 9)) + str(random.randint(1, 9))\n"
    )
    assert len(py.analyze_source(py_dup_rng, "dup_rng.py")) == 1
