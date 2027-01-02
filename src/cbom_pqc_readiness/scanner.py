"""Offline-only local filesystem CBOM generator (CycloneDX 1.6 JSON).

Scans local source code, dependency manifests, PEM/DER X.509 certificates, and
TLS/SSH configuration files. Never performs network requests or live host scans,
and never exports private key material.
"""

from __future__ import annotations

import contextlib
import os
import re
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .x509_lite import parse_pem_certificates, parse_x509_der

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "target",
    ".mypy_cache",
}

CODE_EXTENSIONS = {
    ".py",
    ".go",
    ".java",
    ".js",
    ".ts",
    ".tsx",
    ".c",
    ".h",
    ".cpp",
    ".rs",
    ".rb",
    ".php",
    ".cs",
    ".sh",
}

CONFIG_NAMES = {
    "nginx.conf",
    "sshd_config",
    "httpd.conf",
    "apache2.conf",
    "haproxy.cfg",
    "ssl.conf",
    "tls.conf",
}

MANIFEST_NAMES = {
    "requirements.txt",
    "pyproject.toml",
    "package.json",
    "go.mod",
    "cargo.toml",
    "pom.xml",
}

CODE_PATTERNS: list[tuple[re.Pattern[str], str, str, str | None]] = [
    (re.compile(r"\b(?:hashlib\.md5|MD5\.new|MessageDigest\.getInstance\([\"']MD5[\"']\)|crypto\.createHash\([\"']md5[\"']\))", re.IGNORECASE), "MD5", "hash", None),
    (re.compile(r"\b(?:hashlib\.sha1|SHA1\.new|MessageDigest\.getInstance\([\"']SHA-?1[\"']\)|crypto\.createHash\([\"']sha1[\"']\))", re.IGNORECASE), "SHA-1", "hash", None),
    (re.compile(r"\b(?:hashlib\.sha256|crypto\.createHash\([\"']sha256[\"']\)|SHA-256)", re.IGNORECASE), "SHA-256", "hash", "256"),
    (re.compile(r"\b(?:hashlib\.sha384|crypto\.createHash\([\"']sha384[\"']\)|SHA-384)", re.IGNORECASE), "SHA-384", "hash", "384"),
    (re.compile(r"\b(?:hashlib\.sha512|crypto\.createHash\([\"']sha512[\"']\)|SHA-512)", re.IGNORECASE), "SHA-512", "hash", "512"),
    (re.compile(r"\b(?:RSA-2048|RSA2048)\b", re.IGNORECASE), "RSA-2048", "pke", "2048"),
    (re.compile(r"\b(?:RSA-1024|RSA1024)\b", re.IGNORECASE), "RSA-1024", "pke", "1024"),
    (re.compile(r"\b(?:RSA-3072|RSA3072)\b", re.IGNORECASE), "RSA-3072", "pke", "3072"),
    (re.compile(r"\b(?:RSA-4096|RSA4096)\b", re.IGNORECASE), "RSA-4096", "pke", "4096"),
    # Key-generation calls do not state a key size by themselves; the size is taken
    # from an explicit key_size / keySize argument on the same line, else left unknown.
    (re.compile(r"\b(?:rsa\.generate_private_key|RSA\.generate|KeyPairGenerator\.getInstance\([\"']RSA[\"']\))", re.IGNORECASE), "RSA", "pke", None),
    (re.compile(r"\b(?:ec\.SECP256R1|secp256r1|prime256v1|P-256)\b", re.IGNORECASE), "ECDSA-secp256r1", "signature", "256"),
    # Bare "ECDSA" does not name a curve; leave the curve and size unknown.
    (re.compile(r"\bECDSA\b", re.IGNORECASE), "ECDSA", "signature", None),
    (re.compile(r"\b(?:ec\.SECP384R1|secp384r1|P-384)\b", re.IGNORECASE), "ECDSA-secp384r1", "signature", "384"),
    (re.compile(r"\b(?:Ed25519PrivateKey|ed25519|ED25519)\b"), "Ed25519", "signature", "256"),
    (re.compile(r"\b(?:X25519PrivateKey|x25519)\b", re.IGNORECASE), "X25519", "key-agree", "256"),
    (re.compile(r"\b(?:DES3|3DES|TripleDES|DESede|des-ede3)\b", re.IGNORECASE), "3DES", "block-cipher", "168"),
    (re.compile(r"\b(?:AES-?128|aes128)\b", re.IGNORECASE), "AES-128", "block-cipher", "128"),
    (re.compile(r"\b(?:AES-?256|aes256)\b", re.IGNORECASE), "AES-256", "block-cipher", "256"),
    (re.compile(r"(?<![a-z0-9])AES[-_]?128[-_]ECB(?![a-z0-9])", re.IGNORECASE), "AES-128-ECB", "block-cipher", "128"),
    (re.compile(r"(?<![a-z0-9])AES[-_]?192[-_]ECB(?![a-z0-9])", re.IGNORECASE), "AES-192-ECB", "block-cipher", "192"),
    (re.compile(r"(?<![a-z0-9])AES[-_]?256[-_]ECB(?![a-z0-9])", re.IGNORECASE), "AES-256-ECB", "block-cipher", "256"),
    (re.compile(r"\bAES\.MODE_ECB\b|[\"']AES(?:_\d+)?/ECB/", re.IGNORECASE), "AES-ECB", "block-cipher", None),
    # AESGCM does not encode the key size; report it as unknown.
    (re.compile(r"\bAESGCM\b", re.IGNORECASE), "AES-GCM", "ae", None),
    (re.compile(r"\b(?:ChaCha20Poly1305|chacha20-poly1305)\b", re.IGNORECASE), "ChaCha20-Poly1305", "ae", "256"),
    (re.compile(r"\b(?:X25519MLKEM768|SecP256r1MLKEM768)\b", re.IGNORECASE), "X25519MLKEM768", "kem", "768"),
    (re.compile(r"\b(?:ML-?KEM-?768)\b", re.IGNORECASE), "ML-KEM-768", "kem", "768"),
    (re.compile(r"\b(?:ML-?KEM-?1024)\b", re.IGNORECASE), "ML-KEM-1024", "kem", "1024"),
    (re.compile(r"\b(?:ML-?DSA-?65)\b", re.IGNORECASE), "ML-DSA-65", "signature", "65"),
    (re.compile(r"\b(?:ML-?DSA-?87)\b", re.IGNORECASE), "ML-DSA-87", "signature", "87"),
]

CRYPTO_LIBRARIES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bcryptography\b", re.IGNORECASE), "cryptography"),
    (re.compile(r"\bpycryptodome\b", re.IGNORECASE), "pycryptodome"),
    (re.compile(r"\bopenssl\b|\bpyopenssl\b", re.IGNORECASE), "openssl"),
    (re.compile(r"\blib[oO]qs\b|\boqs\b", re.IGNORECASE), "liboqs"),
    (re.compile(r"\bbouncycastle\b|\bbcprov\b", re.IGNORECASE), "bouncycastle"),
    (re.compile(r"\bgolang\.org/x/crypto\b", re.IGNORECASE), "golang.org/x/crypto"),
    (re.compile(r"\bring\b|\brustls\b", re.IGNORECASE), "rustls/ring"),
    (re.compile(r"\bnode-forge\b|\bjsonwebtoken\b", re.IGNORECASE), "node-crypto-lib"),
]

# Files larger than this are skipped so a scan cannot be stalled or exhausted by
# a single very large file. Override with scan_directory(max_file_bytes=...).
DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024

# Comment syntax per file type: (line comment markers, block comment pairs, quote characters)
_HASH = (('#',), (), ('\'', '"'))
_SLASH = (('//',), (('/*', '*/'),), ('\'', '"', '`'))
_XML = ((), (('<!--', '-->'),), ('\'', '"'))
COMMENT_SYNTAX: dict[str, tuple[tuple[str, ...], tuple[tuple[str, str], ...], tuple[str, ...]]] = {
    '.py': (('#',), (), ('\'', '"')),
    '.rb': (('#',), (('=begin', '=end'),), ('\'', '"')),
    '.sh': _HASH,
    '.js': _SLASH,
    '.ts': _SLASH,
    '.tsx': _SLASH,
    '.c': _SLASH,
    '.h': _SLASH,
    '.cpp': _SLASH,
    '.rs': _SLASH,
    '.cs': _SLASH,
    '.java': _SLASH,
    '.go': _SLASH,
    '.php': (('//', '#'), (('/*', '*/'),), ('\'', '"')),
}
CONFIG_COMMENT_SYNTAX = _HASH
MANIFEST_COMMENT_SYNTAX: dict[str, tuple[tuple[str, ...], tuple[tuple[str, str], ...], tuple[str, ...]]] = {
    'requirements.txt': _HASH,
    'pyproject.toml': _HASH,
    'cargo.toml': _HASH,
    'go.mod': (('//',), (('/*', '*/'),), ('\'', '"', '`')),
    'package.json': ((), (), ('\'', '"')),
    'pom.xml': _XML,
}

RSA_KEY_SIZE_RE = re.compile(r'\b(?:key_size|keySize|key_bits|keyBits|bits)\s*[=:]\s*(\d{3,5})\b')
RSA_GENERATE_RE = re.compile(
    r'\b(?:rsa\.generate_private_key|RSA\.generate|KeyPairGenerator\.getInstance\(["\']RSA["\']\))',
    re.IGNORECASE,
)


def strip_comments(
    text: str,
    syntax: tuple[tuple[str, ...], tuple[tuple[str, str], ...], tuple[str, ...]],
) -> str:
    '''Blank out comments while keeping string literals, quotes and line numbers.

    Comment characters are replaced by spaces so reported line numbers stay
    accurate. Comment markers inside quoted strings are left alone. This is a
    heuristic lexer, not a full language parser.
    '''
    line_markers, block_pairs, quotes = syntax
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in quotes:
            # Copy the string literal verbatim (triple-quoted strings included).
            delim = ch * 3 if text.startswith(ch * 3, i) else ch
            out.append(delim)
            i += len(delim)
            while i < n:
                if text[i] == '\\' and len(delim) == 1 and i + 1 < n:
                    out.append(text[i : i + 2])
                    i += 2
                    continue
                if text.startswith(delim, i):
                    out.append(delim)
                    i += len(delim)
                    break
                if text[i] == '\n' and len(delim) == 1:
                    break  # unterminated single-line string
                out.append(text[i])
                i += 1
            continue
        block = next(((a, b) for a, b in block_pairs if text.startswith(a, i)), None)
        if block is not None:
            start, end = block
            close = text.find(end, i + len(start))
            stop = n if close == -1 else close + len(end)
            out.append(''.join(c if c == '\n' else ' ' for c in text[i:stop]))
            i = stop
            continue
        marker = next((m for m in line_markers if text.startswith(m, i)), None)
        if marker is not None and not (marker == '#' and i > 0 and text[i - 1] == '$'):
            stop = text.find('\n', i)
            stop = n if stop == -1 else stop
            out.append(' ' * (stop - i))
            i = stop
            continue
        out.append(ch)
        i += 1
    return ''.join(out)


def _read_text_limited(path: Path, max_file_bytes: int) -> str | None:
    '''Read a text file unless it exceeds the size limit.'''
    try:
        if path.stat().st_size > max_file_bytes:
            return None
        return path.read_text(encoding='utf-8', errors='ignore')
    except OSError:
        return None


EC_CURVE_RE = re.compile(
    r"\b(?:ec\.SECP(?:256|384)R1|secp(?:256|384)r1|prime256v1|P-256|P-384)\b", re.IGNORECASE
)


def _rsa_size_on_line(line: str) -> str | None:
    if not RSA_GENERATE_RE.search(line):
        return None
    m = RSA_KEY_SIZE_RE.search(line)
    return m.group(1) if m else None



# A leading "-" or "!" switches a version off (Postfix "!SSLv3", HAProxy "no-sslv3").
# Bare TLSv1 followed by "+", "-", ":" or "." is a cipher selector or part of a file name.
TLS_VERSION_RE = re.compile(
    r"(?<![-!\w])(SSLv2|SSLv3|TLSv1\.[0-3]|TLS\s*1\.[0-3]|TLSv1(?![-+.:\w]))\b", re.IGNORECASE
)
TLS_FORCE_RE = re.compile(r"(?<![\w-])force-(sslv3|tlsv1[0-3])\b", re.IGNORECASE)
APACHE_PROTOCOL_RE = re.compile(r"^\s*SSL(?:Proxy)?Protocol\s+(.+)$", re.IGNORECASE)
CIPHER_DIRECTIVE_RE = re.compile(r"^[\s{]*(?=[\w.-]*cipher)[\w.-]+\s", re.IGNORECASE)
# Apache documents "all" as every version that OpenSSL supports, which can include SSLv3.
APACHE_ALL = ("SSLv3", "1.0", "1.1", "1.2", "1.3")


def _normalise_tls(token: str) -> str:
    text = re.sub(r"\s+", "", token.lower())
    if text.startswith("ssl"):
        return "SSLv" + text[-1]
    digits = re.sub(r"[^0-9]", "", text)
    return "1." + (digits[1] if len(digits) > 1 else "0")


def _apache_versions(value: str) -> list[str]:
    """Apply the SSLProtocol tokens from left to right."""
    enabled: dict[str, None] = {}
    for token in value.replace('"', " ").split():
        sign, word = (token[0], token[1:]) if token[0] in "+-" else ("", token)
        if word.lower() == "all":
            versions = list(APACHE_ALL)
        elif re.fullmatch(r"SSLv[23]|TLSv1(?:\.[0-3])?", word, re.IGNORECASE):
            versions = [_normalise_tls(word)]
        else:
            continue
        for version in versions:
            if sign == "-":
                enabled.pop(version, None)
            else:
                enabled[version] = None
    return list(enabled)


def tls_versions_on_line(line: str) -> list[str]:
    """Return the TLS or SSL versions that one comment-free config line switches on."""
    apache = APACHE_PROTOCOL_RE.match(line)
    if apache:
        return _apache_versions(apache.group(1))
    found: list[str] = []
    for statement in line.split(";"):
        # In a cipher list, "TLSv1" selects cipher suites and not a protocol version.
        is_cipher_list = bool(CIPHER_DIRECTIVE_RE.match(statement))
        for m in TLS_VERSION_RE.finditer(statement):
            if is_cipher_list and m.group(1).lower() == "tlsv1":
                continue
            found.append(_normalise_tls(m.group(1)))
        found.extend(_normalise_tls(m.group(1)) for m in TLS_FORCE_RE.finditer(statement))
    return list(dict.fromkeys(found))


def logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield (first line number, text), joining lines that end with a backslash."""
    start, parts = 0, []
    for number, line in enumerate(text.splitlines(), start=1):
        if not parts:
            start = number
        if line.rstrip().endswith("\\"):
            parts.append(line.rstrip()[:-1])
            continue
        yield start, " ".join([*parts, line])
        parts = []
    if parts:
        yield start, " ".join(parts)


SSH_KEX_RE = re.compile(r"^\s*KexAlgorithms\s+(.+)$", re.IGNORECASE | re.MULTILINE)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")



def _match_line(line: str, line_no: int, rel_path: str, ensure_algorithm: Any) -> None:
    """Apply the code patterns to one comment-stripped line."""
    rsa_size = _rsa_size_on_line(line)
    for pat, name, prim, pset in CODE_PATTERNS:
        if not pat.search(line):
            continue
        if name == "RSA" and pset is None:
            # Use an explicit key size from the same line when present; otherwise unknown.
            if rsa_size:
                ensure_algorithm(f"RSA-{rsa_size}", "pke", rsa_size, rel_path, line_no)
            else:
                ensure_algorithm("RSA", "pke", None, rel_path, line_no)
            continue
        if name == "ECDSA" and EC_CURVE_RE.search(line):
            continue  # the curve is named explicitly and recorded by its own pattern
        ensure_algorithm(name, prim, pset, rel_path, line_no)


def scan_directory(
    root_dir: str | Path,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Scan a local directory offline and return a CycloneDX 1.6 CBOM dictionary."""
    root = Path(root_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Scan target is not a directory: {root}")

    components_by_ref: dict[str, dict[str, Any]] = {}
    libraries_found: set[str] = set()

    def add_occurrence(comp: dict[str, Any], rel_path: str, line: int | None = None) -> None:
        ev = comp.setdefault("evidence", {}).setdefault("occurrences", [])
        entry: dict[str, Any] = {"location": rel_path}
        if line is not None:
            entry["line"] = line
        if entry not in ev:
            ev.append(entry)

    def ensure_algorithm(
        name: str,
        primitive: str,
        param_set: str | None,
        rel_path: str,
        line: int | None = None,
        oid: str | None = None,
        curve: str | None = None,
    ) -> str:
        bom_ref = f"alg-{_slug(name)}"
        if bom_ref not in components_by_ref:
            alg_props: dict[str, Any] = {"primitive": primitive}
            if param_set:
                alg_props["parameterSetIdentifier"] = param_set
            if curve:
                alg_props["curve"] = curve
            cp: dict[str, Any] = {
                "assetType": "algorithm",
                "algorithmProperties": alg_props,
            }
            if oid:
                cp["oid"] = oid
            components_by_ref[bom_ref] = {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": name,
                "cryptoProperties": cp,
            }
        add_occurrence(components_by_ref[bom_ref], rel_path, line)
        return bom_ref

    def ensure_protocol(
        proto_type: str,
        version: str,
        rel_path: str,
        line: int | None = None,
    ) -> str:
        display = f"{proto_type.upper()} {version}"
        bom_ref = f"proto-{_slug(display)}"
        if bom_ref not in components_by_ref:
            components_by_ref[bom_ref] = {
                "type": "cryptographic-asset",
                "bom-ref": bom_ref,
                "name": display,
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": proto_type.lower(),
                        "version": version,
                    },
                },
            }
        add_occurrence(components_by_ref[bom_ref], rel_path, line)
        return bom_ref

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel_path = str(fpath.relative_to(root))
            if fpath.is_symlink():
                try:
                    resolved = fpath.resolve()
                    resolved.relative_to(root)
                except (OSError, ValueError):
                    continue
                if not resolved.is_file():
                    continue
            lower_name = fname.lower()
            ext = fpath.suffix.lower()

            if ext in {".pem", ".crt", ".cer", ".key"}:
                text = _read_text_limited(fpath, max_file_bytes)
                if text is None:
                    continue
                if (
                    "BEGIN PRIVATE KEY" in text
                    or "BEGIN RSA PRIVATE KEY" in text
                    or "BEGIN EC PRIVATE KEY" in text
                    or "BEGIN ENCRYPTED PRIVATE KEY" in text
                    or "BEGIN OPENSSH PRIVATE KEY" in text
                ):
                    key_ref = f"key-{_slug(rel_path)}"
                    components_by_ref[key_ref] = {
                        "type": "cryptographic-asset",
                        "bom-ref": key_ref,
                        "name": f"Private Key ({fname})",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "private-key",
                                "state": "active",
                                "format": "PEM",
                            },
                        },
                    }
                    add_occurrence(components_by_ref[key_ref], rel_path)
                certs = parse_pem_certificates(text)
                for idx, cert in enumerate(certs):
                    sig_ref = None
                    if cert.signature_algorithm:
                        sig_ref = ensure_algorithm(
                            cert.signature_algorithm,
                            "signature",
                            None,
                            rel_path,
                            oid=cert.signature_oid,
                        )
                    pk_ref = None
                    if cert.public_key_algorithm:
                        pk_alg_ref = ensure_algorithm(
                            cert.public_key_algorithm,
                            "pke" if "RSA" in cert.public_key_algorithm else "signature",
                            str(cert.public_key_bits) if cert.public_key_bits else None,
                            rel_path,
                            oid=cert.public_key_oid,
                            curve=cert.public_key_curve,
                        )
                        pk_ref = f"pubkey-{_slug(rel_path)}-{idx}"
                        rcm_props: dict[str, Any] = {
                            "type": "public-key",
                            "algorithmRef": pk_alg_ref,
                            "format": "X.509",
                        }
                        if cert.public_key_bits:
                            rcm_props["size"] = cert.public_key_bits
                        components_by_ref[pk_ref] = {
                            "type": "cryptographic-asset",
                            "bom-ref": pk_ref,
                            "name": f"Public Key ({cert.subject_cn or fname})",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": rcm_props,
                            },
                        }
                        add_occurrence(components_by_ref[pk_ref], rel_path)

                    cert_ref = f"cert-{_slug(rel_path)}-{idx}"
                    cert_props: dict[str, Any] = {
                        "certificateFormat": "X.509",
                        "certificateExtension": ext.lstrip("."),
                    }
                    if cert.subject_cn:
                        cert_props["subjectName"] = f"CN={cert.subject_cn}"
                    if cert.issuer_cn:
                        cert_props["issuerName"] = f"CN={cert.issuer_cn}"
                    if cert.not_before:
                        cert_props["notValidBefore"] = cert.not_before
                    if cert.not_after:
                        cert_props["notValidAfter"] = cert.not_after
                    if sig_ref:
                        cert_props["signatureAlgorithmRef"] = sig_ref
                    if pk_ref:
                        cert_props["subjectPublicKeyRef"] = pk_ref

                    components_by_ref[cert_ref] = {
                        "type": "cryptographic-asset",
                        "bom-ref": cert_ref,
                        "name": f"X.509 Certificate ({cert.subject_cn or fname})",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": cert_props,
                        },
                    }
                    add_occurrence(components_by_ref[cert_ref], rel_path)
                continue

            if ext == ".der":
                try:
                    too_large = fpath.stat().st_size > max_file_bytes
                except OSError:
                    continue
                if too_large:
                    continue
                with contextlib.suppress(OSError, ValueError):
                    cert = parse_x509_der(fpath.read_bytes())
                    sig_ref = (
                        ensure_algorithm(cert.signature_algorithm, "signature", None, rel_path, oid=cert.signature_oid)
                        if cert.signature_algorithm
                        else None
                    )
                    cert_ref = f"cert-{_slug(rel_path)}"
                    cert_props = {"certificateFormat": "X.509", "certificateExtension": "der"}
                    if cert.subject_cn:
                        cert_props["subjectName"] = f"CN={cert.subject_cn}"
                    if cert.not_after:
                        cert_props["notValidAfter"] = cert.not_after
                    if sig_ref:
                        cert_props["signatureAlgorithmRef"] = sig_ref
                    components_by_ref[cert_ref] = {
                        "type": "cryptographic-asset",
                        "bom-ref": cert_ref,
                        "name": f"X.509 Certificate ({cert.subject_cn or fname})",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": cert_props,
                        },
                    }
                    add_occurrence(components_by_ref[cert_ref], rel_path)
                continue

            if lower_name in CONFIG_NAMES or ext in {".conf", ".cfg"}:
                text = _read_text_limited(fpath, max_file_bytes)
                if text is None:
                    continue
                text = strip_comments(text, CONFIG_COMMENT_SYNTAX)
                for line_no, line in logical_lines(text):
                    for version in tls_versions_on_line(line):
                        ensure_protocol("tls", version, rel_path, line_no)
                    _match_line(line, line_no, rel_path, ensure_algorithm)

                if "sshd" in lower_name or SSH_KEX_RE.search(text):
                    ensure_protocol("ssh", "2.0", rel_path)
                    for km in SSH_KEX_RE.finditer(text):
                        kex_val = km.group(1)
                        if "mlkem768x25519" in kex_val.lower():
                            ensure_algorithm("X25519MLKEM768", "kem", "768", rel_path)
                        if "curve25519" in kex_val.lower():
                            ensure_algorithm("ECDH-X25519", "key-agree", "256", rel_path)
                        for kex_name in kex_val.strip().replace(",", " ").split():
                            kex_name = kex_name.lstrip("+-^")
                            if kex_name.lower().startswith("diffie-hellman"):
                                ensure_algorithm(kex_name, "key-agree", None, rel_path)
                continue

            if lower_name in MANIFEST_NAMES:
                text = _read_text_limited(fpath, max_file_bytes)
                if text is None:
                    continue
                text = strip_comments(text, MANIFEST_COMMENT_SYNTAX.get(lower_name, CONFIG_COMMENT_SYNTAX))
                for pat, lib_name in CRYPTO_LIBRARIES:
                    if pat.search(text):
                        libraries_found.add(lib_name)
                continue

            if ext in CODE_EXTENSIONS:
                text = _read_text_limited(fpath, max_file_bytes)
                if text is None:
                    continue
                text = strip_comments(text, COMMENT_SYNTAX.get(ext, CONFIG_COMMENT_SYNTAX))
                for line_no, line in enumerate(text.splitlines(), start=1):
                    _match_line(line, line_no, rel_path, ensure_algorithm)

    components: list[dict[str, Any]] = list(components_by_ref.values())
    for lib_name in sorted(libraries_found):
        components.append(
            {
                "type": "library",
                "bom-ref": f"lib-{_slug(lib_name)}",
                "name": lib_name,
                "description": "Cryptographic library detected in dependency manifest.",
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cbom-pqc-readiness",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": root.name,
            },
        },
        "components": components,
    }
