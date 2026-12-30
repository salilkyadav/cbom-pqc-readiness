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
    (re.compile(r"\b(?:rsa\.generate_private_key|RSA\.generate|KeyPairGenerator\.getInstance\([\"']RSA[\"']\)|RSA-2048|RSA2048)\b", re.IGNORECASE), "RSA-2048", "pke", "2048"),
    (re.compile(r"\b(?:RSA-1024|RSA1024|key_size\s*=\s*1024)\b", re.IGNORECASE), "RSA-1024", "pke", "1024"),
    (re.compile(r"\b(?:RSA-4096|RSA4096|key_size\s*=\s*4096)\b", re.IGNORECASE), "RSA-4096", "pke", "4096"),
    (re.compile(r"\b(?:ec\.SECP256R1|ECDSA|secp256r1|prime256v1|P-256)\b", re.IGNORECASE), "ECDSA-secp256r1", "signature", "256"),
    (re.compile(r"\b(?:ec\.SECP384R1|secp384r1|P-384)\b", re.IGNORECASE), "ECDSA-secp384r1", "signature", "384"),
    (re.compile(r"\b(?:Ed25519PrivateKey|ed25519|ED25519)\b"), "Ed25519", "signature", "256"),
    (re.compile(r"\b(?:X25519PrivateKey|x25519)\b", re.IGNORECASE), "X25519", "key-agree", "256"),
    (re.compile(r"\b(?:DES3|3DES|TripleDES|des-ede3)\b", re.IGNORECASE), "3DES", "block-cipher", "168"),
    (re.compile(r"\b(?:AES-?128|aes128)\b", re.IGNORECASE), "AES-128", "block-cipher", "128"),
    (re.compile(r"\b(?:AES-?256|aes256|AESGCM)\b", re.IGNORECASE), "AES-256-GCM", "ae", "256"),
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

TLS_VERSION_RE = re.compile(r"\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|TLSv1\.2|TLSv1\.3|TLS\s*1\.[0-3])\b", re.IGNORECASE)
SSH_KEX_RE = re.compile(r"^\s*KexAlgorithms\s+(.+)$", re.IGNORECASE | re.MULTILINE)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def scan_directory(root_dir: str | Path) -> dict[str, Any]:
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
                try:
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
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
                try:
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for line_no, line in enumerate(text.splitlines(), start=1):
                    if line.lstrip().startswith("#"):
                        continue
                    for m in TLS_VERSION_RE.finditer(line):
                        raw_ver = m.group(1).upper().replace("TLSV", "").replace("TLS", "").strip()
                        if "SSL" in m.group(1).upper():
                            ver = m.group(1).upper().replace("SSLV", "")
                            ensure_protocol("tls", f"SSLv{ver}", rel_path, line_no)
                        else:
                            ensure_protocol("tls", raw_ver, rel_path, line_no)
                    for pat, name, prim, pset in CODE_PATTERNS:
                        if pat.search(line):
                            ensure_algorithm(name, prim, pset, rel_path, line_no)

                if "sshd" in lower_name or SSH_KEX_RE.search(text):
                    ensure_protocol("ssh", "2.0", rel_path)
                    for km in SSH_KEX_RE.finditer(text):
                        kex_val = km.group(1)
                        if "mlkem768x25519" in kex_val.lower():
                            ensure_algorithm("X25519MLKEM768", "kem", "768", rel_path)
                        if "diffie-hellman" in kex_val.lower() or "curve25519" in kex_val.lower():
                            ensure_algorithm("ECDH-X25519", "key-agree", "256", rel_path)
                continue

            if lower_name in MANIFEST_NAMES:
                try:
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for pat, lib_name in CRYPTO_LIBRARIES:
                    if pat.search(text):
                        libraries_found.add(lib_name)
                continue

            if ext in CODE_EXTENSIONS:
                try:
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for line_no, line in enumerate(text.splitlines(), start=1):
                    for pat, name, prim, pset in CODE_PATTERNS:
                        if pat.search(line):
                            ensure_algorithm(name, prim, pset, rel_path, line_no)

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
