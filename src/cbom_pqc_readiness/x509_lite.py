"""Lightweight pure-Python ASN.1 DER reader for offline X.509 certificate inspection.

Extracts signature algorithm, public key algorithm/size/curve, subject/issuer CN,
and validity dates from PEM or DER X.509 certificates without external dependencies
or network calls. Never exports private key material.
"""

from __future__ import annotations

import base64
import contextlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----"
)

OID_NAMES: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.4.1": "SHA1withECDSA",
    "1.2.840.10045.4.3.2": "ECDSA-SHA256",
    "1.2.840.10045.4.3.3": "ECDSA-SHA384",
    "1.2.840.10045.4.3.4": "ECDSA-SHA512",
    "1.2.840.10045.3.1.7": "secp256r1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
    "1.3.132.0.10": "secp256k1",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.5.4.3": "CN",
}


@dataclass
class X509Summary:
    """Minimal metadata extracted offline from an X.509 certificate."""

    subject_cn: str | None
    issuer_cn: str | None
    not_before: str | None
    not_after: str | None
    signature_oid: str | None
    signature_algorithm: str | None
    public_key_oid: str | None
    public_key_algorithm: str | None
    public_key_curve: str | None
    public_key_bits: int | None


@dataclass
class _DerNode:
    tag: int
    value: bytes
    children: list[_DerNode]


_MAX_DER_DEPTH = 32


def _read_tlv(data: bytes, offset: int, depth: int = 0) -> tuple[_DerNode, int]:
    if depth > _MAX_DER_DEPTH:
        raise ValueError("DER nesting exceeds supported depth")
    if offset >= len(data):
        raise ValueError("Truncated DER data")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    if offset + length > len(data):
        raise ValueError("DER element exceeds buffer")
    val = data[offset : offset + length]
    end = offset + length

    children: list[_DerNode] = []
    is_constructed = bool(tag & 0x20)
    if is_constructed:
        pos = 0
        while pos < len(val):
            child, pos = _read_tlv(val, pos, depth + 1)
            children.append(child)
    return _DerNode(tag=tag, value=val, children=children), end


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    acc = 0
    for b in raw[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(acc))
            acc = 0
    return ".".join(parts)


def _decode_time(node: _DerNode) -> str | None:
    text = node.value.decode("ascii", errors="ignore").strip()
    if not text.endswith("Z"):
        return None
    try:
        if node.tag == 0x17 and len(text) >= 13:
            yy = int(text[0:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            dt = datetime(
                year,
                int(text[2:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                tzinfo=timezone.utc,
            )
            return dt.isoformat().replace("+00:00", "Z")
        if node.tag == 0x18 and len(text) >= 15:
            dt = datetime(
                int(text[0:4]),
                int(text[4:6]),
                int(text[6:8]),
                int(text[8:10]),
                int(text[10:12]),
                int(text[12:14]),
                tzinfo=timezone.utc,
            )
            return dt.isoformat().replace("+00:00", "Z")
    except ValueError:
        return None
    return None


def _extract_cn(name_node: _DerNode) -> str | None:
    for rdn in name_node.children:
        for atv in rdn.children:
            if len(atv.children) >= 2 and atv.children[0].tag == 0x06:
                oid = _decode_oid(atv.children[0].value)
                if oid == "2.5.4.3":
                    return atv.children[1].value.decode("utf-8", errors="replace")
    return None


def _extract_rsa_modulus_bits(bit_string: bytes) -> int | None:
    if len(bit_string) < 4:
        return None
    try:
        seq, _ = _read_tlv(bit_string[1:], 0)
        if seq.children and seq.children[0].tag == 0x02:
            modulus = seq.children[0].value.lstrip(b"\x00")
            if modulus:
                return int.from_bytes(modulus, "big").bit_length()
    except ValueError:
        return None
    return None


def parse_x509_der(der_bytes: bytes) -> X509Summary:
    """Parse DER-encoded X.509 certificate bytes into an X509Summary."""
    root, _ = _read_tlv(der_bytes, 0)
    if root.tag != 0x30 or len(root.children) < 2:
        raise ValueError("Not a valid X.509 Certificate SEQUENCE")

    tbs = root.children[0]
    sig_alg_node = root.children[1]
    sig_oid = _decode_oid(sig_alg_node.children[0].value) if sig_alg_node.children else None

    idx = 0
    if tbs.children and tbs.children[0].tag == 0xA0:
        idx = 1
    if len(tbs.children) < idx + 6:
        raise ValueError("Incomplete TBSCertificate fields")

    issuer_node = tbs.children[idx + 2]
    validity_node = tbs.children[idx + 3]
    subject_node = tbs.children[idx + 4]
    spki_node = tbs.children[idx + 5]

    not_before = _decode_time(validity_node.children[0]) if len(validity_node.children) >= 1 else None
    not_after = _decode_time(validity_node.children[1]) if len(validity_node.children) >= 2 else None

    pk_oid: str | None = None
    pk_curve: str | None = None
    pk_bits: int | None = None
    if len(spki_node.children) >= 2:
        alg_seq = spki_node.children[0]
        if alg_seq.children and alg_seq.children[0].tag == 0x06:
            pk_oid = _decode_oid(alg_seq.children[0].value)
        if len(alg_seq.children) >= 2 and alg_seq.children[1].tag == 0x06:
            curve_oid = _decode_oid(alg_seq.children[1].value)
            pk_curve = OID_NAMES.get(curve_oid, curve_oid)
        if pk_oid == "1.2.840.113549.1.1.1":
            pk_bits = _extract_rsa_modulus_bits(spki_node.children[1].value)
        elif pk_curve in {"secp256r1", "secp256k1"}:
            pk_bits = 256
        elif pk_curve == "secp384r1":
            pk_bits = 384
        elif pk_curve == "secp521r1":
            pk_bits = 521
        elif pk_oid == "1.3.101.112":
            pk_bits = 256
        elif pk_oid == "1.3.101.113":
            pk_bits = 448

    pk_name = OID_NAMES.get(pk_oid or "", pk_oid)
    if pk_name == "RSA" and pk_bits:
        pk_name = f"RSA-{pk_bits}"
    elif pk_name == "EC" and pk_curve:
        pk_name = f"ECDSA-{pk_curve}"

    return X509Summary(
        subject_cn=_extract_cn(subject_node),
        issuer_cn=_extract_cn(issuer_node),
        not_before=not_before,
        not_after=not_after,
        signature_oid=sig_oid,
        signature_algorithm=OID_NAMES.get(sig_oid or "", sig_oid),
        public_key_oid=pk_oid,
        public_key_algorithm=pk_name,
        public_key_curve=pk_curve,
        public_key_bits=pk_bits,
    )


def parse_pem_certificates(pem_text: str) -> list[X509Summary]:
    """Parse all PEM-encoded X.509 certificates present in text."""
    summaries: list[X509Summary] = []
    for match in _PEM_CERT_RE.finditer(pem_text):
        b64 = re.sub(r"\s+", "", match.group(1))
        with contextlib.suppress(ValueError):
            der = base64.b64decode(b64)
            summaries.append(parse_x509_der(der))
    return summaries
