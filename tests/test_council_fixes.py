"""Regression tests for council-review fixes."""

from pathlib import Path

from cbom_pqc_readiness.assessor import assess_cbom_dict
from cbom_pqc_readiness.models import CryptoAsset
from cbom_pqc_readiness.rules import RuleSet
from cbom_pqc_readiness.scanner import scan_directory
from cbom_pqc_readiness.validator import validate_cbom_dict
from cbom_pqc_readiness.x509_lite import parse_x509_der


def _match(name: str):
    return RuleSet.load().match(CryptoAsset(bom_ref="x", name=name, asset_type="algorithm"))


def test_ssh_hybrid_names_are_not_sha512():
    sntrup = _match("sntrup761x25519-sha512")
    assert sntrup is not None and sntrup.rule_id == "PQC-HYB-KEM"
    assert sntrup.quantum_status == "hybrid"
    assert sntrup.cnsa2_status == "non-compliant"
    mlkem = _match("mlkem768x25519-sha256")
    assert mlkem is not None and mlkem.rule_id == "PQC-HYB-KEM"
    sha = _match("SHA-512")
    assert sha is not None and sha.rule_id == "PQC-SAFE-SHA384-512"


def test_truncated_sha512_is_not_cnsa_compliant():
    rule = _match("SHA-512/256")
    assert rule is not None and rule.cnsa2_status == "non-compliant"
    assert rule.quantum_status == "grover-weakened"


def test_ssh_signature_and_kex_names():
    rsa = _match("rsa-sha2-512")
    assert rsa is not None and rsa.rule_id == "PQC-VULN-RSA"
    curve = _match("curve25519-sha256")
    assert curve is not None and curve.rule_id == "PQC-VULN-ECDH-DH"


def test_tls13_is_hybrid_only_with_linked_pqc_kem():
    plain = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "tls",
                "name": "TLS 1.3",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": "tls", "version": "1.3"},
                },
            }
        ],
    }
    finding = assess_cbom_dict(plain).findings[0]
    assert finding.quantum_status == "review"
    assert finding.cnsa2_status == "non-compliant"


def test_cyclonedx_17_key_wrap_and_quic_are_accepted():
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "a",
                "name": "AES-KW",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "key-wrap"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "q",
                "name": "QUIC",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": "quic", "version": "1"},
                },
            },
        ],
    }
    result = validate_cbom_dict(bom)
    assert result.valid, result.issues
    bom["specVersion"] = "1.6"
    result16 = validate_cbom_dict(bom)
    assert not result16.valid


def test_cyclonedx_17_related_assets_are_classified():
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "pke"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "cert",
                "name": "Server certificate",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "relatedCryptographicAssets": [{"type": "publicKey", "ref": "alg"}]
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "ec",
                "name": "EC key",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "algorithmFamily": "ECDSA",
                        "ellipticCurve": "nist/P-384",
                    },
                },
            },
        ],
    }
    by_name = {f.name: f for f in assess_cbom_dict(bom).findings}
    assert by_name["Server certificate"].rule_id == "PQC-VULN-RSA"
    assert by_name["EC key"].rule_id == "PQC-VULN-ECDSA"


def test_deep_der_does_not_crash():
    blob = b"\x05\x00"
    for _ in range(200):
        length = len(blob)
        encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
        blob = b"\x30" + bytes([0x80 | len(encoded)]) + encoded + blob
    try:
        parse_x509_der(blob)
    except ValueError:
        pass


def test_scan_skips_symlink_outside_root(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "c.pem").write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "linked.pem").symlink_to(outside / "c.pem")
    bom = scan_directory(proj)
    locations = [
        occ.get("location")
        for comp in bom["components"]
        for occ in (comp.get("evidence") or {}).get("occurrences") or []
    ]
    assert "linked.pem" not in locations


def test_date_fields_are_dates_or_null():
    for rule in RuleSet.load().rules:
        for value in (rule.nist_deprecated_after, rule.nist_disallowed_after):
            assert value is None or value[:4].isdigit()
