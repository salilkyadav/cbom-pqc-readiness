"""Tests for NIST cryptographic algorithm transitions published on 2026-12-30."""

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cbom_pqc_readiness.assessor import assess_cbom_dict
from cbom_pqc_readiness.rules import RuleSet

DATA = Path(__file__).resolve().parent.parent / "src/cbom_pqc_readiness/data"


def assess(name, day="2026-12-31", functions=None, use=None, properties=None, size=None, **alg):
    algorithm = dict(alg)
    if functions is not None:
        algorithm["cryptoFunctions"] = functions
    cp = {"assetType": "algorithm", "algorithmProperties": algorithm}
    if size is not None:
        cp["relatedCryptoMaterialProperties"] = {"size": size}
    comp = {"type": "cryptographic-asset", "bom-ref": "a", "name": name, "cryptoProperties": cp}
    props = list(properties or [])
    if use is not None:
        props.append({"name": "cbom:nist-use", "value": use})
    if props:
        comp["properties"] = props
    return assess_cbom_dict(
        {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [comp]},
        now=datetime.fromisoformat(day).replace(tzinfo=timezone.utc),
    ).findings[0]


@pytest.mark.parametrize("name", [
    "ECDSA-P224", "ECDSA-P256", "ECDSA-secp224r1", "ECDSA-K233",
    "Ed25519", "ECDH-P224", "ECDH-P256", "ECMQV-P256", "X25519",
])
def test_smaller_curves_disallowed_after_2027(name):
    before = assess(name, "2027-12-31", functions=["sign"] if name.startswith(("ECDSA", "Ed")) else None)
    after = assess(name, "2028-01-01")
    assert before.nist_status.startswith("Deprecated")
    assert before.nist_disallowed_after == "2027-12-31"
    assert before.nist_deprecated_after is None
    assert before.priority == "P1"
    assert after.nist_status == "Disallowed (after 2027-12-31)"
    assert after.priority == "P0"


@pytest.mark.parametrize("name", [
    "RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P384", "ECDSA-P521",
    "Ed448", "ECDH-P384", "ECMQV-P521", "X448", "ffdhe2048",
    "diffie-hellman-group16-sha512",
])
def test_general_schedule_boundaries(name):
    assert assess(name, "2028-01-01").nist_status.startswith("Acceptable")
    before = assess(name, "2028-12-31")
    assert before.nist_status.startswith("Acceptable")
    assert before.nist_deprecated_after == "2028-12-31"
    assert before.nist_disallowed_after == "2032-12-31"
    assert assess(name, "2029-01-01").nist_status.startswith("Deprecated")
    assert assess(name, "2032-12-31").nist_status.startswith("Deprecated")
    after = assess(name, "2033-01-01")
    assert after.nist_status == "Disallowed (after 2032-12-31)"
    assert after.priority == "P0"


@pytest.mark.parametrize("curve", ["K-409", "K-571", "B-409", "B-571"])
@pytest.mark.parametrize("algorithm", ["ECDSA", "ECDH"])
def test_large_binary_curves_are_already_deprecated(curve, algorithm):
    finding = assess(algorithm, curve=curve)
    assert finding.nist_status.startswith("Deprecated")
    assert finding.nist_disallowed_after == "2032-12-31"
    assert assess(algorithm, "2032-12-31", curve=curve).nist_status.startswith("Deprecated")
    assert assess(algorithm, "2033-01-01", curve=curve).nist_status.startswith("Disallowed")


@pytest.mark.parametrize("name,legacy", [
    ("ECDSA-P192", ["verify"]),
    ("ECDSA-K163", ["verify"]),
    ("RSA-1024", ["verify"]),
    ("DSA", ["verify"]),
    ("ECDH-P192", ["decrypt"]),
    ("diffie-hellman-group23-sha256", ["decrypt"]),
    ("DH-1024", ["decrypt"]),
    ("RSAES-PKCS1-v1_5", None),
])
def test_already_disallowed(name, legacy):
    finding = assess(name, size=2048 if name.startswith("RSAES") else None)
    if name.startswith("RSAES"):
        # A 2048-bit key does not make non-conforming RSA key transport acceptable.
        assert finding.rule_id == "PQC-BRK-RSA-PKCS1-TRANSPORT"
    assert finding.nist_status.startswith("Disallowed")
    assert finding.priority == "P0"
    if legacy:
        assert assess(name, functions=legacy).nist_status.startswith("Legacy use")


@pytest.mark.parametrize("name,day,function", [
    ("ECDSA-P256", "2028-01-01", "verify"),
    ("Ed25519", "2028-01-01", "verify"),
    ("RSA-2048", "2033-01-01", "verify"),
    ("RSA-3072", "2033-01-01", "decrypt"),
    ("ECDSA-P384", "2033-01-01", "verify"),
    ("SHA-224", "2031-01-01", "verify"),
])
def test_legacy_processing_is_distinct_from_new_protection(name, day, function):
    legacy = assess(name, day, functions=[function])
    assert legacy.nist_status.startswith("Legacy use")
    assert legacy.priority != "P0"
    active = "sign" if function == "verify" else "encrypt"
    assert assess(name, day, functions=[active]).nist_status.startswith("Disallowed")
    assert assess(name, day, functions=[active, function]).nist_status.startswith("Disallowed")


def test_key_recomputation_property_and_unknown_use():
    legacy = assess("ECDH-P256", "2028-01-01", use="Recomputing keys")
    assert legacy.nist_status.startswith("Legacy use")
    unknown = assess("ECDH-P256", "2028-01-01")
    assert unknown.nist_status.startswith("Disallowed")
    assert any("Use not specified" in note for note in unknown.notes)
    assert assess("RSA-512", functions=["verify"]).nist_status.startswith("Disallowed")


def test_hash_verification_before_cutoff():
    assert assess("SHA-224", functions=["verify"]).nist_status.startswith("Acceptable")
    assert assess("SHA-224").nist_status.startswith("Deprecated")


@pytest.mark.parametrize("name", ["SHA-224", "SHA-512/224", "SHA3-224", "HMAC-SHA224"])
def test_224_bit_hashes(name):
    finding = assess(name)
    assert finding.rule_id == "PQC-VULN-HASH-224"
    assert finding.nist_disallowed_after == "2030-12-31"
    assert assess(name, "2030-12-31").nist_status.startswith("Deprecated")
    assert assess(name, "2031-01-01").nist_status.startswith("Disallowed")


@pytest.mark.parametrize("name", ["SHA-256", "SHA3-256", "SHA-512/256", "AES-256", "ML-KEM-768", "ML-DSA-65"])
def test_still_approved_algorithms(name):
    finding = assess(name, "2033-01-01")
    assert finding.nist_status.startswith("Approved")
    assert finding.nist_disallowed_after is None


def test_sha1_tdea_and_hmac_keys():
    assert assess("SHA-1", functions=["sign"]).nist_status.startswith("Disallowed")
    assert assess("SHA-1", functions=["digest"], day="2030-12-31").nist_status.startswith("Deprecated")
    assert assess("SHA-1", functions=["verify"]).nist_status.startswith("Legacy use")
    assert assess("3DES").nist_status == "Disallowed"
    assert assess("3DES", functions=["decrypt"]).nist_status.startswith("Legacy use")
    assert assess("HMAC-SHA-256", size=128).rule_id == "PQC-GROVER-SHA256"
    assert assess("HMAC-SHA-256", size=120).nist_disallowed_after == "2030-12-31"
    assert assess("HMAC-SHA-256", size=80).nist_status.startswith("Disallowed")


@pytest.mark.parametrize("name", [
    "ECDSA", "ECDSA-SHA384", "ECDSA-secp256k1", "EdDSA", "ECDH", "DH", "DH-2048", "MQV",
])
def test_unknown_parameters_require_review(name):
    finding = assess(name)
    assert finding.quantum_status == "review"
    assert finding.nist_disallowed_after is None


def test_explicit_and_conflicting_curves():
    assert assess("EC key", algorithmFamily="ECDSA", ellipticCurve="nist/P-384").rule_id == "PQC-VULN-ECDSA"
    assert assess("ECDSA-P256", curve="P-384").quantum_status == "review"
    assert assess("ECDSA", curve="brainpoolP256r1").quantum_status == "review"
    assert assess("ECDH-P384").family != "ECDSA"
    fips = assess("DH-2048", properties=[{"name": "cbom:domain-parameters", "value": "FIPS 186-type parameters"}])
    assert fips.rule_id == "PQC-BRK-DH-FIPS186"
    safe = assess("DH-2048", properties=[{"name": "cbom:domain-parameters", "value": "safe-prime"}])
    assert safe.rule_id == "PQC-VULN-DH-SAFEPRIME"


def test_hybrids_are_separate():
    hybrid = assess("X25519MLKEM768", "2033-01-01", curve="X25519")
    assert hybrid.rule_id == "PQC-HYB-KEM"
    assert hybrid.quantum_status == "hybrid"
    assert hybrid.nist_disallowed_after is None
    signature = assess("hybrid-ML-DSA-65")
    assert signature.rule_id == "PQC-REVIEW-HYBRID-SIGNATURE"
    assert signature.quantum_status == "review"


def protocol_assessment(protocol, linked, day="2026-12-31"):
    components = [{
        "type": "cryptographic-asset", "bom-ref": f"a{i}", "name": name,
        "cryptoProperties": {"assetType": "algorithm"},
    } for i, name in enumerate(linked)]
    refs = [c["bom-ref"] for c in components]
    if protocol == "certificate":
        cp = {"assetType": "certificate", "certificateProperties": {
            "signatureAlgorithmRef": refs[0],
        }}
        name = "Public certificate"
    else:
        cp = {"assetType": "protocol", "protocolProperties": {
            "type": "tls" if protocol == "TLS 1.2" else "ssh",
            "version": "1.2" if protocol == "TLS 1.2" else "2.0",
            "cryptoRefArray": refs,
        }}
        name = protocol
    components.append({"type": "cryptographic-asset", "bom-ref": "p", "name": name, "cryptoProperties": cp})
    report = assess_cbom_dict(
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components},
        now=datetime.fromisoformat(day).replace(tzinfo=timezone.utc),
    )
    return next(f for f in report.findings if f.bom_ref == "p")


@pytest.mark.parametrize("protocol", ["TLS 1.2", "SSH 2.0"])
def test_protocol_deadlines_come_from_linked_algorithms(protocol):
    linked = protocol_assessment(protocol, ["RSA-2048", "ECDH-P256", "AES-256"])
    assert linked.nist_disallowed_after == "2027-12-31"
    assert linked.quantum_status == "quantum-vulnerable"
    large = protocol_assessment(protocol, ["RSA-3072", "X25519MLKEM768"])
    assert large.nist_deprecated_after == "2028-12-31"
    assert large.nist_disallowed_after == "2032-12-31"
    unknown = protocol_assessment(protocol, [])
    assert unknown.quantum_status == "review"
    assert unknown.nist_disallowed_after is None
    assert unknown.nist_deprecated_after is None
    expired = protocol_assessment(protocol, ["ECDH-P256"], "2028-01-01")
    assert expired.priority == "P0"
    if protocol == "TLS 1.2":
        for finding in (linked, large, unknown):
            assert "Federal TLS 1.3 deadline: 2030-01-02" in finding.nist_status


def test_certificate_inherits_curve_specific_rule():
    cert = protocol_assessment("certificate", ["ECDSA-P256"], "2028-01-01")
    assert cert.rule_id == "PQC-VULN-ECDSA-SMALL"
    assert cert.nist_status.startswith("Disallowed")


def test_snapshot_provenance_and_cnsa_independence():
    rs = RuleSet.load()
    assert rs.version == "2026.12.4"
    source = rs.sources["NIST-CRYPTO-TRANSITIONS"]
    raw = (DATA / source["snapshot"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == source["sha256"]
    assert source["retrieved"] == "2026-12-31"
    assert rs.sources["NIST-IR-8547"]["superseded_by"] == "NIST-CRYPTO-TRANSITIONS"
    assert rs.sources["NIST-SP-800-131A-R2"]["superseded_by"] == "NIST-CRYPTO-TRANSITIONS"

    rows = list(csv.DictReader(raw.decode("utf-8-sig").splitlines()))
    # Compare representative findings directly with the vendored NIST table.
    cases = [
        ("ECDSA-P256", "ECDSA", "Curve: P-224, P-256", "Signing"),
        ("ECDSA-P384", "ECDSA", "Curve: P-384, P-521", "Signing"),
        ("Ed25519", "EdDSA", "Curve: Ed25519", "Signing"),
        ("Ed448", "EdDSA", "Curve: Ed448", "Signing"),
        ("RSA-2048", "RSASSA-PSS", "Modulus: ≥ 2048 bits", "Signing"),
        ("ECDH-P256", "ECDH", "Curve: P-224, P-256, K-233, K-283, B-233, B-283", "New key establishment"),
        ("SHA-224", "SHA-224", "", "Signing and other protection"),
    ]
    for name, algorithm, parameters, use in cases:
        row = next(r for r in rows if (r["Algorithm"], r["Parameters"], r["Use"]) == (algorithm, parameters, use))
        for day, column in [
            ("2027-12-31", "Through 2027"),
            ("2028-12-31", "2028–2032"),
            ("2029-01-01", "2028–2032"),
            ("2033-01-01", "2033 and later"),
        ]:
            expected = row[column]
            if ";" in expected:
                first, second = [part.strip() for part in expected.split(";")]
                transition = "2028-12-31" if "2028" in first else "2030-12-31"
                expected = first if day <= transition else second
            expected = expected.split()[0]
            assert assess(name, day, functions=["sign"] if use.startswith("Signing") else None).nist_status.startswith(expected), (name, day, row)

    finding = assess("ECDSA-P256")
    assert finding.citations[0] == "NIST-CRYPTO-TRANSITIONS"
    data = json.loads((DATA / "pqc_rules.json").read_text())
    assert data["cnsa2"]["timeline"][0]["date"] == "2027-01-01"
    assert "2031-12-31" in (finding.cnsa2_deadline or "")


def test_custom_rules_without_transition_metadata_keep_static_status(tmp_path):
    data = json.loads((DATA / "pqc_rules.json").read_text())
    rule = next(r for r in data["rules"] if r["rule_id"] == "PQC-VULN-RSA")
    del rule["nist_transition"]
    rule["nist_status"] = "Custom status"
    data["rules"] = [rule]
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(data))
    bom = {"components": [{
        "type": "cryptographic-asset", "name": "RSA-2048",
        "cryptoProperties": {"assetType": "algorithm"},
    }]}
    report = assess_cbom_dict(bom, ruleset=RuleSet.load(path))
    assert report.findings[0].nist_status == "Custom status"
