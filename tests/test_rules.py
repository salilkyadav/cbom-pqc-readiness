"""Tests for PQC rule loading and matching."""

from cbom_pqc_readiness.models import CryptoAsset
from cbom_pqc_readiness.rules import RuleSet


def test_builtin_rules_have_sources_and_citations():
    rs = RuleSet.load()
    assert len(rs.rules) >= 20
    assert "NIST-IR-8547" in rs.sources
    assert "NSA-CNSA-2.0" in rs.sources
    for rule in rs.rules:
        assert rule.citations, f"{rule.rule_id} missing citations"
        for cite in rule.citations:
            assert cite in rs.sources, f"Unknown citation {cite} in {rule.rule_id}"


def test_rsa_key_size_distinction():
    rs = RuleSet.load()
    small = CryptoAsset(bom_ref="r1", name="RSA-1024", asset_type="algorithm", key_bits=1024)
    normal = CryptoAsset(bom_ref="r2", name="RSA-2048", asset_type="algorithm", key_bits=2048)

    r_small = rs.match(small)
    r_normal = rs.match(normal)
    assert r_small is not None and r_small.priority == "P0" and r_small.quantum_status == "broken"
    assert r_normal is not None and r_normal.priority == "P1" and r_normal.quantum_status == "quantum-vulnerable"
    assert r_normal.nist_deprecated_after == "2028-12-31"
    assert r_normal.nist_disallowed_after == "2032-12-31"


def test_pqc_and_cnsa2_rules():
    rs = RuleSet.load()
    mlkem1024 = rs.match(CryptoAsset(bom_ref="k1", name="ML-KEM-1024", asset_type="algorithm"))
    mlkem768 = rs.match(CryptoAsset(bom_ref="k2", name="ML-KEM-768", asset_type="algorithm"))
    mldsa87 = rs.match(CryptoAsset(bom_ref="s1", name="ML-DSA-87", asset_type="algorithm"))
    lms = rs.match(CryptoAsset(bom_ref="s2", name="LMS", asset_type="algorithm"))

    assert mlkem1024 is not None and mlkem1024.cnsa2_status == "compliant"
    assert mlkem768 is not None and mlkem768.quantum_status == "quantum-safe" and mlkem768.cnsa2_status == "non-compliant"
    assert mldsa87 is not None and mldsa87.cnsa2_status == "compliant"
    assert lms is not None and lms.cnsa2_status == "restricted"


def test_protocol_matching():
    rs = RuleSet.load()
    tls10 = rs.match(CryptoAsset(bom_ref="p1", name="TLS 1.0", asset_type="protocol", protocol_type="tls", protocol_version="1.0"))
    tls12 = rs.match(CryptoAsset(bom_ref="p2", name="TLS 1.2", asset_type="protocol", protocol_type="tls", protocol_version="1.2"))
    tls13 = rs.match(CryptoAsset(bom_ref="p3", name="TLS 1.3", asset_type="protocol", protocol_type="tls", protocol_version="1.3"))

    assert tls10 is not None and tls10.priority == "P0"
    assert tls12 is not None and tls12.priority == "P1"
    assert tls13 is not None and tls13.priority == "P3"
