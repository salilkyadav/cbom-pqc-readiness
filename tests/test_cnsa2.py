"""CNSA 2.0 classifications verified against NSA FAQ Ver. 2.2."""

import json

import pytest

from cbom_pqc_readiness.assessor import assess_cbom_dict
from cbom_pqc_readiness.models import CryptoAsset
from cbom_pqc_readiness.reporters import (
    format_assessment_csv,
    format_assessment_html,
    format_assessment_json,
    format_assessment_markdown,
)
from cbom_pqc_readiness.rules import RuleSet


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("ML-KEM-1024", "compliant"),
        ("ML-KEM-768", "non-compliant"),
        ("ML-DSA-87", "compliant"),
        ("ML-DSA-65", "non-compliant"),
        ("HashML-DSA-87", "non-compliant"),
        ("AES-256-GCM", "compliant"),
        ("AES-128-GCM", "non-compliant"),
        ("SHA-384", "compliant"),
        ("SHA-512", "compliant"),
        ("SHA-256", "non-compliant"),
        ("SHA3-384", "restricted"),
        ("SHA3-512", "restricted"),
        ("SHA3-256", "non-compliant"),
        ("SHAKE256", "non-compliant"),
        ("LMS", "restricted"),
        ("LMS_SHA256_M24_H10", "restricted"),
        ("XMSS", "restricted"),
        ("XMSSMT", "non-compliant"),
        ("HSS/LMS", "non-compliant"),
        ("SLH-DSA-SHA2-256s", "non-compliant"),
        ("Kyber1024", "non-compliant"),
        ("Dilithium5", "non-compliant"),
        ("X25519MLKEM768", "non-compliant"),
        ("hybrid-ML-KEM-1024", "non-compliant"),
    ],
)
def test_cnsa2_algorithm_classification(name, expected):
    rule = RuleSet.load().match(CryptoAsset(bom_ref="x", name=name, asset_type="algorithm"))
    assert rule is not None
    assert rule.cnsa2_status == expected
    assert "NSA-CNSA-2.0" in rule.citations
    if expected != "compliant":
        for date in ("2027-01-01", "2030-12-31", "2031-12-31"):
            assert date in (rule.cnsa2_deadline or "")


def test_reports_cite_primary_cnsa2_faq():
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "a",
                "name": "ML-KEM-1024",
                "cryptoProperties": {"assetType": "algorithm"},
            }
        ],
    }
    report = assess_cbom_dict(bom)
    source = json.loads(format_assessment_json(report))["sources"]["NSA-CNSA-2.0"]
    assert source["version"] == "2.2"
    assert source["url"] == "https://www.nsa.gov/resources/cnsa-suite/"
    for render in (format_assessment_markdown, format_assessment_html, format_assessment_csv):
        output = render(report)
        assert "U/OO/6072712-26 | PP-26-3194" in output
        assert source["url"] in output
