"""Tests for PQC assessment, inheritance, expiration, and scoring."""

from datetime import datetime, timezone
from pathlib import Path

from cbom_pqc_readiness.assessor import assess_cbom_dict, assess_cbom_file

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_sample_cboms_score_progression():
    fixed_now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
    legacy = assess_cbom_file(SAMPLES / "legacy-enterprise-cbom.json", now=fixed_now)
    hybrid = assess_cbom_file(SAMPLES / "hybrid-transition-cbom.json", now=fixed_now)
    cnsa2 = assess_cbom_file(SAMPLES / "cnsa2-ready-cbom.json", now=fixed_now)

    assert legacy.readiness_score < hybrid.readiness_score < cnsa2.readiness_score
    assert cnsa2.readiness_score == 100.0
    # LMS is CNSA 2.0 restricted (firmware and software signing only), weighted 0.5.
    assert cnsa2.cnsa2_readiness_score == 90.0
    assert legacy.priority_counts["P0"] >= 3  # SHA-1, 3DES, expired cert


def test_certificate_inherits_linked_algorithm_and_flags_expiry():
    fixed_now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
    report = assess_cbom_file(SAMPLES / "legacy-enterprise-cbom.json", now=fixed_now)
    cert_finding = next(f for f in report.findings if f.bom_ref == "cert-legacy-api")
    assert cert_finding.priority == "P0"
    assert any("expired" in n.lower() for n in cert_finding.notes)
    assert any("inherited" in n.lower() for n in cert_finding.notes)


def test_unknown_algorithm_marked_for_review():
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-custom",
                "name": "ProprietaryCipher-X99",
                "cryptoProperties": {"assetType": "algorithm"},
            }
        ],
    }
    report = assess_cbom_dict(bom)
    assert report.total_assets == 1
    assert report.findings[0].quantum_status == "review"
    assert report.findings[0].priority == "P2"
