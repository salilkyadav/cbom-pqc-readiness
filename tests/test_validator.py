"""Tests for CycloneDX 1.6/1.7 CBOM structural and semantic validation."""

from pathlib import Path

from cbom_pqc_readiness.validator import validate_cbom_dict, validate_cbom_file

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_sample_cboms_are_valid():
    for fname in ("legacy-enterprise-cbom.json", "hybrid-transition-cbom.json", "cnsa2-ready-cbom.json"):
        res = validate_cbom_file(SAMPLES / fname)
        assert res.valid, f"{fname} failed validation: {res.issues}"


def test_rejects_old_spec_version_and_dangling_ref_and_exposed_secret():
    bad_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "key-1",
                "name": "Leaked Key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "private-key",
                        "algorithmRef": "does-not-exist",
                        "value": "-----BEGIN PRIVATE KEY-----SECRET",
                    },
                },
            }
        ],
    }
    res = validate_cbom_dict(bad_bom)
    codes = {i.code for i in res.issues}
    assert not res.valid
    assert "CDX-002" in codes
    assert "CBOM-041" in codes
    assert "CBOM-042" in codes
