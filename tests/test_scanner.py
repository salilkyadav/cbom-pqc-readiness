"""Tests for the offline local filesystem CBOM scanner."""

from pathlib import Path

from cbom_pqc_readiness.scanner import scan_directory
from cbom_pqc_readiness.validator import validate_cbom_dict

SAMPLE_PROJ = Path(__file__).resolve().parent.parent / "samples" / "sample-project"


def test_scan_sample_project_produces_valid_cbom():
    bom = scan_directory(SAMPLE_PROJ)
    val = validate_cbom_dict(bom)
    assert val.valid, f"Scanned CBOM invalid: {val.issues}"
    names = {c["name"] for c in bom["components"] if c["type"] == "cryptographic-asset"}
    assert "SHA-1" in names
    assert "TLS 1.2" in names
    assert "TLS 1.3" in names
    assert "X25519MLKEM768" in names
    assert any("X.509 Certificate" in n for n in names)


def test_scan_never_exports_private_key_values(tmp_path: Path):
    key_file = tmp_path / "dummy.pem"
    key_file.write_text("-----BEGIN PRIVATE KEY-----\nNOT_A_REAL_KEY\n-----END PRIVATE KEY-----\n", encoding="utf-8")
    bom = scan_directory(tmp_path)
    for comp in bom["components"]:
        rcm = (comp.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties") or {}
        assert "value" not in rcm
