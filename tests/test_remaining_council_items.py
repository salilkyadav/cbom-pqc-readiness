"""Tests for the remaining council-review findings (should-fix and nice-to-have)."""

import copy
import csv
import io
import json
from pathlib import Path

import pytest

from cbom_pqc_readiness.assessor import assess_cbom_dict, assess_cbom_file
from cbom_pqc_readiness.models import CryptoAsset
from cbom_pqc_readiness.reporters import csv_safe, format_assessment_csv, format_assessment_markdown
from cbom_pqc_readiness.rules import RuleSet
from cbom_pqc_readiness.scanner import scan_directory
from cbom_pqc_readiness.validator import is_valid_oid, validate_cbom_dict

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


def _match(name: str):
    return RuleSet.load().match(CryptoAsset(bom_ref="x", name=name, asset_type="algorithm"))


def _alg_bom(name: str, **alg_props) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "a",
                "name": name,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": alg_props},
            }
        ],
    }


# LMS / XMSS restriction is part of the status itself.


def test_lms_xmss_status_states_firmware_signing_restriction():
    for name in ("LMS", "XMSS", "LMS_SHA256_M24_H10"):
        rule = _match(name)
        assert rule is not None
        assert rule.cnsa2_status == "restricted"
        assert rule.cnsa2_application == "firmware and software signing only"
    report = assess_cbom_file(SAMPLES / "cnsa2-ready-cbom.json")
    md = format_assessment_markdown(report)
    assert "restricted (firmware and software signing only)" in md
    rows = list(csv.reader(io.StringIO(format_assessment_csv(report))))
    assert any("restricted (firmware and software signing only)" in row for row in rows)


# Full JSON Schema validation.


def test_schema_validation_accepts_samples():
    for path in sorted(SAMPLES.glob("*.json")) + [SAMPLES / "reports" / "scanned-sample-cbom.json"]:
        result = validate_cbom_dict(json.loads(path.read_text(encoding="utf-8")), source_file=str(path))
        assert not [i for i in result.issues if i.code == "CDX-SCHEMA"], path


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.__setitem__("unexpectedTopLevel", True),
        lambda d: d.__setitem__("serialNumber", "not-a-uuid"),
        lambda d: d["components"][0]["cryptoProperties"]["algorithmProperties"].__setitem__("mode", "bogus"),
        lambda d: d["components"][0]["cryptoProperties"]["algorithmProperties"].__setitem__(
            "nistQuantumSecurityLevel", 9
        ),
        lambda d: d.__setitem__("version", "1"),
    ],
)
def test_schema_validation_rejects_schema_invalid_documents(mutate):
    doc = json.loads((SAMPLES / "legacy-enterprise-cbom.json").read_text(encoding="utf-8"))
    mutate(doc)
    result = validate_cbom_dict(copy.deepcopy(doc))
    assert not result.valid
    assert any(i.code == "CDX-SCHEMA" and i.severity == "error" for i in result.issues)


def test_vendored_schemas_declare_apache_license():
    schema_dir = ROOT / "src" / "cbom_pqc_readiness" / "data" / "schemas"
    assert (schema_dir / "LICENSE").is_file()
    assert "Apache License" in (schema_dir / "LICENSE").read_text(encoding="utf-8")
    for version in ("1.6", "1.7"):
        text = (schema_dir / version / f"bom-{version}.schema.json").read_text(encoding="utf-8")
        assert "Apache License 2.0" in text


# SC-13 summary.


def test_sc13_summary_is_not_limited_to_fips_or_nsa():
    rules = RuleSet.load()
    summaries = {
        c.summary
        for rule in rules.rules
        for c in rule.controls
        if c.control_id == "SC-13"
    }
    assert summaries
    for summary in summaries:
        assert "applicable laws, policies, standards and guidelines" in summary
        assert "FIPS-validated or NSA-approved" not in summary


# Certificate replacement wording.


def test_certificate_replacement_recommends_signatures_not_kem():
    report = assess_cbom_file(SAMPLES / "legacy-enterprise-cbom.json")
    cert = next(f for f in report.findings if f.bom_ref == "cert-legacy-api")
    assert "ML-DSA" in cert.recommended_replacement
    assert "key transport" not in cert.recommended_replacement
    rsa = next(f for f in report.findings if f.name == "RSA-2048")
    assert "ML-KEM" in rsa.recommended_replacement


# Scanner heuristics.


def test_scanner_ignores_comments(tmp_path: Path):
    (tmp_path / "a.py").write_text(
        "# RSA-4096 and MD5 are mentioned only in a comment\nx = hashlib.sha1(b'')\n",
        encoding="utf-8",
    )
    (tmp_path / "b.c").write_text(
        "/* 3DES in block comment */\nint y; // SHA-512 in line comment\nconst char *s = \"// hashlib.md5 in string\";\n",
        encoding="utf-8",
    )
    (tmp_path / "nginx.conf").write_text("# ssl_protocols TLSv1.0;\nssl_protocols TLSv1.2;\n", encoding="utf-8")
    names = {c["name"] for c in scan_directory(tmp_path)["components"]}
    assert "RSA-4096" not in names
    assert "3DES" not in names
    assert "SHA-512" not in names
    assert "TLS SSLv1.0" not in names and "TLS 1.0" not in names
    assert "SHA-1" in names
    assert "MD5" in names  # inside a string literal, not a comment
    assert "TLS 1.2" in names


def test_scanner_does_not_assume_key_sizes(tmp_path: Path):
    (tmp_path / "k.py").write_text(
        "k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
        "m = rsa.generate_private_key(public_exponent=65537)\n"
        "c = AESGCM(key)\n"
        "s = ECDSA()\n",
        encoding="utf-8",
    )
    comps = {c["name"]: c for c in scan_directory(tmp_path)["components"]}
    assert "RSA-3072" in comps
    assert "RSA" in comps
    assert "parameterSetIdentifier" not in comps["RSA"]["cryptoProperties"]["algorithmProperties"]
    assert "RSA-2048" not in comps
    assert "AES-GCM" in comps
    assert "AES-256-GCM" not in comps
    assert "ECDSA" in comps
    assert "ECDSA-secp256r1" not in comps


def test_scanner_skips_oversized_files(tmp_path: Path):
    (tmp_path / "big.py").write_text("hashlib.md5(b'')\n" + "# pad\n" * 100, encoding="utf-8")
    (tmp_path / "small.py").write_text("hashlib.sha1(b'')\n", encoding="utf-8")
    names = {c["name"] for c in scan_directory(tmp_path, max_file_bytes=64)["components"]}
    assert "MD5" not in names
    assert "SHA-1" in names


# FN-DSA and HQC.


def test_fndsa_and_hqc_rules():
    for name in ("FN-DSA", "FN-DSA-512", "Falcon-1024"):
        rule = _match(name)
        assert rule is not None and rule.rule_id == "PQC-DRAFT-FNDSA", name
        assert rule.quantum_status == "review"
        assert "development" in rule.nist_status
        assert rule.cnsa2_status == "non-compliant"
    for name in ("HQC", "HQC-128", "HQC-256"):
        rule = _match(name)
        assert rule is not None and rule.rule_id == "PQC-SELECTED-HQC", name
        assert rule.quantum_status == "review"
        assert "under development" in rule.nist_status
    mldsa = _match("ML-DSA-65")
    assert mldsa is not None and mldsa.rule_id == "PQC-SAFE-MLDSA-44-65"


# SHAKE labelling.


def test_shake128_matches_sha256_labelling():
    sha256 = _match("SHA-256")
    shake128 = _match("SHAKE128")
    shake256 = _match("SHAKE256")
    assert sha256 is not None and shake128 is not None and shake256 is not None
    assert shake128.quantum_status == sha256.quantum_status == "grover-weakened"
    assert shake128.priority == sha256.priority
    assert "Table 8" in shake128.rationale and "NIST-IR-8547" in shake128.citations
    assert shake256.quantum_status == "quantum-safe"
    assert shake256.cnsa2_status == "non-compliant"


# CSV formula injection.


@pytest.mark.parametrize("value", ["=1+1", "+cmd", "-2+3", "@SUM(A1)", "  =HYPERLINK(1)", "\tx"])
def test_csv_safe_prefixes_formula_cells(value):
    assert csv_safe(value).startswith("'")


def test_csv_safe_leaves_normal_cells():
    assert csv_safe("RSA-2048") == "RSA-2048"
    assert csv_safe(None) == ""


def test_csv_report_neutralizes_formula_asset_name():
    report = assess_cbom_dict(_alg_bom("=HYPERLINK(\"http://example.invalid\")"))
    rows = list(csv.reader(io.StringIO(format_assessment_csv(report))))
    assert rows[1][2].startswith("'=")


# OID syntax.


@pytest.mark.parametrize(
    ("oid", "ok"),
    [
        ("1.2.840.113549.1.1.1", True),
        ("2.16.840.1.101.3.4.3.18", True),
        ("0.9.2342.19200300.100.1.25", True),
        ("3.1.2", False),
        ("1.40.1", False),
        ("1.2.03", False),
        ("1", False),
        ("1.2.a", False),
    ],
)
def test_oid_syntax(oid, ok):
    assert is_valid_oid(oid) is ok


def test_oid_lint_warns_and_can_be_disabled():
    doc = _alg_bom("RSA-2048", primitive="pke")
    doc["components"][0]["cryptoProperties"]["oid"] = "9.9.bad"
    result = validate_cbom_dict(doc)
    warnings = [i for i in result.issues if i.code == "CBOM-050"]
    assert len(warnings) == 1 and warnings[0].severity == "warning"
    assert result.valid  # warning only; the schema does not constrain OID syntax
    disabled = validate_cbom_dict(doc, check_oids=False)
    assert not [i for i in disabled.issues if i.code == "CBOM-050"]


def test_reports_state_scores_are_heuristics():
    md = format_assessment_markdown(assess_cbom_file(SAMPLES / "legacy-enterprise-cbom.json"))
    assert "not an audit opinion" in md
