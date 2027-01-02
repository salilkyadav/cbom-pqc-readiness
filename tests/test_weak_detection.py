"""Regression tests for weak algorithms, modes, protocol versions and empty CBOMs."""

from __future__ import annotations

import json
import time

import pytest

from cbom_pqc_readiness.assessor import assess_cbom_dict
from cbom_pqc_readiness.cli import main
from cbom_pqc_readiness.differ import diff_reports
from cbom_pqc_readiness.reporters import (
    format_assessment_html,
    format_assessment_markdown,
    format_diff_markdown,
)
from cbom_pqc_readiness.scanner import scan_directory, tls_versions_on_line


def _bom(*names, asset_type="algorithm", **alg):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": f"ref-{i}",
                "name": name,
                "cryptoProperties": {"assetType": asset_type, "algorithmProperties": alg},
            }
            for i, name in enumerate(names)
        ],
    }


def _one(name, **kw):
    return assess_cbom_dict(_bom(name, **kw)).findings[0]


@pytest.mark.parametrize(
    ("name", "rule_id"),
    [
        ("3DES-CBC", "PQC-BRK-DES-RC4"),
        ("DES-CBC", "PQC-BRK-DES-RC4"),
        ("DES_CBC", "PQC-BRK-DES-RC4"),
        ("DES3", "PQC-BRK-DES-RC4"),
        ("3DES-168", "PQC-BRK-DES-RC4"),
        ("DES-EDE3-CBC", "PQC-BRK-DES-RC4"),
        ("DESede/CBC/PKCS5Padding", "PQC-BRK-DES-RC4"),
        ("TDES", "PQC-BRK-DES-RC4"),
        ("TripleDES", "PQC-BRK-DES-RC4"),
        ("RC4-128", "PQC-BRK-DES-RC4"),
        ("RC4_128", "PQC-BRK-DES-RC4"),
        ("ARC4", "PQC-BRK-DES-RC4"),
        ("RC2-CBC", "PQC-BRK-DES-RC4"),
        ("BF-CBC", "PQC-BRK-DES-RC4"),
        ("DESedeWrap", "PQC-BRK-DES-RC4"),
        ("RC4HMAC", "PQC-BRK-DES-RC4"),
        ("pbeWithSHAAnd128BitRC4", "PQC-BRK-DES-RC4"),
        ("MD4", "PQC-BRK-MD5"),
        ("RSA-MD5", "PQC-BRK-MD5"),
        ("RSA-2048-MD5", "PQC-BRK-MD5"),
        ("MD5-RSA", "PQC-BRK-MD5"),
        ("HmacMD5", "PQC-BRK-MD5"),
        ("PBEWithMD5AndDES", "PQC-BRK-MD5"),
        ("SHA1-RSA", "PQC-BRK-SHA1"),
        ("RSA-SHA1", "PQC-BRK-SHA1"),
        ("RSA-2048-SHA1", "PQC-BRK-SHA1"),
        ("ECDSA-P256-SHA1", "PQC-BRK-SHA1"),
        ("SHA1withECDSA", "PQC-BRK-SHA1"),
        ("HmacSHA1", "PQC-BRK-SHA1"),
        ("SHA", "PQC-BRK-SHA1"),
        ("SHAwithRSA", "PQC-BRK-SHA1"),
        ("RSASSA-PSS-SHA1-MGF1", "PQC-BRK-SHA1"),
        ("AES256SHA1", "PQC-BRK-SHA1"),
        ("AES-256-ECB", "PQC-BRK-AES-ECB"),
        ("AES-128-ECB", "PQC-BRK-AES-ECB"),
        ("aes_256_ecb", "PQC-BRK-AES-ECB"),
        ("AES/ECB/PKCS5Padding", "PQC-BRK-AES-ECB"),
        ("ECB/AES-256", "PQC-BRK-AES-ECB"),
    ],
)
def test_weak_part_of_a_name_is_p0(name, rule_id):
    finding = _one(name)
    assert (finding.rule_id, finding.priority, finding.quantum_status) == (rule_id, "P0", "broken")
    assert finding.cnsa2_status == "non-compliant"


@pytest.mark.parametrize(
    "name",
    [
        "AES-256-GCM", "AES-256-CBC", "AES-256", "AES-128-GCM", "SHA-256", "SHA-384", "SHA-512",
        "SHA3-256", "SHAKE128", "HMAC-SHA-256", "sha256WithRSAEncryption", "rsa-sha2-512",
        "RSA-2048", "RSA-OAEP", "RSA-OAEP-SHA1", "ECDSA-P256-SHA256", "Ed25519", "ECDH-P256",
        "ChaCha20-Poly1305", "ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s", "SHA-512/256",
        "ecdsa-with-SHA256", "diffie-hellman-group14-sha256", "X25519MLKEM768",
        "diffie-hellman-group14-sha1", "HKDF-SHA1", "SHA1PRNG", "RSA-PSS-SHA256-MGF1-SHA1", "Hash_DRBG-SHA-1", "TLS1-PRF",
    ],
)
def test_other_names_do_not_match_weak_parts(name):
    assert not _one(name).rule_id.startswith(("PQC-BRK-MD5", "PQC-BRK-SHA1", "PQC-BRK-DES", "PQC-BRK-AES"))


def test_ecb_in_mode_field():
    assert _one("AES-256", mode="ecb").rule_id == "PQC-BRK-AES-ECB"
    assert _one("AES-256", mode="gcm").rule_id == "PQC-SAFE-AES-256"
    decrypt = _one("AES-256", mode="ecb", cryptoFunctions=["decrypt"])
    assert decrypt.priority == "P3"
    assert decrypt.nist_status.startswith("Legacy use")


@pytest.mark.parametrize("asset_type", ["certificate", "related-crypto-material"])
def test_host_names_are_not_treated_as_algorithms(asset_type):
    finding = _one("X.509 Certificate (sha1-test.md5.example.com)", asset_type=asset_type)
    assert finding.rule_id == "PQC-REVIEW-UNKNOWN"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("ssl_protocols TLSv1;", ["1.0"]),
        ("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;", ["1.0", "1.1", "1.2"]),
        ("ssl_protocols SSLv3 TLSv1.3;", ["SSLv3", "1.3"]),
        ("ssl_ciphers TLSv1+HIGH:!aNULL;", []),
        ("SSLProtocol -all +TLSv1.2 +TLSv1.3", ["1.2", "1.3"]),
        ("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", ["1.2", "1.3"]),
        ("SSLProtocol all -SSLv3", ["1.0", "1.1", "1.2", "1.3"]),
        ("SSLProtocol all -TLSv1 -TLSv1.1", ["SSLv3", "1.2", "1.3"]),
        ("SSLProtocol all -all +TLSv1.2", ["1.2"]),
        ("bind :443 ssl crt a.pem ciphers HIGH:TLSv1:!aNULL", []),
        ("include /etc/ssl/TLSv1-off.conf;", []),
        ('ssl-conf-cmd = ("MinProtocol" => "TLSv1", "CipherString" => "HIGH")', ["1.0"]),
        ("ssl-default-bind-options no-sslv3 no-tlsv10", []),
        ("bind :443 ssl crt a.pem force-tlsv10", ["1.0"]),
        ("ssl-default-bind-options ssl-min-ver TLSv1.2", ["1.2"]),
    ],
)
def test_tls_versions_on_line(line, expected):
    assert tls_versions_on_line(line) == expected


def _run(tmp_path, bom, *extra):
    path = tmp_path / "bom.json"
    path.write_text(json.dumps(bom), encoding="utf-8")
    return main(["assess", str(path), "-o", str(tmp_path / "out.md"), *extra])


def test_scanned_tls10_server_fails_the_gate(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "nginx.conf").write_text("server {\n  ssl_protocols TLSv1;\n}\n", encoding="utf-8")
    bom = scan_directory(site)
    finding = assess_cbom_dict(bom).findings[0]
    assert (finding.name, finding.priority) == ("TLS 1.0", "P0")
    assert _run(tmp_path, bom, "--fail-on", "P0") == 2


def test_scanner_reports_ecb(tmp_path):
    (tmp_path / "a.py").write_text('c = AES.new(k, AES.MODE_ECB)\n', encoding="utf-8")
    (tmp_path / "b.c").write_text("EVP_EncryptInit_ex(c, EVP_aes_256_ecb(), 0, k, 0);\n", encoding="utf-8")
    names = {c["name"] for c in scan_directory(tmp_path)["components"]}
    assert {"AES-ECB", "AES-256-ECB"} <= names


def test_empty_cbom_is_not_assessed(tmp_path, capsys):
    empty = _bom()
    report = assess_cbom_dict(empty)
    assert report.readiness_score is None and report.cnsa2_readiness_score is None
    assert "Not assessed" in format_assessment_markdown(report)
    assert "Not assessed" in format_assessment_html(report)
    assert _run(tmp_path, empty) == 0
    assert _run(tmp_path, empty, "--fail-on", "P0") == 2
    assert "nothing was assessed" in capsys.readouterr().err
    assert _run(tmp_path, empty, "--fail-on", "P0", "--allow-empty") == 0


def test_diff_with_empty_target(tmp_path):
    base, target = tmp_path / "base.json", tmp_path / "target.json"
    base.write_text(json.dumps(_bom("RSA-2048")), encoding="utf-8")
    target.write_text(json.dumps(_bom()), encoding="utf-8")
    args = ["diff", str(base), str(target), "-o", str(tmp_path / "d.md"), "--fail-on-regression"]
    assert main(args) == 2
    assert main([*args, "--allow-empty"]) == 0
    diff = diff_reports(assess_cbom_dict(_bom("RSA-2048")), assess_cbom_dict(_bom()))
    assert diff.score_delta is None
    assert "not available" in format_diff_markdown(diff)


def test_unclassified_assets_warn(tmp_path, capsys):
    assert _run(tmp_path, _bom("Mystery-Cipher"), "--fail-on", "P1") == 0
    assert "need manual review" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("name", "priority"), [("RSA-512-SHA1", "P0"), ("ECDSA-P256-SHA1", "P1"), ("RSA-2048-SHA1", "P1")]
)
def test_legacy_hash_use_does_not_hide_the_key_finding(name, priority):
    assert _one(name, cryptoFunctions=["verify"]).priority == priority


def test_rsaes_is_not_read_as_aes():
    finding = _one("RSA-2048", algorithmFamily="RSAES-OAEP", mode="ecb")
    assert finding.rule_id == "PQC-VULN-RSA" or finding.family == "RSA"


def test_long_names_are_classified_quickly():
    start = time.perf_counter()
    _one("aes" * 80_000)
    assert time.perf_counter() - start < 5


def _protocol(name, version=None, suites=()):
    props = {"type": "tls", "cipherSuites": [{"name": s} for s in suites]}
    if version:
        props["version"] = version
    bom = _bom(name, asset_type="protocol")
    bom["components"][0]["cryptoProperties"] = {"assetType": "protocol", "protocolProperties": props}
    return assess_cbom_dict(bom).findings[0]


@pytest.mark.parametrize("name", ["TLSv1_2", "TLSv1_3", "TLS-1-3", "TLS 1.3"])
def test_modern_tls_names_are_not_legacy(name):
    assert _protocol(name).priority != "P0"


@pytest.mark.parametrize(("name", "version"), [("TLSv1", None), ("TLS", "1"), ("SSL 3.0", None), ("TLS", "1.0"), ("TLS v1.0", None)])
def test_legacy_tls_names_are_p0(name, version):
    assert _protocol(name, version).priority == "P0"


def test_broken_cipher_suite_name_is_p0():
    finding = _protocol("TLS 1.2", "1.2", ["TLS_RSA_WITH_RC4_128_MD5"])
    assert finding.priority == "P0" and "RC4" in " ".join(finding.notes)
    assert _protocol("TLS 1.3", "1.3", ["TLS_AES_256_GCM_SHA384"]).priority != "P0"


@pytest.mark.parametrize(("name", "version"), [("TLS", None), ("TLS", "v1.2"), ("IKEv2", None)])
def test_broken_cipher_suite_on_unrecognised_protocol(name, version):
    assert _protocol(name, version, ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]).priority == "P0"


def test_cipher_directive_check_is_fast():
    start = time.perf_counter()
    assert tls_versions_on_line("cipher" * 100_000) == []
    assert time.perf_counter() - start < 5


def test_nested_components_are_assessed():
    bom = _bom()
    bom["components"] = [{"type": "library", "name": "lib", "components": _bom("RC4")["components"]}]
    assert assess_cbom_dict(bom).priority_counts["P0"] == 1


def test_missing_asset_type_is_still_checked():
    bom = _bom("3DES-CBC")
    bom["components"][0]["cryptoProperties"] = {}
    assert assess_cbom_dict(bom).findings[0].priority == "P0"


def test_apache_line_continuation(tmp_path):
    (tmp_path / "httpd.conf").write_text(
        "SSLProtocol all \\\n  -SSLv3 -TLSv1 -TLSv1.1\nSSLProxyProtocol TLSv1\n", encoding="utf-8"
    )
    comps = {c["name"]: c for c in scan_directory(tmp_path)["components"]}
    assert set(comps) == {"TLS 1.2", "TLS 1.3", "TLS 1.0"}
    assert comps["TLS 1.0"]["evidence"]["occurrences"][0]["line"] == 3


def test_key_file_name_is_not_a_protocol(tmp_path):
    (tmp_path / "tls1_server.key").write_text("-----BEGIN PRIVATE KEY-----\n", encoding="utf-8")
    assert assess_cbom_dict(scan_directory(tmp_path)).findings[0].priority != "P0"
