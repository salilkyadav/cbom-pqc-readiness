"""End-to-end CLI tests."""

import json
from pathlib import Path

from cbom_pqc_readiness.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_cli_assess_fail_on_gate(tmp_path: Path):
    out = tmp_path / "report.json"
    code = main(["assess", str(SAMPLES / "legacy-enterprise-cbom.json"), "-f", "json", "-o", str(out), "--fail-on", "P0"])
    assert code == 2
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["priority_counts"]["P0"] >= 1


def test_cli_assess_cnsa2_passes_gate(tmp_path: Path):
    out = tmp_path / "cnsa2.md"
    code = main(["assess", str(SAMPLES / "cnsa2-ready-cbom.json"), "-o", str(out), "--fail-on", "P1"])
    assert code == 0
    assert "100.0 / 100" in out.read_text(encoding="utf-8")


def test_cli_validate_and_rules_and_scan(tmp_path: Path):
    assert main(["validate", str(SAMPLES / "cnsa2-ready-cbom.json")]) == 0

    rules_out = tmp_path / "rules.json"
    assert main(["rules", "-f", "json", "-o", str(rules_out)]) == 0
    rules_data = json.loads(rules_out.read_text(encoding="utf-8"))
    assert rules_data["rule_count"] >= 20

    scanned = tmp_path / "scanned.json"
    assert main(["scan", str(SAMPLES / "sample-project"), "-o", str(scanned)]) == 0
    assert main(["validate", str(scanned)]) == 0


def test_cli_diff_fail_on_regression(tmp_path: Path):
    out = tmp_path / "diff.md"
    code = main(
        [
            "diff",
            str(SAMPLES / "hybrid-transition-cbom.json"),
            str(SAMPLES / "legacy-enterprise-cbom.json"),
            "-o",
            str(out),
            "--fail-on-regression",
        ]
    )
    assert code == 2
    assert "## Regressions" in out.read_text(encoding="utf-8")
