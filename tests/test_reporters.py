"""Tests for Markdown, HTML, CSV, and JSON report rendering."""

import csv
import io
import json
from pathlib import Path

from cbom_pqc_readiness.assessor import assess_cbom_file
from cbom_pqc_readiness.differ import diff_cbom_files
from cbom_pqc_readiness.reporters import (
    format_assessment_csv,
    format_assessment_html,
    format_assessment_json,
    format_assessment_markdown,
    format_diff_markdown,
)

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_all_assessment_report_formats():
    report = assess_cbom_file(SAMPLES / "legacy-enterprise-cbom.json")

    md = format_assessment_markdown(report)
    assert "# Post-Quantum Cryptography (PQC) Readiness Report" in md
    assert "ISO/IEC 27001:2022 A.8.24" in md

    html_out = format_assessment_html(report)
    assert "<!DOCTYPE html>" in html_out
    assert "Prioritized Findings" in html_out

    csv_out = format_assessment_csv(report)
    rows = list(csv.reader(io.StringIO(csv_out)))
    assert rows[0][0] == "priority"
    assert len(rows) == report.total_assets + 1

    json_out = json.loads(format_assessment_json(report))
    assert json_out["summary"]["total_assets"] == report.total_assets


def test_diff_markdown_format():
    diff = diff_cbom_files(
        SAMPLES / "legacy-enterprise-cbom.json",
        SAMPLES / "hybrid-transition-cbom.json",
    )
    md = format_diff_markdown(diff)
    assert "# CBOM Post-Quantum Migration Diff" in md
    assert "## Improvements" in md
