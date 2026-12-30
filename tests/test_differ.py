"""Tests for CBOM migration diff and regression detection."""

from pathlib import Path

from cbom_pqc_readiness.differ import diff_cbom_files

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_diff_legacy_to_hybrid_shows_improvement():
    diff = diff_cbom_files(
        SAMPLES / "legacy-enterprise-cbom.json",
        SAMPLES / "hybrid-transition-cbom.json",
    )
    assert diff.score_delta > 0
    assert len(diff.improvements) >= 3
    assert len(diff.regressions) == 0


def test_diff_hybrid_to_legacy_flags_regressions():
    diff = diff_cbom_files(
        SAMPLES / "hybrid-transition-cbom.json",
        SAMPLES / "legacy-enterprise-cbom.json",
    )
    assert diff.score_delta < 0
    assert len(diff.regressions) >= 3
