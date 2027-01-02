"""Diff engine for comparing baseline and target CBOM PQC readiness."""

from __future__ import annotations

from pathlib import Path

from .assessor import PRIORITY_ORDER, assess_cbom_file
from .models import AssessmentReport, AssetFinding, DiffReport
from .rules import RuleSet


def _finding_key(finding: AssetFinding) -> str:
    return finding.bom_ref or f"{finding.asset_type}:{finding.name}"


def diff_reports(baseline: AssessmentReport, target: AssessmentReport) -> DiffReport:
    """Compare two AssessmentReport instances and highlight regressions and improvements."""
    base_map = {_finding_key(f): f for f in baseline.findings}
    targ_map = {_finding_key(f): f for f in target.findings}

    added: list[AssetFinding] = []
    removed: list[AssetFinding] = []
    changed: list[dict[str, object]] = []
    regressions: list[AssetFinding] = []
    improvements: list[AssetFinding] = []

    for key, tf in targ_map.items():
        if key not in base_map:
            added.append(tf)
            if tf.quantum_status in {"broken", "quantum-vulnerable"}:
                regressions.append(tf)
            elif tf.quantum_status in {"quantum-safe", "hybrid"}:
                improvements.append(tf)
        else:
            bf = base_map[key]
            if (
                bf.quantum_status != tf.quantum_status
                or bf.priority != tf.priority
                or bf.rule_id != tf.rule_id
            ):
                changed.append(
                    {
                        "bom_ref": tf.bom_ref,
                        "name": tf.name,
                        "before_status": bf.quantum_status,
                        "after_status": tf.quantum_status,
                        "before_priority": bf.priority,
                        "after_priority": tf.priority,
                    }
                )
                if PRIORITY_ORDER.get(tf.priority, 99) < PRIORITY_ORDER.get(bf.priority, 99):
                    regressions.append(tf)
                elif PRIORITY_ORDER.get(tf.priority, 99) > PRIORITY_ORDER.get(bf.priority, 99):
                    improvements.append(tf)

    for key, bf in base_map.items():
        if key not in targ_map:
            removed.append(bf)
            if bf.quantum_status in {"broken", "quantum-vulnerable"}:
                improvements.append(bf)

    delta: float | None = None
    if baseline.readiness_score is not None and target.readiness_score is not None:
        delta = round(target.readiness_score - baseline.readiness_score, 1)

    return DiffReport(
        baseline_file=baseline.source_file,
        target_file=target.source_file,
        baseline_score=baseline.readiness_score,
        target_score=target.readiness_score,
        score_delta=delta,
        added_assets=added,
        removed_assets=removed,
        changed_assets=changed,
        regressions=regressions,
        improvements=improvements,
    )


def diff_cbom_files(
    baseline_path: str | Path,
    target_path: str | Path,
    ruleset: RuleSet | None = None,
) -> DiffReport:
    """Assess and diff two CBOM JSON files."""
    rs = ruleset or RuleSet.load()
    base_report = assess_cbom_file(baseline_path, ruleset=rs)
    targ_report = assess_cbom_file(target_path, ruleset=rs)
    return diff_reports(base_report, targ_report)
