"""Report formatters (Markdown, HTML, CSV, JSON) for assessments, diffs, and validation."""

from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

from .models import AssessmentReport, AssetFinding, DiffReport, ValidationResult

SCORE_DISCLAIMER = (
    "Readiness scores are heuristic indicators computed from per-asset classification weights. "
    "They are supporting information for review, not an audit opinion, certification, or "
    "compliance determination. The CNSA 2.0 score weights 'not-applicable' at 0.75 and "
    "'restricted' at 0.5; a restricted algorithm is acceptable only within its stated application."
)


def _score(value: float | None, suffix: str = "") -> str:
    return "Not assessed" if value is None else f"{value:.1f}{suffix}"


def csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection in a CSV cell.

    A cell whose first non-whitespace character is =, +, - or @, or that starts
    with a tab, carriage return or newline, is prefixed with a single quote so
    spreadsheet software treats it as text.
    """
    text = "" if value is None else str(value)
    if text[:1] in ("\t", "\r", "\n") or text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def cnsa2_label(finding: AssetFinding) -> str:
    """CNSA 2.0 status, including any application restriction."""
    if finding.cnsa2_application:
        return f"{finding.cnsa2_status} ({finding.cnsa2_application})"
    return finding.cnsa2_status


def format_assessment_json(report: AssessmentReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def format_assessment_csv(report: AssessmentReport) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "priority",
            "bom_ref",
            "name",
            "asset_type",
            "family",
            "quantum_status",
            "quantum_threat",
            "nist_status",
            "nist_deprecated_after",
            "nist_disallowed_after",
            "cnsa2_status",
            "cnsa2_deadline",
            "recommended_replacement",
            "controls",
            "citations",
            "locations",
            "notes",
            "sources",
        ]
    )
    for f in report.findings:
        controls = "; ".join(f"{c.framework} {c.control_id}" for c in f.controls)
        writer.writerow(
            [csv_safe(cell) for cell in [
                f.priority,
                f.bom_ref,
                f.name,
                f.asset_type,
                f.family,
                f.quantum_status,
                f.quantum_threat,
                f.nist_status,
                f.nist_deprecated_after or "",
                f.nist_disallowed_after or "",
                cnsa2_label(f),
                f.cnsa2_deadline or "",
                f.recommended_replacement,
                controls,
                "; ".join(f.citations),
                "; ".join(f.locations),
                "; ".join(f.notes),
                " | ".join(
                    f"{report.sources[c].get('title', c)} ({report.sources[c].get('url', '')})"
                    if c in report.sources else c
                    for c in f.citations
                ),
            ]
            ]
        )
    return buf.getvalue()


def format_assessment_markdown(report: AssessmentReport) -> str:
    lines: list[str] = [
        "# Post-Quantum Cryptography (PQC) Readiness Report",
        "",
        f"- **Source CBOM:** `{report.source_file}` (CycloneDX `{report.spec_version}`)",
        f"- **Generated (UTC):** {report.generated_at}",
        f"- **Ruleset Version:** `{report.ruleset_version}`",
        f"- **Overall PQC Readiness Score:** **{_score(report.readiness_score, ' / 100')}**",
        f"- **CNSA 2.0 Readiness Score:** **{_score(report.cnsa2_readiness_score, ' / 100')}**",
        f"- **Total Cryptographic Assets:** {report.total_assets}",
        f"- **Note:** {SCORE_DISCLAIMER}",
        "",
        "## Summary by Quantum Status",
        "",
        "| Status | Count |",
        "| --- | ---: |",
    ]
    for status in ("broken", "quantum-vulnerable", "grover-weakened", "hybrid", "quantum-safe", "review"):
        lines.append(f"| `{status}` | {report.status_counts.get(status, 0)} |")

    lines.extend(
        [
            "",
            "## Summary by Migration Priority",
            "",
            "| Priority | Meaning | Count |",
            "| --- | --- | ---: |",
            f"| **P0** | Immediate remediation (classically broken / disallowed / expired) | {report.priority_counts.get('P0', 0)} |",
            f"| **P1** | High priority (Shor-vulnerable public-key / TLS 1.2; HNDL exposure) | {report.priority_counts.get('P1', 0)} |",
            f"| **P2** | Medium priority (Grover-weakened symmetric / unclassified review) | {report.priority_counts.get('P2', 0)} |",
            f"| **P3** | Low priority (hybrid / transitional / CNSA 2.0 parameter upgrade) | {report.priority_counts.get('P3', 0)} |",
            f"| **P4** | Ready (quantum-safe approved algorithm) | {report.priority_counts.get('P4', 0)} |",
            "",
            "## Prioritized Findings",
            "",
            "| Priority | Asset | Type | Status | NIST status | CNSA 2.0 | Recommended Action | Controls |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )

    for f in report.findings:
        nist_col = f.nist_status
        if f.nist_disallowed_after and f.nist_disallowed_after not in nist_col:
            nist_col = f"{nist_col} (disallow: {f.nist_disallowed_after})"
        cnsa_col = cnsa2_label(f)
        if f.cnsa2_deadline:
            cnsa_col = f"{cnsa_col} ({f.cnsa2_deadline})"
        ctrls = ", ".join(f"{c.framework} {c.control_id}" for c in f.controls)
        note_suffix = f" — *{' '.join(f.notes)}*" if f.notes else ""
        lines.append(
            f"| **{f.priority}** | `{f.name}` | {f.asset_type} | `{f.quantum_status}` | "
            f"{nist_col} | {cnsa_col} | {f.recommended_replacement}{note_suffix} | {ctrls} |"
        )

    lines.append("")
    if report.sources:
        lines.extend(["## Sources", ""])
        for key, src in report.sources.items():
            lines.append(f"- [{key}] [{src.get('title', key)}]({src.get('url', '')})")
        lines.append("")
    return "\n".join(lines)


def format_assessment_html(report: AssessmentReport) -> str:
    badge_colors = {
        "P0": "#b91c1c",
        "P1": "#c2410c",
        "P2": "#a16207",
        "P3": "#1d4ed8",
        "P4": "#15803d",
    }
    sources_html = ""
    if report.sources:
        items = "".join(
            f"<li>[{html.escape(key)}] <a href=\"{html.escape(src.get('url', ''), quote=True)}\">"
            f"{html.escape(src.get('title', key))}</a></li>"
            for key, src in report.sources.items()
        )
        sources_html = f"<h2>Sources</h2>\n  <ul>{items}</ul>"

    rows_html: list[str] = []
    for f in report.findings:
        color = badge_colors.get(f.priority, "#374151")
        ctrls = ", ".join(f"{c.framework} {c.control_id}" for c in f.controls)
        notes = f"<br><small>{html.escape(' '.join(f.notes))}</small>" if f.notes else ""
        rows_html.append(
            "<tr>"
            f"<td><span class='badge' style='background:{color}'>{html.escape(f.priority)}</span></td>"
            f"<td><code>{html.escape(f.name)}</code><br><small>{html.escape(f.bom_ref)}</small></td>"
            f"<td>{html.escape(f.asset_type)}</td>"
            f"<td><code>{html.escape(f.quantum_status)}</code></td>"
            f"<td>{html.escape(f.nist_status)}</td>"
            f"<td>{html.escape(cnsa2_label(f))}"
            + (f"<br><small>{html.escape(f.cnsa2_deadline)}</small>" if f.cnsa2_deadline else "")
            + "</td>"
            f"<td>{html.escape(f.recommended_replacement)}{notes}</td>"
            f"<td><small>{html.escape(ctrls)}</small></td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PQC Readiness Report — {html.escape(report.source_file)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem; color: #111827; background: #f9fafb; }}
  h1, h2 {{ color: #0f172a; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
  .card {{ background: #ffffff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 1rem; }}
  .card .label {{ font-size: 0.85rem; color: #6b7280; }}
  .card .value {{ font-size: 1.6rem; font-weight: 700; margin-top: 0.25rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e5e7eb; }}
  th, td {{ padding: 0.65rem 0.75rem; border-bottom: 1px solid #e5e7eb; text-align: left; vertical-align: top; font-size: 0.9rem; }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .badge {{ color: #ffffff; padding: 0.15rem 0.45rem; border-radius: 4px; font-weight: 700; font-size: 0.8rem; }}
  code {{ background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 3px; }}
  small {{ color: #4b5563; }}
</style>
</head>
<body>
  <h1>Post-Quantum Cryptography (PQC) Readiness Report</h1>
  <p><strong>Source CBOM:</strong> <code>{html.escape(report.source_file)}</code> (CycloneDX <code>{html.escape(report.spec_version)}</code>) &middot; <strong>Generated:</strong> {html.escape(report.generated_at)} &middot; <strong>Ruleset:</strong> <code>{html.escape(report.ruleset_version)}</code></p>
  <div class="cards">
    <div class="card"><div class="label">PQC Readiness Score</div><div class="value">{_score(report.readiness_score, ' / 100')}</div></div>
    <div class="card"><div class="label">CNSA 2.0 Readiness</div><div class="value">{_score(report.cnsa2_readiness_score, ' / 100')}</div></div>
    <div class="card"><div class="label">Total Crypto Assets</div><div class="value">{report.total_assets}</div></div>
    <div class="card"><div class="label">P0 Immediate / P1 High</div><div class="value">{report.priority_counts.get('P0', 0)} / {report.priority_counts.get('P1', 0)}</div></div>
  </div>
  <p><small>{html.escape(SCORE_DISCLAIMER)}</small></p>
  <h2>Prioritized Findings</h2>
  <table>
    <thead>
      <tr>
        <th>Priority</th><th>Asset</th><th>Type</th><th>Status</th><th>NIST status</th><th>CNSA 2.0</th><th>Recommended Action</th><th>Controls</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows_html)}
    </tbody>
  </table>
  {sources_html}
</body>
</html>
"""


def format_diff_markdown(diff: DiffReport) -> str:
    delta = "not available" if diff.score_delta is None else f"{diff.score_delta:+.1f}"
    lines = [
        "# CBOM Post-Quantum Migration Diff",
        "",
        f"- **Baseline:** `{diff.baseline_file}` (Score: **{_score(diff.baseline_score)}**)",
        f"- **Target:** `{diff.target_file}` (Score: **{_score(diff.target_score)}**)",
        f"- **Readiness Delta:** **{delta}**",
        f"- **Added:** {len(diff.added_assets)} | **Removed:** {len(diff.removed_assets)} | **Changed:** {len(diff.changed_assets)}",
        f"- **Regressions:** {len(diff.regressions)} | **Improvements:** {len(diff.improvements)}",
        f"- **Note:** {SCORE_DISCLAIMER}",
        "",
    ]
    if diff.regressions:
        lines.append("## Regressions")
        lines.append("")
        for r in diff.regressions:
            lines.append(f"- **{r.priority}** `{r.name}` (`{r.quantum_status}`) — {r.recommended_replacement}")
        lines.append("")
    if diff.improvements:
        lines.append("## Improvements")
        lines.append("")
        for imp in diff.improvements:
            lines.append(f"- `{imp.name}` (`{imp.quantum_status}`, {imp.priority})")
        lines.append("")
    if diff.changed_assets:
        lines.append("## Changed Assets")
        lines.append("")
        lines.append("| Asset | Before | After |")
        lines.append("| --- | --- | --- |")
        for ch in diff.changed_assets:
            lines.append(
                f"| `{ch['name']}` | `{ch['before_status']}` ({ch['before_priority']}) | "
                f"`{ch['after_status']}` ({ch['after_priority']}) |"
            )
        lines.append("")
    return "\n".join(lines)


def format_validation_text(res: ValidationResult) -> str:
    status = "VALID" if res.valid else "INVALID"
    lines = [
        f"CBOM Validation: {status}",
        f"  File: {res.source_file}",
        f"  CycloneDX specVersion: {res.spec_version}",
        f"  Cryptographic assets: {res.crypto_asset_count}",
        f"  Issues: {len(res.issues)}",
    ]
    for issue in res.issues:
        lines.append(f"  - [{issue.severity.upper()}] {issue.code} at {issue.path}: {issue.message}")
    return "\n".join(lines) + "\n"
