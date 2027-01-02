"""Command-line interface for cbom-pqc-readiness."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .assessor import PRIORITY_ORDER, assess_cbom_file
from .differ import diff_cbom_files
from .reporters import (
    format_assessment_csv,
    format_assessment_html,
    format_assessment_json,
    format_assessment_markdown,
    format_diff_markdown,
    format_validation_text,
)
from .rules import RuleSet
from .scanner import DEFAULT_MAX_FILE_BYTES, scan_directory
from .validator import validate_cbom_file


def _write_output(text: str, output_path: str | None) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _cmd_assess(args: argparse.Namespace) -> int:
    ruleset = RuleSet.load(args.rules) if args.rules else RuleSet.load()
    report = assess_cbom_file(args.cbom, ruleset=ruleset)

    fmt = args.format
    if fmt == "markdown":
        rendered = format_assessment_markdown(report)
    elif fmt == "html":
        rendered = format_assessment_html(report)
    elif fmt == "csv":
        rendered = format_assessment_csv(report)
    else:
        rendered = format_assessment_json(report)

    _write_output(rendered, args.output)

    if args.fail_on:
        threshold = PRIORITY_ORDER[args.fail_on]
        if not report.findings and not args.allow_empty:
            sys.stderr.write(
                "Gate failed: the CBOM contains no cryptographic assets, so nothing was assessed. "
                "Use --allow-empty if this is expected.\n"
            )
            return 2
        if any(PRIORITY_ORDER.get(f.priority, 99) <= threshold for f in report.findings):
            return 2
        unknown = sum(1 for f in report.findings if f.rule_id == "PQC-REVIEW-UNKNOWN")
        if unknown:
            sys.stderr.write(
                f"Warning: {unknown} unclassified asset(s) need manual review and did not trip the gate.\n"
            )
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.max_file_bytes < 1:
        raise ValueError("--max-file-bytes must be a positive integer.")
    bom = scan_directory(args.path, max_file_bytes=args.max_file_bytes)
    rendered = json.dumps(bom, indent=2) + "\n"
    _write_output(rendered, args.output)
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    result = validate_cbom_file(args.cbom, check_oids=not args.no_oid_check)
    if args.format == "json":
        rendered = json.dumps(result.to_dict(), indent=2) + "\n"
    else:
        rendered = format_validation_text(result)
    _write_output(rendered, args.output)
    return 0 if result.valid else 1


def _cmd_diff(args: argparse.Namespace) -> int:
    ruleset = RuleSet.load(args.rules) if args.rules else RuleSet.load()
    diff = diff_cbom_files(args.baseline, args.target, ruleset=ruleset)
    if args.format == "json":
        rendered = json.dumps(diff.to_dict(), indent=2) + "\n"
    else:
        rendered = format_diff_markdown(diff)
    _write_output(rendered, args.output)
    if args.fail_on_regression:
        if diff.target_score is None and not args.allow_empty:
            sys.stderr.write(
                "Gate failed: the target CBOM contains no cryptographic assets, so nothing was "
                "assessed. Use --allow-empty if this is expected.\n"
            )
            return 2
        if diff.regressions:
            return 2
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    ruleset = RuleSet.load(args.rules) if args.rules else RuleSet.load()
    if args.format == "json":
        payload = {
            "version": ruleset.version,
            "last_verified": ruleset.last_verified,
            "sources": ruleset.sources,
            "rule_count": len(ruleset.rules),
            "rules": [
                {
                    "rule_id": r.rule_id,
                    "name": r.name,
                    "family": r.family,
                    "quantum_status": r.quantum_status,
                    "priority": r.priority,
                    "nist_status": r.nist_status,
                    "cnsa2_status": r.cnsa2_status,
                    "citations": list(r.citations),
                }
                for r in ruleset.rules
            ],
        }
        _write_output(json.dumps(payload, indent=2) + "\n", args.output)
    else:
        lines = [
            f"Ruleset version: {ruleset.version} (verified {ruleset.last_verified})",
            f"Total rules: {len(ruleset.rules)}",
            "",
            "| Rule ID | Algorithm / Protocol | Status | Priority | CNSA 2.0 | Citations |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for r in ruleset.rules:
            lines.append(
                f"| `{r.rule_id}` | {r.name} | `{r.quantum_status}` | **{r.priority}** | "
                f"`{r.cnsa2_status}` | {', '.join(r.citations)} |"
            )
        lines.append("")
        _write_output("\n".join(lines), args.output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cbom-pqc",
        description="Offline CycloneDX CBOM to Post-Quantum Cryptography (PQC) readiness toolkit.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_assess = sub.add_parser("assess", help="Assess a CycloneDX CBOM for post-quantum readiness.")
    p_assess.add_argument("cbom", help="Path to CycloneDX 1.6/1.7 JSON CBOM.")
    p_assess.add_argument(
        "-f",
        "--format",
        choices=("markdown", "html", "csv", "json"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    p_assess.add_argument("-o", "--output", help="Write report to a file instead of stdout.")
    p_assess.add_argument("--rules", help="Path to a custom JSON rules file.")
    p_assess.add_argument(
        "--fail-on",
        choices=("P0", "P1", "P2", "P3"),
        help="Exit with code 2 if any finding meets or exceeds this priority (for CI gates).",
    )
    p_assess.add_argument(
        "--allow-empty",
        action="store_true",
        help="Do not fail the gate when the CBOM contains no cryptographic assets.",
    )
    p_assess.set_defaults(func=_cmd_assess)

    p_scan = sub.add_parser(
        "scan",
        help="Generate a CycloneDX 1.6 CBOM by scanning a local directory offline (never scans live hosts).",
    )
    p_scan.add_argument("path", help="Local directory to scan offline.")
    p_scan.add_argument("-o", "--output", help="Write generated CBOM JSON to a file instead of stdout.")
    p_scan.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Skip files larger than this many bytes (default: {DEFAULT_MAX_FILE_BYTES}).",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_val = sub.add_parser("validate", help="Validate and lint a CycloneDX 1.6/1.7 CBOM.")
    p_val.add_argument("cbom", help="Path to CycloneDX JSON CBOM.")
    p_val.add_argument(
        "-f",
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    p_val.add_argument("-o", "--output", help="Write validation output to a file.")
    p_val.add_argument(
        "--no-oid-check",
        action="store_true",
        help="Skip the optional OID syntax lint (CBOM-050).",
    )
    p_val.set_defaults(func=_cmd_validate)

    p_diff = sub.add_parser("diff", help="Diff two CBOMs to track PQC migration progress and regressions.")
    p_diff.add_argument("baseline", help="Baseline CycloneDX CBOM JSON.")
    p_diff.add_argument("target", help="Target CycloneDX CBOM JSON.")
    p_diff.add_argument(
        "-f",
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    p_diff.add_argument("-o", "--output", help="Write diff report to a file.")
    p_diff.add_argument("--rules", help="Path to a custom JSON rules file.")
    p_diff.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if any PQC regression is introduced.",
    )
    p_diff.add_argument(
        "--allow-empty",
        action="store_true",
        help="Do not fail the gate when the target CBOM contains no cryptographic assets.",
    )
    p_diff.set_defaults(func=_cmd_diff)

    p_rules = sub.add_parser("rules", help="List built-in PQC classification rules and citations.")
    p_rules.add_argument(
        "-f",
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    p_rules.add_argument("-o", "--output", help="Write rules summary to a file.")
    p_rules.add_argument("--rules", help="Path to a custom JSON rules file.")
    p_rules.set_defaults(func=_cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"cbom-pqc: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"cbom-pqc: {exc}", file=sys.stderr)
        return 1
