"""Post-Quantum Cryptography readiness assessment and scoring engine."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import AssessmentReport, AssetFinding, ControlMapping, CryptoAsset
from .parser import load_cbom_json, parse_cbom
from .protocols import protocol_transition
from .rules import RuleSet
from .transitions import evaluate

PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}

# Weighted readiness contribution per asset (0.0 to 1.0)
STATUS_WEIGHTS = {
    "quantum-safe": 1.0,
    "hybrid": 0.85,
    "grover-weakened": 0.65,
    "review": 0.40,
    "quantum-vulnerable": 0.15,
    "broken": 0.0,
}

CNSA2_WEIGHTS = {
    "compliant": 1.0,
    "transitional": 0.5,
    "not-applicable": 0.75,
    "restricted": 0.5,
    "non-compliant": 0.0,
}


CERTIFICATE_SIGNATURE_REPLACEMENT = (
    "Replace the certificate signature with a post-quantum signature algorithm: "
    "ML-DSA-65 (NIST) or ML-DSA-87 (CNSA 2.0, FIPS 204), or SLH-DSA (FIPS 205). "
    "ML-KEM is a key-encapsulation mechanism for key establishment and does not replace a certificate signature."
)


def _certificate_replacement(replacement: str) -> str:
    """Certificates are signed objects, so never recommend a KEM in place of the signature."""
    if "ML-KEM" in replacement and "signature" in replacement.lower():
        return CERTIFICATE_SIGNATURE_REPLACEMENT
    if replacement.startswith("ML-KEM"):
        return CERTIFICATE_SIGNATURE_REPLACEMENT
    return replacement


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _resolve_linked_algorithm(
    asset: CryptoAsset,
    by_ref: dict[str, CryptoAsset],
    ruleset: RuleSet,
    resolved: list[CryptoAsset] | None = None,
    now: datetime | None = None,
) -> tuple[Any, list[str]]:
    """For certificates/keys without a direct match, inspect referenced algorithms/keys."""
    notes: list[str] = []
    visited: set[str] = {asset.bom_ref}
    queue = list(asset.related_refs)
    matched_rules: list[tuple[int, str, int, Any, CryptoAsset]] = []

    while queue:
        ref = queue.pop(0)
        if ref in visited or ref not in by_ref:
            continue
        visited.add(ref)
        target = by_ref[ref]
        rule = ruleset.match(target, now)
        if rule is not None:
            matched_rules.append((
                PRIORITY_ORDER.get(rule.priority, 99),
                rule.nist_disallowed_after or "9999-12-31",
                len(matched_rules),
                rule,
                target,
            ))
        queue.extend(target.related_refs)

    if not matched_rules:
        return None, notes

    # Pick the highest-risk (lowest priority number) linked algorithm, then the earliest cutoff.
    matched_rules.sort(key=lambda item: item[:3])
    worst_rule, target = matched_rules[0][3:]
    target_name = target.name
    if resolved is not None:
        resolved.append(target)
    notes.append(f"Classification inherited from linked cryptographic asset '{target_name}'.")
    return worst_rule, notes


def assess_cbom_dict(
    bom: dict[str, Any],
    source_file: str = "<memory>",
    ruleset: RuleSet | None = None,
    now: datetime | None = None,
) -> AssessmentReport:
    """Assess a CycloneDX CBOM dictionary and return an AssessmentReport."""
    rs = ruleset or RuleSet.load()
    current_time = now or datetime.now(timezone.utc)
    spec_version, serial_number, assets = parse_cbom(bom)
    by_ref = {a.bom_ref: a for a in assets}

    findings: list[AssetFinding] = []
    for asset in assets:
        notes: list[str] = []
        rule = rs.match(asset, current_time)

        resolved: list[CryptoAsset] = []
        if rule is None and asset.related_refs:
            rule, link_notes = _resolve_linked_algorithm(
                asset, by_ref, rs, resolved, current_time
            )
            notes.extend(link_notes)

        # Certificate expiration check
        cert_expired = False
        if asset.asset_type == "certificate" and asset.cert_not_after:
            exp_dt = _parse_iso_dt(asset.cert_not_after)
            if exp_dt is not None and exp_dt < current_time:
                cert_expired = True
                notes.append(f"Certificate expired on {asset.cert_not_after}.")

        # Check TLS 1.3 cipher suites or linked KEMs for PQC presence
        if (
            rule is not None
            and rule.rule_id == "PQC-PROTO-TLS-13"
            and asset.related_refs
        ):
            linked_statuses = []
            for ref in asset.related_refs:
                if ref in by_ref:
                    linked_rule = rs.match(by_ref[ref], current_time)
                    if linked_rule:
                        linked_statuses.append(linked_rule.quantum_status)
            if "quantum-safe" in linked_statuses and "quantum-vulnerable" not in linked_statuses and "hybrid" not in linked_statuses:
                notes.append("Linked cryptographic references indicate PQC algorithm support.")
            elif "hybrid" in linked_statuses:
                notes.append("Linked cryptographic references include hybrid PQC key exchange.")

        tls13_status = None
        if (
            rule is not None
            and rule.rule_id == "PQC-PROTO-TLS-13"
            and asset.related_refs
        ):
            linked_rules = []
            for ref in asset.related_refs:
                if ref in by_ref:
                    linked_rule = rs.match(by_ref[ref], current_time)
                    if linked_rule:
                        linked_rules.append(linked_rule)
            linked_statuses = [lr.quantum_status for lr in linked_rules]
            has_pqc_kem = any(
                lr.rule_id.startswith("PQC-SAFE-MLKEM") or lr.rule_id == "PQC-HYB-KEM"
                for lr in linked_rules
            )
            if has_pqc_kem and "quantum-vulnerable" not in linked_statuses:
                tls13_status = "hybrid"

        if rule is not None and asset.asset_type == "certificate":
            replacement = _certificate_replacement(rule.recommended_replacement)
        else:
            replacement = rule.recommended_replacement if rule is not None else ""

        if rule is not None:
            priority = "P0" if cert_expired else rule.priority
            status = "broken" if cert_expired and rule.quantum_status != "broken" else rule.quantum_status
            if tls13_status and not cert_expired:
                status = tls13_status
            nist_status = rule.nist_status
            deprecated_after = rule.nist_deprecated_after
            disallowed_after = rule.nist_disallowed_after
            if rule.nist_transition:
                if rule.nist_transition.get("protocol"):
                    derived = protocol_transition(asset, by_ref, rs, current_time)
                    nist_status = derived["status"]
                    deprecated_after = derived["deprecated_after"]
                    disallowed_after = derived["disallowed_after"]
                    if rule.rule_id == "PQC-PROTO-TLS-12":
                        nist_status += "; Federal TLS 1.3 deadline: 2030-01-02"
                    if derived["details"]:
                        notes.append(
                            "Cryptographic deadlines derived from linked algorithms: "
                            + "; ".join(derived["details"]) + "."
                        )
                    if derived["review"] and not cert_expired:
                        status = "review"
                    if derived["disallowed"]:
                        priority = "P0"
                    if not asset.related_refs:
                        notes.append("No linked algorithms were provided; review the protocol configuration.")
                else:
                    nist_status, transition_priority, transition_notes, _ = evaluate(
                        rule, [asset, *resolved], current_time
                    )
                    notes.extend(transition_notes)
                    if not cert_expired:
                        priority = transition_priority

            findings.append(
                AssetFinding(
                    bom_ref=asset.bom_ref,
                    name=asset.name,
                    asset_type=asset.asset_type,
                    rule_id=rule.rule_id,
                    family=rule.family,
                    quantum_status=status,
                    quantum_threat=rule.quantum_threat,
                    priority=priority,
                    nist_status=nist_status,
                    nist_deprecated_after=deprecated_after,
                    nist_disallowed_after=disallowed_after,
                    cnsa2_status=rule.cnsa2_status,
                    cnsa2_deadline=rule.cnsa2_deadline,
                    recommended_replacement=replacement,
                    rationale=rule.rationale,
                    controls=list(rule.controls),
                    citations=list(rule.citations),
                    cnsa2_application=rule.cnsa2_application,
                    key_bits=asset.key_bits,
                    locations=list(asset.locations),
                    notes=notes,
                )
            )
        else:
            findings.append(
                AssetFinding(
                    bom_ref=asset.bom_ref,
                    name=asset.name,
                    asset_type=asset.asset_type,
                    rule_id="PQC-REVIEW-UNKNOWN",
                    family="Unclassified",
                    quantum_status="review",
                    quantum_threat="unknown",
                    priority="P2",
                    nist_status="Manual review required",
                    nist_deprecated_after=None,
                    nist_disallowed_after=None,
                    cnsa2_status="non-compliant",
                    cnsa2_deadline="Verify against NSA CNSA 2.0",
                    recommended_replacement="Verify algorithm family, parameter set, and FIPS/CNSA 2.0 approval status",
                    rationale="Asset did not match a built-in classification rule; inspect CBOM cryptoProperties.",
                    controls=[
                        ControlMapping(
                            framework="ISO/IEC 27001:2022",
                            control_id="A.8.24",
                            summary="Inventory and review cryptographic assets against approved policy.",
                        ),
                        ControlMapping(
                            framework="NIST SP 800-53 Rev. 5",
                            control_id="SC-13",
                            summary="Confirm cryptographic mechanisms meet applicable standards.",
                        ),
                    ],
                    citations=(
                        ["NIST-CRYPTO-TRANSITIONS"]
                        if "NIST-CRYPTO-TRANSITIONS" in rs.sources
                        else ["NIST-IR-8547"]
                    ),
                    key_bits=asset.key_bits,
                    locations=list(asset.locations),
                    notes=notes,
                )
            )

    # A broken suite decides the result, even when the protocol itself was not recognised.
    suites = {a.bom_ref: a.cipher_suites for a in assets if a.cipher_suites}
    for finding in findings:
        weak_suites = [cs for cs in suites.get(finding.bom_ref, []) if rs.weak_cipher_suite(cs)]
        if weak_suites:
            finding.priority = "P0"
            finding.quantum_status = "broken"
            finding.notes.append("Broken cipher suites are enabled: " + ", ".join(weak_suites) + ".")

    findings.sort(key=lambda f: (PRIORITY_ORDER.get(f.priority, 99), f.name.lower(), f.bom_ref))

    status_counts: dict[str, int] = {
        "broken": 0,
        "quantum-vulnerable": 0,
        "grover-weakened": 0,
        "hybrid": 0,
        "quantum-safe": 0,
        "review": 0,
    }
    priority_counts: dict[str, int] = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for f in findings:
        status_counts[f.quantum_status] = status_counts.get(f.quantum_status, 0) + 1
        priority_counts[f.priority] = priority_counts.get(f.priority, 0) + 1

    if findings:
        readiness = round(
            100.0 * sum(STATUS_WEIGHTS.get(f.quantum_status, 0.0) for f in findings) / len(findings),
            1,
        )
        cnsa2_readiness = round(
            100.0 * sum(CNSA2_WEIGHTS.get(f.cnsa2_status, 0.0) for f in findings) / len(findings),
            1,
        )
    else:
        # Nothing was assessed, which is not evidence of readiness.
        readiness = None
        cnsa2_readiness = None

    return AssessmentReport(
        source_file=str(source_file),
        spec_version=spec_version,
        bom_serial_number=serial_number,
        generated_at=current_time.isoformat(),
        readiness_score=readiness,
        cnsa2_readiness_score=cnsa2_readiness,
        total_assets=len(findings),
        status_counts=status_counts,
        priority_counts=priority_counts,
        findings=findings,
        ruleset_version=rs.version,
        sources={
            key: value
            for key, value in rs.sources.items()
            if any(key in f.citations for f in findings)
        },
    )


def assess_cbom_file(
    path: str | Path,
    ruleset: RuleSet | None = None,
    now: datetime | None = None,
) -> AssessmentReport:
    """Load and assess a CycloneDX CBOM JSON file."""
    bom = load_cbom_json(path)
    return assess_cbom_dict(bom, source_file=str(path), ruleset=ruleset, now=now)
