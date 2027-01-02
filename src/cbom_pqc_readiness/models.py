"""Core data models for CBOM parsing, PQC assessment, validation, and diffing."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class ControlMapping:
    """Reference to an external GRC / security control framework item."""

    framework: str
    control_id: str
    summary: str


@dataclass(frozen=True)
class PqcRule:
    """Classification rule for a cryptographic algorithm, protocol, or key parameter set."""

    rule_id: str
    name: str
    family: str
    asset_category: str  # algorithm | protocol | certificate | key
    patterns: tuple[str, ...]
    quantum_status: str  # broken | quantum-vulnerable | grover-weakened | hybrid | quantum-safe | review
    quantum_threat: str  # classical | shor | grover | none | unknown
    priority: str  # P0 | P1 | P2 | P3 | P4
    nist_status: str
    nist_deprecated_after: str | None
    nist_disallowed_after: str | None
    cnsa2_status: str  # compliant | non-compliant | transitional | restricted | not-applicable
    cnsa2_deadline: str | None
    recommended_replacement: str
    rationale: str
    controls: tuple[ControlMapping, ...] = ()
    cnsa2_application: str | None = None
    citations: tuple[str, ...] = ()
    min_key_bits: int | None = None
    max_key_bits: int | None = None
    nist_transition: dict[str, Any] | None = None
    # Matched against every part of an algorithm name and its mode, before `patterns`.
    component_patterns: tuple[str, ...] = ()


@dataclass
class CryptoAsset:
    """Normalized cryptographic asset extracted from a CycloneDX 1.6+ CBOM."""

    bom_ref: str
    name: str
    asset_type: str  # algorithm | certificate | protocol | related-crypto-material
    primitive: str | None = None
    parameter_set: str | None = None
    key_bits: int | None = None
    curve: str | None = None
    algorithm_family: str | None = None
    mode: str | None = None
    protocol_type: str | None = None
    protocol_version: str | None = None
    cipher_suites: list[str] = field(default_factory=list)
    oid: str | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_not_after: str | None = None
    related_refs: list[str] = field(default_factory=list)
    locations: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class AssetFinding:
    """PQC readiness finding for a single cryptographic asset."""

    bom_ref: str
    name: str
    asset_type: str
    rule_id: str
    family: str
    quantum_status: str
    quantum_threat: str
    priority: str
    nist_status: str
    nist_deprecated_after: str | None
    nist_disallowed_after: str | None
    cnsa2_status: str
    cnsa2_deadline: str | None
    recommended_replacement: str
    rationale: str
    controls: list[ControlMapping] = field(default_factory=list)
    citations: list[str] = field(default_factory=list)
    key_bits: int | None = None
    locations: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    cnsa2_application: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "bom_ref": self.bom_ref,
            "name": self.name,
            "asset_type": self.asset_type,
            "rule_id": self.rule_id,
            "family": self.family,
            "quantum_status": self.quantum_status,
            "quantum_threat": self.quantum_threat,
            "priority": self.priority,
            "nist_status": self.nist_status,
            "nist_deprecated_after": self.nist_deprecated_after,
            "nist_disallowed_after": self.nist_disallowed_after,
            "cnsa2_status": self.cnsa2_status,
            "cnsa2_deadline": self.cnsa2_deadline,
            "cnsa2_application": self.cnsa2_application,
            "recommended_replacement": self.recommended_replacement,
            "rationale": self.rationale,
            "controls": [asdict(c) for c in self.controls],
            "citations": list(self.citations),
            "key_bits": self.key_bits,
            "locations": list(self.locations),
            "notes": list(self.notes),
        }


@dataclass
class AssessmentReport:
    """Aggregated PQC readiness report for a CBOM."""

    source_file: str
    spec_version: str
    bom_serial_number: str | None
    generated_at: str
    readiness_score: float | None  # None when the CBOM holds no cryptographic assets
    cnsa2_readiness_score: float | None
    total_assets: int
    status_counts: dict[str, int]
    priority_counts: dict[str, int]
    findings: list[AssetFinding]
    ruleset_version: str
    sources: dict[str, dict[str, str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_file": self.source_file,
            "spec_version": self.spec_version,
            "bom_serial_number": self.bom_serial_number,
            "generated_at": self.generated_at,
            "ruleset_version": self.ruleset_version,
            "sources": self.sources,
            "summary": {
                "total_assets": self.total_assets,
                "readiness_score": self.readiness_score,
                "cnsa2_readiness_score": self.cnsa2_readiness_score,
                "status_counts": self.status_counts,
                "priority_counts": self.priority_counts,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ValidationIssue:
    """Schema or semantic lint issue found in a CBOM."""

    severity: str  # error | warning | info
    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class ValidationResult:
    """Result of validating and linting a CycloneDX CBOM."""

    source_file: str
    valid: bool
    spec_version: str | None
    crypto_asset_count: int
    issues: list[ValidationIssue]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_file": self.source_file,
            "valid": self.valid,
            "spec_version": self.spec_version,
            "crypto_asset_count": self.crypto_asset_count,
            "error_count": sum(1 for i in self.issues if i.severity == "error"),
            "warning_count": sum(1 for i in self.issues if i.severity == "warning"),
            "info_count": sum(1 for i in self.issues if i.severity == "info"),
            "issues": [i.to_dict() for i in self.issues],
        }


@dataclass
class DiffReport:
    """Comparison between a baseline CBOM and a target CBOM."""

    baseline_file: str
    target_file: str
    baseline_score: float | None
    target_score: float | None
    score_delta: float | None
    added_assets: list[AssetFinding]
    removed_assets: list[AssetFinding]
    changed_assets: list[dict[str, Any]]
    regressions: list[AssetFinding]
    improvements: list[AssetFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_file": self.baseline_file,
            "target_file": self.target_file,
            "baseline_score": self.baseline_score,
            "target_score": self.target_score,
            "score_delta": self.score_delta,
            "added_count": len(self.added_assets),
            "removed_count": len(self.removed_assets),
            "changed_count": len(self.changed_assets),
            "regression_count": len(self.regressions),
            "improvement_count": len(self.improvements),
            "added_assets": [a.to_dict() for a in self.added_assets],
            "removed_assets": [a.to_dict() for a in self.removed_assets],
            "changed_assets": self.changed_assets,
            "regressions": [r.to_dict() for r in self.regressions],
            "improvements": [i.to_dict() for i in self.improvements],
        }
