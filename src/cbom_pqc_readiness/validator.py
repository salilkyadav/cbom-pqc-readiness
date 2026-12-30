"""Validator/linter for CycloneDX 1.6 and 1.7 CBOMs.

Runs full JSON Schema validation against the vendored official CycloneDX
schemas, CBOM-specific semantic lint checks, and an optional OID syntax check.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .jsonschema_lite import SchemaError, validate_against_cyclonedx_schema
from .models import ValidationIssue, ValidationResult
from .parser import load_cbom_json

SUPPORTED_SPEC_VERSIONS = {"1.6", "1.7"}
VALID_ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}
VALID_PRIMITIVES = {
    "drbg",
    "mac",
    "block-cipher",
    "stream-cipher",
    "signature",
    "hash",
    "pke",
    "xof",
    "kdf",
    "key-agree",
    "kem",
    "ae",
    "combiner",
    "other",
    "unknown",
}
# CycloneDX 1.7 added the key-wrap primitive and additional protocol types.
PRIMITIVES_1_7 = VALID_PRIMITIVES | {"key-wrap"}
VALID_PROTOCOL_TYPES = {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}
PROTOCOL_TYPES_1_7 = VALID_PROTOCOL_TYPES | {
    "dtls",
    "quic",
    "eap-aka",
    "eap-aka-prime",
    "prins",
    "5g-aka",
}
MAX_SCHEMA_ERRORS = 100

# OID syntax (ITU-T X.660 / ISO/IEC 9834-1): dot-separated decimal arcs, at least two
# arcs, no leading zeros, first arc 0-2, and if the first arc is 0 or 1 the second
# arc is at most 39.
OID_RE = re.compile(r"^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))+$")

SENSITIVE_RCM_TYPES = {
    "private-key",
    "secret-key",
    "password",
    "credential",
    "token",
    "seed",
    "shared-secret",
}


def _parse_dt(val: str | None) -> datetime | None:
    if not val:
        return None
    text = val.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def is_valid_oid(value: str) -> bool:
    """Return True if value uses the dotted-decimal OID syntax of ITU-T X.660."""
    if not OID_RE.match(value):
        return False
    arcs = [int(a) for a in value.split(".")]
    if arcs[0] > 2:
        return False
    return not (arcs[0] < 2 and arcs[1] > 39)


def _schema_issues(bom: dict[str, Any], spec_version: Any) -> list[ValidationIssue]:
    if spec_version not in SUPPORTED_SPEC_VERSIONS:
        return []
    try:
        errors = validate_against_cyclonedx_schema(bom, str(spec_version))
    except SchemaError as exc:  # pragma: no cover - vendored schemas are static
        return [
            ValidationIssue(
                severity="error",
                code="CDX-SCHEMA",
                path="$",
                message=f"Could not run JSON Schema validation: {exc}",
            )
        ]
    issues = [
        ValidationIssue(
            severity="error",
            code="CDX-SCHEMA",
            path="$" + "".join(
                f"[{part}]" if part.isdigit() else f".{part.replace('~1', '/').replace('~0', '~')}"
                for part in path.split("/")[1:]
            )
            if path.startswith("/")
            else path,
            message=f"CycloneDX {spec_version} JSON Schema: {message}",
        )
        for path, message in errors[:MAX_SCHEMA_ERRORS]
    ]
    if len(errors) > MAX_SCHEMA_ERRORS:
        issues.append(
            ValidationIssue(
                severity="error",
                code="CDX-SCHEMA",
                path="$",
                message=f"{len(errors) - MAX_SCHEMA_ERRORS} further JSON Schema violations omitted.",
            )
        )
    return issues


def _oid_issues(bom: dict[str, Any]) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    components = bom.get("components")
    if not isinstance(components, list):
        return issues
    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            continue
        cp = comp.get("cryptoProperties")
        if isinstance(cp, dict) and isinstance(cp.get("oid"), str) and not is_valid_oid(cp["oid"]):
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="CBOM-050",
                    path=f"$.components[{idx}].cryptoProperties.oid",
                    message=(
                        f"OID {cp['oid']!r} does not use dotted-decimal OID syntax "
                        "(ITU-T X.660). The CycloneDX schema does not constrain OID syntax."
                    ),
                )
            )
    return issues


def validate_cbom_dict(
    bom: dict[str, Any],
    source_file: str = "<memory>",
    now: datetime | None = None,
    check_oids: bool = True,
) -> ValidationResult:
    """Validate against the official CycloneDX JSON Schema and run CBOM semantic lint checks."""
    issues: list[ValidationIssue] = []
    issues.extend(_schema_issues(bom, bom.get("specVersion")))
    if check_oids:
        issues.extend(_oid_issues(bom))
    current_time = now or datetime.now(timezone.utc)

    if bom.get("bomFormat") != "CycloneDX":
        issues.append(
            ValidationIssue(
                severity="error",
                code="CDX-001",
                path="$.bomFormat",
                message=f"Expected bomFormat 'CycloneDX', got {bom.get('bomFormat')!r}.",
            )
        )

    spec_version = bom.get("specVersion")
    if spec_version not in SUPPORTED_SPEC_VERSIONS:
        issues.append(
            ValidationIssue(
                severity="error",
                code="CDX-002",
                path="$.specVersion",
                message=(
                    f"CBOM requires CycloneDX specVersion 1.6 or 1.7; got {spec_version!r}."
                ),
            )
        )

    if "version" not in bom or not isinstance(bom.get("version"), int) or bom["version"] < 1:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="CDX-003",
                path="$.version",
                message="BOM 'version' should be a positive integer (e.g., 1).",
            )
        )

    components = bom.get("components")
    if not isinstance(components, list):
        issues.append(
            ValidationIssue(
                severity="error",
                code="CDX-004",
                path="$.components",
                message="'components' must be a JSON array.",
            )
        )
        return ValidationResult(
            source_file=source_file,
            valid=False,
            spec_version=str(spec_version) if spec_version is not None else None,
            crypto_asset_count=0,
            issues=issues,
        )

    all_refs: set[str] = set()
    duplicate_refs: set[str] = set()
    for idx, comp in enumerate(components):
        if isinstance(comp, dict) and comp.get("bom-ref"):
            ref = str(comp["bom-ref"])
            if ref in all_refs:
                duplicate_refs.add(ref)
                issues.append(
                    ValidationIssue(
                        severity="error",
                        code="CDX-005",
                        path=f"$.components[{idx}].bom-ref",
                        message=f"Duplicate bom-ref '{ref}'.",
                    )
                )
            all_refs.add(ref)

    crypto_count = 0
    for idx, comp in enumerate(components):
        if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
            continue
        crypto_count += 1
        cpath = f"$.components[{idx}]"

        if not comp.get("name"):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="CBOM-001",
                    path=f"{cpath}.name",
                    message="Cryptographic asset is missing required 'name'.",
                )
            )
        if not comp.get("bom-ref"):
            issues.append(
                ValidationIssue(
                    severity="warning",
                    code="CBOM-002",
                    path=f"{cpath}.bom-ref",
                    message="Cryptographic asset should define a stable 'bom-ref' for cross-referencing.",
                )
            )

        cp = comp.get("cryptoProperties")
        if not isinstance(cp, dict):
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="CBOM-003",
                    path=f"{cpath}.cryptoProperties",
                    message="Component of type 'cryptographic-asset' must include 'cryptoProperties'.",
                )
            )
            continue

        asset_type = cp.get("assetType")
        if asset_type not in VALID_ASSET_TYPES:
            issues.append(
                ValidationIssue(
                    severity="error",
                    code="CBOM-004",
                    path=f"{cpath}.cryptoProperties.assetType",
                    message=f"Invalid or missing assetType {asset_type!r}; expected one of {sorted(VALID_ASSET_TYPES)}.",
                )
            )
            continue

        if asset_type == "algorithm":
            alg = cp.get("algorithmProperties")
            if not isinstance(alg, dict):
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="CBOM-010",
                        path=f"{cpath}.cryptoProperties.algorithmProperties",
                        message="Algorithm asset is missing 'algorithmProperties'.",
                    )
                )
            else:
                prim = alg.get("primitive")
                allowed_primitives = PRIMITIVES_1_7 if spec_version == "1.7" else VALID_PRIMITIVES
                if prim and prim not in allowed_primitives:
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="CBOM-011",
                            path=f"{cpath}.cryptoProperties.algorithmProperties.primitive",
                            message=f"Unknown algorithm primitive {prim!r}.",
                        )
                    )
                if not alg.get("parameterSetIdentifier") and not alg.get("curve"):
                    issues.append(
                        ValidationIssue(
                            severity="info",
                            code="CBOM-012",
                            path=f"{cpath}.cryptoProperties.algorithmProperties",
                            message="Consider populating 'parameterSetIdentifier' or 'curve' for precise PQC assessment.",
                        )
                    )

        elif asset_type == "certificate":
            cert = cp.get("certificateProperties")
            if not isinstance(cert, dict):
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="CBOM-020",
                        path=f"{cpath}.cryptoProperties.certificateProperties",
                        message="Certificate asset is missing 'certificateProperties'.",
                    )
                )
            else:
                for ref_field in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                    ref_val = cert.get(ref_field)
                    if ref_val and str(ref_val) not in all_refs:
                        issues.append(
                            ValidationIssue(
                                severity="error",
                                code="CBOM-021",
                                path=f"{cpath}.cryptoProperties.certificateProperties.{ref_field}",
                                message=f"Dangling reference '{ref_val}' does not match any component bom-ref.",
                            )
                        )
                exp = _parse_dt(cert.get("notValidAfter"))
                if exp is not None and exp < current_time:
                    issues.append(
                        ValidationIssue(
                            severity="warning",
                            code="CBOM-022",
                            path=f"{cpath}.cryptoProperties.certificateProperties.notValidAfter",
                            message=f"Certificate '{comp.get('name')}' expired on {cert.get('notValidAfter')}.",
                        )
                    )

        elif asset_type == "protocol":
            proto = cp.get("protocolProperties")
            if not isinstance(proto, dict):
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="CBOM-030",
                        path=f"{cpath}.cryptoProperties.protocolProperties",
                        message="Protocol asset is missing 'protocolProperties'.",
                    )
                )
            else:
                ptype = proto.get("type")
                allowed_protocols = PROTOCOL_TYPES_1_7 if spec_version == "1.7" else VALID_PROTOCOL_TYPES
                if ptype and ptype not in allowed_protocols:
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="CBOM-031",
                            path=f"{cpath}.cryptoProperties.protocolProperties.type",
                            message=f"Invalid protocol type {ptype!r}.",
                        )
                    )
                for cs_idx, cs in enumerate(proto.get("cipherSuites") or []):
                    if isinstance(cs, dict):
                        for alg_ref in cs.get("algorithms") or []:
                            if str(alg_ref) not in all_refs:
                                issues.append(
                                    ValidationIssue(
                                        severity="error",
                                        code="CBOM-032",
                                        path=f"{cpath}.cryptoProperties.protocolProperties.cipherSuites[{cs_idx}]",
                                        message=f"Dangling cipher suite algorithm reference '{alg_ref}'.",
                                    )
                                )

        elif asset_type == "related-crypto-material":
            rcm = cp.get("relatedCryptoMaterialProperties")
            if not isinstance(rcm, dict):
                issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="CBOM-040",
                        path=f"{cpath}.cryptoProperties.relatedCryptoMaterialProperties",
                        message="Related crypto material asset is missing 'relatedCryptoMaterialProperties'.",
                    )
                )
            else:
                for rel in rcm.get("relatedCryptographicAssets") or []:
                    if isinstance(rel, dict) and rel.get("ref") and str(rel["ref"]) not in all_refs:
                        issues.append(
                            ValidationIssue(
                                severity="error",
                                code="CBOM-041",
                                path=f"{cpath}.cryptoProperties.relatedCryptoMaterialProperties.relatedCryptographicAssets",
                                message=f"Dangling related cryptographic asset reference '{rel['ref']}'.",
                            )
                        )
                if rcm.get("algorithmRef") and str(rcm["algorithmRef"]) not in all_refs:
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="CBOM-041",
                            path=f"{cpath}.cryptoProperties.relatedCryptoMaterialProperties.algorithmRef",
                            message=f"Dangling algorithmRef '{rcm['algorithmRef']}'.",
                        )
                    )
                if rcm.get("type") in SENSITIVE_RCM_TYPES and rcm.get("value"):
                    issues.append(
                        ValidationIssue(
                            severity="error",
                            code="CBOM-042",
                            path=f"{cpath}.cryptoProperties.relatedCryptoMaterialProperties.value",
                            message=(
                                f"Sensitive material ({rcm.get('type')}) contains a populated 'value' field. "
                                "Never store raw secrets or private keys in a CBOM."
                            ),
                        )
                    )

    if crypto_count == 0:
        issues.append(
            ValidationIssue(
                severity="warning",
                code="CBOM-000",
                path="$.components",
                message="BOM contains zero components with type 'cryptographic-asset'.",
            )
        )

    valid = not any(i.severity == "error" for i in issues)
    return ValidationResult(
        source_file=source_file,
        valid=valid,
        spec_version=str(spec_version) if spec_version is not None else None,
        crypto_asset_count=crypto_count,
        issues=issues,
    )


def validate_cbom_file(
    path: str | Path,
    now: datetime | None = None,
    check_oids: bool = True,
) -> ValidationResult:
    """Load and validate a CycloneDX CBOM JSON file."""
    bom = load_cbom_json(path)
    return validate_cbom_dict(bom, source_file=str(path), now=now, check_oids=check_oids)
