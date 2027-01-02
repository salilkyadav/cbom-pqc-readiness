"""CycloneDX 1.6/1.7 CBOM parser and reference resolver."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .models import CryptoAsset

_KEY_SIZE_RE = re.compile(r"(?:^|[-_\s/])(512|768|1024|1536|2048|3072|4096|8192)(?:$|[^0-9])")


def load_cbom_json(path: str | Path) -> dict[str, Any]:
    """Load a CycloneDX JSON CBOM from disk."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError(f"CBOM root must be a JSON object: {path}")
    return raw


def _infer_key_bits(name: str, param_set: str | None, explicit_size: Any) -> int | None:
    if isinstance(explicit_size, int) and explicit_size > 0:
        return explicit_size
    # In SSH/OpenSSL signature names such as rsa-sha2-512 the number is the hash
    # output length, not the RSA modulus size.
    if re.search(r"rsa[-_ ]?sha", name or "", re.IGNORECASE):
        return None
    if param_set and str(param_set).isdigit():
        return int(param_set)
    match = _KEY_SIZE_RE.search(name or "")
    if match:
        return int(match.group(1))
    return None


def _extract_locations(component: dict[str, Any]) -> list[str]:
    locations: list[str] = []
    evidence = component.get("evidence") or {}
    occurrences = evidence.get("occurrences") or []
    for occ in occurrences:
        if isinstance(occ, dict):
            loc = occ.get("location")
            line = occ.get("line")
            if loc:
                locations.append(f"{loc}:{line}" if line is not None else str(loc))
    for prop in component.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") in {"cbom:location", "location"}:
            val = prop.get("value")
            if val and val not in locations:
                locations.append(str(val))
    return locations


def _walk_components(components: Any) -> Iterator[Any]:
    """Yield components and their nested components, in document order."""
    stack = list(reversed(components)) if isinstance(components, list) else []
    while stack:
        comp = stack.pop()
        yield comp
        nested = comp.get("components") if isinstance(comp, dict) else None
        if isinstance(nested, list):
            stack.extend(reversed(nested))


def parse_cbom(bom: dict[str, Any]) -> tuple[str, str | None, list[CryptoAsset]]:
    """Extract normalized CryptoAsset entries from a CycloneDX JSON object."""
    spec_version = str(bom.get("specVersion") or "unknown")
    serial_number = bom.get("serialNumber")
    components = list(_walk_components(bom.get("components")))

    assets: list[CryptoAsset] = []
    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            continue
        if comp.get("type") != "cryptographic-asset":
            continue
        cp = comp.get("cryptoProperties") or {}
        if not isinstance(cp, dict):
            cp = {}

        bom_ref = str(comp.get("bom-ref") or f"crypto-asset-{idx}")
        name = str(comp.get("name") or bom_ref)
        asset_type = str(cp.get("assetType") or "unknown")
        oid = cp.get("oid")

        alg = cp.get("algorithmProperties") or {}
        cert = cp.get("certificateProperties") or {}
        proto = cp.get("protocolProperties") or {}
        rcm = cp.get("relatedCryptoMaterialProperties") or {}

        primitive = alg.get("primitive")
        param_set = alg.get("parameterSetIdentifier")
        curve = alg.get("curve") or alg.get("ellipticCurve")
        algorithm_family = alg.get("algorithmFamily")
        mode = alg.get("mode")
        # classicalSecurityLevel is security bits (e.g. 112/128), not RSA modulus bits;
        # only use rcm.size as explicit key_bits.
        key_bits = _infer_key_bits(name, param_set, rcm.get("size"))

        related_refs: list[str] = []
        for ref_key in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
            if cert.get(ref_key):
                related_refs.append(str(cert[ref_key]))
        if rcm.get("algorithmRef"):
            related_refs.append(str(rcm["algorithmRef"]))

        cipher_suites: list[str] = []
        for cs in proto.get("cipherSuites") or []:
            if isinstance(cs, dict):
                if cs.get("name"):
                    cipher_suites.append(str(cs["name"]))
                for alg_ref in cs.get("algorithms") or []:
                    related_refs.append(str(alg_ref))
        for ref in proto.get("cryptoRefArray") or []:
            related_refs.append(str(ref))
        # CycloneDX 1.7 relatedCryptographicAssets on certificates, keys and protocols.
        for props in (cert, rcm, proto):
            for rel in props.get("relatedCryptographicAssets") or []:
                if isinstance(rel, dict) and rel.get("ref"):
                    related_refs.append(str(rel["ref"]))

        assets.append(
            CryptoAsset(
                bom_ref=bom_ref,
                name=name,
                asset_type=asset_type,
                primitive=str(primitive) if primitive is not None else None,
                parameter_set=str(param_set) if param_set is not None else None,
                key_bits=key_bits,
                curve=str(curve) if curve is not None else None,
                algorithm_family=str(algorithm_family) if algorithm_family is not None else None,
                mode=str(mode) if mode is not None else None,
                protocol_type=proto.get("type"),
                protocol_version=str(proto["version"]) if proto.get("version") is not None else None,
                cipher_suites=cipher_suites,
                oid=str(oid) if oid is not None else None,
                cert_subject=cert.get("subjectName"),
                cert_issuer=cert.get("issuerName"),
                cert_not_after=cert.get("notValidAfter"),
                related_refs=related_refs,
                locations=_extract_locations(comp),
                raw=comp,
            )
        )

    return spec_version, serial_number, assets
