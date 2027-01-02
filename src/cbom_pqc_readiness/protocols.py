"""Derive protocol deadlines from the cryptographic algorithms linked to a protocol."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .models import CryptoAsset


def protocol_transition(
    asset: CryptoAsset, by_ref: dict[str, CryptoAsset], ruleset: Any, now: datetime
) -> dict[str, Any]:
    from .transitions import assessment_day, evaluate

    day = assessment_day(now)
    visited = {asset.bom_ref}
    queue = list(asset.related_refs)
    entries = []
    incomplete = False
    while queue:
        ref = queue.pop(0)
        if ref in visited:
            continue
        visited.add(ref)
        target = by_ref.get(ref)
        if target is None:
            incomplete = True
            continue
        linked = ruleset.match(target, now)
        if linked is None:
            if not target.related_refs:
                incomplete = True
        elif not (linked.nist_transition or {}).get("protocol"):
            entries.append((target, linked))
        queue.extend(target.related_refs)

    deprecations: list[str] = []
    disallows: list[str] = []
    currently_deprecated = False
    disallowed_names: list[str] = []
    details: list[str] = []
    for target, linked in entries:
        meta = linked.nist_transition or {}
        if linked.quantum_status == "review" or meta.get("review"):
            incomplete = True
        status, _, _, disallowed = evaluate(linked, [target], now)
        details.append(f"{target.name}: {status}")
        if disallowed or (linked.quantum_status == "broken" and not meta):
            disallowed_names.append(target.name)
        if status.startswith("Legacy use"):
            continue
        if meta.get("initial") != "Disallowed" and not status.startswith("Legacy use"):
            if linked.nist_disallowed_after:
                disallows.append(linked.nist_disallowed_after)
            if linked.nist_deprecated_after:
                deprecations.append(linked.nist_deprecated_after)
            if status.startswith("Deprecated") or (
                meta.get("use") == "sha1" and meta.get("initial") == "Deprecated"
            ):
                currently_deprecated = True

    earliest_dis = min(disallows) if disallows else None
    earliest_dep = min(deprecations) if deprecations else None
    parts: list[str] = []
    if incomplete or not entries:
        parts.append(
            "Review required: some linked algorithms or parameters are unresolved"
            if entries
            else "Review required: cryptographic deadlines depend on linked algorithms"
        )
    if disallowed_names:
        parts.append(
            "Includes disallowed algorithm(s): " + ", ".join(dict.fromkeys(disallowed_names))
        )
    if currently_deprecated:
        parts.append("Includes deprecated algorithms")
    if earliest_dep and earliest_dep >= day:
        parts.append(f"deprecated after {earliest_dep}")
    if earliest_dis:
        parts.append(f"disallowed after {earliest_dis}")
    if not parts:
        parts.append("No NIST transition cutoff for the linked algorithms")
    joined = "; ".join(parts)
    return {
        "status": joined[0].upper() + joined[1:],
        "deprecated_after": earliest_dep,
        "disallowed_after": earliest_dis,
        "review": incomplete or not entries,
        "disallowed": bool(disallowed_names),
        "details": details,
    }
