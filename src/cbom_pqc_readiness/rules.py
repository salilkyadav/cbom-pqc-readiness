"""Rule loader and matching engine for PQC classification."""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

from .models import ControlMapping, CryptoAsset, PqcRule
from .transitions import refine_rule


class RuleSet:
    """Collection of PQC classification rules and reference citations."""

    def __init__(
        self,
        version: str,
        last_verified: str,
        sources: dict[str, dict[str, str]],
        rules: list[PqcRule],
    ) -> None:
        self.version = version
        self.last_verified = last_verified
        self.sources = sources
        self.rules = rules
        self.by_id = {rule.rule_id: rule for rule in rules}
        self._compiled: list[tuple[PqcRule, list[re.Pattern[str]]]] = [
            (rule, [re.compile(pat, re.IGNORECASE) for pat in rule.patterns])
            for rule in rules
        ]

    @classmethod
    def load(cls, path: str | Path | None = None) -> RuleSet:
        if path is None:
            data_file = resources.files("cbom_pqc_readiness.data").joinpath("pqc_rules.json")
            raw = json.loads(data_file.read_text(encoding="utf-8"))
        else:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RuleSet:
        default_controls: dict[str, list[ControlMapping]] = {}
        for group, items in raw.get("default_controls", {}).items():
            default_controls[group] = [
                ControlMapping(
                    framework=item["framework"],
                    control_id=item["control_id"],
                    summary=item["summary"],
                )
                for item in items
            ]

        rules: list[PqcRule] = []
        for item in raw.get("rules", []):
            controls: list[ControlMapping] = []
            seen: set[tuple[str, str]] = set()
            for grp in item.get("control_groups", []):
                for ctrl in default_controls.get(grp, []):
                    key = (ctrl.framework, ctrl.control_id)
                    if key not in seen:
                        seen.add(key)
                        controls.append(ctrl)
            for extra in item.get("controls", []):
                key = (extra["framework"], extra["control_id"])
                if key not in seen:
                    seen.add(key)
                    controls.append(
                        ControlMapping(
                            framework=extra["framework"],
                            control_id=extra["control_id"],
                            summary=extra["summary"],
                        )
                    )

            rules.append(
                PqcRule(
                    rule_id=item["rule_id"],
                    name=item["name"],
                    family=item["family"],
                    asset_category=item.get("asset_category", "algorithm"),
                    patterns=tuple(item.get("patterns", [])),
                    quantum_status=item["quantum_status"],
                    quantum_threat=item["quantum_threat"],
                    priority=item["priority"],
                    nist_status=item["nist_status"],
                    nist_deprecated_after=item.get("nist_deprecated_after"),
                    nist_disallowed_after=item.get("nist_disallowed_after"),
                    cnsa2_status=item.get("cnsa2_status", "not-applicable"),
                    cnsa2_deadline=item.get("cnsa2_deadline"),
                    recommended_replacement=item["recommended_replacement"],
                    rationale=item["rationale"],
                    controls=tuple(controls),
                    citations=tuple(item.get("citations", [])),
                    cnsa2_application=item.get("cnsa2_application"),
                    min_key_bits=item.get("min_key_bits"),
                    max_key_bits=item.get("max_key_bits"),
                    nist_transition=item.get("nist_transition"),
                )
            )

        return cls(
            version=str(raw.get("version", "unknown")),
            last_verified=str(raw.get("last_verified", "unknown")),
            sources=dict(raw.get("sources", {})),
            rules=rules,
        )

    def match(self, asset: CryptoAsset) -> PqcRule | None:
        """Return the best matching PqcRule for a CryptoAsset, or None if unmatched."""
        candidates = self._candidate_strings(asset)

        # Prefer category-specific rules first (e.g., protocol rules for protocols).
        ordered = sorted(
            self._compiled,
            key=lambda pair: (
                0 if pair[0].asset_category == asset.asset_type else 1,
                0 if (pair[0].min_key_bits is not None or pair[0].max_key_bits is not None) else 1,
            ),
        )

        for rule, patterns in ordered:
            if not self._key_bits_match(rule, asset.key_bits):
                continue
            for cand in candidates:
                for pat in patterns:
                    if pat.search(cand):
                        if rule.nist_transition:
                            return refine_rule(rule, asset, self.by_id)
                        return rule
        return None

    @staticmethod
    def _key_bits_match(rule: PqcRule, key_bits: int | None) -> bool:
        if rule.min_key_bits is None and rule.max_key_bits is None:
            return True
        if key_bits is None:
            # If key size is unknown, do not match rules restricted strictly to small/broken keys.
            return not (rule.max_key_bits is not None and rule.max_key_bits < 2048)
        if rule.min_key_bits is not None and key_bits < rule.min_key_bits:
            return False
        return not (rule.max_key_bits is not None and key_bits > rule.max_key_bits)

    @staticmethod
    def _candidate_strings(asset: CryptoAsset) -> list[str]:
        parts: list[str] = []
        if asset.asset_type == "protocol" and asset.protocol_type:
            if asset.protocol_version:
                parts.append(f"{asset.protocol_type} {asset.protocol_version}")
                parts.append(f"{asset.protocol_type}-{asset.protocol_version}")
            parts.append(asset.protocol_type)
        if asset.name:
            parts.append(asset.name)
        if asset.curve:
            parts.append(asset.curve)
        if asset.algorithm_family:
            parts.append(asset.algorithm_family)
        if asset.parameter_set and asset.name:
            parts.append(f"{asset.name}-{asset.parameter_set}")
        if asset.primitive:
            parts.append(asset.primitive)
        return [p.strip() for p in parts if p and p.strip()]
