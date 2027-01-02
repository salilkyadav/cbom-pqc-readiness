"""Rule loader and matching engine for PQC classification."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any

from .models import ControlMapping, CryptoAsset, PqcRule
from .transitions import evaluate, refine_rule

# SHA-1 inside these constructions is not a signature hash, so they keep their own rule.
_SHA1_OTHER_USE = re.compile(r"oaep|kdf|drbg|prng|diffie|(?<![a-z])(?:ec)?dh", re.IGNORECASE)
# SHA-1 inside the mask function of RSA-PSS is separate from the signature hash.
_MGF1_SHA1 = re.compile(r"mgf1?[-_ ]?sha[-_ ]?1(?![0-9])", re.IGNORECASE)
_SHA1 = re.compile(r"sha[-_ ]?1(?![0-9])", re.IGNORECASE)
_PRIORITY = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}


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
        self._components: list[tuple[PqcRule, list[re.Pattern[str]]]] = [
            (rule, [re.compile(pat, re.IGNORECASE) for pat in rule.component_patterns])
            for rule in rules
            if rule.component_patterns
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
                    component_patterns=tuple(item.get("component_patterns", [])),
                )
            )

        return cls(
            version=str(raw.get("version", "unknown")),
            last_verified=str(raw.get("last_verified", "unknown")),
            sources=dict(raw.get("sources", {})),
            rules=rules,
        )

    def match(self, asset: CryptoAsset, now: datetime | None = None) -> PqcRule | None:
        """Return the PqcRule for a CryptoAsset, or None if unmatched.

        When a name holds a weak part, the more urgent of the weak rule and the normal rule
        is returned, so a legacy use of the weak part cannot hide a worse finding.
        """
        normal = self._match_patterns(asset)
        weak = self._match_weak_component(asset)
        if weak is None or normal is None:
            return weak or normal
        when = now or datetime.now(timezone.utc)

        def urgency(rule: PqcRule) -> int:
            return _PRIORITY.get(evaluate(rule, [asset], when)[1], 99)

        return normal if urgency(normal) < urgency(weak) else weak

    def _match_patterns(self, asset: CryptoAsset) -> PqcRule | None:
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

    def _match_weak_component(self, asset: CryptoAsset) -> PqcRule | None:
        """Match a broken hash, cipher or mode inside a combined algorithm name.

        One weak part decides the result, so `RSA-2048-SHA1` is classified by SHA-1 and
        `AES-256` with mode `ecb` by ECB. Only algorithm assets are checked, because names of
        certificates and keys often contain host names.
        """
        if asset.asset_type not in {"algorithm", "unknown"}:
            return None
        parts = (asset.name, asset.algorithm_family, asset.parameter_set, asset.mode)
        return self._weak_part(" ".join(part for part in parts if part))

    def weak_cipher_suite(self, name: str) -> PqcRule | None:
        """Return the rule for a broken cipher or MD5 in a cipher suite name."""
        return self._weak_part(_SHA1.sub(" ", name))

    def _weak_part(self, text: str) -> PqcRule | None:
        text = _MGF1_SHA1.sub(" ", text)
        if _SHA1_OTHER_USE.search(text):
            text = _SHA1.sub(" ", text)
        for rule, patterns in self._components:
            if any(pat.search(text) for pat in patterns):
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
