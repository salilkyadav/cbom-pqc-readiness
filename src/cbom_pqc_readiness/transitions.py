"""Parameter- and use-specific classification for NIST cryptographic transitions."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .models import CryptoAsset, PqcRule

# Canonical curve -> (category, aliases)
_CURVES: dict[str, tuple[str, tuple[str, ...]]] = {}


def _add(name: str, category: str, *aliases: str) -> None:
    _CURVES[name] = (category, (name.lower(), *aliases))


_add("P-192", "weak", "p192", "secp192r1", "prime192v1", "1.2.840.10045.3.1.1")
_add("P-224", "small", "p224", "secp224r1", "nistp224", "1.3.132.0.33")
_add("P-256", "small", "p256", "secp256r1", "prime256v1", "nistp256", "1.2.840.10045.3.1.7")
_add("P-384", "large", "p384", "secp384r1", "nistp384", "1.3.132.0.34")
_add("P-521", "large", "p521", "secp521r1", "nistp521", "1.3.132.0.35")
for _n, _suffix, _cat in (
    ("163", "k1", "weak"), ("233", "k1", "small"), ("283", "k1", "small"),
    ("409", "k1", "binary"), ("571", "k1", "binary"),
):
    _add(f"K-{_n}", _cat, f"k{_n}", f"sect{_n}{_suffix}")
for _n, _suffix, _cat in (
    ("163", "r2", "weak"), ("233", "r1", "small"), ("283", "r1", "small"),
    ("409", "r1", "binary"), ("571", "r1", "binary"),
):
    _add(f"B-{_n}", _cat, f"b{_n}", f"sect{_n}{_suffix}")
_add("Ed25519", "ed_small", "edwards25519")
_add("Ed448", "ed_large", "edwards448")
_add("X25519", "x_small", "curve25519")
_add("X448", "x_large", "curve448")
_add("secp256k1", "review")

_ALIAS: dict[str, str] = {
    alias: name for name, (_, aliases) in _CURVES.items() for alias in aliases
}
_CURVE_RE = re.compile(
    r"(?<![a-z0-9.])(" + "|".join(
        re.escape(a) for a in sorted(_ALIAS, key=len, reverse=True)
    ) + r")(?:ph(?![a-z0-9]))?(?![a-z0-9]|\.[0-9])",
    re.IGNORECASE,
)
_OTHER_CURVE_RE = re.compile(
    r"(?<![a-z0-9])(?:brainpool\w*|secp\d+[kr]\d|sect\d+[kr]\d)(?![a-z0-9])",
    re.IGNORECASE,
)


def _curves_in(text: str) -> set[str]:
    found = {_ALIAS[m.group(1).lower()] for m in _CURVE_RE.finditer(text)}
    remaining = _CURVE_RE.sub(" ", text)
    for m in _OTHER_CURVE_RE.finditer(remaining):
        found.add("?" + m.group(0).lower())
    return found


def detect_curves(asset: CryptoAsset) -> set[str]:
    found: set[str] = set()
    if asset.curve:
        explicit = asset.curve.strip()
        matches = _curves_in(explicit)
        if matches:
            found.update(matches)
        elif explicit.lower() not in {"unknown", "other"}:
            found.add("?" + explicit.lower())
    for text in (asset.name, asset.parameter_set, asset.algorithm_family):
        if text:
            found.update(_curves_in(str(text)))
    if not found and asset.parameter_set and asset.parameter_set.strip() in {
        "192", "224", "256", "384", "521"
    }:
        found.add("P-" + asset.parameter_set.strip())
    return found


def _single_category(asset: CryptoAsset) -> str:
    curves = detect_curves(asset)
    if len(curves) != 1:
        return "review"
    name = next(iter(curves))
    return _CURVES[name][0] if name in _CURVES else "review"


def _identity(asset: CryptoAsset) -> str:
    return " ".join(
        str(v) for v in (asset.name, asset.algorithm_family, asset.parameter_set) if v
    ).lower()


def _is_elliptic_agreement(text: str) -> bool:
    return bool(re.search(r"ec[-_ ]?dh|ec[-_ ]?mqv|elliptic", text))


def _strip_hashes(text: str) -> str:
    return re.sub(r"sha(?:-?3)?[-_ ]?\d+(?:/\d+)?|md5", " ", text)


def _explicit_key_size(asset: CryptoAsset) -> int | None:
    cp = asset.raw.get("cryptoProperties") if isinstance(asset.raw, dict) else None
    if not isinstance(cp, dict):
        return None
    rcm = cp.get("relatedCryptoMaterialProperties") or {}
    if isinstance(rcm, dict):
        size = rcm.get("size")
        if isinstance(size, int) and not isinstance(size, bool) and size > 0:
            return size
    return None


def _dh_category(asset: CryptoAsset) -> str:
    extra: list[str] = []
    raw = asset.raw if isinstance(asset.raw, dict) else {}
    props = raw.get("properties") or []
    if isinstance(props, list):
        for prop in props:
            if isinstance(prop, dict) and prop.get("name") == "cbom:domain-parameters":
                extra.append(str(prop.get("value", "")))
    text = _strip_hashes((_identity(asset) + " " + " ".join(extra)).lower())

    categories: set[str] = set()
    sizes: set[int] = set()
    for m in re.finditer(r"(?:ffdhe|modp)[-_ ]?(\d+)", text):
        size = int(m.group(1))
        sizes.add(size)
        if size in {2048, 3072, 4096, 6144, 8192}:
            categories.add("ff_safe")
        elif size < 2048:
            categories.add("ff_weak")
    groups = {14: 2048, 15: 3072, 16: 4096, 17: 6144, 18: 8192}
    for m in re.finditer(r"(?:group|grp)[-_ ]?(\d+)(?!\d)", text):
        group = int(m.group(1))
        if group in groups:
            sizes.add(groups[group])
            categories.add("ff_safe")
        elif group in {1, 2, 5, 22}:
            categories.add("ff_weak")
        elif group in {23, 24}:
            categories.add("ff_fips")
        else:
            categories.add("review")
    if re.search(r"safe[-_ ]?prime", text):
        categories.add("ff_safe")
    if re.search(r"fips[-_ ]?186", text) or (asset.parameter_set or "").strip().lower() in {
        "fa", "fb", "fc"
    }:
        categories.add("ff_fips")

    for m in re.finditer(r"(?<!\d)(\d{3,5})(?!\d)", re.sub(r"(?:fips|rfc|sp)[-_ ]?\d+(?:-\d+)?[a-z]?", " ", text)):
        sizes.add(int(m.group(1)))
    explicit = _explicit_key_size(asset)
    if explicit is not None:
        sizes.add(explicit)
    elif not raw and asset.key_bits:
        sizes.add(asset.key_bits)

    if any(size < 2048 for size in sizes):
        return "review" if any(size >= 2048 for size in sizes) else "ff_weak"
    if categories == {"ff_weak"}:
        return "ff_weak"
    if len(sizes) > 1 or len(categories) != 1:
        return "review"
    category = next(iter(categories))
    if category == "ff_safe" and not sizes:
        return "review"
    return category


def _key_category(asset: CryptoAsset) -> str:
    identity = _identity(asset)
    kind = ""
    for text in ((asset.name or "").lower(), (asset.algorithm_family or "").lower(), identity):
        if _is_elliptic_agreement(text) or re.search(r"x25519|x448|curve25519|curve448", text):
            kind = "ec"
        elif re.search(
            r"diffie|ffdh|modp|(?:^|[^a-z])dhe?(?=$|[^a-z]|\d)|finite[-_ ]field", text
        ):
            kind = "ff"
        if kind:
            break

    curves = detect_curves(asset)
    if not kind:
        if curves:
            kind = "ec"
        elif _dh_category(asset) != "review":
            kind = "ff"
    if kind == "ec":
        cat = _single_category(asset)
        if cat in {"small", "large", "binary", "weak"}:
            return "ec_" + cat
        return cat if cat in {"x_small", "x_large"} else "review"
    if kind == "ff":
        return "review" if curves else _dh_category(asset)
    return "review"


def refine_rule(rule: PqcRule, asset: CryptoAsset, by_id: dict[str, PqcRule]) -> PqcRule:
    """Select a parameter-specific variant of a matched rule, when the ruleset defines one."""
    meta = rule.nist_transition or {}
    selector = meta.get("select")
    if not selector:
        return rule
    mapping: dict[str, str] = meta.get("variants", {})
    identity = _identity(asset)
    choice: str | None = None

    if selector == "ecdsa":
        named = ((asset.name or "").lower(), (asset.algorithm_family or "").lower())
        if any(_is_elliptic_agreement(t) for t in named) or re.search(
            r"x25519|x448|curve25519|curve448", named[0]
        ):
            target = by_id.get(mapping.get("key_redirect", ""))
            if target is not None:
                return refine_rule(target, asset, by_id)
        choice = _single_category(asset)
        if choice not in {"small", "large", "binary", "weak", "review"}:
            choice = "review"
    elif selector == "eddsa":
        choice = {"ed_small": "small", "ed_large": "large"}.get(
            _single_category(asset), "review"
        )
    elif selector == "key":
        choice = _key_category(asset)
    elif selector == "rsa":
        if re.search(r"rsaes[-_ ]?pkcs[-_ ]?1", identity):
            choice = "rsaes"
    elif selector == "hybrid":
        if asset.primitive == "signature" or (
            re.search(r"ml[-_ ]?dsa|slh[-_ ]?dsa|dilithium", identity)
            and not re.search(r"ml[-_ ]?kem", identity)
        ):
            choice = "signature"
    elif selector == "hmac" and "hmac" in re.sub(r"[-_]", "", (asset.name or "").lower()):
        size = _explicit_key_size(asset)
        if size is not None:
            if size < 112:
                choice = "weak"
            elif size < 128:
                choice = "mid"

    if choice is None:
        return rule
    target_id = mapping.get(choice)
    if target_id and target_id in by_id:
        return by_id[target_id]
    return rule


_VERIFY = {"verify", "verification", "verifying", "verifying signatures",
           "verifying and other processing"}
_PROCESS = {"other processing", "processing", "process"}
_RECOMPUTE = {"recomputing keys", "recompute", "decrypt", "decryption", "decapsulate",
              "unwrapping", "unwrap"}


def declared_uses(asset: CryptoAsset) -> list[str]:
    """Read declared uses from CycloneDX cryptoFunctions or a cbom:nist-use property."""
    raw = asset.raw if isinstance(asset.raw, dict) else {}
    props = raw.get("properties") or []
    if isinstance(props, list):
        custom: list[str] = []
        for prop in props:
            if isinstance(prop, dict) and prop.get("name") == "cbom:nist-use":
                value = prop.get("value")
                if isinstance(value, str):
                    custom.extend(v.strip().lower() for v in value.split(",") if v.strip())
        if custom:
            return custom
    cp = raw.get("cryptoProperties") or {}
    if not isinstance(cp, dict):
        return []
    alg = cp.get("algorithmProperties") or {}
    if not isinstance(alg, dict):
        return []
    funcs = alg.get("cryptoFunctions") or []
    if not isinstance(funcs, list):
        return []
    return [str(f).strip().lower() for f in funcs if str(f).strip()]


def assessment_day(now: datetime) -> str:
    if now.tzinfo is not None:
        now = now.astimezone(timezone.utc)
    return now.date().isoformat()


def _after(day: str, cutoff: str | None) -> bool:
    return bool(cutoff and day > cutoff)


def evaluate(
    rule: PqcRule, assets: list[CryptoAsset], now: datetime
) -> tuple[str, str, list[str], bool]:
    """Return (NIST status, priority, notes, disallowed) for the assessment date."""
    meta: dict[str, Any] = rule.nist_transition or {}
    if not meta or "initial" not in meta:
        return rule.nist_status, rule.priority, [], False

    day = assessment_day(now)
    use = meta.get("use", "")
    uses: list[str] = []
    for asset in assets:
        uses = declared_uses(asset)
        if uses:
            break

    allowed: set[str] = set()
    if use in {"signature", "public-key", "hash", "sha1", "mac"}:
        allowed |= _VERIFY
    if use in {"hash", "sha1"}:
        allowed |= _PROCESS
    if use in {"key", "public-key"}:
        allowed |= _RECOMPUTE
    if use == "legacy-symmetric":
        names = " ".join(_identity(a) for a in assets)
        if re.search(
            r"3des|triple[-_ ]?des|tdea|des[-_ ]?ede|(?<![a-z0-9])(?:tdes|des3)(?![a-z])", names
        ):
            allowed |= _RECOMPUTE
    if use == "ecb":
        allowed |= _RECOMPUTE

    legacy = bool(uses) and all(u in allowed for u in uses)
    notes: list[str] = []
    initial = meta["initial"]
    dep = rule.nist_deprecated_after
    dis = rule.nist_disallowed_after

    if legacy and rule.rule_id == "PQC-BRK-RSA-SMALL":
        sizes = [a.key_bits for a in assets if a.key_bits]
        size = sizes[0] if sizes else None
        if size is None:
            for a in assets:
                m = re.search(r"rsa[-_ ]?(\d+)", a.name or "", re.IGNORECASE)
                if m:
                    size = int(m.group(1))
                    break
        verifying = all(u in _VERIFY for u in uses)
        if size is None or size < 1024 or (verifying and size % 256 != 0) or (
            not verifying and size != 1024
        ):
            legacy = False
            notes.append("The NIST conditions for legacy use of this RSA key size are not met or are unknown.")

    if use == "sha1" and any(
        u in {"sign", "signing", "signing and other protection"} for u in uses
    ):
        return "Disallowed for SHA-1 signature generation", "P0", notes, True

    if legacy and meta.get("legacy_initial"):
        if _after(day, dis) or meta["legacy_initial"] == "Legacy use" or (
            meta.get("verify_legacy") and all(u in _VERIFY for u in uses)
        ):
            status = "Legacy use (processing previously protected information only)"
        else:
            status = "Deprecated" if _after(day, dep) else meta["legacy_initial"]
            if dep and not _after(day, dep):
                status += f"; deprecated after {dep}"
            if dis:
                status += f"; legacy use only after {dis}"
        notes.append(
            "Assessed as processing previously protected information. This is allowed only "
            "if that information was protected while the algorithm and parameters were acceptable or deprecated."
        )
        legacy_priority = "P3" if status.startswith("Legacy use") and (
            initial == "Disallowed" or use == "sha1"
        ) else rule.priority
        return status, legacy_priority, notes, False

    unknown = not uses or all(u in {"unknown", "other"} for u in uses)
    if unknown and (dis or initial == "Disallowed") and meta.get("legacy_initial"):
        if use == "sha1":
            notes.append(
                "Use not specified; assessed as applying other protection. "
                "SHA-1 is already disallowed for generating signatures."
            )
        elif use != "legacy-symmetric" or allowed:
            notes.append(
                "Use not specified; assessed as applying new protection "
                "(for example signing, encryption, or new key establishment)."
            )

    if initial == "Disallowed":
        return rule.nist_status, "P0", notes, True
    if _after(day, dis):
        return f"Disallowed (after {dis})", "P0", notes, True

    parts = ["Deprecated" if _after(day, dep) else initial]
    if use == "sha1" and unknown:
        parts = ["Disallowed for signing", "deprecated for other protection"]
    if dep and not _after(day, dep):
        parts.append(f"deprecated after {dep}")
    if dis:
        parts.append(f"disallowed after {dis}")
    status = "; ".join(parts)
    if use == "key" and rule.quantum_status == "quantum-vulnerable":
        status += " (HNDL priority)"
    return status, rule.priority, notes, False
