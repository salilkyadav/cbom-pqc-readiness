# CBOM Post-Quantum Migration Diff

- **Baseline:** `samples/legacy-enterprise-cbom.json` (Score: **21.1**)
- **Target:** `samples/hybrid-transition-cbom.json` (Score: **80.8**)
- **Readiness Delta:** **+59.7**
- **Added:** 5 | **Removed:** 8 | **Changed:** 0
- **Regressions:** 0 | **Improvements:** 11
- **Note:** Readiness scores are heuristic indicators computed from per-asset classification weights. They are supporting information for review, not an audit opinion, certification, or compliance determination. The CNSA 2.0 score weights 'not-applicable' at 0.75 and 'restricted' at 0.5; a restricted algorithm is acceptable only within its stated application.

## Improvements

- `TLS 1.3` (`hybrid`, P3)
- `X25519MLKEM768` (`hybrid`, P3)
- `AES-256-GCM` (`quantum-safe`, P4)
- `ML-DSA-65` (`quantum-safe`, P4)
- `SHA-384` (`quantum-safe`, P4)
- `3DES` (`broken`, P0)
- `Legacy API TLS Certificate` (`broken`, P0)
- `SHA-1` (`broken`, P0)
- `ECDSA-secp256r1` (`quantum-vulnerable`, P1)
- `Gateway Signing Public Key` (`quantum-vulnerable`, P1)
- `TLS 1.2` (`quantum-vulnerable`, P1)
