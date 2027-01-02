# Post-Quantum Cryptography (PQC) Readiness Report

- **Source CBOM:** `samples/legacy-enterprise-cbom.json` (CycloneDX `1.6`)
- **Generated (UTC):** 2027-01-02T00:00:00+00:00
- **Ruleset Version:** `2027.01.1`
- **Overall PQC Readiness Score:** **21.1 / 100**
- **CNSA 2.0 Readiness Score:** **0.0 / 100**
- **Total Cryptographic Assets:** 9
- **Note:** Readiness scores are heuristic indicators computed from per-asset classification weights. They are supporting information for review, not an audit opinion, certification, or compliance determination. The CNSA 2.0 score weights 'not-applicable' at 0.75 and 'restricted' at 0.5; a restricted algorithm is acceptable only within its stated application.

## Summary by Quantum Status

| Status | Count |
| --- | ---: |
| `broken` | 3 |
| `quantum-vulnerable` | 4 |
| `grover-weakened` | 2 |
| `hybrid` | 0 |
| `quantum-safe` | 0 |
| `review` | 0 |

## Summary by Migration Priority

| Priority | Meaning | Count |
| --- | --- | ---: |
| **P0** | Immediate remediation (classically broken / disallowed / expired) | 3 |
| **P1** | High priority (Shor-vulnerable public-key / TLS 1.2; HNDL exposure) | 4 |
| **P2** | Medium priority (Grover-weakened symmetric / unclassified review) | 1 |
| **P3** | Low priority (hybrid / transitional / CNSA 2.0 parameter upgrade) | 1 |
| **P4** | Ready (quantum-safe approved algorithm) | 0 |

## Prioritized Findings

| Priority | Asset | Type | Status | NIST status | CNSA 2.0 | Recommended Action | Controls |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **P0** | `3DES` | algorithm | `broken` | Disallowed | non-compliant (Replace legacy algorithm now; 2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | AES-256-GCM (FIPS 197 / SP 800-38D) — *Use not specified; assessed as applying new protection (for example signing, encryption, or new key establishment).* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13 |
| **P0** | `Legacy API TLS Certificate` | certificate | `broken` | Acceptable; deprecated after 2028-12-31; disallowed after 2032-12-31 | non-compliant (2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | Replace the certificate signature with a post-quantum signature algorithm: ML-DSA-65 (NIST) or ML-DSA-87 (CNSA 2.0, FIPS 204), or SLH-DSA (FIPS 205). ML-KEM is a key-encapsulation mechanism for key establishment and does not replace a certificate signature. — *Classification inherited from linked cryptographic asset 'RSA-2048'. Certificate expired on 2025-12-31T23:59:59Z. Use not specified; assessed as applying new protection (for example signing, encryption, or new key establishment).* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-53 Rev. 5 SC-12 |
| **P0** | `SHA-1` | algorithm | `broken` | Disallowed for signing; deprecated for other protection; disallowed after 2030-12-31 | non-compliant (Replace legacy algorithm now; 2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | SHA-256 or SHA-384/SHA-512 (SHA-384/512 for CNSA 2.0) — *Use not specified; assessed as applying other protection. SHA-1 is already disallowed for generating signatures.* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13 |
| **P1** | `ECDSA-secp256r1` | algorithm | `quantum-vulnerable` | Deprecated; disallowed after 2027-12-31 | non-compliant (2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | ML-DSA-65 (NIST) or ML-DSA-87 (CNSA 2.0, FIPS 204); SLH-DSA (FIPS 205) for stateless hash-based signatures — *Use not specified; assessed as applying new protection (for example signing, encryption, or new key establishment).* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-53 Rev. 5 SC-12 |
| **P1** | `Gateway Signing Public Key` | related-crypto-material | `quantum-vulnerable` | Acceptable; deprecated after 2028-12-31; disallowed after 2032-12-31 | non-compliant (2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | ML-KEM-768 (NIST default) / ML-KEM-1024 (CNSA 2.0) for key transport; ML-DSA-65/87 (FIPS 204) for signatures — *Classification inherited from linked cryptographic asset 'RSA-2048'. Use not specified; assessed as applying new protection (for example signing, encryption, or new key establishment).* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-53 Rev. 5 SC-12 |
| **P1** | `RSA-2048` | algorithm | `quantum-vulnerable` | Acceptable; deprecated after 2028-12-31; disallowed after 2032-12-31 | non-compliant (2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | ML-KEM-768 (NIST default) / ML-KEM-1024 (CNSA 2.0) for key transport; ML-DSA-65/87 (FIPS 204) for signatures — *Use not specified; assessed as applying new protection (for example signing, encryption, or new key establishment).* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-53 Rev. 5 SC-12 |
| **P1** | `TLS 1.2` | protocol | `quantum-vulnerable` | Deprecated after 2028-12-31; disallowed after 2032-12-31; Federal TLS 1.3 deadline: 2030-01-02 | non-compliant (2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | Upgrade to TLS 1.3 with hybrid ML-KEM key exchange (X25519MLKEM768) or ML-KEM-1024; for CNSA 2.0 use ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512 — *Cryptographic deadlines derived from linked algorithms: RSA-2048: Acceptable; deprecated after 2028-12-31; disallowed after 2032-12-31; AES-128-GCM: Approved (NIST Category 1; acceptable under NIST transitions of 2026-12-30); SHA-256: Approved (FIPS 180-4 / FIPS 202).* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-8, NIST CSF 2.0 PR.DS-02 |
| **P2** | `AES-128-GCM` | algorithm | `grover-weakened` | Approved (NIST Category 1; acceptable under NIST transitions of 2026-12-30) | non-compliant (2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | AES-256-GCM for long-term confidentiality and CNSA 2.0 compliance | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13 |
| **P3** | `SHA-256` | algorithm | `grover-weakened` | Approved (FIPS 180-4 / FIPS 202) | non-compliant (2027-01-01 new NSS acquisitions/deployments; 2030-12-31 phase-out of equipment without CNSA 2.0 support; 2031-12-31 mandated use) | SHA-384 or SHA-512 where CNSA 2.0 or higher collision margin is required | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13 |

## Sources

- [NIST-CRYPTO-TRANSITIONS] [NIST Cryptographic Algorithm Transitions: Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)
- [NIST-FIPS-203] [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST-FIPS-204] [NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)
- [NSA-CNSA-2.0] [NSA "The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ", Ver. 2.2, October 2026, U/OO/6072712-26 | PP-26-3194](https://www.nsa.gov/resources/cnsa-suite/)
- [OMB-M-26-15] [OMB Memorandum M-26-15: Execution of the Migration to Post-Quantum Cryptography](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf)
