# Post-Quantum Cryptography (PQC) Readiness Report

- **Source CBOM:** `samples/legacy-enterprise-cbom.json` (CycloneDX `1.6`)
- **Generated (UTC):** 2026-12-30T12:29:07.744452+00:00
- **Ruleset Version:** `2026.12.1`
- **Overall PQC Readiness Score:** **21.1 / 100**
- **CNSA 2.0 Readiness Score:** **0.0 / 100**
- **Total Cryptographic Assets:** 9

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

| Priority | Asset | Type | Status | NIST IR 8547 | CNSA 2.0 | Recommended Action | Controls |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **P0** | `3DES` | algorithm | `broken` | Disallowed (112-bit symmetric disallowed after 2030) (disallow: 2030-12-31) | non-compliant (Immediate) | AES-256-GCM (FIPS 197 / SP 800-38D) | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13 |
| **P0** | `Legacy API TLS Certificate` | certificate | `broken` | Deprecated after 2030; disallowed after 2035 (disallow: 2035-12-31) | non-compliant (2030-12-31 (new NSS acquisitions 2027-01-01)) | ML-KEM-768 (NIST default) / ML-KEM-1024 (CNSA 2.0) for key transport; ML-DSA-65/87 (FIPS 204) for signatures — *Classification inherited from linked cryptographic asset 'RSA-2048'. Certificate expired on 2025-12-31T23:59:59Z.* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-53 Rev. 5 SC-12 |
| **P0** | `SHA-1` | algorithm | `broken` | Deprecated (disallowed in FIPS modules after 2030) (disallow: 2030-12-31) | non-compliant (Immediate) | SHA-256 or SHA-384/SHA-512 (SHA-384/512 for CNSA 2.0) | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13 |
| **P1** | `ECDSA-secp256r1` | algorithm | `quantum-vulnerable` | Deprecated after 2030; disallowed after 2035 (disallow: 2035-12-31) | non-compliant (2030-12-31 (new NSS acquisitions 2027-01-01)) | ML-DSA-65 (NIST) or ML-DSA-87 (CNSA 2.0, FIPS 204); SLH-DSA (FIPS 205) for stateless hash-based signatures | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-53 Rev. 5 SC-12 |
| **P1** | `Gateway Signing Public Key` | related-crypto-material | `quantum-vulnerable` | Deprecated after 2030; disallowed after 2035 (disallow: 2035-12-31) | non-compliant (2030-12-31 (new NSS acquisitions 2027-01-01)) | ML-KEM-768 (NIST default) / ML-KEM-1024 (CNSA 2.0) for key transport; ML-DSA-65/87 (FIPS 204) for signatures — *Classification inherited from linked cryptographic asset 'RSA-2048'.* | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-53 Rev. 5 SC-12 |
| **P1** | `RSA-2048` | algorithm | `quantum-vulnerable` | Deprecated after 2030; disallowed after 2035 (disallow: 2035-12-31) | non-compliant (2030-12-31 (new NSS acquisitions 2027-01-01)) | ML-KEM-768 (NIST default) / ML-KEM-1024 (CNSA 2.0) for key transport; ML-DSA-65/87 (FIPS 204) for signatures | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13, NIST SP 800-53 Rev. 5 SC-12 |
| **P1** | `TLS 1.2` | protocol | `quantum-vulnerable` | Transition to TLS 1.3 (Federal TLS 1.3 deadline: 2030-01-02) (disallow: 2035-12-31) | non-compliant (2030-12-31 (TLS 1.3 required for CNSA 2.0)) | Upgrade to TLS 1.3 with hybrid ML-KEM key exchange (X25519MLKEM768) and AES-256-GCM | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-8, NIST CSF 2.0 PR.DS-02 |
| **P2** | `AES-128-GCM` | algorithm | `grover-weakened` | Approved (NIST Category 1; not deprecated by IR 8547) | non-compliant (2030-12-31 (AES-256 required for CNSA 2.0)) | AES-256-GCM for long-term confidentiality and CNSA 2.0 compliance | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13 |
| **P3** | `SHA-256` | algorithm | `grover-weakened` | Approved (FIPS 180-4 / FIPS 202) | non-compliant (Use SHA-384 or SHA-512 if CNSA 2.0 applies) | SHA-384 or SHA-512 where CNSA 2.0 or higher collision margin is required | ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-13 |
