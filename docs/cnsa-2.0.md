# CNSA 2.0 Requirements

**Primary source:** NSA, [The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ](https://www.nsa.gov/resources/cnsa-suite/), **Ver. 2.2, October 2026, U/OO/6072712-26 | PP-26-3194**.

**Previous version used for comparison:** the same FAQ, Ver. 2.1, December 2024 (superseded).

CNSA 2.0 is required for U.S. National Security Systems (NSS), including fielded equipment unless a waiver is granted. This tool classifies individual cryptographic assets; it does not establish that a product or deployment is certified.

## Timeline

| Date | Requirement in Ver. 2.2 |
| --- | --- |
| By 1 January 2027 | CNSA 2.0 algorithms are required in all new acquisitions for NSS. Starting on this date, NSA expects new deployments to be compliant unless profiles explicitly say otherwise. Starting in 2027, no new NSS product should have a burned-in root of trust relying on a non-quantum-resistant primitive. If a certified solution is unavailable, a deployment may be accepted with a contractual vendor commitment to update and a tracked deployment plan; firmware update paths should be quantum-resistant at purchase. |
| 2027 | NIAP will no longer accept products for certification that have not started their quantum transition. NSA expects NIAP to start archiving certificates of partially quantum-resistant and quantum-vulnerable products in late 2027. |
| By 31 December 2030 | All NSS equipment and services that cannot support CNSA 2.0 must be phased out unless granted an exception. Fielded equipment transitions should be completed by this date, and NSA expects encryption to be broadly quantum-resistant by default. |
| By 31 December 2031 | CNSA 2.0 algorithms are mandated for use, unless otherwise noted, to achieve full quantum resistance for NSS. |

The FAQ does **not** list separate dates for categories such as web servers, networking equipment, cloud services, or operating systems. It says specific deadlines depend on equipment type. Firmware and software signing are slightly more urgent: software and firmware signing should be quantum-resistant at the time of acquisition, particularly where the verification algorithm cannot easily be updated.

Executive Order 14412 timelines apply to non-NSS federal civilian systems and do not change the NSS schedule.

## Algorithms

| Algorithm | CNSA 2.0 requirement | How this tool reports it |
| --- | --- | --- |
| ML-KEM-1024 (FIPS 203) | Key establishment for all classification levels. | `compliant`. ML-KEM-512 and ML-KEM-768 are NIST-approved but `non-compliant` for CNSA 2.0. |
| ML-DSA-87 (FIPS 204) | Digital signatures for any use case, including firmware and software. HashML-DSA is not currently allowed. | Pure ML-DSA-87: `compliant`. Other parameter sets and HashML-DSA: `non-compliant`. |
| AES-256 (FIPS 197) | 256-bit keys for all classification levels. | `compliant`; AES-128 and AES-192: `non-compliant`. |
| SHA-384, SHA-512 (FIPS 180-4) | General-purpose hashes. | `compliant`; SHA-256: `non-compliant`. |
| LMS, XMSS (SP 800-208) | Firmware and software signing only. Any LMS or XMSS parameter set satisfies CNSA 2.0; LMS with SHA-256/192 is recommended. HSS and XMSSMT are not allowed. Signing and state management should be in hardware, and state must not be reused. | LMS/XMSS: `restricted (firmware and software signing only)`. HSS/XMSSMT: `non-compliant`. |
| SHA3-384, SHA3-512 (FIPS 202) | Only internal hardware integrity checks, such as secure boot, or internal use within an approved algorithm. Neither SHA-3 nor SHAKE is approved as a general-purpose hash. | SHA3-384/512: `restricted`. Other SHA-3 hashes and standalone SHAKE: `non-compliant`. |
| SLH-DSA (FIPS 205) | Not part of CNSA and not approved for any use in NSS. | Quantum-safe and NIST-approved, but CNSA 2.0 `non-compliant`. |
| CRYSTALS-Kyber, CRYSTALS-Dilithium | Only ML-KEM and ML-DSA are in CNSA 2.0; earlier versions that do not adhere to FIPS 203 or 204 are not compliant. | Flagged for review and CNSA 2.0 `non-compliant`. |

NSA does not plan to add future NIST post-quantum standards, FN-DSA (FALCON), or Ascon lightweight ciphers to CNSA. Increasing RSA or elliptic-curve key sizes does not address the quantum threat.

The FAQ does not specify TLS versions or individual TLS cipher suites. The tool treats an implementation as CNSA 2.0 compliant only when its cryptographic algorithms match the suite above.

## Hybrids and composites

NSA treats "hybrid" and "composite" as interchangeable terms. It does not require NSS developers to use hybrid products for security. Only a hybrid solution that NSA has identified in public guidance, developed with a standards organization, is considered CNSA 2.0 compliant. The example NSA gives is its IKEv2 profile, which retains CNSA 1.0 key establishment and fortifies it with ML-KEM-1024.

The tool therefore reports generic hybrids such as X25519MLKEM768 as CNSA 2.0 `non-compliant`, while still recognizing them as a useful transitional option outside CNSA 2.0. For PKI, NSA favors a parallel PKI and says NSS should not use novel mechanisms to put multiple algorithms within a single certificate.

## Changes between Ver. 2.1 (December 2024) and Ver. 2.2 (October 2026)

- **Unchanged:** the three main dates (1 January 2027, 31 December 2030, 31 December 2031), the algorithm table, the LMS/XMSS restrictions excluding HSS and XMSSMT, the exclusion of SLH-DSA, the limits on SHA-3 and SHAKE, and the exclusion of HashML-DSA.
- **Overall goal:** Ver. 2.1 said NSA intends all NSS to be quantum-resistant by 2035. Ver. 2.2 says well ahead of the 2035 goal.
- **NIAP validation:** Ver. 2.1 said NSS currently validated against a NIAP or CSfC profile remained approved for the life of that validation, with no transition requirement enforced before 31 December 2025. Ver. 2.2 no longer includes that statement. It says archiving a NIAP certification does not permit continued use of quantum-vulnerable algorithms, and that products certified before 2027 will need revalidation before the end of the decade.
- **Commercial equipment:** Ver. 2.1 expected the CNSSP 15 transition sometime between 2025 and 2030, depending on equipment type. Ver. 2.2 says CNSSP 15 mandates transition no later than 2030, with specific deadlines depending on equipment type.
- **Hybrids:** Ver. 2.2 states explicitly that only the hybrid solution identified by NSA is CNSA 2.0 compliant. It describes the IKEv2 solution as approved, whereas Ver. 2.1 said NSA anticipated using it. Ver. 2.2 also adds a parallel-PKI approach for certificate transitions.
- **Federal policy:** Ver. 2.2 adds Executive Order 14412 and clarifies that it does not change the NSS timeline.

## Check for updates

Check NSA for the latest version of the FAQ and for product-category exceptions.
