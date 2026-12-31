# NIST cryptographic algorithm transitions (30 December 2026)

Ruleset **2026.12.4** follows NIST's [Cryptographic Algorithm Transitions: Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) and its [downloadable CSV table](https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv) (catalog version 0.1.0), both retrieved on **2026-12-31**. NIST states that the statuses and dates on this page supersede the transition guidelines in SP 800-131A and NIST IR 8547.

An unmodified dated copy is included at [crypto-status-2026-12-31.csv](../src/cbom_pqc_readiness/data/sources/crypto-status-2026-12-31.csv). Its SHA-256 checksum is recorded in the [source notice](../src/cbom_pqc_readiness/data/sources/NOTICE.txt) and in the ruleset's `NIST-CRYPTO-TRANSITIONS` source.

## Schedule

| Algorithm and parameters | Applying new protection | Processing previously protected information |
| --- | --- | --- |
| ECDSA, ECDH and ECMQV on P-224, P-256, K-233, K-283, B-233, B-283; Ed25519 | Deprecated under the 2026-12-30 timeline; disallowed after **2027-12-31** | Deprecated; legacy use after **2027-12-31** |
| ECDSA, ECDH and ECMQV on P-192, K-163, B-163 | Disallowed | Legacy use, subject to NIST conditions |
| ECDSA, ECDH and ECMQV on K-409, K-571, B-409, B-571 | Deprecated; disallowed after **2032-12-31** | Deprecated; legacy use after **2032-12-31** |
| RSA >= 2048 bits (signatures and conforming key establishment); ECDSA, ECDH and ECMQV on P-384, P-521; Ed448; finite-field DH and MQV with safe-prime groups >= 2048 bits | Acceptable; deprecated after **2028-12-31**; disallowed after **2032-12-31** | Same transition; legacy use after **2032-12-31** |
| Finite-field DH and MQV with FIPS 186-type parameters, or primes below 2048 bits; RSA below 2048 bits; RSAES-PKCS1-v1_5 key transport | Disallowed | Legacy use, subject to NIST conditions |
| DSA | Disallowed | Legacy use for verification |
| SHA-1 | Disallowed for signing; deprecated for other protection and disallowed after **2030-12-31** | Verification of existing signatures is legacy use; other processing remains acceptable through 2030-12-31, then legacy use |
| SHA-224, SHA-512/224, SHA3-224 | Deprecated; disallowed after **2030-12-31** | Acceptable through 2030-12-31; legacy use after **2030-12-31** |
| TDEA (3DES) | Disallowed | Legacy use for decryption |

Dates are inclusive: a cutoff of 2027-12-31 means the new status starts on 2028-01-01 (UTC). Assessments use the date on which they run. When an algorithm passes its cutoff for applying new protection, the finding becomes **P0**.

The original rule IDs `PQC-VULN-ECDSA`, `PQC-VULN-EDDSA`, and `PQC-VULN-ECDH-DH` now cover only their P-384/P-521 or Ed448 variants. Smaller curves and other cases have separate rule IDs.

## Exceptions and review

- **Standalone X25519 and X448:** NIST's downloadable table does not list these separately. The toolkit applies NIST's general schedule for smaller elliptic curves to X25519 and for larger elliptic curves to X448.
- **Unknown parameters:** elliptic-curve algorithms without a specified curve, unrecognized curves such as secp256k1, conflicting curves, and finite-field DH without a known group are flagged for review. NIST says that other elliptic curves meeting the FIPS 140 Implementation Guidance conditions take the status for their security strength; the toolkit asks for manual review of such curves.
- **Hybrids:** NIST allows a classical key-establishment scheme to remain one input to an approved composite (hybrid) technique, as long as another input comes from an approved key-establishment scheme. Hybrid and composite signatures are flagged for separate review.
- **TLS 1.2 and SSH v2:** cryptographic deadlines are taken from the earliest deadlines of linked algorithms. If none are linked or some are unresolved, the protocol requires review. TLS 1.2 findings continue to show the separate federal TLS 1.3 deadline of **2030-01-02**.
- **CNSA 2.0:** NSA deadlines are separate and unchanged. See [CNSA 2.0](cnsa-2.0.md).

## Declaring the use of an algorithm

Set CycloneDX `algorithmProperties.cryptoFunctions` to `["verify"]` or `["decrypt"]` when an asset only processes previously protected information. Alternatively, add a component property:

```json
{"name": "cbom:nist-use", "value": "Recomputing keys"}
```

This value overrides `cryptoFunctions` and accepts values such as Signing, Verifying, New key establishment, Recomputing keys, Other protection, and Other processing. If the use is unknown or mixes new protection with legacy processing, the toolkit assesses the asset as applying new protection.

For finite-field Diffie-Hellman or MQV, specify a named group (for example `ffdhe2048` or `diffie-hellman-group14-sha256`), or add the component property `cbom:domain-parameters` with the value `safe-prime` or `FIPS 186-type parameters` together with the key size.

## Historical guidance

NIST IR 8547 (Final, 2026-10-27) previously deprecated quantum-vulnerable public-key algorithms after 2030 and disallowed them after 2035. NIST SP 800-131A also described earlier transitions. Both remain in the ruleset's source list as historical sources, marked as superseded. IR 8547 is still cited where a rationale relies on information other than those transition dates, such as SHAKE collision strengths and the development of FN-DSA and HQC. NIST's current page directs readers to SP 800-131A for algorithms that the page does not list; MD5 is one such example in this toolkit.
