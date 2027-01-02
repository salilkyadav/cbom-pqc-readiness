# Changelog

All notable changes to `cbom-pqc-readiness` are documented in this file.

## [Unreleased]

## [0.3.0] - 2027-01-02

Version 0.2.0 and earlier can pass unsafe configurations. Please upgrade, then run earlier assessments again.

### Fixed
- Weak algorithms inside combined names are now detected. Names such as `3DES-CBC`, `DES3`, `RC4-128`, `RSA-MD5`, `SHA1-RSA` and `RSA-2048-SHA1` were reported as unclassified (P2) or by their stronger part, so `--fail-on P1` could pass. They are now P0, unless the CBOM declares only a legacy use such as decryption or verification. In that case, when the key algorithm is also recognised, the more urgent of the two findings applies.
- AES in ECB mode is now P0, whether ECB appears in the name or in the CycloneDX `mode` field. AES-256-ECB was reported as ready and AES-128-ECB as P2. Declared decryption of existing data is treated as legacy use.
- Protocols that list a broken cipher suite by name (RC4, DES, 3DES, MD5) are now P0.
- Nested CycloneDX components are now assessed. They were ignored.
- The scanner now detects `TLSv1` (TLS 1.0) in configuration files, HAProxy `force-tlsv10` and similar options, AES-ECB in code, and the versions enabled by Apache `SSLProtocol all`, including SSLv3. Lines continued with a backslash are joined.
- The scanner no longer reports versions that are switched off, such as Apache `-TLSv1.1` or HAProxy `no-sslv3`.
- A CBOM without cryptographic assets is now reported as "Not assessed". It previously scored 100 out of 100.

### Changed
- **Gate behaviour:** `assess --fail-on` and `diff --fail-on-regression` now exit with code 2 when nothing was assessed. Use the new `--allow-empty` option where an empty CBOM is expected.
- **JSON output:** `readiness_score`, `cnsa2_readiness_score` and the diff scores are `null` when nothing was assessed.
- `assess --fail-on` prints a warning when unclassified assets did not trip the gate.
- Ruleset version is now **2027.01.1**. Custom rulesets can use the new optional `component_patterns` field. Older custom rulesets still load, but do not gain the new detection until they add it.

### Known limits
- Names that pair SHA-1 directly with key derivation, random number generation or Diffie-Hellman, such as `HKDF-SHA1`, are not rated P0, because NIST lists those uses as deprecated until the end of 2030. Names that spell out HMAC-SHA1 are rated P0, as before.
- Cipher suite names that end in `SHA` are not flagged for SHA-1. NULL, anonymous and IDEA suites are not flagged as broken, and ECB mode with ciphers other than AES and DES is left for manual review.
- The scanner does not interpret cipher strings. It can miss ciphers that a string enables, and can report a cipher that the string excludes, such as `!3DES`. It does not detect ECB where the code does not name the cipher, such as `modes.ECB()` or `CipherMode.ECB`.

## [0.2.0] - 2026-12-31

### Changed
- Ruleset version is now **2026.12.4**, aligned with NIST's cryptographic algorithm transitions of 30 December 2026, which supersede the transition timelines in NIST IR 8547 and SP 800-131A.
- Split elliptic-curve, EdDSA, and Diffie-Hellman rules by curve and group. Smaller curves are deprecated now and disallowed after 2027-12-31; RSA (>= 2048 bits) and larger curves are deprecated after 2028-12-31 and disallowed after 2032-12-31.
- Assessment findings report the NIST status on the assessment date (UTC), distinguish legacy processing from applying new protection, and mark assets as P0 after their cutoff.
- Separated SHA-224, SHA-512/224, and SHA3-224 (deprecated now; disallowed after 2030-12-31). Updated SHA-1 and TDEA statuses and added checks for explicitly declared HMAC key sizes.
- TLS 1.2 and SSH v2 derive cryptographic deadlines from linked algorithms and otherwise require review. TLS 1.2 still reports the federal TLS 1.3 deadline of 2030-01-02.
- Hybrid and composite signatures are flagged for separate review; hybrid key establishment remains a separate category.
- Scanner records OpenSSH finite-field Diffie-Hellman key exchanges as such, instead of recording them as ECDH-X25519.

### Added
- Dated copy and SHA-256 checksum of NIST's `crypto-status.csv`, retrieved 2026-12-31, in `src/cbom_pqc_readiness/data/sources/`.
- [NIST cryptographic transitions documentation](docs/nist-crypto-transitions.md) and support for the `cbom:nist-use` and `cbom:domain-parameters` component properties.

### Changed
- `validate` now performs full JSON Schema (draft-07) validation against the official CycloneDX 1.6 and 1.7 schemas, in addition to the existing structural and semantic lint checks. The schemas and their Apache-2.0 license are vendored in `src/cbom_pqc_readiness/data/schemas/`; validation uses a built-in validator, so the package still has no runtime dependencies. Schema violations are reported as `CDX-SCHEMA` errors. As draft-07 allows, `format` is treated as an annotation.
- LMS and XMSS now report CNSA 2.0 status `restricted (firmware and software signing only)` instead of `compliant`, matching the FAQ Ver. 2.2 table "Algorithms Allowed in Specific Applications". Because `restricted` carries weight 0.5, the CNSA 2.0 score of `samples/cnsa2-ready-cbom.json` is now 90.0.
- Broadened the SP 800-53 SC-13 summary to cover identifying cryptographic uses and implementing the cryptography required for each, in line with applicable laws, policies, standards and guidelines.
- Certificates that inherited an RSA replacement now recommend post-quantum signature algorithms (ML-DSA, or SLH-DSA) instead of ML-KEM for key transport.
- Scanner: comments are ignored in source, config, and manifest files where the comment syntax is known; `rsa.generate_private_key` and similar calls no longer assume RSA-2048 (an explicit `key_size` on the same line is used, otherwise the size is unknown); bare `AESGCM` is reported as AES-GCM with unknown key size; bare `ECDSA` no longer assumes secp256r1. Files larger than 5 MiB are skipped (`--max-file-bytes`).
- SHAKE128 is now `grover-weakened` (P3), consistent with SHA-256. NIST IR 8547 (Final) Table 8 gives both 128-bit classical collision strength, collision security category 2. SHAKE256 stays `quantum-safe`, matching SHA-512 at collision category 5. A bare `SHAKE` name is treated like SHAKE128.
- CSV assessment output prefixes cells that could be interpreted as spreadsheet formulas (`=`, `+`, `-`, `@`, or a leading tab/newline) with a single quote.
- Markdown, HTML, and diff reports state that readiness scores are heuristics, not an audit opinion, certification, or compliance determination.
- Ruleset version is now `2026.12.3`.

### Added
- Rules for FN-DSA / Falcon (FIPS 206 still in development, so `review` and not yet NIST-approved) and HQC (selected by NIST, HQC-KEM FIPS under development, so `review`). Both are CNSA 2.0 `non-compliant`.
- Optional OID syntax lint (`CBOM-050`, warning) based on ITU-T X.660 dotted-decimal syntax; disable with `validate --no-oid-check`.

### Fixed
- Stopped classifying OpenSSH hybrid names that end in `-sha512` (for example `sntrup761x25519-sha512`) as SHA-512, which had reported them as quantum-safe and CNSA 2.0 compliant. `mlkem768x25519-sha256` is now hybrid.
- Classified SSH names `rsa-sha2-256`, `rsa-sha2-512`, `curve25519-sha256`, and `dh-group*` instead of leaving them unclassified. The hash length in `rsa-sha2-*` is no longer treated as an RSA modulus size.
- Stopped treating SHA-512/224 and SHA-512/256 as SHA-512 / CNSA 2.0 compliant.
- TLS 1.3 is no longer labelled `hybrid` unless a linked ML-KEM or hybrid KEM is present and no linked algorithm is quantum-vulnerable. Its CNSA 2.0 status is `non-compliant` until the negotiated algorithms are verified.
- Accepted CycloneDX 1.7 `key-wrap` primitives and 1.7 protocol types (`dtls`, `quic`, and others) in `validate`, while still rejecting them for 1.6.
- Read CycloneDX 1.7 `algorithmFamily`, `ellipticCurve`, and `relatedCryptographicAssets` so certificates and keys linked that way inherit a classification.
- Limited ASN.1 nesting depth so a crafted DER file cannot crash `scan`.
- Skipped file symlinks that resolve outside the scanned directory, detected private keys in `.key` files and encrypted/OpenSSH private-key headers without copying key material, and rejected a scan target that is not a directory.
- Reported input errors (missing file, invalid JSON) without a traceback.
- Cleared non-date text (`Deprecated`, `Disallowed`) from the `nist_deprecated_after` and `nist_disallowed_after` fields.
- Flagged populated `value` fields on `shared-secret` material.

### Changed
- Updated the classification ruleset to version `2026.12.2` and verified CNSA 2.0 dates, algorithms, and requirements against NSA's [The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ](https://www.nsa.gov/resources/cnsa-suite/), Ver. 2.2, October 2026, U/OO/6072712-26 | PP-26-3194.
- All three main CNSA 2.0 dates (2027-01-01, 2030-12-31, 2031-12-31) now appear consistently in deadlines for non-compliant assets.
- Corrected CNSA 2.0 classifications: HSS/XMSSMT, SLH-DSA, HashML-DSA, pre-standard Kyber/Dilithium, and generic hybrids are no longer reported as compliant or transitional; SHA-3 and SHAKE are separated from SHA-384/SHA-512.
- Removed the TLS-specific and product-category claims that the FAQ does not make, and replaced earlier NSA citations with the Ver. 2.2 FAQ.

### Added
- [CNSA 2.0 documentation](docs/cnsa-2.0.md), including changes from FAQ Ver. 2.1.
- `restricted` CNSA 2.0 status for algorithms allowed only in specific applications.
- Source citations in Markdown, HTML, CSV, and JSON assessment reports, and CNSA 2.0 deadlines in HTML reports.

## [0.1.0] - 2026-12-30

### Added
- CycloneDX 1.6 and 1.7 CBOM parser with cross-reference resolution across certificates, keys, protocols, and algorithms.
- Cited PQC classification ruleset (`pqc_rules.json`, version `2026.12.1`) aligned to NIST IR 8547 (Final, Oct 2026), NIST FIPS 203/204/205, NIST SP 800-208, NIST SP 800-131A Rev. 2, OMB M-26-15, and NSA CNSA 2.0.
- GRC control mappings for ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 (SC-8, SC-12, SC-13), and NIST CSF 2.0 (PR.DS-02).
- CLI subcommands: `assess`, `scan`, `validate`, `diff`, and `rules`, with CI gate flags (`--fail-on`, `--fail-on-regression`).
- Offline-only local filesystem CBOM generator with a pure-Python ASN.1 DER X.509 certificate parser (zero external runtime dependencies).
- Markdown, standalone HTML, CSV, and JSON report formatters.
- Sample CycloneDX 1.6/1.7 CBOMs, sample offline project fixture, generated sample reports, and pytest test suite.
