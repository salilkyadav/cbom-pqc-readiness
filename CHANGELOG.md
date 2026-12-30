# Changelog

All notable changes to `cbom-pqc-readiness` are documented in this file.

## [Unreleased]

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
