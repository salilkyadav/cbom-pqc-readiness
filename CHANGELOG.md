# Changelog

All notable changes to `cbom-pqc-readiness` are documented in this file.

## [Unreleased]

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
