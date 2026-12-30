# Changelog

All notable changes to `cbom-pqc-readiness` are documented in this file.

## [0.1.0] - 2026-12-30

### Added
- CycloneDX 1.6 and 1.7 CBOM parser with cross-reference resolution across certificates, keys, protocols, and algorithms.
- Cited PQC classification ruleset (`pqc_rules.json`, version `2026.12.1`) aligned to NIST IR 8547 (Final, Oct 2026), NIST FIPS 203/204/205, NIST SP 800-208, NIST SP 800-131A Rev. 2, OMB M-26-15, and NSA CNSA 2.0.
- GRC control mappings for ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 (SC-8, SC-12, SC-13), and NIST CSF 2.0 (PR.DS-02).
- CLI subcommands: `assess`, `scan`, `validate`, `diff`, and `rules`, with CI gate flags (`--fail-on`, `--fail-on-regression`).
- Offline-only local filesystem CBOM generator with a pure-Python ASN.1 DER X.509 certificate parser (zero external runtime dependencies).
- Markdown, standalone HTML, CSV, and JSON report formatters.
- Sample CycloneDX 1.6/1.7 CBOMs, sample offline project fixture, generated sample reports, and pytest test suite.
