# cbom-pqc-readiness

**Offline CycloneDX CBOM to Post-Quantum Cryptography (PQC) readiness assessment, linting, diffing, and GRC control mapping CLI.**

Most Cryptography Bill of Materials (CBOM) tools — such as PQCA's CBOMkit / `sonar-cryptography` and OWASP `cdxgen` — focus on *discovering* cryptographic assets and emitting CycloneDX JSON. **`cbom-pqc-readiness`** picks up where discovery leaves off: it turns any CycloneDX 1.6 or 1.7 CBOM into a prioritized post-quantum migration plan mapped to **NIST cryptographic algorithm transitions (December 30, 2026)**, **NIST FIPS 203/204/205**, **NSA CNSA 2.0**, and **GRC controls** (ISO/IEC 27001:2022 A.8.24, NIST SP 800-53 Rev. 5 SC-12/SC-13, NIST CSF 2.0 PR.DS-02).

- **Zero mandatory runtime dependencies** — pure Python 3.10+ standard library (including a built-in ASN.1 DER X.509 certificate reader).
- **100% offline** — never scans live hosts, never makes network requests, and never exports private key material.
- **CI/CD ready** — exit-code gates (`--fail-on P0|P1|P2|P3` and `diff --fail-on-regression`), plus Markdown, HTML, CSV, and JSON outputs.
- **Transparent, cited rules** — every algorithm and protocol classification lives in `src/cbom_pqc_readiness/data/pqc_rules.json` with primary-source citations and can be overridden with `--rules`.

---

## Features

| Command | Purpose |
| --- | --- |
| `cbom-pqc assess <cbom.json>` | Classify every cryptographic asset by quantum threat (Shor, Grover, classical/broken, hybrid, quantum-safe), compute PQC & CNSA 2.0 readiness scores (0–100), and emit Markdown, HTML, CSV, or JSON reports. |
| `cbom-pqc scan <dir>` | Offline-only local directory scanner for source code, dependency manifests, PEM/DER X.509 certificates, and TLS/SSH configs (`nginx.conf`, `sshd_config`, `httpd.conf`, `haproxy.cfg`) that outputs a valid CycloneDX 1.6 CBOM. Source and config discovery is heuristic: comments are ignored where the comment syntax is known, key sizes that the source does not state are left unknown rather than assumed, and files larger than 5 MiB are skipped (`--max-file-bytes`). |
| `cbom-pqc validate <cbom.json>` | Lint CycloneDX 1.6/1.7 CBOM structure (required fields, asset types, and version-specific primitive and protocol enums) and run semantic checks (dangling `bom-ref` links, exposed secret `value` fields, expired certificates, missing parameter sets). It performs full JSON Schema (draft-07) validation against the official CycloneDX 1.6 or 1.7 schemas, which are vendored with their Apache-2.0 license, using a built-in validator and no extra dependency. It also warns (CBOM-050) when an `oid` is not dotted-decimal OID syntax; disable that optional check with `--no-oid-check`. |
| `cbom-pqc diff <base.json> <target.json>` | Compare two CBOMs to measure migration score delta, retired vulnerable assets, and newly introduced PQC regressions. |
| `cbom-pqc rules` | Inspect the built-in PQC classification rules and primary-source citations. |

---

## Quick Start

```bash
# Install from source (Python 3.10+)
pip install .

# Or editable install with dev tools (pytest, ruff)
pip install -e ".[dev]"

# 1. Assess a CycloneDX 1.6/1.7 CBOM (Markdown, HTML, CSV, or JSON)
cbom-pqc assess samples/legacy-enterprise-cbom.json
cbom-pqc assess samples/legacy-enterprise-cbom.json -f html -o report.html
cbom-pqc assess samples/legacy-enterprise-cbom.json -f csv -o report.csv

# 2. Enforce a CI gate (exits with code 2 if any P0 or P1 finding exists)
cbom-pqc assess samples/legacy-enterprise-cbom.json --fail-on P1
#    An empty CBOM also fails the gate, because nothing was assessed (--allow-empty turns this off)

# 3. Validate and lint a CBOM
cbom-pqc validate samples/cnsa2-ready-cbom.json

# 4. Track migration progress between two CBOMs
cbom-pqc diff samples/legacy-enterprise-cbom.json samples/hybrid-transition-cbom.json

# 5. Generate a basic CycloneDX 1.6 CBOM from a local folder (offline only)
cbom-pqc scan samples/sample-project -o scanned-cbom.json
cbom-pqc assess scanned-cbom.json
```

---

## Sample Output

Running `cbom-pqc assess samples/legacy-enterprise-cbom.json`:

```markdown
# Post-Quantum Cryptography (PQC) Readiness Report

- **Source CBOM:** `samples/legacy-enterprise-cbom.json` (CycloneDX `1.6`)
- **Ruleset Version:** `2027.01.1`
- **Overall PQC Readiness Score:** **21.1 / 100**
- **CNSA 2.0 Readiness Score:** **0.0 / 100**
- **Total Cryptographic Assets:** 9

| Priority | Meaning | Count |
| --- | --- | ---: |
| **P0** | Immediate remediation (classically broken / disallowed / expired) | 3 |
| **P1** | High priority (Shor-vulnerable public-key / TLS 1.2; HNDL exposure) | 4 |
| **P2** | Medium priority (Grover-weakened symmetric / unclassified review) | 1 |
| **P3** | Low priority (hybrid / transitional / CNSA 2.0 parameter upgrade) | 1 |
| **P4** | Ready (quantum-safe approved algorithm) | 0 |
```

Full generated sample reports are included in [`samples/reports/`](samples/reports/):
- [`legacy-assessment.md`](samples/reports/legacy-assessment.md)
- [`legacy-assessment.html`](samples/reports/legacy-assessment.html)
- [`legacy-assessment.csv`](samples/reports/legacy-assessment.csv)
- [`migration-diff.md`](samples/reports/migration-diff.md)

---

## Post-Quantum Transition Timelines & Primary Sources

All dates in `pqc_rules.json` are verified against primary publications as of **December 2026**:

| Standard / Policy | Scope | Key Milestones & Algorithm Requirements | Primary Source |
| --- | --- | --- | --- |
| **NIST Cryptographic Algorithm Transitions** *(Updated Dec 30, 2026)* | Current status and transition dates by algorithm, parameters, and use | Elliptic curves smaller than 384 bits (such as P-256 and Ed25519) are **deprecated now** and **disallowed after Dec 31, 2027**. RSA (>= 2048 bits), P-384, P-521, Ed448, and safe-prime finite-field DH are **deprecated after Dec 31, 2028** and **disallowed after Dec 31, 2032**, with exceptions for legacy use and approved hybrids. 224-bit hashes are disallowed for new protection after Dec 31, 2030. See [NIST transition details](docs/nist-crypto-transitions.md). | [NIST transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) · [CSV data](https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.csv) (retrieved Dec 31, 2026) |
| **NIST FIPS 203, 204, 205** *(Published Aug 13, 2024)* | Standardized PQC algorithms | **FIPS 203** (ML-KEM: 512/768/1024), **FIPS 204** (ML-DSA: 44/65/87), **FIPS 205** (SLH-DSA). **FIPS 206** (FN-DSA / FALCON) and **HQC-KEM** (selected Mar 11, 2025, NIST IR 8545) are under development. Stateful hash-based signatures (LMS/XMSS) are in **SP 800-208**. | [NIST CSRC PQC](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) |
| **EO 14412 & OMB M-26-15** *(June 2026)* | U.S. federal priority systems | High-Value Assets / high-impact systems must adopt PQC key establishment by **Dec 31, 2030** and PQC digital signatures by **Dec 31, 2031**; TLS 1.3 support by **Jan 2, 2030**; cryptographic inventories feeding CBOMs in Phase 1 (2026–2027). | [OMB M-26-15 (PDF)](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf) |
| **NSA CNSA 2.0** *(FAQ Ver. 2.2, October 2026)* | U.S. National Security Systems (NSS) | General-purpose suite: **ML-KEM-1024**, **ML-DSA-87**, **AES-256**, **SHA-384/SHA-512**; **LMS/XMSS** for firmware and software signing. **By Jan 1, 2027:** CNSA 2.0 required in all new NSS acquisitions, and new deployments expected to comply. **By Dec 31, 2030:** NSS equipment and services that cannot support CNSA 2.0 phased out unless an exception is granted. **By Dec 31, 2031:** CNSA 2.0 algorithms mandated unless otherwise noted. See [CNSA 2.0 details](docs/cnsa-2.0.md). | [NSA CNSA 2.0 and Quantum Computing FAQ, Ver. 2.2](https://www.nsa.gov/resources/cnsa-suite/), October 2026, U/OO/6072712-26 &#124; PP-26-3194 |
| **CycloneDX CBOM (1.6 / 1.7)** | CBOM schema | CBOM introduced in **CycloneDX 1.6** (Apr 2024 / ECMA-424 1st Ed.) and extended in **CycloneDX 1.7** (Oct 21, 2025) with standardized algorithm families and elliptic curves. | [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) · [Spec 1.7](https://github.com/CycloneDX/specification/releases/tag/1.7) |

Historical note: **NIST IR 8547 (Final)**, published Oct 27, 2026 ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) · [DOI](https://doi.org/10.6028/NIST.IR.8547)), previously deprecated quantum-vulnerable public-key algorithms after 2030 and disallowed them after 2035. The NIST timeline of Dec 30, 2026 supersedes the transition guidelines in both IR 8547 and SP 800-131A.

### CNSA 2.0

CNSA 2.0 classifications follow NSA's [The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ](https://www.nsa.gov/resources/cnsa-suite/), **Ver. 2.2, October 2026, U/OO/6072712-26 | PP-26-3194**. See [docs/cnsa-2.0.md](docs/cnsa-2.0.md) for algorithm restrictions, hybrid guidance, and the changes from Ver. 2.1 (December 2024). The FAQ applies CNSA 2.0 requirements to National Security Systems and gives no separate schedule for each product category; specific deadlines depend on equipment type.

Check NSA for the latest version of the FAQ and for product-category exceptions before relying on these results for a compliance decision.

---

## GRC Control Mapping

Each finding includes control references to support audit evidence and risk registers. The readiness scores are heuristics for prioritization, not an audit opinion, certification, or compliance determination; Markdown, HTML, and diff reports say so.
- **ISO/IEC 27001:2022 A.8.24** — cryptographic policy, approved algorithms, and key lifecycle management *(control identifier and original summary only; no copyrighted ISO standard text is reproduced)*.
- **NIST SP 800-53 Rev. 5** — `SC-12` (Cryptographic Key Establishment and Management), `SC-13` (Cryptographic Protection), and `SC-8` (Transmission Confidentiality and Integrity).
- **NIST CSF 2.0** — `PR.DS-02` (Data-in-transit protection).

---

## Custom Rules

Override or extend classifications for internal cryptographic standards by copying `src/cbom_pqc_readiness/data/pqc_rules.json` and passing `--rules my-rules.json` to `assess`, `diff`, or `rules`.

---

## Related Projects

- [**iso27001-42001-crosswalk**](https://github.com/salilkyadav/iso27001-42001-crosswalk) — ISO/IEC 27001:2022 and ISO/IEC 42001:2023 Annex A crosswalk with NIST CSF 2.0 / AI RMF mappings and Statement of Applicability tooling.
- [**oscal-starter-kit**](https://github.com/salilkyadav/oscal-starter-kit) — End-to-end NIST OSCAL learning kit from Catalog to POA&M with schema-validated examples and templates.
- [**nist-800-53-mapping-hub**](https://github.com/salilkyadav/nist-800-53-mapping-hub) — Hub-and-spoke control mappings centered on NIST SP 800-53 Rev 5, with official NIST provenance and OSCAL mapping exports.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
