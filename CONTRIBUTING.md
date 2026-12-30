# Contributing to cbom-pqc-readiness

Contributions are welcome — especially new algorithm rules with primary-source citations, CycloneDX 1.7 field support, offline scanner patterns, and test fixtures.

## Development Setup

```bash
git clone https://github.com/salilkyadav/cbom-pqc-readiness.git
cd cbom-pqc-readiness
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
ruff check src tests
```

## Guidelines

1. **Offline-only guarantee:** Never add network calls or live-host scanning to any command.
2. **Primary-source citations:** Every new or updated rule in `src/cbom_pqc_readiness/data/pqc_rules.json` must cite a verified standard or official guidance URL in `sources`.
3. **CNSA 2.0 rules:** Use the latest NSA CNSA 2.0 FAQ from the [NSA CNSA Suite page](https://www.nsa.gov/resources/cnsa-suite/); the current basis is Ver. 2.2, October 2026, U/OO/6072712-26 | PP-26-3194. Update both `pqc_rules.json` and [docs/cnsa-2.0.md](docs/cnsa-2.0.md), and link to source documents instead of committing copies.
4. **No copyrighted standard text:** Reference control IDs (e.g., `ISO/IEC 27001:2022 A.8.24`) with concise original summaries; never paste copyrighted wording from ISO or other paywalled standards.
5. **No real secrets in fixtures:** Sample CBOMs and test fixtures must never include real private keys, production certificates, or sensitive material.
6. **Tests & linting:** Keep `pytest` and `ruff check src tests` green before opening a pull request.
