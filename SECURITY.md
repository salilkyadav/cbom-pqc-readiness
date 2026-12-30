# Security Policy

## Security Guarantees

- `cbom-pqc-readiness` is strictly **offline-only**. It does not open network sockets, query remote hosts, or transmit CBOM contents anywhere.
- The offline scanner never reads or exports raw private key material into generated CBOM `value` fields, and `cbom-pqc validate` flags any CBOM that contains populated `value` fields on sensitive material (`CBOM-042`).

## Reporting a Vulnerability

If you discover a security vulnerability (for example, a parser crash / ReDoS on untrusted CBOMs or X.509 certificates, or accidental secret exposure), please report it privately using **GitHub Security Advisories** ("Report a vulnerability" on the repository's Security tab) rather than opening a public issue.

Please include:
- A concise description of the issue and affected version
- Minimal reproduction steps or a sanitized sample input
- Any suggested remediation if known

We aim to acknowledge reports within 5 business days and coordinate disclosure once a fix is ready.
