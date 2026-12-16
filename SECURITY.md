# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |
| `< 1.0.0` | No (pre-release phase tags) |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities in `mcpgw` (including policy/provenance bypasses, authentication flaws, credential-broker leaks, SSRF escapes, or evidence-chain tampering).

Report vulnerabilities privately using one of the following channels:
- **GitHub Security Advisories:** Open a private vulnerability report via the repository's **Security -> Advisories -> Report a vulnerability** page.
- **Email:** Contact the maintainer privately if advisory access is unavailable.

Please include:
1. A concise description of the affected component (`edge`, `identity`, `policy`, `provenance`, `pins`, `creds`, `evidence`, `admin`, or `storage`).
2. Minimal reproduction steps or a failing test/YAML configuration.
3. Expected vs. actual decision/behavior and security impact.

We aim to acknowledge reports within **48 hours** and provide a fix or documented mitigation in [`docs/KNOWN_BYPASSES.md`](docs/KNOWN_BYPASSES.md) / a patch release within **7 days** for critical issues.

## Disclosure & Security Design Guarantees

- Deterministic security regressions and known provenance limits are documented transparently in [`docs/KNOWN_BYPASSES.md`](docs/KNOWN_BYPASSES.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
- `mcpgw` never logs raw API keys, OAuth JWTs, KEKs, run-token secrets, or upstream credentials (`mcpgw.obs.sanitize`).
