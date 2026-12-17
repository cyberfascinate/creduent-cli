# Security Policy

We take the security of `@idevsec/creduent-cli` and the cryptographic integrity of the Creduent Protocol seriously.

---

## Supported Versions

Only the latest release of `@idevsec/creduent-cli` is actively supported with security patches and enhancements.

| Version | Supported |
| ------- | --------- |
| 2.9.x   | Yes       |
| < 2.9.0 | No        |

---

## Security Guarantees

- **Local Ed25519 Operations:** Key generation, JCS canonicalization, document signing, RFC 9421 HTTP signing, and APO policy evaluation execute locally without transmitting private keys.
- **Minimal Dependency Surface:** Core cryptographic operations use Node.js built-in `node:crypto`.

---

## Reporting a Vulnerability

If you discover a security vulnerability within `@idevsec/creduent-cli`, please report it responsibly:

1. Do NOT open a public GitHub issue detailing the vulnerability.
2. Email your findings and a proof-of-concept (PoC) directly to `security@idevsec.com`.
3. Allow the maintainers time to analyze, reproduce, and release a patch before disclosing details publicly.
