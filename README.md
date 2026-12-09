# Creduent CLI

[![npm version](https://img.shields.io/npm/v/@idevsec/creduent-cli.svg?color=blue)](https://www.npmjs.com/package/@idevsec/creduent-cli)
[![License](https://img.shields.io/github/license/idevsec/creduent-cli.svg)](https://github.com/idevsec/creduent-cli/blob/main/LICENSE)
[![Node Compatibility](https://img.shields.io/node/v/@idevsec/creduent-cli.svg)](https://nodejs.org/)
[![Downloads](https://img.shields.io/npm/dm/@idevsec/creduent-cli.svg)](https://www.npmjs.com/package/@idevsec/creduent-cli)

The official command-line interface for the **[Creduent Protocol](https://idevsec.com/creduent)**, the open standard for cryptographic AI agent identity, Ed25519 signing, DNS ownership verification, and attestation registry.

### What is Creduent?

**Creduent** is an open application-layer protocol for cryptographic identity and trust verification of autonomous AI agents, originally created by Kashish Kanojia and stewarded by IDevSec. The official Creduent CLI is developed and maintained by IDevSec.

The Creduent CLI allows developers, operators, and agent hosts to initialize agent identities, resolve attestation records, cryptographically verify agent trust status, and register new agents directly from the terminal.

> **Protocol**: [idevsec.com/creduent](https://idevsec.com/creduent) | **Docs**: [idevsec.com/creduent/docs](https://idevsec.com/creduent/docs) | **Registry**: [creduent.idevsec.com](https://creduent.idevsec.com)

---

## Key Features

- **Native Cryptographic Verification**: The `verify` command uses the `@idevsec/creduent` SDK to validate Ed25519 signatures locally. No centralized API trust is required.
- **Command-Line Native**: Lightweight and fast terminal utility optimized for scripts, pipelines, and DevOps workflows.
- **Full Registry Integration**: Seamlessly register new agents, resolve identity records, and perform cryptographic signature validation.
- **Custom Registry Selection**: Target private or custom local registry instances using the `--base-url` parameter.
- **Federation & Third-Party Endorsements (`CREDUENT-005`)**: Inspect Root-attested Node registries (`creduent federation nodes`, `creduent federation metadata <url>`) and verify or list third-party endorsements (`creduent endorse verify <file>`, `creduent endorse list <uri>`).
- **Least-Disclosure Discovery, Ephemeral Pointers & Interop Export (`CREDUENT-012`/`013`)**: Query capabilities (`creduent discover --capability <cap>`), verify ephemeral subagent pointers (`creduent ephemeral verify <file>`), and export NANDA `AgentFacts` / OASF metadata (`creduent export <file> --format <nanda|oasf>`).
- **OS `creduent://` Protocol Handler (`creduent protocol` + `creduent open`)**: Register `creduent://` at the OS level (`creduent protocol install [--powershell]`) across Windows Registry, macOS `Info.plist`, and Linux `.desktop` so `creduent://...` URIs open directly from browser address bars, terminal, Run dialogs, and clickable OS links (`creduent open <uri> [--cli]`).
- **No Complex Configuration**: Simply install and run, no local database setup required.

---

## Installation

```bash
npm install -g @idevsec/creduent-cli
```

Once installed, you can access the CLI using the `creduent` command.

---

## Command Reference & Examples

### 1. Initialize a New Agent Identity

Generates a fresh Ed25519 keypair, builds a signed `agent.json` document, and saves both to disk.

```bash
# Interactive setup
creduent init

# Non-interactive with flags
creduent init \
  --agent creduent://myorg/mybot \
  --owner "mailto:admin@myorg.com" \
  --domain myorg.com \
  --endpoint https://api.myorg.com/agent \
  --capabilities "chat,search" \
  -y
```

**Example Output:**

```text
Generating Ed25519 key pair...
Signing agent.json metadata...
Private key saved to: private_key.pem (KEEP THIS SECRET!)
Signed agent.json saved to: agent.json

YOUR PUBLIC KEY:
  ed25519:V43yNaTrpqQj9YJnjYVL2HdOrqUDcnflhzNGuHTaFD8=

Setup completed successfully!
To publish and verify this identity:
  1. Host agent.json at: https://myorg.com/.well-known/creduent.json
  2. Add a DNS TXT record for _creduent.myorg.com
  3. Register your agent: creduent register --agent creduent://myorg/mybot ...
```

---

### 2. Verify an Agent (Native Cryptographic)

Downloads the agent identity document and validates the Ed25519 signature locally using the `@idevsec/creduent` SDK. No centralized trust, as verification is fully decentralized. Also checks and displays DNSSEC verification status.

```bash
creduent verify creduent://idevsec/steward
```

**Example Output (verified):**

```text
Cryptographically VERIFIED!
Agent ID:     creduent://idevsec/steward
Owner:        mailto:contact@idevsec.com
Capabilities: verify, resolve, attest
DNSSEC:       PASSED (RRSIG Verified)
```

**Example Output (failed):**

```text
Verification failed: Signature verification failed
```

---

### 3. Resolve an Agent Attestation

Fetches and displays the complete cryptographic attestation record of a registered agent from the registry.

```bash
creduent resolve creduent://idevsec/steward
```

**Example Output:**

```text
Resolving: creduent://idevsec/steward

  Agent ID   : creduent://idevsec/steward
  Issuer     : creduent://creduent/registry
  Level      : trusted
  Domain     : creduent.idevsec.com
  Public Key : ed25519:V43yNaTrpqQj9YJnjYVL2HdOrqUDcnflhzNGuHTaFD8=
  Issued     : 2026-05-30T19:23:30Z
  Expires    : 2027-05-30T19:23:30Z
```

---

### 4. Register a New Agent

Registers a new AI agent identity with the Creduent registry by submitting its URI, domain, and the URL to its `agent.json` metadata document. Supports automated 1-click DNS provisioning via `--auto-dns` ([CREDUENT-009](https://github.com/idevsec/creduent/blob/main/standards/CREDUENT-009-domain-connect.md)).

```bash
# Standard registration with automated 1-click DNS provisioning
creduent register \
  --agent creduent://myorg/mybot \
  --domain myorg.com \
  --json-url https://myorg.com/.well-known/creduent.json \
  --auto-dns

# Programmatic registration via Cloudflare API token (Headless / CI/CD)
creduent register \
  --agent creduent://myorg/mybot \
  --domain myorg.com \
  --json-url https://myorg.com/.well-known/creduent.json \
  --cloudflare-token $CLOUDFLARE_API_TOKEN
```

---

### 5. Automated DNS Provisioning (1-Click Domain Connect)

Automatically configures the `_creduent.<domain>` TXT record using the open Domain Connect protocol (`domainconnect.org`) supported by Cloudflare, GoDaddy, and Namecheap. Launches a local loopback server and opens your browser for 1-click authorization.

```bash
# Automatically detects agent.json in current directory
creduent dns

# Or explicitly pass domain and agent URI
creduent dns --domain myorg.com --agent creduent://myorg/mybot

# Headless / CI/CD via Cloudflare API
creduent dns --domain myorg.com --cloudflare-token $CLOUDFLARE_API_TOKEN
```

---

### 6. End-to-End Domain Audit (`creduent audit`)

Runs a full cryptographic and network diagnostic on a domain or `creduent://` URI, checking `/.well-known/creduent.json` (with `agent.json` fallback), Ed25519 + RFC 8785 JCS signature validity, optional `protocol` hint, DNSSEC `AD` + `_creduent.<domain>` TXT binding, endpoint latency, and registry attestation posture.

```bash
# Human-readable diagnostic output
creduent audit idevsec.com

# Machine-readable JSON output for CI/CD gates
creduent audit idevsec.com --json
```

---

### 6. Renew Agent Attestation

Extends your agent's attestation validity period. Requires the agent's private key to sign the renewal request. The registry enforces a 30-day maximum, and any request beyond 30 days from now is capped server-side.

```bash
# Renew for 30 days (default)
creduent renew --agent creduent://myorg/mybot

# Renew for a specific number of days (max 30 enforced by server)
creduent renew \
  --agent creduent://myorg/mybot \
  --days 14 \
  --key ./private_key.pem
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--agent` | required | Agent URI to renew |
| `--days` | `30` | Days from now for new expiry (server max: 30) |
| `--key` | `./private_key.pem` | Path to the agent's private key PEM file |

---

### 6. W3C DID Resolution

Resolves `did:creduent` or `did:web` identifiers into a standard W3C Decentralized Identifier (DID) Document.

```bash
creduent did resolve did:creduent:idevsec:steward
creduent did resolve did:web:myorg.com
creduent did resolve creduent://idevsec/steward
```



## Global Options

| Option             | Description                                                                                                 |
| :----------------- | :---------------------------------------------------------------------------------------------------------- |
| `--base-url <url>` | Override the default public registry (`https://creduent.idevsec.com`) to query a private or local registry. |
| `--help`           | Show the help menu listing all commands and flags.                                                          |

**Example using a custom registry:**

```bash
creduent verify creduent://myorg/mybot --base-url http://localhost:8000
```

---

## How Verification Works

Starting from Phase 3, `creduent verify` performs fully decentralized cryptographic verification:

1. Resolves the `creduent://` URI to the agent's published `agent.json` document.
2. Strips the `signature` field and applies RFC 8785 JCS canonicalization.
3. Verifies the Ed25519 signature against the document's declared public key using `globalThis.crypto.subtle` (Web Crypto API).
4. Returns the verified agent ID and capabilities on success.

This means verification works entirely offline once the document is fetched, and does not depend on the registry being live or trusted.

---

## Development & Testing

The Creduent CLI contains unit tests checking argument flag parsing, crypto operations, and client routines. Tests are built on top of Node.js's native test runner.

To compile and execute the test suites:

```bash
npm run test
```

---

## Protocol Specification

- **Protocol overview**: [idevsec.com/creduent](https://idevsec.com/creduent)
- **Technical reference**: [idevsec.com/creduent/docs](https://idevsec.com/creduent/docs)
- **JS SDK**: [github.com/idevsec/creduent-js](https://github.com/idevsec/creduent-js)
- **Standards documents**: [github.com/idevsec/creduent](https://github.com/idevsec/creduent) (CREDUENT-001 through CREDUENT-008)

---

## License

Licensed under the **[Apache License 2.0](LICENSE)**. See the [LICENSE](LICENSE) file for the full legal text.
