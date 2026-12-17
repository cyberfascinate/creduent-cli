# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),

## [2.9.0] - 2026-12-18

### Added
- **Milestone 5.2 CLI Commands (`src/milestone52.ts`, `src/cli.ts`)**: Added `creduent http-sign` (RFC 9421 + `Content-Digest` wire signing), `creduent cimd` (OAuth Client ID Metadata Document `OKP`/`Ed25519` export), and `creduent policy-eval` (in-process `CREDUENT-014` APO evaluation).
- **Security Policy (`SECURITY.md`)**: Added standard vulnerability reporting policy matching the Creduent SDK repositories.

## [2.8.2] - 2026-12-10

### Fixed
- **PowerShell 5.1 Direct Invocation & Protected `Documents` Resilience (`src/protocol.ts`)**: Updated `buildPowerShellHookBlock()` to invoke `creduent open $target` directly (avoiding `Start-Process` `ShellExecute` errors in PowerShell 5.1), added `OneDrive`/`OneDriveConsumer` `Documents` detection, and wrapped `$PROFILE` writes in `try/catch` so protected/missing `Documents` folders never crash `creduent protocol install`.

## [2.8.1] - 2026-12-10

### Changed
- **Instant PowerShell `$PROFILE` Hook (`src/protocol.ts`)**: Resolved PowerShell 7 (`PowerShell`) and Windows PowerShell 5.1 (`WindowsPowerShell`) `$PROFILE` paths directly in Node.js without spawning `powershell.exe`, and enabled the `$PROFILE` `CommandNotFoundAction` hook by default on Windows (`--no-powershell` to opt out).
- **`creduent-cli` Binary Alias & `postinstall` Hint (`package.json`)**: Added `creduent-cli` bin alias alongside `creduent` and a non-intrusive `postinstall` setup tip.

## [2.8.0] - 2026-12-08

### Added
- **Least-Disclosure Capability Discovery (`CREDUENT-012`)**: Added `--capability`, `--protocol`, `--trust-level`, `--limit`, and `--federated` flags to `creduent discover` (`discoverAgentsByCapability` in `src/federation.ts`).
- **Ephemeral Subagent Verification (`CREDUENT-013`)**: Added `creduent ephemeral verify <pointer.json> [--parent-pubkey <ed25519:...>] [--capability <cap>]` (`verifyEphemeralPointerOffline` in `src/federation.ts`).
- **Interoperable Agent Metadata Exporter**: Added `creduent export <file> --format <nanda|oasf>` (`projectAgentFacts` in `src/federation.ts`).
- **OS `creduent://` Protocol Handler (`src/protocol.ts`)**: Added `creduent protocol install|uninstall|status [--powershell]` (Windows HKCU Registry, macOS `Info.plist`, Linux `.desktop`, and PowerShell `$PROFILE` `CommandNotFoundAction` hook) plus `creduent open <uri> [--cli]` (`test/protocol.test.ts`).

## [2.7.0] - 2026-12-08

### Added
- **`creduent federation` & `creduent endorse` Commands (`CREDUENT-005`)**: Added `src/federation.ts` and CLI subcommands `federation nodes`, `federation metadata <url>`, `endorse verify <file>`, and `endorse list <uri>` with SSRF validation and local Ed25519 endorsement verification (`test/federation.test.ts`).

## [2.5.0] - 2026-12-06

### Added
- **`creduent audit <domain|uri> [--json]` Command**: Added `src/audit.ts` and the `audit` CLI subcommand to run end-to-end diagnostics across `/.well-known/creduent.json` (with `agent.json` fallback), Ed25519 + RFC 8785 JCS signatures, optional `protocol` hints (`mcp`, `a2a`, `openapi`, `grpc`, `ws`), DNSSEC `AD` and `_creduent.<domain>` TXT key binding, endpoint reachability/latency, and registry attestation posture.
- **Automated Unit Tests**: Added deterministic offline tests in `test/audit.test.ts` covering passing audits, `agent.json` fallback, invalid `protocol` rejection, and tampered signature failure.

## [2.4.0] - 2026-11-28

### Changed
- **IANA `creduent://` URI Migration**: Updated `src/cli.ts`, `src/client.ts`, and `src/crypto.ts` to default to `creduent://` and `/.well-known/creduent.json` while preserving backward compatibility for legacy `agent://` URIs. Updated `@idevsec/creduent` dependency to `^2.4.0`.

## [2.3.0] - 2026-11-15

### Added
- **`creduent dns` Command**: Introduced 1-click automated DNS TXT record provisioning implementing CREDUENT-009 / Domain Connect. Automatically reads `agent.json` or accepts CLI flags (`--domain`, `--agent`, `--public-key`).
- **Domain Connect Discovery**: Added native `_domainconnect.<domain>` DNS TXT resolution with Cloudflare DNS-over-HTTPS (DoH) fallback to query provider settings endpoints (`/v2/<domain>/settings`).
- **Ephemeral Loopback Server**: Implemented local HTTP callback server (`127.0.0.1:<port>/callback`) with CSPRNG anti-CSRF state token validation and automatic cross-platform browser opening.
- **Direct Headless Provisioning (`--cloudflare-token`)**: Added direct Cloudflare REST API integration allowing headless DNS TXT creation and updates in ~200ms without browser interaction, perfect for automated CI/CD and production agent deployments.
- **Workflow Flags (`--auto-dns`, `--cloudflare-token`)**: Integrated automatic DNS provisioning flags directly into `creduent register` and `creduent init` commands.
- **Automated Unit Tests**: Added unit tests in `test/domainconnect.test.ts` covering provider discovery, flag parsing, and error conditions.

## [2.2.1] - 2026-09-15

### Added
- **DNSSEC Verification Display**: Updated `creduent verify` command output to display explicit `DNSSEC: PASSED (RRSIG Verified)` or `DNSSEC: NOT ENABLED (Advisory)` status.
- **Strict Owner Scheme Scaffolding**: Updated `creduent init` agent configuration generator to default `identity.owner` to `mailto:admin@namespace.com`.

## [2.1.4] - 2026-09-10

### Changed
- **SDK Dependency Update**: Updated `@idevsec/creduent` dependency to `^2.1.0`.
- **IBRL Response Feedback**: Added HTTP 429 (Too Many Requests) error parsing and backoff recommendations for rate limit headers (`X-RateLimit-*`, `Retry-After`).

## [2.1.3] - 2026-08-06

### Changed
- **SDK Dependency Alignment**: Updated SDK reference to align with `@idevsec/creduent` `v2.1.1-hotfix` featuring adapter boundary `ProvenanceGuard` and `LedgerChainVerifier`.

## [2.1.2] - 2026-07-21

### Added
- **HMAC Webhook Verification command**: Added `verifyWebhookSignature` helper to `src/crypto.ts` and introduced `webhook verify` CLI sub-command. Supports `--secret`, `--sig`, `--ts`, `--payload` flags and `CREDUENT_WEBHOOK_SECRET` env variable to verify webhook payloads timing-safely.
- **Contributing Guidelines**: Added Project Roadmap & Wanted Features hotspots section to `CONTRIBUTING.md`.

## [2.1.1] - 2026-07-13

### Fixed
- **Support v2.0 Schema Resolution in `verify`**: Fixed an issue where the verify command failed to extract and print `Owner` and `Capabilities` values (showing `undefined`) when resolving newer `v2.0` schema files (where these values are nested inside `.identity` and `.policy` objects).
- **Cleaned printRecord Layout**: Removed redundant `Registered: N/A` field output from the resolved attestation record table as the `Issued At` timestamp represents the actual registration date.
- **`tsconfig` overrides**: Added `"ignoreDeprecations": "6.0"` to the CommonJS target configuration to suppress TypeScript's deprecation warnings for `moduleResolution: node`.
- **package.json formatting**: Ran `npm pkg fix` to normalize repository URL formats and format binary targets.

## [2.1.0] - 2026-07-10

### Fixed
- **`renew --days` default corrected**: The default value for `--days` was `365`, but the registry enforces a hard 30-day maximum on all renewals and silently caps any longer request. The default is now `30`, matching the actual server behaviour. The help text has been updated to read `(default: 30, server enforces a 30-day maximum)` so users are not surprised by the outcome.

## [2.0.9] - 2026-07-08

### Added

- **`revoke` command:** Permanently revoke an agent's attestation via `creduent revoke --agent <uri> --key <pem>`. Signs a JCS-canonicalized payload with the agent's private key and calls `DELETE /registry/revoke/{agent_id}`. Includes a mandatory confirmation prompt (bypassed with `-y`) and an optional `--reason` flag.
- **`revokeAgent()` client function:** Added `revokeAgent(payload, options)` to `client.ts` supporting the `DELETE` HTTP method on the registry revoke endpoint.

### Changed

- **Dependency bump:** Updated `@idevsec/creduent` from `^2.0.3` to `^2.0.5` to align with current SDK release.

## [2.0.8] - 2026-07-05

### Changed

- **Documentation & Tests:** Replaced the legacy test agent (`agent://creduent/reconbot`) with the official standard agent (`agent://idevsec/steward`) across all code snippets, examples, and CLI help text to ensure consistency with production environments.
- **CLI References:** Purged internal testing stubs from CLI usage output.

## [2.0.7] - 2026-07-04

### Fixed

- **NPM Lockfile Registry Resolvers:** Replaced relative local directory links (`../../creduent-js`) in `package-lock.json` with direct public registry pointers to ensure builds run successfully in standard VM environments.
- **TypeScript 6 Compatibility:** Configured explicit `"types": ["node"]` compiler definitions in `tsconfig.json` to resolve Node.js glob import warnings.
- **Workflow Build Steps:** Enabled `--legacy-peer-deps` to bypass strict local package locks in CI runners.

### Added

- **Community Standards & Styling:** Integrated `CODE_OF_CONDUCT.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.editorconfig`, `.prettierrc`, and `.pre-commit-config.yaml`.
- **CI Workflows:** Added automated Prettier styling checks and publication actions.

## [2.0.6] - 2026-06-29

### Changed

- Maintenance update bump.

## [2.0.5] - 2026-06-28

### Removed

- **Self-dependency:** Removed `@idevsec/creduent-cli` from package dependencies.

### Changed

- **Professional CLI Output:** Removed all decorative emojis from CLI commands to present a cleaner, enterprise-ready terminal experience.

## [2.0.4] - 2026-06-28

### Changed

- Maintenance release with minor internal fixes.

## [2.0.3] - 2026-06-27

### Changed

- **Unified Domain Name Migration:** Standardized default registry URL on `creduent.idevsec.com` across CLI command arguments and documentation.

## [2.0.2] - 2026-06-27

### Added

- **Unit Test Suites:** Added three native `node --test` suites (`test/client.test.ts`, `test/crypto.test.ts`, `test/utils.test.ts`) validating key generation, signing, parsing, and CLI flag handling.
- **IDE Configuration:** Added `test/tsconfig.json` to enable type safety checking and resolve editor warnings for tests without polluting production configurations.

### Fixed

- **Insecure Key Permissions:** Enforced strict `0o600` permissions on written private key PEM files in `cli.ts` to prevent local credential exposure.
- **Test Mode Process Exit:** Modified CLI entrypoint check to prevent top-level execution runner from invoking process exit during module import in unit test environments.

## [2.0.1] - 2026-06-27

### Fixed

- **Fetch Timeout:** Added `AbortController`-based 10-second timeout to all registry `fetch()` calls in `client.ts`, preventing CLI from hanging indefinitely when the registry is slow or unreachable.
- **Dynamic Version String:** Replaced hardcoded `"0.1.4"` version in the help banner with a dynamic read from `package.json`, ensuring `--help` always shows the correct version.

### Changed

- **SDK Dependency Bump:** Updated `@idevsec/creduent` dependency from `^0.1.4` to `^2.0.1` to unlock v2.0 schema support, multisig attestation, and DNS recovery features.
- **Single License Alignment:** Transitioned package metadata to sole coverage under the Apache License 2.0.

## [0.1.2] - 2026-06-13

### Changed

- Migrated default registry URL from `api.idevsec.com` to `creduent.idevsec.com`.

## [0.1.1] - 2026-06-08

### Changed

- Standardized git ignores.
- Re-packaged distribution package.

## [0.1.0] - 2026-06-02

### Added

- Initial release: CLI agent tools for registry registration, DNS verification, and attestation management.
