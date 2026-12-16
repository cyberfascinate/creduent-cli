#!/usr/bin/env node

/*
 * Copyright 2026 IDevSec
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { promises as fs, existsSync, readFileSync } from "fs";
import readline from "readline";
import { resolve, dirname } from "path";
import { resolveAgent, verifyAgent, registerAgent, revokeAgent, CreduentError, AgentNotFoundError } from "./client.js";
import { generateKeys, signDocument, signPayload } from "./crypto.js";
import { runDomainConnectLoopback, provisionCloudflareDirect } from "./domainconnect.js";
import { auditDomain } from "./audit.js";
import { evaluatePolicyCli, exportCimdCli, signHttpRequestCli } from "./milestone52.js";
import {
    fetchFederationNodes,
    fetchRegistryMetadata,
    fetchAgentEndorsements,
    verifyThirdPartyEndorsement,
    discoverAgentsByCapability,
    projectAgentFacts,
    verifyEphemeralPointerOffline,
} from "./federation.js";
import {
    installProtocolHandler,
    uninstallProtocolHandler,
    getProtocolStatus,
    openResolverInBrowser,
    normalizeCreduentUri,
} from "./protocol.js";
import { ClientOptions } from "./types.js";

// Read version dynamically — works in both ESM and CJS builds
function getCliVersion(): string {
    try {
        // Walk up from the compiled CLI file location to find package.json
        const cliDir = dirname(resolve(process.argv[1] ?? ""));
        const pkgPath = resolve(cliDir, "../../package.json");
        const pkg = JSON.parse(readFileSync(pkgPath, "utf-8"));
        return pkg.version ?? "unknown";
    } catch {
        return "unknown";
    }
}
const CLI_VERSION = getCliVersion();

const args = process.argv.slice(2);
const command = args[0];

function printHelp() {
    console.log(`
\x1b[1m\x1b[36m◆ CREDUENT CLI\x1b[0m \x1b[90m—\x1b[0m \x1b[1m\x1b[37mAI Agent Identity & Trust Protocol\x1b[0m
\x1b[90mVersion ${CLI_VERSION} | Developed by IDevSec

NPM   : https://www.npmjs.com/package/@idevsec/creduent-cli
GitHub: https://github.com/idevsec/creduent-cli\x1b[0m

\x1b[1m\x1b[32mUSAGE:\x1b[0m
  $ \x1b[1mcreduent\x1b[0m <command> [options]

\x1b[1m\x1b[36mCOMMANDS:\x1b[0m
  \x1b[1minit\x1b[0m \x1b[35m[options]\x1b[0m            \x1b[90mInitialize a new agent identity (agent.json + private_key.pem)\x1b[0m
  \x1b[1mresolve\x1b[0m \x1b[33m<agent-uri>\x1b[0m         \x1b[90mResolve an agent's attestation record\x1b[0m
  \x1b[1mverify\x1b[0m \x1b[33m<agent-uri>\x1b[0m          \x1b[90mVerify if an agent is trusted/verified\x1b[0m
  \x1b[1mregister\x1b[0m \x1b[35m[options]\x1b[0m         \x1b[90mRegister a new agent identity with the registry\x1b[0m
  \x1b[1mdns\x1b[0m \x1b[35m[options]\x1b[0m              \x1b[90m1-Click automated DNS TXT provisioning via Domain Connect\x1b[0m
  \x1b[1mrenew\x1b[0m \x1b[35m[options]\x1b[0m            \x1b[90mRenew agent attestation validity period using private key\x1b[0m
  \x1b[1mwebhook register\x1b[0m \x1b[35m[opts]\x1b[0m     \x1b[90mRegister a webhook URL to receive protocol updates\x1b[0m
  \x1b[1mwebhook query\x1b[0m \x1b[35m[opts]\x1b[0m        \x1b[90mQuery registered webhook URL for an agent\x1b[0m
  \x1b[1mwebhook verify\x1b[0m \x1b[35m[opts]\x1b[0m       \x1b[90mVerify the HMAC-SHA256 signature of a received webhook payload\x1b[0m
  \x1b[1mdiscover\x1b[0m \x1b[33m<uri|--capability>\x1b[0m   \x1b[90mDiscover agent capabilities or query CREDUENT-012 registries\x1b[0m
  \x1b[1mdid resolve\x1b[0m \x1b[33m<agent-id|did>\x1b[0m   \x1b[90mResolve agent URI/DID to W3C DID Document & aliases\x1b[0m
  \x1b[1maudit\x1b[0m \x1b[33m<domain|uri>\x1b[0m \x1b[35m[--json]\x1b[0m \x1b[90mRun end-to-end cryptographic and DNSSEC diagnostics\x1b[0m
  \x1b[1mfederation nodes\x1b[0m          \x1b[90mList Root-attested federated Node registries\x1b[0m
  \x1b[1mfederation metadata\x1b[0m \x1b[33m<url>\x1b[0m \x1b[90mFetch /.well-known/creduent-registry.json metadata\x1b[0m
  \x1b[1mendorse verify\x1b[0m \x1b[33m<file>\x1b[0m     \x1b[90mVerify a third-party endorsement JSON locally\x1b[0m
  \x1b[1mendorse list\x1b[0m \x1b[33m<uri>\x1b[0m        \x1b[90mList active third-party endorsements for an agent\x1b[0m
  \x1b[1mephemeral verify\x1b[0m \x1b[33m<file>\x1b[0m   \x1b[90mVerify a CREDUENT-013 ephemeral subagent pointer\x1b[0m
  \x1b[1mexport\x1b[0m \x1b[33m<file>\x1b[0m \x1b[35m[--format]\x1b[0m   \x1b[90mExport manifest/attestation to NANDA AgentFacts or OASF\x1b[0m
  \x1b[1mprotocol\x1b[0m \x1b[33m<install|uninstall|status>\x1b[0m \x1b[90mRegister or inspect OS creduent:// URL handler\x1b[0m
  \x1b[1mopen\x1b[0m \x1b[33m<agent-uri>\x1b[0m \x1b[35m[--cli]\x1b[0m   \x1b[90mOpen a creduent:// URI in the browser resolver (or --cli)\x1b[0m
  \x1b[1mrevoke\x1b[0m \x1b[35m[options]\x1b[0m            \x1b[90mPermanently revoke an agent's attestation (irreversible)\x1b[0m

\x1b[1m\x1b[35mGLOBAL OPTIONS:\x1b[0m
  \x1b[1m--base-url\x1b[0m \x1b[33m<url>\x1b[0m          \x1b[90mUse a custom registry URL (default: https://creduent.idevsec.com)\x1b[0m
  \x1b[1m--help\x1b[0m                    \x1b[90mShow this help message\x1b[0m

\x1b[1m\x1b[35mINIT OPTIONS:\x1b[0m
  \x1b[1m--agent\x1b[0m \x1b[33m<uri>\x1b[0m             \x1b[90mCanonical agent URI (e.g. creduent://myorg/mybot)\x1b[0m
  \x1b[1m--owner\x1b[0m \x1b[33m<owner>\x1b[0m           \x1b[90mOwner name/identifier\x1b[0m
  \x1b[1m--domain\x1b[0m \x1b[33m<domain>\x1b[0m         \x1b[90mAgent's DNS domain (e.g. myorg.com)\x1b[0m
  \x1b[1m--endpoint\x1b[0m \x1b[33m<url>\x1b[0m         \x1b[90mAgent's API endpoint (e.g. https://api.myorg.com/agent)\x1b[0m
  \x1b[1m--capabilities\x1b[0m \x1b[33m<list>\x1b[0m     \x1b[90mComma-separated capability tags (e.g. "chat,search")\x1b[0m
  \x1b[1m-y, --yes\x1b[0m                 \x1b[90mSkip interactive prompts and use defaults\x1b[0m
  \x1b[1m-f, --force\x1b[0m               \x1b[90mOverwrite existing private_key.pem and agent.json files\x1b[0m

\x1b[1m\x1b[35mREGISTER OPTIONS:\x1b[0m
  \x1b[1m--agent\x1b[0m \x1b[33m<uri>\x1b[0m             \x1b[90mCanonical agent URI (e.g. creduent://myorg/mybot)\x1b[0m
  \x1b[1m--domain\x1b[0m \x1b[33m<domain>\x1b[0m         \x1b[90mAgent's DNS domain (e.g. myorg.com)\x1b[0m
  \x1b[1m--json-url\x1b[0m \x1b[33m<url>\x1b[0m         \x1b[90mURL serving the agent.json metadata file\x1b[0m
  \x1b[1m--auto-dns\x1b[0m                 \x1b[90mAuto-provision DNS via Domain Connect before registering\x1b[0m
  \x1b[1m--cloudflare-token\x1b[0m \x1b[33m<tok>\x1b[0m  \x1b[90mDirectly provision DNS record via Cloudflare API token\x1b[0m
  \x1b[1m--meta\x1b[0m \x1b[33mkey=value\x1b[0m          \x1b[90mCustom metadata key-value pair (can be used multiple times)\x1b[0m

\x1b[1m\x1b[35mDNS OPTIONS:\x1b[0m
  \x1b[1m--domain\x1b[0m \x1b[33m<domain>\x1b[0m         \x1b[90mTarget apex or subdomain (defaults to agent.json)\x1b[0m
  \x1b[1m--agent\x1b[0m \x1b[33m<uri>\x1b[0m             \x1b[90mAgent URI (defaults to agent.json)\x1b[0m
  \x1b[1m--public-key\x1b[0m \x1b[33m<key>\x1b[0m        \x1b[90mAgent Ed25519 public key (defaults to agent.json)\x1b[0m
  \x1b[1m--cloudflare-token\x1b[0m \x1b[33m<tok>\x1b[0m  \x1b[90mDirectly provision via Cloudflare API token without browser\x1b[0m

\x1b[1m\x1b[35mRENEW OPTIONS:\x1b[0m
  \x1b[1m--agent\x1b[0m \x1b[33m<uri>\x1b[0m             \x1b[90mAgent URI to renew\x1b[0m
  \x1b[1m--days\x1b[0m \x1b[33m<number>\x1b[0m           \x1b[90mDays from now for new expiry (default: 30, server enforces a 30-day maximum)\x1b[0m
  \x1b[1m--key\x1b[0m \x1b[33m<path>\x1b[0m              \x1b[90mPath to private key PEM (default: private_key.pem)\x1b[0m

\x1b[1m\x1b[35mWEBHOOK OPTIONS:\x1b[0m
  \x1b[1m--agent\x1b[0m \x1b[33m<uri>\x1b[0m             \x1b[90mAgent URI\x1b[0m
  \x1b[1m--url\x1b[0m \x1b[33m<webhook-url>\x1b[0m       \x1b[90mWebhook target URL (only for webhook register)\x1b[0m
  \x1b[1m--key\x1b[0m \x1b[33m<path>\x1b[0m              \x1b[90mPath to private key PEM (default: private_key.pem)\x1b[0m
  \x1b[1m--secret\x1b[0m \x1b[33m<secret>\x1b[0m          \x1b[90mWebhook pre-shared secret (for webhook verify, or use CREDUENT_WEBHOOK_SECRET env)\x1b[0m
  \x1b[1m--sig\x1b[0m \x1b[33m<hex>\x1b[0m               \x1b[90mHMAC hex signature from X-Creduent-Signature256 header (for webhook verify)\x1b[0m
  \x1b[1m--ts\x1b[0m \x1b[33m<unix-ts>\x1b[0m           \x1b[90mTimestamp from X-Creduent-Timestamp header (for webhook verify)\x1b[0m
  \x1b[1m--payload\x1b[0m \x1b[33m<json>\x1b[0m         \x1b[90mJSON string payload to verify (for webhook verify, or pipe via stdin)\x1b[0m

\x1b[1m\x1b[35mDISCOVER OPTIONS:\x1b[0m
  \x1b[1m--as\x1b[0m \x1b[33m<my-agent-uri>\x1b[0m       \x1b[90mYour agent's URI for authenticated discovery\x1b[0m
  \x1b[1m--key\x1b[0m \x1b[33m<path>\x1b[0m              \x1b[90mPath to private key PEM (default: private_key.pem)\x1b[0m

\x1b[1m\x1b[33mEXAMPLES:\x1b[0m
  \x1b[90m# Initialize a new agent identity interactively\x1b[0m
  $ \x1b[1mcreduent init\x1b[0m

  \x1b[90m# Initialize automatically with flags\x1b[0m
  $ \x1b[1mcreduent init\x1b[0m --agent creduent://myorg/mybot --domain myorg.com -y

  \x1b[90m# Resolve an agent's record\x1b[0m
  $ \x1b[1mcreduent resolve\x1b[0m creduent://idevsec/steward

  \x1b[90m# Verify agent trust level\x1b[0m
  $ \x1b[1mcreduent verify\x1b[0m creduent://idevsec/steward

  \x1b[90m# Register an agent\x1b[0m
  $ \x1b[1mcreduent register\x1b[0m --agent creduent://myorg/mybot --domain myorg.com --json-url https://myorg.com/.well-known/creduent.json

  \x1b[90m# Renew agent attestation validity\x1b[0m
  $ \x1b[1mcreduent renew\x1b[0m --agent creduent://myorg/mybot --days 180

  \x1b[90m# Register a webhook for agent events\x1b[0m
  $ \x1b[1mcreduent webhook register\x1b[0m --agent creduent://myorg/mybot --url https://example.com/hooks/attestation

  \x1b[90m# Discover capabilities of an agent\x1b[0m
  $ \x1b[1mcreduent discover\x1b[0m creduent://idevsec/steward
  \x1b[1m\x1b[35mREVOKE OPTIONS:\x1b[0m
  \x1b[1m--agent\x1b[0m \x1b[33m<uri>\x1b[0m             \x1b[90mAgent URI to permanently revoke\x1b[0m
  \x1b[1m--key\x1b[0m \x1b[33m<path>\x1b[0m              \x1b[90mPath to private key PEM (default: private_key.pem)\x1b[0m
  \x1b[1m--reason\x1b[0m \x1b[33m<text>\x1b[0m           \x1b[90mOptional reason for revocation\x1b[0m
  \x1b[1m-y, --yes\x1b[0m                 \x1b[90mSkip confirmation prompt\x1b[0m

  `);
}

export function parseFlags(args: string[]) {
    const flags: Record<string, string> = {};
    const meta: Record<string, string> = {};
    for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg === "--meta" && args[i + 1]) {
            const [k, v] = args[i + 1].split("=");
            if (k && v) meta[k] = v;
            i++;
        } else if (arg.startsWith("--")) {
            const flagName = arg.slice(2);
            const nextArg = args[i + 1];
            if (nextArg && !nextArg.startsWith("-")) {
                flags[flagName] = nextArg;
                i++;
            } else {
                flags[flagName] = "true";
            }
        } else if (arg.startsWith("-")) {
            const flagName = arg.slice(1);
            const nextArg = args[i + 1];
            if (nextArg && !nextArg.startsWith("-")) {
                flags[flagName] = nextArg;
                i++;
            } else {
                flags[flagName] = "true";
            }
        }
    }
    return { flags, meta };
}

function printRecord(record: any) {
    console.log(`
\x1b[1m\x1b[32m┌── CREDUENT AGENT ATTESTATION RECORD ───────────────────────────────────\x1b[0m
\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mAgent ID\x1b[0m    : \x1b[36m${record.agent_id}\x1b[0m
\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mIssuer\x1b[0m      : \x1b[90m${record.issuer}\x1b[0m
\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mTrust Level\x1b[0m : \x1b[1m\x1b[33m${record.level.toUpperCase()}\x1b[0m
\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mDomain\x1b[0m      : \x1b[4m${record.domain}\x1b[0m
\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mPublic Key\x1b[0m  : \x1b[35m${record.public_key}\x1b[0m
\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mIssued At\x1b[0m   : ${record.issued_at}
\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mExpires At\x1b[0m  : ${record.expires_at}
\x1b[1m\x1b[32m└────────────────────────────────────────────────────────────────────────\x1b[0m
`);
}

function askQuestion(query: string): Promise<string> {
    const rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout,
    });
    return new Promise((resolve) => {
        rl.question(query, (answer) => {
            rl.close();
            resolve(answer.trim());
        });
    });
}

async function promptUser(question: string, defaultValue: string): Promise<string> {
    const answer = await askQuestion(`${question} [${defaultValue}]: `);
    return answer || defaultValue;
}

async function main() {
    if (!command || command === "--help" || command === "-h" || command === "help") {
        printHelp();
        process.exit(0);
    }

    const { flags, meta } = parseFlags(args.slice(1));
    const clientOptions: ClientOptions = {};
    if (flags["base-url"]) {
        clientOptions.baseUrl = flags["base-url"];
    }
    if ("no-cache" in flags) {
        clientOptions.noCache = true;
    }
    const adminKey = process.env.CREDUENT_ADMIN_KEY;
    if (adminKey) {
        clientOptions.headers = {
            "CREDUENT-ADMIN-KEY": adminKey,
        };
    }



    // ── init ─────────────────────────────────────────────────────────────────
    if (command === "init") {
        const privateKeyPath = "private_key.pem";
        const agentJsonPath = "agent.json";

        const force = "force" in flags || "f" in flags || args.includes("-f") || args.includes("--force");
        if (!force) {
            if (existsSync(privateKeyPath)) {
                console.error(
                    `\x1b[1m\x1b[31mError: ${privateKeyPath} already exists. Aborting to prevent overwriting existing keys. Use --force to override.\x1b[0m`
                );
                process.exit(1);
            }
            if (existsSync(agentJsonPath)) {
                console.error(
                    `\x1b[1m\x1b[31mError: ${agentJsonPath} already exists. Aborting to prevent overwriting metadata. Use --force to override.\x1b[0m`
                );
                process.exit(1);
            }
        }

        let agent = flags["agent"];
        let owner = flags["owner"];
        let domain = flags["domain"];
        let endpoint = flags["endpoint"];
        let capabilitiesStr = flags["capabilities"];
        const skipPrompts = "yes" in flags || "y" in flags || args.includes("-y") || args.includes("--yes");

        if (!skipPrompts) {
            console.log("\x1b[1m\x1b[36m◆ Initializing Creduent Agent Identity\x1b[0m");
            console.log("\x1b[90mPlease answer the following prompts to construct your agent.json:\x1b[0m\n");

            agent = await promptUser("Agent ID (URI)", agent || "creduent://myorg/mybot");
            owner = await promptUser("Owner name", owner || "My Organization");
            domain = await promptUser("DNS domain", domain || "myorg.com");
            endpoint = await promptUser("Endpoint URL", endpoint || "https://api.myorg.com/agent");
            capabilitiesStr = await promptUser("Capabilities (comma-separated)", capabilitiesStr || "chat, search");
        } else {
            agent = agent || "creduent://myorg/mybot";
            owner = owner || `mailto:admin@${domain || "myorg.com"}`;
            domain = domain || "myorg.com";
            endpoint = endpoint || "https://api.myorg.com/agent";
            capabilitiesStr = capabilitiesStr || "chat, search";
        }

        if (owner && !owner.startsWith("mailto:") && !owner.startsWith("https://")) {
            owner = owner.includes("@") ? `mailto:${owner}` : `mailto:admin@${domain || "myorg.com"}`;
        }

        const capabilities = capabilitiesStr
            ? capabilitiesStr
                  .split(",")
                  .map((c) => c.trim())
                  .filter(Boolean)
            : [];

        console.log(`\n\x1b[36mGenerating Ed25519 key pair...\x1b[0m`);
        const { privateKeyPem, publicKeyStr } = generateKeys();

        const draftDoc = {
            version: "1.0",
            agent_id: agent,
            owner,
            public_key: publicKeyStr,
            endpoint,
            capabilities,
        };

        console.log(`\x1b[36mSigning agent.json metadata...\x1b[0m`);
        const signedDoc = signDocument(draftDoc, privateKeyPem);

        try {
            await fs.writeFile(privateKeyPath, privateKeyPem, { encoding: "utf-8", mode: 0o600 });
            console.log(
                `\x1b[1m\x1b[32mPrivate key saved to:\x1b[0m ${privateKeyPath} \x1b[90m(KEEP THIS SECRET!)\x1b[0m`
            );

            await fs.writeFile(agentJsonPath, JSON.stringify(signedDoc, null, 2), "utf-8");
            console.log(`\x1b[1m\x1b[32mSigned agent.json saved to:\x1b[0m ${agentJsonPath}\n`);

            console.log(`\x1b[1m\x1b[33mYOUR PUBLIC KEY:\x1b[0m`);
            console.log(`  \x1b[36m${publicKeyStr}\x1b[0m\n`);

            console.log(`\x1b[1m\x1b[32mSetup completed successfully!\x1b[0m`);
            console.log(`To publish and verify this identity:`);
            console.log(
                `  1. Host \x1b[1mcreduent.json\x1b[0m at: \x1b[4mhttps://${domain}/.well-known/creduent.json\x1b[0m`
            );
            console.log(
                `  2. Bind Domain DNS (1-Click via Domain Connect):`
            );
            console.log(
                `     \x1b[1mcreduent dns --domain ${domain}\x1b[0m`
            );
            console.log(
                `     \x1b[90m(Or manually add TXT _creduent.${domain} -> v=creduent1; agent=${agent}; k=${publicKeyStr})\x1b[0m`
            );
            console.log(`  3. Register your agent:`);
            console.log(
                `     \x1b[1mcreduent register --agent ${agent} --domain ${domain} --json-url https://${domain}/.well-known/creduent.json --auto-dns\x1b[0m\n`
            );

            if (flags["auto-dns"] === "true") {
                console.log(`\n\x1b[36mRunning 1-click Domain Connect DNS provisioning...\x1b[0m`);
                await runDomainConnectLoopback({
                    domain,
                    agentId: agent,
                    publicKey: publicKeyStr,
                });
            }
        } catch (err) {
            console.error(`\x1b[1m\x1b[31mError writing files:\x1b[0m ${err}`);
            process.exit(1);
        }
    }

    // ── resolve ──────────────────────────────────────────────────────────────
    else if (command === "resolve") {
        const uri = args[1];
        if (!uri) {
            console.error(
                "\x1b[1m\x1b[31mError: Please provide an agent URI.\x1b[0m\n\x1b[90m   Usage: creduent resolve creduent://domain/name\x1b[0m"
            );
            process.exit(1);
        }
        try {
            console.log(`\n\x1b[36mResolving:\x1b[0m \x1b[1m${uri}\x1b[0m`);
            const record = await resolveAgent(uri, clientOptions);
            printRecord(record);
        } catch (err) {
            if (err instanceof AgentNotFoundError) {
                console.error(`\x1b[1m\x1b[31mAgent not found:\x1b[0m ${uri}`);
            } else if (err instanceof CreduentError) {
                console.error(`\x1b[1m\x1b[31mRegistry error:\x1b[0m ${err.message}`);
            } else {
                console.error(`\x1b[1m\x1b[31mUnexpected error:\x1b[0m ${err}`);
            }
            process.exit(1);
        }
    }

    // ── verify ───────────────────────────────────────────────────────────────
    else if (command === "verify") {
        const uri = args[1];
        if (!uri) {
            console.error(
                "\x1b[1m\x1b[31mError: Please provide an agent URI.\x1b[0m\n\x1b[90m   Usage: creduent verify creduent://domain/name\x1b[0m"
            );
            process.exit(1);
        }
        try {
            console.log(`\n\x1b[36mVerifying:\x1b[0m \x1b[1m${uri}\x1b[0m`);
            const result = await verifyAgent(uri, clientOptions);
            if (result.valid) {
                console.log(`\x1b[1m\x1b[32mCryptographically VERIFIED!\x1b[0m`);
                console.log(`\x1b[90mAgent ID:\x1b[0m     \x1b[36m${result.agent_id}\x1b[0m`);
                const doc = result.document;
                const owner = doc?.version === "2.0" ? doc.identity?.owner : doc?.owner;
                const caps = doc?.version === "2.0" ? doc.policy?.capabilities : doc?.capabilities;
                console.log(`\x1b[90mOwner:\x1b[0m        ${owner || "Unknown"}`);
                console.log(`\x1b[90mCapabilities:\x1b[0m ${(caps || []).join(", ")}\n`);
            } else {
                console.log(`\x1b[1m\x1b[31mVerification failed:\x1b[0m ${result.reason}\n`);
                process.exit(1);
            }
        } catch (err) {
            if (err instanceof CreduentError) {
                console.error(`\x1b[1m\x1b[31mRegistry error:\x1b[0m ${err.message}`);
            } else {
                console.error(`\x1b[1m\x1b[31mUnexpected error:\x1b[0m ${err}`);
            }
            process.exit(1);
        }
    }

    // ── register ─────────────────────────────────────────────────────────────
    else if (command === "register") {
        const agent = flags["agent"];
        const domain = flags["domain"];
        const jsonUrl = flags["json-url"];
        const autoDns = flags["auto-dns"] === "true";
        const cfToken = flags["cloudflare-token"] || process.env.CLOUDFLARE_API_TOKEN;

        if (!agent || !domain || !jsonUrl) {
            console.error("\x1b[1m\x1b[31mError: Missing required flags.\x1b[0m");
            console.error(
                "\x1b[90m   Usage: creduent register --agent <uri> --domain <domain> --json-url <url> [--auto-dns]\x1b[0m"
            );
            process.exit(1);
        }

        // Pre-registration DNS auto-provisioning
        if (cfToken || autoDns) {
            let publicKey = flags["public-key"];
            if (!publicKey && existsSync("./agent.json")) {
                try {
                    const doc = JSON.parse(await fs.readFile("./agent.json", "utf-8"));
                    publicKey = doc.public_key;
                } catch {}
            }

            if (cfToken) {
                if (!publicKey) {
                    console.error("\x1b[1m\x1b[31mError: Public key required for DNS provisioning. Pass --public-key or ensure agent.json exists.\x1b[0m");
                    process.exit(1);
                }
                console.log(`\n\x1b[36mProvisioning DNS record via Cloudflare API token...\x1b[0m`);
                const cfResult = await provisionCloudflareDirect({
                    domain,
                    agentId: agent,
                    publicKey,
                    cfToken,
                });
                if (cfResult.success) {
                    console.log(`\x1b[1m\x1b[32m✔ Cloudflare TXT record provisioned successfully!\x1b[0m`);
                } else {
                    console.warn(`\x1b[33m⚠ Cloudflare API warning: ${cfResult.error}\x1b[0m`);
                }
            } else if (autoDns) {
                if (!publicKey) {
                    console.error("\x1b[1m\x1b[31mError: Public key required for Domain Connect. Pass --public-key or ensure agent.json exists.\x1b[0m");
                    process.exit(1);
                }
                console.log(`\n\x1b[36mInitiating Domain Connect 1-click DNS provisioning...\x1b[0m`);
                const dcResult = await runDomainConnectLoopback({
                    domain,
                    agentId: agent,
                    publicKey,
                });
                if (dcResult.success) {
                    console.log(`\x1b[1m\x1b[32m✔ DNS record confirmed by ${dcResult.providerName || "Registrar"}!\x1b[0m\n`);
                } else {
                    console.warn(`\x1b[33m⚠ Domain Connect setup was not completed (${dcResult.error || "Manual setup required"}). Proceeding with registration check...\x1b[0m`);
                }
            }
        }

        try {
            console.log(`\n\x1b[36mRegistering agent:\x1b[0m \x1b[1m${agent}\x1b[0m`);
            const record = await registerAgent(
                { agent_id: agent, domain, agent_json_url: jsonUrl, metadata: meta },
                clientOptions
            );
            console.log("\x1b[1m\x1b[32mAgent registered successfully!\x1b[0m");
            printRecord(record);
        } catch (err) {
            if (err instanceof CreduentError) {
                console.error(`\x1b[1m\x1b[31mRegistry error:\x1b[0m ${err.message}`);
            } else {
                console.error(`\x1b[1m\x1b[31mUnexpected error:\x1b[0m ${err}`);
            }
            process.exit(1);
        }
    }

    // ── dns ──────────────────────────────────────────────────────────────────
    else if (command === "dns" || command === "domain-connect") {
        let domain = flags["domain"];
        let agent = flags["agent"];
        let publicKey = flags["public-key"];
        const cfToken = flags["cloudflare-token"] || process.env.CLOUDFLARE_API_TOKEN;

        // Auto-load from agent.json if present
        if ((!domain || !agent || !publicKey) && existsSync("./agent.json")) {
            try {
                const doc = JSON.parse(await fs.readFile("./agent.json", "utf-8"));
                if (!agent) agent = doc.agent_id;
                if (!publicKey) publicKey = doc.public_key;
                if (!domain && agent) {
                    const match = agent.match(/^agent:\/\/([^/]+)/);
                    if (match && match[1].includes(".")) {
                        domain = match[1];
                    }
                }
            } catch {}
        }

        if (!domain || !agent || !publicKey) {
            console.error("\x1b[1m\x1b[31mError: Missing required parameters.\x1b[0m");
            console.error("\x1b[90m   Usage: creduent dns --domain <domain> --agent <uri> --public-key <key>\x1b[0m");
            console.error("\x1b[90m   (Or run inside a directory containing an agent.json file)\x1b[0m");
            process.exit(1);
        }

        console.log(`\n\x1b[36mConfiguring DNS for agent:\x1b[0m \x1b[1m${agent}\x1b[0m (\x1b[4m${domain}\x1b[0m)`);

        if (cfToken) {
            console.log(`\x1b[36mDirectly provisioning via Cloudflare API token...\x1b[0m`);
            const cfResult = await provisionCloudflareDirect({
                domain,
                agentId: agent,
                publicKey,
                cfToken,
            });
            if (cfResult.success) {
                console.log(`\x1b[1m\x1b[32m✔ Cloudflare TXT record created successfully!\x1b[0m`);
                console.log(`  TXT _creduent.${domain} -> v=creduent1; agent=${agent}; k=${publicKey}`);
            } else {
                console.error(`\x1b[1m\x1b[31mCloudflare error: ${cfResult.error}\x1b[0m`);
                process.exit(1);
            }
        } else {
            const dcResult = await runDomainConnectLoopback({
                domain,
                agentId: agent,
                publicKey,
            });
            if (dcResult.success) {
                console.log(`\x1b[1m\x1b[32m✔ DNS record confirmed by ${dcResult.providerName || "Registrar"}!\x1b[0m`);
                console.log(`\x1b[36mYou can now register your agent:\x1b[0m`);
                console.log(`  \x1b[1mcreduent register --agent ${agent} --domain ${domain} --json-url https://${domain}/.well-known/creduent.json\x1b[0m\n`);
            } else {
                console.error(`\x1b[1m\x1b[31mDomain Connect error: ${dcResult.error || "Failed"}\x1b[0m`);
                process.exit(1);
            }
        }
    }

    // ── renew ────────────────────────────────────────────────────────────────
    else if (command === "renew") {
        const agent = flags["agent"];
        const daysStr = flags["days"];
        const keyPath = flags["key"] || "./private_key.pem";

        if (!agent) {
            console.error(
                "\x1b[1m\x1b[31mError: Please provide an agent URI via --agent.\x1b[0m\n\x1b[90m   Usage: creduent renew --agent <uri> [--days <number>] [--key <path>]\x1b[0m"
            );
            process.exit(1);
        }

        const days = daysStr ? parseInt(daysStr, 10) : 30;
        if (isNaN(days)) {
            console.error("\x1b[1m\x1b[31mError: Invalid value for --days.\x1b[0m");
            process.exit(1);
        }

        try {
            const { loadPrivateKey, signPayload } = await import("./crypto.js");
            const privateKeyPem = loadPrivateKey(keyPath);

            // Calculates new_expires_at as now + days in UTC ISO format (no ms)
            const newExpiresAtDate = new Date();
            newExpiresAtDate.setDate(newExpiresAtDate.getDate() + days);
            const new_expires_at = newExpiresAtDate.toISOString().replace(/\.\d{3}/, "");

            const payload = {
                agent_id: agent,
                new_expires_at,
            };

            console.log(`\n\x1b[36mSigning renewal request for agent:\x1b[0m \x1b[1m${agent}\x1b[0m`);
            const signature = signPayload(payload, privateKeyPem);

            console.log(`\x1b[36mSending renewal request to registry...\x1b[0m`);
            const record = await (
                await import("./client.js")
            ).renewAgent({ agent_id: agent, new_expires_at, signature }, clientOptions);

            console.log("\x1b[1m\x1b[32mAgent renewed successfully!\x1b[0m");
            printRecord(record);
        } catch (err: any) {
            console.error(`\x1b[1m\x1b[31mError:\x1b[0m ${err.message || err}`);
            process.exit(1);
        }
    }

    // ── webhook ──────────────────────────────────────────────────────────────
    else if (command === "webhook") {
        const subCommand = args[1];
        if (subCommand === "register") {
            const agent = flags["agent"];
            const url = flags["url"];
            const keyPath = flags["key"] || "./private_key.pem";

            if (!agent || !url) {
                console.error("\x1b[1m\x1b[31mError: Missing required flags.\x1b[0m");
                console.error(
                    "\x1b[90m   Usage: creduent webhook register --agent <uri> --url <webhook-url> [--key <path>]\x1b[0m"
                );
                process.exit(1);
            }

            try {
                const { loadPrivateKey, signPayload } = await import("./crypto.js");
                const privateKeyPem = loadPrivateKey(keyPath);

                const payload = {
                    agent_id: agent,
                    webhook_url: url,
                };

                console.log(`\n\x1b[36mSigning webhook registration for agent:\x1b[0m \x1b[1m${agent}\x1b[0m`);
                const signature = signPayload(payload, privateKeyPem);

                console.log(`\x1b[36mRegistering webhook URL: ${url}...\x1b[0m`);
                const result = await (
                    await import("./client.js")
                ).registerWebhook({ agent_id: agent, webhook_url: url, signature }, clientOptions);
                console.log("\x1b[1m\x1b[32mWebhook registered successfully!\x1b[0m");
                console.log(`\x1b[90mAgent ID:\x1b[0m    \x1b[36m${result.agent_id}\x1b[0m`);
                console.log(`\x1b[90mWebhook URL:\x1b[0m \x1b[4m${result.webhook_url}\x1b[0m\n`);
            } catch (err: any) {
                console.error(`\x1b[1m\x1b[31mError:\x1b[0m ${err.message || err}`);
                process.exit(1);
            }
        } else if (subCommand === "query") {
            const agent = flags["agent"];
            if (!agent) {
                console.error(
                    "\x1b[1m\x1b[31mError: Please provide an agent URI via --agent.\x1b[0m\n\x1b[90m   Usage: creduent webhook query --agent <uri>\x1b[0m"
                );
                process.exit(1);
            }

            try {
                console.log(`\n\x1b[36mQuerying webhook for:\x1b[0m \x1b[1m${agent}\x1b[0m`);
                const result = await (await import("./client.js")).queryWebhook(agent, clientOptions);
                console.log(`\x1b[90mAgent ID:\x1b[0m    \x1b[36m${result.agent_id}\x1b[0m`);
                console.log(`\x1b[90mWebhook URL:\x1b[0m \x1b[4m${result.webhook_url}\x1b[0m\n`);
            } catch (err: any) {
                console.error(`\x1b[1m\x1b[31mError:\x1b[0m ${err.message || err}`);
                process.exit(1);
            }
        } else if (subCommand === "verify") {
            const secret = flags["secret"] || process.env.CREDUENT_WEBHOOK_SECRET;
            const signatureHex = flags["sig"];
            const timestamp = flags["ts"];
            let payloadJson = flags["payload"];

            if (!secret) {
                console.error(
                    "\x1b[1m\x1b[31mError: Missing webhook secret.\x1b[0m\n\x1b[90m   Provide via --secret <key> or CREDUENT_WEBHOOK_SECRET env var.\x1b[0m"
                );
                process.exit(1);
            }
            if (!signatureHex) {
                console.error(
                    "\x1b[1m\x1b[31mError: Missing --sig <X-Creduent-Signature256 header value>.\x1b[0m"
                );
                process.exit(1);
            }
            if (!timestamp) {
                console.error(
                    "\x1b[1m\x1b[31mError: Missing --ts <X-Creduent-Timestamp header value>.\x1b[0m"
                );
                process.exit(1);
            }

            // Read payload from --payload flag or stdin
            if (!payloadJson) {
                payloadJson = readFileSync("/dev/stdin", "utf-8").trim();
            }

            let payloadObj: object;
            try {
                payloadObj = JSON.parse(payloadJson);
            } catch {
                console.error("\x1b[1m\x1b[31mError: Failed to parse payload as JSON.\x1b[0m");
                process.exit(1);
            }

            try {
                const { verifyWebhookSignature } = await import("./crypto.js");
                const valid = verifyWebhookSignature(secret, signatureHex, timestamp, payloadObj);
                if (valid) {
                    console.log("\x1b[1m\x1b[32m✓ Webhook signature is VALID.\x1b[0m");
                    process.exit(0);
                } else {
                    console.error("\x1b[1m\x1b[31m✗ Webhook signature is INVALID.\x1b[0m");
                    process.exit(1);
                }
            } catch (err: any) {
                console.error(`\x1b[1m\x1b[31mError:\x1b[0m ${err.message || err}`);
                process.exit(1);
            }
        } else {
            console.error("\x1b[1m\x1b[31mError: Invalid webhook sub-command. Must be 'register', 'query', or 'verify'.\x1b[0m");
            console.error(
                "\x1b[90m   Usage:\x1b[0m\n     creduent webhook register --agent <uri> --url <url>\n     creduent webhook query --agent <uri>\n     creduent webhook verify --secret <key> --sig <hex> --ts <ts> --payload <json>\x1b[0m"
            );
            process.exit(1);
        }
    }

    // ── discover ─────────────────────────────────────────────────────────────
    else if (command === "discover") {
        const capQuery = flags["capability"];
        if (capQuery) {
            try {
                const res = await discoverAgentsByCapability({
                    capability: capQuery,
                    baseUrl: flags["base-url"] || undefined,
                    protocol: flags["protocol"] || undefined,
                    trustLevel: flags["trust-level"] || undefined,
                    limit: flags["limit"] ? Number(flags["limit"]) : undefined,
                    federated: Boolean(flags["federated"]),
                });
                console.log(JSON.stringify(res, null, 2));
                return;
            } catch (err: any) {
                console.error(`Capability discovery failed: ${err?.message || err}`);
                process.exit(1);
            }
        }

        const targetUri = args[1];
        const asAgent = flags["as"];
        const keyPath = flags["key"] || "./private_key.pem";

        if (!targetUri) {
            console.error(
                "\x1b[1m\x1b[31mError: Please provide a target agent URI or --capability <cap> to discover.\x1b[0m\n\x1b[90m   Usage: creduent discover <target-uri> [--as <my-agent-uri>] [--key <path>]\n          creduent discover --capability <cap> [--protocol <p>] [--trust-level <lvl>] [--federated]\x1b[0m"
            );
            process.exit(1);
        }

        try {
            let myAgentId: string | undefined;
            let privateKeyPem: string | undefined;

            if (asAgent) {
                const { loadPrivateKey } = await import("./crypto.js");
                myAgentId = asAgent;
                privateKeyPem = loadPrivateKey(keyPath);
                console.log(`\n\x1b[36mDiscovering (Authenticated as ${asAgent}):\x1b[0m \x1b[1m${targetUri}\x1b[0m`);
            } else {
                console.log(`\n\x1b[36mDiscovering (Public):\x1b[0m \x1b[1m${targetUri}\x1b[0m`);
            }

            const result = await (
                await import("./client.js")
            ).discoverAgent(targetUri, myAgentId, privateKeyPem, clientOptions);

            if (result.error && !result.capabilities) {
                console.error(`\x1b[1m\x1b[31mDiscovery failed:\x1b[0m ${result.error}`);
                process.exit(1);
            }

            console.log(
                `\x1b[1m\x1b[32m┌── DISCOVERY RESULTS ───────────────────────────────────────────────────\x1b[0m`
            );
            console.log(
                `\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mTarget Agent\x1b[0m  : \x1b[36m${result.target_agent_id}\x1b[0m`
            );
            console.log(
                `\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mEndpoint\x1b[0m      : \x1b[4m${result.endpoint || "N/A"}\x1b[0m`
            );
            console.log(
                `\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mAuthenticated\x1b[0m : ${result.authenticated ? "\x1b[1m\x1b[32mYES (Private Capabilities Included)\x1b[0m" : "\x1b[1m\x1b[33mNO (Public Capabilities Only)\x1b[0m"}`
            );
            if (result.error) {
                console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mWarning/Error\x1b[0m : \x1b[31m${result.error}\x1b[0m`);
            }
            console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mCapabilities\x1b[0m  :`);
            if (result.capabilities && result.capabilities.length > 0) {
                for (const cap of result.capabilities) {
                    const capStr = typeof cap === "object" ? JSON.stringify(cap) : cap;
                    console.log(`\x1b[1m\x1b[32m│\x1b[0m    - \x1b[35m${capStr}\x1b[0m`);
                }
            } else {
                console.log(`\x1b[1m\x1b[32m│\x1b[0m    (None listed)`);
            }
        } catch (err: any) {
            console.error(`\x1b[1m\x1b[31mUnexpected error:\x1b[0m ${err.message || err}`);
            process.exit(1);
        }
    }

    // ── did ──────────────────────────────────────────────────────────────────
    else if (command === "did") {
        const subCommand = args[1];
        const target = args[2] || flags["agent"];
        if (subCommand === "resolve" || !subCommand) {
            const inputUri = target || subCommand;
            if (!inputUri || inputUri === "resolve") {
                console.error("\x1b[1m\x1b[31mError: Please provide an agent URI or DID string.\x1b[0m\n\x1b[90m   Usage: creduent did resolve <agent_id|did>\x1b[0m");
                process.exit(1);
            }

            try {
                const { agentToDid, didToAgent, agentToDidDocument } = await import("./crypto.js");
                let agentId = inputUri;
                if (inputUri.startsWith("did:")) {
                    agentId = didToAgent(inputUri);
                }
                const didCreduent = agentToDid(agentId, { method: "creduent" });
                const didWeb = agentToDid(agentId, { method: "web" });

                console.log(`\n\x1b[1m\x1b[32m┌── W3C DID INTEROPERABILITY ───────────────────────────────────────────\x1b[0m`);
                console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mAgent ID\x1b[0m     : \x1b[36m${agentId}\x1b[0m`);
                console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mdid:creduent\x1b[0m : \x1b[35m${didCreduent}\x1b[0m`);
                console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mdid:web\x1b[0m      : \x1b[4m${didWeb}\x1b[0m`);
                
                try {
                    const record = await resolveAgent(agentId, clientOptions);
                    const didDoc = agentToDidDocument(record, { method: "creduent" });
                    console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mW3C DID Document\x1b[0m:\n${JSON.stringify(didDoc, null, 2).split("\n").map(l => `\x1b[1m\x1b[32m│\x1b[0m    ${l}`).join("\n")}`);
                } catch {
                    const fallbackDoc = agentToDidDocument({ agent_id: agentId }, { method: "creduent" });
                    console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mW3C DID Document (Offline/Fallback)\x1b[0m:\n${JSON.stringify(fallbackDoc, null, 2).split("\n").map(l => `\x1b[1m\x1b[32m│\x1b[0m    ${l}`).join("\n")}`);
                }
                console.log(`\x1b[1m\x1b[32m└────────────────────────────────────────────────────────────────────────\x1b[0m\n`);
            } catch (err: any) {
                console.error(`\x1b[1m\x1b[31mDID Error:\x1b[0m ${err.message || err}`);
                process.exit(1);
            }
        }
    } else if (command === "audit") {
        const positionalTarget = args[1] && !args[1].startsWith("-") ? args[1] : undefined;
        const target = positionalTarget || flags["domain"] || flags["target"];
        if (!target) {
            console.error("\x1b[1m\x1b[31mError:\x1b[0m Missing target domain or agent URI. Usage: creduent audit <domain|uri> [--json]");
            process.exit(1);
        }
        const jsonOutput = "json" in flags;
        const report = await auditDomain(target, clientOptions);

        if (jsonOutput) {
            console.log(JSON.stringify(report, null, 2));
        } else {
            const statusBadge = report.passed
                ? "\x1b[1m\x1b[32mPASS\x1b[0m"
                : "\x1b[1m\x1b[31mFAIL\x1b[0m";
            console.log(`\n\x1b[1m\x1b[36mCreduent Audit\x1b[0m (${report.domain}) - ${statusBadge}`);
            console.log(`  Agent ID   : ${report.summary.agentId ?? "unknown"}`);
            console.log(`  Manifest   : ${report.summary.manifestSource} (v${report.summary.version ?? "?"})`);
            console.log(`  Protocol   : ${report.summary.protocol ?? "unspecified"}`);
            console.log(`  Attestation: ${report.summary.attestationLevel}`);
            console.log("\nChecks:");
            for (const c of report.checks) {
                const icon =
                    c.status === "pass"
                        ? "\x1b[32m[PASS]\x1b[0m"
                        : c.status === "warn"
                        ? "\x1b[33m[WARN]\x1b[0m"
                        : "\x1b[31m[FAIL]\x1b[0m";
                const ms = c.latencyMs !== undefined ? ` (${c.latencyMs}ms)` : "";
                console.log(`  ${icon} ${c.name}: ${c.detail}${ms}`);
            }
            console.log("");
        }
        process.exit(report.passed ? 0 : 1);
    } else if (command === "revoke") {
        // ── revoke ───────────────────────────────────────────────────────────────
        const agentUri = flags["agent"] || args[1];
        if (!agentUri) {
            console.error(`\x1b[1m\x1b[31mError:\x1b[0m --agent <uri> is required for revoke.`);
            process.exit(1);
        }

        const keyPath = flags["key"] || "private_key.pem";
        if (!existsSync(keyPath)) {
            console.error(`\x1b[1m\x1b[31mError:\x1b[0m Private key not found at "${keyPath}".`);
            process.exit(1);
        }

        const reason = flags["reason"] || undefined;
        const skipConfirm = flags["yes"] === "true" || flags["y"] === "true";

        if (!skipConfirm) {
            console.warn(`\n\x1b[1m\x1b[31m⚠  WARNING: Revocation is PERMANENT and IRREVERSIBLE.\x1b[0m`);
            console.warn(`\x1b[90m   Agent: ${agentUri}\x1b[0m\n`);
            const confirm = await askQuestion(`Type the agent URI to confirm revocation: `);
            if (confirm.trim() !== agentUri.trim()) {
                console.error(`\x1b[1m\x1b[31mAborted.\x1b[0m URI did not match.`);
                process.exit(1);
            }
        }

        try {
            const privateKeyPem = await fs.readFile(keyPath, "utf-8");
            const revokePayloadObj = { agent_id: agentUri, ...(reason ? { reason } : {}) };
            const signature = signPayload(revokePayloadObj, privateKeyPem);

            const result = await revokeAgent(
                { agent_id: agentUri, signature, reason },
                clientOptions
            );

            console.log(`\n\x1b[1m\x1b[32m┌── REVOCATION RESULT ───────────────────────────────────────────────────\x1b[0m`);
            console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mAgent ID\x1b[0m : \x1b[36m${result.agent_id}\x1b[0m`);
            console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mStatus\x1b[0m   : \x1b[1m\x1b[31m${result.status?.toUpperCase()}\x1b[0m`);
            if (result.message) {
                console.log(`\x1b[1m\x1b[32m│\x1b[0m  \x1b[1mMessage\x1b[0m  : \x1b[90m${result.message}\x1b[0m`);
            }
            console.log(`\x1b[1m\x1b[32m└────────────────────────────────────────────────────────────────────────\x1b[0m\n`);
        } catch (err: any) {
            if (err instanceof CreduentError) {
                console.error(`\x1b[1m\x1b[31mRevocation failed:\x1b[0m ${err.message}`);
            } else {
                console.error(`\x1b[1m\x1b[31mUnexpected error:\x1b[0m ${err.message || err}`);
            }
            process.exit(1);
        }
    } else if (command === "federation") {
        const sub = args[1];
        try {
            if (sub === "nodes") {
                const data = await fetchFederationNodes(flags["base-url"] || undefined);
                console.log(JSON.stringify(data, null, 2));
            } else if (sub === "metadata") {
                const targetUrl = args[2];
                if (!targetUrl) {
                    console.error("Usage: creduent federation metadata <https://registry-url>");
                    process.exit(1);
                }
                const meta = await fetchRegistryMetadata(targetUrl);
                console.log(JSON.stringify(meta, null, 2));
            } else {
                console.error("Usage: creduent federation <nodes|metadata> [url]");
                process.exit(1);
            }
        } catch (err: any) {
            console.error(`Federation command failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else if (command === "endorse") {
        const sub = args[1];
        try {
            if (sub === "verify") {
                const filePath = args[2];
                if (!filePath) {
                    console.error("Usage: creduent endorse verify <endorsement.json> [--agent <uri>] [--claim-type <type>]");
                    process.exit(1);
                }
                const raw = await fs.readFile(resolve(filePath), "utf-8");
                const endorsement = JSON.parse(raw);
                const expectedAgentId = flags["agent"];
                const requiredClaimType = flags["claim-type"];
                const res = await verifyThirdPartyEndorsement(endorsement, {
                    expectedAgentId,
                    requiredClaimType,
                });
                console.log(JSON.stringify(res, null, 2));
                if (!res.valid) process.exit(1);
            } else if (sub === "list") {
                const agentUri = args[2];
                if (!agentUri) {
                    console.error("Usage: creduent endorse list <agent-uri>");
                    process.exit(1);
                }
                const data = await fetchAgentEndorsements(agentUri, flags["base-url"] || undefined);
                console.log(JSON.stringify(data, null, 2));
            } else {
                console.error("Usage: creduent endorse <verify|list> <target>");
                process.exit(1);
            }
        } catch (err: any) {
            console.error(`Endorse command failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else if (command === "ephemeral") {
        const sub = args[1];
        try {
            if (sub === "verify") {
                const filePath = args[2];
                if (!filePath) {
                    console.error(
                        "Usage: creduent ephemeral verify <pointer.json> [--parent-pubkey <ed25519:...>] [--capability <cap>]"
                    );
                    process.exit(1);
                }
                const raw = await fs.readFile(resolve(filePath), "utf-8");
                const pointer = JSON.parse(raw);
                let parentPub = flags["parent-pubkey"];
                let parentCaps: string[] | undefined;
                if (!parentPub) {
                    const parentId = String(pointer?.parent_agent_id ?? "");
                    if (!parentId) {
                        console.error("Pointer missing parent_agent_id; pass --parent-pubkey.");
                        process.exit(1);
                    }
                    const { verify } = await import("@idevsec/creduent");
                    const parentRes: any = await verify(parentId);
                    if (!parentRes?.valid || !parentRes?.document) {
                        console.error(`Parent resolution failed: ${parentRes?.reason || "invalid"}`);
                        process.exit(1);
                    }
                    parentPub =
                        parentRes.document.public_key ||
                        parentRes.document.identity?.keys?.[0]?.public_key;
                    parentCaps =
                        parentRes.document.capabilities ||
                        parentRes.document.policy?.capabilities;
                }
                const res = await verifyEphemeralPointerOffline(pointer, parentPub, {
                    parentCapabilities: parentCaps,
                    requiredCapability: flags["capability"] || undefined,
                });
                console.log(JSON.stringify(res, null, 2));
                if (!res.valid) process.exit(1);
            } else {
                console.error("Usage: creduent ephemeral verify <pointer.json> --parent-pubkey <ed25519:...>");
                process.exit(1);
            }
        } catch (err: any) {
            console.error(`Ephemeral command failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else if (command === "protocol") {
        const sub = args[1];
        const usePs = flags["no-powershell"] === "true" ? false : true;
        const asJson = flags["json"] === "true";
        try {
            if (sub === "install") {
                const res = installProtocolHandler({ powershell: usePs });
                if (asJson) {
                    console.log(JSON.stringify(res, null, 2));
                } else {
                    console.log(`\x1b[1m\x1b[32m✓ Creduent protocol handler installed (${res.platform})\x1b[0m`);
                    for (const d of res.details) console.log(`  - ${d}`);
                    if (res.powershellHookInstalled) {
                        console.log(`  - Run ". $PROFILE" (or open a new terminal) to use bare creduent:// URIs in PowerShell.`);
                    }
                }
            } else if (sub === "uninstall") {
                const res = uninstallProtocolHandler({ powershell: usePs });
                if (asJson) {
                    console.log(JSON.stringify(res, null, 2));
                } else {
                    console.log(`\x1b[1m\x1b[32m✓ Creduent protocol handler removed (${res.platform})\x1b[0m`);
                    for (const item of res.removed) console.log(`  - Removed ${item}`);
                }
            } else if (sub === "status") {
                const status = getProtocolStatus();
                if (asJson) {
                    console.log(JSON.stringify(status, null, 2));
                } else {
                    console.log(`Platform          : ${status.platform}`);
                    console.log(`OS Handler        : ${status.osHandlerInstalled ? "installed" : "not installed"}`);
                    if (status.osHandlerCommand) console.log(`Handler Command   : ${status.osHandlerCommand}`);
                    if (status.platform === "win32") {
                        console.log(`PowerShell Hook   : ${status.powershellHookInstalled ? "installed" : "not installed"}`);
                        if (status.powershellProfilePath) console.log(`PowerShell Profile: ${status.powershellProfilePath}`);
                    }
                }
            } else {
                console.error("Usage: creduent protocol <install|uninstall|status> [--no-powershell] [--json]");
                process.exit(1);
            }
        } catch (err: any) {
            console.error(`Protocol command failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else if (command === "open") {
        const rawTarget = args[1];
        if (!rawTarget) {
            console.error("Usage: creduent open <creduent://domain/agent> [--cli] [--json]");
            process.exit(1);
        }
        try {
            const canonical = normalizeCreduentUri(rawTarget);
            if (flags["cli"] === "true") {
                const record = await resolveAgent(canonical, clientOptions);
                console.log(JSON.stringify(record, null, 2));
            } else {
                const openedUrl = openResolverInBrowser(canonical, flags["base-url"] || undefined);
                if (flags["json"] === "true") {
                    console.log(JSON.stringify({ uri: canonical, resolver_url: openedUrl }, null, 2));
                } else {
                    console.log(`Opened ${canonical} -> ${openedUrl}`);
                }
            }
        } catch (err: any) {
            console.error(`Open command failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else if (command === "export") {
        const filePath = args[1];
        const fmt = (flags["format"] || "nanda").toLowerCase();
        if (!filePath || (fmt !== "nanda" && fmt !== "oasf")) {
            console.error("Usage: creduent export <manifest-or-attestation.json> --format <nanda|oasf>");
            process.exit(1);
        }
        try {
            const raw = await fs.readFile(resolve(filePath), "utf-8");
            const doc = JSON.parse(raw);
            console.log(JSON.stringify(projectAgentFacts(doc, fmt as "nanda" | "oasf"), null, 2));
        } catch (err: any) {
            console.error(`Export command failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else if (command === "http-sign") {
        const method = args[1];
        const url = args[2];
        const keyPath = flags["key"];
        const keyid = flags["keyid"];
        if (!method || !url || !keyPath || !keyid) {
            console.error("Usage: creduent http-sign <METHOD> <URL> --key <private-key.pem> --keyid <creduent://...> [--body <json>]");
            process.exit(1);
        }
        try {
            const pem = await fs.readFile(resolve(keyPath), "utf-8");
            const signed = signHttpRequestCli({
                method,
                url,
                privateKeyPem: pem,
                keyid,
                body: flags["body"] || undefined,
            });
            console.log(JSON.stringify(signed, null, 2));
        } catch (err: any) {
            console.error(`http-sign failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else if (command === "cimd") {
        const creduentUri = args[1];
        const clientId = flags["client-id"];
        const clientName = flags["name"] || "Creduent Agent";
        const pubkey = flags["pubkey"];
        if (!creduentUri || !clientId || !pubkey) {
            console.error("Usage: creduent cimd <creduent://...> --client-id <https://...> --pubkey <ed25519:...> [--name <name>] [--scope <s1,s2>]");
            process.exit(1);
        }
        try {
            const scopes = flags["scope"] ? flags["scope"].split(",").map((s) => s.trim()).filter(Boolean) : [];
            console.log(JSON.stringify(exportCimdCli({ creduentUri, clientId, clientName, publicKey: pubkey, scopes }), null, 2));
        } catch (err: any) {
            console.error(`cimd failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else if (command === "policy-eval") {
        const policyPath = args[1];
        const agentId = flags["agent"];
        const action = flags["action"];
        if (!policyPath || !agentId || !action) {
            console.error("Usage: creduent policy-eval <policy.json> --agent <creduent://...> --action <action> [--http-sig] [--delegated] [--caps <a,b>]");
            process.exit(1);
        }
        try {
            const policy = JSON.parse(await fs.readFile(resolve(policyPath), "utf-8"));
            const caps = flags["caps"] ? flags["caps"].split(",").map((s) => s.trim()).filter(Boolean) : [];
            const decision = evaluatePolicyCli(policy, {
                agentId,
                action,
                httpSignatureValid: flags["http-sig"] === "true",
                delegationValid: flags["delegated"] === "true",
                effectiveCapabilities: caps,
            });
            console.log(JSON.stringify(decision, null, 2));
            if (decision.decision !== "allow") process.exit(2);
        } catch (err: any) {
            console.error(`policy-eval failed: ${err?.message || err}`);
            process.exit(1);
        }
    } else {
        console.error(`\x1b[1m\x1b[31mUnknown command:\x1b[0m "${command}"`);
        printHelp();
        process.exit(1);
    }
}

const isEntrypoint =
    process.argv[1] &&
    (process.argv[1].endsWith("cli.js") || process.argv[1].endsWith("cli.ts") || process.argv[1].endsWith("creduent"));
if (isEntrypoint) {
    main();
}
