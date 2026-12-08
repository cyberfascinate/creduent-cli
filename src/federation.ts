import { canonicalize, verifySignature } from "@idevsec/creduent";

const DEFAULT_BASE_URL = "https://creduent.idevsec.com";

export function assertSafeHttpsUrl(rawUrl: string): string {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "https:") {
        throw new Error(`SSRF Guard: unsupported scheme '${parsed.protocol}'; expected 'https:'`);
    }
    if (parsed.username || parsed.password) {
        throw new Error("SSRF Guard: URL userinfo credentials are not permitted");
    }
    const host = parsed.hostname.toLowerCase();
    if (
        host === "localhost" ||
        host === "127.0.0.1" ||
        host === "::1" ||
        host === "0.0.0.0" ||
        host === "169.254.169.254" ||
        host.endsWith(".local") ||
        host.endsWith(".internal")
    ) {
        throw new Error(`SSRF Guard: blocked private/local host '${host}'`);
    }
    if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(host)) {
        throw new Error(`SSRF Guard: blocked private IPv4 host '${host}'`);
    }
    return rawUrl.trim().replace(/\/+$/, "");
}

export async function fetchFederationNodes(baseUrl: string = DEFAULT_BASE_URL): Promise<any> {
    const safeBase = assertSafeHttpsUrl(baseUrl);
    const res = await fetch(`${safeBase}/federation/nodes`, {
        headers: { Accept: "application/json" },
    });
    if (!res.ok) {
        throw new Error(`Failed to fetch federation nodes: HTTP ${res.status}`);
    }
    return res.json();
}

export async function fetchRegistryMetadata(registryUrl: string): Promise<any> {
    const safeBase = assertSafeHttpsUrl(registryUrl);
    const res = await fetch(`${safeBase}/.well-known/creduent-registry.json`, {
        headers: { Accept: "application/json" },
    });
    if (!res.ok) {
        throw new Error(`Failed to fetch registry metadata: HTTP ${res.status}`);
    }
    return res.json();
}

export async function fetchAgentEndorsements(
    agentId: string,
    baseUrl: string = DEFAULT_BASE_URL
): Promise<any> {
    const safeBase = assertSafeHttpsUrl(baseUrl);
    const encoded = encodeURIComponent(agentId);
    const res = await fetch(`${safeBase}/attest/${encoded}/endorsements`, {
        headers: { Accept: "application/json" },
    });
    if (!res.ok) {
        throw new Error(`Failed to fetch endorsements: HTTP ${res.status}`);
    }
    return res.json();
}

export interface EndorsementVerifyOptions {
    expectedAgentId?: string;
    requiredClaimType?: string;
    trustedAttesterKeys?: string[];
}

export interface EndorsementVerifyResult {
    valid: boolean;
    agent_id: string;
    attester_id: string;
    claim_type: string;
    reason: string;
}

export async function verifyThirdPartyEndorsement(
    endorsement: Record<string, any>,
    opts: EndorsementVerifyOptions = {}
): Promise<EndorsementVerifyResult> {
    const agentId = String(endorsement?.agent_id ?? "");
    const attesterId = String(endorsement?.attester_id ?? "");
    const claimType = String(endorsement?.claim_type ?? "");
    const attesterPub = String(endorsement?.attester_public_key ?? "");

    const fail = (reason: string): EndorsementVerifyResult => ({
        valid: false,
        agent_id: agentId,
        attester_id: attesterId,
        claim_type: claimType,
        reason,
    });

    if (!agentId || !attesterId || !claimType) {
        return fail("Missing agent_id, attester_id, or claim_type");
    }
    if (opts.expectedAgentId && agentId !== opts.expectedAgentId) {
        return fail(`Endorsement agent_id '${agentId}' does not match '${opts.expectedAgentId}'`);
    }
    if (opts.requiredClaimType && claimType !== opts.requiredClaimType) {
        return fail(`Endorsement claim_type '${claimType}' does not match '${opts.requiredClaimType}'`);
    }
    if (opts.trustedAttesterKeys && !opts.trustedAttesterKeys.includes(attesterPub)) {
        return fail("Attester public key is not in trustedAttesterKeys");
    }
    if (endorsement?.evidence_url) {
        try {
            assertSafeHttpsUrl(String(endorsement.evidence_url));
        } catch (err: any) {
            return fail(err?.message || String(err));
        }
    }

    const expMs = Date.parse(String(endorsement?.expires_at ?? ""));
    if (!Number.isFinite(expMs) || expMs <= Date.now()) {
        return fail("Endorsement is expired or has invalid expires_at");
    }

    const rawSig = String(endorsement?.signature ?? "");
    if (!rawSig || !attesterPub.startsWith("ed25519:")) {
        return fail("Missing signature or invalid attester_public_key");
    }
    const sigB64 = rawSig.startsWith("ed25519:") ? rawSig.slice("ed25519:".length) : rawSig;
    const body: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(endorsement)) {
        if (k !== "signature") body[k] = v;
    }

    const sigOk = await verifySignature(attesterPub, sigB64, canonicalize(body));
    if (!sigOk) {
        return fail("Invalid third-party endorsement signature");
    }

    return {
        valid: true,
        agent_id: agentId,
        attester_id: attesterId,
        claim_type: claimType,
        reason: "ok",
    };
}

export interface CapabilityQueryOptions {
    capability: string;
    baseUrl?: string;
    protocol?: string;
    trustLevel?: string;
    limit?: number;
    federated?: boolean;
}

export async function discoverAgentsByCapability(opts: CapabilityQueryOptions): Promise<any> {
    const cap = (opts.capability || "").trim();
    if (!cap) {
        throw new Error("capability must be a non-empty string");
    }
    const safeBase = assertSafeHttpsUrl(opts.baseUrl || DEFAULT_BASE_URL);
    const limit = Math.max(1, Math.min(Math.trunc(opts.limit ?? 50), 100));
    const params = new URLSearchParams({
        capability: cap,
        disclosure: "minimal",
        limit: String(limit),
    });
    if (opts.protocol) params.set("protocol", opts.protocol.trim());
    if (opts.trustLevel) params.set("trust_level", opts.trustLevel.trim());
    if (opts.federated) params.set("federated", "true");

    const res = await fetch(`${safeBase}/agents?${params.toString()}`, {
        headers: { Accept: "application/json" },
    });
    if (!res.ok) {
        throw new Error(`Capability discovery failed: HTTP ${res.status}`);
    }
    return res.json();
}

export async function verifyEphemeralPointerOffline(
    pointer: Record<string, any>,
    parentPublicKey: string,
    opts: {
        parentCapabilities?: string[];
        requiredCapability?: string;
        maxTtlSeconds?: number;
    } = {}
): Promise<{ valid: boolean; subagent_id: string; reason: string }> {
    const parentId = String(pointer?.parent_agent_id ?? "");
    const subId = String(pointer?.subagent_id ?? "");
    const subPub = String(pointer?.subagent_public_key ?? "");
    const caps: string[] = Array.isArray(pointer?.capabilities) ? pointer.capabilities : [];
    const fail = (reason: string) => ({ valid: false, subagent_id: subId, reason });

    if (pointer?.type !== "EphemeralSubagentPointer") return fail("Invalid pointer type");
    if (!parentId || !subId.startsWith(`${parentId.split("#")[0]}#ephemeral:`)) {
        return fail("subagent_id must be anchored to parent_agent_id#ephemeral:");
    }
    if (!subPub.startsWith("ed25519:")) return fail("Invalid subagent_public_key");

    const issuedMs = Date.parse(String(pointer?.issued_at ?? ""));
    const expiresMs = Date.parse(String(pointer?.expires_at ?? ""));
    if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
        return fail("Invalid issued_at or expires_at timestamp");
    }
    if (expiresMs <= Date.now()) return fail("Ephemeral pointer expired");

    const maxTtl = opts.maxTtlSeconds ?? 3600;
    const ttlSec = (expiresMs - issuedMs) / 1000;
    if (ttlSec <= 0 || ttlSec > maxTtl) return fail(`Ephemeral pointer TTL exceeds ${maxTtl}s`);

    if (opts.parentCapabilities) {
        const allowed = new Set(opts.parentCapabilities);
        if (!allowed.has("*") && caps.some((c) => !allowed.has(c))) {
            return fail("Privilege escalation: capabilities exceed parent capabilities");
        }
    }
    if (opts.requiredCapability && !caps.includes(opts.requiredCapability) && !caps.includes("*")) {
        return fail(`Required capability '${opts.requiredCapability}' missing`);
    }

    const sigB64 = String(pointer?.signature ?? "");
    if (!sigB64) return fail("Missing signature");
    const unsigned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(pointer)) {
        if (k !== "signature") unsigned[k] = v;
    }
    const ok = await verifySignature(parentPublicKey, sigB64, canonicalize(unsigned));
    return ok ? { valid: true, subagent_id: subId, reason: "ok" } : fail("Invalid signature");
}

export function projectAgentFacts(
    agent: Record<string, any>,
    format: "nanda" | "oasf" = "nanda"
): Record<string, any> {
    const ident = typeof agent?.identity === "object" && agent.identity ? agent.identity : {};
    const policy = typeof agent?.policy === "object" && agent.policy ? agent.policy : {};
    const agentId = String(agent?.agent_id || ident.agent_id || "").trim();
    if (!agentId) {
        throw new Error("agent_id is required to export AgentFacts");
    }
    const clean = agentId.replace(/^[a-z]+:\/\//i, "").split("#")[0];
    const parts = clean.split("/");
    const did = parts.length >= 2 ? `did:creduent:${parts[0]}:${parts.slice(1).join(":")}` : agentId;
    const pubKey = agent?.public_key || ident?.keys?.[0]?.public_key || "";
    const endpoint = agent?.endpoint || ident?.endpoint || "";
    const caps: string[] = Array.isArray(agent?.capabilities)
        ? agent.capabilities
        : Array.isArray(policy?.capabilities)
        ? policy.capabilities
        : [];
    const protocol = agent?.protocol || ident?.protocol || "https";
    const trustLevel = String(agent?.trust_level || agent?.level || "verified");
    const name = String(agent?.name || ident?.name || agentId.split("/").pop() || agentId);

    if (format === "oasf") {
        return {
            schema_version: "0.7.0",
            agent_id: agentId,
            did,
            name,
            skills: caps.map((c) => ({ name: c })),
            locators: endpoint ? [{ type: protocol, url: endpoint }] : [],
            extensions: {
                creduent: {
                    public_key: pubKey,
                    trust_level: trustLevel,
                    protocol,
                    status_list: agent?.status_list ?? null,
                },
            },
        };
    }
    const out: Record<string, any> = {
        schema: "nanda:AgentFacts/v1",
        agent_id: agentId,
        did,
        name,
        trust_level: trustLevel,
        endpoints: endpoint ? [{ protocol, url: endpoint }] : [],
        capabilities: caps,
        verification: {
            public_key: pubKey,
            status_list: agent?.status_list ?? null,
        },
    };
    if (agent?.expires_at) out.valid_until = agent.expires_at;
    return out;
}

