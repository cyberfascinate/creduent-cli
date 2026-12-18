import { createHash, createPrivateKey, createPublicKey, randomUUID, sign as cryptoSign } from "node:crypto";

export function computeContentDigest(body: string | Uint8Array): string {
    const buf = typeof body === "string" ? Buffer.from(body, "utf8") : Buffer.from(body);
    return `sha-256=:${createHash("sha256").update(buf).digest("base64")}:`;
}

export function signHttpRequestCli(params: {
    method: string;
    url: string;
    privateKeyPem: string;
    keyid: string;
    body?: string;
}): Record<string, string> {
    const methodUpper = params.method.toUpperCase();
    const components = ["@method", "@target-uri"];
    const emitted: Record<string, string> = {};
    const lines: string[] = [`"@method": ${methodUpper}`, `"@target-uri": ${params.url}`];

    if (params.body && params.body.length > 0) {
        const digest = computeContentDigest(params.body);
        emitted["Content-Digest"] = digest;
        components.push("content-digest");
        lines.push(`"content-digest": ${digest}`);
    }

    const created = Math.floor(Date.now() / 1000);
    const nonce = randomUUID();
    const compStr = components.map((c) => `"${c}"`).join(" ");
    const sigParams = `(${compStr});created=${created};keyid="${params.keyid}";alg="ed25519";nonce="${nonce}";tag="creduent-agent-http"`;
    lines.push(`"@signature-params": ${sigParams}`);

    const sigBase = lines.join("\n");
    const privKey = createPrivateKey(params.privateKeyPem);
    const sigB64 = cryptoSign(null, Buffer.from(sigBase, "ascii"), privKey).toString("base64");

    emitted["Signature-Input"] = `sig1=${sigParams}`;
    emitted["Signature"] = `sig1=:${sigB64}:`;
    return emitted;
}

export function exportCimdCli(params: {
    creduentUri: string;
    clientId: string;
    clientName: string;
    publicKey: string;
    scopes?: string[];
}): Record<string, unknown> {
    const trimmed = params.publicKey.trim();
    let rawPub: Buffer;
    if (trimmed.includes("BEGIN PUBLIC KEY")) {
        const der = createPublicKey(trimmed).export({ type: "spki", format: "der" });
        rawPub = der.subarray(der.length - 32);
    } else {
        const b64 = trimmed.startsWith("ed25519:") ? trimmed.slice(8) : trimmed;
        rawPub = Buffer.from(b64, "base64");
    }
    let clientUri = params.clientId;
    try {
        clientUri = new URL(params.clientId).origin;
    } catch {
        // keep as-is
    }
    return {
        client_id: params.clientId,
        client_name: params.clientName,
        client_uri: clientUri,
        creduent_uri: params.creduentUri,
        grant_types: ["authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"],
        response_types: ["code"],
        token_endpoint_auth_method: "private_key_jwt",
        scope: (params.scopes ?? []).join(" "),
        jwks: {
            keys: [
                {
                    kty: "OKP",
                    crv: "Ed25519",
                    use: "sig",
                    alg: "EdDSA",
                    kid: params.creduentUri,
                    x: rawPub.toString("base64url"),
                },
            ],
        },
    };
}

export function evaluatePolicyCli(
    policy: Record<string, any>,
    ctx: {
        agentId: string;
        action: string;
        method?: string;
        trustLevel?: string;
        httpSignatureValid?: boolean;
        delegationValid?: boolean;
        effectiveCapabilities?: string[];
    }
): { decision: string; reason: string; reason_code: string; matched_rule_id?: string } {
    const denied: string[] = policy.denied_agents || [];
    if (denied.includes(ctx.agentId)) {
        return { decision: "deny", reason: `Agent '${ctx.agentId}' denied`, reason_code: "POLICY_AGENT_DENIED" };
    }
    if (policy.require_http_signature && !ctx.httpSignatureValid) {
        return { decision: "deny", reason: "RFC 9421 HTTP signature required", reason_code: "POLICY_HTTP_SIG_REQUIRED" };
    }
    if (policy.require_delegation && !ctx.delegationValid) {
        return { decision: "deny", reason: "CDT delegation required", reason_code: "POLICY_DELEGATION_REQUIRED" };
    }
    const caps = new Set(ctx.effectiveCapabilities || []);
    for (const rule of policy.rules || []) {
        const actions: string[] = rule.actions || [];
        const matched = actions.some(
            (p) => p === "*" || p === ctx.action || (p.endsWith("*") && ctx.action.startsWith(p.slice(0, -1)))
        );
        if (!matched) continue;
        const reqCaps: string[] = rule.required_capabilities || [];
        const missing = reqCaps.filter((c) => !caps.has(c));
        if (missing.length > 0) {
            return {
                decision: "deny",
                reason: `Missing required capabilities: ${missing.join(", ")}`,
                reason_code: "POLICY_CAPABILITY_MISSING",
                matched_rule_id: rule.id,
            };
        }
        return {
            decision: rule.effect || "deny",
            reason: `Matched rule '${rule.id}'`,
            reason_code: `POLICY_RULE_${String(rule.effect || "deny").toUpperCase()}`,
            matched_rule_id: rule.id,
        };
    }
    return {
        decision: policy.default_effect === "allow" ? "allow" : "deny",
        reason: "No rule matched",
        reason_code: policy.default_effect === "allow" ? "POLICY_DEFAULT_ALLOW" : "POLICY_DEFAULT_DENY",
    };
}
