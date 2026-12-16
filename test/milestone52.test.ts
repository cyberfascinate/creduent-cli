import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { evaluatePolicyCli, exportCimdCli, signHttpRequestCli } from "../src/milestone52.js";

describe("creduent-cli Milestone 5.2 (http-sign, cimd, policy-eval)", () => {
    it("signs RFC 9421 request, exports CIMD, and evaluates APO policy", () => {
        const { publicKey, privateKey } = generateKeyPairSync("ed25519");
        const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
        const pubDer = publicKey.export({ type: "spki", format: "der" });
        const pubStr = `ed25519:${pubDer.subarray(pubDer.length - 32).toString("base64")}`;

        const hdrs = signHttpRequestCli({
            method: "POST",
            url: "https://mcp.acme.com/v1/tools",
            privateKeyPem: privPem,
            keyid: "creduent://acme.com/orchestrator",
            body: '{"tool":"invoice.read"}',
        });
        assert.ok(hdrs["Content-Digest"]?.startsWith("sha-256=:"));
        assert.ok(hdrs["Signature-Input"]?.includes('keyid="creduent://acme.com/orchestrator"'));
        assert.ok(hdrs["Signature"]?.startsWith("sig1=:"));

        const cimd = exportCimdCli({
            creduentUri: "creduent://acme.com/orchestrator",
            clientId: "https://acme.com/.well-known/creduent-oauth.json",
            clientName: "Acme Orchestrator",
            publicKey: pubStr,
            scopes: ["invoice.read"],
        });
        assert.equal((cimd as any).jwks.keys[0].kty, "OKP");

        const decision = evaluatePolicyCli(
            {
                require_http_signature: true,
                require_delegation: true,
                rules: [{ id: "allow-read", effect: "allow", actions: ["invoice.read"], required_capabilities: ["invoice.read"] }],
            },
            {
                agentId: "creduent://acme.com/orchestrator",
                action: "invoice.read",
                httpSignatureValid: true,
                delegationValid: true,
                effectiveCapabilities: ["invoice.read"],
            }
        );
        assert.equal(decision.decision, "allow");
        assert.equal(decision.matched_rule_id, "allow-read");
    });
});
