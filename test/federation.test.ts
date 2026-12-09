import test from "node:test";
import assert from "node:assert/strict";
import { canonicalize } from "@idevsec/creduent";
import {
    assertSafeHttpsUrl,
    discoverAgentsByCapability,
    projectAgentFacts,
    verifyEphemeralPointerOffline,
    verifyThirdPartyEndorsement,
} from "../src/federation.js";

test("assertSafeHttpsUrl blocks non-https and SSRF hosts", () => {
    assert.equal(assertSafeHttpsUrl("https://creduent.idevsec.com/"), "https://creduent.idevsec.com");
    assert.throws(() => assertSafeHttpsUrl("http://creduent.idevsec.com"));
    assert.throws(() => assertSafeHttpsUrl("https://127.0.0.1/registry"));
    assert.throws(() => assertSafeHttpsUrl("https://169.254.169.254/latest"));
});

test("verifyThirdPartyEndorsement verifies valid endorsement and rejects tampered/wrong claim", async () => {
    const kp = await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
    const attesterPub = "ed25519:" + Buffer.from(rawPub).toString("base64");
    const future = new Date(Date.now() + 86_400_000).toISOString();

    const payload: Record<string, any> = {
        version: "1.0",
        agent_id: "creduent://acme.com/worker",
        attester_id: "creduent://auditor.sec/verifier",
        attester_public_key: attesterPub,
        claim_type: "security_audit",
        claims: { owasp_aisvs: "pass" },
        evidence_url: "https://auditor.sec/reports/acme.json",
        expires_at: future,
    };

    const sig = await globalThis.crypto.subtle.sign(
        "Ed25519",
        kp.privateKey,
        new TextEncoder().encode(canonicalize(payload))
    );
    const endorsement = { ...payload, signature: Buffer.from(sig).toString("base64") };

    const ok = await verifyThirdPartyEndorsement(endorsement, {
        expectedAgentId: "creduent://acme.com/worker",
        requiredClaimType: "security_audit",
        trustedAttesterKeys: [attesterPub],
    });
    assert.equal(ok.valid, true);

    const wrongClaim = await verifyThirdPartyEndorsement(endorsement, {
        requiredClaimType: "compliance",
    });
    assert.equal(wrongClaim.valid, false);

    const tampered = { ...endorsement, claims: { owasp_aisvs: "bypassed" } };
    const badSig = await verifyThirdPartyEndorsement(tampered);
    assert.equal(badSig.valid, false);
});

test("discoverAgentsByCapability enforces SSRF and minimal disclosure query params", async () => {
    await assert.rejects(() =>
        discoverAgentsByCapability({ capability: "invoice.read", baseUrl: "http://127.0.0.1:8000" })
    );

    const originalFetch = globalThis.fetch;
    let capturedUrl = "";
    globalThis.fetch = async (url) => {
        capturedUrl = String(url);
        return new Response(
            JSON.stringify({ agents: [], count: 0, disclosure: "minimal", federated_nodes: [] }),
            { status: 200, headers: { "Content-Type": "application/json" } }
        );
    };
    try {
        const res = await discoverAgentsByCapability({
            capability: "invoice.read",
            protocol: "mcp",
            federated: true,
        });
        assert.equal(res.disclosure, "minimal");
        assert.ok(capturedUrl.includes("capability=invoice.read"));
        assert.ok(capturedUrl.includes("disclosure=minimal"));
        assert.ok(capturedUrl.includes("protocol=mcp"));
        assert.ok(capturedUrl.includes("federated=true"));
    } finally {
        globalThis.fetch = originalFetch;
    }
});

test("verifyEphemeralPointerOffline verifies valid pointer and rejects escalation", async () => {
    const kp = await globalThis.crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
    const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
    const parentPub = "ed25519:" + Buffer.from(rawPub).toString("base64");
    const now = Date.now();
    const payload = {
        version: "1.0",
        type: "EphemeralSubagentPointer",
        parent_agent_id: "creduent://acme.com/orch",
        subagent_id: "creduent://acme.com/orch#ephemeral:1234",
        subagent_public_key: parentPub,
        capabilities: ["invoice.read"],
        issued_at: new Date(now).toISOString(),
        expires_at: new Date(now + 600_000).toISOString(),
        ttl_seconds: 600,
        nonce: "1234",
    };
    const sig = await globalThis.crypto.subtle.sign(
        "Ed25519",
        kp.privateKey,
        new TextEncoder().encode(canonicalize(payload))
    );
    const pointer = { ...payload, signature: Buffer.from(sig).toString("base64") };

    const ok = await verifyEphemeralPointerOffline(pointer, parentPub, {
        parentCapabilities: ["invoice.read", "audit.log"],
        requiredCapability: "invoice.read",
    });
    assert.equal(ok.valid, true);

    const esc = await verifyEphemeralPointerOffline(pointer, parentPub, {
        parentCapabilities: ["audit.log"],
    });
    assert.equal(esc.valid, false);
});

test("projectAgentFacts exports NANDA AgentFacts and OASF", () => {
    const att = {
        agent_id: "creduent://acme.com/billing",
        level: "verified",
        public_key: "ed25519:abc",
        endpoint: "https://agents.acme.com/billing",
        protocol: "mcp",
        capabilities: ["invoice.read"],
    };
    const nanda = projectAgentFacts(att, "nanda");
    assert.equal(nanda.schema, "nanda:AgentFacts/v1");
    assert.equal(nanda.did, "did:creduent:acme.com:billing");
    const oasf = projectAgentFacts(att, "oasf");
    assert.equal(oasf.schema_version, "0.7.0");
    assert.deepEqual(oasf.skills, [{ name: "invoice.read" }]);
});

