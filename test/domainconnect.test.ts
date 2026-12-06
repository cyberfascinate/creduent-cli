import { test, describe } from "node:test";
import assert from "node:assert";
import { discoverDomainConnect, validateBrowserUrl } from "../src/domainconnect.js";
import { parseFlags } from "../src/cli.js";

describe("Domain Connect Module Tests", () => {
    test("discoverDomainConnect returns valid settings for Cloudflare-managed domain", async () => {
        const settings = await discoverDomainConnect("idevsec.com");
        assert.ok(settings !== null, "Expected Domain Connect settings for idevsec.com");
        assert.strictEqual(typeof settings.providerDisplayName, "string");
        assert.ok(settings.urlSyncUX.includes("cloudflare.com"), "Expected Cloudflare UX URL");
    });

    test("discoverDomainConnect returns null for unsupported or invalid domain", async () => {
        const settings = await discoverDomainConnect("invalid-non-existent-subdomain-123456789.org");
        assert.strictEqual(settings, null);
    });

    test("parseFlags correctly parses Domain Connect flags", () => {
        const args = ["--auto-dns", "--cloudflare-token", "cf_tok_12345"];
        const { flags } = parseFlags(args);

        assert.strictEqual(flags["auto-dns"], "true");
        assert.strictEqual(flags["cloudflare-token"], "cf_tok_12345");
    });

    test("validateBrowserUrl allows https URLs and rejects unsafe protocols or control chars", () => {
        const ok = validateBrowserUrl("https://dash.cloudflare.com/domainconnect?domain=example.com");
        assert.ok(ok.startsWith("https://dash.cloudflare.com/"));
        assert.throws(() => validateBrowserUrl("javascript:alert(1)"), /Unsafe browser URL protocol/i);
        assert.throws(() => validateBrowserUrl("http://example.com/callback"), /Unsafe browser URL protocol/i);
        assert.throws(() => validateBrowserUrl("https://example.com/\ncalc"), /control characters|Invalid browser URL/i);
    });
});

