import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
    normalizeCreduentUri,
    buildResolverUrl,
    buildWindowsHandlerCommand,
    buildPowerShellHookBlock,
    applyPowerShellHookToContent,
    buildMacOsInfoPlist,
    buildLinuxDesktopEntry,
    POWERSHELL_HOOK_START,
    POWERSHELL_HOOK_END,
} from "../src/protocol.js";

describe("CREDUENT protocol handler helpers", () => {
    it("normalizes creduent://, web+creduent://, agent://, and bare URIs", () => {
        assert.equal(normalizeCreduentUri("creduent://idevsec/steward"), "creduent://idevsec/steward");
        assert.equal(normalizeCreduentUri("web+creduent://idevsec/steward"), "creduent://idevsec/steward");
        assert.equal(normalizeCreduentUri("agent://acme.com/bot"), "agent://acme.com/bot");
        assert.equal(normalizeCreduentUri("cyberhavox/havox-ai"), "creduent://cyberhavox/havox-ai");
        assert.equal(normalizeCreduentUri(' "creduent://acme.com/a" '), "creduent://acme.com/a");
    });

    it("rejects empty, whitespace, or unsupported schemes", () => {
        assert.throws(() => normalizeCreduentUri(""));
        assert.throws(() => normalizeCreduentUri("creduent://acme.com/bad agent"));
        assert.throws(() => normalizeCreduentUri("https://acme.com/agent"));
        assert.throws(() => normalizeCreduentUri("creduent:///missing-host"));
    });

    it("builds encoded resolver URLs and rejects unsafe base URLs", () => {
        const url = buildResolverUrl("web+creduent://idevsec/steward");
        assert.equal(
            url,
            "https://creduent.idevsec.com/resolver?uri=creduent%3A%2F%2Fidevsec%2Fsteward"
        );
        assert.equal(
            buildResolverUrl("creduent://idevsec/steward", "http://localhost:3000/"),
            "http://localhost:3000/resolver?uri=creduent%3A%2F%2Fidevsec%2Fsteward"
        );
        assert.throws(() => buildResolverUrl("creduent://idevsec/steward", "https://evil.com/&calc.exe"));
        assert.throws(() => buildResolverUrl("creduent://idevsec/steward", "javascript:alert(1)"));
        assert.throws(() => buildResolverUrl("creduent://idevsec/steward", "http://evil.com"));
    });

    it("builds Windows, macOS, and Linux handler templates", () => {
        const winCmd = buildWindowsHandlerCommand("C:\\Program Files\\nodejs\\node.exe", "C:\\cli.js");
        assert.equal(winCmd, '"C:\\Program Files\\nodejs\\node.exe" "C:\\cli.js" open "%1"');

        const plist = buildMacOsInfoPlist();
        assert.ok(plist.includes("<string>creduent</string>"));
        assert.ok(plist.includes("CFBundleURLSchemes"));

        const desktop = buildLinuxDesktopEntry("/usr/bin/node", "/usr/lib/cli.js");
        assert.ok(desktop.includes("MimeType=x-scheme-handler/creduent;x-scheme-handler/web+creduent;"));
        assert.ok(desktop.includes('Exec="/usr/bin/node" "/usr/lib/cli.js" open %u'));
    });

    it("idempotently adds and removes the PowerShell $PROFILE hook block", () => {
        const initial = "# Existing profile\nSet-Alias ll Get-ChildItem\n";
        const installed = applyPowerShellHookToContent(initial, true);
        assert.ok(installed.includes(POWERSHELL_HOOK_START));
        assert.ok(installed.includes(POWERSHELL_HOOK_END));
        assert.ok(installed.includes("CommandNotFoundAction"));
        assert.ok(installed.includes("Set-Alias ll Get-ChildItem"));

        // Installing a second time should not duplicate
        const installedTwice = applyPowerShellHookToContent(installed, true);
        assert.equal(installedTwice, installed);

        // Removing restores original content cleanly
        const removed = applyPowerShellHookToContent(installed, false);
        assert.equal(removed, initial);
        assert.ok(buildPowerShellHookBlock().includes(".GetNewClosure()"));
    });
});

