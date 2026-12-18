import { execFileSync, spawn } from "child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "fs";
import { homedir } from "os";
import { dirname, join, resolve } from "path";

export const DEFAULT_RESOLVER_BASE_URL = "https://creduent.idevsec.com";
export const POWERSHELL_HOOK_START = "# >>> creduent-cli protocol hook >>>";
export const POWERSHELL_HOOK_END = "# <<< creduent-cli protocol hook <<<";

export interface ProtocolInstallOptions {
    powershell?: boolean;
    cliEntryPath?: string;
    nodeExecPath?: string;
}

export interface ProtocolInstallResult {
    platform: NodeJS.Platform;
    installed: boolean;
    scheme: string;
    command: string;
    powershellHookInstalled: boolean;
    powershellProfilePath?: string;
    details: string[];
}

export interface ProtocolStatusResult {
    platform: NodeJS.Platform;
    osHandlerInstalled: boolean;
    osHandlerCommand?: string;
    powershellHookInstalled?: boolean;
    powershellProfilePath?: string;
}

/**
 * Normalize a creduent://, web+creduent://, agent://, or bare domain/agent target
 * into a canonical URI safe for resolver redirection and CLI lookup.
 */
export function normalizeCreduentUri(raw: string): string {
    const trimmed = String(raw ?? "").trim().replace(/^["']+|["']+$/g, "");
    if (!trimmed) {
        throw new Error("Empty agent URI.");
    }
    if (/[\s\r\n\0]/.test(trimmed)) {
        throw new Error("Agent URI must not contain whitespace or control characters.");
    }

    let normalized = trimmed;
    if (/^web\+creduent:\/\//i.test(normalized)) {
        normalized = "creduent://" + normalized.slice("web+creduent://".length);
    } else if (/^creduent:\/\//i.test(normalized)) {
        normalized = "creduent://" + normalized.slice("creduent://".length);
    } else if (/^agent:\/\//i.test(normalized)) {
        normalized = "agent://" + normalized.slice("agent://".length);
    } else if (!normalized.includes("://")) {
        normalized = `creduent://${normalized.replace(/^\/+/, "")}`;
    } else {
        throw new Error(`Unsupported URI scheme in "${trimmed}". Expected creduent:// or agent://.`);
    }

    const withoutScheme = normalized.replace(/^(creduent|agent):\/\//, "");
    if (!withoutScheme || withoutScheme.startsWith("/")) {
        throw new Error(`Invalid agent URI "${trimmed}". Missing host/namespace.`);
    }
    return normalized;
}

/**
 * Validate and normalize a resolver base URL (rejects shell metacharacters and unsafe schemes).
 */
export function validateResolverBaseUrl(baseUrl: string = DEFAULT_RESOLVER_BASE_URL): string {
    const raw = String(baseUrl ?? "").trim();
    if (!raw || /[\s\r\n\0&|<>^%"']/.test(raw)) {
        throw new Error(`Invalid resolver base URL "${baseUrl}".`);
    }
    let parsed: URL;
    try {
        parsed = new URL(raw);
    } catch {
        throw new Error(`Invalid resolver base URL "${baseUrl}".`);
    }
    const isLocalHttp =
        parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1");
    if (parsed.protocol !== "https:" && !isLocalHttp) {
        throw new Error(`Unsafe resolver base URL scheme "${parsed.protocol}". Expected https://.`);
    }
    if (parsed.username || parsed.password) {
        throw new Error("Resolver base URL must not contain credentials.");
    }
    return raw.replace(/\/+$/, "");
}

/**
 * Build the public resolver URL for a Creduent URI.
 */
export function buildResolverUrl(rawUri: string, baseUrl: string = DEFAULT_RESOLVER_BASE_URL): string {
    const canonical = normalizeCreduentUri(rawUri);
    const cleanBase = validateResolverBaseUrl(baseUrl);
    return `${cleanBase}/resolver?uri=${encodeURIComponent(canonical)}`;
}

/**
 * Build the Windows shell\\open\\command string for HKCU\\Software\\Classes\\creduent.
 */
export function buildWindowsHandlerCommand(
    nodeExecPath: string = process.execPath,
    cliEntryPath: string = resolve(process.argv[1] ?? "")
): string {
    return `"${nodeExecPath}" "${cliEntryPath}" open "%1"`;
}

/**
 * Build the PowerShell $PROFILE CommandNotFoundAction block for bare creduent:// invocations.
 */
export function buildPowerShellHookBlock(): string {
    return [
        POWERSHELL_HOOK_START,
        "$ExecutionContext.InvokeCommand.CommandNotFoundAction = {",
        "  param($name, $eventArgs)",
        "  if ($name -like 'creduent://*' -or $name -like 'web+creduent://*') {",
        "    $target = $name",
        "    $eventArgs.CommandScriptBlock = { creduent open $target }.GetNewClosure()",
        "    $eventArgs.StopSearch = $true",
        "  }",
        "}",
        POWERSHELL_HOOK_END,
    ].join("\n");
}

/**
 * Build a macOS Info.plist snippet registering the creduent URL scheme.
 */
export function buildMacOsInfoPlist(): string {
    return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>applet</string>
  <key>CFBundleIdentifier</key>
  <string>com.idevsec.creduent.protocol</string>
  <key>CFBundleName</key>
  <string>CreduentProtocol</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleVersion</key>
  <string>1.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>Creduent Agent Identity Protocol</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>creduent</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
`;
}

/**
 * Build a Linux XDG .desktop entry registering x-scheme-handler/creduent.
 */
export function buildLinuxDesktopEntry(
    nodeExecPath: string = process.execPath,
    cliEntryPath: string = resolve(process.argv[1] ?? "")
): string {
    return `[Desktop Entry]
Name=Creduent Protocol Handler
Comment=Resolve creduent:// AI agent identities
Exec="${nodeExecPath}" "${cliEntryPath}" open %u
Type=Application
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/creduent;x-scheme-handler/web+creduent;
`;
}

export function getWindowsPowerShellProfilePaths(userHome: string = homedir()): string[] {
    const docRoots: string[] = [];
    const candidates = [
        join(userHome, "Documents"),
        process.env.OneDrive ? join(process.env.OneDrive, "Documents") : "",
        process.env.OneDriveConsumer ? join(process.env.OneDriveConsumer, "Documents") : "",
    ].filter(Boolean);

    for (const dir of candidates) {
        if (!docRoots.includes(dir) && existsSync(dir)) {
            docRoots.push(dir);
        }
    }
    if (docRoots.length === 0) {
        docRoots.push(join(userHome, "Documents"));
    }

    const profiles: string[] = [];
    for (const docs of docRoots) {
        profiles.push(join(docs, "PowerShell", "Microsoft.PowerShell_profile.ps1"));
        profiles.push(join(docs, "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"));
    }
    return profiles;
}

/**
 * Idempotently insert or remove the guarded PowerShell hook block in profile content.
 */
export function applyPowerShellHookToContent(existing: string, install: boolean): string {
    const blockRegex = new RegExp(
        `${POWERSHELL_HOOK_START.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[\\s\\S]*?${POWERSHELL_HOOK_END.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\r?\\n?`,
        "g"
    );
    const cleaned = existing.replace(blockRegex, "").trimEnd();
    if (!install) {
        return cleaned ? cleaned + "\n" : "";
    }
    const block = buildPowerShellHookBlock();
    return cleaned ? `${cleaned}\n\n${block}\n` : `${block}\n`;
}

export function installProtocolHandler(options: ProtocolInstallOptions = {}): ProtocolInstallResult {
    const platform = process.platform;
    const nodeExecPath = options.nodeExecPath ?? process.execPath;
    const cliEntryPath = options.cliEntryPath ?? resolve(process.argv[1] ?? "");
    const details: string[] = [];
    let command = "";
    let powershellHookInstalled = false;
    let powershellProfilePath: string | undefined;

    if (platform === "win32") {
        command = buildWindowsHandlerCommand(nodeExecPath, cliEntryPath);
        const regKey = "HKCU\\Software\\Classes\\creduent";
        execFileSync("reg", ["add", regKey, "/ve", "/d", "URL:Creduent Protocol", "/f"], { stdio: "ignore" });
        execFileSync("reg", ["add", regKey, "/v", "URL Protocol", "/d", "", "/f"], { stdio: "ignore" });
        execFileSync("reg", ["add", `${regKey}\\shell\\open\\command`, "/ve", "/d", command, "/f"], {
            stdio: "ignore",
        });
        details.push(`Registered Windows URI handler at ${regKey}`);

        const usePowerShell = options.powershell ?? true;
        if (usePowerShell) {
            const profilePaths = getWindowsPowerShellProfilePaths();
            for (const profilePath of profilePaths) {
                try {
                    mkdirSync(dirname(profilePath), { recursive: true });
                    const current = existsSync(profilePath) ? readFileSync(profilePath, "utf8") : "";
                    writeFileSync(profilePath, applyPowerShellHookToContent(current, true), "utf8");
                    powershellHookInstalled = true;
                    powershellProfilePath = powershellProfilePath ?? profilePath;
                    details.push(`Added PowerShell CommandNotFoundAction hook to ${profilePath}`);
                } catch (err: any) {
                    details.push(`Skipped PowerShell profile (${profilePath}): ${err?.code || err?.message || "access denied"}`);
                }
            }
        }
    } else if (platform === "darwin") {
        const appPath = join(homedir(), "Applications", "CreduentProtocol.app");
        mkdirSync(join(homedir(), "Applications"), { recursive: true });
        if (existsSync(appPath)) {
            rmSync(appPath, { recursive: true, force: true });
        }
        const safeExec = `"${nodeExecPath}" "${cliEntryPath}" open`;
        const appleScript = `on open location this_URL\n  do shell script ${JSON.stringify(safeExec + " ")} & quoted form of this_URL\nend open location\n`;
        const tmpScript = join(homedir(), "Applications", ".creduent-protocol.applescript");
        writeFileSync(tmpScript, appleScript, "utf8");
        try {
            execFileSync("osacompile", ["-o", appPath, tmpScript], { stdio: "ignore" });
        } finally {
            if (existsSync(tmpScript)) rmSync(tmpScript, { force: true });
        }
        writeFileSync(join(appPath, "Contents", "Info.plist"), buildMacOsInfoPlist(), "utf8");
        const lsregister =
            "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
        if (existsSync(lsregister)) {
            execFileSync(lsregister, ["-f", appPath], { stdio: "ignore" });
        }
        command = safeExec;
        details.push(`Registered macOS URL handler bundle at ${appPath}`);
    } else {
        const appsDir = join(homedir(), ".local", "share", "applications");
        const desktopPath = join(appsDir, "creduent-protocol.desktop");
        mkdirSync(appsDir, { recursive: true });
        writeFileSync(desktopPath, buildLinuxDesktopEntry(nodeExecPath, cliEntryPath), "utf8");
        try {
            execFileSync("xdg-mime", ["default", "creduent-protocol.desktop", "x-scheme-handler/creduent"], {
                stdio: "ignore",
            });
        } catch {
            // xdg-mime may be absent in headless containers; desktop file is still written
        }
        command = `"${nodeExecPath}" "${cliEntryPath}" open %u`;
        details.push(`Registered Linux XDG handler at ${desktopPath}`);
    }

    return {
        platform,
        installed: true,
        scheme: "creduent://",
        command,
        powershellHookInstalled,
        powershellProfilePath,
        details,
    };
}

export function uninstallProtocolHandler(options: { powershell?: boolean } = {}): {
    platform: NodeJS.Platform;
    removed: string[];
} {
    const platform = process.platform;
    const removed: string[] = [];

    if (platform === "win32") {
        try {
            execFileSync("reg", ["delete", "HKCU\\Software\\Classes\\creduent", "/f"], { stdio: "ignore" });
            removed.push("HKCU\\Software\\Classes\\creduent");
        } catch {
            // Not present
        }
        const removePowerShell = options.powershell ?? true;
        if (removePowerShell) {
            for (const profilePath of getWindowsPowerShellProfilePaths()) {
                if (existsSync(profilePath)) {
                    const current = readFileSync(profilePath, "utf8");
                    const next = applyPowerShellHookToContent(current, false);
                    if (next !== current) {
                        writeFileSync(profilePath, next, "utf8");
                        removed.push(`PowerShell hook in ${profilePath}`);
                    }
                }
            }
        }
    } else if (platform === "darwin") {
        const appPath = join(homedir(), "Applications", "CreduentProtocol.app");
        if (existsSync(appPath)) {
            rmSync(appPath, { recursive: true, force: true });
            removed.push(appPath);
        }
    } else {
        const desktopPath = join(homedir(), ".local", "share", "applications", "creduent-protocol.desktop");
        if (existsSync(desktopPath)) {
            rmSync(desktopPath, { force: true });
            removed.push(desktopPath);
        }
    }

    return { platform, removed };
}

export function getProtocolStatus(): ProtocolStatusResult {
    const platform = process.platform;
    if (platform === "win32") {
        let osHandlerInstalled = false;
        let osHandlerCommand: string | undefined;
        try {
            const out = execFileSync(
                "reg",
                ["query", "HKCU\\Software\\Classes\\creduent\\shell\\open\\command", "/ve"],
                { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
            );
            const match = out.match(/REG_(?:SZ|EXPAND_SZ)\s+(.+)$/m);
            if (match) {
                osHandlerInstalled = true;
                osHandlerCommand = match[1].trim();
            }
        } catch {
            osHandlerInstalled = false;
        }
        const profilePaths = getWindowsPowerShellProfilePaths();
        const activeProfiles = profilePaths.filter(
            (p) => existsSync(p) && readFileSync(p, "utf8").includes(POWERSHELL_HOOK_START)
        );
        const powershellHookInstalled = activeProfiles.length > 0;
        const powershellProfilePath = activeProfiles[0] ?? profilePaths[0];
        return {
            platform,
            osHandlerInstalled,
            osHandlerCommand,
            powershellHookInstalled,
            powershellProfilePath,
        };
    }

    if (platform === "darwin") {
        const appPath = join(homedir(), "Applications", "CreduentProtocol.app");
        return {
            platform,
            osHandlerInstalled: existsSync(join(appPath, "Contents", "Info.plist")),
            osHandlerCommand: existsSync(appPath) ? appPath : undefined,
        };
    }

    const desktopPath = join(homedir(), ".local", "share", "applications", "creduent-protocol.desktop");
    return {
        platform,
        osHandlerInstalled: existsSync(desktopPath),
        osHandlerCommand: existsSync(desktopPath) ? desktopPath : undefined,
    };
}

/**
 * Open a creduent:// URI in the user's default browser via the public resolver.
 */
export function openResolverInBrowser(rawUri: string, baseUrl: string = DEFAULT_RESOLVER_BASE_URL): string {
    const targetUrl = buildResolverUrl(rawUri, baseUrl);
    if (process.platform === "win32") {
        const child = spawn("cmd", ["/c", "start", "", targetUrl], {
            detached: true,
            stdio: "ignore",
            windowsHide: true,
        });
        child.unref();
    } else if (process.platform === "darwin") {
        const child = spawn("open", [targetUrl], { detached: true, stdio: "ignore" });
        child.unref();
    } else {
        const child = spawn("xdg-open", [targetUrl], { detached: true, stdio: "ignore" });
        child.unref();
    }
    return targetUrl;
}

