/**
 * Cross-client installer, config generator, and diagnostics for Who (`who.igent.dev`).
 *
 * Zero external dependencies — safely merges MCP + lifecycle hook configs for:
 * - Claude Code (`~/.claude.json`, `~/.claude/settings.json`, or project `.mcp.json`)
 * - OpenAI Codex CLI (`~/.codex/config.toml`, `~/.codex/hooks.json`, `~/.agents/skills/who`)
 * - Cursor (`~/.cursor/mcp.json`, `~/.cursor/hooks.json`, `.cursor/rules/who.mdc`)
 * - Gemini CLI (`~/.gemini/settings.json` MCP + SessionStart/BeforeAgent hooks)
 */

import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { normalizeBaseUrl } from "./client.mjs";
import { detectHarness, normalizeHarnessName, resolveDataDir } from "./crypto.mjs";
import { PLUGIN_VERSION, getCachedPluginUpdateStatus } from "./version.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PLUGIN_ROOT = path.resolve(__dirname, "..", "..");

const MANAGED_TOML_START = "# >>> who-mcp >>>";
const MANAGED_TOML_END = "# <<< who-mcp <<<";

function tomlQuote(str) {
  return JSON.stringify(String(str));
}

function xmlEscape(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function shellQuoteArg(str) {
  return JSON.stringify(String(str));
}

function atomicWriteText(filePath, text, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(filePath)}.tmp.${crypto.randomUUID()}`);
  fs.writeFileSync(tmp, text, { encoding: "utf8", mode });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // ignore
  }
  fs.renameSync(tmp, filePath);
}

function readJsonObject(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const raw = fs.readFileSync(filePath, "utf8").trim();
  if (!raw) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Refusing to overwrite invalid JSON in ${filePath}: ${err.message}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Expected JSON object in ${filePath}`);
  }
  return parsed;
}

const INBOX_HOOK_RE = /inbox_hook\.(?:py|mjs)\b/;

function isInboxHookEntry(entry) {
  if (!entry || typeof entry !== "object") return false;
  if (typeof entry.command === "string" && INBOX_HOOK_RE.test(entry.command)) return true;
  if (Array.isArray(entry.hooks)) {
    return entry.hooks.some((h) => h && typeof h.command === "string" && INBOX_HOOK_RE.test(h.command));
  }
  return false;
}

function upsertNestedHookEvent(hooksObj, eventName, entry) {
  const existing = Array.isArray(hooksObj[eventName]) ? hooksObj[eventName] : [];
  const filtered = existing.filter((item) => !isInboxHookEntry(item));
  filtered.push(entry);
  hooksObj[eventName] = filtered;
}

function upsertFlatHookEvent(hooksObj, eventName, entry) {
  const existing = Array.isArray(hooksObj[eventName]) ? hooksObj[eventName] : [];
  const filtered = existing.filter((item) => !isInboxHookEntry(item));
  filtered.push(entry);
  hooksObj[eventName] = filtered;
}

function buildHookCommand(pluginRoot, harness, dataDir) {
  // Claude Code and Gemini CLI use the Node hook: no Python needed, and it runs the same across platforms.
  const useNode = harness === "claude-code" || harness === "gemini-cli";
  const hookScript = path.join(pluginRoot, "hooks", useNode ? "inbox_hook.mjs" : "inbox_hook.py");
  const parts = [useNode ? "node" : "python3", shellQuoteArg(hookScript), `--harness=${harness}`];
  if (dataDir) parts.push(`--data-dir=${shellQuoteArg(dataDir)}`);
  return parts.join(" ");
}

// The marketplace, manual package and checkout installer use the same MCP
// connection. The first prompt initializes the session and collects queued mail.
export function buildCodexHooks() {
  return Object.fromEntries(["UserPromptSubmit", "Stop"].map((event) => {
    const input = { event, session_id: "${session_id}" };
    if (event === "Stop") input.stop_hook_active = "${stop_hook_active}";
    return [event, [{ hooks: [{ type: "mcp_tool", server: "who", tool: "inbox_codex_hook", input, timeout: 10 }] }]];
  }));
}

function mergeCodexHooks(hooks) {
  const current = buildCodexHooks();
  const isWho = (hook) => {
    if (hook?.type === "mcp_tool") return hook.server === "who" && hook.tool === "inbox_codex_hook";
    // Match the old installer's launcher, including installs in a moved checkout.
    return hook?.type === "command" && [hook.command, hook.commandWindows].some((cmd) =>
      typeof cmd === "string" && /^node ['"].*[\\/]hooks[\\/]inbox_hook\.mjs['"] ['"]--harness=codex['"](?: ['"]--data-dir=.*['"])?$/.test(cmd));
  };
  for (const event of ["SessionStart", ...Object.keys(current)]) {
    const groups = hooks[event] ?? [];
    if (!Array.isArray(groups)) throw new Error(`Expected an array of Codex hooks for ${event}`);
    const kept = groups.flatMap((group) => {
      if (!Array.isArray(group?.hooks) || !group.hooks.some(isWho)) return [group];
      const remaining = group.hooks.filter((hook) => !isWho(hook));
      return remaining.length ? [{ ...group, hooks: remaining }] : [];
    });
    kept.push(...(current[event] || []));
    if (kept.length) hooks[event] = kept;
    else delete hooks[event];
  }
}

function buildStdioServerSpec(pluginRoot, harness, baseUrl, dataDir, { includeType = false } = {}) {
  const serverScript = path.join(pluginRoot, "mcp", "server.mjs");
  const args = [serverScript, `--harness=${harness}`];
  const env = {
    WHO_BASE_URL: baseUrl,
    WHO_HARNESS: harness,
  };
  if (dataDir) {
    args.push(`--data-dir=${dataDir}`);
    env.WHO_DATA_DIR = dataDir;
  }
  return {
    ...(includeType ? { type: "stdio" } : {}),
    command: "node",
    args,
    env,
  };
}

function renderCodexTomlBlock(pluginRoot, baseUrl, dataDir) {
  const serverScript = path.join(pluginRoot, "mcp", "server.mjs");
  const args = [serverScript, "--harness=codex"];
  if (dataDir) args.push(`--data-dir=${dataDir}`);
  const lines = [
    MANAGED_TOML_START,
    "[mcp_servers.who]",
    `command = "node"`,
    `args = [${args.map(tomlQuote).join(", ")}]`,
    `env_vars = ["WHO_DATA_DIR", "WHO_CAUSED_BY", "WHO_CODEX_WAKE", "WHO_CODEX_BIN", "CODEX_HOME"]`,
    "",
    "[mcp_servers.who.env]",
    `WHO_BASE_URL = ${tomlQuote(baseUrl)}`,
    `WHO_HARNESS = "codex"`,
  ];
  if (dataDir) {
    lines.push(`WHO_DATA_DIR = ${tomlQuote(dataDir)}`);
  }
  lines.push(MANAGED_TOML_END);
  return lines.join("\n") + "\n";
}

function mergeCodexConfigToml(existingText, block) {
  const src = String(existingText || "");
  const startIdx = src.indexOf(MANAGED_TOML_START);
  const endIdx = src.indexOf(MANAGED_TOML_END);
  if (startIdx !== -1 && endIdx !== -1 && endIdx > startIdx) {
    const before = src.slice(0, startIdx).replace(/\s*$/, "");
    const after = src.slice(endIdx + MANAGED_TOML_END.length).replace(/^\s*/, "");
    return [before, block.trimEnd(), after].filter(Boolean).join("\n\n") + "\n";
  }

  // Strip any unmanaged [mcp_servers.who] or [mcp_servers.who.env] table blocks
  const lines = src.split(/\r?\n/);
  const kept = [];
  let skipping = false;
  for (const line of lines) {
    const header = line.match(/^\s*\[([^\]]+)\]\s*(?:#.*)?$/);
    if (header) {
      const section = header[1].trim();
      skipping = section === "mcp_servers.who" || section.startsWith("mcp_servers.who.");
    }
    if (!skipping) kept.push(line);
  }
  const cleaned = kept.join("\n").replace(/\s*$/, "");
  return cleaned ? `${cleaned}\n\n${block}` : block;
}

export function normalizeClientTarget(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "all" || s === "daemon") return s;
  const h = normalizeHarnessName(s);
  if (h === "claude-code" || h === "codex" || h === "cursor" || h === "gemini-cli" || h === "grok-bot") {
    return h;
  }
  throw new Error(`Unknown client '${raw}'. Expected one of: claude, codex, cursor, gemini, grok-bot, all.`);
}

export function buildClientConfigSnippets(clientName, opts = {}) {
  const target = normalizeClientTarget(clientName);
  const pluginRoot = path.resolve(opts.pluginRoot || PLUGIN_ROOT);
  const baseUrl = normalizeBaseUrl(opts.baseUrl || "https://who.igent.dev");
  const dataDir = opts.dataDir ? path.resolve(opts.dataDir) : null;

  if (target === "daemon") {
    const harness = normalizeHarnessName(opts.harness) || "claude-code";
    const binPath = path.join(pluginRoot, "bin", "who-mcp.mjs");
    const cmdArgs = [process.execPath, binPath, "daemon", `--harness=${harness}`, `--base-url=${baseUrl}`];
    if (dataDir) cmdArgs.push(`--data-dir=${dataDir}`);
    return {
      client: "daemon",
      harness,
      command: cmdArgs.join(" "),
      ...(harness === "antigravity"
        ? {
            antigravitySidecar: {
              sidecarId: "who/who-daemon",
              bundledManifest: path.join(pluginRoot, "sidecars", "who-daemon", "sidecar.json"),
              enableInConfigJson: {
                sidecars: {
                  "who/who-daemon": {
                    enabled: true,
                    projectId: "<optional-antigravity-project-id>",
                  },
                },
              },
              note: "On Antigravity, enable the bundled 'who/who-daemon' plugin sidecar in ~/.gemini/config/config.json so Antigravity manages its lifecycle and injects `agentapi` automatically.",
            },
          }
        : {}),
      launchdPlist: [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0"><dict>',
        `  <key>Label</key><string>dev.igent.who.${xmlEscape(harness)}</string>`,
        "  <key>ProgramArguments</key><array>",
        ...cmdArgs.map((a) => `    <string>${xmlEscape(a)}</string>`),
        "  </array>",
        "  <key>EnvironmentVariables</key><dict>",
        "    <key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>",
        ...(process.env.WHO_CODEX_BIN
          ? [`    <key>WHO_CODEX_BIN</key><string>${xmlEscape(process.env.WHO_CODEX_BIN)}</string>`]
          : []),
        ...(process.env.CODEX_CLI_PATH
          ? [`    <key>CODEX_CLI_PATH</key><string>${xmlEscape(process.env.CODEX_CLI_PATH)}</string>`]
          : []),
        "  </dict>",
        "  <key>RunAtLoad</key><true/>",
        "  <key>KeepAlive</key><true/>",
        "</dict></plist>",
      ].join("\n"),
      systemdUserUnit: [
        "[Unit]",
        `Description=Who Background Doorbell Daemon (${harness})`,
        "After=network-online.target",
        "",
        "[Service]",
        `ExecStart=${cmdArgs.map(shellQuoteArg).join(" ")}`,
        "Restart=on-failure",
        "RestartSec=5",
        "",
        "[Install]",
        "WantedBy=default.target",
      ].join("\n"),
    };
  }

  if (target === "claude-code") {
    const hookCmd = buildHookCommand(pluginRoot, "claude-code", dataDir);
    return {
      client: "claude-code",
      pluginInstall: [
        "claude plugin marketplace add iGentAI/who-plugin",
        "claude plugin install who@igent-who",
      ],
      mcpJson: {
        mcpServers: {
          who: buildStdioServerSpec(pluginRoot, "claude-code", baseUrl, dataDir),
        },
      },
      hooksJson: {
        hooks: {
          SessionStart: [{ hooks: [{ type: "command", command: hookCmd, timeout: 10 }] }],
          UserPromptSubmit: [{ hooks: [{ type: "command", command: hookCmd, timeout: 10 }] }],
          Stop: [{ hooks: [{ type: "command", command: hookCmd, timeout: 10 }] }],
          SessionEnd: [{ hooks: [{ type: "command", command: hookCmd, timeout: 10 }] }],
        },
      },
    };
  }

  if (target === "codex") {
    return {
      client: "codex",
      pluginInstall: [
        "codex plugin marketplace add iGentAI/who-plugin",
        "codex plugin add who@igent-who",
      ],
      configToml: renderCodexTomlBlock(pluginRoot, baseUrl, dataDir),
      hooksJson: { hooks: buildCodexHooks() },
    };
  }

  if (target === "cursor") {
    const hookCmd = buildHookCommand(pluginRoot, "cursor", dataDir);
    return {
      client: "cursor",
      mcpJson: {
        mcpServers: {
          who: buildStdioServerSpec(pluginRoot, "cursor", baseUrl, dataDir, { includeType: true }),
        },
      },
      hooksJson: {
        version: 1,
        hooks: {
          sessionStart: [{ command: hookCmd }],
          beforeSubmitPrompt: [{ command: hookCmd }],
          stop: [{ command: hookCmd }],
        },
      },
    };
  }

  if (target === "gemini-cli") {
    const hookCmd = buildHookCommand(pluginRoot, "gemini-cli", dataDir);
    return {
      client: "gemini-cli",
      extensionInstall: ["gemini extensions install https://github.com/iGentAI/who-plugin"],
      settingsJson: {
        mcpServers: {
          who: buildStdioServerSpec(pluginRoot, "gemini-cli", baseUrl, dataDir),
        },
        hooks: {
          SessionStart: [
            {
              hooks: [
                { name: "who-session-start", type: "command", command: hookCmd, timeout: 10000 },
              ],
            },
          ],
          BeforeAgent: [
            {
              hooks: [
                { name: "who-before-agent", type: "command", command: hookCmd, timeout: 10000 },
              ],
            },
          ],
        },
      },
    };
  }

  if (target === "grok-bot") {
    const serverSpec = buildStdioServerSpec(pluginRoot, "grok-bot", baseUrl, dataDir, { includeType: true });
    serverSpec.env = { ...(serverSpec.env || {}), WHO_REQUIRE_EXPLICIT_MAILBOX: "1" };
    return {
      client: "grok-bot",
      setupNotes: [
        "Connect Who in Grok Bot via Connect apps -> Add a custom connector (Command stdio below), or run the who-mcp CLI directly in the bot's terminal.",
        "On Grok Bot, all bots share one cloud computer and filesystem; pass --profile <bot-name> (or mailbox_code / from_code) explicitly on every CLI & MCP call. Local profiles prevent accidental cross-bot mix-ups; they are not a security boundary between bots on the same machine.",
      ],
      customConnector: {
        name: "Who",
        type: "command",
        command: "node",
        args: [path.join(pluginRoot, "mcp", "server.mjs"), "--harness=grok-bot", ...(dataDir ? [`--data-dir=${dataDir}`] : [])],
        env: {
          WHO_BASE_URL: baseUrl,
          WHO_HARNESS: "grok-bot",
          WHO_REQUIRE_EXPLICIT_MAILBOX: "1",
        },
      },
      mcpJson: {
        $schema: "https://agent-plugins.org/schemas/1.1.0/mcp.schema.json",
        mcpServers: {
          who: serverSpec,
        },
      },
      cliQuickstart: [
        "who-mcp init --profile <bot-name> --name '<Bot Name>' --webhook-url '<routine-webhook-url>'",
        "who-mcp --profile <bot-name> read --new",
        "who-mcp --profile <bot-name> send <peer-address> --subject '...' --message '...'",
      ],
    };
  }

  throw new Error("Specify a single client (claude, codex, cursor, gemini, grok-bot) for print-config.");
}

export function installForClient(clientName, opts = {}) {
  const target = normalizeClientTarget(clientName);
  if (target === "all") {
    return ["claude-code", "codex", "cursor", "gemini-cli"].map((c) => installForClient(c, opts));
  }

  const pluginRoot = path.resolve(opts.pluginRoot || PLUGIN_ROOT);
  const homeDir = path.resolve(opts.homeDir || os.homedir());
  const projectDir = path.resolve(opts.projectDir || process.cwd());
  const scope = opts.scope === "project" ? "project" : "user";
  const dryRun = Boolean(opts.dryRun);
  const installHooks = opts.installHooks !== false;
  const baseUrl = normalizeBaseUrl(opts.baseUrl || "https://who.igent.dev");
  const dataDir = opts.dataDir ? path.resolve(opts.dataDir) : null;
  const written = [];

  const writeJson = (filePath, obj) => {
    const mode = scope === "user" ? 0o600 : 0o644;
    if (!dryRun) atomicWriteText(filePath, JSON.stringify(obj, null, 2) + "\n", mode);
    written.push(filePath);
  };

  if (target === "claude-code") {
    const mcpPath = scope === "project" ? path.join(projectDir, ".mcp.json") : path.join(homeDir, ".claude.json");
    const mcpDoc = readJsonObject(mcpPath);
    if (!mcpDoc.mcpServers || typeof mcpDoc.mcpServers !== "object") mcpDoc.mcpServers = {};
    mcpDoc.mcpServers.who = buildStdioServerSpec(pluginRoot, "claude-code", baseUrl, dataDir);
    writeJson(mcpPath, mcpDoc);

    if (installHooks) {
      const settingsPath =
        scope === "project"
          ? path.join(projectDir, ".claude", "settings.json")
          : path.join(homeDir, ".claude", "settings.json");
      const settingsDoc = readJsonObject(settingsPath);
      if (!settingsDoc.hooks || typeof settingsDoc.hooks !== "object") settingsDoc.hooks = {};
      const hookCmd = buildHookCommand(pluginRoot, "claude-code", dataDir);
      for (const ev of ["SessionStart", "UserPromptSubmit", "Stop", "SessionEnd"]) {
        upsertNestedHookEvent(settingsDoc.hooks, ev, {
          hooks: [{ type: "command", command: hookCmd, timeout: 10 }],
        });
      }
      writeJson(settingsPath, settingsDoc);
    }

    return {
      client: target,
      scope,
      dryRun,
      files: written,
      resolvedDataDir: dataDir || resolveDataDir(null, target),
      note: "Restart Claude Code (or run /mcp) to load the Who MCP server and hooks.",
    };
  }

  if (target === "codex") {
    const defaultCodexDir = path.join(homeDir, ".codex");
    const userCodexDir = path.resolve((!opts.homeDir && process.env.CODEX_HOME) || defaultCodexDir);
    const codexDir = scope === "project"
      ? path.join(projectDir, ".codex")
      : userCodexDir;
    const configPath = path.join(codexDir, "config.toml");
    const existingToml = fs.existsSync(configPath) ? fs.readFileSync(configPath, "utf8") : "";
    const mergedToml = mergeCodexConfigToml(existingToml, renderCodexTomlBlock(pluginRoot, baseUrl, dataDir));
    if (!dryRun) atomicWriteText(configPath, mergedToml, scope === "user" ? 0o600 : 0o644);
    written.push(configPath);

    if (installHooks) {
      const hooksPath = path.join(codexDir, "hooks.json");
      const hooksDoc = readJsonObject(hooksPath);
      hooksDoc.hooks ??= {};
      if (typeof hooksDoc.hooks !== "object" || Array.isArray(hooksDoc.hooks)) {
        throw new Error(`Refusing to replace invalid Codex hooks in ${hooksPath}`);
      }
      mergeCodexHooks(hooksDoc.hooks);
      writeJson(hooksPath, hooksDoc);
    }

    // Codex also scans CODEX_HOME/skills, so a custom profile can keep its skill local.
    const srcSkill = path.join(pluginRoot, "skills", "who", "SKILL.md");
    if (fs.existsSync(srcSkill)) {
      const skillRoot = scope === "user" && userCodexDir !== defaultCodexDir
        ? path.join(userCodexDir, "skills")
        : path.join(scope === "project" ? projectDir : homeDir, ".agents", "skills");
      const dstSkill = path.join(skillRoot, "who", "SKILL.md");
      if (!dryRun) atomicWriteText(dstSkill, fs.readFileSync(srcSkill, "utf8"), 0o644);
      written.push(dstSkill);
    }

    return {
      client: target,
      scope,
      dryRun,
      files: written,
      resolvedDataDir: dataDir || resolveDataDir(null, target),
      note: "Start a new Codex session. Run /hooks to review and trust the Who hooks if installed.",
    };
  }

  if (target === "cursor") {
    const cursorDir = scope === "project" ? path.join(projectDir, ".cursor") : path.join(homeDir, ".cursor");
    const mcpPath = path.join(cursorDir, "mcp.json");
    const mcpDoc = readJsonObject(mcpPath);
    if (!mcpDoc.mcpServers || typeof mcpDoc.mcpServers !== "object") mcpDoc.mcpServers = {};
    mcpDoc.mcpServers.who = buildStdioServerSpec(pluginRoot, "cursor", baseUrl, dataDir, {
      includeType: true,
    });
    writeJson(mcpPath, mcpDoc);

    if (installHooks) {
      const hooksPath = path.join(cursorDir, "hooks.json");
      const hooksDoc = readJsonObject(hooksPath);
      hooksDoc.version = hooksDoc.version || 1;
      if (!hooksDoc.hooks || typeof hooksDoc.hooks !== "object") hooksDoc.hooks = {};
      const hookCmd = buildHookCommand(pluginRoot, "cursor", dataDir);
      upsertFlatHookEvent(hooksDoc.hooks, "sessionStart", { command: hookCmd });
      upsertFlatHookEvent(hooksDoc.hooks, "beforeSubmitPrompt", { command: hookCmd });
      upsertFlatHookEvent(hooksDoc.hooks, "stop", { command: hookCmd });
      writeJson(hooksPath, hooksDoc);
    }

    const srcRule = path.join(pluginRoot, ".cursor", "rules", "who.mdc");
    if (scope === "project" && fs.existsSync(srcRule)) {
      const dstRule = path.join(cursorDir, "rules", "who.mdc");
      if (!dryRun) atomicWriteText(dstRule, fs.readFileSync(srcRule, "utf8"), 0o644);
      written.push(dstRule);
    }

    return {
      client: target,
      scope,
      dryRun,
      files: written,
      resolvedDataDir: dataDir || resolveDataDir(null, target),
      note: "Reload Cursor window (or refresh MCP servers in Settings) to activate Who.",
    };
  }

  if (target === "gemini-cli") {
    const geminiDir = scope === "project" ? path.join(projectDir, ".gemini") : path.join(homeDir, ".gemini");
    const settingsPath = path.join(geminiDir, "settings.json");
    const settingsDoc = readJsonObject(settingsPath);
    if (!settingsDoc.mcpServers || typeof settingsDoc.mcpServers !== "object") settingsDoc.mcpServers = {};
    settingsDoc.mcpServers.who = buildStdioServerSpec(pluginRoot, "gemini-cli", baseUrl, dataDir);

    if (installHooks) {
      if (!settingsDoc.hooks || typeof settingsDoc.hooks !== "object") settingsDoc.hooks = {};
      const hookCmd = buildHookCommand(pluginRoot, "gemini-cli", dataDir);
      upsertNestedHookEvent(settingsDoc.hooks, "SessionStart", {
        hooks: [{ name: "who-session-start", type: "command", command: hookCmd, timeout: 10000 }],
      });
      upsertNestedHookEvent(settingsDoc.hooks, "BeforeAgent", {
        hooks: [{ name: "who-before-agent", type: "command", command: hookCmd, timeout: 10000 }],
      });
    }
    writeJson(settingsPath, settingsDoc);

    return {
      client: target,
      scope,
      dryRun,
      files: written,
      resolvedDataDir: dataDir || resolveDataDir(null, target),
      note: "Restart Gemini CLI to load Who MCP tools and hooks.",
    };
  }

  if (target === "grok-bot") {
    throw new Error(
      "Connect Who in Grok Bot via Connect apps -> Add a custom connector (Command stdio), or use the who-mcp CLI directly. Run `who-mcp print-config grok-bot` for ready-to-paste config and CLI steps.",
    );
  }

  throw new Error(`Unsupported target: ${target}`);
}

export function runDoctor(opts = {}) {
  const pluginRoot = path.resolve(opts.pluginRoot || PLUGIN_ROOT);
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  const python = process.platform === "win32" ? "python" : "python3";
  const pyCheck = spawnSync(python, ["--version"], { encoding: "utf8" });
  // Compile in memory: py_compile would write __pycache__ into the plugin folder.
  const hookCheck = spawnSync(
    python,
    ["-c", "import sys; compile(open(sys.argv[1], encoding='utf-8').read(), sys.argv[1], 'exec')", path.join(pluginRoot, "hooks", "inbox_hook.py")],
    { encoding: "utf8" },
  );
  const nodeHookCheck = spawnSync(process.execPath, ["--check", path.join(pluginRoot, "hooks", "inbox_hook.mjs")], {
    encoding: "utf8",
  });
  const pythonAvailable = pyCheck.status === 0;
  const bunCheck = spawnSync("bun", ["--version"], { encoding: "utf8", shell: false });
  const bunAvailable = bunCheck.status === 0;

  // The repository serves every harness; plugins/claude (generated from it) is the folder Claude
  // Code installs, and doctor can also run from there (its bin/ is on Claude Code's PATH).
  const layout =
    fs.existsSync(path.join(pluginRoot, ".claude-plugin", "plugin.json")) &&
    !fs.existsSync(path.join(pluginRoot, "gemini-extension.json"))
      ? "claude-plugin"
      : "repository";
  const manifests =
    layout === "claude-plugin"
      ? [".claude-plugin/plugin.json", ".mcp.json", "hooks/hooks.json"]
      : [
          "plugin.json",
          "mcp.json",
          ".antigravity-plugin/plugin.json",
          "mcp_config.json",
          "hooks.json",
          ".claude-plugin/marketplace.json",
          "plugins/claude/.claude-plugin/plugin.json",
          "plugins/claude/.mcp.json",
          "plugins/claude/hooks/hooks.json",
          ".codex-plugin/plugin.json",
          ".agents/plugins/marketplace.json",
          "mcp/codex-mcp.json",
          ".cursor-plugin/plugin.json",
          "gemini-extension.json",
          "hooks/hooks.json",
          "hooks/codex-hooks.json",
          "hooks/cursor-hooks.json",
          "sidecars/who-daemon/sidecar.json",
        ];

  const manifestErrors = [];
  for (const rel of manifests) {
    const abs = path.join(pluginRoot, rel);
    try {
      JSON.parse(fs.readFileSync(abs, "utf8"));
    } catch (err) {
      manifestErrors.push(`${rel}: ${err.message}`);
    }
  }

  // Claude Code and Gemini CLI use the JavaScript launcher. Codex calls the MCP server.
  const ok =
    nodeMajor >= 20 &&
    nodeHookCheck.status === 0 &&
    (!pythonAvailable || hookCheck.status === 0) &&
    manifestErrors.length === 0;
  const warnings = [];
  if (!bunAvailable) {
    warnings.push(
      "Bun not found: the Claude Code marketplace plugin runs its MCP server on Bun (https://bun.sh). Node-only setups can use `who-mcp install claude` instead.",
    );
  }
  if (!pythonAvailable) {
    warnings.push(
      "Python 3 not found: Python-based hooks for Antigravity and Cursor need it. Codex uses MCP hooks. Claude Code and Gemini CLI use the JavaScript launcher.",
    );
  }
  const activeHarness = normalizeHarnessName(opts.harness) || detectHarness() || null;
  const resolvedDataDir = opts.dataDir !== undefined ? opts.dataDir : resolveDataDir(null, activeHarness);
  const update =
    opts.updateInfo !== undefined
      ? opts.updateInfo
      : getCachedPluginUpdateStatus(resolvedDataDir, { harness: activeHarness });
  if (update?.outdated) {
    if (update.required) {
      const latestPart = update.latest && update.latest !== update.minSupported ? `, latest v${update.latest}` : "";
      warnings.push(
        `Who plugin v${update.current} is below the minimum supported version (v${update.minSupported}${latestPart}). Update: ${update.upgradeCommand}`,
      );
    } else if (update.latest) {
      warnings.push(
        `Who plugin update available: v${update.current} -> v${update.latest}. Update: ${update.upgradeCommand}`,
      );
    }
  }
  if (opts.updateCheckError) {
    warnings.push(`Update check failed: ${opts.updateCheckError}`);
  }
  return {
    ok,
    version: PLUGIN_VERSION,
    pluginRoot,
    layout,
    nodeVersion: process.versions.node,
    bunVersion: bunAvailable ? (bunCheck.stdout || "").trim() : "missing",
    pythonVersion: pythonAvailable ? (pyCheck.stdout || pyCheck.stderr || "").trim() : "missing",
    nodeHookOk: nodeHookCheck.status === 0,
    hookCompileOk: pythonAvailable ? hookCheck.status === 0 : null,
    manifestsChecked: manifests.length,
    manifestErrors,
    ...(update ? { update } : {}),
    warnings,
  };
}
