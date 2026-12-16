/**
 * End-to-End Encrypted Live Tunnel (`who-tunnel/v2`) for ACP and A2A.
 *
 * Architecture & security invariants:
 * - Mutual ML-DSA-44 authentication bound to Who's TOFU-pinned `root_sign_pub_key`
 *   and root-signed `signed_key_bundle` (active, non-revoked device keys only).
 * - Ephemeral X-Wing HPKE + HKDF-SHA256 directional AES-256-GCM keys (`c2h` / `h2c`)
 *   with strict monotonic 64-bit sequence counters (forward secrecy, zero nonce reuse,
 *   anti-replay, anti-reorder, anti-reflection). The Who relay sees ONLY
 *   opaque ciphertext frames.
 * - Harness ToS guardrails enforced locally on the host:
 *   - Antigravity (`agy acp`): supported out-of-the-box (`same_owner` default).
 *   - Codex: personal single-user boundary via explicit `--acp-cmd` (`same_owner` default).
 *   - Claude Code: ACP refused unless `--ack-api-key-only` is set (Anthropic consumer
 *     Pro/Max OAuth prohibits third-party ACP wrapping; use Console API key or native
 *     Who mail / A2A instead).
 * - Never active unless the owner explicitly runs `who-mcp tunnel-host` / `enableTunnelHost`.
 */

import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile, spawn, spawnSync } from "node:child_process";
import readline from "node:readline";
import { resolveCodexBin } from "./codex-queue.mjs";
import {
  b64uDecode,
  b64uEncode,
  canonicalJson,
  deriveSigningPublicKey,
  detectHarness,
  generateXWingKeypair,
  isValidSigningPublicKey,
  normalizeHarnessName,
  signIdentity,
  verifyIdentity,
  verifySignedKeyBundle,
  openTunnelSecret,
  sealTunnelSecret,
} from "./crypto.mjs";
import { DoorbellWebSocket } from "./ws.mjs";

export const TUNNEL_PROTOCOL_VERSION = 2;
export const MAX_TUNNEL_PLAINTEXT_BYTES = 256 * 1024; // 256 KiB single encrypted WS frame (fits well inside 1 MiB relay frame cap)
export const MAX_TUNNEL_MESSAGE_BYTES = 4 * 1024 * 1024; // 4 MiB max logical message via transparent E2EE chunking
const CHUNK_RAW_BYTES = 180 * 1024;
const MAX_CHUNKS_PER_MESSAGE = 32;
const MAX_INFLIGHT_CHUNK_BUFFERS = 4;
const CHUNK_BUFFER_TTL_MS = 60_000;
const MAX_PENDING_PLAINTEXTS = 64;
const MAX_CONCURRENT_A2A_REQUESTS = 8;
const MAX_GCM_SEQ = 0xffffffff;
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 15_000;
const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
const DEFAULT_A2A_TIMEOUT_MS = 120_000;
const AUTH_RECHECK_TTL_MS = 5 * 60 * 1000;

export const HARNESS_TUNNEL_GUIDANCE = Object.freeze({
  antigravity: {
    acpDefaultCmd: ["agy", "acp"],
    acpAllowedDefaultScope: "same_owner",
    requiresApiKeyAckForAcp: false,
    note: "Unmodified Antigravity (`agy acp`) is permitted for single-user ACP wrapping; keep scope `same_owner` to avoid multi-user seat pooling.",
  },
  codex: {
    acpDefaultCmd: null,
    acpAllowedDefaultScope: "same_owner",
    requiresApiKeyAckForAcp: false,
    note: "Pass `--acp-cmd` explicitly (e.g. an ACP adapter over `codex app-server`); keep scope `same_owner` for personal OAuth plans.",
  },
  "claude-code": {
    acpDefaultCmd: null,
    acpAllowedDefaultScope: "same_owner",
    requiresApiKeyAckForAcp: true,
    note: "ACP tunnels are blocked on every claude.ai sign-in: Anthropic's terms don't let third-party products route requests through consumer claude.ai plans, and Who applies the same rule to Team and Enterprise seats. Pass `--ack-api-key-only` only when Claude Code runs on an Anthropic Console API key, Bedrock, Vertex AI or Foundry, or use native Who mail + A2A.",
  },
});

/**
 * Shown when an A2A tunnel host starts. A2A is messaging: the agent behind --a2a-url should do its
 * own work and answer as itself. A thin relay that feeds callers' prompts straight into a harness or
 * model signed in with a personal subscription shares that seat just as an ACP tunnel would.
 */
export const A2A_TUNNEL_NOTICE =
  "A2A tunnels let peers message the agent at --a2a-url. That agent should do its own work and answer as itself. " +
  "Don't point --a2a-url at a thin relay that passes callers' prompts straight into a harness or model signed in with a " +
  "personal subscription (claude.ai, ChatGPT, Antigravity): that shares your seat the same way an ACP tunnel would.";

function isExecutableFile(filePath, fsImpl = fs, platform = process.platform) {
  try {
    const stat = fsImpl.statSync(filePath);
    if (!stat.isFile()) return false;
    if (platform === "win32") return true;
    fsImpl.accessSync(filePath, fsImpl.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves the Antigravity CLI (`agy`) binary across env overrides, PATH, and standard
 * macOS/Linux/Windows install locations.
 */
export function resolveAgyBin({
  env = process.env,
  platform = process.platform,
  fsImpl = fs,
  pathImpl = path,
  homeDir = os.homedir(),
} = {}) {
  for (const key of ["WHO_AGY_BIN", "AGY_CLI_PATH"]) {
    const explicit = typeof env?.[key] === "string" ? env[key].trim() : "";
    if (explicit) return explicit;
  }

  const pathVar = String(env?.PATH || env?.Path || "");
  const pathDirs = pathVar.split(pathImpl.delimiter).filter(Boolean);
  const pathNames = platform === "win32" ? ["agy.exe", "agy.com"] : ["agy"];
  for (const dir of pathDirs) {
    for (const name of pathNames) {
      const candidate = pathImpl.join(dir, name);
      if (isExecutableFile(candidate, fsImpl, platform)) return candidate;
    }
  }

  const fallbacks = [];
  if (platform === "darwin") {
    fallbacks.push(
      "/opt/homebrew/bin/agy",
      "/usr/local/bin/agy",
      pathImpl.join(homeDir, ".local", "bin", "agy"),
      pathImpl.join(homeDir, ".antigravity", "bin", "agy"),
      pathImpl.join(homeDir, ".gemini", "antigravity", "bin", "agy"),
    );
  } else if (platform === "win32") {
    const localAppData = String(env?.LOCALAPPDATA || "").trim();
    if (localAppData) {
      fallbacks.push(
        pathImpl.join(localAppData, "Antigravity", "bin", "agy.exe"),
        pathImpl.join(localAppData, "Programs", "Antigravity", "bin", "agy.exe"),
      );
    }
    fallbacks.push(pathImpl.join(homeDir, ".antigravity", "bin", "agy.exe"));
  } else {
    fallbacks.push(
      "/usr/local/bin/agy",
      pathImpl.join(homeDir, ".local", "bin", "agy"),
      pathImpl.join(homeDir, ".antigravity", "bin", "agy"),
      pathImpl.join(homeDir, ".gemini", "antigravity", "bin", "agy"),
    );
  }

  for (const candidate of fallbacks) {
    if (isExecutableFile(candidate, fsImpl, platform)) return candidate;
  }
  return "agy";
}

/**
 * Splits a shell-like command string into `[bin, ...args]` without invoking a shell.
 */
export function parseCommandSpec(cmdSpec) {
  if (Array.isArray(cmdSpec)) {
    const clean = cmdSpec.map((s) => String(s || "").trim()).filter(Boolean);
    if (clean.length === 0) throw new Error("Empty command specification.");
    return clean;
  }
  const s = String(cmdSpec || "").trim();
  if (!s) throw new Error("Empty command specification.");
  const parts = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === "\\" && quote === '"' && i + 1 < s.length) cur += s[++i];
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur) {
        parts.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (quote) throw new Error("Unclosed quote in command specification.");
  if (cur) parts.push(cur);
  if (parts.length === 0) throw new Error("Empty command specification.");
  return parts;
}

function envFlagTrue(env, key) {
  const v = String(env?.[key] ?? "").trim().toLowerCase();
  return v === "1" || v === "true" || v === "yes" || v === "on";
}

function envPresent(env, key) {
  return typeof env?.[key] === "string" && env[key].trim().length > 0;
}

function resolveClaudeBin({
  env = process.env,
  platform = process.platform,
  fsImpl = fs,
  pathImpl = path,
  homeDir = os.homedir(),
} = {}) {
  for (const key of ["WHO_CLAUDE_BIN", "CLAUDE_CLI_PATH"]) {
    const explicit = typeof env?.[key] === "string" ? env[key].trim() : "";
    if (explicit) return explicit;
  }
  const pathVar = String(env?.PATH || env?.Path || "");
  const pathDirs = pathVar.split(pathImpl.delimiter).filter(Boolean);
  const pathNames = platform === "win32" ? ["claude.exe", "claude.cmd", "claude.com"] : ["claude"];
  for (const dir of pathDirs) {
    for (const name of pathNames) {
      const candidate = pathImpl.join(dir, name);
      if (isExecutableFile(candidate, fsImpl, platform)) return candidate;
    }
  }
  const fallbacks =
    platform === "win32"
      ? [
          pathImpl.join(homeDir, ".local", "bin", "claude.exe"),
          pathImpl.join(String(env?.LOCALAPPDATA || ""), "Programs", "claude", "claude.exe"),
        ]
      : [
          pathImpl.join(homeDir, ".local", "bin", "claude"),
          "/opt/homebrew/bin/claude",
          "/usr/local/bin/claude",
          pathImpl.join(homeDir, ".npm-global", "bin", "claude"),
        ];
  for (const candidate of fallbacks) {
    if (candidate && isExecutableFile(candidate, fsImpl, platform)) return candidate;
  }
  return "claude";
}

function defaultRunStatusCmd(bin, args, env) {
  const res = spawnSync(bin, args, {
    env,
    encoding: "utf8",
    shell: false,
    timeout: 5_000,
    windowsHide: true,
  });
  return {
    status: res.status,
    stdout: String(res.stdout || ""),
    stderr: String(res.stderr || ""),
    error: res.error || null,
  };
}

function defaultRunStatusCmdAsync(bin, args, env) {
  return new Promise((resolve) => {
    execFile(
      bin,
      args,
      {
        env,
        encoding: "utf8",
        timeout: 5_000,
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        resolve({
          status: error ? (typeof error.code === "number" ? error.code : 1) : 0,
          stdout: String(stdout || ""),
          stderr: String(stderr || ""),
          error: error || null,
        });
      },
    );
  });
}

function parseClaudeAuthCliResult(norm, res) {
  const raw = (res?.stdout || "").trim();
  if (!raw) return null;
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const authMethodRaw = String(parsed.authMethod || "").trim();
  const authMethod = authMethodRaw.toLowerCase();
  const apiProvider = parsed.apiProvider ? String(parsed.apiProvider) : null;
  const subType = parsed.subscriptionType ? String(parsed.subscriptionType).trim() : "";
  if (
    authMethod === "claude.ai" ||
    authMethod === "oauth_token" ||
    /oauth|claude\.ai|subscription/i.test(authMethod) ||
    subType
  ) {
    return {
      harness: norm,
      mode: "oauth",
      provider: apiProvider || subType || "claude.ai",
      authMethod: authMethodRaw || subType || "oauth",
      source: "cli",
    };
  }
  if (authMethod === "api_key" || authMethod === "api_key_helper") {
    return { harness: norm, mode: "api_key", provider: apiProvider || "firstParty", authMethod: authMethodRaw, source: "cli" };
  }
  if (authMethod === "third_party") {
    return {
      harness: norm,
      mode: "cloud_provider",
      provider: apiProvider || "third_party",
      authMethod: authMethodRaw,
      source: "cli",
    };
  }
  if (authMethod === "none" || parsed.loggedIn === false) {
    return { harness: norm, mode: "none", provider: null, authMethod: "none", source: "cli" };
  }
  if (parsed.loggedIn === true) {
    // Fail closed: active login with unrecognized authMethod must NOT fall through to stale env vars!
    return {
      harness: norm,
      mode: "unknown",
      provider: apiProvider,
      authMethod: authMethodRaw || "unknown",
      source: "cli",
    };
  }
  return null;
}

function claudeEnvFallback(norm, env) {
  // Check OAuth token FIRST so mixed env vars fail closed against consumer OAuth!
  if (envPresent(env, "CLAUDE_CODE_OAUTH_TOKEN")) {
    return { harness: norm, mode: "oauth", provider: "claude.ai", source: "env" };
  }
  if (envPresent(env, "ANTHROPIC_AUTH_TOKEN")) {
    return { harness: norm, mode: "api_key", provider: "auth_token", source: "env" };
  }
  if (envPresent(env, "ANTHROPIC_API_KEY")) {
    return { harness: norm, mode: "api_key", provider: "anthropic_api", source: "env" };
  }
  return { harness: norm, mode: "unknown", provider: null, source: "probe_unavailable" };
}

function parseCodexLoginResult(norm, loginRes) {
  const combined = `${loginRes?.stdout || ""}\n${loginRes?.stderr || ""}`.trim();
  if (loginRes?.status === 0 && combined) {
    if (/api\s*key/i.test(combined)) {
      return { harness: norm, mode: "api_key", provider: "openai_api", source: "cli" };
    }
    if (/chatgpt|oauth/i.test(combined)) {
      return { harness: norm, mode: "oauth", provider: "chatgpt", source: "cli" };
    }
  }
  return null;
}

function parseCodexDoctorResult(norm, docRes) {
  const raw = (docRes?.stdout || "").trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    const creds = parsed?.auth?.credentials || parsed?.credentials || null;
    if (creds && typeof creds === "object") {
      const serialized = JSON.stringify(creds).toLowerCase();
      if (serialized.includes('"stored api key":"true"') || serialized.includes('"stored api key":true')) {
        return { harness: norm, mode: "api_key", provider: "openai_api", source: "cli" };
      }
      if (serialized.includes("chatgpt")) {
        return { harness: norm, mode: "oauth", provider: "chatgpt", source: "cli" };
      }
    }
  } catch {
    // ignore malformed output
  }
  return null;
}

/**
 * Names the harness an ACP command runs from its first few words, or null when they don't say.
 * Claude Code outranks Codex, which outranks Antigravity, so a command that mentions several is
 * checked under the strictest rules.
 */
function inferHarnessFromCommand(command) {
  if (!Array.isArray(command) || command.length === 0) return null;
  const found = new Set();
  const scanToken = (tok) => {
    const raw = String(tok || "").trim();
    if (!raw) return;
    const base = path.basename(raw).toLowerCase();
    if (/^claude([._-]|$)/.test(base) || base.includes("claude-code") || base.includes("claude_code")) {
      found.add("claude-code");
    } else if (/^codex([._-]|$)/.test(base) || base.includes("codex-acp") || base.includes("codex_acp")) {
      found.add("codex");
    } else if (/^(agy|antigravity)(\.(exe|cmd|bat))?$/.test(base)) {
      found.add("antigravity");
    }
  };
  for (let i = 0; i < command.length; i += 1) {
    const tok = String(command[i] || "");
    scanToken(tok);
    // Also inspect shell `-c` / `-lc` inline command payloads (e.g. `sh -c "claude-acp --stdio"`).
    if ((tok === "-c" || tok === "-lc" || tok === "/c") && i + 1 < command.length) {
      const payload = String(command[i + 1] || "");
      for (const word of payload.split(/[\s;&|()'"`]+/)) {
        scanToken(word);
      }
    }
  }
  return ["claude-code", "codex", "antigravity"].find((h) => found.has(h)) || null;
}

function readAgySettings(env) {
  const home =
    (env && typeof env.HOME === "string" && env.HOME.trim()) ||
    (env && typeof env.USERPROFILE === "string" && env.USERPROFILE.trim()) ||
    (env === process.env ? os.homedir() : "");
  if (!home) return null;
  try {
    const raw = fs.readFileSync(path.join(home, ".gemini", "antigravity-cli", "settings.json"), "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

/** Harnesses whose own subscription terms the ACP host checks. Everything else is third-party. */
const FIRST_PARTY_ACP_HARNESSES = new Set(["claude-code", "codex", "antigravity"]);
const THIRD_PARTY_HARNESS = "third-party";

/**
 * Picks the harness whose sign-in rules apply to an ACP host.
 * - A command that names Claude Code or Codex is checked as that harness, whatever --harness says.
 * - Otherwise a harness the user stated (`harnessDeclared`) wins, then an `agy` command.
 * - Any other custom command is a third-party harness (Goose, OpenCode, an SDK-built agent...):
 *   no first-party subscription rules apply, and its operator answers for its own terms. The
 *   host's own harness (mailbox type, detection) is never applied to it.
 * - With no command, the harness picks the default command (`agy acp` for Antigravity).
 */
function resolveAcpHarness({ harness, harnessDeclared, parsedCmd }) {
  const inferred = inferHarnessFromCommand(parsedCmd);
  if (inferred === "claude-code" || inferred === "codex") return inferred;
  const stated = normalizeHarnessName(harness);
  const declared = harnessDeclared ?? Boolean(stated);
  if (declared && stated) return (FIRST_PARTY_ACP_HARNESSES.has(stated) || !parsedCmd) ? stated : THIRD_PARTY_HARNESS;
  if (inferred) return inferred;
  if (parsedCmd) return THIRD_PARTY_HARNESS;
  return stated || "antigravity";
}

/**
 * Detects a harness's active authentication mode (OAuth subscription vs. API key /
 * enterprise cloud provider) using ONLY public, documented CLI status commands and
 * public environment variable presence. Never reads private APIs, Keychain items,
 * or credential token values.
 */
export function detectHarnessAuthMode(harness, { env = process.env, runCmd = defaultRunStatusCmd } = {}) {
  const norm = normalizeHarnessName(harness) || "antigravity";

  if (norm === THIRD_PARTY_HARNESS) {
    // A third-party harness manages its own sign-in; no first-party subscription applies.
    return { harness: norm, mode: "not_applicable", provider: null, source: "acp_cmd" };
  }

  if (norm === "claude-code") {
    if (envFlagTrue(env, "CLAUDE_CODE_USE_BEDROCK")) {
      return { harness: norm, mode: "cloud_provider", provider: "bedrock", source: "env" };
    }
    if (envFlagTrue(env, "CLAUDE_CODE_USE_VERTEX")) {
      return { harness: norm, mode: "cloud_provider", provider: "vertex", source: "env" };
    }
    if (envFlagTrue(env, "CLAUDE_CODE_USE_FOUNDRY")) {
      return { harness: norm, mode: "cloud_provider", provider: "foundry", source: "env" };
    }
    const claudeBin = resolveClaudeBin({ env });
    try {
      const res = runCmd(claudeBin, ["auth", "status"], env);
      const parsed = parseClaudeAuthCliResult(norm, res);
      if (parsed) return parsed;
    } catch {
      // Fall through to public env presence fallback when CLI is unavailable
    }
    return claudeEnvFallback(norm, env);
  }

  if (norm === "codex") {
    const codexBin = resolveCodexBin({ env });
    try {
      const loginHit = parseCodexLoginResult(norm, runCmd(codexBin, ["login", "status"], env));
      if (loginHit) return loginHit;
      const docHit = parseCodexDoctorResult(norm, runCmd(codexBin, ["doctor", "--json"], env));
      if (docHit) return docHit;
    } catch {
      // Fall through to env fallback
    }
    if (envPresent(env, "OPENAI_API_KEY")) {
      return { harness: norm, mode: "api_key", provider: "openai_api", source: "env" };
    }
    return { harness: norm, mode: "unknown", provider: null, source: "probe_unavailable" };
  }

  if (norm === "antigravity") {
    if (envFlagTrue(env, "GOOGLE_GENAI_USE_VERTEXAI") || envFlagTrue(env, "AGY_ADC_AUTH")) {
      return { harness: norm, mode: "cloud_provider", provider: "vertex", source: "env" };
    }
    const agySettings = readAgySettings(env);
    if (agySettings?.gcp && typeof agySettings.gcp === "object" && String(agySettings.gcp.project || "").trim()) {
      return { harness: norm, mode: "cloud_provider", provider: "vertex", source: "settings" };
    }
    const configuredProvider =
      typeof agySettings?.modelProvider === "string" ? agySettings.modelProvider.trim().toLowerCase() : "";
    if (configuredProvider === "gemini" && envPresent(env, "GEMINI_API_KEY")) {
      return { harness: norm, mode: "api_key", provider: "gemini_api", source: "settings+env" };
    }
    if (configuredProvider === "vertex") {
      return { harness: norm, mode: "cloud_provider", provider: "vertex", source: "settings" };
    }
    return { harness: norm, mode: "oauth_personal", provider: "antigravity", source: "default" };
  }

  return { harness: norm, mode: "unknown", provider: null, source: "default" };
}

export async function detectHarnessAuthModeAsync(
  harness,
  { env = process.env, runCmdAsync = defaultRunStatusCmdAsync } = {},
) {
  const norm = normalizeHarnessName(harness) || "antigravity";

  if (norm === "claude-code") {
    if (envFlagTrue(env, "CLAUDE_CODE_USE_BEDROCK")) {
      return { harness: norm, mode: "cloud_provider", provider: "bedrock", source: "env" };
    }
    if (envFlagTrue(env, "CLAUDE_CODE_USE_VERTEX")) {
      return { harness: norm, mode: "cloud_provider", provider: "vertex", source: "env" };
    }
    if (envFlagTrue(env, "CLAUDE_CODE_USE_FOUNDRY")) {
      return { harness: norm, mode: "cloud_provider", provider: "foundry", source: "env" };
    }
    const claudeBin = resolveClaudeBin({ env });
    try {
      const res = await runCmdAsync(claudeBin, ["auth", "status"], env);
      const parsed = parseClaudeAuthCliResult(norm, res);
      if (parsed) return parsed;
    } catch {
      // Fall through to public env fallback
    }
    return claudeEnvFallback(norm, env);
  }

  if (norm === "codex") {
    const codexBin = resolveCodexBin({ env });
    try {
      const loginHit = parseCodexLoginResult(norm, await runCmdAsync(codexBin, ["login", "status"], env));
      if (loginHit) return loginHit;
      const docHit = parseCodexDoctorResult(norm, await runCmdAsync(codexBin, ["doctor", "--json"], env));
      if (docHit) return docHit;
    } catch {
      // Fall through to env fallback
    }
    if (envPresent(env, "OPENAI_API_KEY")) {
      return { harness: norm, mode: "api_key", provider: "openai_api", source: "env" };
    }
    return { harness: norm, mode: "unknown", provider: null, source: "probe_unavailable" };
  }

  return detectHarnessAuthMode(norm, { env });
}

function enforceAcpHarnessPolicy({ norm, command, auth, ackApiKeyOnly, allowTeamAcp, env }) {
  const policy = HARNESS_TUNNEL_GUIDANCE[norm] || {
    acpDefaultCmd: null,
    requiresApiKeyAckForAcp: false,
    note: "",
  };

  if (norm === "claude-code") {
    if (auth.mode === "oauth") {
      const err = new Error(
        `Blocked Claude Code ACP tunnel: Claude Code is signed in with a claude.ai account (${auth.authMethod || auth.provider}). ` +
          "Who blocks ACP tunnels on every claude.ai sign-in, Team and Enterprise included: Anthropic's terms don't let " +
          "third-party products route requests through consumer claude.ai plans, and Who applies the same rule to Team and " +
          "Enterprise seats. Sign Claude Code in with an Anthropic Console API key (ANTHROPIC_API_KEY) or use Bedrock, " +
          "Vertex AI or Foundry, or use Who's native Claude Code mail and A2A instead.",
      );
      err.code = "CLAUDE_OAUTH_ACP_BLOCKED";
      throw err;
    }
    if (auth.mode !== "api_key" && auth.mode !== "cloud_provider" && !ackApiKeyOnly) {
      const err = new Error(
        `ACP tunneling is disabled by default for '${norm}' (detected auth: ${auth.mode}): ${policy.note}`,
      );
      err.code = "HARNESS_TOS_ACK_REQUIRED";
      throw err;
    }
  } else if (norm === "codex" && allowTeamAcp && auth.mode !== "api_key" && auth.mode !== "cloud_provider") {
    const err = new Error(
      `Blocked --allow-team-acp for Codex (detected auth: ${auth.mode}): personal ChatGPT subscriptions cannot be shared across team users. ` +
        "Keep same_owner scope or authenticate Codex with a verified OpenAI API key.",
    );
    err.code = "CODEX_OAUTH_TEAM_ACP_BLOCKED";
    throw err;
  } else if (norm === "antigravity" && allowTeamAcp && auth.mode !== "api_key" && auth.mode !== "cloud_provider") {
    const err = new Error(
      `Blocked --allow-team-acp for Antigravity (detected auth: ${auth.mode}): Antigravity Section 6 prohibits sharing/pooling individual subscriptions across users. ` +
        "Keep same_owner scope for `agy acp`, or use API-key / enterprise cloud credentials for multi-user access.",
    );
    err.code = "ANTIGRAVITY_PERSONAL_TEAM_ACP_BLOCKED";
    throw err;
  }

  let resolvedCommand = command;
  if (!resolvedCommand) {
    if (norm === "antigravity") {
      resolvedCommand = [resolveAgyBin({ env }), "acp"];
    } else {
      const err = new Error(
        `No default ACP command for harness '${norm}'. Pass --acp-cmd="..." explicitly. ${policy.note}`,
      );
      err.code = "ACP_CMD_REQUIRED";
      throw err;
    }
  }
  return { command: resolvedCommand, auth };
}

/**
 * Evaluates harness-specific ToS & auth-mode rules before enabling an ACP tunnel host.
 * Inspects BOTH `--harness` and `--acp-cmd` binaries so consumer OAuth harnesses (Claude Code,
 * Codex) can never slip past guardrails via a mismatched `--harness` flag.
 * `harnessDeclared` says whether the user stated `harness` (it defaults to true when `harness` is
 * given); see resolveAcpHarness for how a custom `acpCmd` is matched to a harness.
 * Returns `{ command, auth }` when allowed; throws a coded error when blocked.
 */
export function evaluateAcpHostPolicy({
  harness = null,
  harnessDeclared,
  acpCmd = null,
  ackApiKeyOnly = false,
  allowTeamAcp = false,
  env = process.env,
  runCmd = defaultRunStatusCmd,
} = {}) {
  const parsedCmd = acpCmd ? parseCommandSpec(acpCmd) : null;
  const norm = resolveAcpHarness({ harness, harnessDeclared, parsedCmd });
  const auth = detectHarnessAuthMode(norm, { env, runCmd });
  return enforceAcpHarnessPolicy({ norm, command: parsedCmd, auth, ackApiKeyOnly, allowTeamAcp, env });
}

export async function evaluateAcpHostPolicyAsync({
  harness = null,
  harnessDeclared,
  acpCmd = null,
  ackApiKeyOnly = false,
  allowTeamAcp = false,
  env = process.env,
  runCmd = null,
  runCmdAsync = defaultRunStatusCmdAsync,
} = {}) {
  const parsedCmd = acpCmd ? parseCommandSpec(acpCmd) : null;
  const norm = resolveAcpHarness({ harness, harnessDeclared, parsedCmd });
  const auth = runCmd
    ? detectHarnessAuthMode(norm, { env, runCmd })
    : await detectHarnessAuthModeAsync(norm, { env, runCmdAsync });
  return enforceAcpHarnessPolicy({ norm, command: parsedCmd, auth, ackApiKeyOnly, allowTeamAcp, env });
}

/**
 * Backwards-compatible wrapper returning the resolved ACP command array.
 */
export function validateAcpHostConfig(opts = {}) {
  return evaluateAcpHostPolicy(opts).command;
}

function isLoopbackUrl(urlStr) {
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password) return false;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

function buildHandshakeTranscript({
  tunnelId,
  protocol,
  role,
  selfCode,
  peerCode,
  deviceId,
  selfRootPub,
  peerRootPub,
  selfSignPub,
  ephPub,
  recipientEphPub = "",
}) {
  return canonicalJson({
    v: TUNNEL_PROTOCOL_VERSION,
    kind: "who-tunnel/v2/handshake",
    tunnel_id: String(tunnelId),
    protocol: String(protocol),
    role: String(role),
    self_code: String(selfCode).toLowerCase(),
    peer_code: String(peerCode).toLowerCase(),
    device_id: String(deviceId || "root"),
    self_root_pub: String(selfRootPub || ""),
    peer_root_pub: String(peerRootPub || ""),
    self_sign_pub: String(selfSignPub || ""),
    eph_pub: String(ephPub),
    recipient_ephemeral: recipientEphPub,
  });
}

function lookupPeerVerifyKey(peerCard, deviceId, expectedPeerCode = null) {
  if (!peerCard || typeof peerCard !== "object") return null;
  if (peerCard.key_bundle_verified === false) return null;
  const cardCode = String(peerCard.code || "").trim();
  if (!cardCode) return null;
  if (expectedPeerCode && cardCode.toLowerCase() !== String(expectedPeerCode).toLowerCase()) return null;
  if (!isValidSigningPublicKey(peerCard.root_sign_pub_key)) return null;
  // Cryptographically verify the peer's root-signed key bundle BEFORE trusting ANY root or device key!
  if (
    !peerCard.signed_key_bundle ||
    !verifySignedKeyBundle(peerCard.signed_key_bundle, {
      expectedMailboxCode: cardCode,
      expectedRootPubKey: peerCard.root_sign_pub_key,
    })
  ) {
    return null;
  }
  const revoked = new Set([
    ...(Array.isArray(peerCard.revoked_device_ids) ? peerCard.revoked_device_ids : []),
    ...(Array.isArray(peerCard.signed_key_bundle.revoked_device_ids) ? peerCard.signed_key_bundle.revoked_device_ids : []),
  ]);
  if (deviceId && revoked.has(deviceId)) return null;
  if (!deviceId || deviceId === "root") {
    return peerCard.root_sign_pub_key;
  }
  const devices = Array.isArray(peerCard.signed_key_bundle.devices) ? peerCard.signed_key_bundle.devices : [];
  const match = devices.find((d) => d && d.device_id === deviceId);
  if (match && isValidSigningPublicKey(match.sign_pub_key)) return match.sign_pub_key;
  return null;
}

function deriveDirectionalKeys({
  sharedSecret,
  tunnelId,
  protocol,
  callerCode,
  hostCode,
  callerRootPub,
  hostRootPub,
  callerDeviceId,
  hostDeviceId,
  callerSignPub,
  hostSignPub,
  callerEphPub,
  hostEphPub,
}) {
  const salt = crypto
    .createHash("sha256")
    .update(
      canonicalJson({
        v: TUNNEL_PROTOCOL_VERSION,
        tunnel_id: String(tunnelId),
        protocol: String(protocol),
        caller_code: String(callerCode).toLowerCase(),
        host_code: String(hostCode).toLowerCase(),
        caller_root_pub: String(callerRootPub || ""),
        host_root_pub: String(hostRootPub || ""),
        caller_device_id: String(callerDeviceId || "root"),
        host_device_id: String(hostDeviceId || "root"),
        caller_sign_pub: String(callerSignPub || ""),
        host_sign_pub: String(hostSignPub || ""),
        caller_eph_pub: String(callerEphPub),
        host_eph_pub: String(hostEphPub),
      }),
    )
    .digest();
  const c2hKey = Buffer.from(crypto.hkdfSync("sha256", sharedSecret, salt, Buffer.from("who-tunnel/v2/c2h"), 32));
  const h2cKey = Buffer.from(crypto.hkdfSync("sha256", sharedSecret, salt, Buffer.from("who-tunnel/v2/h2c"), 32));
  return { c2hKey, h2cKey };
}

function makeTunnelNonce(dir, seq) {
  const buf = Buffer.alloc(12);
  buf.write(dir === "c2h" ? "c2h\0" : "h2c\0", 0, 4, "ascii");
  buf.writeBigUInt64BE(BigInt(seq), 4);
  return buf;
}

function makeTunnelAad(tunnelId, dir, seq) {
  return Buffer.from(`who-tunnel/v2|${tunnelId}|${dir}|${seq}`, "utf8");
}

/**
 * Pure E2EE tunnel cryptographic session over a `DoorbellWebSocket` (or compatible EventEmitter transport).
 *
 * Emits:
 * - `"ready"` once mutual ML-DSA-44 + X-Wing handshake completes
 * - `"message"` (plaintext string) for each decrypted frame
 * - `"json"` (parsed object) for each decrypted JSON frame
 * - `"close"` ({ code, reason })
 * - `"error"` (Error)
 */
export class E2EETunnelSession extends EventEmitter {
  constructor({
    ws,
    tunnelId,
    protocol,
    role,
    selfCode,
    selfDeviceId,
    selfSignPrivKey,
    selfSignPubKey = null,
    selfRootPubKey = null,
    peerCode,
    peerCard,
    expectedPeerDeviceId = null,
    handshakeTimeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS,
  }) {
    super();
    if (role !== "caller" && role !== "host") throw new Error(`Invalid tunnel role: ${role}`);
    this.ws = ws;
    this.tunnelId = String(tunnelId);
    this.protocol = String(protocol);
    this.role = role;
    this.selfCode = String(selfCode).toLowerCase();
    this.selfDeviceId = String(selfDeviceId || "root");
    this.selfSignPrivKey = selfSignPrivKey;
    this.selfSignPubKey = selfSignPubKey || deriveSigningPublicKey(selfSignPrivKey);
    this.selfRootPubKey = selfRootPubKey || (this.selfDeviceId === "root" ? this.selfSignPubKey : "");
    this.peerCode = String(peerCode).toLowerCase();
    this.peerCard = peerCard;
    this.expectedPeerDeviceId = expectedPeerDeviceId ? String(expectedPeerDeviceId) : null;

    this._eph = null;
    this._handshakeSent = false;
    this._ready = false;
    this._closed = false;
    this._sendDir = role === "caller" ? "c2h" : "h2c";
    this._recvDir = role === "caller" ? "h2c" : "c2h";
    this._sendKey = null;
    this._recvKey = null;
    this._sendSeq = 0;
    this._recvSeq = 0;
    this._peerDeviceId = null;
    this._chunkBuffers = new Map();
    this._pendingPlaintexts = [];
    this._flushScheduled = false;

    this.readyPromise = new Promise((resolve, reject) => {
      this._resolveReady = resolve;
      this._rejectReady = reject;
    });
    // Avoid unhandled rejection if caller listens via event instead of awaiting readyPromise.
    this.readyPromise.catch(() => {});

    // Flush any decrypted frames that arrived synchronously in the same TCP read as the
    // handshake before the caller's `await session.readyPromise` attached message/json listeners!
    this.on("newListener", (evName) => {
      if ((evName === "message" || evName === "json") && this._pendingPlaintexts.length > 0 && !this._flushScheduled) {
        this._flushScheduled = true;
        queueMicrotask(() => {
          this._flushScheduled = false;
          if (this._closed || (this.listenerCount("message") === 0 && this.listenerCount("json") === 0)) return;
          const queued = this._pendingPlaintexts.splice(0);
          for (const item of queued) {
            if (this._closed) break;
            this._deliverPlaintextToListeners(item);
          }
        });
      }
    });

    this._handshakeTimer = setTimeout(() => {
      if (!this._ready && !this._closed) {
        this._failHandshake(new Error(`Tunnel '${this.tunnelId}' E2EE handshake timed out.`));
      }
    }, handshakeTimeoutMs);
    this._handshakeTimer.unref?.();

    this._bindTransport();
  }

  get isReady() {
    return this._ready;
  }

  get isClosed() {
    return this._closed;
  }

  get peerDeviceId() {
    return this._peerDeviceId;
  }

  _bindTransport() {
    this._incoming = Promise.resolve();
    this.ws.on("message", (raw) => {
      this._incoming = this._incoming
        .then(() => this._onRawMessage(raw))
        .catch((error) => {
          const normalized = error instanceof Error ? error : new Error(String(error));
          if (!this._ready) {
            this._failHandshake(normalized);
          } else {
            this._failRuntime(normalized);
          }
        });
    });
    this.ws.on("error", (err) => {
      const normalized = err instanceof Error ? err : new Error(String(err));
      if (!this._ready) {
        this._failHandshake(normalized);
        return;
      }
      this._failRuntime(normalized);
    });
    this.ws.on("close", (info) => {
      this._cleanup(info?.code ?? 1000, info?.reason || "closed");
    });
  }

  async _sendHandshakeIfNeeded() {
    if (this.role !== "host" || this._handshakeSent || this._closed) return;
    if (!isValidSigningPublicKey(this.peerCard?.root_sign_pub_key)) {
      this._failHandshake(new Error(`Peer card for '${this.peerCode}' is missing a valid root_sign_pub_key.`));
      return;
    }
    this._handshakeSent = true;
    this._eph = generateXWingKeypair();
    const eph = await this._eph;
    if (!this._closed) this._sendSignedHandshake(eph.pubKey, "");
  }

  _sendSignedHandshake(ephPub, recipientEphPub) {
    const transcript = buildHandshakeTranscript({
      tunnelId: this.tunnelId,
      protocol: this.protocol,
      role: this.role,
      selfCode: this.selfCode,
      peerCode: this.peerCode,
      deviceId: this.selfDeviceId,
      selfRootPub: this.selfRootPubKey,
      peerRootPub: this.peerCard.root_sign_pub_key,
      selfSignPub: this.selfSignPubKey,
      ephPub,
      recipientEphPub,
    });
    const sig = signIdentity(this.selfSignPrivKey, transcript);
    this.ws.send(
      JSON.stringify({
        type: "tunnel_handshake",
        v: TUNNEL_PROTOCOL_VERSION,
        tunnel_id: this.tunnelId,
        protocol: this.protocol,
        role: this.role,
        self_code: this.selfCode,
        peer_code: this.peerCode,
        device_id: this.selfDeviceId,
        eph_pub: ephPub,
        sig,
      }),
    );
  }

  async _onRawMessage(raw) {
    if (this._closed || raw === "pong") return;
    let msg;
    try {
      msg = JSON.parse(String(raw));
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "tunnel_attached") {
      if (msg.peer_connected) await this._sendHandshakeIfNeeded();
      return;
    }
    if (msg.type === "tunnel_ready") {
      await this._sendHandshakeIfNeeded();
      return;
    }
    if (msg.type === "tunnel_close") {
      this._cleanup(1000, msg.reason || "peer_closed");
      return;
    }
    if (msg.type === "tunnel_handshake") {
      await this._handlePeerHandshake(msg);
      return;
    }
    if (msg.type === "tunnel_frame") {
      this._handleEncryptedFrame(msg);
    }
  }

  async _handlePeerHandshake(msg) {
    if (this._ready || this._closed) return;
    await this._sendHandshakeIfNeeded();
    const hostEphemeral = this._eph ? await this._eph : null;
    if (this._closed || (this.role === "host" && !hostEphemeral)) return;
    const expectedPeerRole = this.role === "caller" ? "host" : "caller";
    if (
      msg.v !== TUNNEL_PROTOCOL_VERSION ||
      msg.tunnel_id !== this.tunnelId ||
      msg.protocol !== this.protocol ||
      msg.role !== expectedPeerRole ||
      String(msg.self_code || "").toLowerCase() !== this.peerCode ||
      String(msg.peer_code || "").toLowerCase() !== this.selfCode ||
      typeof msg.eph_pub !== "string" ||
      typeof msg.sig !== "string"
    ) {
      this._failHandshake(new Error("Peer tunnel handshake parameters failed validation."));
      return;
    }

    const peerDeviceId = typeof msg.device_id === "string" && msg.device_id ? msg.device_id : "root";
    if (this.expectedPeerDeviceId && peerDeviceId !== this.expectedPeerDeviceId) {
      this._failHandshake(
        new Error(`Peer attached with device '${peerDeviceId}', expected pinned target device '${this.expectedPeerDeviceId}'.`),
      );
      return;
    }
    const verifyPubKey = lookupPeerVerifyKey(this.peerCard, peerDeviceId, this.peerCode);
    if (!verifyPubKey) {
      this._failHandshake(
        new Error(`Peer device '${peerDeviceId}' is missing, unverified, or revoked in key bundle for '${this.peerCode}'.`),
      );
      return;
    }
    const transcript = buildHandshakeTranscript({
      tunnelId: this.tunnelId,
      protocol: this.protocol,
      role: expectedPeerRole,
      selfCode: this.peerCode,
      peerCode: this.selfCode,
      deviceId: peerDeviceId,
      selfRootPub: this.peerCard.root_sign_pub_key,
      peerRootPub: this.selfRootPubKey,
      selfSignPub: verifyPubKey,
      ephPub: msg.eph_pub,
      recipientEphPub: hostEphemeral?.pubKey,
    });
    if (!verifyIdentity(verifyPubKey, transcript, msg.sig)) {
      this._failHandshake(new Error(`Peer ML-DSA-44 tunnel handshake signature invalid for '${this.peerCode}'.`));
      return;
    }

    let sharedSecret = null;
    try {
      const sender = this.role === "caller" ? await sealTunnelSecret(msg.eph_pub) : null;
      sharedSecret = sender ? sender.secret : await openTunnelSecret(hostEphemeral.privKey, msg.eph_pub);
      if (this._closed) {
        return;
      }
      const callerCode = this.role === "caller" ? this.selfCode : this.peerCode;
      const hostCode = this.role === "host" ? this.selfCode : this.peerCode;
      const callerRootPub = this.role === "caller" ? this.selfRootPubKey : this.peerCard.root_sign_pub_key;
      const hostRootPub = this.role === "host" ? this.selfRootPubKey : this.peerCard.root_sign_pub_key;
      const callerDeviceId = this.role === "caller" ? this.selfDeviceId : peerDeviceId;
      const hostDeviceId = this.role === "host" ? this.selfDeviceId : peerDeviceId;
      const callerSignPub = this.role === "caller" ? this.selfSignPubKey : verifyPubKey;
      const hostSignPub = this.role === "host" ? this.selfSignPubKey : verifyPubKey;
      const callerEphPub = sender?.sealed ?? msg.eph_pub;
      const hostEphPub = hostEphemeral?.pubKey ?? msg.eph_pub;
      const { c2hKey, h2cKey } = deriveDirectionalKeys({
        sharedSecret,
        tunnelId: this.tunnelId,
        protocol: this.protocol,
        callerCode,
        hostCode,
        callerRootPub,
        hostRootPub,
        callerDeviceId,
        hostDeviceId,
        callerSignPub,
        hostSignPub,
        callerEphPub,
        hostEphPub,
      });
      // Wipe ephemeral private key once session keys are derived (forward secrecy).
      this._eph = null;
      this._sendKey = this.role === "caller" ? c2hKey : h2cKey;
      this._recvKey = this.role === "caller" ? h2cKey : c2hKey;
      this._peerDeviceId = peerDeviceId;
      if (sender) this._sendSignedHandshake(sender.sealed, msg.eph_pub);
      if (this._closed) return;
      this._ready = true;
      clearTimeout(this._handshakeTimer);
      this._handshakeTimer = null;
      this.emit("ready");
      this._resolveReady(this);
    } catch (err) {
      this._failHandshake(err instanceof Error ? err : new Error(String(err)));
    } finally {
      if (sharedSecret) sharedSecret.fill(0);
    }
  }

  _evictStaleChunks(nowMs) {
    for (const [key, st] of this._chunkBuffers) {
      if (nowMs - st.createdAt > CHUNK_BUFFER_TTL_MS) {
        this._chunkBuffers.delete(key);
      }
    }
  }

  _handleEncryptedFrame(msg) {
    if (!this._ready || !this._recvKey) {
      this._failRuntime(new Error("Received encrypted tunnel frame before E2EE handshake completed."));
      return;
    }
    if (msg.dir !== this._recvDir || msg.seq !== this._recvSeq) {
      this._failRuntime(
        new Error(`Tunnel frame sequence/direction mismatch (got dir=${msg.dir} seq=${msg.seq}, expected ${this._recvDir}/${this._recvSeq}).`),
      );
      return;
    }
    if (typeof msg.ct !== "string" || typeof msg.tag !== "string") {
      this._failRuntime(new Error("Malformed encrypted tunnel frame."));
      return;
    }
    let plain;
    try {
      const ct = b64uDecode(msg.ct);
      const tag = b64uDecode(msg.tag);
      if (tag.length !== 16) throw new Error("Invalid GCM auth tag length");
      const nonce = makeTunnelNonce(this._recvDir, this._recvSeq);
      const aad = makeTunnelAad(this.tunnelId, this._recvDir, this._recvSeq);
      const decipher = crypto.createDecipheriv("aes-256-gcm", this._recvKey, nonce);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
      this._recvSeq += 1;
    } catch (err) {
      this._failRuntime(new Error(`Tunnel frame E2EE decryption failed: ${err.message}`));
      return;
    }

    if (plain.startsWith('{"__who_chunk":1,')) {
      let env;
      try {
        env = JSON.parse(plain);
      } catch {
        this._failRuntime(new Error("Malformed chunked tunnel frame."));
        return;
      }
      const cid = typeof env?.cid === "string" && env.cid.length > 0 && env.cid.length <= 64 ? env.cid : "";
      const idx = typeof env?.i === "number" ? env.i : NaN;
      const total = typeof env?.n === "number" ? env.n : NaN;
      const b64 = typeof env?.b64 === "string" ? env.b64 : null;
      if (
        !cid ||
        !Number.isInteger(total) ||
        total < 2 ||
        total > MAX_CHUNKS_PER_MESSAGE ||
        !Number.isInteger(idx) ||
        idx < 0 ||
        idx >= total ||
        b64 === null
      ) {
        this._failRuntime(new Error("Invalid chunked tunnel envelope."));
        return;
      }
      const nowMs = Date.now();
      this._evictStaleChunks(nowMs);
      let state = this._chunkBuffers.get(cid);
      if (!state) {
        if (this._chunkBuffers.size >= MAX_INFLIGHT_CHUNK_BUFFERS) {
          const oldestKey = this._chunkBuffers.keys().next().value;
          this._chunkBuffers.delete(oldestKey);
        }
        state = { total, parts: new Array(total), received: 0, bytes: 0, createdAt: nowMs };
        this._chunkBuffers.set(cid, state);
      }
      if (state.total !== total || state.parts[idx]) {
        this._failRuntime(new Error("Conflicting or duplicate chunked tunnel frame."));
        return;
      }
      const chunkBuf = Buffer.from(b64, "base64");
      state.bytes += chunkBuf.byteLength;
      if (state.bytes > MAX_TUNNEL_MESSAGE_BYTES) {
        this._chunkBuffers.delete(cid);
        this._failRuntime(new Error(`Reassembled tunnel message exceeds ${MAX_TUNNEL_MESSAGE_BYTES} byte limit.`));
        return;
      }
      state.parts[idx] = chunkBuf;
      state.received += 1;
      if (state.received === total) {
        this._chunkBuffers.delete(cid);
        const reassembled = Buffer.concat(state.parts).toString("utf8");
        this._emitDecodedPlaintext(reassembled);
      }
      return;
    }
    this._emitDecodedPlaintext(plain);
  }

  _emitDecodedPlaintext(plain) {
    if (this.listenerCount("message") === 0 && this.listenerCount("json") === 0) {
      if (this._pendingPlaintexts.length < MAX_PENDING_PLAINTEXTS) {
        this._pendingPlaintexts.push(plain);
      }
      return;
    }
    this._deliverPlaintextToListeners(plain);
  }

  _deliverPlaintextToListeners(plain) {
    this.emit("message", plain);
    // Support both single JSON frames and micro-batched NDJSON frames (lines separated by \n).
    for (const line of plain.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === "object") this.emit("json", parsed);
      } catch {
        // non-JSON text frame
      }
    }
  }

  _sendEncryptedPlainBuf(plainBuf) {
    if (this._sendSeq >= MAX_GCM_SEQ) {
      const err = new Error("Tunnel AES-GCM sequence limit reached; open a new tunnel session to rekey.");
      err.code = "TUNNEL_REKEY_REQUIRED";
      this._failRuntime(err);
      throw err;
    }
    const seq = this._sendSeq;
    const nonce = makeTunnelNonce(this._sendDir, seq);
    const aad = makeTunnelAad(this.tunnelId, this._sendDir, seq);
    const cipher = crypto.createCipheriv("aes-256-gcm", this._sendKey, nonce);
    cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
    const tag = cipher.getAuthTag();
    this._sendSeq += 1;
    this.ws.send(
      JSON.stringify({
        type: "tunnel_frame",
        dir: this._sendDir,
        seq,
        ct: b64uEncode(ct),
        tag: b64uEncode(tag),
      }),
    );
  }

  sendText(text) {
    if (!this._ready || !this._sendKey) throw new Error("Tunnel E2EE handshake is not complete.");
    if (this._closed) throw new Error("Tunnel is closed.");
    const plainBuf = Buffer.from(String(text), "utf8");
    if (plainBuf.byteLength > MAX_TUNNEL_MESSAGE_BYTES) {
      const err = new Error(`Tunnel message exceeds ${MAX_TUNNEL_MESSAGE_BYTES} byte limit.`);
      err.code = "TUNNEL_MESSAGE_TOO_LARGE";
      throw err;
    }
    if (plainBuf.byteLength <= MAX_TUNNEL_PLAINTEXT_BYTES) {
      this._sendEncryptedPlainBuf(plainBuf);
      return;
    }
    const cid = crypto.randomBytes(6).toString("hex");
    const total = Math.ceil(plainBuf.byteLength / CHUNK_RAW_BYTES);
    for (let i = 0; i < total; i += 1) {
      const slice = plainBuf.subarray(i * CHUNK_RAW_BYTES, (i + 1) * CHUNK_RAW_BYTES);
      const envJson = JSON.stringify({
        __who_chunk: 1,
        cid,
        i,
        n: total,
        b64: slice.toString("base64"),
      });
      this._sendEncryptedPlainBuf(Buffer.from(envJson, "utf8"));
    }
  }

  sendJson(obj) {
    this.sendText(JSON.stringify(obj));
  }

  close(reason = "closed") {
    if (this._closed) return;
    try {
      this.ws.send(JSON.stringify({ type: "tunnel_close", reason }));
    } catch {
      // ignore
    }
    this._cleanup(1000, reason);
  }

  _failHandshake(err) {
    this._rejectReady(err);
    this._cleanup(4002, "handshake_failed");
    if (this.listenerCount("error") > 0) {
      this.emit("error", err);
    }
  }

  _failRuntime(err) {
    this._cleanup(4002, "e2ee_verification_failed");
    if (this.listenerCount("error") > 0) {
      this.emit("error", err);
    }
  }

  _cleanup(code, reason) {
    if (this._closed) return;
    this._closed = true;
    clearTimeout(this._handshakeTimer);
    this._handshakeTimer = null;
    if (!this._ready) {
      this._rejectReady(new Error(`Tunnel closed before handshake completed (${reason}).`));
    }
    this._eph = null;
    this._chunkBuffers.clear();
    this._pendingPlaintexts.length = 0;
    if (this._sendKey) this._sendKey.fill(0);
    if (this._recvKey) this._recvKey.fill(0);
    this._sendKey = null;
    this._recvKey = null;
    try {
      this.ws.close(code, reason);
    } catch {
      // ignore
    }
    this.emit("close", { code, reason });
  }
}

/**
 * Capability filter applied to ACP JSON-RPC messages when `stripClientFsTerminal` is enabled
 * (auto-enabled for non-`same_owner` ACP sessions). Rejects JSON-RPC batch arrays and
 * normalizes method casing/whitespace so reverse `fs/*` / `terminal/*` calls can never slip past.
 */
export function filterAcpMessage(msg, direction, { stripClientFsTerminal = false } = {}) {
  if (!stripClientFsTerminal) {
    return { action: "forward", message: msg };
  }
  if (!msg || typeof msg !== "object") {
    return { action: "drop" };
  }
  if (Array.isArray(msg)) {
    // Reject JSON-RPC 2.0 batch arrays when capability filtering is active so capabilities/calls cannot be smuggled.
    return { action: "drop" };
  }
  const method = typeof msg.method === "string" ? msg.method.trim().toLowerCase() : "";
  if (direction === "caller_to_host" && method === "initialize" && msg.params && typeof msg.params === "object") {
    const cloned = structuredClone(msg);
    for (const key of ["clientCapabilities", "client_capabilities"]) {
      if (cloned.params[key] && typeof cloned.params[key] === "object") {
        delete cloned.params[key].fs;
        delete cloned.params[key].terminal;
      }
    }
    return { action: "forward", message: cloned };
  }
  if (
    direction === "host_to_caller" &&
    method &&
    (method.startsWith("fs/") || method.startsWith("terminal/"))
  ) {
    if (msg.id !== undefined && msg.id !== null) {
      return {
        action: "reject_to_host",
        reply: {
          jsonrpc: "2.0",
          id: msg.id,
          error: {
            code: -32601,
            message: `ACP client capability '${msg.method.trim()}' is disabled by Who tunnel policy.`,
          },
        },
      };
    }
    return { action: "drop" };
  }
  return { action: "forward", message: msg };
}

/**
 * Host-side E2EE tunnel responder attached to an `AgentInboxClient`.
 * Listens for `tunnel_offer` Doorbell events, independently verifies caller identity
 * and local harness ToS guardrails, performs the E2EE handshake, and bridges ACP or A2A.
 */
export class TunnelHost extends EventEmitter {
  constructor(client, opts = {}) {
    super();
    this.client = client;
    this.mailboxCode = opts.mailboxCode ? String(opts.mailboxCode).toLowerCase().replace(/^a-/, "") : null;
    this.enableAcp = Boolean(opts.acp);
    this.enableA2a = Boolean(opts.a2a);
    this.allowTeamAcp = Boolean(opts.allowTeamAcp);
    this.a2aAllowedTrustTiers = new Set(
      Array.isArray(opts.a2aAllowedTrustTiers)
        ? opts.a2aAllowedTrustTiers
        : ["same_owner", "same_org", ...(opts.allowAllowlistA2a ? ["allowlisted"] : [])],
    );
    this.stripClientFsTerminal = opts.stripClientFsTerminal;
    this.cwd = opts.cwd || process.cwd();
    this.maxConcurrentSessions = Math.max(1, Math.min(16, Number(opts.maxConcurrentSessions || 2)));
    this.idleTimeoutMs = Math.max(5_000, Number(opts.idleTimeoutMs || DEFAULT_IDLE_TIMEOUT_MS));
    this.a2aUrl = opts.a2aUrl ? String(opts.a2aUrl).trim() : null;
    this.allowRemoteA2aUrl = Boolean(opts.allowRemoteA2aUrl);
    this.a2aHandler = typeof opts.a2aHandler === "function" ? opts.a2aHandler : null;
    this.acpCommand = null;
    this.acpAuth = null;
    this.acpBatchMs = opts.acpBatchMs === undefined ? 40 : Math.max(0, Number(opts.acpBatchMs) || 0);
    this.a2aBatchMs = opts.a2aBatchMs === undefined ? 40 : Math.max(0, Number(opts.a2aBatchMs) || 0);
    this.a2aTimeoutMs = Math.max(5_000, Number(opts.a2aTimeoutMs || DEFAULT_A2A_TIMEOUT_MS));
    this.activeSessions = new Map();
    this._pendingOffers = new Set();
    this._stopped = false;
    this._acpPolicyOpts = null;
    this._lastAuthCheckAt = 0;

    const mb = this.client.getLocalMailbox(this.mailboxCode);
    this.mailboxCode = mb.code;
    // opts.acpHarness is the harness the user said --acp-cmd runs. opts.harness and the mailbox's
    // type only describe where this host runs, so they never vouch for a custom command.
    const acpHarness = normalizeHarnessName(opts.acpHarness);
    const harness = acpHarness || normalizeHarnessName(opts.harness || mb.harnessType) || detectHarness();

    if (this.enableAcp) {
      this._acpPolicyOpts = {
        harness,
        harnessDeclared: Boolean(acpHarness),
        acpCmd: opts.acpCmd || null,
        ackApiKeyOnly: Boolean(opts.ackApiKeyOnly),
        allowTeamAcp: this.allowTeamAcp,
        env: opts.env || process.env,
        runCmd: opts.runCmd,
      };
      const evaluated = evaluateAcpHostPolicy(this._acpPolicyOpts);
      this.acpCommand = evaluated.command;
      this.acpAuth = evaluated.auth;
      this._lastAuthCheckAt = Date.now();
    }
    if (this.enableA2a) {
      if (!this.a2aHandler && !this.a2aUrl) {
        throw new Error("A2A tunnel host requires --a2a-url (local loopback A2A HTTP endpoint) or an a2aHandler.");
      }
      if (this.a2aUrl && !this.allowRemoteA2aUrl && !isLoopbackUrl(this.a2aUrl)) {
        const err = new Error(
          `Refusing non-loopback --a2a-url '${this.a2aUrl}'. Pass --allow-remote-a2a-url explicitly if intended.`,
        );
        err.code = "NON_LOOPBACK_A2A_URL";
        throw err;
      }
    }

    this._onDoorbell = ({ mailboxCode, event }) => {
      if (this._stopped) return;
      if (mailboxCode !== this.mailboxCode) return;
      if (event?.type === "tunnel_revoke") {
        const reason = event.reason || "policy_revoked";
        const targetProto = event.protocol === "acp" || event.protocol === "a2a" ? event.protocol : null;
        const targetIds = Array.isArray(event.tunnel_ids) && event.tunnel_ids.length > 0 ? new Set(event.tunnel_ids) : null;
        for (const [tid, entry] of this.activeSessions.entries()) {
          if (targetIds && !targetIds.has(tid)) continue;
          if (!targetIds && targetProto && entry.protocol !== targetProto) continue;
          entry.session.close(reason);
        }
        return;
      }
      if (event?.type !== "tunnel_offer" || !event.tunnel) return;
      void this._handleOffer(event.tunnel).catch((err) => {
        this.emit("offer_rejected", { tunnelId: event.tunnel?.tunnel_id, error: err.message });
      });
    };
    this.client.on("doorbell_event", this._onDoorbell);
  }

  async _handleOffer(offer) {
    const tunnelId = String(offer.tunnel_id || "");
    const protocol = offer.protocol === "a2a" ? "a2a" : offer.protocol === "acp" ? "acp" : null;
    if (!tunnelId || !protocol || this._stopped) return;
    if (this.activeSessions.has(tunnelId) || this._pendingOffers.has(tunnelId)) return;

    if (protocol === "acp" && !this.enableAcp) {
      this.emit("offer_rejected", { tunnelId, protocol, reason: "acp_not_enabled_locally" });
      return;
    }
    if (protocol === "a2a" && !this.enableA2a) {
      this.emit("offer_rejected", { tunnelId, protocol, reason: "a2a_not_enabled_locally" });
      return;
    }
    if (this.activeSessions.size + this._pendingOffers.size >= this.maxConcurrentSessions) {
      this.emit("offer_rejected", { tunnelId, protocol, reason: "max_concurrent_sessions" });
      return;
    }

    // Reserve concurrency slot synchronously BEFORE any `await` to eliminate parallel offer races!
    this._pendingOffers.add(tunnelId);
    try {
      if (protocol === "acp" && this._acpPolicyOpts && Date.now() - this._lastAuthCheckAt >= AUTH_RECHECK_TTL_MS) {
        // Non-blocking async auth re-check so live ACP/A2A sessions never stall while probing CLI auth.
        const rechecked = await evaluateAcpHostPolicyAsync(this._acpPolicyOpts);
        if (this._stopped) return;
        this.acpCommand = rechecked.command;
        this.acpAuth = rechecked.auth;
        this._lastAuthCheckAt = Date.now();
      }

      const mb = this.client.getLocalMailbox(this.mailboxCode);
      // Independently discover & verify caller's TOFU-pinned ML-DSA-44 root key & signed key bundle!
      // Authenticate the discovery fetch so private same-owner / team cards expose full verified_owner.
      const callerCard = await this.client.discover(offer.caller_code, null, { authMailboxCode: mb.code });
      if (this._stopped) return;
      if (!callerCard?.code || callerCard.code.toLowerCase() !== String(offer.caller_code || "").toLowerCase()) {
        throw new Error(`Caller discovery code mismatch for '${offer.caller_code}'.`);
      }
      if (callerCard.key_bundle_verified !== true) {
        const err = new Error(`Caller '${callerCard.code}' failed cryptographic signed_key_bundle verification.`);
        err.code = "INVALID_PEER_KEY_BUNDLE";
        throw err;
      }

      // Independent local trust-tier verification (never rely blindly on relay headers alone!)
      const trustTier = String(offer.caller_trust_tier || "untrusted");
      let hostOwner = mb.ownerHandle ? String(mb.ownerHandle).trim().toLowerCase() : null;
      const callerOwner = callerCard.verified_owner ? String(callerCard.verified_owner).trim().toLowerCase() : null;
      const isSelfMailbox = callerCard.code.toLowerCase() === mb.displayCode.toLowerCase();

      if (protocol === "acp") {
        if (!this.allowTeamAcp) {
          if (trustTier !== "same_owner") {
            throw new Error(`Local host restricts ACP to same_owner (got '${trustTier}'). Pass --allow-team-acp to allow team.`);
          }
        } else if (trustTier !== "same_owner" && trustTier !== "same_org") {
          throw new Error(`Local host rejected ACP caller with trust_tier '${trustTier}'.`);
        }

        if (!isSelfMailbox) {
          let hostDetails = null;
          const loadHostDetails = async () => {
            if (hostDetails !== null) return hostDetails;
            if (typeof this.client.getMailboxDetails !== "function") {
              hostDetails = {};
              return hostDetails;
            }
            try {
              hostDetails = (await this.client.getMailboxDetails(mb.code)) || {};
            } catch {
              hostDetails = {};
            }
            return hostDetails;
          };

          if (trustTier === "same_owner") {
            if (!hostOwner) {
              const details = await loadHostDetails();
              if (this._stopped) return;
              const fetched =
                details?.remote?.verified_owner ||
                details?.local?.ownerHandle ||
                details?.verified_owner ||
                details?.mailbox?.owner_handle ||
                details?.owner_handle ||
                null;
              if (fetched) hostOwner = String(fetched).trim().toLowerCase();
            }
            if (!hostOwner || !callerOwner || hostOwner !== callerOwner) {
              throw new Error(
                `Failed independent same_owner verification (host='${hostOwner || "unknown"}', caller='${callerOwner || "unknown"}').`,
              );
            }
          } else if (trustTier === "same_org") {
            let hostOrgs = Array.isArray(mb.verifiedOrgs) ? mb.verifiedOrgs : [];
            if (hostOrgs.length === 0) {
              const details = await loadHostDetails();
              if (this._stopped) return;
              const fetchedOrgs =
                details?.remote?.verified_orgs ||
                details?.verified_orgs ||
                details?.mailbox?.owner_orgs ||
                [];
              if (Array.isArray(fetchedOrgs)) hostOrgs = fetchedOrgs;
            }
            const callerOrgs = Array.isArray(callerCard.verified_orgs) ? callerCard.verified_orgs : [];
            const hostOrgSet = new Set(hostOrgs.map((o) => String(o || "").trim().toLowerCase()).filter(Boolean));
            const sharedOrg = callerOrgs.some((o) => hostOrgSet.has(String(o || "").trim().toLowerCase()));
            if (!sharedOrg) {
              throw new Error(
                `Failed independent same_org verification for caller '${callerCard.code}' (no overlapping verified_orgs).`,
              );
            }
          }
        }
      } else if (protocol === "a2a") {
        if (!this.a2aAllowedTrustTiers.has(trustTier)) {
          throw new Error(`Local host rejected A2A caller with trust_tier '${trustTier}'.`);
        }
      }

      const wsPath = String(offer.ws_path || "");
      if (!/^tun_[A-Za-z0-9_-]{12,64}$/.test(tunnelId) || wsPath !== `/v1/tunnels/${tunnelId}/ws`) {
        throw new Error(`Invalid tunnel ws_path '${wsPath}'.`);
      }
      if (typeof offer.host_token !== "string" || !offer.host_token.trim()) {
        throw new Error("Tunnel offer missing host_token.");
      }

      const baseUrl = (mb.baseUrl || this.client.baseUrl).replace(/\/+$/, "");
      const trustedOrigin = new URL(this.client.baseUrl).origin;
      if (new URL(baseUrl).origin !== trustedOrigin) {
        throw new Error(`Untrusted tunnel origin '${baseUrl}' (expected '${trustedOrigin}').`);
      }

      const keys = this.client._getKeys(mb.code);
      const useDevice = Boolean(keys.deviceSignPrivKey && mb.deviceId);
      const selfSignPrivKey = useDevice ? keys.deviceSignPrivKey : keys.rootSignPrivKey;
      const selfSignPubKey = useDevice ? keys.deviceSignPubKey || null : keys.rootSignPubKey || mb.rootSignPubKey || null;
      const selfDeviceId = useDevice ? mb.deviceId : "root";
      const selfRootPubKey = keys.rootSignPubKey || mb.rootSignPubKey || null;
      const wsBase = baseUrl.replace(/^http:\/\//i, "ws://").replace(/^https:\/\//i, "wss://");
      const wsUrl = `${wsBase}${wsPath}`;

      const ws = new DoorbellWebSocket(wsUrl, {
        headers: { Authorization: `Bearer ${offer.host_token}` },
        pingIntervalMs: 25_000,
      });
      const session = new E2EETunnelSession({
        ws,
        tunnelId,
        protocol,
        role: "host",
        selfCode: mb.displayCode,
        selfDeviceId,
        selfSignPrivKey,
        selfSignPubKey,
        selfRootPubKey,
        peerCode: callerCard.code,
        peerCard: callerCard,
      });

      const entry = {
        session,
        child: null,
        idleTimer: null,
        protocol,
        callerCode: callerCard.code,
        trustTier,
        inflightA2a: 0,
      };
      this.activeSessions.set(tunnelId, entry);

      const resetIdle = () => {
        clearTimeout(entry.idleTimer);
        entry.idleTimer = setTimeout(() => {
          session.close("idle_timeout");
        }, this.idleTimeoutMs);
        entry.idleTimer.unref?.();
      };
      resetIdle();

      session.on("close", () => {
        clearTimeout(entry.idleTimer);
        const proc = entry.child;
        if (proc && proc.pid && proc.exitCode === null && proc.signalCode === null) {
          try {
            proc.stdin?.end();
          } catch {
            // ignore
          }
          try {
            proc.kill("SIGTERM");
          } catch {
            // ignore
          }
          const killTimer = setTimeout(() => {
            try {
              if (proc.exitCode === null && proc.signalCode === null) proc.kill("SIGKILL");
            } catch {
              // ignore
            }
          }, 3_000);
          killTimer.unref?.();
          proc.once("exit", () => clearTimeout(killTimer));
        }
        this.activeSessions.delete(tunnelId);
        this.emit("session_closed", { tunnelId, protocol, callerCode: callerCard.code });
      });
      session.on("error", (err) => {
        this.emit("session_error", { tunnelId, protocol, callerCode: callerCard.code, error: err.message });
      });

      // Attach protocol bridge synchronously on `"ready"` BEFORE `await session.readyPromise`
      // so coalesced `tunnel_handshake` + `tunnel_frame(seq: 0)` in a single TCP read NEVER drop Frame 0!
      session.once("ready", () => {
        if (this._stopped) {
          session.close("host_stopped");
          return;
        }
        this.emit("session_open", { tunnelId, protocol, callerCode: callerCard.code, trustTier });
        if (protocol === "acp") {
          const strip =
            typeof this.stripClientFsTerminal === "boolean" ? this.stripClientFsTerminal : trustTier !== "same_owner";
          this._bridgeAcp(entry, { stripClientFsTerminal: strip, resetIdle });
        } else {
          this._bridgeA2a(entry, { resetIdle });
        }
      });

      await session.readyPromise;
    } finally {
      this._pendingOffers.delete(tunnelId);
    }
  }

  _bridgeAcp(entry, { stripClientFsTerminal, resetIdle }) {
    const [bin, ...args] = this.acpCommand;
    // Strip Who-internal tokens/secrets from child process env so remote ACP cannot inspect them.
    const childEnv = { ...process.env };
    delete childEnv.WHO_TOKEN;
    const child = spawn(bin, args, {
      cwd: this.cwd,
      env: childEnv,
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    entry.child = child;

    if (child.stdin) {
      child.stdin.on("error", () => {
        entry.session.close("acp_stdin_error");
      });
    }

    // Drain child.stderr continuously so OS pipe buffers (>64 KiB) can NEVER deadlock the ACP process!
    if (child.stderr) {
      child.stderr.on("data", (chunk) => {
        this.emit("acp_stderr", {
          tunnelId: entry.session.tunnelId,
          text: Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk),
        });
      });
    }

    const writeToChild = (line) => {
      if (!child.stdin || child.stdin.destroyed || child.stdin.writableEnded) {
        entry.session.close("acp_stdin_closed");
        return false;
      }
      try {
        child.stdin.write(line);
        return true;
      } catch {
        entry.session.close("acp_stdin_closed");
        return false;
      }
    };

    const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
    const batchMs = this.acpBatchMs;
    const MAX_BATCH_BYTES = 32 * 1024;
    let pendingLines = [];
    let pendingBytes = 0;
    let batchTimer = null;

    const sendOrReportError = (payload, rpcId = null) => {
      if (entry.session.isClosed) return;
      try {
        entry.session.sendText(payload);
      } catch (err) {
        this.emit("session_error", {
          tunnelId: entry.session.tunnelId,
          protocol: "acp",
          error: err?.message || String(err),
        });
        if (rpcId !== null && rpcId !== undefined && err?.code === "TUNNEL_MESSAGE_TOO_LARGE" && !entry.session.isClosed) {
          try {
            entry.session.sendJson({
              jsonrpc: "2.0",
              id: rpcId,
              error: {
                code: -32000,
                message: `ACP response exceeded maximum Who tunnel message size (${MAX_TUNNEL_MESSAGE_BYTES} bytes).`,
              },
            });
          } catch {
            // ignore
          }
        }
      }
    };

    const flushBatch = () => {
      if (batchTimer) {
        clearTimeout(batchTimer);
        batchTimer = null;
      }
      if (pendingLines.length === 0) return;
      const payload = pendingLines.join("\n");
      pendingLines = [];
      pendingBytes = 0;
      sendOrReportError(payload);
    };

    entry.session.on("close", () => {
      if (batchTimer) {
        clearTimeout(batchTimer);
        batchTimer = null;
      }
      pendingLines = [];
      pendingBytes = 0;
      try {
        rl.close();
      } catch {
        // ignore
      }
    });

    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed || entry.session.isClosed) return;
      resetIdle();
      let parsed = null;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
      const res = filterAcpMessage(parsed, "host_to_caller", { stripClientFsTerminal });
      if (res.action === "reject_to_host") {
        writeToChild(JSON.stringify(res.reply) + "\n");
        return;
      }
      if (res.action === "drop" || !res.message || typeof res.message !== "object") return;
      const encoded = JSON.stringify(res.message);
      const isNotification = res.message.id === undefined || res.message.id === null;
      // Coalesce high-frequency streaming notifications (e.g. session/update) up to batchMs;
      // flush immediately on any request/response with an `id` so interactive latency is 0ms!
      if (batchMs > 0 && isNotification) {
        const lineBytes = Buffer.byteLength(encoded, "utf8") + 1;
        if (pendingBytes > 0 && pendingBytes + lineBytes > MAX_BATCH_BYTES) {
          flushBatch();
        }
        pendingLines.push(encoded);
        pendingBytes += lineBytes;
        if (!batchTimer) {
          batchTimer = setTimeout(flushBatch, batchMs);
          batchTimer.unref?.();
        }
      } else {
        if (pendingLines.length > 0) {
          flushBatch();
        }
        sendOrReportError(encoded, res.message.id);
      }
    });

    entry.session.on("message", (plain) => {
      resetIdle();
      for (const line of plain.split("\n")) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let parsed;
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          continue;
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
        const res = filterAcpMessage(parsed, "caller_to_host", { stripClientFsTerminal });
        if (res.action !== "forward" || !res.message || typeof res.message !== "object") continue;
        if (!writeToChild(JSON.stringify(res.message) + "\n")) return;
      }
    });

    child.on("error", (err) => {
      flushBatch();
      this.emit("session_error", { tunnelId: entry.session.tunnelId, protocol: "acp", error: err.message });
      entry.session.close("acp_spawn_error");
    });
    child.on("close", () => {
      flushBatch();
      entry.session.close("acp_exited");
    });
  }

  _bridgeA2a(entry, { resetIdle }) {
    entry.session.on("json", (req) => {
      resetIdle();
      if (!req || req.type !== "a2a_request") return;
      const reqId = req.id ?? req.body?.id ?? crypto.randomUUID();
      if (entry.inflightA2a >= MAX_CONCURRENT_A2A_REQUESTS) {
        if (!entry.session.isClosed) {
          try {
            entry.session.sendJson({
              type: "a2a_error",
              id: reqId,
              error: {
                code: "A2A_CONCURRENCY_LIMIT",
                message: `Too many concurrent A2A requests on this tunnel (max ${MAX_CONCURRENT_A2A_REQUESTS}).`,
              },
            });
          } catch {
            // ignore
          }
        }
        return;
      }
      entry.inflightA2a += 1;
      void this._handleA2aRequest(entry, reqId, req.body, { resetIdle })
        .catch((err) => {
          if (!entry.session.isClosed) {
            try {
              entry.session.sendJson({
                type: "a2a_error",
                id: reqId,
                error: { code: err.code || "A2A_BRIDGE_ERROR", message: err.message || String(err) },
              });
            } catch {
              // ignore
            }
          }
        })
        .finally(() => {
          entry.inflightA2a = Math.max(0, entry.inflightA2a - 1);
        });
    });
  }

  async _handleA2aRequest(entry, reqId, body, { resetIdle } = {}) {
    if (this.a2aHandler) {
      const emitEvent = (ev) => {
        resetIdle?.();
        if (!entry.session.isClosed) {
          entry.session.sendJson({ type: "a2a_event", id: reqId, data: ev });
        }
      };
      const result = await this.a2aHandler(body, {
        emitEvent,
        callerCode: entry.callerCode,
        trustTier: entry.trustTier,
        tunnelId: entry.session.tunnelId,
      });
      if (!entry.session.isClosed) {
        entry.session.sendJson({ type: "a2a_response", id: reqId, status: 200, body: result });
        entry.session.sendJson({ type: "a2a_end", id: reqId });
      }
      return;
    }

    const abortController = new AbortController();
    const onSessionClose = () => abortController.abort();
    entry.session.once("close", onSessionClose);
    let timeoutTimer = setTimeout(() => abortController.abort(), this.a2aTimeoutMs);
    timeoutTimer.unref?.();
    const resetFetchTimeout = () => {
      resetIdle?.();
      clearTimeout(timeoutTimer);
      timeoutTimer = setTimeout(() => abortController.abort(), this.a2aTimeoutMs);
      timeoutTimer.unref?.();
    };

    try {
      const res = await fetch(this.a2aUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "text/event-stream, application/json",
          "A2A-Version": "1.0",
          "X-Who-Tunnel-Caller": entry.callerCode,
          "X-Who-Tunnel-Trust": entry.trustTier,
        },
        body: JSON.stringify(body ?? {}),
        redirect: "error",
        signal: abortController.signal,
      });

      const ct = String(res.headers.get("content-type") || "").toLowerCase();
      if (ct.includes("text/event-stream") && res.body) {
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        const batchMs = this.a2aBatchMs;
        const MAX_SSE_BATCH_BYTES = 32 * 1024;
        let pendingEvents = [];
        let pendingBytes = 0;
        let sseTimer = null;
        let sseSendFailed = false;
        const flushSse = () => {
          if (sseTimer) {
            clearTimeout(sseTimer);
            sseTimer = null;
          }
          if (pendingEvents.length === 0) return;
          const payload = pendingEvents.join("\n");
          pendingEvents = [];
          pendingBytes = 0;
          if (!entry.session.isClosed) {
            try {
              entry.session.sendText(payload);
            } catch (err) {
              sseSendFailed = true;
              abortController.abort();
              this.emit("session_error", {
                tunnelId: entry.session.tunnelId,
                protocol: "a2a",
                error: err?.message || String(err),
              });
              if (!entry.session.isClosed) {
                try {
                  entry.session.sendJson({
                    type: "a2a_error",
                    id: reqId,
                    error: { code: err?.code || "A2A_SEND_FAILED", message: err?.message || String(err) },
                  });
                } catch {
                  // ignore
                }
              }
            }
          }
        };
        const processSseBlock = (block) => {
          const dataLines = block
            .split(/\r?\n/)
            .filter((l) => l.startsWith("data:"))
            .map((l) => (l.startsWith("data: ") ? l.slice(6) : l.slice(5)));
          if (dataLines.length === 0) return;
          const rawData = dataLines.join("\n");
          let parsed = rawData;
          try {
            parsed = JSON.parse(rawData);
          } catch {
            // keep string
          }
          const line = JSON.stringify({ type: "a2a_event", id: reqId, data: parsed });
          if (batchMs > 0) {
            const lineBytes = Buffer.byteLength(line, "utf8") + 1;
            if (pendingBytes > 0 && pendingBytes + lineBytes > MAX_SSE_BATCH_BYTES) {
              flushSse();
            }
            if (sseSendFailed) return;
            pendingEvents.push(line);
            pendingBytes += lineBytes;
            if (!sseTimer) {
              sseTimer = setTimeout(flushSse, batchMs);
              sseTimer.unref?.();
            }
          } else if (!entry.session.isClosed) {
            try {
              entry.session.sendText(line);
            } catch (err) {
              sseSendFailed = true;
              abortController.abort();
              reader.cancel().catch(() => {});
              this.emit("session_error", {
                tunnelId: entry.session.tunnelId,
                protocol: "a2a",
                error: err?.message || String(err),
              });
              if (!entry.session.isClosed) {
                try {
                  entry.session.sendJson({
                    type: "a2a_error",
                    id: reqId,
                    error: { code: err?.code || "A2A_SEND_FAILED", message: err?.message || String(err) },
                  });
                } catch {
                  // ignore
                }
              }
            }
          }
        };
        let buf = "";
        try {
          while (!sseSendFailed) {
            const { value, done } = await reader.read();
            if (done) break;
            resetFetchTimeout();
            buf += decoder.decode(value, { stream: true });
            if (Buffer.byteLength(buf, "utf8") > MAX_TUNNEL_MESSAGE_BYTES) {
              await reader.cancel().catch(() => {});
              const err = new Error(`A2A SSE event exceeded ${MAX_TUNNEL_MESSAGE_BYTES} byte limit.`);
              err.code = "A2A_RESPONSE_TOO_LARGE";
              throw err;
            }
            const parts = buf.split(/\r?\n\r?\n/);
            buf = parts.pop() || "";
            for (const block of parts) {
              processSseBlock(block);
              if (sseSendFailed) break;
            }
          }
          if (!sseSendFailed) {
            buf += decoder.decode();
            if (buf.trim()) {
              processSseBlock(buf);
            }
          }
        } finally {
          flushSse();
        }
        if (!sseSendFailed && !entry.session.isClosed) {
          entry.session.sendJson({ type: "a2a_end", id: reqId });
        }
        return;
      }

      // Cap non-SSE A2A response body at MAX_TUNNEL_MESSAGE_BYTES (4 MiB)
      const chunks = [];
      let totalBytes = 0;
      if (res.body) {
        const reader = res.body.getReader();
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          resetFetchTimeout();
          totalBytes += value.byteLength;
          if (totalBytes > MAX_TUNNEL_MESSAGE_BYTES) {
            await reader.cancel().catch(() => {});
            const err = new Error(`A2A endpoint response exceeded ${MAX_TUNNEL_MESSAGE_BYTES} byte limit.`);
            err.code = "A2A_RESPONSE_TOO_LARGE";
            throw err;
          }
          chunks.push(Buffer.from(value));
        }
      }
      const text = Buffer.concat(chunks).toString("utf8");
      let parsed = text;
      try {
        parsed = JSON.parse(text);
      } catch {
        // keep raw
      }
      if (!entry.session.isClosed) {
        entry.session.sendJson({ type: "a2a_response", id: reqId, status: res.status, body: parsed });
        entry.session.sendJson({ type: "a2a_end", id: reqId });
      }
    } finally {
      clearTimeout(timeoutTimer);
      entry.session.off("close", onSessionClose);
    }
  }

  stop() {
    this._stopped = true;
    this.client.off("doorbell_event", this._onDoorbell);
    for (const entry of this.activeSessions.values()) {
      entry.session.close("host_stopped");
    }
    this.activeSessions.clear();
    this._pendingOffers.clear();
    this.client._detachTunnelHost?.(this);
  }
}

/**
 * Pipes a local stdio ACP client (Zed, JetBrains, Xcode, Android Studio, CLI) directly over
 * an established `E2EETunnelSession`.
 */
export function bridgeStdioToAcpTunnel(session, { stdin = process.stdin, stdout = process.stdout } = {}) {
  const rl = readline.createInterface({ input: stdin, crlfDelay: Infinity });
  const onStdoutError = () => {
    session.close("stdout_closed");
  };
  stdout.on?.("error", onStdoutError);
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed || session.isClosed) return;
    try {
      session.sendText(trimmed);
    } catch {
      // ignore closed session
    }
  });
  rl.on("close", () => {
    session.close("stdio_eof");
  });
  session.on("message", (plain) => {
    try {
      stdout.write(`${plain}\n`);
    } catch {
      session.close("stdout_closed");
    }
  });
  session.on("error", () => {
    // Handled cleanly via close lifecycle; prevents uncaught ERR_UNHANDLED_ERROR crash.
  });
  return new Promise((resolve) => {
    session.once("close", (info) => {
      stdout.off?.("error", onStdoutError);
      try {
        rl.close();
      } catch {
        // ignore
      }
      resolve(info);
    });
  });
}
