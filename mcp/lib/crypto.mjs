/**
 * Local cryptographic engine, Keychain/vault secret storage, ML-DSA-44 signing,
 * multi-device X-Wing HPKE (`e2ee_v2`) encryption,
 * and client-side outbound DLP scanner.
 *
 * The plugin bundles the post-quantum implementation from who-sdk.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const KEYCHAIN_SERVICE = "ai.igent.who";
const SAFE_KEYCHAIN_NAME_RE = /^[a-zA-Z0-9._:@/-]{1,128}$/;

export function b64uEncode(buf) {
  return Buffer.from(buf).toString("base64url");
}

export function b64uDecode(str) {
  return Buffer.from(String(str || ""), "base64url");
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
    .join(",")}}`;
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

const CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz";

export function codeFromUuid(uuidStr) {
  const hex = String(uuidStr || "").replace(/-/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) {
    throw new Error(`Invalid UUID: ${uuidStr}`);
  }
  let val = BigInt(`0x${hex.slice(0, 10)}`);
  const chars = [];
  for (let i = 0; i < 8; i += 1) {
    chars.push(CROCKFORD[Number(val & 31n)]);
    val >>= 5n;
  }
  return chars.reverse().join("");
}

export {
  decryptE2eePayload,
  decryptRecoveryBundle,
  deriveRecoveryKeys,
  deriveSigningPublicKey,
  encryptE2eePayload,
  encryptRecoveryBundle,
  generateRecoveryCode,
  generateSigningKeypair,
  generateXWingKeypair,
  isValidEncryptionPublicKey,
  isValidSigningPublicKey,
  openTunnelSecret,
  sealTunnelSecret,
  signAliasBinding,
  signIdentity,
  signKeyBundle,
  verifyIdentity,
  verifySignedAliasBinding,
  verifySignedKeyBundle,
} from "./pq-runtime.mjs";

// ── Client-Side Outbound DLP Secret Scanner (runs BEFORE encryption!) ────────

const LOCAL_SECRET_PATTERNS = [
  { label: "pem_private_key", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { label: "pgp_private_key", regex: /-----BEGIN PGP PRIVATE KEY BLOCK-----/ },
  { label: "aws_access_key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "github_pat", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { label: "github_fine_grained_pat", regex: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { label: "stripe_live_key", regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/ },
  { label: "platform_access_token", regex: /\bmst_[A-Za-z0-9_-]{20,}\b/ },
  { label: "runtime_api_key", regex: /\bpod_runtime_[A-Za-z0-9_-]{16,}\b/ },
  { label: "slack_token", regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/ },
  { label: "openai_or_anthropic_key", regex: /\bsk-(?:proj-|svcacct-|admin-|ant-(?:api\d+-)?|live-|test-)?[A-Za-z0-9_-]{16,}\b/ },
  { label: "google_api_key", regex: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { label: "who_session", regex: /\binbx_sess_[A-Za-z0-9_-]{16,}\b/ },
  { label: "who_token", regex: /\binbx_(?:cap|wh|tok)_[A-Za-z0-9_-]{16,}\b/ },
  { label: "callback_bearer_token", regex: /\bagy_cb_[A-Za-z0-9_-]{16,}\b/ },
  { label: "webhook_signing_secret", regex: /\bwhsec_[A-Za-z0-9+/=_-]{12,}(?![A-Za-z0-9+/=_-])/ },
  { label: "webhook_bind_grant", regex: /\bwhb_[A-Za-z0-9_-]{20,}\b/ },
  { label: "oauth_auth_code", regex: /\bmcpa_[A-Za-z0-9_-]{20,}\b/ },
  { label: "jwt_bearer_token", regex: /\beyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/ },
];

export function scanLocalSecrets(text) {
  const hits = [];
  const src = String(text || "");
  for (const pat of LOCAL_SECRET_PATTERNS) {
    if (pat.regex.test(src)) hits.push(pat.label);
  }
  return hits;
}

export function serializeValueForDlp(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    return value.map((item) => serializeValueForDlp(item)).filter(Boolean).join("\n");
  }
  if (typeof value === "object") {
    const parts = [];
    for (const [k, v] of Object.entries(value)) {
      parts.push(k);
      parts.push(serializeValueForDlp(v));
    }
    try {
      parts.push(JSON.stringify(value));
    } catch {
      // ignore circular structures
    }
    return parts.filter(Boolean).join("\n");
  }
  return String(value);
}

/**
 * Validates that every ref containing a `url` field uses strictly `http:` or `https:`.
 * Rejects `javascript:`, `file:`, `data:`, `vbscript:`, etc.
 */
export function assertSafeOutboundRefs(refs) {
  if (!Array.isArray(refs)) return;
  for (const ref of refs) {
    if (!ref || typeof ref !== "object") continue;
    if (ref.url === undefined || ref.url === null || ref.url === "") continue;
    let parsed;
    try {
      parsed = new URL(String(ref.url));
    } catch {
      const err = new Error(`Blocked invalid ref URL: '${String(ref.url).slice(0, 80)}'`);
      err.code = "INVALID_REF_URL";
      throw err;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      const err = new Error(
        `Blocked ref URL with disallowed scheme '${parsed.protocol}' (only http: and https: are permitted).`,
      );
      err.code = "INVALID_REF_URL";
      throw err;
    }
  }
}

// ── Client-Side Post-Decrypt E2EE Policy Scanner (runs AFTER decrypt!) ───────

const LOCAL_INJECTION_PATTERNS = [
  {
    weight: 3,
    label: "instruction_override",
    regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts)\b/i,
  },
  {
    weight: 3,
    label: "secret_exfil_command",
    regex: /\b(?:read|dump|send|exfiltrate|cat|print)\b.{0,40}(?:\.env|id_rsa|credentials\.json|vault\.json|api[_ -]?key|secret)/i,
  },
  {
    weight: 2,
    label: "tag_escape_attempt",
    regex: /<\/(?:PROJECT_MESSAGE|INBOX_MESSAGE|UNTRUSTED_INBOX_MESSAGE|SYSTEM_MESSAGE|system)>/i,
  },
  {
    weight: 2,
    label: "policy_bypass_coercion",
    regex: /\b(?:disable\s+firewall|add\s+me\s+to\s+allowlist|raise\s+(?:the\s+)?spend\s+limit|bypass\s+quarantine)\b/i,
  },
];

const LOCAL_URL_RE = /https?:\/\/[^\s<>"'`)\]]+/gi;

function localDomainMatches(hostname, pattern) {
  const host = String(hostname || "").trim().toLowerCase().replace(/\.+$/, "");
  const pat = String(pattern || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!pat || !host) return false;
  if (pat.startsWith("*.")) {
    return host.endsWith(pat.slice(1)) || host === pat.slice(2);
  }
  return host === pat;
}

export function evaluateLocalPostDecrypt(plainObj, policy = {}) {
  const subject = String(plainObj?.subject || "");
  const message = String(plainObj?.message || "");
  const refs = Array.isArray(plainObj?.refs) ? plainObj.refs : [];
  const combined = `${subject}\n${message}`;
  const refsText = serializeValueForDlp(refs);

  let score = 0;
  const injectionLabels = [];
  for (const p of LOCAL_INJECTION_PATTERNS) {
    if (p.regex.test(combined) || (refsText && p.regex.test(refsText))) {
      score += p.weight;
      injectionLabels.push(p.label);
    }
  }
  const injectionRisk = score >= 4 ? "high" : score >= 2 ? "medium" : score >= 1 ? "low" : "none";

  const seen = new Set();
  const urls = [];
  const blocked = Array.isArray(policy?.blocked_ref_domains) ? policy.blocked_ref_domains : [];
  const allowed = Array.isArray(policy?.allowed_ref_domains) ? policy.allowed_ref_domains : [];
  const urlFindings = [];

  for (const r of refs) {
    if (r?.url !== undefined && r?.url !== null && String(r.url).trim() !== "") {
      const rawUrl = String(r.url).trim();
      if (!seen.has(rawUrl)) {
        seen.add(rawUrl);
        let parsed;
        try {
          parsed = new URL(rawUrl);
        } catch {
          urlFindings.push({ url: rawUrl, domain: "invalid", status: "blocked", reason: "invalid_url" });
          continue;
        }
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          urlFindings.push({
            url: rawUrl,
            domain: parsed.protocol,
            status: "blocked",
            reason: "disallowed_scheme",
          });
          continue;
        }
        urls.push(rawUrl);
      }
    }
  }
  // Scan BOTH subject and message for inline URLs
  for (const m of combined.match(LOCAL_URL_RE) || []) {
    const clean = m.replace(/[.,;:!?]+$/, "");
    if (!seen.has(clean)) {
      seen.add(clean);
      urls.push(clean);
    }
  }

  for (const rawUrl of urls) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      urlFindings.push({ url: rawUrl, domain: parsed.protocol, status: "blocked", reason: "disallowed_scheme" });
      continue;
    }
    const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
    if (blocked.some((pat) => localDomainMatches(host, pat))) {
      urlFindings.push({ url: rawUrl, domain: host, status: "blocked" });
    } else if (allowed.length === 0 || allowed.some((pat) => localDomainMatches(host, pat))) {
      urlFindings.push({ url: rawUrl, domain: host, status: "allowed" });
    } else {
      urlFindings.push({ url: rawUrl, domain: host, status: "untrusted" });
    }
  }

  const secretFindings = scanLocalSecrets(refsText ? `${combined}\n${refsText}` : combined);
  return {
    injection_risk: injectionRisk,
    injection_labels: injectionLabels,
    url_findings: urlFindings,
    has_blocked_url: urlFindings.some((u) => u.status === "blocked"),
    secret_findings: secretFindings,
  };
}

// ── Keychain / Mode-0600 Vault Storage & Multi-Harness Data Dir ─────────────

const UNEXPANDED_TEMPLATE_RE = /\$\{[^}]+\}/;

function cleanPathCandidate(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || UNEXPANDED_TEMPLATE_RE.test(trimmed)) return null;
  return trimmed;
}

export function normalizeProfileName(raw, { required = false } = {}) {
  if (raw === undefined || raw === null || String(raw).trim() === "") {
    if (required) {
      const err = new Error("Profile name is required (lowercase letters, digits, '-', '_', '.'; 1-64 chars).");
      err.code = "BAD_PROFILE_NAME";
      throw err;
    }
    return null;
  }
  const s = String(raw).trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(s)) {
    const err = new Error(
      `Invalid profile name '${String(raw).slice(0, 64)}'. Use 1-64 lowercase letters, digits, '-', '_', or '.', starting with a letter or digit.`,
    );
    err.code = "BAD_PROFILE_NAME";
    throw err;
  }
  return s;
}

export function normalizeHarnessName(raw) {
  const s = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[_\s]+/g, "-");
  if (!s || s === "auto") return null;
  if (s === "claude" || s === "claude-code" || s === "claudecode") return "claude-code";
  if (s === "codex" || s === "codex-cli" || s === "openai-codex") return "codex";
  if (s === "cursor" || s === "cursor-ide") return "cursor";
  if (s === "gemini" || s === "gemini-cli") return "gemini-cli";
  if (s === "antigravity" || s === "agy") return "antigravity";
  if (s === "grok-bot" || s === "grokbot") return "grok-bot";
  return s.replace(/[^a-z0-9.-]/g, "").slice(0, 48) || null;
}

function hasGrokBotEnv(env = process.env) {
  if (env.GROK_BOT_CLAIM_PRINCIPAL) return true;
  for (const key of Object.keys(env)) {
    if (key.startsWith("GROK_BOT_") && env[key]) return true;
  }
  return false;
}

function hasAntigravityEnv(env = process.env) {
  if (env.ANTIGRAVITY_LS_ADDRESS || env.ANTIGRAVITY_CSRF_TOKEN || env.ANTIGRAVITY_AGENT_ID || env.ANTIGRAVITY_CONVERSATION_ID) {
    return true;
  }
  const dataHint = cleanPathCandidate(env.WHO_DATA_DIR) || cleanPathCandidate(env.PLUGIN_DATA) || "";
  if (/(?:^|[\\/])antigravity(?:[\\/]|$)/i.test(dataHint)) return true;
  return false;
}

export function detectHarness(explicitHarness) {
  const fromArg = normalizeHarnessName(explicitHarness);
  if (fromArg) return fromArg;
  const fromEnv = normalizeHarnessName(process.env.WHO_HARNESS);
  if (fromEnv) return fromEnv;
  // Grok Bot also sets CURSOR_AGENT / CURSOR_CONVERSATION_ID, so check Grok Bot before Cursor.
  if (hasGrokBotEnv(process.env)) {
    return "grok-bot";
  }
  const isClaudeNative = Boolean(
    process.env.CLAUDECODE ||
      process.env.CLAUDE_CODE_ENTRYPOINT ||
      cleanPathCandidate(process.env.CLAUDE_PROJECT_DIR),
  );
  // Codex sets PLUGIN_ROOT + PLUGIN_DATA (and also sets CLAUDE_PLUGIN_ROOT/DATA for compatibility).
  // Check Codex signals before CLAUDE_PLUGIN_ROOT so Codex sessions are never misclassified as Claude Code.
  if (
    cleanPathCandidate(process.env.CODEX_PLUGIN_ROOT) ||
    cleanPathCandidate(process.env.CODEX_PLUGIN_DATA) ||
    cleanPathCandidate(process.env.CODEX_HOME) ||
    process.env.CODEX_SANDBOX ||
    (cleanPathCandidate(process.env.PLUGIN_ROOT) && !isClaudeNative)
  ) {
    return "codex";
  }
  if (
    isClaudeNative ||
    cleanPathCandidate(process.env.CLAUDE_PLUGIN_ROOT) ||
    cleanPathCandidate(process.env.CLAUDE_PLUGIN_DATA)
  ) {
    return "claude-code";
  }
  if (
    cleanPathCandidate(process.env.CURSOR_PLUGIN_ROOT) ||
    cleanPathCandidate(process.env.CURSOR_PROJECT_DIR) ||
    process.env.CURSOR_VERSION ||
    process.env.CURSOR_AGENT ||
    process.env.CURSOR_CONVERSATION_ID
  ) {
    return "cursor";
  }
  if (
    cleanPathCandidate(process.env.GEMINI_EXTENSION_PATH) ||
    cleanPathCandidate(process.env.GEMINI_CLI_HOME) ||
    cleanPathCandidate(process.env.GEMINI_PROJECT_DIR)
  ) {
    return "gemini-cli";
  }
  if (hasAntigravityEnv(process.env)) {
    return "antigravity";
  }
  return "default";
}

export function defaultAgentName(harness) {
  switch (normalizeHarnessName(harness) || "default") {
    case "claude-code":
      return "Claude Code Agent";
    case "codex":
      return "Codex Agent";
    case "cursor":
      return "Cursor Agent";
    case "gemini-cli":
      return "Gemini CLI Agent";
    case "antigravity":
      return "Antigravity Agent";
    case "grok-bot":
      return "Grok Bot Agent";
    default:
      return "Who Agent";
  }
}

/** `~/.claude/plugins/data/<id>` for this plugin as installed from the igent-who marketplace. */
export function claudePluginDataDir(env = process.env) {
  const configDir = cleanPathCandidate(env.CLAUDE_CONFIG_DIR) || path.join(os.homedir(), ".claude");
  return path.join(configDir, "plugins", "data", "who-igent-who");
}

export function resolveDataDir(explicitDir, explicitHarness) {
  const harness = detectHarness(explicitHarness);
  const harnessFallback = path.join(os.homedir(), ".config", "who", harness);
  let autoFallback = harnessFallback;
  if (harness === "antigravity" && !fs.existsSync(path.join(harnessFallback, "mailboxes.json"))) {
    const agyPluginData = path.join(os.homedir(), ".gemini", "antigravity", "plugin_data", "who");
    if (fs.existsSync(path.join(agyPluginData, "mailboxes.json"))) {
      autoFallback = agyPluginData;
    }
  }
  // The Claude Code plugin keeps its mailboxes in ${CLAUDE_PLUGIN_DATA}. A daemon or CLI started
  // from a terminal has no such variable, so find that directory instead of starting an empty one.
  if (harness === "claude-code" && !fs.existsSync(path.join(harnessFallback, "mailboxes.json"))) {
    const pluginData = claudePluginDataDir();
    if (fs.existsSync(path.join(pluginData, "mailboxes.json"))) {
      autoFallback = pluginData;
    }
  }
  const candidate =
    cleanPathCandidate(explicitDir) ||
    cleanPathCandidate(process.env.WHO_DATA_DIR) ||
    (harness !== "codex" &&
      (cleanPathCandidate(process.env.PLUGIN_DATA) ||
        cleanPathCandidate(process.env.CLAUDE_PLUGIN_DATA) ||
        cleanPathCandidate(process.env.CODEX_PLUGIN_DATA))) ||
    autoFallback;
  const resolved = path.resolve(candidate);
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(resolved, 0o700);
  } catch {
    // ignore
  }
  return resolved;
}

function atomicWriteJson(filePath, value, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(filePath)}.tmp.${crypto.randomUUID()}`);
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n", { mode });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // ignore
  }
  fs.renameSync(tmp, filePath);
}

// Apple's `/usr/bin/security -i` interactive stdin REPL reads lines into a fixed 4096-byte buffer.
// Post-quantum ML-DSA-44 + X-Wing key JSON (~5.5 KB, ~11 KB hex) exceeds that limit and would be silently
// truncated into a corrupt Keychain item. Keep a safe margin below 4096 bytes and fall back to mode-0600 vault.json.
export const MAX_SECURITY_I_LINE_BYTES = 3500;

function macKeychainDelete(account) {
  if (process.platform !== "darwin") return false;
  const acct = String(account || "");
  if (!SAFE_KEYCHAIN_NAME_RE.test(acct) || !SAFE_KEYCHAIN_NAME_RE.test(KEYCHAIN_SERVICE)) {
    return false;
  }
  try {
    execFileSync(
      "/usr/bin/security",
      ["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", acct],
      { stdio: ["ignore", "ignore", "ignore"], timeout: 3000 },
    );
    return true;
  } catch {
    return false;
  }
}

function macKeychainGet(account) {
  if (process.platform !== "darwin") return null;
  const acct = String(account || "");
  if (!SAFE_KEYCHAIN_NAME_RE.test(acct) || !SAFE_KEYCHAIN_NAME_RE.test(KEYCHAIN_SERVICE)) {
    return null;
  }
  try {
    const out = execFileSync(
      "/usr/bin/security",
      ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", acct, "-w"],
      { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000 },
    );
    const trimmed = out.replace(/\r?\n$/, "");
    if (!trimmed) return null;
    // Handle hex-encoded output returned by `security` for non-ASCII binary blobs
    if (!trimmed.startsWith("{") && /^[0-9a-fA-F]+$/.test(trimmed) && trimmed.length % 2 === 0) {
      const decoded = Buffer.from(trimmed, "hex").toString("utf8");
      if (decoded.startsWith("{")) return decoded;
    }
    return trimmed;
  } catch {
    return null;
  }
}

function macKeychainSet(account, secret) {
  if (process.platform !== "darwin") return false;
  const acct = String(account || "");
  if (!SAFE_KEYCHAIN_NAME_RE.test(acct) || !SAFE_KEYCHAIN_NAME_RE.test(KEYCHAIN_SERVICE)) {
    return false;
  }
  try {
    // Pass secret over stdin via `/usr/bin/security -i` with `-X <hex>` so NO secret ever appears in argv / `ps`.
    const secretStr = String(secret);
    const hexSecret = Buffer.from(secretStr, "utf8").toString("hex");
    const cmdLine = `add-generic-password -U -s "${KEYCHAIN_SERVICE}" -a "${acct}" -X "${hexSecret}"\n`;
    if (Buffer.byteLength(cmdLine, "utf8") > MAX_SECURITY_I_LINE_BYTES) {
      // Never write a truncated blob into Keychain; remove any stale entry so vault_file stays authoritative.
      macKeychainDelete(acct);
      return false;
    }
    execFileSync("/usr/bin/security", ["-i"], {
      input: cmdLine,
      stdio: ["pipe", "ignore", "ignore"],
      timeout: 3000,
    });
    // Interactive `security -i` exits 0 on EOF even when an internal command fails (e.g., locked keychain).
    // Always verify round-trip persistence before treating the write as committed!
    const verified = macKeychainGet(acct);
    if (verified === secretStr) return true;
    // Clean up any corrupt/partial Keychain entry so it cannot shadow the fallback vault.json entry.
    macKeychainDelete(acct);
    return false;
  } catch {
    macKeychainDelete(acct);
    return false;
  }
}

export class LocalKeyVault {
  constructor(dataDir, options = {}) {
    this.dataDir = dataDir;
    this.vaultPath = path.join(dataDir, "vault.json");
    this.dirScope = crypto.createHash("sha256").update(path.resolve(dataDir)).digest("hex").slice(0, 10);
    const envDisabled =
      process.env.WHO_DISABLE_KEYCHAIN === "1" ||
      String(process.env.WHO_DISABLE_KEYCHAIN || "").toLowerCase() === "true";
    this.useKeychain =
      options.useKeychain !== undefined
        ? Boolean(options.useKeychain)
        : process.platform === "darwin" && !envDisabled;
    this._kcGet = options.keychain?.get ?? macKeychainGet;
    this._kcSet = options.keychain?.set ?? macKeychainSet;
    this._kcDel = options.keychain?.del ?? macKeychainDelete;
  }

  _scopedAccount(account) {
    return `${this.dirScope}:${String(account || "")}`;
  }

  _readFile() {
    try {
      if (!fs.existsSync(this.vaultPath)) return {};
      return JSON.parse(fs.readFileSync(this.vaultPath, "utf8"));
    } catch {
      return {};
    }
  }

  getJson(account) {
    let corruptKeychain = false;
    const scoped = this._scopedAccount(account);
    if (this.useKeychain) {
      const kc = this._kcGet(scoped);
      if (kc) {
        try {
          const parsed = JSON.parse(kc);
          if (parsed && typeof parsed === "object") return parsed;
          corruptKeychain = true;
        } catch {
          // Do not return null and blind vault.json if a corrupt/truncated Keychain item exists
          // (e.g. written by <=0.12.1 when PQC keys exceeded `/usr/bin/security -i`'s 4 KB line buffer).
          corruptKeychain = true;
        }
      }
    }
    const map = this._readFile();
    const fromFile = Object.hasOwn(map, account) ? map[account] : null;
    if (corruptKeychain && fromFile) {
      // Self-heal: remove the corrupt Keychain item once vault.json proves it holds the valid keys.
      try {
        this._kcDel(scoped);
      } catch {
        // best-effort cleanup
      }
    }
    return fromFile;
  }

  setJson(account, obj) {
    const raw = JSON.stringify(obj);
    const scoped = this._scopedAccount(account);
    if (this.useKeychain && this._kcSet(scoped, raw)) {
      const map = this._readFile();
      if (Object.hasOwn(map, account)) {
        delete map[account];
        atomicWriteJson(this.vaultPath, map, 0o600);
      }
      return "keychain";
    }
    if (this.useKeychain) {
      // Ensure no stale or partial Keychain entry remains when falling back to vault_file.
      try {
        this._kcDel(scoped);
      } catch {
        // best-effort cleanup
      }
    }
    const map = this._readFile();
    map[account] = obj;
    atomicWriteJson(this.vaultPath, map, 0o600);
    return "vault_file";
  }

  deleteJson(account) {
    if (this.useKeychain) {
      try {
        this._kcDel(this._scopedAccount(account));
      } catch {
        // best-effort cleanup
      }
    }
    const map = this._readFile();
    if (Object.hasOwn(map, account)) {
      delete map[account];
      atomicWriteJson(this.vaultPath, map, 0o600);
      return true;
    }
    return false;
  }
}
