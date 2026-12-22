/**
 * Passive plugin version tracking and SemVer comparison for Who (`who-plugin`).
 *
 * Design:
 * - Zero extra background network requests: the MCP client passively captures
 *   `X-Who-Latest-Plugin` and `X-Who-Min-Plugin` response headers on ordinary
 *   API calls and caches them to `<dataDir>/plugin-update.json` (mode 0600,
 *   rewritten only when values change or are >1h old).
 * - Opt-out via `WHO_NO_UPDATE_CHECK=1` (or `true`).
 * - Explicit live lookup (`checkLatestPluginVersion`) is invoked only when the
 *   user runs `who-mcp doctor --check-update`.
 * - Lifecycle hooks stay silent for normal updates; they emit a single-line
 *   notice at most once per 24h only when `current < minSupported` (`required`).
 */

import path from "node:path";
import { normalizeHarnessName } from "./crypto.mjs";
import { atomicWriteJson, readJsonOrDefault } from "./fsutil.mjs";

export const PLUGIN_VERSION = "0.12.12";
export const PLUGIN_REPOSITORY_URL = "https://github.com/iGentAI/who-plugin";
export const UPDATE_CACHE_FILENAME = "plugin-update.json";
export const UPDATE_CACHE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
export const UPDATE_CACHE_REWRITE_INTERVAL_MS = 60 * 60 * 1000;
export const REQUIRED_NOTICE_INTERVAL_MS = 24 * 60 * 60 * 1000;

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

export function isUpdateCheckDisabled(env = process.env) {
  const raw = String(env?.WHO_NO_UPDATE_CHECK || "").trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes";
}

export function parseSemver(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  const m = trimmed.match(SEMVER_RE);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    pre: m[4] ? m[4].split(".") : [],
    raw: trimmed,
  };
}

export function compareSemver(aRaw, bRaw) {
  const a = typeof aRaw === "string" ? parseSemver(aRaw) : aRaw;
  const b = typeof bRaw === "string" ? parseSemver(bRaw) : bRaw;
  if (!a || !b) return null;
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  const aPre = a.pre || [];
  const bPre = b.pre || [];
  if (aPre.length === 0 && bPre.length === 0) return 0;
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;
  const len = Math.max(aPre.length, bPre.length);
  for (let i = 0; i < len; i += 1) {
    if (i >= aPre.length) return -1;
    if (i >= bPre.length) return 1;
    const ai = aPre[i];
    const bi = bPre[i];
    if (ai === bi) continue;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) return Number(ai) < Number(bi) ? -1 : 1;
    if (aNum !== bNum) return aNum ? -1 : 1;
    return ai < bi ? -1 : 1;
  }
  return 0;
}

export function upgradeCommandForHarness(harness) {
  const norm = normalizeHarnessName(harness);
  switch (norm) {
    case "claude-code":
      return "claude plugin update who";
    case "gemini-cli":
      return "gemini extensions update who";
    case "codex":
      return `Update Who in Codex Plugins or reinstall from ${PLUGIN_REPOSITORY_URL}`;
    case "antigravity":
      return `Update Who in Antigravity Plugins or reinstall from ${PLUGIN_REPOSITORY_URL}`;
    case "cursor":
      return `Update Who in Cursor Plugins or reinstall from ${PLUGIN_REPOSITORY_URL}`;
    default:
      return "npm i -g @igent/who-mcp@latest";
  }
}

export function updateCachePath(dataDir) {
  return path.join(dataDir, UPDATE_CACHE_FILENAME);
}

export function readPluginUpdateCache(dataDir) {
  if (!dataDir) return null;
  const parsed = readJsonOrDefault(updateCachePath(dataDir), null);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  return parsed;
}

export function evaluatePluginUpdate({
  current = PLUGIN_VERSION,
  latest = null,
  minSupported = null,
  harness = null,
  checkedAt = null,
  maxAgeMs = UPDATE_CACHE_MAX_AGE_MS,
  nowMs = Date.now(),
  env = process.env,
} = {}) {
  if (isUpdateCheckDisabled(env)) return null;
  const curParsed = parseSemver(current);
  if (!curParsed) return null;

  if (checkedAt && Number.isFinite(maxAgeMs) && maxAgeMs > 0) {
    const ts = Date.parse(checkedAt);
    if (!Number.isFinite(ts) || nowMs - ts > maxAgeMs) return null;
  }

  const latestParsed = parseSemver(latest);
  const minParsed = parseSemver(minSupported);
  if (!latestParsed && !minParsed) return null;

  const cmpLatest = latestParsed ? compareSemver(curParsed, latestParsed) : null;
  const cmpMin = minParsed ? compareSemver(curParsed, minParsed) : null;
  const required = cmpMin !== null && cmpMin < 0;
  const outdated = required || (cmpLatest !== null && cmpLatest < 0);

  return {
    current: curParsed.raw,
    latest: latestParsed ? latestParsed.raw : null,
    minSupported: minParsed ? minParsed.raw : null,
    outdated,
    required,
    upgradeCommand: upgradeCommandForHarness(harness),
    ...(checkedAt ? { checkedAt } : {}),
  };
}

export function recordPluginUpdateHeaders(
  dataDir,
  { latest = null, minSupported = null, nowMs = Date.now(), env = process.env } = {},
) {
  if (isUpdateCheckDisabled(env)) return null;
  const latestParsed = parseSemver(latest);
  const minParsed = parseSemver(minSupported);
  if (!latestParsed && !minParsed) return null;

  const existing = dataDir ? readPluginUpdateCache(dataDir) : null;
  const nextLatest = latestParsed ? latestParsed.raw : existing?.latest || null;
  const nextMin = minParsed ? minParsed.raw : existing?.minSupported || null;
  const prevTs = existing?.checkedAt ? Date.parse(existing.checkedAt) : NaN;
  const unchanged =
    existing &&
    existing.latest === nextLatest &&
    existing.minSupported === nextMin &&
    Number.isFinite(prevTs) &&
    nowMs - prevTs < UPDATE_CACHE_REWRITE_INTERVAL_MS;

  if (unchanged) return existing;

  const record = {
    latest: nextLatest,
    minSupported: nextMin,
    checkedAt: new Date(nowMs).toISOString(),
    ...(existing?.lastNotifiedAt ? { lastNotifiedAt: existing.lastNotifiedAt } : {}),
  };

  if (dataDir) {
    try {
      atomicWriteJson(updateCachePath(dataDir), record, 0o600);
    } catch {
      // Never disrupt normal API traffic if the data dir is read-only.
    }
  }
  return record;
}

export function getCachedPluginUpdateStatus(
  dataDir,
  { current = PLUGIN_VERSION, harness = null, nowMs = Date.now(), env = process.env } = {},
) {
  if (isUpdateCheckDisabled(env)) return null;
  const cached = readPluginUpdateCache(dataDir);
  if (!cached) return null;
  return evaluatePluginUpdate({
    current,
    latest: cached.latest || null,
    minSupported: cached.minSupported || null,
    harness,
    checkedAt: cached.checkedAt || null,
    nowMs,
    env,
  });
}

export function consumeRequiredUpdateNotice(
  dataDir,
  { current = PLUGIN_VERSION, harness = null, nowMs = Date.now(), env = process.env } = {},
) {
  if (isUpdateCheckDisabled(env) || !dataDir) return null;
  const cached = readPluginUpdateCache(dataDir);
  if (!cached) return null;
  const status = evaluatePluginUpdate({
    current,
    latest: cached.latest || null,
    minSupported: cached.minSupported || null,
    harness,
    checkedAt: cached.checkedAt || null,
    nowMs,
    env,
  });
  if (!status || !status.required) return null;

  const prevNotified = cached.lastNotifiedAt ? Date.parse(cached.lastNotifiedAt) : NaN;
  if (Number.isFinite(prevNotified) && nowMs - prevNotified < REQUIRED_NOTICE_INTERVAL_MS) {
    return null;
  }

  try {
    atomicWriteJson(
      updateCachePath(dataDir),
      {
        ...cached,
        lastNotifiedAt: new Date(nowMs).toISOString(),
      },
      0o600,
    );
  } catch {
    // Best-effort rate-limit persistence.
  }

  const latestPart = status.latest && status.latest !== status.minSupported ? `, latest v${status.latest}` : "";
  return `[Who] Plugin v${status.current} is below the minimum supported version (v${status.minSupported}${latestPart}). Update: ${status.upgradeCommand}`;
}

export async function checkLatestPluginVersion({
  baseUrl = "https://who.igent.dev",
  dataDir = null,
  harness = null,
  current = PLUGIN_VERSION,
  timeoutMs = 5000,
  env = process.env,
} = {}) {
  if (isUpdateCheckDisabled(env)) return null;
  const cleanBase = String(baseUrl || "https://who.igent.dev").replace(/\/+$/, "");
  const resp = await fetch(`${cleanBase}/.well-known/who.json`, {
    headers: {
      Accept: "application/json",
      "User-Agent": `who-plugin/${current}`,
    },
    signal: AbortSignal.timeout(timeoutMs),
  });
  let body = {};
  try {
    body = await resp.json();
  } catch {
    body = {};
  }
  const latest =
    (typeof body?.plugin?.latest_version === "string" ? body.plugin.latest_version : null) ||
    resp.headers.get("x-who-latest-plugin");
  const minSupported =
    (typeof body?.plugin?.min_version === "string" ? body.plugin.min_version : null) ||
    resp.headers.get("x-who-min-plugin");
  const rec = recordPluginUpdateHeaders(dataDir, { latest, minSupported, env });
  if (!rec) {
    if (!resp.ok) throw new Error(`HTTP ${resp.status} from ${cleanBase}/.well-known/who.json`);
    return null;
  }
  return evaluatePluginUpdate({
    current,
    latest: rec.latest,
    minSupported: rec.minSupported,
    harness,
    checkedAt: rec.checkedAt,
    env,
  });
}
