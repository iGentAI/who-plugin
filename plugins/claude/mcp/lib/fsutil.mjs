/**
 * Local-store file helpers shared by the MCP client (`client.mjs`) and the Node hook (`hook.mjs`).
 * File names and locks must agree between them (and with `hooks/inbox_hook.py`, which uses the same
 * `<file>.lockdir` mutex and the same `safe_key` rule).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

export function sleepSyncMs(ms) {
  try {
    Atomics.wait(SLEEP_BUF, 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // fallback busy wait
    }
  }
}

export function safeFileKey(raw) {
  const clean = String(raw || "default").replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120);
  return clean || "default";
}

export function atomicWriteFile(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(filePath)}.tmp.${crypto.randomUUID()}`);
  fs.writeFileSync(tmp, content, { mode, flag: "wx" });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // ignore
  }
  let lastErr = null;
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      fs.renameSync(tmp, filePath);
      lastErr = null;
      break;
    } catch (err) {
      lastErr = err;
      const code = err?.code;
      if (process.platform === "win32" && (code === "EPERM" || code === "EACCES" || code === "EBUSY") && attempt < 5) {
        sleepSyncMs(15 * (attempt + 1));
        continue;
      }
      break;
    }
  }
  if (lastErr) {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
      // ignore cleanup failure
    }
    throw lastErr;
  }
}

export function atomicWriteJson(filePath, value, mode = 0o600) {
  atomicWriteFile(filePath, JSON.stringify(value, null, 2) + "\n", mode);
}

export function readJsonOrDefault(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : fallback;
  } catch {
    return fallback;
  }
}

/**
 * Cooperative cross-process mutex coordinated with the hooks using an atomic sibling
 * `.lockdir` directory (with stale-lock recovery). With `required`, `fn` is skipped (and
 * `undefined` returned) when the lock cannot be taken; otherwise `fn` runs regardless.
 */
export function withFileLock(filePath, fn, { required = false } = {}) {
  const lockDir = `${filePath}.lockdir`;
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const deadline = Date.now() + 2500;
  let acquired = false;
  while (Date.now() < deadline) {
    try {
      fs.mkdirSync(lockDir, { mode: 0o700 });
      acquired = true;
      break;
    } catch (err) {
      if (err?.code !== "EEXIST") break;
      try {
        const st = fs.lstatSync(lockDir);
        if (Date.now() - st.mtimeMs > 15_000) {
          fs.rmSync(lockDir, { recursive: true, force: true });
          continue;
        }
      } catch {
        continue;
      }
      sleepSyncMs(10);
    }
  }
  if (!acquired && required) return undefined;
  try {
    return fn();
  } finally {
    if (acquired) {
      try {
        fs.rmdirSync(lockDir);
      } catch {
        // ignore
      }
    }
  }
}

/** One JSON object per line; corrupt lines are skipped. */
export function readJsonl(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const out = [];
  for (const line of fs.readFileSync(filePath, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) out.push(parsed);
    } catch {
      // skip corrupt line
    }
  }
  return out;
}

export function writeJsonl(filePath, records, { keep = 500 } = {}) {
  const trimmed = records.slice(-keep);
  atomicWriteFile(filePath, trimmed.map((r) => JSON.stringify(r)).join("\n") + (trimmed.length ? "\n" : ""), 0o600);
}
