/**
 * Project scoping for Who mailboxes.
 *
 * A project is the directory a coding-agent session was started in. Claude Code exports it as
 * `CLAUDE_PROJECT_DIR` to plugin hooks and plugin MCP servers; any harness can pass
 * `WHO_PROJECT_DIR` (or `--project-dir`) instead.
 *
 * A mailbox can be bound to one or more projects (`mailbox.projects` in `mailboxes.json`).
 * A bound mailbox is that project's address:
 * - it is the default mailbox for sessions in the project;
 * - new mail for it is queued in the project's bucket (`inbox/project-<key>.jsonl`), which only
 *   that project's sessions read, instead of whichever session was used last on the machine;
 * - a headless wake for it starts in the project's directory.
 * Mailboxes with no binding keep the machine-wide behaviour.
 *
 * Each project's most recent session is recorded by `hooks/inbox_hook.py` in
 * `projects/<key>.json`. Sessions that ended are marked in `ended-sessions/<session>`.
 *
 * KEEP IN SYNC with `normalize_project_root` / `project_key_for` in hooks/inbox_hook.py:
 * both sides must derive the same key from the same directory.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const UNEXPANDED_TEMPLATE_RE = /\$\{[^}]+\}/;

export const PROJECT_BUCKET_PREFIX = "project-";

function cleanPath(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || UNEXPANDED_TEMPLATE_RE.test(trimmed)) return null;
  return trimmed;
}

/** Absolute path with symlinks resolved when the directory exists. */
export function normalizeProjectRoot(raw) {
  const candidate = cleanPath(raw);
  if (!candidate) return null;
  const resolved = path.resolve(candidate);
  try {
    if (fs.existsSync(resolved)) return fs.realpathSync(resolved);
  } catch {
    // fall back to the lexical path
  }
  return resolved;
}

/** Stable, non-reversible key for a project directory (`p-` + 16 hex chars). */
export function projectKeyFor(root) {
  const normalized = normalizeProjectRoot(root);
  if (!normalized) return null;
  const form = process.platform === "win32" ? normalized.replace(/\//g, "\\").toLowerCase() : normalized;
  return `p-${crypto.createHash("sha256").update(form, "utf8").digest("hex").slice(0, 16)}`;
}

export function makeProjectContext(root) {
  const normalized = normalizeProjectRoot(root);
  if (!normalized) return null;
  return { key: projectKeyFor(normalized), root: normalized, name: path.basename(normalized) || normalized };
}

/** Project for this process: explicit value, then `WHO_PROJECT_DIR`, then `CLAUDE_PROJECT_DIR`. */
export function detectProjectRoot(explicit = null, env = process.env) {
  return (
    normalizeProjectRoot(explicit) ||
    normalizeProjectRoot(env.WHO_PROJECT_DIR) ||
    normalizeProjectRoot(env.CLAUDE_PROJECT_DIR) ||
    null
  );
}

export function projectBucketId(key) {
  return `${PROJECT_BUCKET_PREFIX}${key}`;
}

export function isProjectBucketId(convId) {
  return typeof convId === "string" && convId.startsWith(PROJECT_BUCKET_PREFIX);
}

export function mailboxProjectKeys(mb) {
  if (!mb || !Array.isArray(mb.projects)) return [];
  return mb.projects.filter((p) => p && typeof p.key === "string" && p.key).map((p) => p.key);
}

export function isProjectBound(mb) {
  return mailboxProjectKeys(mb).length > 0;
}
