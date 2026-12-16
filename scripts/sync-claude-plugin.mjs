#!/usr/bin/env node
/**
 * Builds plugins/claude, the folder Claude Code installs from this repository's marketplace.
 *
 * Claude Code copies only the plugin folder into its cache, and Anthropic's plugin directory does
 * not accept symlinks, so the folder holds real copies of everything the plugin runs. Files that
 * only the Claude Code plugin uses are edited in plugins/claude (CLAUDE_ONLY); everything else is
 * copied from the repository root (COPIED_FILES, COPIED_DIRS).
 *
 *   node scripts/sync-claude-plugin.mjs           copy root files into plugins/claude, remove stale ones
 *   node scripts/sync-claude-plugin.mjs --check   exit 1 if plugins/claude differs (npm test runs this)
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const PLUGIN_DIR = path.join(REPO_ROOT, "plugins", "claude");

/** Edited in plugins/claude itself. */
export const CLAUDE_ONLY = [
  ".claude-plugin/plugin.json",
  ".mcp.json",
  "README.md",
  "bin/who-mcp",
  "bin/who-mcp.cmd",
  "hooks/hooks.json",
  "skills/who-setup/SKILL.md",
];

/** Copied from the repository root to the same path in plugins/claude. */
export const COPIED_FILES = [
  "LICENSE",
  "bunfig.toml",
  "assets/icon-1024.png",
  "assets/icon-120.png",
  "bin/who-mcp.mjs",
  "hooks/inbox_hook.mjs",
  "hooks/inbox_hook.py",
  "hooks/inbox_monitor.mjs",
  "hooks/inbox_waiter.mjs",
  "hooks/launch.sh",
  "mcp/server.mjs",
  "mcp/ui/dashboard.html",
  "scripts/watch_inbox.py",
  "skills/who/SKILL.md",
];

/** Every file with this extension directly in these root folders. */
export const COPIED_DIRS = [{ dir: "mcp/lib", ext: ".mjs" }];

const toPosix = (p) => p.split(path.sep).join("/");

export function copiedPaths(root = REPO_ROOT) {
  const out = [...COPIED_FILES];
  for (const { dir, ext } of COPIED_DIRS) {
    for (const name of fs.readdirSync(path.join(root, dir)).sort()) {
      if (name.endsWith(ext) && fs.statSync(path.join(root, dir, name)).isFile()) out.push(`${dir}/${name}`);
    }
  }
  return out.sort();
}

// Never committed (see .gitignore), so never part of the plugin.
const IGNORED = (name) => ["__pycache__", "node_modules", ".DS_Store"].includes(name) || /\.(pyc|log)$/.test(name);

export function walk(dir, base = dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORED(ent.name)) continue;
    const abs = path.join(dir, ent.name);
    if (ent.isDirectory()) walk(abs, base, out);
    else out.push(toPosix(path.relative(base, abs)));
  }
  return out;
}

/** What differs: { missing: [] (Claude-only files absent), outdated: [], stale: [] }. */
export function diffPlugin({ root = REPO_ROOT, pluginDir = PLUGIN_DIR } = {}) {
  const copies = copiedPaths(root);
  const expected = new Set([...CLAUDE_ONLY, ...copies]);
  const missing = CLAUDE_ONLY.filter((rel) => !fs.existsSync(path.join(pluginDir, rel)));
  const outdated = copies.filter((rel) => {
    const dest = path.join(pluginDir, rel);
    return !fs.existsSync(dest) || !fs.readFileSync(path.join(root, rel)).equals(fs.readFileSync(dest));
  });
  const stale = walk(pluginDir).filter((rel) => !expected.has(rel)).sort();
  return { missing, outdated, stale };
}

export function syncPlugin({ root = REPO_ROOT, pluginDir = PLUGIN_DIR } = {}) {
  const { outdated, stale } = diffPlugin({ root, pluginDir });
  for (const rel of outdated) {
    const dest = path.join(pluginDir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(path.join(root, rel), dest);
    try {
      fs.chmodSync(dest, fs.statSync(path.join(root, rel)).mode & 0o777);
    } catch {
      // modes do not apply on this filesystem
    }
  }
  for (const rel of stale) fs.rmSync(path.join(pluginDir, rel), { force: true });
  removeEmptyDirs(pluginDir, pluginDir); // folders that only held stale files
  return { copied: outdated, removed: stale };
}

function removeEmptyDirs(dir, top) {
  if (!fs.existsSync(dir)) return;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.isDirectory()) removeEmptyDirs(path.join(dir, ent.name), top);
  }
  if (dir !== top && fs.readdirSync(dir).length === 0) fs.rmdirSync(dir);
}

function main(argv) {
  const rel = toPosix(path.relative(process.cwd(), PLUGIN_DIR)) || ".";
  if (argv.includes("--check")) {
    const { missing, outdated, stale } = diffPlugin();
    if (!missing.length && !outdated.length && !stale.length) {
      console.log(`${rel} is in sync with the repository root.`);
      return 0;
    }
    console.error(`${rel} is out of sync with the repository root:`);
    for (const f of missing) console.error(`  missing (edit it in ${rel}): ${f}`);
    for (const f of outdated) console.error(`  not copied from the root: ${f}`);
    for (const f of stale) console.error(`  not part of the plugin: ${f}`);
    if (outdated.length || stale.length) console.error("Run `npm run sync:claude` (node scripts/sync-claude-plugin.mjs) and commit the result.");
    return 1;
  }
  const { copied, removed } = syncPlugin();
  const { missing } = diffPlugin();
  console.log(`${rel}: copied ${copied.length} file(s), removed ${removed.length}.`);
  for (const f of missing) console.error(`  missing (edit it in ${rel}): ${f}`);
  return missing.length ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2));
}
