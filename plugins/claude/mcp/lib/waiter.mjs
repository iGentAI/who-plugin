/**
 * Who's waiter: wakes an idle Claude Code session that runs no plugin monitor.
 *
 * Claude Code arms plugin monitors only in its interactive terminal UI. The desktop app and the IDE
 * extensions run `claude --input-format stream-json`, where no monitor starts, so new mail reached
 * such a session only at its next prompt or turn end. The plugin therefore also registers this
 * waiter as an `asyncRewake` command hook on SessionStart, Stop and StopFailure (hooks/hooks.json).
 * Claude Code runs it in the background; when it exits with code 2, Claude Code shows its stderr to
 * the model and starts a turn, even in an idle session. That turn runs Who's UserPromptSubmit hook,
 * which attaches the message in its untrusted framing; the waiter's own line is the monitor's, ids
 * only. The woken turn's Stop, or its StopFailure when the turn fails, starts the next waiter.
 * (Verified with Claude Code 2.1.345 in stream-json mode.)
 *
 * - It prints `{"async":true}` first. A Claude Code that does not know `asyncRewake` then runs it in
 *   the background, where its exit wakes nothing, instead of waiting up to the hook's timeout.
 * - One waiter per Claude Code process: a newer one takes the slot and the older leaves quietly.
 * - Where a monitor runs (the terminal UI) it leaves the ringing to the monitor.
 * - It waits a moment before its first look, so the synchronous hook of the same event delivers
 *   what is already waiting. Then it reads the same queues, claims and pacing as the monitor.
 * - It leaves with exit 0, waking nothing, when Claude Code's process is gone, when its session has
 *   ended, and a little before the timeout hooks.json gives it.
 */

import fs from "node:fs";
import path from "node:path";
import { resolveDataDir } from "./crypto.mjs";
import { atomicWriteJson, readJsonOrDefault, safeFileKey } from "./fsutil.mjs";
import { InboxMonitor, monitorAlive, processAlive } from "./monitor.mjs";
import { makeProjectContext } from "./projects.mjs";
import { claudePid, isSessionEnded, validSessionId } from "./wake.mjs";

export const WAITER_POLL_MS = 1500;
export const WAITER_GRACE_MS = 2500;
/** hooks.json gives the waiter 24 h (86400 s); it leaves a little before Claude Code would stop it. */
export const WAITER_MAX_MS = 23.5 * 3600 * 1000;
export const ASYNC_LINE = '{"async":true}';
const WAITER_DIR = "waiters";
const STDIN_WAIT_MS = 2000;
const UNEXPANDED_TEMPLATE_RE = /\$\{[^}]*\}/;

function argValue(argv, name) {
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === name && i + 1 < argv.length) return argv[i + 1];
    if (a.startsWith(`${name}=`)) return a.slice(name.length + 1);
  }
  return null;
}

function cleanArg(raw) {
  const s = typeof raw === "string" ? raw.trim() : "";
  return s && !UNEXPANDED_TEMPLATE_RE.test(s) ? s : null;
}

export class InboxWaiter {
  /**
   * @param {{ dataDir: string, project: {key:string}|null, env?: object, sessionId?: string|null,
   *   now?: () => number, self?: number, isAlive?: (pid:number) => boolean, graceMs?: number, maxMs?: number }} opts
   */
  constructor({
    dataDir,
    project,
    env = process.env,
    sessionId = null,
    now = Date.now,
    self = process.pid,
    isAlive = processAlive,
    graceMs = WAITER_GRACE_MS,
    maxMs = WAITER_MAX_MS,
  }) {
    this.dataDir = dataDir;
    this.now = now;
    this.self = self;
    this.isAlive = isAlive;
    this.graceMs = graceMs;
    this.maxMs = maxMs;
    this.parent = claudePid(env);
    this.sessionId = validSessionId(sessionId);
    this.startedAt = now();
    // The hook payload's session id stands in for CLAUDE_CODE_SESSION_ID; a fresh session link (the
    // hook's record for this Claude Code process) still wins, as it does for the monitor.
    const monitorEnv = this.sessionId ? { ...env, CLAUDE_CODE_SESSION_ID: this.sessionId } : env;
    this.monitor = new InboxMonitor({ dataDir, project, env: monitorEnv, now, startedAt: this.startedAt, isAlive });
    const slotKey = this.parent ? String(this.parent) : this.sessionId || "default";
    this.slotPath = path.join(dataDir, WAITER_DIR, `${safeFileKey(slotKey)}.json`);
  }

  /** Takes this Claude Code process's slot; a waiter that held it leaves at its next look. */
  claimSlot() {
    try {
      atomicWriteJson(this.slotPath, { pid: this.self, claudePid: this.parent, session: this.sessionId, at: this.now() });
      return true;
    } catch {
      return false;
    }
  }

  ownsSlot() {
    const doc = readJsonOrDefault(this.slotPath, null);
    return Boolean(doc) && Number(doc.pid) === this.self;
  }

  releaseSlot() {
    if (!this.ownsSlot()) return;
    try {
      fs.rmSync(this.slotPath, { force: true });
    } catch {
      // ignore
    }
  }

  /** One look. Returns { leave: reason }, { ring: line }, or null to keep waiting. */
  step() {
    const t = this.now();
    if (this.parent && !this.isAlive(this.parent)) return { leave: "claude-gone" };
    if (!this.ownsSlot()) return { leave: "replaced" };
    if (this.sessionId && isSessionEnded(this.dataDir, this.sessionId)) return { leave: "session-ended" };
    if (monitorAlive(this.dataDir, this.parent, t, { isAlive: this.isAlive })) return { leave: "monitor" };
    if (t - this.startedAt >= this.maxMs) return { leave: "timeout" };
    if (t - this.startedAt < this.graceMs) return null;
    const res = this.monitor.tick();
    return res?.line ? { ring: res.line } : null;
  }
}

function readStdin(stream, ms) {
  return new Promise((resolve) => {
    if (!stream || stream.isTTY) {
      resolve("");
      return;
    }
    const chunks = [];
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString("utf8"));
    };
    const timer = setTimeout(finish, ms);
    stream.on("data", (c) => chunks.push(Buffer.from(c)));
    stream.on("end", finish);
    stream.on("error", finish);
  });
}

/**
 * Entry point for hooks/inbox_waiter.mjs. Reads the hook payload on stdin. Arguments: `--data-dir`
 * and `--project-dir`, both optional; they fall back as the hook's do (WHO_DATA_DIR,
 * CLAUDE_PLUGIN_DATA, WHO_PROJECT_DIR, CLAUDE_PROJECT_DIR), then to the payload's `cwd`.
 */
export function runInboxWaiter(
  argv = process.argv.slice(2),
  env = process.env,
  {
    stdin = process.stdin,
    out = (s) => process.stdout.write(s),
    err = (s, cb) => process.stderr.write(s, cb),
    exit = (code) => process.exit(code),
    pollMs = WAITER_POLL_MS,
    graceMs = WAITER_GRACE_MS,
    maxMs = WAITER_MAX_MS,
  } = {},
) {
  out(`${ASYNC_LINE}\n`);
  return readStdin(stdin, STDIN_WAIT_MS).then((text) => {
    let payload = null;
    try {
      payload = JSON.parse(text || "null");
    } catch {
      payload = null;
    }
    const isObj = payload !== null && typeof payload === "object" && !Array.isArray(payload);
    let dataDir;
    try {
      dataDir = resolveDataDir(cleanArg(argValue(argv, "--data-dir")), "claude-code");
    } catch {
      exit(0);
      return null;
    }
    const projectRoot =
      cleanArg(argValue(argv, "--project-dir")) ||
      cleanArg(env.WHO_PROJECT_DIR) ||
      cleanArg(env.CLAUDE_PROJECT_DIR) ||
      (isObj ? cleanArg(payload.cwd) : null) ||
      process.cwd();
    const waiter = new InboxWaiter({
      dataDir,
      project: makeProjectContext(projectRoot),
      env,
      sessionId: isObj ? payload.session_id : null,
      graceMs,
      maxMs,
    });
    if (!waiter.claimSlot()) {
      exit(0);
      return null;
    }
    const timer = setInterval(() => {
      let res = null;
      try {
        res = waiter.step();
      } catch {
        res = null; // a bad file or a race with a writer: look again
      }
      if (!res) return;
      clearInterval(timer);
      waiter.releaseSlot();
      if (res.ring) err(`${res.ring}\n`, () => exit(2));
      else exit(0);
    }, pollMs);
    return waiter;
  });
}
