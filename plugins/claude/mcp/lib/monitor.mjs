/**
 * Who's Claude Code monitor: the default way an open, idle session learns that mail arrived.
 *
 * The plugin declares it under `experimental.monitors`. Claude Code starts it with every
 * interactive session and shows each line it prints to the model as a notification, which starts
 * a turn in an idle session. That turn runs Who's UserPromptSubmit hook, which attaches the message
 * in its untrusted framing; the line itself carries ids only.
 *
 * It reads nothing from the network: the session's Who MCP server (and any other Who process on the
 * machine) already records new mail in the data directory. The monitor watches the queues this
 * session's hook delivers from (see mcp/lib/wake.mjs) and announces each message once:
 * - the session's own queue: always this session;
 * - the project's queue and the shared queue, which any of the project's sessions can deliver: the
 *   project's latest session gets the first chance, other sessions only after DEFER_MS, and a
 *   machine-wide claim keeps two sessions from both waking for one message.
 *
 * It never exits on its own while Claude Code runs (an exit would itself notify the model), and it
 * stops when Claude Code's process is gone or its output closes.
 *
 * Claude Code starts no monitor in the stream-json sessions of the desktop app and IDE extensions;
 * there mcp/lib/waiter.mjs does this job as an asyncRewake hook. The monitor writes a heartbeat
 * (`monitors/<CLAUDE_PID>.json`) so that a waiter in the same Claude Code process leaves it the ringing.
 */

import fs from "node:fs";
import path from "node:path";
import { resolveDataDir } from "./crypto.mjs";
import { atomicWriteJson, readJsonOrDefault, withFileLock } from "./fsutil.mjs";
import { makeProjectContext } from "./projects.mjs";
import {
  claudePid,
  currentSessionId,
  eventStreamCovers,
  isSessionEnded,
  loadMailboxBindings,
  noticeFields,
  pendingForSession,
  projectLatestSession,
  wakeLine,
} from "./wake.mjs";

export const POLL_MS = 1500;
export const DEFER_MS = 4000;
export const MIN_GAP_MS = 3000;
export const CLAIM_TTL_MS = 10 * 60 * 1000;
export const HEARTBEAT_MS = 30 * 1000;
const HEARTBEAT_STALE_MS = 3 * HEARTBEAT_MS;
const MONITOR_DIR = "monitors";
const CLAIM_MAX = 1000;
const ANNOUNCED_MAX = 2000;
const UNEXPANDED_TEMPLATE_RE = /\$\{[^}]*\}/;

/**
 * Records that a monitor watches for this Claude Code process (`monitors/<CLAUDE_PID>.json`). The
 * waiter (mcp/lib/waiter.mjs) reads it and leaves the ringing to the monitor where one runs.
 */
export function writeMonitorHeartbeat(dataDir, parentPid, now = Date.now()) {
  if (!dataDir || !parentPid) return false;
  try {
    atomicWriteJson(path.join(dataDir, MONITOR_DIR, `${parentPid}.json`), { pid: process.pid, claudePid: parentPid, at: now });
    return true;
  } catch {
    return false;
  }
}

/** Whether a monitor watches for this Claude Code process now: a fresh heartbeat from a live process. */
export function monitorAlive(dataDir, parentPid, now = Date.now(), { isAlive = processAlive } = {}) {
  if (!dataDir || !parentPid) return false;
  const doc = readJsonOrDefault(path.join(dataDir, MONITOR_DIR, `${parentPid}.json`), null);
  if (!doc) return false;
  const at = Number(doc.at);
  const pid = Number(doc.pid);
  if (!Number.isFinite(at) || now - at > HEARTBEAT_STALE_MS || at - now > HEARTBEAT_STALE_MS) return false;
  return Number.isInteger(pid) && pid > 0 && isAlive(pid);
}

function argValue(argv, name) {
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === name && i + 1 < argv.length) return argv[i + 1];
    if (a.startsWith(`${name}=`)) return a.slice(name.length + 1);
  }
  return null;
}

/** A path argument, or null when empty or left as an unexpanded `${...}` template. */
function cleanArg(raw) {
  const s = typeof raw === "string" ? raw.trim() : "";
  return s && !UNEXPANDED_TEMPLATE_RE.test(s) ? s : null;
}

export class InboxMonitor {
  /**
   * @param {{ dataDir: string, project: {key:string}|null, env?: object, now?: () => number, startedAt?: number, isAlive?: (pid:number) => boolean }} opts
   */
  constructor({ dataDir, project, env = process.env, now = Date.now, startedAt, isAlive = processAlive }) {
    this.dataDir = dataDir;
    this.project = project;
    this.env = env;
    this.now = now;
    this.isAlive = isAlive;
    this.startedAt = startedAt ?? now();
    this.claimsPath = path.join(dataDir, "monitor-claims.json");
    this.announced = new Map(); // wake key -> time announced (or found already announced elsewhere)
    this.firstSeen = new Map(); // wake key -> time this monitor first saw it pending
    this.lastLineAt = 0;
  }

  sessionId() {
    const sid = currentSessionId(this.dataDir, this.env, { startedAt: this.startedAt });
    return sid && !isSessionEnded(this.dataDir, sid) ? sid : null;
  }

  _pending() {
    return pendingForSession(this.dataDir, {
      sessionId: this.sessionId(),
      projectKey: this.project?.key ?? null,
      bindings: loadMailboxBindings(this.dataDir),
    });
  }

  /** Mail already waiting when the session starts is the SessionStart hook's to deliver. */
  baseline() {
    const t = this.now();
    for (const item of this._pending()) this.announced.set(item.key, t);
  }

  /** One poll. Returns the line it printed, or null. */
  tick() {
    const t = this.now();
    if (t - this.lastLineAt < MIN_GAP_MS) return null;
    const sid = this.sessionId();
    const parentPid = claudePid(this.env);
    const latest = sid !== null && projectLatestSession(this.dataDir, this.project?.key) === sid;
    const take = [];
    const pending = this._pending();
    const live = new Set(pending.map((p) => p.key));
    for (const item of pending) {
      if (this.announced.has(item.key)) continue;
      const fields = noticeFields(item.rec.mailboxCode, item.rec.message);
      if (!fields || fields.self) {
        this.announced.set(item.key, t);
        continue;
      }
      // If an active MCP `events/stream` subscription in this same Claude Code process already
      // covers this mailbox/route, skip ringing so the user doesn't get duplicate wakes.
      if (parentPid && eventStreamCovers(this.dataDir, parentPid, fields.mailbox, fields.route, t, { isAlive: this.isAlive })) {
        this.announced.set(item.key, t);
        continue;
      }
      if (item.shared) {
        if (!this.firstSeen.has(item.key)) this.firstSeen.set(item.key, t);
        if (!latest && t - this.firstSeen.get(item.key) < DEFER_MS) continue;
        if (!this._claim(item.key, sid, t)) continue;
      }
      take.push({ ...item, fields });
    }
    for (const k of this.firstSeen.keys()) if (!live.has(k)) this.firstSeen.delete(k);
    if (take.length === 0) return null;
    for (const item of take) this.announced.set(item.key, t);
    this._trimAnnounced();
    this.lastLineAt = t;
    return { line: wakeLine(take), items: take };
  }

  /** Machine-wide: the first monitor to claim a shared message rings; a stale claim can be retaken. */
  _claim(key, sid, t) {
    let claimed = false;
    try {
      withFileLock(
        this.claimsPath,
        () => {
          const doc = readJsonOrDefault(this.claimsPath, { claims: {} });
          const claims = doc && typeof doc.claims === "object" && !Array.isArray(doc.claims) ? doc.claims : {};
          const cur = Object.hasOwn(claims, key) ? claims[key] : null;
          if (cur && t - Number(cur.at) < CLAIM_TTL_MS) return;
          claims[key] = { at: t, session: sid };
          const kept = Object.entries(claims)
            .filter(([, c]) => t - Number(c?.at) < CLAIM_TTL_MS * 6)
            .sort((a, b) => Number(b[1].at) - Number(a[1].at))
            .slice(0, CLAIM_MAX);
          atomicWriteJson(this.claimsPath, { claims: Object.fromEntries(kept) });
          claimed = true;
        },
        { required: true },
      );
    } catch {
      return false;
    }
    return claimed;
  }

  _trimAnnounced() {
    if (this.announced.size <= ANNOUNCED_MAX) return;
    const sorted = [...this.announced.entries()].sort((a, b) => a[1] - b[1]);
    for (const [k] of sorted.slice(0, sorted.length - ANNOUNCED_MAX)) this.announced.delete(k);
  }
}

export function processAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

/**
 * Entry point for hooks/inbox_monitor.mjs. Arguments: `--data-dir` (${CLAUDE_PLUGIN_DATA}) and
 * `--project-dir` (${CLAUDE_PROJECT_DIR}); both fall back to the environment and the working
 * directory, which Claude Code sets to the session's project.
 */
export function runInboxMonitor(argv = process.argv.slice(2), env = process.env, { write, pollMs = POLL_MS } = {}) {
  const out = write || ((s) => process.stdout.write(s));
  const dataDirArg = cleanArg(argValue(argv, "--data-dir"));
  const projectArg = cleanArg(argValue(argv, "--project-dir"));
  let dataDir;
  try {
    dataDir = resolveDataDir(dataDirArg, "claude-code");
  } catch {
    dataDir = null;
  }
  const project = makeProjectContext(projectArg || cleanArg(env.WHO_PROJECT_DIR) || cleanArg(env.CLAUDE_PROJECT_DIR) || process.cwd());
  const parent = claudePid(env);
  process.stdout.on?.("error", () => process.exit(0));

  if (!dataDir) {
    // Nothing to watch; stay quiet rather than exit (an exit is itself announced to the model).
    return setInterval(() => {
      if (parent && !processAlive(parent)) process.exit(0);
    }, 30_000);
  }

  const monitor = new InboxMonitor({ dataDir, project, env });
  try {
    monitor.baseline();
  } catch {
    // start watching anyway
  }
  let beatAt = 0;
  const beat = () => {
    if (parent && Date.now() - beatAt >= HEARTBEAT_MS) {
      writeMonitorHeartbeat(dataDir, parent);
      beatAt = Date.now();
    }
  };
  beat();
  const timer = setInterval(() => {
    if (parent && !processAlive(parent)) process.exit(0);
    beat();
    try {
      const res = monitor.tick();
      if (res?.line) out(`${res.line}\n`);
    } catch {
      // a bad file or a race with a writer: try again next poll
    }
  }, pollMs);
  return timer;
}
